"""Build the standalone Android builders and shared diagnostic collector."""
import argparse
import base64
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from http.client import IncompleteRead
from urllib.error import HTTPError
from urllib.request import urlopen
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"builder"))
from selfextract import write
from host_support import clang_tools, deb_data, deb_member, discover_tools
from host_userspace import build as build_userspace
from elf_progress import instrument_elf
from verify_builder import arch, elf_type, interp, open_capsule

sys.path.insert(0, str(ROOT / "scripts"))
from profiles import TOOLCHAINS, profile
ASSETS=json.loads((ROOT/"builder"/"assets.json").read_text())
MiB=1<<20
ANDROID_CC_FLAGS=("-Wl,-z,max-page-size=16384", "-Wno-unused-command-line-argument")
CATCH_TARGETS={"aarch64": 183, "x86_64": 62}

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def tree_sha(path):
    # Pin the public header tree independently of gzip/tar timestamps and metadata.
    items={}
    with tarfile.open(path,"r:*") as tf:
        for m in tf:
            if m.isfile():
                name=m.name.removeprefix("./")
                if name in items:
                    raise ValueError(f"duplicate resource header: {name}")
                items[name]=hashlib.file_digest(tf.extractfile(m),"sha256").hexdigest()
    h=hashlib.sha256()
    for name,value in sorted(items.items()):
        h.update((name+chr(0)+value+chr(10)).encode())
    return h.hexdigest()

def asset(cache, name, offline=False):
    for attempt in range(4):
        try:
            return fetch_asset(cache, name, offline)
        except (OSError, IncompleteRead) as error:
            if offline or attempt == 3 or isinstance(error, HTTPError) and error.code == 404:
                raise
            print(f"Retrying {name} after {error}", flush=True)
            time.sleep(2 ** attempt)


def fetch_asset(cache,name,offline=False):
    url,digest,*kind=ASSETS[name]
    kind=kind[0] if kind else "file"
    digest_file=tree_sha if kind=="tar-tree" else sha
    file=cache/name
    if file.is_file():
        try:
            if digest_file(file)==digest:
                return file
        except (OSError,tarfile.TarError,ValueError,EOFError):
            pass
    if offline:
        raise FileNotFoundError(f"required pinned asset missing from offline cache: {name}")
    if url.startswith("pypi:"):
        package_version=url.removeprefix("pypi:")
        with urlopen(f"https://pypi.org/pypi/{package_version}/json",timeout=60) as response:
            data=json.load(response)
        matches=[entry["url"] for entry in data["urls"] if entry["filename"]==name and entry["digests"]["sha256"]==digest]
        if len(matches)!=1:
            raise ValueError(f"pinned wheel not found: {name}")
        url=matches[0]
    print("Download "+name,flush=True)
    tmp=cache/(name+".part")
    try:
        with urlopen(url,timeout=300) as source,tmp.open("wb") as dest:
            size=0
            pending=b""
            while chunk:=source.read(MiB):
                size+=len(chunk)
                if size>384*MiB:
                    raise ValueError(f"download unexpectedly large: {name}")
                if kind=="gitiles-base64":
                    chunk=pending+b"".join(chunk.split())
                    cut=len(chunk)//4*4
                    if cut:
                        dest.write(base64.b64decode(chunk[:cut],validate=True))
                    pending=chunk[cut:]
                else:
                    dest.write(chunk)
            if pending:
                raise ValueError(f"invalid Gitiles response: {name}")
        if digest_file(tmp)!=digest:
            raise ValueError(f"SHA-256 mismatch: {name}")
        tmp.replace(file)
    finally:
        tmp.unlink(missing_ok=True)
    return file


def unpack(file,path):
    path.mkdir(parents=True,exist_ok=True)
    with tarfile.open(file,"r:*") as tf:
        tf.extractall(path,filter="data")

def run(*a,**kwargs):
    subprocess.run(tuple(map(str,a)),check=True,**kwargs)

def copy_file(src,dst,mode):
    dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dst)
    dst.chmod(mode)

# Native CPython add-on modules that would pull in unused network/database libraries.
PY_DROP_EXT = ("_ssl.", "_hashlib.", "_sqlite3.", "_ctypes_test.")
PY_DROP = ("test","tests","ensurepip","idlelib","tkinter","turtledemo","pydoc_data",
           "sqlite3","ssl.py","config-3.14*","__pycache__","*.pyc",*PY_DROP_EXT)
def copy_python(src,dst):
    dst.mkdir(parents=True)
    # libpython itself depends on Android libc/libm/libdl/liblog, not OpenSSL/SQLite.
    seen={}
    for entry in sorted((src/"lib").glob("libpython*.so*")):
        name=entry.name
        digest=sha(entry)
        if digest in seen:
            (dst/name).symlink_to(seen[digest])
        else:
            copy_file(entry,dst/name,0o644)
            seen[digest]=name
    shutil.copytree(src/"lib"/"python3.14",dst/"python3.14",
                    ignore=shutil.ignore_patterns(*PY_DROP, "_ssl.*", "_hashlib.*",
                                                 "_sqlite3.*", "_ctypes_test.*"))
    dl=dst/"python3.14/lib-dynload"
    for module in ("_lzma","_ctypes","_sha2","zlib"):
        if not list(dl.glob(module+".*.so")):
            raise ValueError("required Android Python extension missing: "+module)

def elf_alloc(path):
    # Strip may change section offsets but must retain every loaded section byte.
    from build import sections
    return {name:(info[1],info[2],info[3],info[5],data)
            for name,(info,data) in sections(path).items()
            if info[2]&2 and info[1] != 8}

def prepare_compilers(packages,llvm,cache,strip,work,files):
    import concurrent.futures
    def pack(name):
        raw=packages[name]
        shrink=name in files[:2]
        fingerprint=sha(raw)
        key=fingerprint[:20]+"-"+(sha(strip)[:16] if shrink else "unmodified")+"-bcj9e"
        derived=cache/"local-compressed"
        derived.mkdir(exist_ok=True)
        candidate=derived/(name+"-"+key+".xz")
        if shrink:
            stripped=work/(name+".stripped")
            run(strip,"--strip-all","-o",stripped,raw)
            if elf_alloc(raw)!=elf_alloc(stripped):
                raise ValueError("strip changed loaded compiler sections: "+name)
            raw=stripped
            fingerprint=sha(raw)
        if not candidate.is_file():
            filters=[{"id":lzma.FILTER_X86},
                     {"id":lzma.FILTER_LZMA2,"preset":9|lzma.PRESET_EXTREME}]
            temp=work/(name+".xz")
            with raw.open("rb") as src,lzma.LZMAFile(temp,"wb",filters=filters) as dst:
                shutil.copyfileobj(src,dst,MiB)
            staged=candidate.with_suffix(".xz.part")
            shutil.copyfile(temp,staged)
            staged.replace(candidate)
        with lzma.open(candidate,"rb") as src:
            if hashlib.file_digest(src,"sha256").hexdigest()!=fingerprint:
                raise ValueError("compiler cache invalid: "+str(candidate))
        print(f"{name}: {candidate.stat().st_size} compressed bytes",flush=True)
        copy_file(candidate,llvm/(name+".xz"),0o644)
        return name, raw.stat().st_size
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        expanded_sizes = dict(pool.map(pack,files))
    resource=work/"clang-resource"
    unpack(packages["resource"],resource)
    with tarfile.open(llvm/"resource.tar.xz","w:xz",format=tarfile.GNU_FORMAT) as tf:
        for item in sorted(resource.iterdir()):
            tf.add(item,arcname=item.name,filter=normalize)
    return expanded_sizes

def normalize(info):
    info.uid=info.gid=0
    info.uname=info.gname=""
    info.mtime=0
    if info.isdir():
        info.mode=0o755
    else:
        # Host NTFS cannot express POSIX executable bits reliably.
        info.mode=0o700 if (info.name.startswith("bin/") or
                    info.name.endswith("/ld-linux-x86-64.so.2")) else 0o644
    return info

def extract_guest_runtime(packages,stage):
    assets={"ld-linux-x86-64.so.2","libc.so.6","libpthread.so.0","librt.so.1","libdl.so.2",
            "libm.so.6","libz.so.1","libgcc_s.so.1"}
    for name,path in packages.items():
        if not name.endswith(".deb"):
            continue
        with deb_data(path) as tf:
            if "_arm64.deb" in name:
                qemu=deb_member(tf,"usr/bin/qemu-x86_64-static")
                if not qemu:
                    raise ValueError("ARM64 QEMU binary not found")
                (stage/"bin"/"qemu-x86_64").write_bytes(qemu)
            else:
                for lib in sorted(assets):
                    for folder in ("lib/x86_64-linux-gnu","usr/lib/x86_64-linux-gnu"):
                        data=deb_member(tf,folder+"/"+lib)
                        if data is not None:
                            out=stage/"x86-runtime/lib/x86_64-linux-gnu"/lib
                            out.parent.mkdir(parents=True,exist_ok=True)
                            out.write_bytes(data)
                            assets.remove(lib)
                            break
            for m in tf.getmembers():
                if m.isfile() and m.name.endswith("/copyright"):
                    out=stage/"licenses"/f"{Path(m.name).parent.name}.copyright"
                    out.parent.mkdir(parents=True,exist_ok=True)
                    out.write_bytes(tf.extractfile(m).read())
    if assets:
        raise FileNotFoundError("guest libraries missing: "+", ".join(sorted(assets)))

def main():
    if sys.version_info < (3,12):
        raise SystemExit("Python 3.12 or newer required")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--offline",action="store_true",help="no host downloads; require pinned assets in cache")
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--target", choices=TOOLCHAINS, action="append",
                      help="build only the builders for the selected KMIs (repeatable)")
    mode.add_argument("--catch-only", action="store_true", help="build only the shared catch.sh")
    a=p.parse_args()
    try:
        ndk,sdk,java_home=discover_tools()
    except ValueError as error:
        p.error(str(error))
    print(f"NDK: {ndk}\nSDK: {sdk}\nJDK: {java_home}",flush=True)
    cc,strip=clang_tools(ndk)
    cc += ANDROID_CC_FLAGS
    build=ROOT/"build"
    temporary=build/"tmp"
    temporary.mkdir(parents=True,exist_ok=True)
    for name in ("TMP","TEMP","TMPDIR"):
        os.environ[name]=str(temporary)
    if a.catch_only:
        package_catch(temporary, cc[0])
        return
    cache=build/"cache"
    cache.mkdir(parents=True,exist_ok=True)
    shared = {name: asset(cache, name, a.offline) for name in ASSETS
              if name.endswith((".deb", ".whl")) or name.startswith(("python-", "lz4-"))}
    for target in dict.fromkeys(a.target or TOOLCHAINS):
        package_target(target, shared, cache, temporary, cc, strip, sdk, java_home, a.offline)
    if not a.target:
        package_catch(temporary, cc[0])


def compiler_assets(spec):
    legacy = spec["major"] == 12
    prefix = "aosp-" if legacy else spec["revision"] + "-"
    names = {name: prefix + name for name in spec["files"]}
    names["resource"] = prefix + ("clang-resource.tar.gz" if legacy else "include.tar.gz")
    return names


def package_target(target, shared, cache, temporary, cc, strip, sdk, java_home, offline):
    spec = profile(target)
    print(f"Packaging {target} with {spec['revision']}", flush=True)
    packages = shared | {key: asset(cache, name, offline)
                         for key, name in compiler_assets(spec).items()}
    output = ROOT / "build" / "outputs" / f"{target}-builder.sh"
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="builder-",dir=temporary) as d:
        work=Path(d)
        stage=work/"stage"
        stage.mkdir()
        bin=stage/"bin"
        bin.mkdir()
        unpack(packages["python-3.14.11-aarch64-linux-android.tar.gz"],work/"python")
        pr=work/"python"/"prefix"
        copy_python(pr,stage/"python"/"lib")
        vend=stage/"python-vendor"
        vend.mkdir()
        for name in ("pyelftools-0.33-py3-none-any.whl","vmlinux_to_elf-1.0-py3-none-any.whl"):
            with zipfile.ZipFile(packages[name]) as z:
                z.extractall(vend, [member for member in z.infolist() if "/elf_tests/" not in member.filename])
        instrument_elf(vend)
        run(*cc,"-O2","-fPIE","-pie","-I",pr/"include/python3.14",ROOT/"builder/py_main.c",
            "-L",pr/"lib","-lpython3.14",r"-Wl,-rpath,$ORIGIN/../python/lib","-o",bin/"mih-python")
        extract_guest_runtime(packages,stage)
        llvm=stage/"llvm"
        llvm.mkdir()
        expanded_sizes = prepare_compilers(packages,llvm,cache,strip,work,spec["files"])
        (stage/"compiler_sizes.json").write_text(json.dumps(expanded_sizes)+"\n", encoding="ascii")
        (stage/"profile.json").write_text(json.dumps(spec, indent=2)+"\n", encoding="ascii")
        unpack(packages["lz4-1.10.0.tar.gz"],work/"lz4")
        src=work/"lz4/lz4-1.10.0"
        # Compile directly with NDK, without make or a shell on Windows.
        lz4src=[src/"lib"/f"{name}.c" for name in ("lz4","lz4hc","lz4frame","xxhash")]
        lz4src.extend(src/"programs"/f"{name}.c" for name in
                      ("bench","lorem","lz4cli","lz4io","threadpool","timefn","util"))
        run(*cc,"-O2","-fPIE","-pie",f"-ffile-prefix-map={work}=/mih-build",
            "-D_FILE_OFFSET_BITS=64","-DLZ4IO_MULTITHREAD",
            "-I",src/"lib","-I",src/"programs",*lz4src,"-pthread","-o",bin/"lz4")
        userspace=build_userspace(ROOT,work,cc,sdk,java_home)
        header=work/"release_payload.h"
        run(sys.executable,ROOT/"builder/userspace_header.py",header,userspace)
        run(*cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIE","-pie",
            "-I",work,"-I",ROOT/"builder",ROOT/"src/loader/release_loader.c","-lz","-o",bin/"loader-template")
        shutil.copytree(ROOT/"src/kernel",stage/"src/kernel",dirs_exist_ok=True)
        # Kernel compilation includes two wire-format headers supplied by the same source tree.
        shutil.copytree(ROOT/"src/ui",stage/"src/ui",ignore=shutil.ignore_patterns("java","*.c"))
        shutil.copytree(ROOT/"src/audio",stage/"src/audio",ignore=shutil.ignore_patterns("*.c"))
        for name in ("device_kernel.py", "profiles.py", "target_inputs.py", "clock_abi.py", "build_progress.py"):
            copy_file(ROOT/"scripts"/name,stage/"scripts"/name,0o644)
        for name in ("device_build.py","runtime_prefix.sh","selfextract.py"):
            copy_file(ROOT/"builder"/name,stage/"builder"/name,0o644)
        for name in ("LICENSE","THIRD-PARTY.md"):
            copy_file(ROOT/name,stage/name,0o644)
        # Normalize archive ownership and timestamps for reproducibility.
        archive=work/"builder.tar.gz"
        with archive.open("wb") as raw,gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0,compresslevel=9) as gz:
            with tarfile.open(fileobj=gz,mode="w|",format=tarfile.GNU_FORMAT) as tf:
                for entry in sorted(stage.iterdir()):
                    tf.add(entry,arcname=entry.name,filter=normalize)
        tmp=output.with_suffix(".sh.tmp")
        write(tmp,archive,(ROOT/"builder/device_prefix.sh").read_text())
        tmp.replace(output)
    print(str(output))
    print(sha(output))
    run(sys.executable,"-B",ROOT/"tools/verify_builder.py",output)


def package_catch(temporary, clang):
    output=ROOT/"build"/"outputs"/"catch.sh"
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="catch-",dir=temporary) as d:
        work=Path(d)
        collectors={f"catch-{machine}": (machine, elf_machine)
                    for machine, elf_machine in CATCH_TARGETS.items()}
        for name, (machine, _) in collectors.items():
            print(f"Building Android collector for {machine}",flush=True)
            run(clang,f"--target={machine}-linux-android26",*ANDROID_CC_FLAGS,
                "-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIE","-pie",
                ROOT/"src/diagnostics/catch.c","-lz","-o",work/name)
        archive=work/"catch.tar.gz"
        with archive.open("wb") as raw,gzip.GzipFile(filename="",fileobj=raw,mode="wb",mtime=0) as gz:
            with tarfile.open(fileobj=gz,mode="w|",format=tarfile.GNU_FORMAT) as tf:
                for name in collectors:
                    info=normalize(tf.gettarinfo(str(work/name),arcname=name))
                    info.mode=0o700
                    with (work/name).open("rb") as binary:
                        tf.addfile(info,binary)
        tmp=work/"catch.sh"
        write(tmp,archive,(ROOT/"builder/catch_prefix.sh").read_text())
        with open_capsule(tmp) as tf:
            if tf.getnames()!=list(collectors):
                raise ValueError("unexpected shared collector archive entries")
            for name, (machine, elf_machine) in collectors.items():
                member=tf.getmember(name)
                if not member.isfile() or member.mode!=0o700:
                    raise ValueError(f"invalid permissions for {name}")
                binary=tf.extractfile(member).read()
                if (elf_type(binary)!=3 or arch(binary)!=elf_machine or
                        interp(binary)!=b"/system/bin/linker64"):
                    raise ValueError(f"invalid Android collector for {machine}")
        tmp.replace(output)
    print("Collector archive, hash and both Android executables verified",flush=True)
    print(output,flush=True)
    print(sha(output),flush=True)

if __name__=="__main__":
    main()
