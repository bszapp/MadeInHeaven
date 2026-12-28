"""Build and package a module from the running Android kernel inputs."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import shlex
import subprocess
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tempfile
import time
import zlib

from selfextract import write

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build_progress import Counter, counted, note
from device_kernel import sections
from profiles import profile, target_from_release

TRAILER = struct.Struct("<8sIIII72s")
MAGIC = b"MIHKOv1\0"


def verify_module(module, release, *, exact=False):
    """Verify ELF type, module name, and vermagic kernel family match."""
    data = Path(module).read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 183):
        raise ValueError("kernel module is not an ARM64 relocatable ELF")
    fields = sections(module)[".modinfo"][1].split(b"\0")
    if b"name=madeinheaven" not in fields:
        raise ValueError("kernel module is not madeinheaven")
    # The independent DDK inspection helper accepts a family. Device packaging
    # always requires the complete uname string, including the vendor suffix.
    version = release if exact else ".".join(release.split(".")[:2])
    prefix = b"vermagic=" + version.encode("ascii") + (b" " if exact else b".")
    if sum(f.startswith(prefix) for f in fields) != 1:
        raise ValueError(f"module vermagic does not match kernel {release}")
    return data


def make_installer(root, module, release, work, output):
    """Pack loader-template + compressed .ko + MIHKOv1 trailer into 天堂制造.sh."""
    if not release or not release.isascii() or len(release) > 64:
        raise ValueError("unsupported target release")
    raw = verify_module(module, release, exact=True)
    note(f"模块与 {release} 匹配，大小 {len(raw)} B", 4)
    runtime = Path(root) / "bin" / "loader-template"
    template = runtime.read_bytes()
    if template[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", template, 16) != (3, 183):
        raise ValueError("invalid Stage 3 Android loader template")
    blob = zlib.compress(raw, 9)
    note(f"模块压缩完成，{len(raw)} B → {len(blob)} B", 4)
    trailer = TRAILER.pack(MAGIC, len(blob), len(raw), zlib.crc32(raw), 0, release.encode("ascii"))
    payload = template + blob + trailer
    archive = Path(work) / "installer.tar.gz"
    with (archive.open("wb") as f,
          gzip.GzipFile(fileobj=f, filename="", mode="wb", mtime=0) as gz,
          tarfile.open(fileobj=gz, mode="w|") as tf):
        info = tarfile.TarInfo("loader")
        info.mode = 0o700
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    with tarfile.open(archive, "r:gz") as tf:
        check = tf.extractfile("loader").read()
    meta = TRAILER.unpack(check[-TRAILER.size:])
    if (meta[:5] != (MAGIC, len(blob), len(raw), zlib.crc32(raw), 0) or
        meta[5].split(b"\0", 1)[0] != release.encode() or
        zlib.decompress(check[-TRAILER.size - len(blob):-TRAILER.size]) != raw):
        raise ValueError("generated target artifact failed embedded payload verification")
    local = Path(work) / "天堂制造.sh"
    write(local, archive, (Path(root) / "builder" / "runtime_prefix.sh").read_text())
    with local.open("rb") as f:
        header = f.read(4096)
        offset = int(re.search(rb'tail -c \+([0-9]+)', header).group(1))
        f.seek(offset - 1)
        if hashlib.file_digest(f, "sha256").digest() != hashlib.file_digest(archive.open("rb"), "sha256").digest():
            raise ValueError("generated Android shell failed archive verification")
    publish_file(local, output, 0o700)
    note(f"安装包校验通过，已写入 {Path(output).stat().st_size} B", 4)
    with Path(output).open("rb") as saved:
        return hashlib.file_digest(saved, "sha256").hexdigest()


def publish_file(src_path, output, mode):
    """Atomically install output beside the capsule script."""
    output = Path(output).absolute()
    fd, temp = tempfile.mkstemp(prefix=".mih-build-", dir=output.parent)
    try:
        with os.fdopen(fd, "wb") as dest, Path(src_path).open("rb") as src:
            shutil.copyfileobj(src, dest, 1 << 20)
        # Shared Android storage may not support chmod. Use sh to run the result.
        try:
            os.chmod(temp, mode)
        except PermissionError:
            pass
        os.replace(temp, output)
    finally:
        Path(temp).unlink(missing_ok=True)


def select_module(root, release, custom_module=None):
    """Resolve prebuilt KMI module for running kernel release."""
    if custom_module is not None:
        ko = Path(custom_module).resolve()
        if not ko.is_file():
            raise FileNotFoundError(f"custom kernel module not found: {ko}")
        return "custom", ko
    target = target_from_release(release)
    ko = Path(root) / "kmi" / target / "madeinheaven.ko"
    if not ko.is_file():
        raise FileNotFoundError(f"bundled kernel module missing for {target}: {ko}")
    return target, ko


def output_beside_builder(script):
    """Return final installer path beside the invoked builder.sh."""
    return Path(script).absolute().parent / "天堂制造.sh"


def prepare_compiler(root,work,files):
    """Stream-expand only the pinned toolchain; the phone never fetches files."""
    source=root/"llvm"
    sizes=json.loads((root/"compiler_sizes.json").read_text(encoding="ascii"))
    target=work/"packed-compiler"
    target.mkdir()
    for index, name in enumerate(files, 1):
        meter = Counter(f"解压工具 {index}/{len(files)} {name}", sizes[name], unit="B", step=3)
        output=target/name
        with lzma.open(source/(name+".xz"),"rb") as src,output.open("wb") as out:
            while chunk := src.read(1 << 20):
                out.write(chunk)
                if out.tell() < sizes[name]:
                    meter.update(out.tell())
        output.chmod(0o700 if name in files[:2] else 0o644)
        meter.update(output.stat().st_size, final=True)
    (target/"ld.lld").symlink_to("lld")
    resource=target/"resource"
    resource.mkdir()
    with tarfile.open(source/"resource.tar.xz","r:xz") as tf:
        tf.extractall(resource, members=counted("已解包 Clang 头文件归档", tf, step=3), filter="data")
    return target


def compiler_wrappers(root,work,llvm,compiler):
    rt=root/"x86-runtime"
    path=":".join(map(str,(llvm,rt/"lib/x86_64-linux-gnu",rt/"usr/lib/x86_64-linux-gnu")))
    loader=rt/"lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
    out=[]
    for program in (compiler,"ld.lld"):
        p=work/program
        inner=[str(root/"bin"/"qemu-x86_64"),str(loader),"--library-path",path,str(llvm/program)]
        if program==compiler:
            inner+=["-fintegrated-cc1"]
        p.write_text("#!/system/bin/sh\nexec "+shlex.join(inner)+' "$@"\n')
        p.chmod(0o700)
        out.append(str(p))
    return out

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--probe", action="store_true", help="derive device inputs without compiling")
    p.add_argument("--headers", type=Path, help="matching kheaders archive or kheaders.ko")
    source = p.add_mutually_exclusive_group()
    source.add_argument("--boot", type=Path, help="matching boot image instead of the active slot")
    source.add_argument("--vmlinux", type=Path, help="matching unstripped kernel ELF")
    args = p.parse_args()
    if os.geteuid() != 0 or os.uname().machine != "aarch64":
        p.error("run in ARM64 Android root shell")
    release = os.uname().release
    target = target_from_release(release)
    spec = profile(target)
    if json.loads((ROOT / "profile.json").read_text()) != spec:
        p.error(f"kernel {release} requires {target}-builder.sh")
    output = output_beside_builder(os.environ["MIH_BUILDER_PATH"])
    print(f"[2/4] Reading {release} inputs for {target}", flush=True)
    os.environ["MIH_EMBEDDED_LZ4"] = str(ROOT / "bin/lz4")
    with tempfile.TemporaryDirectory(prefix="stage3-") as tmp:
        work = Path(tmp)
        collect = [sys.executable, ROOT / "scripts/target_inputs.py", "--work", work]
        for name in ("boot", "headers", "vmlinux"):
            value = getattr(args, name)
            if value:
                collect.extend(("--" + name, value.absolute()))
        started = time.monotonic()
        subprocess.run(collect, check=True)
        print(f"[2/4] Inputs ready ({time.monotonic()-started:.1f}s)", flush=True)
        if args.probe:
            return
        print(f"[3/4] Compiling with {spec['revision']}", flush=True)
        started = time.monotonic()
        llvm = prepare_compiler(ROOT, work, spec["files"])
        clang, lld = compiler_wrappers(ROOT, work, llvm, spec["files"][0])
        print("[3/4] Checking Clang version", flush=True)
        compiler = subprocess.check_output([clang, "--version"], text=True)
        if not re.search(rf"clang version {spec['major']}\.", compiler):
            raise ValueError("unexpected compiler version in capsule")
        subprocess.run([sys.executable, ROOT / "scripts/device_kernel.py", "kernel",
                        "--build", work, "--headers", work / "headers",
                        "--clang", clang, "--linker", lld, "--resource-dir", llvm / "resource",
                        "--symvers", work / "target.symvers",
                        "--gate-profile", work / "vdso_gate_profile.h"], check=True)
        print(f"[3/4] Module ready ({time.monotonic()-started:.1f}s)", flush=True)
        print("[4/4] Verifying module and packing installer...", flush=True)
        digest = make_installer(ROOT, work / "kernel/madeinheaven.ko", release, work, output)
        print("[4/4] Installer verified. Cleaning temporary work directory", flush=True)
    print(f"{output}\nKernel: {release}\nKMI: {target}\nSHA-256: {digest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError, lzma.LZMAError) as e:
        sys.exit(f"Build failed; no new installer: {e}")
