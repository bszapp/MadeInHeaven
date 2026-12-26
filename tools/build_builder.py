"""Build the standalone root-shell capsule containing multi-KMI prebuilt LKMs."""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "builder"))
sys.path.insert(0, str(ROOT / "scripts"))
from build import SUPPORTED_TARGETS, build_target, module_path
from host_support import clang_tools, discover_tools
from host_userspace import build as build_userspace
from selfextract import write
from verify_builder import arch, interp, open_capsule

BUILDER_NAME = "builder.sh"
PYTHON_ASSET = "python-3.14.11-aarch64-linux-android.tar.gz"
ASSETS = json.loads((ROOT / "builder" / "assets.json").read_text())
MiB = 1 << 20


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def tree_sha(path):
    items = {}
    with tarfile.open(path, "r:*") as tf:
        for m in tf:
            if m.isfile():
                name = m.name.removeprefix("./")
                if name in items:
                    raise ValueError(f"duplicate resource header: {name}")
                items[name] = hashlib.file_digest(tf.extractfile(m), "sha256").hexdigest()
    h = hashlib.sha256()
    for name, value in sorted(items.items()):
        h.update((name + chr(0) + value + chr(10)).encode())
    return h.hexdigest()


def asset(cache, name, offline=False):
    url, digest, *kind = ASSETS[name]
    kind = kind[0] if kind else "file"
    digest_file = tree_sha if kind == "tar-tree" else sha
    file = cache / name
    if file.is_file():
        try:
            if digest_file(file) == digest:
                return file
        except (OSError, tarfile.TarError, ValueError):
            pass
    if offline:
        raise FileNotFoundError(f"required pinned asset missing from offline cache: {name}")
    print("Download " + name, flush=True)
    tmp = cache / (name + ".part")
    try:
        with urlopen(url, timeout=120) as source, tmp.open("wb") as dest:
            size = 0
            pending = b""
            while chunk := source.read(MiB):
                size += len(chunk)
                if size > 180 * MiB:
                    raise ValueError(f"download unexpectedly large: {name}")
                if kind == "gitiles-base64":
                    chunk = pending + b"".join(chunk.split())
                    cut = len(chunk) // 4 * 4
                    if cut:
                        dest.write(base64.b64decode(chunk[:cut], validate=True))
                    pending = chunk[cut:]
                else:
                    dest.write(chunk)
            if pending:
                raise ValueError(f"invalid Gitiles response: {name}")
        if digest_file(tmp) != digest:
            raise ValueError(f"SHA-256 mismatch: {name}")
        tmp.replace(file)
    finally:
        tmp.unlink(missing_ok=True)
    return file


def unpack(file, path):
    path.mkdir(parents=True, exist_ok=True)
    with tarfile.open(file, "r:*") as tf:
        tf.extractall(path, filter="data")


def run(*a, **kwargs):
    subprocess.run(tuple(map(str, a)), check=True, **kwargs)


def copy_file(src, dst, mode):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    dst.chmod(mode)


PY_DROP_EXT = ("_ssl.", "_hashlib.", "_sqlite3.", "_ctypes_test.")
PY_DROP = ("test", "tests", "ensurepip", "idlelib", "tkinter", "turtledemo", "pydoc_data",
           "sqlite3", "ssl.py", "config-3.14*", "__pycache__", "*.pyc", *PY_DROP_EXT)


def copy_python(src, dst):
    dst.mkdir(parents=True)
    seen = {}
    for entry in sorted((src / "lib").glob("libpython*.so*")):
        name = entry.name
        digest = sha(entry)
        if digest in seen:
            (dst / name).symlink_to(seen[digest])
        else:
            copy_file(entry, dst / name, 0o644)
            seen[digest] = name
    shutil.copytree(src / "lib" / "python3.14", dst / "python3.14",
                    ignore=shutil.ignore_patterns(*PY_DROP, "_ssl.*", "_hashlib.*",
                                                 "_sqlite3.*", "_ctypes_test.*"))
    dl = dst / "python3.14/lib-dynload"
    for module in ("_lzma", "_ctypes", "_sha2", "zlib"):
        if not list(dl.glob(module + ".*.so")):
            raise ValueError("required Android Python extension missing: " + module)


def normalize(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    if info.isdir():
        info.mode = 0o755
    else:
        info.mode = 0o700 if info.name.startswith("bin/") else 0o644
    return info


def ensure_kernel_modules(rebuild=False, skip_build=False, registry=None):
    """Collect prebuilt multi-KMI LKMs or invoke kern/ DDK build when needed."""
    kern_dir = ROOT / "kern"
    modules = {}
    missing = []
    for target in SUPPORTED_TARGETS:
        ko = module_path(target, kern_dir)
        modules[target] = ko
        if rebuild or not ko.is_file() or ko.stat().st_size == 0:
            missing.append(target)
    if missing:
        if skip_build:
            raise FileNotFoundError(
                "missing prebuilt LKM(s): " + ", ".join(missing))
        for target in missing:
            print(f"Building LKM for {target}...", flush=True)
            build_target(target, kern_dir=kern_dir, registry=registry)
    return modules


def main():
    if sys.version_info < (3, 12):
        raise SystemExit("Python 3.12 or newer required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--offline", action="store_true",
                   help="no host downloads; require pinned assets in cache")
    p.add_argument("--rebuild-lkm", action="store_true",
                   help="rebuild all kern/ LKM targets before packaging")
    p.add_argument("--skip-lkm-build", action="store_true",
                   help="require existing kern/out/<kmi>/madeinheaven.ko without building")
    p.add_argument("--ddk-registry",
                   help="override DDK Docker registry when building missing LKMs")
    a = p.parse_args()
    try:
        ndk, sdk, java_home = discover_tools()
    except ValueError as error:
        p.error(str(error))
    print(f"NDK: {ndk}\nSDK: {sdk}\nJDK: {java_home}", flush=True)
    cc, _ = clang_tools(ndk)
    modules = ensure_kernel_modules(rebuild=a.rebuild_lkm, skip_build=a.skip_lkm_build,
                                    registry=a.ddk_registry)
    build = ROOT / "build"
    cache = build / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    temporary = build / "tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    for name in ("TMP", "TEMP", "TMPDIR"):
        os.environ[name] = str(temporary)
    python_pkg = asset(cache, PYTHON_ASSET, a.offline)
    output = build / "outputs" / BUILDER_NAME
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="builder-", dir=temporary) as d:
        work = Path(d)
        stage = work / "stage"
        stage.mkdir()
        bin_dir = stage / "bin"
        bin_dir.mkdir()
        unpack(python_pkg, work / "python")
        pr = work / "python" / "prefix"
        copy_python(pr, stage / "python" / "lib")
        run(*cc, "-O2", "-fPIE", "-pie", "-I", pr / "include/python3.14", ROOT / "builder/py_main.c",
            "-L", pr / "lib", "-lpython3.14", r"-Wl,-rpath,$ORIGIN/../python/lib", "-o", bin_dir / "mih-python")
        userspace = build_userspace(ROOT, work, cc, sdk, java_home)
        header = work / "release_payload.h"
        run(sys.executable, ROOT / "builder/userspace_header.py", header, userspace)
        run(*cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
            "-I", work, "-I", ROOT / "builder", ROOT / "src/loader/release_loader.c", "-lz",
            "-o", bin_dir / "loader-template")
        for target, ko in modules.items():
            copy_file(ko, stage / "kmi" / target / "madeinheaven.ko", 0o644)
        copy_file(ROOT / "scripts/build.py", stage / "scripts/build.py", 0o644)
        for name in ("device_build.py", "runtime_prefix.sh", "selfextract.py"):
            copy_file(ROOT / "builder" / name, stage / "builder" / name, 0o644)
        for name in ("LICENSE", "THIRD-PARTY.md"):
            copy_file(ROOT / name, stage / name, 0o644)
        archive = work / "builder.tar.gz"
        with (archive.open("wb") as raw,
              gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=9) as gz):
            with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as tf:
                for entry in sorted(stage.iterdir()):
                    tf.add(entry, arcname=entry.name, filter=normalize)
        tmp = output.with_suffix(".sh.tmp")
        write(tmp, archive, (ROOT / "builder/device_prefix.sh").read_text())
        tmp.replace(output)
    print(str(output))
    print(sha(output))
    run(sys.executable, "-B", ROOT / "tools/verify_builder.py", output)
    with tempfile.TemporaryDirectory(prefix="catch-", dir=temporary) as d:
        work = Path(d)
        run(*cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
            ROOT / "src/diagnostics/catch.c", "-lz", "-o", work / "catch")
        archive = work / "catch.tar.gz"
        with (archive.open("wb") as raw,
              gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz):
            with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as tf:
                info = tf.gettarinfo(str(work / "catch"), arcname="catch")
                info = normalize(info)
                info.mode = 0o700
                with (work / "catch").open("rb") as binary:
                    tf.addfile(info, binary)
        collector = output.with_name("catch.sh")
        tmp = collector.with_suffix(".sh.tmp")
        write(tmp, archive, (ROOT / "builder/catch_prefix.sh").read_text())
        tmp.replace(collector)
        with open_capsule(collector) as tf:
            binary = tf.extractfile("catch").read()
            if arch(binary) != 183 or interp(binary) != b"/system/bin/linker64":
                raise ValueError("invalid Android ARM64 collector")
        print("Collector archive, hash and ARM64 executable verified", flush=True)
        print(str(collector), flush=True)
        print(sha(collector), flush=True)


if __name__ == "__main__":
    main()
