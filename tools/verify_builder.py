"""Verify an emitted builder without running it on the host or loading a module."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import struct
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from profiles import profile


def open_capsule(path):
    with path.open("rb") as f:
        header = f.read(8192)
        pointer = int(re.search(rb"tail -c \+([0-9]+)", header).group(1))
        digest = re.search(rb'\[ "\$\{got%% \*\}" = "([a-f0-9]{64})"', header).group(1)
        f.seek(pointer - 1)
        assert hashlib.file_digest(f, "sha256").hexdigest().encode() == digest, "invalid capsule hash"
        f.seek(pointer - 1)
        return tarfile.open(fileobj=io.BytesIO(f.read()), mode="r:gz")


def elf_type(data):
    assert data[:6] == b"\x7fELF\x02\x01"
    return struct.unpack_from("<H", data, 16)[0]


def arch(data):
    assert data[:6] == b"\x7fELF\x02\x01"
    return struct.unpack_from("<H", data, 18)[0]


def interp(data):
    phoff = struct.unpack_from("<Q", data, 32)[0]
    sz, n = struct.unpack_from("<HH", data, 54)
    for i in range(n):
        p = struct.unpack_from("<IIQQQQQQ", data, phoff + sz * i)
        if p[0] == 3:
            return data[p[2]:p[2] + p[5]].rstrip(b"\0")
    return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("artifact", type=Path)
    p.add_argument("--extract", type=Path)
    a = p.parse_args()
    with open_capsule(a.artifact) as tf:
        names = tf.getnames()
        spec = json.load(tf.extractfile("profile.json"))
        target = spec["kmi"]
        if spec != profile(target) or a.artifact.name != f"{target}-builder.sh":
            raise ValueError("builder name and KMI profile disagree")
        for name in ("bin/mih-python", "bin/loader-template", "bin/qemu-x86_64", "bin/lz4"):
            data = tf.extractfile(name).read()
            assert arch(data) == 183 and tf.getmember(name).mode & 0o100
            assert interp(data) == (None if name.endswith("qemu-x86_64") else b"/system/bin/linker64")
        expected = {f"llvm/{name}.xz" for name in spec["files"]}
        assert {n for n in names if n.startswith("llvm/")} == expected | {"llvm/resource.tar.xz"}
        for name in expected:
            with lzma.LZMAFile(tf.extractfile(name)) as binary:
                assert arch(binary.read(128)) == 62
        with tarfile.open(fileobj=tf.extractfile("llvm/resource.tar.xz"), mode="r:xz") as headers:
            assert "stddef.h" in headers.getnames()
        assert not any(n.endswith(".ko") or "/termux/" in n or "/elf_tests/" in n for n in names)
        required = {
            "builder/device_build.py", "builder/runtime_prefix.sh", "builder/selfextract.py",
            "scripts/profiles.py", "scripts/device_kernel.py", "scripts/target_inputs.py",
            "scripts/clock_abi.py", "python/lib/libpython3.14.so", "python-vendor/elftools/elf/elffile.py",
            "python-vendor/vmlinux_to_elf/core/elf_symbolizer.py", "src/kernel/madeinheaven.c",
            "src/kernel/module.lds.S", "src/kernel/vdso_shadow.h", "src/kernel/clock_compat.h",
            "src/kernel/device_compat.h", "src/audio/audio_service_compat.h", "src/ui/ui_lifecycle.h",
        }
        for lib in ("ld-linux-x86-64.so.2", "libc.so.6", "libpthread.so.0", "librt.so.1",
                    "libdl.so.2", "libm.so.6", "libz.so.1", "libgcc_s.so.1"):
            required.add("x86-runtime/lib/x86_64-linux-gnu/" + lib)
        if missing := required.difference(names):
            raise ValueError(f"missing builder inputs: {sorted(missing)}")
        if a.extract:
            tf.extractall(a.extract, filter="data")
        print(f"{len(names)} members; {target} source, toolchain and executables verified")


if __name__ == "__main__":
    main()
