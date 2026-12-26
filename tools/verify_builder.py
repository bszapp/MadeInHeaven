"""Verify an emitted builder without running it on the host or loading a module."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import struct
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build import SUPPORTED_TARGETS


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
        for name in ("bin/mih-python", "bin/loader-template"):
            data = tf.extractfile(name).read()
            assert arch(data) == 183
            assert interp(data) == b"/system/bin/linker64"
        for target in SUPPORTED_TARGETS:
            ko_name = f"kmi/{target}/madeinheaven.ko"
            assert ko_name in names, f"missing module {ko_name}"
            ko = tf.extractfile(ko_name).read()
            assert arch(ko) == 183
            assert elf_type(ko) == 1
        assert not any("/termux/" in n or "/elf_tests/" in n for n in names)
        assert all(n in names for n in (
            "builder/device_build.py", "scripts/build.py", "python/lib/libpython3.14.so"))
        if a.extract:
            tf.extractall(a.extract, filter="data")
        print(f"{len(names)} members; archive, KMI modules, and native executables verified")


if __name__ == "__main__":
    main()
