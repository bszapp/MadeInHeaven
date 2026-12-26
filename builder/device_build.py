"""Select and package the matching prebuilt KMI module on Android."""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tempfile
import zlib

from selfextract import write

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from build import SUPPORTED_TARGETS, major_minor_from_release, sections, target_from_release

TRAILER = struct.Struct("<8sIIII72s")
MAGIC = b"MIHKOv1\0"


def verify_module(module, release):
    """Verify ELF type, module name, and vermagic kernel family match."""
    data = Path(module).read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (1, 183):
        raise ValueError("kernel module is not an ARM64 relocatable ELF")
    fields = sections(module)[".modinfo"][1].split(b"\0")
    if b"name=madeinheaven" not in fields:
        raise ValueError("kernel module is not madeinheaven")
    mm = major_minor_from_release(release).encode("ascii")
    prefix = b"vermagic=" + mm + b"."
    if sum(f.startswith(prefix) for f in fields) != 1:
        raise ValueError(f"module vermagic does not match kernel {release}")
    return data


def make_installer(root, module, release, work, output):
    """Pack loader-template + compressed .ko + MIHKOv1 trailer into 天堂制造.sh."""
    if not release or not release.isascii() or len(release) > 64:
        raise ValueError("unsupported target release")
    raw = verify_module(module, release)
    runtime = Path(root) / "bin" / "loader-template"
    template = runtime.read_bytes()
    if template[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", template, 16) != (3, 183):
        raise ValueError("invalid Stage 3 Android loader template")
    blob = zlib.compress(raw, 9)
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--module", type=Path, help="override bundled KMI module with custom .ko")
    p.add_argument("--probe", action="store_true", help="detect KMI and verify bundled module only")
    args = p.parse_args()
    release = os.uname().release
    if os.geteuid() != 0 or os.uname().machine != "aarch64":
        p.error("run in ARM64 Android root shell")
    target, module = select_module(ROOT, release, args.module)
    verify_module(module, release)
    print(f"[2/3] Selected KMI {target} for kernel {release}", flush=True)
    if args.probe:
        print(module)
        return
    self_path = os.environ["MIH_BUILDER_PATH"]
    output = output_beside_builder(self_path)
    print("[3/3] Packing the target installer...", flush=True)
    with tempfile.TemporaryDirectory(prefix="stage3-") as t:
        digest = make_installer(ROOT, module, release, Path(t), output)
    print(f"{output}\nKernel: {release}\nKMI: {target}\nSHA-256: {digest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as e:
        sys.exit(f"Build failed; no new installer: {e}")
