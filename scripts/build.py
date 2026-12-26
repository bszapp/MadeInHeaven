#!/usr/bin/env python3
"""Build the MadeInHeaven kernel module across supported GKI 2.0 KMIs."""
import argparse
import os
import pathlib
import re
import struct
import subprocess

SUPPORTED_TARGETS = (
    "android12-5.10",
    "android13-5.10",
    "android13-5.15",
    "android14-5.15",
    "android14-6.1",
    "android15-6.6",
    "android16-6.12",
)
UNSUPPORTED_TEST_TARGETS = (
    "android17-6.18-kg5",
    "android17-6.18-kg6",
)
ALL_KNOWN_TARGETS = SUPPORTED_TARGETS + UNSUPPORTED_TEST_TARGETS
KERN_DEPS = ("KallRecon", "Type_info", "HooKern", "KernCall")


def sections(path):
    """Return mapping of ELF section name to (header tuple, raw bytes)."""
    data = pathlib.Path(path).read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    offset, size, count, string_index = header[6], header[11], header[12], header[13]
    records = [struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size) for i in range(count)]
    strings = records[string_index]
    names = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for record in records:
        name = names[record[0]:].split(b"\0", 1)[0].decode()
        result[name] = (record, data[record[4]:record[4] + record[5]])
    return result


def target_from_release(release):
    """Map uname -r release string to a supported DDK KMI target."""
    if not release or not release.isascii():
        raise ValueError("invalid kernel release string")
    kv_match = re.match(r"^(\d+\.\d+)(?:\.\d+)?(?:\S*)?-(android\d+)(?:-|$)", release)
    if not kv_match:
        raise ValueError(f"unsupported kernel release format: {release}")
    kv, atv = kv_match.group(1), kv_match.group(2)
    target = f"{atv}-{kv}"
    if target == "android17-6.18":
        raise ValueError("android17-6.18 is unsupported (dual sp_el0/tpidrro_el0 KMI ABI break)")
    if release.endswith("-16k"):
        raise ValueError(f"16k page size kernel ({target}-16k) is not bundled")
    if target not in SUPPORTED_TARGETS:
        raise ValueError(f"unsupported kernel KMI: {target} (from {release})")
    return target


def major_minor_from_release(release):
    """Extract '<major>.<minor>' prefix from uname -r or vermagic."""
    m = re.match(r"^(\d+\.\d+)", release)
    if not m:
        raise ValueError(f"cannot parse kernel version: {release}")
    return m.group(1)


def module_path(target, kern_dir=None):
    """Return output .ko path for a DDK target."""
    if kern_dir is None:
        kern_dir = pathlib.Path(__file__).resolve().parent.parent / "kern"
    return pathlib.Path(kern_dir) / "out" / target / "madeinheaven.ko"


def ensure_deps(kern_dir):
    """Ensure KMSDK dependencies are fetched before building."""
    deps_dir = pathlib.Path(kern_dir) / "deps"
    if all((deps_dir / name).is_dir() for name in KERN_DEPS):
        return
    subprocess.run(["sh", str(pathlib.Path(kern_dir) / "scripts" / "fetch-deps.sh")],
                   cwd=kern_dir, check=True)


def build_target(target, kern_dir=None, kdir=None, registry=None, image=None):
    """Build madeinheaven.ko for one target via local KDIR or DDK container."""
    if kern_dir is None:
        kern_dir = pathlib.Path(__file__).resolve().parent.parent / "kern"
    kern_dir = pathlib.Path(kern_dir).resolve()
    if kdir is not None:
        kdir = str(pathlib.Path(kdir).resolve())
        subprocess.run(["make", "-C", str(kern_dir), "clean", f"VER={target}"],
                       check=False)
        subprocess.run(["make", "-C", str(kern_dir), f"KDIR={kdir}", f"VER={target}"],
                       check=True)
    else:
        ensure_deps(kern_dir)
        env = os.environ.copy()
        if registry:
            env["DDK_REGISTRY"] = registry
        if image:
            env["DDK_IMAGE"] = image
        subprocess.run(["sh", str(kern_dir / "scripts" / "build-ddkk.sh"), target],
                       cwd=kern_dir, env=env, check=True)
    ko = module_path(target, kern_dir)
    if not ko.is_file() or ko.stat().st_size == 0:
        raise RuntimeError(f"missing built kernel module: {ko}")
    return ko


def build_kernel(args):
    """Build one or all configured LKM targets."""
    source = pathlib.Path(__file__).resolve().parent.parent
    kern_dir = source / "kern"
    if args.kdir is not None:
        ver = args.ver or (args.targets[0] if args.targets and len(args.targets) == 1 else None)
        if not ver:
            raise SystemExit("--kdir requires --ver or a single --target")
        ko = build_target(ver, kern_dir=kern_dir, kdir=args.kdir)
        print(ko)
        return
    targets = list(dict.fromkeys(args.targets)) if args.targets else list(SUPPORTED_TARGETS)
    for target in targets:
        ko = module_path(target, kern_dir)
        if not args.force and ko.is_file() and ko.stat().st_size > 0:
            print(f"cached: {ko}")
            continue
        ko = build_target(target, kern_dir=kern_dir, registry=args.registry, image=args.image)
        print(ko)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    kernel = commands.add_parser("kernel", help="build kern/ LKM for supported GKI targets")
    kernel.add_argument("--target", dest="targets", action="append", choices=ALL_KNOWN_TARGETS,
                        help="target GKI KMI to build (default: all supported GKI targets)")
    kernel.add_argument("--all", action="store_true",
                        help="build all supported GKI targets")
    kernel.add_argument("--force", action="store_true",
                        help="rebuild even if kern/out/<target>/madeinheaven.ko exists")
    kernel.add_argument("--kdir", type=pathlib.Path,
                        help="build directly against a prepared kernel header tree")
    kernel.add_argument("--ver", choices=ALL_KNOWN_TARGETS,
                        help="target name when building with --kdir")
    kernel.add_argument("--registry", help="override DDK Docker image registry")
    kernel.add_argument("--image", help="override full DDK Docker image")
    build_kernel(parser.parse_args())


if __name__ == "__main__":
    main()
