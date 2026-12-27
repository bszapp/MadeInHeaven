#!/usr/bin/env python3
"""Compile the clock module from the headers and exports of the target device."""
import argparse
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profiles import target_from_release


def sections(path):
    """Return ELF section headers and contents keyed by name."""
    data = Path(path).read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    if header[0][:6] != b"\x7fELF\x02\x01" or header[1:3] != (1, 183):
        raise ValueError(f"expected little-endian ARM64 relocatable ELF: {path}")
    offset, size, count, string_index = header[6], header[11], header[12], header[13]
    if size != 64 or not 0 < string_index < count or offset + count * size > len(data):
        raise ValueError(f"invalid ELF section table: {path}")
    records = [struct.unpack_from("<IIQQQQIIQQ", data, offset + i * size) for i in range(count)]
    strings = records[string_index]
    names = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for record in records:
        name = names[record[0]:].split(b"\0", 1)[0].decode()
        result[name] = (record, data[record[4]:record[4] + record[5]])
    return result


def run(command):
    output = Path(command[command.index("-o") + 1]).name
    label = f"{Path(command[0]).name} -> {output}"
    print(f"[3/4] START {label}", flush=True)
    started = time.monotonic()
    try:
        subprocess.run([str(value) for value in command], check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"[3/4] FAIL {label} ({time.monotonic()-started:.1f}s) {error}", flush=True)
        raise
    print(f"[3/4] OK {label} ({time.monotonic()-started:.1f}s)", flush=True)


def pac_option(version):
    return "CONFIG_ARM64_PTR_AUTH" if version == "5.10" else "CONFIG_ARM64_PTR_AUTH_KERNEL"


def target_config(headers):
    generated = headers / "include/generated"
    release = re.search(r'^#define\s+UTS_RELEASE\s+"([^"]+)"',
                        (generated / "utsrelease.h").read_text(), re.MULTILINE)
    if not release:
        raise ValueError("missing UTS_RELEASE in generated headers")
    target = target_from_release(release[1])
    version = target.split("-")[1]
    config = dict(re.findall(r"^#define (CONFIG_\w+) (\S+)",
                             (generated / "autoconf.h").read_text(), re.MULTILINE))
    required = ["CONFIG_ARM64", "CONFIG_MODULES", "CONFIG_MODULE_UNLOAD", "CONFIG_MODVERSIONS",
                "CONFIG_KRETPROBES"]
    if config.get("CONFIG_DYNAMIC_SCS") == "1":
        required += ["CONFIG_UNWIND_TABLES", "CONFIG_SHADOW_CALL_STACK"]
    if config.get("CONFIG_DYNAMIC_SCS") == "1" or config.get("CONFIG_ARM64_BTI_KERNEL") == "1":
        required.append(pac_option(version))
    missing = [key for key in required if config.get(key) != "1"]
    if missing:
        raise RuntimeError("required kernel config missing: " + ", ".join(missing))
    if config.get("CONFIG_MODULE_SIG_FORCE") == "1":
        raise RuntimeError("target requires a signed module and no signing key is available")
    print(f"Building for {release[1]} ({target})", flush=True)
    return version, config


def instrumentation_flags(version, config):
    """Follow the Android common Makefile for LTO and CFI of the module body."""
    flags = []
    if config.get("CONFIG_LTO_CLANG_THIN") == "1":
        flags += ["-flto=thin", "-fsplit-lto-unit"]
    elif config.get("CONFIG_LTO_CLANG_FULL") == "1":
        flags += ["-flto"]
    elif config.get("CONFIG_LTO_CLANG") == "1" or (
            version.startswith("5.") and config.get("CONFIG_CFI_CLANG") == "1"):
        raise RuntimeError("missing target Clang LTO mode")
    if flags:
        flags += ["-fvisibility=default"]
    if config.get("CONFIG_CFI_CLANG") != "1":
        return flags
    if version.startswith("6."):
        flags += ["-fsanitize=kcfi"]
        if config.get("CONFIG_CFI_ICALL_NORMALIZE_INTEGERS") == "1":
            flags += ["-fsanitize-cfi-icall-experimental-normalize-integers"]
        return flags

    flags += ["-fsanitize=cfi", "-fsanitize-cfi-cross-dso",
              "-fno-sanitize-cfi-canonical-jump-tables", "-fno-sanitize-blacklist"]
    if version == "5.15" or config.get("CONFIG_CFI_PERMISSIVE") == "1":
        flags += ["-fno-sanitize-trap=cfi"]
    elif config.get("CONFIG_UBSAN_TRAP") != "1":
        flags += ["-ftrap-function=__ubsan_handle_cfi_check_fail_abort"]
    if config.get("CONFIG_CFI_PERMISSIVE") == "1":
        flags += ["-fsanitize-recover=cfi"]
    return flags


def compiler_flags(args, source, headers, version, config):
    flags = ["--target=aarch64-linux-gnu", "-nostdinc", "-D__KERNEL__", "-DMODULE",
             "-include", headers / "include/linux/kconfig.h",
             "-include", headers / "include/linux/compiler_types.h",
             "-include", args.gate_profile.resolve(),
             '-DKBUILD_MODNAME="madeinheaven"', '-DKBUILD_MODFILE="madeinheaven"',
             '-DKBUILD_BASENAME="madeinheaven"', '-D__KBUILD_MODNAME=kmod_madeinheaven',
             "-O2", "-g", "-std=gnu89" if version == "5.10" else "-std=gnu11",
             "-fno-strict-aliasing", "-fno-common", "-fno-pic", "-fno-PIE", "-fshort-wchar",
             "-mno-outline-atomics", "-fno-delete-null-pointer-checks", "-fno-strict-overflow",
             "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls", "-mgeneral-regs-only",
             "-Wno-address-of-packed-member", "-Wno-gnu-variable-sized-type-not-at-end",
             "-Wno-unused-value", "-Wno-pointer-sign",
             "-Werror=implicit-function-declaration", "-Werror=return-type"]
    # With dynamic SCS, arm64 consumes unwind information and PAC instructions at load time.
    if config.get("CONFIG_SHADOW_CALL_STACK") == "1":
        flags += ["-ffixed-x18"]
        if config.get("CONFIG_DYNAMIC_SCS") != "1":
            flags += ["-fsanitize=shadow-call-stack"]
    if config.get("CONFIG_UNWIND_TABLES") == "1":
        flags += ["-fasynchronous-unwind-tables"]
    else:
        flags += ["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"]
    protection = "none"
    if config.get(pac_option(version)) == "1":
        protection = "pac-ret"
        if version in ("5.10", "5.15", "6.1") and config.get("CONFIG_UNWIND_PATCH_PAC_INTO_SCS") != "1":
            protection += "+leaf"
        if config.get("CONFIG_ARM64_BTI_KERNEL") == "1":
            protection += "+bti"
    flags += ["-mbranch-protection=" + protection]
    if config.get("CONFIG_STACKPROTECTOR_STRONG") == "1":
        flags += ["-fstack-protector-strong"]
    elif config.get("CONFIG_STACKPROTECTOR") == "1":
        flags += ["-fstack-protector"]
    else:
        flags += ["-fno-stack-protector"]
    if config.get("CONFIG_STACKPROTECTOR_PER_TASK") == "1":
        offsets = (headers / "include/generated/asm-offsets.h").read_text()
        canary = re.search(r"^#define\s+TSK_STACK_CANARY\s+(\d+)", offsets, re.MULTILINE)
        if not canary:
            raise RuntimeError("missing per-task stack canary offset in kernel headers")
        flags += ["-mstack-protector-guard=sysreg", "-mstack-protector-guard-reg=sp_el0",
                  "-mstack-protector-guard-offset=" + canary[1]]
    flags += ["-isystem", args.resource_dir]
    for directory in ("arch/arm64/include", "arch/arm64/include/generated", "include",
                      "arch/arm64/include/uapi", "arch/arm64/include/generated/uapi",
                      "include/uapi", "include/generated/uapi"):
        flags += ["-I", headers / directory]
    for directory in ("src/kernel", "src/ui", "src/audio"):
        flags += ["-I", source / directory]
    return flags + ["-I", args.build.resolve()]


def imports(objects):
    undefined = set()
    defined = set()
    for path in objects:
        sec = sections(path)
        strings = sec[".strtab"][1]
        for index, info, _, section, _, _ in struct.iter_unpack("<IBBHQQ", sec[".symtab"][1]):
            if not index:
                continue
            name = strings[index:].split(b"\0", 1)[0].decode()
            if section == 0:
                undefined.add(name)
            elif info >> 4 in (1, 2):
                defined.add(name)
    return undefined - defined


def versioned_imports(symbols, symvers, headers, config):
    exports = {}
    for line in symvers.read_text().splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2] != "vmlinux":
            continue
        crc, name = int(fields[0], 16), fields[1]
        if not 0 <= crc <= 0xffffffff or not re.fullmatch(r"[a-zA-Z0-9_.$]+", name):
            raise ValueError("invalid kernel export record: " + name)
        if name in exports and exports[name] != crc:
            raise RuntimeError("conflicting export CRCs: " + name)
        exports[name] = crc
    # modpost adds a CRC for module_layout even though it is not an ELF relocation.
    required = symbols | {"module_layout"}
    missing = sorted(required - exports.keys())
    if missing:
        raise RuntimeError("imports missing from target kernel: " + ", ".join(missing))
    if config.get("CONFIG_MODULE_SIG_PROTECT") == "1":
        policy = headers / "include/generated/gki_module_unprotected.h"
        if not policy.is_file():
            raise RuntimeError("missing GKI import policy: " + str(policy))
        allowed = set(re.findall(r'"([A-Za-z0-9_.$]+)"', policy.read_text()))
        denied = sorted(symbols - allowed)
        if denied:
            raise RuntimeError("GKI protected imports: " + ", ".join(denied))
    return {name: exports[name] for name in sorted(required)}


def version_source(versions, config):
    # 6.12 can request both layouts. Earlier kernels only know the fixed-size records.
    extended = config.get("CONFIG_EXTENDED_MODVERSIONS") == "1"
    basic = not extended or config.get("CONFIG_BASIC_MODVERSIONS") == "1"
    lines = ["#include <linux/module.h>"]
    if basic:
        lines += ['static const struct modversion_info versions[] __used __section("__versions") = {']
        for name, crc in versions.items():
            if len(name) >= 56:  # MODULE_NAME_LEN on arm64
                if extended:
                    continue
                raise ValueError("symbol exceeds basic modversion name length: " + name)
            lines += ['    { 0x%08x, "%s" },' % (crc, name)]
        lines += ["};"]
    if extended:
        lines += ['static const u32 crcs[] __used __section("__version_ext_crcs") = {']
        lines += ["    0x%08x," % crc for crc in versions.values()]
        lines += ['};', 'static const char names[] __used __section("__version_ext_names") =']
        lines += ['    "%s\\0"' % name for name in versions]
        lines += [";"]
    return "\n".join(lines) + "\n"


MODULE_DESCRIPTOR = '''#include <linux/module.h>
#define INCLUDE_VERMAGIC
#include <linux/build-salt.h>
#if __has_include(<linux/elfnote-lto.h>)
#include <linux/elfnote-lto.h>
BUILD_LTO_INFO;
#endif
#include <linux/vermagic.h>
BUILD_SALT;
MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);
MODULE_INFO(depends, "");
extern int init_module(void);
extern void cleanup_module(void);
__visible __used struct module __this_module
__section(".gnu.linkonce.this_module") = {
    .name = KBUILD_MODNAME,
    .init = init_module,
    .exit = cleanup_module,
    .arch = MODULE_ARCH_INIT,
};
'''


def build_kernel(args):
    source = Path(__file__).resolve().parent.parent
    output = args.build.resolve() / "kernel"
    output.mkdir(parents=True, exist_ok=True)
    module_output = output / "madeinheaven.ko"
    module_output.unlink(missing_ok=True)
    headers = args.headers.resolve()
    version, config = target_config(headers)
    flags = compiler_flags(args, source, headers, version, config)
    instrumentation = instrumentation_flags(version, config)
    body = output / "madeinheaven.o"
    unversioned = output / "madeinheaven.unversioned.o"
    run([args.clang, *flags, *instrumentation, "-c", source / "src/kernel/madeinheaven.c",
         "-o", body])
    run([args.linker, "-r", "--lto-O2", body, "-o", unversioned])
    # Kbuild omits CFI from the generated descriptor. Resolve its references too.
    module_source = output / "madeinheaven.mod.c"
    descriptor = output / "madeinheaven.mod.o"
    module_source.write_text(MODULE_DESCRIPTOR, encoding="ascii")
    run([args.clang, *flags, "-c", module_source, "-o", descriptor])
    print("[3/4] Checking module imports and kernel version CRCs", flush=True)
    symbols = imports([unversioned, descriptor])
    versions = versioned_imports(symbols, args.symvers, headers, config)
    version_file = output / "versions.c"
    version_file.write_text(version_source(versions, config), encoding="ascii")
    run([args.clang, *flags, "-c", version_file, "-o", output / "versions.o"])
    linker_script = output / "module.lds"
    run([args.clang, *flags, "-D__ASSEMBLY__", "-D__LINKER_SCRIPT__", "-E", "-P",
         "-x", "assembler-with-cpp", source / "src/kernel/module.lds.S", "-o", linker_script])
    candidate = output / "madeinheaven.linked.o"
    run([args.linker, "-r", "--build-id=sha1", "-T", linker_script,
         unversioned, descriptor, output / "versions.o", "-o", candidate])
    print("[3/4] Verifying final ARM64 module sections and imports", flush=True)
    sec = sections(candidate)
    if config.get("CONFIG_DYNAMIC_SCS") == "1" and not sec.get(".init.eh_frame", (None, b""))[1]:
        raise RuntimeError("dynamic SCS requires module .init.eh_frame")
    for name in (".note.Linux", ".note.gnu.build-id"):
        record = sec.get(name, (None, b""))[0]
        if record is None or record[1] != 7 or not record[2] & 2 or not record[5]:
            raise RuntimeError("missing allocated SHT_NOTE section: " + name)
    if imports([candidate]) != symbols:
        raise RuntimeError("module imports changed during final link")
    candidate.replace(module_output)
    # Stay below the Android shell log command's 1024-byte message limit.
    names = sorted(versions)
    for start in range(0, len(names), 8):
        group = names[start:start + 8]
        print(f"[3/4] Versioned imports {start+1}-{start+len(group)}/{len(names)}: "
              + ", ".join(group), flush=True)
    print(module_output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    kernel = commands.add_parser("kernel", help="build with the current kernel's collected inputs")
    for arg in ("build", "headers", "symvers", "resource-dir", "gate-profile"):
        kernel.add_argument("--" + arg, type=Path, required=True)
    for arg in ("clang", "linker"):
        kernel.add_argument("--" + arg, required=True)
    build_kernel(parser.parse_args())


if __name__ == "__main__":
    main()
