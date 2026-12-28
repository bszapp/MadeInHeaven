"""Resolve build data from the current Android boot image or a matching vmlinux."""
import argparse
import ctypes
import io
import zlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import time
from contextlib import contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_progress import Counter, counted, enable_elf_messages, note

MiB = 1 << 20
PARTS = (Path("/dev/block/by-name"), Path("/dev/block/bootdevice/by-name"))
# Only this previously verified layout supports all three legacy vDSO gates.
FAMILY = re.compile(r"5\.10\.236-android12(?:[-+._][a-zA-Z0-9+._-]*)?\Z")
# Instruction pairs of the known upstream vDSO gateways, not search offsets.
PATTERNS = (
    ("NATIVE", 4, struct.pack("<II", 0xf27b053f, 0x54000300)),
    ("COMPAT_TIME", 2, struct.pack("<IH", 0x0f60f013, 0xd01d)),
    ("COMPAT_TIME64", 2, struct.pack("<IH", 0x0f60f010, 0xd024)),
)


@contextmanager
def progress(label):
    started = time.monotonic()
    print(f"[2/4] START {label}", flush=True)
    try:
        yield
    except Exception as error:
        print(f"[2/4] FAIL {label} ({time.monotonic()-started:.1f}s) {error}", flush=True)
        raise
    print(f"[2/4] OK {label} ({time.monotonic()-started:.1f}s)", flush=True)


def report_live_hooks(release, config, legacy, features):
    # Names are a diagnostic preflight. Only loading the module proves registration.
    core = ("update_vsyscall posix_get_realtime_timespec posix_get_monotonic_timespec "
            "posix_get_boottime_timespec posix_get_monotonic_raw posix_get_realtime_coarse "
            "posix_get_monotonic_coarse posix_get_tai_timespec __arm64_sys_gettimeofday "
            "do_futex do_nanosleep do_epoll_wait do_sys_poll do_select poll_select_finish "
            "evdev_pass_values timerfd_show timerfd_release do_timerfd_settime do_timerfd_gettime").split()
    core.append("futex_wait_queue_me" if release.startswith("5.") else "futex_wait_queue")
    if "#define CONFIG_COMPAT 1" in config:
        core.append("__arm64_compat_sys_gettimeofday")
    groups = {"clock": core}
    if features["DISPLAY"]:
        groups["display"] = ["__sys_recvfrom", "sync_file_ioctl"]
    if legacy:
        groups["legacy"] = ("unix_stream_sendmsg kallsyms_lookup_name aarch64_insn_patch_text "
                            "vdso_start vdso_end vdso32_start vdso32_end").split()
        groups["handoff"] = ("kallsyms_lookup_size_offset tk_core timekeeper_lock __per_cpu_offset "
                             "hrtimer_bases tick_cpu_sched tick_cpu_device tick_broadcast_device "
                             "alarm_bases tick_next_period last_jiffies_update timekeeping_update "
                             "hrtimer_nanosleep_restart").split()
        groups["ui"] = ["call_usermodehelper_setup", "call_usermodehelper_exec"]
        if features.get("MTK_WATCHDOG"):
            groups["mtk_wdt"] = ("old_wd_data watchdog_class watchdog_timer_expired "
                                 "watchdog_ping_work mtk_wdt_ops mtk_wdt_info").split()
        else:
            print("[hook] SKIP mtk_wdt (watchdog config, headers or helpers unavailable)", flush=True)
    print("[2/4] START live hook symbol lookup (names only, registration occurs at load)", flush=True)
    wanted = {name for group in groups.values() for name in group}
    aliases = {name + ".cfi_jt" for name in ("watchdog_timer_expired", "watchdog_ping_work",
                                            "hrtimer_nanosleep_restart")}
    found = set()
    try:
        with Path("/proc/kallsyms").open(encoding="ascii", errors="replace") as lines:
            for line in counted("已检查运行内核符号", lines, unit="行"):
                fields = line.split()
                if len(fields) >= 3 and (fields[2] in wanted or fields[2] in aliases):
                    found.add(fields[2])
    except OSError as error:
        print(f"[hook] SKIP live names: {error}", flush=True)
        return
    if not found:
        print("[hook] SKIP no visible symbols in /proc/kallsyms", flush=True)
        return
    for group, names in groups.items():
        print(f"[2/4] Checking {group} ({len(names)} symbols)", flush=True)
        for name in names:
            hit = name if name in found else name + ".cfi_jt"
            if hit in found:
                print(f"[hook] FOUND {group} {hit}", flush=True)
            else:
                print(f"[hook] MISSING {group} {name}", flush=True)
    print("[2/4] Live symbol lookup complete", flush=True)

def extract_boot_kernel(src, dst):
    with open(src, "rb") as handle:
        head = handle.read(4096)
        if len(head) < 44 or head[:8] != b"ANDROID!":
            raise ValueError("not an Android boot image")
        size = struct.unpack_from("<I", head, 8)[0]
        version = struct.unpack_from("<I", head, 40)[0]
        if version > 4:
            raise ValueError(f"unsupported boot header v{version}")
        page = 4096 if version >= 3 else struct.unpack_from("<I", head, 36)[0]
        if page not in (2048, 4096, 8192, 16384, 32768, 65536) or not 64 <= size <= 128 * MiB:
            raise ValueError("unexpected boot kernel size/alignment")
        handle.seek(page)
        total = size
        meter = Counter(f"读取 boot v{version} 内核镜像", total, unit="B")
        with open(dst, "wb") as out:
            while size:
                data = handle.read(min(size, MiB))
                if not data:
                    raise ValueError("truncated boot kernel")
                out.write(data)
                size -= len(data)
                meter.update(total - size, final=not size)


def decompress_gzip(data):
    decoder = zlib.decompressobj(31)
    meter = Counter("gzip 已解压内核", unit="B")
    with io.BytesIO() as raw:
        for start in range(0, len(data), MiB):
            raw.write(decoder.decompress(data[start:start + MiB], 128 * MiB + 1 - raw.tell()))
            if raw.tell() > 128 * MiB:
                break
            meter.update(raw.tell(), final=decoder.eof)
            if decoder.eof:
                return raw.getvalue()
    raise ValueError("truncated gzip kernel or decompressed size exceeds limit")


def decompress_lz4(tool, source, decoded):
    meter = Counter("LZ4 已解压内核", unit="B")
    command = [tool, "-d", "-f", str(source), str(decoded)]
    with subprocess.Popen(command) as proc:
        while True:
            try:
                status = proc.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                if decoded.is_file():
                    meter.update(decoded.stat().st_size)
    if status:
        raise subprocess.CalledProcessError(status, command)
    size = decoded.stat().st_size
    if size > 128 * MiB:
        raise ValueError("decompressed kernel exceeds size bound")
    meter.update(size, final=True)
    return decoded.read_bytes()


def pattern_offset(data, sequence, align, exec_ranges):
    found = []
    for start, stop in exec_ranges:
        match = data.find(sequence, start, stop)
        while match >= 0:
            if match % align == 0:
                found.append(match)
            match = data.find(sequence, match + 1, stop)
    if len(set(found)) != 1:
        raise ValueError(f"vDSO instruction pair matches {len(set(found))} sites, expected one")
    return found[0]

def executable_ranges(data, machine):
    if data[:4] != b"\x7fELF" or data[5] != 1 or struct.unpack_from("<H", data, 18)[0] != machine:
        raise ValueError("wrong vDSO architecture")
    if data[4] == 2:
        phoff, phsize, phnum = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
        fmt = "<IIQQQQQQ"
    elif data[4] == 1:
        phoff, phsize, phnum = struct.unpack_from("<I", data, 28)[0], *struct.unpack_from("<HH", data, 42)
        fmt = "<IIIIIIII"
    else:
        raise ValueError("wrong ELF class")
    if phsize != struct.calcsize(fmt) or not 1 <= phnum <= 32 or phoff + phsize * phnum > len(data):
        raise ValueError("invalid ELF program headers")
    result = []
    for i in range(phnum):
        p = struct.unpack_from(fmt, data, phoff + i * phsize)
        flags, off, size = (p[1], p[2], p[5]) if data[4] == 2 else (p[6], p[1], p[4])
        if p[0] == 1 and flags & 1:
            if off + size > len(data):
                raise ValueError("truncated vDSO executable range")
            result.append((off, off + size))
    return result

def get_segments(elf):
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
            yield int(seg["p_vaddr"]), int(seg["p_offset"]), int(seg["p_filesz"])

def va_read(handle, segments, address, size):
    if not 0 < size <= 128 * MiB:
        raise ValueError("bad virtual read size")
    for base, off, length in segments:
        if base <= address and address + size <= base + length:
            handle.seek(off + address - base)
            data = handle.read(size)
            if len(data) != size:
                raise ValueError("truncated ELF segment")
            return data
    raise ValueError("required data absent from ELF load segments")

def symbols_from_elf(elf):
    table = elf.get_section_by_name(".symtab")
    if table is None:
        raise ValueError("no kernel symbol table; vmlinux-to-elf or unstripped vmlinux required")
    strings = elf.get_section(table["sh_link"]).data()
    raw = table.data()
    symbols = {}
    entries = struct.Struct("<IBBHQQ")
    rows = counted("筛选 ELF 符号", entries.iter_unpack(raw), len(raw) // entries.size)
    for idx, info, other, section, address, size in rows:
        if not idx or not address or not section or not strings.startswith(
            (b"__ksymtab_", b"__start___", b"__stop___", b"vdso_", b"vdso32_", b"__start_BTF", b"__stop_BTF"), idx
        ):
            continue
        end = strings.find(b"\0", idx)
        if end < 0:
            raise ValueError("malformed ELF symbol string")
        name = strings[idx:end].decode("ascii")
        if name in symbols and symbols[name] != address:
            symbols[name] = None
        else:
            symbols[name] = address
    return {name: address for name, address in symbols.items() if address is not None}


def get_crc_map(symbols, handle, segments, relative=False):
    result = {}
    for group in ("", "_gpl"):
        table = symbols["__start___ksymtab" + group]
        end = symbols["__stop___ksymtab" + group]
        crc = symbols["__start___kcrctab" + group]
        cend = symbols["__stop___kcrctab" + group]
        if end <= table or (end - table) % 12 or (end - table) // 3 != cend - crc:
            raise ValueError("kernel export encoding is not the supported 12-byte PREL32/4-byte CRC layout")
        raw = va_read(handle, segments, crc, cend-crc)
        syms = va_read(handle, segments, table, end-table)
        named = {v: k.removeprefix("__ksymtab_") for k,v in symbols.items() if k.startswith("__ksymtab_")}
        rows = counted(f"校验 __ksymtab{group} 导出和 CRC", struct.iter_unpack("<I", raw), len(raw) // 4)
        for i, (value,) in enumerate(rows):
            if relative:
                displacement = struct.unpack_from("<i", raw, 4 * i)[0]
                address = crc + 4 * i + displacement
                value = struct.unpack("<I", va_read(handle, segments, address, 4))[0]
            entry_addr = table + 12 * i
            name = named.get(entry_addr)
            if name is None:
                # struct kernel_symbol.name_offset is relative to the field, not the entry.
                addr = entry_addr + 4 + struct.unpack_from("<i", syms, 12 * i + 4)[0]
                name = va_read(handle, segments, addr, 128).split(b"\0", 1)[0].decode("ascii")
            if not re.fullmatch(r"[A-Za-z0-9_.$]+", name):
                raise ValueError("malformed kernel export name")
            if name in result and result[name] != value:
                raise ValueError(f"conflicting CRC for {name}")
            result[name] = value
    if len(result) < 500 or "module_layout" not in result:
        raise ValueError("incomplete kernel export data")
    return result

def live_vdso_check(offset):
    """Check our process mapping only, never /dev/mem or arbitrary kernel memory."""
    for line in Path("/proc/self/maps").read_text().splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[-1] != "[vdso]" or not fields[1].startswith("r"):
            continue
        first, last = (int(x, 16) for x in fields[0].split("-"))
        length = last-first
        if not 64 <= length <= 16*MiB:
            raise ValueError("unexpected size for the running process vDSO")
        data = ctypes.string_at(first, length)
        ranges = executable_ranges(data, 183)
        current = pattern_offset(data, PATTERNS[0][2], PATTERNS[0][1], ranges)
        if current != offset:
            raise ValueError("the running native vDSO does not match this boot image")
        return current
    return None

def validate_release(image, release):
    with image.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        if mm.find(b"Linux version "+release.encode("ascii")+b" ") < 0:
            raise ValueError("boot/ELF kernel release does not match the selected target")

def kernel_btf(elf, symbols, handle, segments, live):
    section = elf.get_section_by_name(".BTF")
    if section is not None:
        return section.data()
    if "__start_BTF" in symbols and "__stop_BTF" in symbols:
        start = symbols["__start_BTF"]
        return va_read(handle, segments, start, symbols["__stop_BTF"] - start)
    if live:
        sysfs = Path("/sys/kernel/btf/vmlinux")
        if sysfs.is_file():
            return sysfs.read_bytes()
    return None


def optional_features(work, config, exports):
    allowed = set(exports)
    if "#define CONFIG_MODULE_SIG_PROTECT 1" in config:
        policy = work / "headers/include/generated/gki_module_unprotected.h"
        if not policy.is_file():
            return {"DISPLAY": False, "UMH": False}
        allowed.intersection_update(re.findall(r'"([A-Za-z0-9_.$]+)"', policy.read_text()))
    watchdog = ("#define CONFIG_WATCHDOG_CORE 1" in config and
                {"copy_from_kernel_nofault", "mutex_is_locked"} <= allowed and
                all((work / "headers/include/linux" / name).is_file()
                    for name in ("watchdog.h", "kthread.h")))
    return {"DISPLAY": "sock_from_file" in allowed, "UMH": "call_usermodehelper" in allowed,
            "MTK_WATCHDOG": watchdog}


def resolve(image, release, page_size, work, relative_crcs=False, *, require_vdso=True, config="", live=False):
    from elftools.elf.elffile import ELFFile
    with progress(f"verify kernel release {release}"):
        validate_release(image, release)
    with image.open("rb") as f:
        elf = ELFFile(f)
        if elf.elfclass != 64 or not elf.little_endian or elf["e_machine"] != "EM_AARCH64":
            raise ValueError("expected little-endian AArch64 vmlinux")
        with progress("read ELF symbol table and load segments"):
            symbols = symbols_from_elf(elf)
            segments = list(get_segments(elf))
        with progress("resolve kernel exports and version CRCs"):
            crcs = get_crc_map(symbols, f, segments, relative_crcs)
        print(f"[2/4] Resolved {len(crcs)} exports", flush=True)
        features = optional_features(work, config, crcs)
        legacy = FAMILY.fullmatch(release) and "#define CONFIG_COMPAT 1" in config
        if not require_vdso or not legacy:
            features.pop("MTK_WATCHDOG", None)
        if live and require_vdso:
            report_live_hooks(release, config, legacy, features)
        offsets = {}
        if require_vdso and legacy:
            def vdso(base):
                start, stop = symbols[base+"_start"], symbols[base+"_end"]
                return va_read(f, segments, start, stop-start)
            native, compat = vdso("vdso"), vdso("vdso32")
            if page_size not in (4096, 16384, 65536) or any(
                not 0 < len(blob) <= MiB or len(blob) % page_size for blob in (native, compat)
            ):
                raise ValueError("vDSO regions are not reasonably-sized, page-aligned blobs")
            ranges = [executable_ranges(native, 183), executable_ranges(compat, 40)]
            for i, (name, align, pair) in enumerate(PATTERNS):
                with progress(f"locate vDSO hook {name}"):
                    offsets[name] = pattern_offset(native if i==0 else compat, pair, align, ranges[0 if i==0 else 1])
                print(f"[hook] FOUND vDSO {name} offset=0x{offsets[name]:x}", flush=True)

        elif require_vdso:
            from clock_abi import layout_checks
            btf = kernel_btf(elf, symbols, f, segments, live)
            if btf is not None:
                with progress("validate BTF clock layouts"):
                    checks = layout_checks(btf)
            elif "#define CONFIG_DEBUG_INFO_BTF 1" in config:
                raise ValueError("kernel BTF missing from image and sysfs, supply matching --vmlinux")
            else:
                # Header-only vendor kernels still require the live timerfd validation.
                checks = "/* No BTF. Validate timerfd layout at startup. */\n"
            (work/"clock_abi.h").write_text(checks, encoding="ascii")

    (work/"target.symvers").write_text("".join(f"0x{c:08x}\t{n}\tvmlinux\tEXPORT_SYMBOL\t\n" for n,c in sorted(crcs.items())))
    gate = work/"vdso_gate_profile.h"
    flags = "".join(f"#define MIH_HAVE_{k} {int(v)}\n" for k, v in features.items())
    if offsets:
        backend = "legacy-vdso"
        gate.write_text(flags + "".join(f"#define MIH_GATE_{k}_OFFSET 0x{v:x}\n" for k,v in offsets.items()) +
            f"#define MIH_GATE_NATIVE_IMAGE_SIZE {len(native)}\n"
            f"#define MIH_GATE_COMPAT_IMAGE_SIZE {len(compat)}\n")
    elif require_vdso:
        backend = "clock-btf" if btf is not None else "clock-headers"
        gate.write_text(flags + '#define MIH_CLOCK_ABI "clock_abi.h"\n'
                        f'#define MIH_CLOCK_BACKEND "{backend}"\n', encoding="ascii")
    else:
        backend = "exports-only"
        gate.unlink(missing_ok=True)
    return {"release": release, "page_size": page_size, "backend": backend,
            "exports": len(crcs), "vdso_offsets": offsets, "optional": features}

def unpack_headers(archive, output):
    if not hasattr(tarfile,"data_filter"):
        raise ValueError("Python with tarfile.data_filter (Python 3.12+) required")
    with tarfile.open(archive, "r:*") as tar:
        tar.extractall(output, members=counted("已解包内核头文件归档", tar), filter="data")
    nested = output/"kernel-headers"
    if nested.is_dir() and not (output/"include").exists():
        for entry in nested.iterdir():
            entry.rename(output/entry.name)
        nested.rmdir()

def module_headers(module, release):
    """Read the linked header archive only. No module loading or memory access."""
    from elftools.elf.elffile import ELFFile
    if not 0 < module.stat().st_size <= 64 * MiB:
        raise ValueError("unexpected kheaders module size")
    with module.open("rb") as stream:
        from elftools.common.exceptions import ELFError
        try:
            elf = ELFFile(stream)
        except ELFError as exc:
            raise ValueError(f"kheaders ELF parse failed: {exc}") from exc
        if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_REL" or not elf.little_endian:
            raise ValueError("not an ARM64 kernel module")
        info = elf.get_section_by_name(".modinfo")
        table = elf.get_section_by_name(".symtab")
        if info is None or table is None:
            raise ValueError("kheaders metadata missing")
        fields = info.data().split(b"\0")
        wanted = b"vermagic=" + release.encode("ascii") + b" "
        if b"name=kheaders" not in fields or sum(f.startswith(wanted) for f in fields) != 1:
            raise ValueError("kheaders identity/vermagic does not match " + release)
        def boundary(name):
            syms = table.get_symbol_by_name(name) or []
            if len(syms) != 1 or not isinstance(syms[0]["st_shndx"], int):
                raise ValueError(f"{name}: expected 1 section symbol, found {len(syms)}")
            return syms[0]["st_shndx"], syms[0]["st_value"]
        section, start = boundary("kernel_headers_data")
        other, end = boundary("kernel_headers_data_end")
        if section != other or not 0 <= start < end <= elf.get_section(section)["sh_size"]:
            raise ValueError("inconsistent kheaders archive boundaries")
        data = elf.get_section(section).data()[start:end]
        if not data.startswith(b"\xfd7zXZ\x00"):
            raise ValueError("expected an XZ header archive")
        return data


def choose_headers(work, release, explicit=None, root=Path("/")):
    def from_module(module):
        embedded = work / "kheaders.tar.xz"
        embedded.write_bytes(module_headers(module, release))
        print(f"[headers] using matching archive in {module} (not loaded)", flush=True)
        return embedded
    if explicit is not None:
        return from_module(explicit) if explicit.suffix == ".ko" else explicit
    for name in ("kheaders.tar.xz", "kheaders.tar.gz", "kheaders.tar"):
        candidate = root / "sys/kernel" / name
        print(f"[headers] checking {candidate}", flush=True)
        if candidate.is_file() and os.access(candidate, os.R_OK):
            return candidate
    visited = set()
    for folder in ("system_dlkm/lib/modules", "system/lib/modules", "vendor_dlkm/lib/modules",
                   "vendor/lib/modules", "odm_dlkm/lib/modules", "lib/modules"):
        base = root / folder
        print(f"[headers] looking for kheaders.ko in {base}", flush=True)
        if not base.is_dir():
            continue
        for module in sorted(base.rglob("kheaders.ko")):
            if module.resolve() in visited:
                continue
            visited.add(module.resolve())
            try:
                return from_module(module)
            except (ValueError, OSError, struct.error) as error:
                print(f"[headers] rejected {module}: {error}", flush=True)
    raise ValueError("[headers] no matching sysfs headers or kheaders.ko; "
                     "use --headers <matching module or kernel-headers.tar.gz>")


def active_boot():
    suffix = subprocess.check_output(["/system/bin/getprop","ro.boot.slot_suffix"], text=True).strip()
    if not suffix:
        slot = subprocess.check_output(["/system/bin/getprop","ro.boot.slot"], text=True).strip()
        suffix = "_"+slot if slot in ("a","b") else ""
    if suffix not in ("","_a","_b"):
        raise ValueError("unrecognized Android boot slot")
    for folder in (*PARTS, *sorted(Path("/dev/block/platform").glob("*/by-name")),
                   *sorted(Path("/dev/block/platform").glob("*/*/by-name"))):
        path = folder / ("boot"+suffix)
        print("[boot] checking " + str(path), flush=True)
        if path.exists():
            return path
    raise ValueError("active boot partition not visible; use --boot /path/to/boot.img")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--headers", type=Path)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--boot", type=Path)
    g.add_argument("--vmlinux", type=Path)
    p.add_argument("--offline-release")
    p.add_argument("--page-size", type=int)
    p.add_argument("--metadata-only", action="store_true")
    p.add_argument("--exports-only", action="store_true", help="skip vDSO for a diagnostic module")
    a = p.parse_args()
    work = a.work
    work.mkdir(parents=True, exist_ok=True)
    release = a.offline_release or os.uname().release
    from profiles import target_from_release, profile
    target = target_from_release(release)
    if not a.offline_release and os.uname().machine != "aarch64":
        raise ValueError("run the Android build on ARM64 Android")
    page_size = a.page_size or os.sysconf("SC_PAGE_SIZE")
    headers = work/"headers"
    if not a.metadata_only:
        kheaders = choose_headers(work, release, a.headers)
        headers.mkdir(exist_ok=True)
        with progress(f"unpack {kheaders}"):
            unpack_headers(kheaders, headers)
        release_header = (headers/"include/generated/utsrelease.h").read_text()
        if f'UTS_RELEASE "{release}"' not in release_header:
            raise ValueError("kernel headers belong to a different kernel release")
    kh = headers/"include/generated/autoconf.h"
    config = kh.read_text() if kh.is_file() else ""
    if page_size not in (4096, 16384, 65536):
        raise ValueError(f"unsupported ARM64 kernel page size: {page_size}")
    if not a.metadata_only:
        if f"#define CONFIG_ARM64_{page_size // 1024}K_PAGES 1" not in config:
            raise ValueError("device page size and generated headers disagree")
        compiler = re.search(r"^#define CONFIG_CLANG_VERSION (\d+)$", config, re.MULTILINE)
        if compiler and int(compiler[1]) and int(compiler[1]) // 10000 != profile(target)["major"]:
            raise ValueError(f"{target} needs a different compiler for CONFIG_CLANG_VERSION={compiler[1]}")
    image = a.vmlinux
    if not image:
        boot = a.boot or active_boot()
        unpacked = work/"Image"
        with progress(f"read kernel from {boot}"):
            extract_boot_kernel(boot, unpacked)
        from vmlinux_to_elf.core.elf_symbolizer import ElfSymbolizer
        from vmlinux_to_elf.core.vmlinuz_decompressor import obtain_raw_kernel_from_file
        image = work/"vmlinux.elf"
        data = unpacked.read_bytes()
        if data[:2] == b"\x1f\x8b":
            note(f"解压 gzip 内核镜像，输入 {len(data)} B")
            data = decompress_gzip(data)
        elif data[:4] in (b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18") and os.environ.get("MIH_EMBEDDED_LZ4"):
            note(f"解压 LZ4 内核镜像，输入 {len(data)} B")
            data = decompress_lz4(os.environ["MIH_EMBEDDED_LZ4"], unpacked, work/"Image.raw")
        elif data[56:60] != b"ARM\x64":
            note(f"识别内核压缩格式，输入 {len(data)} B")
            data = obtain_raw_kernel_from_file(data)
        enable_elf_messages()
        with progress(f"重建 ELF，原始内核 {len(data)} B"):
            ElfSymbolizer(data, str(image), elf_machine=183, bit_size=64)
        note(f"已生成 {image.name}，大小 {image.stat().st_size} B")
    report = resolve(image, release, page_size, work,
                     "#define CONFIG_MODULE_REL_CRCS 1" in config, require_vdso=not a.exports_only,
                     config=config, live=not a.offline_release)
    report["kmi"] = target
    if not a.offline_release and report["vdso_offsets"]:
        with progress("compare live native vDSO offset with boot image"):
            report["live_native_vdso_offset"] = live_vdso_check(report["vdso_offsets"]["NATIVE"])
        if report["live_native_vdso_offset"] is None:
            print("[hook] SKIP no readable live vDSO", flush=True)
    (work/"target.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, ImportError, struct.error, tarfile.TarError) as e:
        sys.exit(f"cannot derive target build data: {e}")
