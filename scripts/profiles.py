"""Android common kernel branches and their pinned AOSP compiler releases."""
import re

# build.config.common (android12) or build.config.constants (android13+).
TOOLCHAINS = {
    "android12-5.10": ("r416183b", 12),
    "android13-5.10": ("r450784e", 14),
    "android13-5.15": ("r450784e", 14),
    "android14-5.15": ("r487747c", 17),
    "android14-6.1": ("r487747c", 17),
    "android15-6.6": ("r510928", 18),
    "android16-6.12": ("r536225", 19),
}


def target_from_release(release):
    # Android version here is the kernel branch, independent of the installed OS.
    match = re.fullmatch(r"(\d+\.\d+)\.\d+(?:[-._+][\w.+-]*?)?-(android\d+)"
                         r"(?:[-._+][\w.+-]*)?", release, re.ASCII)
    if not match or len(release) > 64 or len(re.findall(r"-android\d+", release)) != 1:
        raise ValueError(f"invalid Android kernel release: {release}")
    target = f"{match[2]}-{match[1]}"
    if target not in TOOLCHAINS:
        raise ValueError(f"unsupported kernel branch: {target}")
    return target


def profile(target):
    revision, major = TOOLCHAINS[target]
    xml = {12: "libxml2.so.2.9.10", 14: "libxml2.so.2.9.13"}.get(major, "libxml2.so.2")
    cpp = "libc++.so.1" if major < 18 else "libc++.so"
    return {"kmi": target, "revision": revision, "major": major,
            "files": [f"clang-{major}", "lld", cpp, xml]}
