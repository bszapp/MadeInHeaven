from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "builder"), str(ROOT / "scripts")]
from build import SUPPORTED_TARGETS, module_path, target_from_release
from device_build import select_module, verify_module


def make_test_ko(modinfo_blob):
    shstrtab = b"\0.shstrtab\0.modinfo\0"
    off_shstr = 64
    off_modinfo = off_shstr + len(shstrtab)
    off_shdr = (off_modinfo + len(modinfo_blob) + 7) & ~7
    pad = b"\0" * (off_shdr - off_modinfo - len(modinfo_blob))
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\0" * 9,
        1, 183, 1, 0, 0, off_shdr, 0, 64, 56, 0, 64, 3, 1,
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0)
    sh_mod = struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, off_modinfo, len(modinfo_blob), 0, 0, 1, 0)
    return ehdr + shstrtab + modinfo_blob + pad + sh_null + sh_str + sh_mod


class KmiSelectionAndVerifyTests(unittest.TestCase):
    def test_release_to_target(self):
        cases = {
            "5.10.236-android12-9-g123456": "android12-5.10",
            "5.10.240-android13-0-gabcdef": "android13-5.10",
            "5.15.137-android13-8-g1111": "android13-5.15",
            "5.15.137-android14-4-g3dc5969ad169-ab10431652": "android14-5.15",
            "6.1.99-android14-11-g2222": "android14-6.1",
            "6.6.66-android15-5-g3333-4k": "android15-6.6",
            "6.12.38-android16-5-g8c67d4274c0a-ab14275539-4k": "android16-6.12",
        }
        for rel, expected in cases.items():
            self.assertEqual(target_from_release(rel), expected)

    def test_rejects_unsupported_or_16k_or_618(self):
        for rel in (
            "6.18.32-android17-5-g123",
            "6.18.65-android17-6-g456",
            "6.12.38-android16-5-g8c67d4274c0a-ab14275539-16k",
            "5.4.210-android11-2-g0000",
            "5.10.236-android120",
        ):
            with self.assertRaises(ValueError):
                target_from_release(rel)

    def test_select_and_verify_bundled_layout(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            for target in SUPPORTED_TARGETS:
                ko = root / "kmi" / target / "madeinheaven.ko"
                ko.parent.mkdir(parents=True)
                mm = target.split("-", 1)[1]
                blob = f"name=madeinheaven\0vermagic={mm}.252-dirty SMP preempt mod_unload modversions aarch64\0".encode()
                ko.write_bytes(make_test_ko(blob))
            target, selected = select_module(root, "6.1.99-android14-11-g2222")
            self.assertEqual(target, "android14-6.1")
            self.assertEqual(selected, root / "kmi" / "android14-6.1" / "madeinheaven.ko")
            verify_module(selected, "6.1.99-android14-11-g2222")
            with self.assertRaises(ValueError):
                verify_module(selected, "6.6.66-android15-5-g3333-4k")

    def test_module_path_layout(self):
        self.assertEqual(
            module_path("android16-6.12", Path("/tmp/kern")),
            Path("/tmp/kern/out/android16-6.12/madeinheaven.ko"),
        )


if __name__ == "__main__":
    unittest.main()
