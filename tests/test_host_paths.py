import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "builder"), str(ROOT / "tools")]
from device_build import output_beside_builder
from host_support import clang_tools


class HostPaths(unittest.TestCase):
    def test_windows_ndk_executables(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "NDK with spaces"
            p = base / "toolchains/llvm/prebuilt/windows-x86_64/bin"
            p.mkdir(parents=True)
            (base / "source.properties").write_text("Pkg.Revision = 27.2.12479018")
            for n in ("clang.exe", "llvm-strip.exe"):
                (p / n).touch()
            cc, strip = clang_tools(base, platform="win32")
            self.assertEqual(cc, [p / "clang.exe", "--target=aarch64-linux-android26"])
            self.assertEqual(strip, p / "llvm-strip.exe")

    def test_phone_output_follows_script_not_cwd(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "Different directory" / "builder.sh"
            self.assertEqual(output_beside_builder(path), path.parent / "天堂制造.sh")


if __name__ == "__main__":
    unittest.main()
