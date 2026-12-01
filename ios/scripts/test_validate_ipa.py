"""Regression tests for the IPA validator; Mach-O fixtures are not runnable apps."""

import plistlib
import struct
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile


SCRIPT = Path(__file__).with_name("validate-ipa.py")
APP = "Payload/GeminiAssist.app"
PLIST = {
    "CFBundleIdentifier": "io.github.vcore85.geminiassist",
    "CFBundleExecutable": "GeminiAssist",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": "1.0.0",
    "CFBundleVersion": "1",
    "CFBundleSupportedPlatforms": ["iPhoneOS"],
    "MinimumOSVersion": "17.0",
    "UIDeviceFamily": [1, 2],
}


def macho(*, platform=2, cpu=0x0100000C, minos=17 << 16, legacy=False):
    version = (struct.pack("<4I", 0x25, 16, minos, 18 << 16) if legacy else
               struct.pack("<6I", 0x32, 24, platform, minos, 18 << 16, 0))
    entry_offset = 32 + len(version) + 72 + 24
    entry = struct.pack("<2I2Q", 0x80000028, 24, entry_offset, 0)
    text = struct.pack("<2I16s4Q4I", 0x19, 72, b"__TEXT", 0x100000000,
                       0x4000, 0, entry_offset + 4, 5, 5, 0, 0)
    commands = text + version + entry
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, 3, len(commands), 0, 0)
    return header + commands + b"\x1f\x20\x03\xd5"


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ipa = self.root / "test.ipa"

    def make_ipa(self, *, plist=None, executable=None, extras=(), omit=()):
        if plist is None:
            plist = plistlib.dumps(PLIST)
        if executable is None:
            executable = macho()
        entries = [(f"{APP}/Info.plist", plist), (f"{APP}/GeminiAssist", executable)]
        with zipfile.ZipFile(self.ipa, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                if name not in omit:
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (0o100755 if name.endswith("/GeminiAssist") else 0o100644) << 16
                    archive.writestr(info, data)
            for name, data in extras:
                archive.writestr(name, data)

    def run_validator(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *(str(arg) for arg in args)],
                              capture_output=True, text=True, check=False)

    def assert_invalid(self, message):
        result = self.run_validator(self.ipa)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_accepts_arm64_iphoneos_app_and_binary_plist(self):
        self.make_ipa(plist=plistlib.dumps(PLIST, fmt=plistlib.FMT_BINARY),
                      extras=[("Payload/", b""), (f"{APP}/", b""),
                              (f"{APP}/PrivacyInfo.xcprivacy", b"fixture")])
        result = self.run_validator(self.ipa)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1.0.0", result.stdout)

    def test_app_mode_checks_executable_before_packaging(self):
        app = self.root / "GeminiAssist.app"
        app.mkdir()
        (app / "Info.plist").write_bytes(plistlib.dumps(PLIST))
        binary = app / "GeminiAssist"
        binary.write_bytes(macho())
        binary.chmod(0o755)
        result = self.run_validator("--app", app)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1.0.0")
        binary.unlink()
        target = self.root / "outside"
        target.write_bytes(macho())
        target.chmod(0o755)
        binary.symlink_to(target)
        result = self.run_validator("--app", app)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("regular file", result.stderr)

    def test_rejects_unsafe_zip_paths(self):
        for name in ("../escape", "/escape", f"{APP}/../escape", f"{APP}/./asset",
                     f"{APP}/x//escape", f"{APP}/x\\..\\escape", f"{APP}/C:escape",
                     f"{APP}/Info.plist.", f"{APP}/.. /escape", f"{APP}/NUL.txt"):
            with self.subTest(name=name):
                self.make_ipa(extras=[(name, b"fixture")])
                self.assert_invalid("unsafe ZIP path")

    def test_rejects_duplicate_and_case_collision(self):
        for filename in ("Info.plist", "info.plist"):
            with self.subTest(filename=filename), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                self.make_ipa(extras=[(f"{APP}/{filename}", b"duplicate")])
                self.assert_invalid("duplicate or aliased ZIP path")

    def test_rejects_aliases_in_implicit_parent_directories(self):
        self.make_ipa(extras=[(f"{APP}/Assets/a", b"a"), (f"{APP}/assets/b", b"b")])
        self.assert_invalid("duplicate or aliased ZIP path")

    def test_rejects_file_as_parent_directory(self):
        self.make_ipa(extras=[(f"{APP}/PrivacyInfo.xcprivacy/child", b"fixture"),
                              (f"{APP}/PrivacyInfo.xcprivacy", b"fixture")])
        self.assert_invalid("ZIP path is both a file and directory")

    def test_rejects_symlink(self):
        for creator in (3, 19):  # Unix and macOS both support Unix mode bits.
            with self.subTest(creator=creator):
                link = zipfile.ZipInfo(f"{APP}/link")
                link.create_system = creator
                link.external_attr = 0o120777 << 16
                self.make_ipa(extras=[(link, b"../../elsewhere")])
                self.assert_invalid("non-regular ZIP entry")

    def test_rejects_unexpected_archive_content(self):
        self.make_ipa(extras=[("Payload/Another.app/file", b"fixture")])
        self.assert_invalid("unexpected ZIP path")

    def test_rejects_source_tree_with_no_executable_and_source_as_executable(self):
        source = b"import SwiftUI\n@main struct GeminiAssistApp: App {}"
        self.make_ipa(omit=[f"{APP}/GeminiAssist"], extras=[(f"{APP}/GeminiAssist.swift", source)])
        self.assert_invalid("missing executable")
        self.make_ipa(executable=source)
        self.assert_invalid("not a thin 64-bit Mach-O")

    def test_rejects_arm64_simulator_even_with_iphoneos_plist(self):
        self.make_ipa(executable=macho(platform=7))
        self.assert_invalid("LC_BUILD_VERSION platform is not iOS (iphoneos)")

    def test_rejects_wrong_cpu_and_deployment_target(self):
        self.make_ipa(executable=macho(cpu=0x01000007))
        self.assert_invalid("not arm64")
        self.make_ipa(executable=macho(minos=16 << 16))
        self.assert_invalid("Mach-O deployment target")

    def test_rejects_missing_build_version_and_truncated_commands(self):
        self.make_ipa(executable=macho(legacy=True))
        self.assert_invalid("requires LC_BUILD_VERSION")
        self.make_ipa(executable=macho()[:64])
        self.assert_invalid("Mach-O load commands exceed executable size")

    def test_rejects_macho_header_and_version_without_entry_point(self):
        header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
        version = struct.pack("<6I", 0x32, 24, 2, 17 << 16, 18 << 16, 0)
        self.make_ipa(executable=header + version)
        self.assert_invalid("missing valid Mach-O entry point")

    def test_rejects_missing_and_invalid_plist(self):
        self.make_ipa(omit=[f"{APP}/Info.plist"])
        self.assert_invalid("missing Info.plist")
        self.make_ipa(plist=b"not a plist")
        self.assert_invalid("invalid Info.plist")
        for key, value in {"CFBundleIdentifier": "example.fake", "CFBundleExecutable": "../other",
                           "CFBundleShortVersionString": "1.0/../../escape", "UIDeviceFamily": [2],
                           "CFBundleSupportedPlatforms": ["iPhoneSimulator"],
                           "MinimumOSVersion": "16.0"}.items():
            with self.subTest(key=key):
                self.make_ipa(plist=plistlib.dumps(dict(PLIST, **{key: value})))
                self.assert_invalid(key)

    def test_rejects_non_zip_file(self):
        self.ipa.write_text("not a zip")
        self.assert_invalid("not a zip file")


if __name__ == "__main__":
    unittest.main()
