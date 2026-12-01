#!/usr/bin/env python3
"""Validate the unsigned device IPA (or its app before packaging), without extracting it."""

import argparse
from pathlib import Path
import plistlib
import re
import stat
import struct
import sys
import unicodedata
from xml.parsers.expat import ExpatError
import zipfile
import zlib


APP_NAME = "GeminiAssist"
APP_DIR = f"{APP_NAME}.app"
BUNDLE_ID = "io.github.vcore85.geminiassist"
PAYLOAD = ("Payload", APP_DIR)
MAX_PLIST_SIZE = 1024 * 1024
MAX_LOAD_COMMANDS_SIZE = 16 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE = 1024 * 1024 * 1024
WINDOWS_DEVICE = re.compile(r"CON|CONIN\$|CONOUT\$|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]")

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32
PLATFORM_IOS = 2
MIN_IOS_VERSION = 17 << 16


class InvalidIPA(ValueError):
    pass


def validate_plist(stream, size):
    if not 0 < size <= MAX_PLIST_SIZE:
        raise InvalidIPA("invalid Info.plist size")
    try:
        plist = plistlib.loads(stream.read(size))
    except (ValueError, TypeError, OverflowError, ExpatError, plistlib.InvalidFileException) as error:
        raise InvalidIPA("invalid Info.plist") from error
    if not isinstance(plist, dict):
        raise InvalidIPA("invalid Info.plist: expected a dictionary")

    for key, expected in {
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleExecutable": APP_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "MinimumOSVersion": "17.0",
    }.items():
        if plist.get(key) != expected:
            raise InvalidIPA(f"Info.plist {key} must be {expected!r}")

    families = plist.get("UIDeviceFamily")
    if (not isinstance(families, list) or not all(type(item) is int for item in families)
            or sorted(families) != [1, 2]):
        raise InvalidIPA("Info.plist UIDeviceFamily must include iPhone and iPad (1 and 2)")
    for key, pattern in (("CFBundleShortVersionString", r"[0-9]+(?:\.[0-9]+){2}"),
                         ("CFBundleVersion", r"[0-9]+(?:\.[0-9]+){0,2}")):
        value = plist.get(key)
        if not isinstance(value, str) or len(value) > 32 or not re.fullmatch(pattern, value):
            raise InvalidIPA(f"invalid Info.plist {key}")
    return plist["CFBundleShortVersionString"]


def validate_executable(stream, size):
    header = stream.read(32)
    if len(header) != 32 or struct.unpack_from("<I", header)[0] != MH_MAGIC_64:
        raise InvalidIPA("executable is not a thin 64-bit Mach-O")
    _, cpu, subtype, filetype, ncmds, sizeofcmds, _, _ = struct.unpack("<8I", header)
    if cpu != CPU_TYPE_ARM64 or subtype != 0:
        raise InvalidIPA("Mach-O is not arm64 (ARM64_ALL)")
    if filetype != MH_EXECUTE:
        raise InvalidIPA("Mach-O is not an executable (MH_EXECUTE)")
    if sizeofcmds > size - len(header):
        raise InvalidIPA("Mach-O load commands exceed executable size")
    if sizeofcmds > MAX_LOAD_COMMANDS_SIZE or not 0 < ncmds <= sizeofcmds // 8:
        raise InvalidIPA("invalid Mach-O load commands size/count")
    commands = stream.read(sizeofcmds)
    if len(commands) != sizeofcmds:
        raise InvalidIPA("truncated Mach-O load commands")

    cursor = 0
    build_version = None
    entry = None
    text_end = None
    legacy_version = False
    for _ in range(ncmds):
        if cursor + 8 > sizeofcmds:
            raise InvalidIPA("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<2I", commands, cursor)
        if cmdsize < 8 or cmdsize % 8 != 0 or cursor + cmdsize > sizeofcmds:
            raise InvalidIPA("invalid Mach-O load command size")
        if cmd == LC_BUILD_VERSION:
            if cmdsize < 24 or build_version is not None:
                raise InvalidIPA("invalid or duplicate Mach-O LC_BUILD_VERSION")
            platform, minos, _, ntools = struct.unpack_from("<4I", commands, cursor + 8)
            if cmdsize != 24 + 8 * ntools:
                raise InvalidIPA("invalid Mach-O LC_BUILD_VERSION tool count")
            build_version = (platform, minos)
        elif cmd in (0x24, 0x25, 0x2F, 0x30):  # Legacy LC_VERSION_MIN_* commands.
            legacy_version = True
        elif cmd == LC_MAIN:
            if cmdsize != 24 or entry is not None:
                raise InvalidIPA("invalid or duplicate Mach-O LC_MAIN")
            entry = struct.unpack_from("<Q", commands, cursor + 8)[0]
        elif cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise InvalidIPA("invalid Mach-O LC_SEGMENT_64")
            name, _, vmsize, fileoff, filesize, _, initprot, nsects, _ = struct.unpack_from(
                "<16s4Q4I", commands, cursor + 8)
            if cmdsize != 72 + 80 * nsects or fileoff + filesize > size or filesize > vmsize:
                raise InvalidIPA("invalid Mach-O segment size")
            if name.rstrip(b"\0") == b"__TEXT":
                if fileoff != 0 or not (initprot & 4) or text_end is not None:
                    raise InvalidIPA("invalid executable Mach-O __TEXT segment")
                text_end = filesize
        cursor += cmdsize

    if cursor != sizeofcmds:
        raise InvalidIPA("Mach-O load command sizes do not match header")
    if build_version is None or legacy_version:
        raise InvalidIPA("device executable requires LC_BUILD_VERSION without legacy platform commands")
    platform, minos = build_version
    if platform != PLATFORM_IOS:
        raise InvalidIPA("LC_BUILD_VERSION platform is not iOS (iphoneos)")
    if minos != MIN_IOS_VERSION:
        raise InvalidIPA("Mach-O deployment target must be iOS 17.0")
    if (entry is None or text_end is None or entry % 4 != 0
            or entry < len(header) + sizeofcmds or entry + 4 > text_end):
        raise InvalidIPA("missing valid Mach-O entry point in executable __TEXT")


def zip_paths(archive):
    entries = {}
    # Track implicit directories too; a case/Unicode alias can collide on extraction.
    prefixes = {}
    total_size = 0
    for info in archive.infolist():
        name = info.orig_filename
        is_dir = info.is_dir()
        parts = tuple((name[:-1] if is_dir else name).split("/"))
        if (name != info.filename or len(parts) > 64
                or any(ord(char) < 32 or char in '\\:<>|?*"' for char in name)
                or any(not part or part.endswith((".", " "))
                       or WINDOWS_DEVICE.fullmatch(part.split(".", 1)[0].rstrip(" ").upper())
                       for part in parts)):
            raise InvalidIPA(f"unsafe ZIP path: {name!r}")
        if not (parts[:2] == PAYLOAD or (parts == PAYLOAD[:1] and is_dir)):
            raise InvalidIPA(f"unexpected ZIP path: {name!r}")
        if (parts == PAYLOAD and not is_dir) or (is_dir and info.file_size != 0):
            raise InvalidIPA(f"invalid ZIP directory: {name!r}")

        mode = info.external_attr >> 16
        if (stat.S_IFMT(mode) not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG)
                or (not is_dir and info.external_attr & 0x10)):
            raise InvalidIPA(f"non-regular ZIP entry: {name!r}")
        if info.flag_bits & 1:
            raise InvalidIPA(f"encrypted ZIP entry: {name!r}")
        total_size += info.file_size
        if total_size > MAX_UNCOMPRESSED_SIZE:
            raise InvalidIPA("uncompressed IPA exceeds size limit")

        if parts in entries:
            raise InvalidIPA(f"duplicate or aliased ZIP path: {name!r}")
        folded = tuple(unicodedata.normalize("NFC", part.casefold()) for part in parts)
        for i in range(1, len(parts) + 1):
            spelling = parts[:i]
            directory = i < len(parts) or is_dir
            previous = prefixes.setdefault(folded[:i], (spelling, directory))
            if previous[0] != spelling:
                raise InvalidIPA(f"duplicate or aliased ZIP path: {name!r}")
            if previous[1] != directory:
                raise InvalidIPA(f"ZIP path is both a file and directory: {name!r}")
        entries[parts] = info
    return entries


def validate_ipa(path):
    with zipfile.ZipFile(path) as archive:
        entries = zip_paths(archive)
        plist = entries.get((*PAYLOAD, "Info.plist"))
        if plist is None or plist.is_dir():
            raise InvalidIPA("missing Info.plist in app bundle")
        with archive.open(plist) as stream:
            version = validate_plist(stream, plist.file_size)
        executable = entries.get((*PAYLOAD, APP_NAME))
        if executable is None or executable.is_dir():
            raise InvalidIPA("missing executable in app bundle")
        mode = executable.external_attr >> 16
        if executable.create_system in (3, 19) and mode and not mode & 0o111:
            raise InvalidIPA("app executable is missing ZIP execute permissions")
        with archive.open(executable) as stream:
            validate_executable(stream, executable.file_size)
        bad_entry = archive.testzip()
        if bad_entry is not None:
            raise InvalidIPA(f"invalid ZIP entry or checksum: {bad_entry!r}")
    return version


def validate_app(path):
    if path.name != APP_DIR or not stat.S_ISDIR(path.lstat().st_mode):
        raise InvalidIPA(f"expected a {APP_DIR} directory")
    plist = path / "Info.plist"
    executable = path / APP_NAME
    plist_stat = plist.lstat()
    executable_stat = executable.lstat()
    if not stat.S_ISREG(plist_stat.st_mode):
        raise InvalidIPA("Info.plist must be a regular file")
    if not stat.S_ISREG(executable_stat.st_mode) or not executable_stat.st_mode & 0o111:
        raise InvalidIPA("app executable must be a regular file with execute permissions")
    with plist.open("rb") as stream:
        version = validate_plist(stream, plist_stat.st_size)
    with executable.open("rb") as stream:
        validate_executable(stream, executable_stat.st_size)
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", action="store_true", help="validate a built app and print its version")
    parser.add_argument("path", type=Path, help="path to the IPA or .app product")
    args = parser.parse_args()
    try:
        if args.app:
            print(validate_app(args.path))
        else:
            version = validate_ipa(args.path)
            print(f"Valid IPA: {args.path} ({APP_NAME} {version}, arm64 iphoneos)")
    except (InvalidIPA, OSError, EOFError, zipfile.BadZipFile, UnicodeError, struct.error,
            NotImplementedError, RuntimeError, zlib.error) as error:
        print(f"Validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
