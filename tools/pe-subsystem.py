#!/usr/bin/env python3
"""Read the PE header subsystem field of a Windows executable.

Usage: pe-subsystem.py exe [exe ...]
Prints `name: subsystem=<n> (<label>)`.
"""
import struct
import sys

LABELS = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    16: "WINDOWS_BOOT_APPLICATION",
}


def subsystem(path: str) -> int:
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        raise ValueError("not an MZ image")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE image")
    # COFF file header is 20 bytes after the signature; the Optional Header
    # follows. Its Magic (0x10b PE32 / 0x20b PE32+) sits at +0, the Subsystem
    # field at +68 (PE32) / +88... no: Subsystem is at offset 68 in both PE32
    # and PE32+ optional headers (it is a u16 right after BaseOfData/other).
    opt = e_lfanew + 4 + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"unknown optional-header magic {magic:#x}")
    return struct.unpack_from("<H", data, opt + 68)[0]


def main() -> int:
    for path in sys.argv[1:]:
        sub = subsystem(path)
        print(f"{path}: subsystem={sub} ({LABELS.get(sub, '?')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
