"""Generate deterministic, analysis-only AMD64 fixtures; no compiler or SDK required."""
import argparse
from pathlib import Path
from struct import pack_into

BASE = 0x140000000
CODE = bytes.fromhex("31 c0 c3 90")
PE = 0x80
OPT = PE + 24
DIR = OPT + 112
SECTIONS = OPT + 240


def section(buf, offset, name, size, rva, raw_size, file_offset, flags,
            reloc_offset=0, reloc_count=0):
    pack_into("<8sIIIIIIHHI", buf, offset, name, size, rva, raw_size, file_offset,
              reloc_offset, 0, reloc_count, 0, flags)


def pe_image():
    image = bytearray(0xA00)
    image[0:2] = b"MZ"
    pack_into("<I", image, 0x3C, PE)
    pack_into("<4sHHIIIHH", image, PE, b"PE\0\0", 0x8664, 3, 0, 0, 0, 240, 0x22)
    pack_into("<HBBIIIIIQII", image, OPT, 0x20B, 14, 0, 0x200, 0x600, 0,
              0x1000, 0x1000, BASE, 0x1000, 0x200)
    pack_into("<HHHHHHIIIIHH", image, OPT + 40, 6, 0, 0, 0, 6, 0, 0,
              0x4000, 0x200, 0, 3, 0x140)
    pack_into("<QQQQII", image, OPT + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    for index, rva, size in [(0, 0x2000, 0x100), (1, 0x2100, 40), (5, 0x3000, 20),
                             (9, 0x2200, 40), (12, 0x2160, 24)]:
        pack_into("<II", image, DIR + 8 * index, rva, size)
    section(image, SECTIONS, b".text", len(CODE), 0x1000, 0x200, 0x200, 0x60000020)
    section(image, SECTIONS + 40, b".data", 0x400, 0x2000, 0x400, 0x400, 0xC0000040)
    section(image, SECTIONS + 80, b".reloc", 20, 0x3000, 0x200, 0x800, 0x42000040)
    image[0x200:0x200 + len(CODE)] = CODE

    # Two exports: a direct entry point and a forwarder inside the directory.
    pack_into("<IIHHIIIIIII", image, 0x400, 0, 0, 0, 0, 0x2050, 1, 2, 2,
              0x2030, 0x2038, 0x2040)
    pack_into("<IIIIHH", image, 0x430, 0x1000, 0x2080, 0x2060, 0x2070, 0, 1)
    for offset, name in [(0x450, b"sample.exe"), (0x460, b"Entry"),
                         (0x470, b"Forward"), (0x480, b"KERNEL32.Sleep"),
                         (0x580, b"KERNEL32.dll"), (0x5A2, b"ExitProcess")]:
        image[offset:offset + len(name) + 1] = name + b"\0"

    # One descriptor plus a terminator. Both lookup and IAT hold name + ordinal.
    pack_into("<IIIII", image, 0x500, 0x2140, 0, 0, 0x2180, 0x2160)
    for offset in (0x540, 0x560):
        pack_into("<QQQ", image, offset, 0x21A0, (1 << 63) | 7, 0)
    pack_into("<H", image, 0x5A0, 13)

    # TLS pointers are absolute virtual addresses, unlike directory references.
    pack_into("<QQQQII", image, 0x600, BASE + 0x2270, BASE + 0x2274,
              BASE + 0x2260, BASE + 0x2240, 0, 0)
    pack_into("<QQ", image, 0x640, BASE + 0x1002, 0)
    pack_into("<I", image, 0x670, 42)
    # DIR64 fixups cover the five non-null pointers, followed by ABS padding.
    pack_into("<II6H", image, 0x800, 0x2000, 20, 0xA200, 0xA208, 0xA210,
              0xA218, 0xA240, 0)
    return bytes(image)


def coff_object():
    code = bytes.fromhex("48 8d 05 00 00 00 00 c3")
    reloc = 60 + len(code)
    symbols = reloc + 10
    strings = symbols + 2 * 18
    symbol = b"fixture_external\0"
    obj = bytearray(strings + 4 + len(symbol))
    pack_into("<HHIIIHH", obj, 0, 0x8664, 1, 0, symbols, 2, 0, 0)
    section(obj, 20, b".text", 0, 0, len(code), 60, 0x60500020, reloc, 1)
    obj[60:reloc] = code
    pack_into("<IIH", obj, reloc, 3, 1, 4)  # IMAGE_REL_AMD64_REL32
    pack_into("<8sIhHBB", obj, symbols, b"entry", 0, 1, 0x20, 2, 0)
    pack_into("<IIIhHBB", obj, symbols + 18, 0, 4, 0, 0, 0, 2, 0)
    pack_into("<I", obj, strings, len(symbol) + 4)
    obj[strings + 4:] = symbol
    return bytes(obj)


def generate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in [("sample.exe", pe_image()), ("sample.obj", coff_object()),
                       ("code.bin", CODE)]:
        (directory / name).write_bytes(data)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    generate(cli.parse_args().directory)
