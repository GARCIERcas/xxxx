"""Black-box CLI tests. All binary inputs are built locally by fixtures.py."""
import argparse
import json
from pathlib import Path
import random
from struct import pack_into, unpack_from
import subprocess
import tempfile
import unittest

from fixtures import BASE, CODE, DIR, OPT, PE, SECTIONS, coff_object, generate, pe_image


def changed(data, offset, fmt, value):
    copy = bytearray(data)
    pack_into("<" + fmt, copy, offset, value)
    return bytes(copy)


class FixtureTests(unittest.TestCase):
    def test_pe_layout(self):
        image = pe_image()
        self.assertEqual(len(image), 0xA00)
        self.assertEqual(image[PE:PE + 4], b"PE\0\0")
        self.assertEqual(unpack_from("<H", image, OPT)[0], 0x20B)
        self.assertEqual(unpack_from("<Q", image, OPT + 24)[0], BASE)
        self.assertEqual(image[0x200:0x200 + len(CODE)], CODE)
        for i in range(3):
            size, start = unpack_from("<II", image, SECTIONS + i * 40 + 16)
            self.assertLessEqual(start + size, len(image))

    def test_coff_layout(self):
        obj = coff_object()
        machine, count, _, symbols, n, optional, _ = unpack_from("<HHIIIHH", obj)
        self.assertEqual((machine, count, n, optional), (0x8664, 1, 2, 0))
        strings = symbols + 18 * n
        self.assertEqual(strings + unpack_from("<I", obj, strings)[0], len(obj))
        self.assertEqual(unpack_from("<IIH", obj, 68), (3, 1, 4))

    def test_deterministic_generation(self):
        with tempfile.TemporaryDirectory() as output:
            path = Path(output)
            generate(path)
            generate(path)
            self.assertEqual((path / "sample.exe").read_bytes(), pe_image())
            self.assertEqual((path / "sample.obj").read_bytes(), coff_object())
            self.assertEqual((path / "code.bin").read_bytes(), CODE)


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="Project VI ")
        cls.addClassCleanup(temp.cleanup)
        cls.folder = Path(temp.name)
        generate(cls.folder)

    def invoke(self, *args, success=True):
        result = subprocess.run([self.executable, *args], cwd=self.folder,
                                capture_output=True, timeout=10)
        # Requiring a clean unused stream catches panics even if the C ABI catches
        # their unwind. Even a mutation with unspecified validity must not crash.
        self.assertIn(result.returncode, (0, 1, 2), (args, result.stderr[:300]))
        if success is not None:
            self.assertEqual(result.returncode == 0, success, (args, result.stderr[:300]))
        ok = result.returncode == 0
        self.assertEqual(result.stderr if ok else result.stdout, b"", args)
        report = json.loads((result.stdout if ok else result.stderr).decode("utf-8"))
        self.assertIsInstance(report, dict)
        if not ok:
            self.assertTrue(report["error"])
            self.assertNotIn("panic", str(report["error"]).lower())
        else:
            self.assertNotIn("error", report)
        return report

    def analyze_bytes(self, data, success=True):
        (self.folder / "case.bin").write_bytes(data)
        return self.invoke("analyze", "case.bin", success=success)

    def test_pe(self):
        report = self.invoke("analyze", "sample.exe")
        self.assertEqual(report["format"], "PE32+")
        self.assertEqual(report["image_base"], BASE)
        self.assertEqual(report["entry_point"], 0x1000)
        self.assertEqual([(s["name"], s["virtual_address"], s["raw_offset"], s["raw_size"])
                          for s in report["sections"]],
                         [(".text", 0x1000, 0x200, 0x200), (".data", 0x2000, 0x400, 0x400),
                          (".reloc", 0x3000, 0x800, 0x200)])
        self.assertEqual(len(report["imports"]), 1)
        imports = report["imports"][0]
        self.assertEqual(imports["dll"], "KERNEL32.dll")
        self.assertEqual(imports["symbols"], [{"name": "ExitProcess", "hint": 13}, {"ordinal": 7}])
        self.assertEqual([(e["ordinal"], e["name"], e["rva"], e["forwarder"])
                          for e in report["exports"]],
                         [(1, "Entry", 0x1000, None), (2, "Forward", 0x2080, "KERNEL32.Sleep")])
        self.assertEqual([(r["type"], r["rva"]) for r in report["relocations"]],
                         [(10, rva) for rva in (0x2200, 0x2208, 0x2210, 0x2218, 0x2240)])
        self.assertEqual(report["tls"]["callbacks"], [BASE + 0x1002])
        self.assertEqual(report["tls"]["start_va"], BASE + 0x2270)
        self.assertEqual(report["tls"]["end_va"], BASE + 0x2274)

    def test_optional_tables(self):
        fallback = self.analyze_bytes(changed(pe_image(), 0x500, "I", 0))
        self.assertEqual(fallback["imports"][0]["symbols"][0]["name"], "ExitProcess")
        report = self.analyze_bytes(changed(pe_image(), OPT + 108, "I", 0))
        for key in ("imports", "exports", "relocations"):
            self.assertEqual(report[key], [])
        self.assertIsNone(report["tls"])

    def test_aliases_and_long_names(self):
        # Both sorted names point at slot zero; the forwarder is ordinal-only.
        pe = self.analyze_bytes(changed(pe_image(), 0x442, "H", 0))
        self.assertEqual(pe["exports"][0]["names"], ["Entry", "Forward"])
        self.assertIsNone(pe["exports"][1]["name"])
        # A COFF section name can be a decimal offset into the string table.
        obj = self.analyze_bytes(changed(coff_object(), 20, "8s", b"/4"))
        self.assertEqual(obj["sections"][0]["name"], "fixture_external")

    def test_unicode_path(self):
        name = "пример 01.obj"
        (self.folder / name).write_bytes(coff_object())
        self.assertEqual(self.invoke("analyze", name)["format"], "COFF")

    def test_coff(self):
        report = self.invoke("analyze", "sample.obj")
        self.assertEqual(report["format"], "COFF")
        self.assertEqual([s["name"] for s in report["sections"]], [".text"])
        self.assertEqual(report["imports"], [])
        self.assertEqual(report["exports"], [])
        self.assertIsNone(report["tls"])
        self.assertEqual(len(report["relocations"]), 1)
        reloc = report["relocations"][0]
        self.assertEqual((reloc["offset"], reloc["symbol_index"], reloc["type"]), (3, 1, 4))
        self.assertEqual(reloc["symbol"], "fixture_external")

    def test_disassembly(self):
        commands = self.invoke("disasm", "code.bin", "0x140001000")["instructions"]
        self.assertEqual([c["address"] for c in commands], [BASE + i for i in (0x1000, 0x1002, 0x1003)])
        self.assertEqual([c["size"] for c in commands], [2, 1, 1])
        self.assertEqual([c["text"].split()[0] for c in commands], ["xor", "ret", "nop"])
        self.assertTrue(all(c["valid"] for c in commands))
        self.assertEqual(b"".join(bytes.fromhex(c["bytes"]) for c in commands), CODE)
        (self.folder / "tail.bin").write_bytes(b"\x0f")
        tail = self.invoke("disasm", "tail.bin")["instructions"]
        self.assertEqual(len(tail), 1)
        self.assertFalse(tail[0]["valid"])
        self.assertEqual(tail[0]["size"], 1)

    def test_cli_errors(self):
        (self.folder / "large.bin").write_bytes(bytes(65537))
        for args in [(), ("analyze",), ("analyze", "absent.bin"), ("bad", "sample.exe"),
                     ("disasm", "code.bin", "0xZZ"), ("disasm", "code.bin", "ffffffffffffffff"),
                     ("disasm", "large.bin")]:
            with self.subTest(args=args):
                self.invoke(*args, success=False)

    def test_truncation(self):
        for data, offsets in [(pe_image(), [0, 1, 63, PE + 3, OPT, SECTIONS + 39, 0x7FF, 0x9FF]),
                              (coff_object(), [1, 19, 59, 67, 77, 113, len(coff_object()) - 1])]:
            for n in offsets:
                with self.subTest(original=len(data), cut=n):
                    self.analyze_bytes(data[:n], success=False)

    def test_pe_bad_ranges(self):
        for label, offset, fmt, value in [
            ("PE offset", 0x3C, "I", 0xFFFFFFFF),
            ("PE signature", PE, "I", 0),
            ("PE32 not PE32+", OPT, "H", 0x10B),
            ("directory count", OPT + 108, "I", 17),
            ("raw data", SECTIONS + 20, "I", 0xFFFFFFFE),
            ("overlapping raw sections", SECTIONS + 60, "I", 0x200),
            ("overlapping virtual sections", SECTIONS + 52, "I", 0x1000),
            ("import name", 0x50C, "I", 0x5000),
            ("lookup ordinal", 0x548, "Q", (1 << 63) | 0x10000),
            ("descriptor terminator", DIR + 12, "I", 20),
            ("export ordinal", 0x440, "H", 2),
            ("export count", 0x414, "I", 0xFFFFFFFF),
            ("relocation block", 0x804, "I", 0),
            ("relocation page", 0x800, "I", 0xFFFFFF00),
            ("TLS directory", DIR + 9 * 8 + 4, "I", 39),
            ("TLS callbacks VA", 0x618, "Q", BASE - 1),
            ("TLS callback target", 0x640, "Q", BASE + 0x4000),
        ]:
            with self.subTest(label=label):
                self.analyze_bytes(changed(pe_image(), offset, fmt, value), success=False)

    def test_coff_bad_ranges(self):
        for label, offset, fmt, value in [
            ("symbol table", 8, "I", 0xFFFFFFF0),
            ("section data", 40, "I", 0xFFFFFFF0),
            ("relocations", 44, "I", 0xFFFFFFF0),
            ("symbol index", 72, "I", 2),
            ("relocation to auxiliary symbol", 95, "B", 1),
            ("truncated auxiliary symbol list", 113, "B", 1),
            ("long symbol name offset", 100, "I", 0xFFFFFFFF),
            ("long section name offset", 20, "8s", b"/12345"),
            ("string table", 114, "I", 0xFFFFFFFF),
        ]:
            with self.subTest(label=label):
                self.analyze_bytes(changed(coff_object(), offset, fmt, value), success=False)

    def test_missing_terminators(self):
        # The next section starts with a zero byte, but a table cannot read it.
        for pointer, fmt, target, tail in [
            (0x50C, "I", 0x23FF, b"x"),
            (0x500, "I", 0x23F8, ((1 << 63) | 7).to_bytes(8, "little")),
            (0x618, "Q", BASE + 0x23F8, (BASE + 0x1002).to_bytes(8, "little")),
        ]:
            with self.subTest(field=pointer):
                data = bytearray(changed(pe_image(), pointer, fmt, target))
                data[0x800 - len(tail):0x800] = tail
                self.analyze_bytes(data, success=False)

    def test_seeded_mutations(self):
        rng = random.Random(0x5649)
        for data in (pe_image(), coff_object()):
            for i in range(16):
                case = bytearray(data)
                at = rng.randrange(len(case))
                case[at] ^= 1 << rng.randrange(8)
                with self.subTest(original=len(data), mutation=i, offset=at):
                    self.analyze_bytes(case, success=None)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("executable", type=Path, nargs="?")
    cli.add_argument("--self-test", action="store_true", help="check the fixture generator alone")
    options = cli.parse_args()
    if options.self_test:
        suite = FixtureTests
    elif options.executable:
        CliTests.executable = str(options.executable.resolve(strict=True))
        suite = CliTests
    else:
        cli.error("specify the ProjectVI executable or --self-test")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(suite))
    raise SystemExit(0 if result.wasSuccessful() else 1)
