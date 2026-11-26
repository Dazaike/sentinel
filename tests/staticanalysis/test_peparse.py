"""In-process tests of the bounded PE parser on synthetic fixtures and malformed variants."""
import random
import struct
import time
import unittest
import unittest.mock

from sentinel.staticanalysis import peparse
from sentinel.staticanalysis.peparse import PEError, analyze, entropy, extract_strings, parse_pe, sanitize
from tests.staticanalysis import pegen

MANIFEST = '<assembly><trustInfo><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/>' \
           '</requestedPrivileges></trustInfo></assembly>'


def err_code(data, **limits):
    with unittest.TestCase().assertRaises(PEError) as cm:
        parse_pe(data, limits or None)
    return cm.exception.code


class WellFormedTests(unittest.TestCase):
    def test_pe32_exe(self):
        data = pegen.build_pe(imports={"KERNEL32.dll": ["ExitProcess", "GetProcAddress"], "WS2_32.dll": [23]},
                              delay_imports={"SHELL32.dll": ["ShellExecuteW"]}, strings=["fixture string one"],
                              manifest=MANIFEST, version={"CompanyName": "Fixture Co", "FileVersion": "1.2.3.4"},
                              timestamp=0x60000000, subsystem=3)
        pe, imports = parse_pe(data)
        self.assertEqual((pe["pe_type"], pe["machine"], pe["arch"]), ("PE32", "I386", "x86"))
        self.assertEqual(pe["subsystem"], "windows_cui")
        self.assertFalse(pe["is_dll"])
        self.assertEqual(pe["timestamp"], "2021-01-14T08:25:36Z")
        self.assertEqual(pe["image_base"], "0x00400000")
        self.assertEqual((pe["entry_point"], pe["entry_section"]), (0x1000, ".text"))
        self.assertEqual([s["name"] for s in pe["sections"]], [".text", ".rdata", ".rsrc"])
        text = pe["sections"][0]
        self.assertIn("execute", text["characteristics"])
        self.assertIn("code", text["characteristics"])
        self.assertTrue(0 <= text["entropy"] <= 8)
        self.assertEqual(imports, [["KERNEL32.dll", "ExitProcess", None, False], ["KERNEL32.dll", "GetProcAddress", None, False],
                                   ["WS2_32.dll", None, 23, False], ["SHELL32.dll", "ShellExecuteW", None, True]])
        self.assertEqual((pe["import_count"], pe["import_dll_count"]), (4, 3))
        res = pe["resources"]
        self.assertEqual((res["count"], res["types"]), (2, ["manifest", "version"]))
        self.assertEqual(res["version_info"], {"CompanyName": "Fixture Co", "FileVersion": "1.2.3.4"})
        self.assertEqual(res["manifest"], {"execution_level": "asInvoker", "ui_access": False, "auto_elevate": False})
        self.assertEqual(pe["overlay_size"], 0)
        self.assertEqual(pe["anomalies"], [])
        self.assertIn("nx_compat", pe["dll_characteristics"])

    def test_pe32plus_dll_exports_overlay_certificate(self):
        data = pegen.build_pe(pe64=True, dll=True, exports=["Zeta", "Alpha"], overlay=b"\xab" * 300, certificate=b"\x30" * 128)
        pe, _ = parse_pe(data)
        self.assertEqual((pe["pe_type"], pe["machine"], pe["arch"]), ("PE32+", "AMD64", "x64"))
        self.assertTrue(pe["is_dll"])
        self.assertIn("dll", pe["characteristics"])
        self.assertEqual(pe["image_base"], "0x0000000180000000")
        self.assertEqual(pe["export_name"], "fixture.dll")
        self.assertEqual([(e["name"], e["ordinal"]) for e in pe["exports"]], [("Alpha", 1), ("Zeta", 2)])
        self.assertEqual(pe["export_count"], 2)
        self.assertEqual(pe["overlay"]["certificate_bytes"], 128)
        self.assertEqual(pe["overlay_size"], pe["overlay"]["size"] - 128)
        self.assertGreaterEqual(pe["overlay_size"], 300)
        self.assertTrue(pe["certificate"]["in_file"])
        self.assertIsNotNone(pe["overlay"]["entropy"])

    def test_machine_and_subsystem_unknown_values_are_labelled(self):
        pe, _ = parse_pe(pegen.build_pe(machine=0x1234, subsystem=99))
        self.assertEqual((pe["machine"], pe["arch"], pe["subsystem"]), ("0x1234", "unknown", "unknown_99"))

    def test_zero_timestamp_is_null(self):
        pe, _ = parse_pe(pegen.build_pe(timestamp=0))
        self.assertIsNone(pe["timestamp"])

    def test_packer_like_layout_is_described_not_judged(self):
        blob = random.Random(7).randbytes(8192)
        data = pegen.build_pe(extra_sections=[("UPX0", b"", pegen.RWX, 0x10000), ("UPX1", blob, pegen.RWX)])
        pe, _ = parse_pe(data)
        upx1 = next(s for s in pe["sections"] if s["name"] == "UPX1")
        self.assertGreater(upx1["entropy"], 7.5)
        self.assertEqual(next(s for s in pe["sections"] if s["name"] == "UPX0")["raw_size"], 0)


class MalformedTests(unittest.TestCase):
    def setUp(self):
        self.good = pegen.build_pe(imports={"KERNEL32.dll": ["ExitProcess"]}, exports=["A"], manifest=MANIFEST)

    def test_header_errors_are_typed(self):
        g = self.good
        self.assertEqual(err_code(b"MZ" + b"\0" * 10), "truncated")
        self.assertEqual(err_code(b"ZM" + g[2:]), "not_pe")
        self.assertEqual(err_code(pegen.patch(g, 0x3C, struct.pack("<I", 0xFFFFFFF0))), "bad_dos_header")
        self.assertEqual(err_code(pegen.patch(g, 0x3C, struct.pack("<I", 2))), "bad_dos_header")
        self.assertEqual(err_code(g[:pegen.E_LFANEW + 10]), "truncated")
        self.assertEqual(err_code(pegen.patch(g, pegen.E_LFANEW, b"PX\0\0")), "bad_pe_signature")
        self.assertEqual(err_code(pegen.patch(g, pegen.E_LFANEW, b"NE")), "unsupported_pe")
        self.assertEqual(err_code(pegen.patch(g, pegen.OPT_OFF, struct.pack("<H", 0x107))), "unsupported_pe")
        self.assertEqual(err_code(pegen.patch(g, pegen.OPT_OFF, struct.pack("<H", 0x999))), "bad_optional_header")
        self.assertEqual(err_code(pegen.patch(g, pegen.COFF_OFF + 16, struct.pack("<H", 8))), "bad_optional_header")
        self.assertEqual(err_code(g[:pegen.OPT_OFF + 40]), "truncated")
        self.assertEqual(err_code(g[:pegen.OPT_OFF + 1]), "truncated")

    def test_huge_section_count_is_capped(self):
        data = pegen.patch(self.good, pegen.NSEC_OFF, struct.pack("<H", 0xFFFF))
        pe, _ = parse_pe(data)
        self.assertEqual(pe["section_count_declared"], 0xFFFF)
        self.assertLessEqual(len(pe["sections"]), 96)
        self.assertTrue(any("65535 sections" in a for a in pe["anomalies"]))

    def test_huge_section_sizes_are_clamped(self):
        st = pegen.section_table_offset()
        data = pegen.patch(self.good, st + 16, struct.pack("<I", 0xFFFFFF00))  # .text SizeOfRawData
        data = pegen.patch(data, st + 8, struct.pack("<I", 0xFFFFFF00))  # .text VirtualSize
        pe, _ = parse_pe(data)
        self.assertTrue(any("beyond the end of the file" in a for a in pe["anomalies"]))
        self.assertTrue(any("implausibly large" in a for a in pe["anomalies"]))
        self.assertEqual(pe["overlay_size"], 0)

    def test_overlapping_sections_scan_each_byte_once(self):
        """QA-31: 96 headers mapping the same/overlapping raw ranges cost one pass over the covered bytes."""
        rng = random.Random(7)
        data = bytes(rng.randrange(256) for _ in range(64 * 1024))
        spans = [(0, len(data))] * 40 + [(i * 997, len(data) - i * 13) for i in range(40)] + [(5, 5), (100, 50), (0, 1)]
        got = peparse.span_entropies(data, spans)
        self.assertEqual(got, [entropy(data, [s]) if s[1] > s[0] else None for s in spans])
        scanned = [0]
        real = peparse._histogram

        def counting(mv, a, b):
            scanned[0] += b - a
            return real(mv, a, b)
        with unittest.mock.patch.object(peparse, "_histogram", counting):
            peparse.span_entropies(data, spans)
        self.assertLessEqual(scanned[0], len(data))
        buf = bytearray(pegen.build_pe()) + bytearray(256 * 1024)
        st = pegen.section_table_offset()
        struct.pack_into("<H", buf, pegen.NSEC_OFF, 96)
        for i in range(96):
            struct.pack_into("<8sIIIIIIHHI", buf, st + 40 * i, b".s%02d" % i, len(buf), 0x1000 * (i + 1), len(buf), 0, 0, 0,
                             0, 0, 0x60000020)
        scanned[0] = 0
        with unittest.mock.patch.object(peparse, "_histogram", counting):
            doc = analyze(bytes(buf))
        self.assertEqual(len(doc["pe"]["sections"]), 96)
        self.assertEqual({s["entropy"] for s in doc["pe"]["sections"]}, {doc["file"]["entropy"]})
        self.assertLessEqual(scanned[0], 2 * len(buf))  # file entropy + one pass for all sections

    def test_huge_data_directory_count(self):
        data = pegen.patch(self.good, pegen.OPT_OFF + 92, struct.pack("<I", 0xFFFFFFFF))
        pe, _ = parse_pe(data)
        self.assertTrue(any("NumberOfRvaAndSizes" in a for a in pe["anomalies"]))

    def test_huge_export_counts_are_bounded(self):
        off = pegen.data_dir_offset(0)
        rva = struct.unpack_from("<I", self.good, off)[0]
        # .rdata is at RVA 0x2000, raw 0x600 (after .text's 0x200 bytes)
        edir = 0x600 + (rva - 0x2000)
        data = pegen.patch(self.good, edir + 20, struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF))
        t = time.monotonic()
        pe, _ = parse_pe(data)
        self.assertLess(time.monotonic() - t, 10)
        self.assertEqual(pe["export_count_declared"], 0xFFFFFFFF)
        self.assertLessEqual(pe["export_count"], peparse.LIMITS["max_exports_counted"])
        self.assertLessEqual(len(pe["exports"]), peparse.LIMITS["max_exports_listed"])
        self.assertTrue(any("at most" in a for a in pe["anomalies"]))

    def test_import_limits_and_out_of_file_directories(self):
        many = pegen.build_pe(imports={"A.dll": [f"Fn{i}" for i in range(40)]})
        pe, imports = parse_pe(many, {"max_imports_per_dll": 10})
        self.assertEqual(len(imports), 10)
        self.assertTrue(any("truncated at 10" in a for a in pe["anomalies"]))
        pe, imports = parse_pe(many, {"max_imports": 5})
        self.assertEqual(len(imports), 5)
        self.assertTrue(pe["imports_truncated"])
        bad = pegen.patch(self.good, pegen.data_dir_offset(1), struct.pack("<I", 0x7FFF0000))
        pe, imports = parse_pe(bad)
        self.assertEqual(imports, [])
        self.assertTrue(any("import directory is outside" in a for a in pe["anomalies"]))

    def test_resource_loop_is_detected(self):
        rva = struct.unpack_from("<I", self.good, pegen.data_dir_offset(2))[0]
        sec = next(s for s in parse_pe(self.good)[0]["sections"] if s["name"] == ".rsrc")
        root = sec["raw_offset"] + (rva - sec["virtual_address"])
        # point the first type entry's subdirectory back at the root
        looped = pegen.patch(self.good, root + 16 + 4, struct.pack("<I", 0x80000000))
        pe, _ = parse_pe(looped)
        self.assertTrue(any("loop" in a for a in pe["anomalies"]))

    def test_entry_point_outside_sections(self):
        pe, _ = parse_pe(pegen.build_pe(entry_rva=0x7FFF0000))
        self.assertIsNone(pe["entry_section"])
        self.assertTrue(any("outside every section" in a for a in pe["anomalies"]))

    def test_hostile_section_names_are_escaped(self):
        st = pegen.section_table_offset()
        data = pegen.patch(self.good, st, b"\x1b[31m\xe2\x80\xae")
        pe, _ = parse_pe(data)
        name = pe["sections"][0]["name"]
        self.assertNotIn("\x1b", name)
        self.assertNotIn("\u202e", name)
        self.assertIn("\\x1b", name)

    def test_mutation_fuzz_never_raises(self):
        rng = random.Random(1234)
        seeds = [self.good, pegen.build_pe(pe64=True, imports={"K.dll": ["A", 5]}, exports=["X"], version={"ProductName": "P"},
                                           delay_imports={"D.dll": ["B"]}, certificate=b"\x01" * 16)]
        for i in range(300):
            buf = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 12)):
                pos = rng.randrange(len(buf))
                buf[pos:pos + 4] = struct.pack("<I", rng.choice([0, 0xFFFFFFFF, 0x80000000, rng.getrandbits(32)]))
            if rng.random() < 0.2:
                buf = buf[:rng.randrange(len(buf))]
            doc = analyze(bytes(buf))
            self.assertTrue(doc["ok"])
            self.assertTrue(doc["pe"] is not None or doc["pe_error"] is not None or not doc["is_mz"], i)


class StringsEntropyTests(unittest.TestCase):
    def test_ascii_and_utf16(self):
        data = b"\0\0hello world\0ab\0\0" + "wide text".encode("utf-16-le") + b"\0\0"
        strings, seen, truncated = extract_strings(data, 5)
        self.assertEqual([(s[1], s[2]) for s in strings], [("ascii", "hello world"), ("utf16le", "wide text")])
        self.assertEqual(strings[0][0], 2)
        self.assertFalse(truncated)

    def test_caps_and_truncation(self):
        data = b"\0".join(b"string%05d" % i for i in range(100))
        strings, _, truncated = extract_strings(data, 5, max_count=10)
        self.assertEqual(len(strings), 10)
        self.assertTrue(truncated)
        strings, _, _ = extract_strings(b"A" * 5000, 5, max_len=100)
        self.assertEqual((len(strings[0][2]), strings[0][3]), (100, 5000))

    def test_entropy(self):
        self.assertEqual(entropy(b"\0" * 100), 0.0)
        self.assertEqual(entropy(bytes(range(256)) * 4), 8.0)
        self.assertIsNone(entropy(b""))

    def test_sanitize(self):
        s = sanitize("a\x00b\x1b[0m\u202eexe.txt\u200b\ud800", 100)
        for bad in ("\x00", "\x1b", "\u202e", "\u200b", "\ud800"):
            self.assertNotIn(bad, s)
        self.assertEqual(s, "a\\x00b\\x1b[0m\\u202eexe.txt\\u200b\\ud800")
        self.assertEqual(len(sanitize("x" * 1000, 10)), 10)

    def test_non_pe_is_not_parsed(self):
        doc = analyze(b"#!/bin/sh\necho hello-world\n")
        self.assertFalse(doc["is_mz"])
        self.assertIsNone(doc["pe"])
        self.assertIsNone(doc["pe_error"])
        self.assertEqual(doc["strings"][0][2], "#!/bin/sh")


if __name__ == "__main__":
    unittest.main()
