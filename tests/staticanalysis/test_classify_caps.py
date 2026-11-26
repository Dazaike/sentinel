"""String classification, indicator extraction, capability basis/confidence and packing heuristics."""
import unittest

from sentinel.staticanalysis.capabilities import BASES, CATEGORIES, classify_capabilities, normalize_api, packing
from sentinel.staticanalysis.classify import classify, extract_indicators, indicators_in


class ClassifyTests(unittest.TestCase):
    def test_kinds(self):
        cases = {
            "visit https://update.example.com/a?b=1 now": "url",
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor": "registry",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run": "registry",
            "HKCU\\Environment": "registry",
            "C:\\Windows\\System32\\drivers": "path",
            "%APPDATA%\\vendor\\cfg.ini": "path",
            "\\\\fileserver\\share\\x": "path",
            "connect to 198.51.100.20:443": "ip",
            "cdn.example.org": "domain",
            "kernel32.dll": "plain",
            "Microsoft.VC90.CRT": "plain",
            "FileVersion 10.0.19041.1": "plain",
            "plain text value": "plain",
        }
        for value, kind in cases.items():
            with self.subTest(value=value):
                self.assertEqual(classify(value), kind)

    def test_indicators(self):
        found = indicators_in("GET http://203.0.113.9:8080/p and https://Mixed.Example.NET/x, also 10.1.2.3 and ftp.example.com")
        types = {(t, v) for t, v, _ in found}
        self.assertIn(("url", "http://203.0.113.9:8080/p"), types)
        self.assertIn(("ip", "203.0.113.9"), types)
        self.assertIn(("domain", "mixed.example.net"), types)
        self.assertIn(("ip", "10.1.2.3"), types)
        self.assertIn(("domain", "ftp.example.com"), types)
        scopes = {v: s for t, v, s in found if t == "ip"}
        self.assertEqual(scopes["10.1.2.3"], "private")
        self.assertEqual(indicators_in("assembly version 6.0.0.0"), [])

    def test_extract_dedupes_and_caps(self):
        items, trunc = extract_indicators([(10, "a.example.com"), (20, "a.example.com"), (5, "b.example.com")])
        self.assertEqual([(i["value"], i["count"], i["first_offset"]) for i in items],
                         [("b.example.com", 1, 5), ("a.example.com", 2, 10)])
        self.assertFalse(trunc)
        items, trunc = extract_indicators([(i, f"h{i}.example.com") for i in range(20)], cap=5)
        self.assertEqual(len(items), 5)
        self.assertTrue(trunc)

    def test_pathological_input_is_fast(self):
        import time
        t = time.monotonic()
        for s in ("a." * 500, "1." * 500, "http://" + "a" * 1000, "%" + "A" * 1000, "\\\\" * 500):
            classify(s)
            indicators_in(s)
        self.assertLess(time.monotonic() - t, 2)


class CapabilityTests(unittest.TestCase):
    def caps(self, imports=(), strings=(), indicators=(), pe=None, tools=()):
        items, lims = classify_capabilities(imports=list(imports), strings=list(strings), indicators=list(indicators),
                                            pe=pe, tool_results=list(tools))
        for i in items:
            self.assertIn(i["category"], CATEGORIES)
            self.assertIn(i["basis"], BASES)
            self.assertNotEqual(i["basis"], "observed")
            self.assertIn(i["confidence"], ("low", "medium", "high"))
            self.assertTrue(i["description"])
        self.assertEqual(len({i["id"] for i in items}), len(items))
        return items, lims

    def find(self, items, category, basis):
        return [i for i in items if i["category"] == category and i["basis"] == basis]

    def test_normalize(self):
        self.assertEqual(normalize_api("SetWindowsHookExW"), "SetWindowsHookEx")
        self.assertEqual(normalize_api("DnsQuery_A"), "DnsQuery")
        self.assertEqual(normalize_api("CreateProcessA"), "CreateProcess")
        self.assertEqual(normalize_api("NotAnApiW"), "NotAnApiW")

    def test_imported_confidence_thresholds(self):
        items, _ = self.caps([("KERNEL32.dll", "VirtualAllocEx", None)])
        self.assertEqual(self.find(items, "injection", "imported")[0]["confidence"], "low")
        items, _ = self.caps([("K", n, None) for n in ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")])
        inj = self.find(items, "injection", "imported")[0]
        self.assertEqual(inj["confidence"], "high")
        self.assertEqual([e["type"] for e in inj["evidence"]], ["import"] * 3)

    def test_referenced_only_when_not_imported(self):
        items, _ = self.caps([("K", "WriteProcessMemory", None)], strings=["WriteProcessMemory", "CreateRemoteThread", "hello"])
        ref = self.find(items, "injection", "referenced")[0]
        self.assertEqual([e["value"] for e in ref["evidence"]], ["CreateRemoteThread"])
        self.assertEqual(ref["confidence"], "low")

    def test_inferred_persistence_and_manifest(self):
        items, _ = self.caps([("ADVAPI32.dll", "RegSetValueExW", None)],
                             strings=["Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
                             pe={"resources": {"manifest": {"execution_level": "requireAdministrator", "ui_access": True}}})
        self.assertEqual(self.find(items, "persistence", "inferred")[0]["confidence"], "medium")
        priv = self.find(items, "privilege", "inferred")[0]
        self.assertEqual({e["value"] for e in priv["evidence"]}, {"requestedExecutionLevel=requireAdministrator", "uiAccess=true"})

    def test_ws2_ordinals_and_indicators(self):
        items, _ = self.caps([("WS2_32.dll", None, 4), ("WS2_32.dll", None, 23), ("WS2_32.dll", None, 115)],
                             indicators=[{"type": "domain", "value": "c2.example.com"}])
        self.assertTrue(self.find(items, "network", "imported"))
        self.assertTrue(self.find(items, "network", "inferred"))
        items, _ = self.caps(indicators=[{"type": "url", "value": "http://x.example.com/"}])
        self.assertEqual(self.find(items, "network", "referenced")[0]["confidence"], "low")

    def test_dotnet_and_tool_capabilities(self):
        tool_cap = {"id": "cap_tool", "category": "injection", "name": "inject thread", "basis": "inferred", "confidence": "medium",
                    "evidence": [{"type": "tool_rule", "value": "capa: inject thread"}], "description": "d", "source": "capa"}
        items, lims = self.caps([("mscoree.dll", "_CorExeMain", None)], pe={"dotnet": True}, tools=[{"capabilities": [tool_cap]}])
        self.assertIn(tool_cap, items)
        self.assertTrue(any(".NET" in l for l in lims))

    def test_clean_file_has_no_capabilities(self):
        items, _ = self.caps([("KERNEL32.dll", "ExitProcess", None)], strings=["hello world"])
        self.assertEqual(items, [])


def section(name, entropy=5.0, chars=("code", "execute", "read"), raw=4096, virt=4096):
    return {"name": name, "entropy": entropy, "characteristics": list(chars), "raw_size": raw, "virtual_size": virt}


class PackingTests(unittest.TestCase):
    def test_ordinary_file(self):
        p = packing({"sections": [section(".text"), section(".rdata", chars=("read",))], "overlay": {}, "overlay_size": 0},
                    [("K", "ExitProcess", None)] * 20)
        self.assertFalse(p["suspected"])
        self.assertTrue(p["limitations"])

    def test_upx_layout(self):
        pe = {"sections": [section("UPX0", None, ("execute", "write", "read"), 0, 0x10000),
                           section("UPX1", 7.9, ("execute", "write", "read"))], "overlay": {}, "overlay_size": 0}
        p = packing(pe, [("K", "LoadLibraryA", None), ("K", "GetProcAddress", None)])
        self.assertTrue(p["suspected"])
        self.assertEqual(p["confidence"], "medium")
        self.assertTrue(any("UPX" in r for r in p["reasons"]))
        self.assertTrue(any("High entropy" in r for r in p["reasons"]))
        self.assertTrue(any("few imports" in r for r in p["reasons"]))
        self.assertIn("not a malicious verdict", p["limitations"][0])

    def test_tool_reasons(self):
        p = packing(None, [], [{"packing_reasons": ["Detect It Easy reports packer UPX 3.96"]}])
        self.assertTrue(p["suspected"])


if __name__ == "__main__":
    unittest.main()
