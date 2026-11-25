"""Pin legacy exclusion matching and module_detail semantics."""
import unittest

from tests.support.legacy_server import LegacyServer

EXCL = [
    {"id": "e1", "kind": "process", "value": r"C:\Tools\Agent.exe", "module": None},
    {"id": "e2", "kind": "process", "value": "helper.exe", "module": None},
    {"id": "e3", "kind": "ip", "value": "203.0.113.7", "module": None},
    {"id": "e4", "kind": "host", "value": "*.example.com", "module": None},
    {"id": "e5", "kind": "port", "value": "8080", "module": None},
    {"id": "e6", "kind": "finding", "value": "Shell=evil.exe", "module": "persistence"},
    {"id": "e7", "kind": "finding", "value": "Evil | Logon | HKLM", "module": "autoruns"},
]

RES = {
    "persistence": {"status": "done", "started": "s", "finished": "f", "text": "", "table": None, "error": None, "elevated": False,
                    "flags": [
                        {"line": 1, "sev": "high", "why": "Non-default Winlogon shell", "section": "WINLOGON", "text": "Shell=evil.exe"},
                        {"line": 2, "sev": "med", "why": "Hosts file override", "section": "HOSTS FILE", "text": "1.2.3.4 x"},
                        {"line": 3, "sev": "low", "why": "Remote-access software present", "section": "R", "text": "Installed: X"},
                    ]},
    "autoruns": {"status": "done", "text": "", "error": None, "flags": [
        {"line": 0, "sev": "high", "why": "VirusTotal 5/70 engines detect this", "section": "", "text": "Evil | Logon | HKLM"}],
        "table": {"columns": ["Entry", "Category", "Entry Location"], "rows": [
            {"cells": ["Evil", "Logon", "HKLM"], "flags": [("high", "VirusTotal 5/70 engines detect this")], "level": 3, "key": "Evil | Logon | HKLM"},
            {"cells": ["Good", "Logon", "HKCU"], "flags": [("low", "Unsigned")], "level": 1},
        ]}},
}


class ExclusionMatchTests(unittest.TestCase):
    def setUp(self):
        self.env = LegacyServer(res=RES, excl=EXCL, start_http=False).__enter__()
        self.s = self.env.server

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def test_process_by_path_case_insensitive_and_name(self):
        self.assertEqual(self.s.excl_for_proc({"path": r"c:\tools\agent.exe", "name": "agent.exe"})["id"], "e1")
        self.assertEqual(self.s.excl_for_proc({"path": r"C:\x\HELPER.EXE", "name": "HELPER.EXE"})["id"], "e2")
        self.assertIsNone(self.s.excl_for_proc({"path": r"C:\x\other.exe", "name": "other.exe"}))

    def test_conn_ip_host_port_and_proc_fallback(self):
        c = {"st": "Established", "la": "10.0.0.2", "lp": 5000, "ra": "203.0.113.7", "rp": 443}
        self.assertEqual(self.s.excl_for_conn(c, None)["id"], "e3")
        c = {"st": "Established", "la": "10.0.0.2", "lp": 5000, "ra": "198.51.100.1", "rp": 443, "host": "a.b.example.com"}
        self.assertEqual(self.s.excl_for_conn(c, None)["id"], "e4")
        c["host"] = "example.com"
        self.assertEqual(self.s.excl_for_conn(c, None)["id"], "e4")
        c["host"] = "badexample.com"
        self.assertIsNone(self.s.excl_for_conn(c, None))
        self.assertEqual(self.s.excl_for_conn({**c, "rp": 8080}, None)["id"], "e5")
        listen = {"st": "Listen", "la": "0.0.0.0", "lp": 8080, "ra": "", "rp": 0}
        self.assertEqual(self.s.excl_for_conn(listen, None)["id"], "e5")
        self.assertEqual(self.s.excl_for_conn(c, {"path": "", "name": "helper.exe"})["id"], "e2")

    def test_host_match(self):
        self.assertTrue(self.s._host_match("*.Example.com", "x.example.COM"))
        self.assertTrue(self.s._host_match("a.com", "A.com"))
        self.assertFalse(self.s._host_match("a.com", "b.a.com"))

    def test_finding(self):
        self.assertEqual(self.s.excl_for_finding("persistence", "Shell=evil.exe")["id"], "e6")
        self.assertIsNone(self.s.excl_for_finding("tasks", "Shell=evil.exe"))
        self.assertIsNone(self.s.excl_for_finding("persistence", "shell=evil.exe"))

    def test_apply_excl(self):
        item = {"flags": [("high", "x")], "level": 3}
        self.s.apply_excl(item, None)
        self.assertEqual(item, {"flags": [("high", "x")], "level": 3})
        self.s.apply_excl(item, EXCL[0])
        self.assertEqual(item, {"flags": [], "level": -1, "excludedFlags": [("high", "x")],
                                "excluded": {"id": "e1", "kind": "process", "value": r"C:\Tools\Agent.exe"}})

    def test_module_detail_applies_finding_exclusions(self):
        d = self.s.module_detail("persistence")
        self.assertEqual([f["text"] for f in d["flags"]], ["1.2.3.4 x", "Installed: X"])
        self.assertEqual(d["excludedCount"], 1)
        self.assertEqual(d["counts"], {"high": 0, "med": 1, "low": 1, "info": 0})
        self.assertEqual(d["status"], "done")
        self.assertEqual(d["id"], "persistence")

    def test_module_detail_table_rows_ungraded(self):
        d = self.s.module_detail("autoruns")
        evil, good = d["table"]["rows"]
        self.assertEqual(evil["level"], -1)
        self.assertEqual(evil["excluded"]["id"], "e7")
        self.assertEqual(evil["excludedFlags"], [("high", "VirusTotal 5/70 engines detect this")])
        self.assertEqual(good["key"], "Good | Logon | HKCU")
        self.assertEqual(good["level"], 1)
        self.assertEqual(d["flags"], [])
        # module_detail must not mutate the stored result
        self.assertEqual(self.s.RES["autoruns"]["table"]["rows"][0]["level"], 3)

    def test_module_detail_idle(self):
        d = self.s.module_detail("tasks")
        self.assertEqual(d["status"], "idle")
        self.assertEqual(d["flags"], [])

    def test_load_exclusions_filters_unknown_kinds(self):
        import json
        with open(self.s.EXCL_FILE, "w", encoding="utf-8") as fh:
            json.dump([{"id": "a", "kind": "process", "value": "x"}, {"id": "b", "kind": "bogus", "value": "y"}], fh)
        self.s.load_exclusions()
        self.assertEqual([e["id"] for e in self.s.EXCL], ["a"])


if __name__ == "__main__":
    unittest.main()
