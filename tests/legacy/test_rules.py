"""Pin the deterministic legacy detection rules in server.py. These must not change with the v1 upgrade."""
import json
import os
import shutil
import tempfile
import unittest

from tests.support.legacy_server import import_server

server = import_server()


class AssessProcTests(unittest.TestCase):
    def test_system_name_outside_system32_and_staging(self):
        p = {"name": "svchost.exe", "path": r"C:\Users\bob\AppData\Local\Temp\svchost.exe", "cmd": ""}
        self.assertEqual(server.assess_proc(p, None, 0), [
            ("high", r"System process name running from C:\Users\bob\AppData\Local\Temp\svchost.exe"),
            ("med", "Runs from a user-writable staging folder"),
        ])

    def test_system_name_in_system32_is_clean(self):
        p = {"name": "svchost.exe", "path": r"C:\Windows\System32\svchost.exe", "cmd": ""}
        self.assertEqual(server.assess_proc(p, {"status": "Valid", "signer": "Microsoft"}, 0), [])

    def test_explorer_elsewhere(self):
        p = {"name": "explorer.exe", "path": r"C:\ProgramData\x\explorer.exe", "cmd": ""}
        self.assertEqual(server.assess_proc(p, None, 0), [("high", r"explorer.exe running from C:\ProgramData\x\explorer.exe")])

    def test_signature_states(self):
        p = {"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}
        cases = {
            "HashMismatch": [("high", "Signature HashMismatch")],
            "NotTrusted": [("high", "Signature NotTrusted")],
            "Incompatible": [("high", "Signature Incompatible")],
            "NotSigned": [("low", "Unsigned binary")],
            "Revoked": [("low", "Signature Revoked")],
            "Valid": [],
            "UnknownError": [],
        }
        for status, want in cases.items():
            with self.subTest(status=status):
                self.assertEqual(server.assess_proc(p, {"status": status, "signer": ""}, 0), want)

    def test_encoded_command_line(self):
        p = {"name": "powershell.exe", "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "cmd": "powershell.exe -NoP -enc " + "SQBFAFgAKABOAGUAdwAtAE8A"}
        self.assertEqual(server.assess_proc(p, None, 0), [("high", "Obfuscated or download-and-run command line")])

    def test_launcher_names(self):
        for name in ("mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"):
            with self.subTest(name=name):
                p = {"name": name, "path": rf"C:\Windows\System32\{name}", "cmd": name}
                self.assertEqual(server.assess_proc(p, None, 0), [("med", f"{name} running (common malware launcher)")])

    def test_internet_connections(self):
        p = {"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}
        self.assertEqual(server.assess_proc(p, {"status": "NotSigned", "signer": ""}, 2),
                         [("low", "Unsigned binary"), ("med", "Unsigned process with 2 internet connection(s)")])
        self.assertEqual(server.assess_proc(p, {"status": "Valid", "signer": "X"}, 1), [("info", "1 internet connection(s)")])
        self.assertEqual(server.assess_proc(p, None, 3), [("info", "3 internet connection(s)")])

    def test_level(self):
        self.assertEqual(server.level([]), -1)
        self.assertEqual(server.level([("info", "x"), ("med", "y")]), 2)
        self.assertEqual(server.SEV, {"high": 3, "med": 2, "low": 1, "info": 0})


class AssessConnTests(unittest.TestCase):
    proc = {"name": "a.exe", "path": r"C:\a\a.exe"}
    unsigned = {"status": "NotSigned", "signer": ""}
    valid = {"status": "Valid", "signer": "X"}

    def conn(self, **kw):
        c = {"pid": 10, "proto": "tcp", "la": "10.0.0.2", "lp": 50000, "ra": "8.8.8.8", "rp": 443, "st": "Established"}
        c.update(kw)
        return c

    def test_listen_all_interfaces_unsigned(self):
        c = self.conn(st="Listen", la="0.0.0.0", ra="", rp=0)
        self.assertEqual(server.assess_conn(c, self.proc, self.unsigned), [("med", "Unsigned process listening on all interfaces")])
        self.assertEqual(server.assess_conn(c, self.proc, self.valid), [])
        self.assertEqual(server.assess_conn(self.conn(st="Listen", la="127.0.0.1", ra="", rp=0), self.proc, self.unsigned), [])

    def test_public_unsigned_uncommon_port(self):
        self.assertEqual(server.assess_conn(self.conn(rp=4444), self.proc, self.unsigned),
                         [("med", "Unsigned process talking to the internet"), ("low", "Uncommon remote port 4444")])

    def test_plain_http(self):
        self.assertEqual(server.assess_conn(self.conn(rp=80), self.proc, self.valid), [("info", "Plain HTTP")])

    def test_private_remote_is_ignored(self):
        self.assertEqual(server.assess_conn(self.conn(ra="192.168.1.5", rp=4444), self.proc, self.unsigned), [])

    def test_is_public(self):
        self.assertTrue(server.is_public("8.8.8.8"))
        self.assertFalse(server.is_public("10.1.2.3"))
        self.assertFalse(server.is_public("fe80::1%12"))
        self.assertFalse(server.is_public("not-an-ip"))


TEXT = "\n".join([
    "===== IFEO =====",
    r"evil.exe Debugger=C:\bad.exe",
    "===== WINLOGON =====",
    "Shell=evil.exe",
    "Shell=explorer.exe",
    r"Userinit=C:\WINDOWS\system32\userinit.exe,",
    "===== DEFENDER =====",
    "RTP=False",
    "Tamper=False",
    r"ExclPath: C:\x",
    "===== HOSTS FILE =====",
    "--- comment",
    "===== SCHEDULED TASKS =====",
    "Task1 powershell -enc AAAAAAAAAAAAAAAAAAAAAAAA",
    "===== RUN KEYS =====",
    r"Updater C:\Users\Public\up.exe",
    "===== WMI PERSISTENCE =====",
    "Filter: DellCommandPowerManager x",
    "Filter: EvilFilter",
    "",
    "===== THREAT HISTORY =====",
    "Trojan:Win32/Test",
])


class FlagTextTests(unittest.TestCase):
    def test_representative_rules(self):
        got = [(f["line"], f["sev"], f["why"], f["section"]) for f in server.flag_text(TEXT)]
        self.assertEqual(got, [
            (1, "high", "Image hijack / silent-exit monitor", "IFEO"),
            (3, "high", "Non-default Winlogon shell", "WINLOGON"),
            (7, "high", "Defender protection disabled", "DEFENDER"),
            (8, "med", "Tamper protection off", "DEFENDER"),
            (9, "med", "Defender exclusion (malware adds these)", "DEFENDER"),
            (13, "high", "Obfuscated or download-and-run command", "SCHEDULED TASKS"),
            (15, "med", "References a staging-folder path", "RUN KEYS"),
            (17, "info", "Dell Command | Power Manager subscription (vendor software)", "WMI PERSISTENCE"),
            (18, "high", "WMI event subscription", "WMI PERSISTENCE"),
            (21, "high", "Defender detection", "THREAT HISTORY"),
        ])

    def test_flag_shape_and_truncation(self):
        f = server.flag_text("===== IFEO =====\n" + "x" * 400)[0]
        self.assertEqual(set(f), {"line", "sev", "why", "section", "text"})
        self.assertEqual(len(f["text"]), 300)

    def test_rules_table_is_pinned(self):
        """Any edit to the deterministic RULES table must be deliberate: update this digest in the same change."""
        import hashlib
        self.assertEqual(len(server.RULES), 45)
        self.assertEqual(len(server.RULES_C), len(server.RULES))
        self.assertEqual(hashlib.sha256(json.dumps(server.RULES).encode()).hexdigest(),
                         "71a037840e32f2c04de49d43cd48d3131a2c749028d833aea3b9b028a8a015c1")


class TableRuleTests(unittest.TestCase):
    def test_judge_vt(self):
        cases = [
            ({"VT detection": "5|70", "Signer": "(Verified) Foo"}, [("high", "VirusTotal 5/70 engines detect this")]),
            ({"VT detection": "1|70", "Signer": "(Verified) Foo"}, [("med", "VirusTotal 1/70 (low count, often a false positive)")]),
            ({"VT detection": "Unknown", "Signer": "(Not verified) X", "Image Path": r"File not found: C:\x.exe"},
             [("low", "Hash unknown to VirusTotal"), ("low", "Unsigned"), ("low", "Entry points to a missing file")]),
            ({"VT detection": "0|70", "Signer": "Unsigned"}, [("low", "Unsigned")]),
            ({"VT detection": "0|70", "Signer": "(Verified) Microsoft"}, []),
        ]
        for row, want in cases:
            with self.subTest(row=row):
                self.assertEqual(server.judge_vt(row, "Signer"), want)

    def test_staging_grade(self):
        self.assertEqual(server.staging_grade(r"C:\Users\a\AppData\Local\Temp\lwjgl_a\x.dll"),
                         ("low", "Runtime-extracted native library (Java/PyInstaller/Node)"))
        self.assertEqual(server.staging_grade(r"C:\Users\a\Downloads\x.exe"), ("med", "Unsigned executable in a staging folder"))
        self.assertEqual(server.staging_grade(r"C:\ProgramData\x.exe"), ("med", "Unsigned executable in a staging folder"))
        self.assertEqual(server.staging_grade(r"C:\Program Files\x\x.exe"), ("low", "Unsigned executable"))

    def test_csv_table(self):
        text = "Path,Verified,Publisher,Date,SHA256\n" \
               "C:\\Program Files\\x\\x.exe,Unsigned,n/a,2024,aa\n" \
               "C:\\Users\\a\\Downloads\\y.exe,Unsigned,n/a,2024,bb\n"
        cols = ["Path", "Verified", "Publisher", "Date", "SHA256"]
        table, flags = server.csv_table(text, cols, lambda row: [server.staging_grade(row.get("Path", ""))])
        self.assertEqual(table["columns"], cols)
        self.assertEqual([r["cells"][0] for r in table["rows"]], [r"C:\Users\a\Downloads\y.exe", r"C:\Program Files\x\x.exe"])
        self.assertEqual([r["level"] for r in table["rows"]], [2, 1])
        self.assertEqual(table["rows"][0]["key"], r"C:\Users\a\Downloads\y.exe | Unsigned | n/a")
        self.assertEqual(flags, [
            {"line": 0, "sev": "med", "why": "Unsigned executable in a staging folder", "section": "", "text": r"C:\Users\a\Downloads\y.exe | Unsigned | n/a"},
            {"line": 1, "sev": "low", "why": "Unsigned executable", "section": "", "text": r"C:\Program Files\x\x.exe | Unsigned | n/a"},
        ])

    def test_csv_table_drops_info_flags(self):
        table, flags = server.csv_table("A,B\n1,2\n", ["A", "B"], lambda row: [("info", "note")])
        self.assertEqual(table["rows"][0]["level"], 0)
        self.assertEqual(flags, [])


class HollowsTableTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sentinel-hollows-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def report(self, sub, pid, path, modified, scans=None):
        d = os.path.join(self.dir, sub)
        os.makedirs(d)
        with open(os.path.join(d, "scan_report.json"), "w", encoding="utf-8") as fh:
            json.dump({"pid": pid, "main_image_path": path, "scanned": {"modified": modified}, "scans": scans or []}, fh)

    def test_grading(self):
        nowhere = os.path.join(self.dir, "nowhere")
        self.report("a", 100, nowhere + r"\evil.exe", {"implanted_pe": 1})
        self.report("b", 101, nowhere + r"\hook.exe", {"implanted_shc": 2, "patched": 3},
                    [{"workingset_scan": {"has_pe": False, "module_size": "1000"}}])
        self.report("c", 102, nowhere + r"\node.exe", {"implanted_shc": 1})
        self.report("d", 103, nowhere + r"\app.exe", {"implanted_shc": 1},
                    [{"workingset_scan": {"has_pe": True, "module_size": "100"}}])
        self.report("e", 104, nowhere + r"\x.exe", {"iat_hooked": 2})
        self.report("f", 105, nowhere + r"\thunk.exe", {"implanted_shc": 1})
        table, flags = server.hollows_table(self.dir)
        by_name = {r["cells"][1]: r for r in table["rows"]}
        self.assertEqual(by_name["evil.exe"]["flags"], [("high", "Implanted PE in evil.exe")])
        self.assertEqual(by_name["hook.exe"]["flags"], [("low", "2 small executable page(s) beside 3 hook(s) in hook.exe: hook trampolines (Windhawk-style)")])
        self.assertEqual(by_name["node.exe"]["flags"], [("low", "Executable private memory in node.exe (JIT runtime: V8/Chakra/.NET generate code at runtime)")])
        self.assertEqual(by_name["app.exe"]["flags"], [("high", "Shellcode-like memory in app.exe (1 large region(s); not a JIT runtime)")])
        self.assertEqual(by_name["x.exe"]["flags"], [("low", "Inline/IAT hooks only in x.exe (hook injectors like Windhawk cause this)")])
        self.assertEqual(by_name["thunk.exe"]["flags"], [("med", "1 small executable page(s) without hooks in thunk.exe (often ATL/runtime thunks; verify the binary's signature)")])
        self.assertEqual(by_name["evil.exe"]["key"], "evil.exe " + nowhere + r"\evil.exe")
        self.assertEqual([r["level"] for r in table["rows"]], sorted([r["level"] for r in table["rows"]], reverse=True))
        self.assertTrue(all(f["section"] == "MEMORY" for f in flags))
        self.assertEqual(len(flags), 6)


if __name__ == "__main__":
    unittest.main()
