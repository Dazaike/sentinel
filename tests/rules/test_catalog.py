"""Legacy detection parity: every flag the real server.py rule functions produce maps to a catalog rule ID."""
import json
import os
import shutil
import tempfile
import unittest

from sentinel.foundation.legacy import ServerLegacyBridge
from sentinel.rules.catalog import FUNCTION_RULES, RuleCatalog, map_function_flag
from tests.support.legacy_server import import_server

server = import_server()

TEXT_FIXTURE = r"""
=== IFEO ===
notepad.exe Debugger=evil.exe
=== WMI PERSISTENCE ===
Filter: SomeFilter
Filter: DellCommandPowerManager
=== WINLOGON ===
Shell=evil.exe
Userinit=C:\evil.exe
AppInit_DLLs=evil.dll
=== HOSTS FILE ===
1.2.3.4 example.test
=== PROXY ===
ProxyEnable=1
=== DEFENDER ===
DefenderRemoved=True
RTP=False
Tamper=False
ExclPath: C:\x
=== THREAT HISTORY ===
Trojan:Win32/Fixture
=== DEFENDER EVENTS ===
[1116] detection
[5007] configuration
=== REMOTE ACCESS SOFTWARE ===
Service: AnyDesk Running
Installed: TeamViewer
=== INCOMING SESSIONS ===
RustDesk peer 123
AnyDesk session: Outgoing 1
AnyDesk session: Incoming 2
Got new connection from 192.0.2.1
Rejected unauthorized connection on ipc
=== UNSIGNED ===
C:\a.exe HashMismatch
C:\b.exe NotSigned
=== NON-MICROSOFT SERVICES ===
svc C:\c.exe NotTrusted
svc C:\d.exe NotSigned
=== MICROSOFT-PATH TASKS ===
\Microsoft\x C:\y.exe
=== SCHEDULED TASKS ===
t powershell.exe -File C:\Users\b\AppData\x.ps1
=== PROCESSES RUNNING FROM STAGING ===
C:\Users\b\Downloads\a.exe
=== RDP ===
fDenyTSConnections=0
WinRM Running
=== FIREWALL PROFILES ===
Public Enabled=False
=== ROOT CERTS ===
LocalKey: CN=x
Recent: CN=y
Legacy: CN=z
=== RECENT EXECUTABLES ===
C:\Users\b\Downloads\x.exe NotSigned
C:\Users\b\AppData\Local\Temp\lwjgl_1\a.dll NotSigned
C:\Users\b\Downloads\s.ps1
=== POWERSHELL HISTORY ===
iwr http://x
=== NATIVE MESSAGING ===
host x
=== EXTENSIONS ===
ext tabCapture
=== CONSENT STORE: graphicsCapture ===
app start=1
=== STARTUP FOLDERS ===
x.lnk
=== OTHER ===
cmd /c powershell -enc AAAAAAAAAAAAAAAAAAAAAAAAAA
C:\Users\b\AppData\Local\Temp\thing.txt
"""


def proc_flags():
    unsigned, valid = {"status": "NotSigned", "signer": ""}, {"status": "Valid", "signer": "X"}
    cases = [
        ({"name": "svchost.exe", "path": r"C:\Users\b\AppData\Local\Temp\svchost.exe", "cmd": ""}, None, 0),
        ({"name": "explorer.exe", "path": r"C:\ProgramData\x\explorer.exe", "cmd": ""}, None, 0),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, {"status": "HashMismatch", "signer": ""}, 0),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, {"status": "NotTrusted", "signer": ""}, 0),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, {"status": "Incompatible", "signer": ""}, 0),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, {"status": "Revoked", "signer": ""}, 0),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, unsigned, 2),
        ({"name": "a.exe", "path": r"C:\Program Files\a\a.exe", "cmd": ""}, valid, 1),
        ({"name": "powershell.exe", "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
          "cmd": "powershell.exe -NoP -enc SQBFAFgAKABOAGUAdwAtAE8A"}, None, 0),
        ({"name": "mshta.exe", "path": r"C:\Windows\System32\mshta.exe", "cmd": "mshta.exe"}, None, 0),
        ({"name": "x.exe", "path": r"C:\Users\b\Downloads\x.exe", "cmd": ""}, None, 3),
    ]
    out = []
    for p, sig, ext in cases:
        out.extend(server.assess_proc(p, sig, ext))
    return out


def conn_flags():
    proc = {"name": "a.exe", "path": r"C:\a\a.exe"}
    unsigned = {"status": "NotSigned", "signer": ""}

    def conn(**kw):
        c = {"pid": 10, "proto": "tcp", "la": "10.0.0.2", "lp": 50000, "ra": "8.8.8.8", "rp": 443, "st": "Established"}
        c.update(kw)
        return c

    out = []
    out += server.assess_conn(conn(st="Listen", la="0.0.0.0", ra="", rp=0), proc, unsigned)
    out += server.assess_conn(conn(rp=4444), proc, unsigned)
    out += server.assess_conn(conn(rp=80), proc, None)
    return out


def vt_flags():
    rows = [
        {"VT detection": "5|70", "Signer": "(Verified) X", "Image Path": r"C:\a.exe"},
        {"VT detection": "1|70", "Signer": "(Verified) X", "Image Path": r"C:\a.exe"},
        {"VT detection": "Unknown", "Signer": "(Not verified) X", "Image Path": r"File not found: C:\gone.exe"},
    ]
    out = []
    for r in rows:
        out += server.judge_vt(r, "Signer")
    return out


def sig_flags():
    return [server.staging_grade(p) for p in (r"C:\Users\b\AppData\Local\Temp\lwjgl_x\a.dll",
                                              r"C:\Users\b\Downloads\a.exe", r"C:\Tools\a.exe")]


def hollows_flags():
    tmp = tempfile.mkdtemp(prefix="sentinel-rules-hh-")
    small = [{"workingset_scan": {"has_pe": False, "module_size": "1000"}}]
    big = [{"workingset_scan": {"has_pe": True, "module_size": "20000"}}]
    reports = [
        ("a.exe", {"implanted_pe": 1, "hdr_modified": 1}, small),
        ("b.exe", {"replaced": 1}, small),
        ("chrome.exe", {"replaced": 1}, small),
        ("c.exe", {"implanted_shc": 2, "patched": 3}, small),
        ("node.exe", {"implanted_shc": 1}, small),
        ("d.exe", {"implanted_shc": 1}, small),
        ("e.exe", {"implanted_shc": 1}, big),
        ("f.exe", {"patched": 2}, small),
    ]
    try:
        for i, (name, mod, scans) in enumerate(reports):
            d = os.path.join(tmp, f"process_{i}")
            os.makedirs(d)
            with open(os.path.join(d, "scan_report.json"), "w", encoding="utf-8") as fh:
                json.dump({"pid": 100 + i, "main_image_path": rf"C:\Fixture\{name}", "scanned": {"modified": mod},
                           "scans": scans}, fh)
        table, flags = server.hollows_table(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return table, flags


class CatalogParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = RuleCatalog(ServerLegacyBridge(server).rules_source())

    def assert_mapped(self, scope, flags, module=None):
        ids = []
        for f in flags:
            rid = self.catalog.map_flag(scope, f, module=module)
            self.assertIsNotNone(rid, f"unmapped legacy flag {f!r}")
            rule = self.catalog.get(rid)
            sev = f["sev"] if isinstance(f, dict) else f[0]
            self.assertEqual(rule.severity, sev, f)
            ids.append(rid)
        return ids

    def test_every_function_rule_is_exercised_and_mapped(self):
        hit = set()
        hit |= set(self.assert_mapped("live_process", proc_flags()))
        hit |= set(self.assert_mapped("live_connection", conn_flags()))
        hit |= set(self.assert_mapped("module", vt_flags(), module="autoruns"))
        hit |= set(self.assert_mapped("module", sig_flags(), module="sigcheck"))
        table, flags = hollows_flags()
        hit |= set(self.assert_mapped("module", flags, module="memory"))
        for row in table["rows"]:
            hit |= set(self.assert_mapped("module", row["flags"], module="memory"))
        msert = {"line": 0, "sev": "high", "why": "Microsoft Safety Scanner detection", "section": "MSERT", "text": "Threat Detected"}
        hit |= set(self.assert_mapped("module", [msert], module="msert_full"))
        self.assertEqual(hit, {r.id for r in FUNCTION_RULES})

    def test_specific_dynamic_mappings(self):
        m = self.catalog.map_flag
        self.assertEqual(m("live_process", ("high", "Signature HashMismatch")), "proc.signature_tampered")
        self.assertEqual(m("live_process", ("low", "Signature Revoked")), "proc.signature_other")
        self.assertIsNone(m("live_process", ("high", "Signature Revoked")))  # severity is part of identity
        self.assertEqual(m("live_process", ["med", "Unsigned process with 12 internet connection(s)"]), "proc.unsigned_internet")
        self.assertEqual(m("live_process", ("info", "12 internet connection(s)")), "proc.internet")
        self.assertEqual(m("live_connection", ("low", "Uncommon remote port 4444")), "conn.uncommon_port")
        self.assertEqual(m("module", ("high", "Implanted PE in weird (name).exe"), module="memory"), "mem.implanted_pe")
        self.assertIsNone(m("live_process", ("low", "Something new")))
        self.assertIsNone(m("module", ("low", "Unsigned"), module="unknown_module"))

    def test_text_rules_map_to_the_rule_flag_text_chose(self):
        flags = server.flag_text(TEXT_FIXTURE)
        self.assertGreater(len(flags), 35)
        ids = self.assert_mapped("module", flags, module="persistence")
        for f, rid in zip(flags, ids):
            rule = self.catalog.get(rid)
            self.assertEqual((rule.severity, rule.template), (f["sev"], f["why"]))
        self.assertGreaterEqual(len(set(ids)), 35)
        by_text = {f["text"]: rid for f, rid in zip(flags, ids)}
        # Same why ("Tampered signature"), different legacy rules, told apart by section.
        self.assertNotEqual(by_text[r"C:\a.exe HashMismatch"], by_text[r"svc C:\c.exe NotTrusted"])
        self.assertTrue(all(i.startswith("text.") for i in ids))

    def test_text_rule_ids_are_unique_and_stable(self):
        ids = [r.id for r in self.catalog.text_rules]
        self.assertEqual(len(ids), len(server.RULES))
        self.assertEqual(len(set(ids)), len(ids))
        again = RuleCatalog(ServerLegacyBridge(server).rules_source())
        self.assertEqual([r.id for r in again.text_rules], ids)
        self.assertEqual(again.source_digest, self.catalog.source_digest)
        self.assertTrue(all(not r.exceptable for r in self.catalog.text_rules))

    def test_high_severity_identity_rules_are_not_exceptable(self):
        for rid in ("proc.signature_tampered", "proc.system_name_path", "proc.explorer_path", "vt.detected"):
            rule = self.catalog.get(rid)
            self.assertFalse(rule.exceptable, rid)
            self.assertTrue(rule.to_dict(0)["not_exceptable_reason"], rid)

    def test_revision_source_changes_with_legacy_rules(self):
        src = ServerLegacyBridge(server).rules_source()
        changed = dict(src, text_rules=list(src["text_rules"])[:-1])
        self.assertNotEqual(RuleCatalog(changed).source_digest, self.catalog.source_digest)

    def test_function_flags_from_live_tuples_and_json_lists(self):
        self.assertEqual(map_function_flag("proc", "low", "Unsigned binary"), "proc.unsigned")
        self.assertEqual(self.catalog.map_flag("live_process", ["low", "Unsigned binary"]), "proc.unsigned")

    def test_unavailable_bridge_still_lists_function_rules(self):
        from sentinel.foundation.legacy import UnavailableLegacyBridge
        cat = RuleCatalog.from_bridge(UnavailableLegacyBridge())
        self.assertEqual(len(cat.rules), len(FUNCTION_RULES))
        self.assertTrue(cat.source_error)
        self.assertTrue(cat.limitations)


if __name__ == "__main__":
    unittest.main()
