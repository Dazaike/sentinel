import os
import shutil
import tempfile
import unittest

from tests.support import AppEnv, FakeLegacyBridge, fake_connection, fake_process
from sentinel.foundation.util import digest


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.legacy = FakeLegacyBridge()
        self.env = AppEnv(legacy=self.legacy).__enter__()
        self.c = self.env.client

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def create(self, target, status=201):
        r = self.c.post("/investigations", {"target": target})
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def test_process_snapshot(self):
        inv = self.create({"type": "process", "pid": 4242, "start": "2026-01-01T00:00:00.0000000+00:00"})
        self.assertRegex(inv["id"], r"^inv_[0-9a-f]{28}$")
        self.assertEqual(inv["target"], {"type": "process", "id": "proc:4242:2026-01-01T00:00:00.0000000+00:00",
                                         "label": "sample.exe (PID 4242)"})
        self.assertEqual(inv["status"], "open")
        self.assertEqual(inv["rule_severity"]["level"], 1)
        self.assertEqual(inv["rule_severity"]["flags"], [["low", "Unsigned binary"]])
        snap = inv["snapshot"]
        self.assertEqual(snap["kind"], "observation.process")
        self.assertEqual(snap["trust_class"], "machine_observation")
        self.assertEqual(snap["data"]["collected_at"], "2026-01-01T00:00:00.000Z")  # live ts, not request time
        self.assertEqual(snap["observed_at"], "2026-01-01T00:00:00.000Z")
        self.assertEqual(snap["data"]["missing_fields"], [])
        self.assertEqual(snap["digest"], digest(snap["data"]))
        self.assertEqual(snap["data"]["process_identity"], "proc:4242:2026-01-01T00:00:00.0000000+00:00")
        self.assertEqual(inv["evidence_refs"], [snap["id"]])
        # the snapshot is immutable: later live changes do not alter it
        self.legacy.live["procs"][0]["cmd"] = "changed"
        again = self.c.get(f"/investigations/{inv['id']}").json()
        self.assertEqual(again["snapshot"]["data"]["record"]["cmd"], "sample.exe --flag")
        obs = self.env.ctx.db.query("SELECT pid, process_created_at, observed_at FROM observations")
        self.assertEqual(obs, [{"pid": 4242, "process_created_at": "2026-01-01T00:00:00.0000000+00:00",
                                "observed_at": "2026-01-01T00:00:00.000Z"}])

    def test_missing_fields_and_wrong_start(self):
        self.legacy.live["procs"] = [fake_process(pid=7, start=None, cmd=None, sig=None)]
        self.legacy.live["ts"] = 0
        inv = self.create({"type": "process", "pid": 7})
        data = inv["snapshot"]["data"]
        self.assertEqual(data["missing_fields"], ["cmd", "collected_at", "sig", "start"])
        self.assertIsNone(data["collected_at"])
        self.assertIsNone(data["process_identity"])
        self.assertTrue(any("Unavailable fields" in lim for lim in inv["snapshot"]["limitations"]))
        r = self.c.post("/investigations", {"target": {"type": "process", "pid": 7, "start": "2020-01-01"}})
        self.assertEqual(r.status, 404)
        r = self.c.post("/investigations", {"target": {"type": "process"}})
        self.assertEqual(r.status, 422)

    def test_excluded_process_keeps_baseline_flags(self):
        self.legacy.live["procs"] = [fake_process(flags=[], level=-1, excluded={"id": "e1", "kind": "process", "value": "sample.exe"},
                                                  excludedFlags=[["high", "Signature HashMismatch"]])]
        inv = self.create({"type": "process", "pid": 4242})
        self.assertEqual(inv["rule_severity"]["level"], -1)
        self.assertEqual(inv["rule_severity"]["excluded_flags"], [["high", "Signature HashMismatch"]])
        self.assertEqual(inv["rule_severity"]["excluded"]["id"], "e1")

    def test_connection_snapshot(self):
        inv = self.create({"type": "connection", "pid": 4242, "ra": "203.0.113.10", "rp": 4444})
        self.assertEqual(inv["target"]["id"], "conn:tcp:10.0.0.2:50000->203.0.113.10:4444:pid4242")
        rec = inv["snapshot"]["data"]["record"]
        self.assertEqual(rec["owner_process"]["process_identity"], "proc:4242:2026-01-01T00:00:00.0000000+00:00")
        self.assertEqual(inv["snapshot"]["data"]["missing_fields"], ["host"])
        self.legacy.live["procs"] = []
        self.legacy.live["conns"] = [fake_connection(pid=9)]
        inv = self.create({"type": "connection", "pid": 9})
        self.assertIn("owner_process_start", inv["snapshot"]["data"]["missing_fields"])

    def test_finding_snapshot(self):
        inv = self.create({"type": "finding", "module": "persistence", "key": "Shell=evil.exe"})
        self.assertEqual(inv["rule_severity"]["level"], 3)
        self.assertEqual(inv["snapshot"]["kind"], "observation.finding")
        self.assertEqual(inv["snapshot"]["source"], "sentinel.module:persistence")
        self.assertTrue(inv["snapshot"]["data"]["collected_at"].endswith("Z"))
        self.assertEqual(self.c.post("/investigations", {"target": {"type": "finding", "module": "persistence", "key": "nope"}}).status, 404)
        self.assertEqual(self.c.post("/investigations", {"target": {"type": "finding", "module": "zzz", "key": "x"}}).status, 404)

    def test_ungraded_text_line_can_be_investigated(self):
        self.legacy.modules["persistence"]["text"] = "===== RUN KEYS =====\n[HKLM\\Run]\n  Tool = \"C:\\Tools\\tool.exe\" -x\n  Other = b.exe\n"
        inv = self.create({"type": "finding", "module": "persistence", "key": '  Tool = "C:\\Tools\\tool.exe" -x'})
        rec = inv["snapshot"]["data"]["record"]
        self.assertEqual(inv["rule_severity"]["level"], -1)
        self.assertEqual((rec["line"]["line"], rec["line"]["section"]), (2, "RUN KEYS"))
        self.assertEqual(rec["line"]["before"], ["===== RUN KEYS =====", "[HKLM\\Run]"])
        self.assertEqual(rec["line"]["after"], ["  Other = b.exe", ""])
        self.assertEqual(rec["flags"], [])
        self.assertEqual(self.c.post("/investigations", {"target": {"type": "finding", "module": "persistence", "key": "not a line"}}).status, 404)

    def test_artifact_snapshot(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-art-"))
        try:
            p = os.path.join(d, "fixture.bin")
            with open(p, "wb") as fh:
                fh.write(b"harmless fixture")
            art = self.c.post("/artifacts", {"path": p}).json()
            inv = self.create({"type": "artifact", "artifact_id": art["id"]})
            self.assertEqual(inv["target"]["id"], art["id"])
            self.assertEqual(inv["snapshot"]["data"]["record"]["sha256"], art["sha256"])
            with open(p, "ab") as fh:
                fh.write(b"!")
            r = self.c.post("/investigations", {"target": {"type": "artifact", "artifact_id": art["id"]}})
            self.assertEqual(r.status, 409)
            self.assertEqual(r.json()["error"]["code"], "artifact_changed")
        finally:
            self.env.ctx.db.close_thread()
            shutil.rmtree(d, ignore_errors=True)

    def test_update_list_and_evidence(self):
        a = self.create({"type": "process", "pid": 4242})
        self.create({"type": "finding", "module": "persistence", "key": "Shell=evil.exe"})
        r = self.c.post(f"/investigations/{a['id']}", {"status": "in_progress", "notes": "looking", "expected_revision": 1})
        self.assertEqual(r.status, 200)
        self.assertEqual((r.json()["status"], r.json()["notes"], r.json()["revision"]), ("in_progress", "looking", 2))
        r = self.c.post(f"/investigations/{a['id']}", {"notes": "stale", "expected_revision": 1})
        self.assertEqual((r.status, r.json()["error"]["code"]), (409, "conflict"))
        self.assertEqual(self.c.post(f"/investigations/{a['id']}", {"status": "bogus"}).status, 422)
        lst = self.c.get("/investigations?limit=1").json()
        self.assertEqual(lst["page"], {"limit": 1, "offset": 0, "total": 2})
        self.assertEqual(len(lst["items"]), 1)
        self.assertEqual(self.c.get("/investigations?status=in_progress").json()["page"]["total"], 1)
        self.assertEqual(self.c.get("/investigations?status=nope").status, 422)
        ev = self.c.get(f"/investigations/{a['id']}/evidence").json()
        self.assertEqual(ev["page"]["total"], 1)
        self.assertEqual(ev["items"][0]["kind"], "observation.process")
        self.assertEqual(self.c.get("/investigations/inv_nope/evidence").status, 404)
        audit = self.c.get("/audit?category=investigation").json()
        self.assertEqual([i["action"] for i in audit["items"]], ["investigation.update", "investigation.create", "investigation.create"])

    def test_legacy_unavailable(self):
        from sentinel.foundation.legacy import UnavailableLegacyBridge
        with AppEnv(legacy=UnavailableLegacyBridge()) as env:
            r = env.client.post("/investigations", {"target": {"type": "process", "pid": 1}})
            self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
            self.assertFalse(env.client.get("/features").json()["features"]["foundation.legacy"]["available"])

    def test_bidi_controls_removed_from_label_and_snapshot(self):
        self.legacy.live["procs"] = [fake_process(pid=4242, name="invoice\u202efdp.exe", cmd="invoice\u2066fdp.exe /q")]
        inv = self.create({"type": "process", "pid": 4242})
        self.assertEqual(inv["target"]["label"], "invoicefdp.exe (PID 4242)")
        rec = inv["snapshot"]["data"]["record"]
        self.assertEqual((rec["name"], rec["cmd"]), ("invoicefdp.exe", "invoicefdp.exe /q"))
        self.assertTrue(any("Bidirectional" in s for s in inv["snapshot"]["limitations"]))


if __name__ == "__main__":
    unittest.main()
