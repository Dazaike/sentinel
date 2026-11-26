"""Replay: legacy rules re-run on stored evidence without executing anything; originals preserved; AI replay only through
the AI package's gates."""
import os
import sqlite3
import subprocess
import unittest
from unittest import mock

import sentinel.ai as ai
import sentinel.history as history
from tests.ai.helpers import FakeProtector, completion, verdict
from tests.history.helpers import feed, history_env, proc
from tests.support import FakeLegacyBridge, FakeTransport
from tests.support.legacy_server import import_server


class RealRulesBridge(FakeLegacyBridge):
    """Fake live state + the real deterministic legacy functions (pure Python, no I/O for these inputs)."""

    def rules_source(self):
        s = import_server()
        fns = {n: getattr(s, n) for n in ("assess_proc", "assess_conn", "flag_text", "judge_vt", "staging_grade", "level")}
        return {"text_rules": list(s.RULES), "sev": dict(s.SEV), "functions": fns}


def _no_exec(*a, **kw):
    raise AssertionError("replay attempted to start a process")


class ReplayRulesTests(unittest.TestCase):
    def test_rules_replay_no_execution_and_originals_preserved(self):
        bridge = RealRulesBridge()
        bridge.live["procs"] = [proc(sig={"status": "NotSigned", "signer": ""}, flags=[["low", "Unsigned binary"]], level=1),
                                proc(77, "2026-01-01T00:00:07.0000000+00:00", name="dl.exe",
                                     path=r"C:\Users\Public\Downloads\dl.exe", sig={"status": "Valid", "signer": "X"}, flags=[],
                                     level=-1)]
        with mock.patch.object(subprocess, "Popen", side_effect=_no_exec), mock.patch.object(subprocess, "run", side_effect=_no_exec), \
                mock.patch.object(os, "system", side_effect=_no_exec), history_env(legacy=bridge) as env:
            inv1 = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            inv2 = env.client.post("/investigations", {"target": {"type": "process", "pid": 77}}).json()["id"]
            before = env.client.get(f"/investigations/{inv2}/evidence").json()["items"]
            r = env.client.post(f"/investigations/{inv1}/replay", {"mode": "rules"})
            self.assertEqual(r.status, 202, r.body)
            self.assertFalse(r.json()["replay"]["executed_anything"])
            job = env.ctx.jobs.wait(r.json()["job"]["id"], timeout=10)
            self.assertEqual(job["state"], "completed", job)
            rp = env.client.get(f"/replays/{r.json()['replay']['id']}").json()
            self.assertEqual(rp["status"], "completed")
            self.assertTrue(rp["comparison"]["all_same"])
            self.assertEqual(rp["replayed"]["results"][0]["replayed"], [["low", "Unsigned binary"]])
            self.assertIsNotNone(rp["versions"]["legacy_source_digest"])

            # stored grading missing the staging-folder flag (e.g. captured under older rule code): replay reports the difference
            r = env.client.post(f"/investigations/{inv2}/replay", {"mode": "rules"})
            env.ctx.jobs.wait(r.json()["job"]["id"], timeout=10)
            rp = env.client.get(f"/replays/{r.json()['replay']['id']}").json()
            res = rp["replayed"]["results"][0]
            self.assertEqual(res["status"], "different")
            self.assertEqual(res["added"], [["med", "Runs from a user-writable staging folder"]])
            self.assertEqual(rp["comparison"]["changed_evidence"], [before[0]["id"]])
            after = env.client.get(f"/investigations/{inv2}/evidence").json()["items"]
            self.assertEqual([(e["id"], e["digest"]) for e in after], [(e["id"], e["digest"]) for e in before])
            self.assertEqual(env.client.get(f"/investigations/{inv2}").json()["rule_severity"]["level"], -1)
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("UPDATE hist_replay SET status = 'x' WHERE id = ?", (rp["id"],))
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("UPDATE hist_replay SET original = '{}' WHERE id = ?", (rp["id"],))
            hist = env.client.get(f"/investigations/{inv2}/history").json()
            self.assertEqual([x["id"] for x in hist["replays"]], [rp["id"]])
            tl = env.client.get(f"/investigations/{inv2}/timeline").json()
            self.assertTrue(any(i["kind"] == "replay.rules" for i in tl["items"]))

    def test_rules_replay_finding_and_unavailable(self):
        bridge = RealRulesBridge()
        bridge.modules["persistence"]["text"] = "=== WINLOGON ===\nShell=evil.exe\n"
        with mock.patch.object(subprocess, "Popen", side_effect=_no_exec), history_env(legacy=bridge) as env:
            inv = env.client.post("/investigations", {"target": {"type": "finding", "module": "persistence",
                                                                 "key": "Shell=evil.exe"}}).json()["id"]
            r = env.client.post(f"/investigations/{inv}/replay", {"mode": "rules"})
            env.ctx.jobs.wait(r.json()["job"]["id"], timeout=10)
            rp = env.client.get(f"/replays/{r.json()['replay']['id']}").json()
            res = rp["replayed"]["results"][0]
            self.assertIsNotNone(res["replayed"])
            self.assertIn(res["status"], ("same", "different"))
        with history_env() as env:  # FakeLegacyBridge exposes no rule functions
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            r = env.client.post(f"/investigations/{inv}/replay", {"mode": "rules"})
            self.assertEqual(r.status, 503)
            self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
            self.assertFalse(env.client.get("/features").json()["features"]["history.replay_rules"]["available"])

    def test_ai_replay_needs_ai_package(self):
        with history_env() as env:
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            r = env.client.post(f"/investigations/{inv}/replay", {"mode": "ai", "provider_id": "aip_x"})
            self.assertEqual(r.status, 503)
            self.assertEqual(r.json()["error"]["code"], "feature_unavailable")


class ReplayAITests(unittest.TestCase):
    def test_ai_replay_through_ai_package(self):
        transport = FakeTransport()
        with history_env(packages=[ai, history], transport=transport, protector=FakeProtector()) as env:
            p = env.client.post("/providers", {"name": "Local", "endpoint": "http://127.0.0.1:11434/v1", "default_model": "m1"}).json()
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()
            ref = inv["snapshot_evidence_id"]
            r = env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai"})
            self.assertEqual(r.status, 422)  # explicit provider required
            transport.responses.append(completion(verdict(ref)))
            r = env.client.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": p["id"]})
            env.ctx.jobs.wait(r.json()["job"]["id"], timeout=10)
            transport.responses.append(completion(verdict(ref, verdict="inconclusive", confidence="low")))
            r = env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai", "provider_id": p["id"], "model": "m2"})
            self.assertEqual(r.status, 202, r.body)
            job = env.ctx.jobs.wait(r.json()["job"]["id"], timeout=10)
            self.assertEqual(job["type"], "ai.explain")
            rp = env.client.get(f"/replays/{r.json()['replay']['id']}").json()
            self.assertEqual(rp["status"], "completed", rp)
            self.assertEqual(rp["original"]["analysis"]["verdict"], "suspicious")
            self.assertEqual(rp["replayed"]["verdict"], "inconclusive")
            self.assertFalse(rp["comparison"]["verdict_same"])
            self.assertFalse(rp["comparison"]["model_same"])
            self.assertEqual(len(transport.sent), 2)  # only the two explicit requests, to the local endpoint
            self.assertTrue(all(s.host in ("127.0.0.1", "localhost") for s in transport.sent))


if __name__ == "__main__":
    unittest.main()
