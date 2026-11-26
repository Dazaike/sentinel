"""QA (Agent 10 sub-audit): history package specifics.

PID reuse vs runtime identity (timeline/graph/history), replay never executes anything and preserves originals, AI replay
through cloud approval gates, recorder hot path non-blocking under a stuck worker / locked database / full queue,
watchlist and false-positive-journal input validation, approval-gated storage cleanup.

Synthetic data only; FakeTransport/FakeResolver; process-launch APIs patched to record and refuse. ``test_finding_*``
fail while the finding is open.
"""
import contextlib
import os
import sqlite3
import subprocess
import threading
import time
import unittest
from unittest import mock

import sentinel.ai as ai
import sentinel.history as history
import sentinel.rules as rules
from sentinel.history import hooks
from tests.ai.helpers import API_KEY, CLOUD, CLOUD_IP, FakeProtector, completion, verdict
from tests.history.helpers import approve, conn, feed, history_env, proc, rec
from tests.history.test_replay import RealRulesBridge
from tests.support import FakeResolver, FakeTransport

A_START = "2026-01-01T00:00:00.0000000+00:00"
B_START = "2026-01-01T00:00:30.0000000+00:00"
HOSTILE = "calc.exe & powershell -enc AAAA; start https://evil.example/x <script>alert(1)</script>"


@contextlib.contextmanager
def no_process_launch():
    calls = []

    def boom(name):
        def f(*a, **kw):
            calls.append(name)
            raise AssertionError(f"{name} called")
        return f

    patches = [mock.patch.object(subprocess, "Popen", side_effect=boom("subprocess.Popen")),
               mock.patch.object(subprocess, "run", side_effect=boom("subprocess.run")),
               mock.patch.object(subprocess, "call", side_effect=boom("subprocess.call")),
               mock.patch.object(os, "system", side_effect=boom("os.system")),
               mock.patch.object(os, "startfile", side_effect=boom("os.startfile"), create=True)]
    try:
        import ctypes
        _ = ctypes.windll.shell32
        patches.append(mock.patch.object(ctypes.windll.shell32, "ShellExecuteW", side_effect=boom("ShellExecuteW")))
    except (ImportError, AttributeError, OSError):
        pass
    for p in patches:
        p.start()
    try:
        yield calls
    finally:
        for p in reversed(patches):
            p.stop()


def ok(test, r, status=200):
    test.assertEqual(r.status, status, r.body[:800])
    return r.json()


# ------------------------------------------------------------------------------------------- identity / PID reuse

class PidReuseTests(unittest.TestCase):
    def _setup(self, env):
        old = proc(4242, A_START, name="old.exe", path=r"C:\Fixtures\old.exe")
        new = proc(4242, B_START, name="new.exe", path=r"C:\Fixtures\new.exe", ppid=4242)
        feed(env, [old], [conn(4242, ra="203.0.113.66", rp=8080)])
        feed(env, [old], [conn(4242, ra="203.0.113.66", rp=8080)])
        feed(env, [new], [conn(4242, ra="203.0.113.77", rp=443)])
        env.legacy.live["procs"] = [new]
        env.legacy.live["conns"] = [conn(4242, ra="203.0.113.77", rp=443)]
        return ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)["id"]

    def test_ok_pid_reuse_never_same_identity_in_timeline(self):
        with history_env() as env:
            inv = self._setup(env)
            tl = ok(self, env.client.get(f"/investigations/{inv}/timeline?limit=200"))
            self.assertEqual(tl["identity"]["key"], f"proc:4242:{B_START}")
            old_items = [i for i in tl["items"] if (i["process"] or {}).get("created") == A_START]
            self.assertTrue(old_items, "old process should be visible as a PID-reuse warning")
            for i in old_items:
                self.assertNotEqual(i["relation"], "same_identity", i)
            for i in tl["items"]:
                if i["relation"] == "same_identity" and i["process"]:
                    self.assertEqual(i["process"]["created"], B_START, i)
                self.assertNotIn("203.0.113.66", i["summary"] if i["relation"] == "same_identity" else "")
            self.assertTrue(any((i["correlation"] or {}).get("basis") == "pid_reuse_different_process" for i in old_items))

    def test_ok_pid_reuse_history_and_graph(self):
        with history_env() as env:
            inv = self._setup(env)
            h = ok(self, env.client.get(f"/investigations/{inv}/history"))
            self.assertEqual(h["identity"]["key"], f"proc:4242:{B_START}")
            self.assertEqual([x["key"] for x in h["pid_reuse"]], [f"proc:4242:{A_START}"])
            g = ok(self, env.client.get(f"/investigations/{inv}/graph?depth=4&limit=500"))
            root, old = f"process:proc:4242:{B_START}", f"process:proc:4242:{A_START}"
            self.assertEqual(g["root"], root)
            for e in g["edges"]:
                self.assertFalse({e["from"], e["to"]} == {root, old}, e)  # never linked (incl. bogus parent_of via PPID=own PID)
            for e in g["edges"]:
                if e["type"] == "owns_connection":
                    self.assertNotEqual(e["from"] == root and "203.0.113.66" in e["to"], True, e)
            rows = env.ctx.db.query("SELECT key FROM hist_process WHERE pid = 4242 ORDER BY key")
            self.assertEqual(len(rows), 2)

    def test_ok_pid_only_identity_never_same_identity(self):
        """Processes without creation time: timeline never claims same_identity (documented pid_only quality)."""
        with history_env() as env:
            p = proc(4242, None, name="svc.exe", path=r"C:\Fixtures\svc.exe")
            feed(env, [p])
            feed(env, [])
            feed(env, [p])  # a restarted process with the same PID/name/path is indistinguishable
            env.legacy.live["procs"] = [p]
            inv = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)["id"]
            tl = ok(self, env.client.get(f"/investigations/{inv}/timeline"))
            self.assertEqual(tl["identity"]["quality"], "pid_only")
            self.assertEqual([i for i in tl["items"] if i["relation"] == "same_identity"], [])
            self.assertTrue(any("creation time is unknown" in x for x in tl["limitations"]))


# --------------------------------------------------------------------------------------------------------- replay

class ReplayTests(unittest.TestCase):
    def test_ok_rules_replay_executes_nothing_with_hostile_records(self):
        bridge = RealRulesBridge()
        bridge.live["procs"] = [proc(name="calc.exe", path=r"C:\Users\Public\Downloads\calc.exe", cmd=HOSTILE, title=HOSTILE)]
        transport, resolver = FakeTransport(), FakeResolver({})
        with no_process_launch() as launches, history_env(legacy=bridge, transport=transport, resolver=resolver) as env:
            inv = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)["id"]
            before_ev = [(e["id"], e["digest"]) for e in ok(self, env.client.get(f"/investigations/{inv}/evidence"))["items"]]
            before_inv = ok(self, env.client.get(f"/investigations/{inv}"))
            r = ok(self, env.client.post(f"/investigations/{inv}/replay", {"mode": "rules"}), 202)
            self.assertFalse(r["estimate"]["executes_anything"])
            job = env.ctx.jobs.wait(r["job"]["id"], timeout=10)
            self.assertEqual(job["state"], "completed", job)
            rp = ok(self, env.client.get(f"/replays/{r['replay']['id']}"))
            self.assertFalse(rp["executed_anything"])
            after_ev = [(e["id"], e["digest"]) for e in ok(self, env.client.get(f"/investigations/{inv}/evidence"))["items"]]
            self.assertEqual(after_ev, before_ev)  # originals preserved, replay adds no evidence
            after_inv = ok(self, env.client.get(f"/investigations/{inv}"))
            self.assertEqual((after_inv["rule_severity"], after_inv["revision"]), (before_inv["rule_severity"], before_inv["revision"]))
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("DELETE FROM hist_replay WHERE id = ?", (rp["id"],))
            self.assertEqual(launches, [])
            self.assertEqual(transport.sent, [])
            self.assertEqual(resolver.calls, [])

    def _cloud_env(self, transport, resolver):
        return history_env(packages=[ai, history], transport=transport, resolver=resolver, protector=FakeProtector())

    def test_ok_ai_replay_cloud_requires_approval_and_preserves_original(self):
        transport, resolver = FakeTransport(), FakeResolver({"api.cloud.test": [CLOUD_IP]})
        with no_process_launch() as launches, self._cloud_env(transport, resolver) as env:
            env.ctx.settings.set("network.outbound_enabled", True)
            p = ok(self, env.client.post("/providers", {"name": "C", "endpoint": CLOUD, "default_model": "cm", "api_key": API_KEY}), 201)
            local = ok(self, env.client.post("/providers", {"name": "L", "endpoint": "http://127.0.0.1:11434/v1", "default_model": "lm"}), 201)
            inv = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)
            ref = inv["snapshot_evidence_id"]
            # original local analysis
            transport.responses.append(completion(verdict(ref)))
            j = ok(self, env.client.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": local["id"]}), 202)
            j = env.ctx.jobs.wait(j["job"]["id"], timeout=10)
            orig_id = [x["id"] for x in j["result_refs"] if x["kind"] == "analysis"][0]
            orig = ok(self, env.client.get(f"/analysis/{orig_id}"))
            orig_ev = [(e["id"], e["digest"]) for e in ok(self, env.client.get(f"/investigations/{inv['id']}/evidence"))["items"]]
            sent0 = len(transport.sent)
            # cloud replay without approval: refused, nothing sent
            r = env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai", "provider_id": p["id"]})
            self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_required"))
            self.assertEqual(len(transport.sent), sent0)
            # approval for another investigation is refused
            other = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)
            est = ok(self, env.client.post("/analysis/estimate", {"investigation_id": other["id"], "provider_id": p["id"]}))["estimate"]
            wrong = ok(self, env.client.post("/approvals", est["approval_request"]), 201)["approval"]["id"]
            r = env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai", "provider_id": p["id"], "approval_id": wrong})
            self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_invalid"))
            self.assertEqual(len(transport.sent), sent0)
            # approved: exactly one request to the approved host
            est = ok(self, env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": p["id"]}))["estimate"]
            apv = ok(self, env.client.post("/approvals", est["approval_request"]), 201)["approval"]["id"]
            transport.responses.append(completion(verdict(ref, verdict="inconclusive", confidence="low")))
            r = ok(self, env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai", "provider_id": p["id"], "approval_id": apv}), 202)
            env.ctx.jobs.wait(r["job"]["id"], timeout=10)
            self.assertEqual([s.host for s in transport.sent[sent0:]], ["api.cloud.test"])
            rp = ok(self, env.client.get(f"/replays/{r['replay']['id']}"))
            self.assertEqual(rp["original"]["analysis"]["analysis_id"], orig_id)
            self.assertFalse(rp["comparison"]["verdict_same"])
            # reused approval: no second cloud request
            env.client.post(f"/investigations/{inv['id']}/replay", {"mode": "ai", "provider_id": p["id"], "approval_id": apv})
            time.sleep(0.2)
            self.assertEqual(len(transport.sent), sent0 + 1)
            # original analysis and evidence unchanged
            self.assertEqual(ok(self, env.client.get(f"/analysis/{orig_id}")), orig)
            now_ev = {e["id"]: e["digest"] for e in ok(self, env.client.get(f"/investigations/{inv['id']}/evidence"))["items"]}
            for eid, dg in orig_ev:
                self.assertEqual(now_ev[eid], dg)
            self.assertEqual(launches, [])


# ------------------------------------------------------------------------------------------------------ recorder

class RecorderNonBlockingTests(unittest.TestCase):
    SNAP = ([proc(i, A_START) for i in range(1, 301)], [conn(i) for i in range(1, 301)])

    def _assert_fast_drops(self, env, r):
        st0 = dict(r.stats)
        worst = 0.0
        for _ in range(300):
            t = time.perf_counter()
            res = hooks.record_live(env.app, *self.SNAP, time.time())
            worst = max(worst, time.perf_counter() - t)
            self.assertFalse(res)
        for call in (lambda: hooks.record_module(env.app, "autoruns", {"id": "autoruns"}),
                     lambda: hooks.record_live_error(env.app, "boom")):
            t = time.perf_counter()
            self.assertFalse(call())
            worst = max(worst, time.perf_counter() - t)
        self.assertLess(worst, 0.05, f"hook blocked for {worst:.3f}s")
        self.assertGreaterEqual(r.stats["dropped_full"] - st0["dropped_full"], 302)

    def test_ok_hooks_never_block_with_stuck_worker_and_full_queue(self):
        with history_env() as env:
            r = rec(env)
            self.assertEqual(r.q.maxsize, 16)  # bounded
            r.min_interval_s = 0
            r._lock.acquire()  # worker gets stuck inside process()
            try:
                self.assertTrue(hooks.record_live(env.app, *self.SNAP, time.time()))
                deadline = time.time() + 2
                while r.q.qsize() and time.time() < deadline:
                    time.sleep(0.01)
                while r.q.qsize() < r.q.maxsize:
                    r.q.put_nowait(("live", [], [], time.time()))
                self._assert_fast_drops(env, r)
            finally:
                r._lock.release()
            self.assertTrue(r.drain(10))
            self.assertTrue(r.alive)

    def test_ok_hooks_never_block_with_locked_database(self):
        with history_env() as env:
            r = rec(env)
            r.min_interval_s = 0
            locker = sqlite3.connect(os.path.join(env.data_dir, "sentinel.db"), timeout=1, isolation_level=None, check_same_thread=False)
            locker.execute("BEGIN EXCLUSIVE")
            try:
                for _ in range(r.q.maxsize + 2):
                    hooks.record_live(env.app, *self.SNAP, time.time())
                self._assert_fast_drops(env, r)
            finally:
                locker.execute("ROLLBACK")
                locker.close()
            r.drain(30)
            self.assertTrue(r.alive)

    def test_ok_hooks_inert_without_app(self):
        t = time.perf_counter()
        self.assertFalse(hooks.record_live(None, [], [], 0))
        self.assertFalse(hooks.record_module(None, "x", {}))
        self.assertFalse(hooks.record_live_error(None, "x"))
        self.assertLess(time.perf_counter() - t, 0.05)


# --------------------------------------------------------------------------------------- watchlists / FP journal

class WatchlistValidationTests(unittest.TestCase):
    BAD = [("path", "C:\\Fixtures\\*"), ("path", "Fixtures\\x.exe"), ("path", "C:\\Fixtures\\?.exe"), ("name", "*.exe"),
           ("name", "a\\b.exe"), ("name", ""), ("ip", "0.0.0.0/0"), ("ip", "*"), ("ip", "203.0.113.*"), ("host", "*"),
           ("host", "*.*"), ("host", "com"), ("host", "evil.example/*"), ("host", "a.*.example"), ("port", "0"), ("port", "65536"),
           ("port", "1-65535"), ("port", "*"), ("sha256", "abc"), ("sha256", "*"), ("signer", "*"), ("signer", "Micro*"),
           ("signer", "x" * 301)]

    def test_ok_wildcards_and_malformed_values_rejected(self):
        with history_env(packages=[history, rules]) as env:
            for kind, value in self.BAD:
                r = env.client.post("/watchlists", {"name": "w", "kind": kind, "value": value})
                self.assertEqual(r.status, 422, (kind, value, r.body[:200]))
            for body in ({"name": "w", "kind": "regex", "value": ".*"}, {"name": "w", "kind": "ip", "value": "203.0.113.1", "action": "kill"},
                         {"name": "", "kind": "ip", "value": "203.0.113.1"}, {"name": "w", "kind": "path", "value": "C:\\" + "a" * 1100}):
                self.assertEqual(env.client.post("/watchlists", body).status, 422, body)
            self.assertEqual(ok(self, env.client.get("/watchlists"))["items"], [])

    def test_ok_watchlist_has_no_side_effects(self):
        transport, resolver = FakeTransport(), FakeResolver({})
        with no_process_launch() as launches, history_env(packages=[history, rules], transport=transport, resolver=resolver) as env:
            feed(env, [proc(name=HOSTILE[:50])], [conn()])
            excl = env.legacy.exclusions()
            w = ok(self, env.client.post("/watchlists", {"name": "<script>alert(1)</script>", "kind": "ip", "value": "203.0.113.10",
                                                         "note": HOSTILE}), 201)
            self.assertGreaterEqual(w["retroactive_hits"], 1)
            self.assertEqual(env.legacy.exclusions(), excl)
            self.assertEqual(env.ctx.db.query("SELECT * FROM rule_exceptions"), [])
            self.assertEqual(transport.sent, [])
            self.assertEqual(resolver.calls, [])
            self.assertEqual(launches, [])
            self.assertEqual(env.client.post("/watchlists", {"name": "dup", "kind": "ip", "value": "203.0.113.10"}).status, 409)

    def test_finding_watchlist_host_accepts_tld_wide_wildcard(self):
        """Expected (docs/api/history.md: values are exact; only host accepts a leading '*.'): a wildcard that covers an entire
        TLD ('*.com') is too broad to be a meaningful exact watch and should be rejected like '*'. Actual: '*.com' is accepted
        (HOST_RE + 'at least one dot' check). Local notification only; no trust/allowlist effect."""
        with history_env() as env:
            r = env.client.post("/watchlists", {"name": "w", "kind": "host", "value": "*.com"})
            self.assertEqual(r.status, 422, r.body[:200])


class FpReviewValidationTests(unittest.TestCase):
    def test_ok_review_validation(self):
        with history_env(packages=[history, rules]) as env:
            inv = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)
            other = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)
            cases = [
                ({"investigation_id": inv["id"], "decision": "approve_and_whitelist"}, None),
                ({"investigation_id": inv["id"], "decision": "false_positive", "evidence_refs": [other["snapshot_evidence_id"]]},
                 "foreign_evidence"),
                ({"investigation_id": inv["id"], "decision": "false_positive", "evidence_refs": ["ev_" + "0" * 28]}, "unknown_evidence"),
                ({"investigation_id": inv["id"], "decision": "false_positive", "supersedes": "hfp_" + "0" * 28}, "unknown_review"),
                ({"investigation_id": inv["id"], "decision": "false_positive", "rule_id": "proc.*"}, None),
                ({"decision": "false_positive"}, "required"),
                ({"investigation_id": inv["id"], "decision": "false_positive", "apply": True}, None),
                ({"investigation_id": inv["id"], "decision": "false_positive", "note": "x" * 4001}, None),
                ({"investigation_id": "inv_" + "0" * 28, "decision": "false_positive"}, None),
            ]
            for body, code in cases:
                r = env.client.post("/fp-reviews", body)
                self.assertIn(r.status, (404, 422), (body, r.body[:200]))
                if code:
                    self.assertIn(code, {e["code"] for e in r.json()["error"]["details"]["errors"]}, r.body[:300])
            sev = ok(self, env.client.get(f"/investigations/{inv['id']}"))["rule_severity"]
            rv = ok(self, env.client.post("/fp-reviews", {"investigation_id": inv["id"], "decision": "false_positive",
                                                          "rule_id": "proc.unsigned", "note": HOSTILE,
                                                          "evidence_refs": [inv["snapshot_evidence_id"]]}), 201)
            self.assertEqual(ok(self, env.client.get(f"/investigations/{inv['id']}"))["rule_severity"], sev)
            self.assertEqual(env.ctx.db.query("SELECT * FROM rule_exceptions"), [])
            self.assertEqual(env.ctx.db.query("SELECT * FROM rule_proposals"), [])
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("UPDATE hist_fp_review SET decision = 'true_positive' WHERE id = ?", (rv["id"],))
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("DELETE FROM hist_fp_review WHERE id = ?", (rv["id"],))


# ---------------------------------------------------------------------------------------------- storage cleanup

class StorageCleanupTests(unittest.TestCase):
    def test_ok_cleanup_approval_gates_and_scope(self):
        with history_env() as env:
            feed(env, [proc()], [conn()])
            inv = ok(self, env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)["id"]
            ok(self, env.client.post("/fp-reviews", {"investigation_id": inv, "decision": "needs_more_info"}), 201)
            env.ctx.clock.advance(100 * 86400)
            kept = {t: env.ctx.db.scalar(f"SELECT COUNT(*) FROM {t}") for t in ("evidence", "investigations", "hist_fp_review", "audit")}
            r = env.client.post("/storage/cleanup", {})
            self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_required"))
            # future cutoff cannot even be approved
            r = env.client.post("/approvals", {"action": "history.storage_cleanup", "target": {"scope": "history"},
                                               "params": {"before": "2099-01-01"}, "confirm": True})
            self.assertEqual(r.status, 422, r.body[:200])
            # approval for one cutoff cannot be used with another
            apv = approve(env, "history.storage_cleanup", {"scope": "history"}, {"before": "2026-02-01"})
            r = env.client.post("/storage/cleanup", {"approval_id": apv, "before": "2026-03-01"})
            self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_invalid"))
            # wrong action's approval
            apv2 = approve(env, "history.export_raw", {"investigation_id": inv}, {"format": "md"})
            r = env.client.post("/storage/cleanup", {"approval_id": apv2})
            self.assertEqual(r.status, 403)
            apv = approve(env, "history.storage_cleanup", {"scope": "history"}, {})
            res = ok(self, env.client.post("/storage/cleanup", {"approval_id": apv}))
            self.assertGreater(res["total"], 0)
            r = env.client.post("/storage/cleanup", {"approval_id": apv})
            self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "consumed"))
            now = {t: env.ctx.db.scalar(f"SELECT COUNT(*) FROM {t}") for t in kept}
            for t in ("evidence", "investigations", "hist_fp_review"):
                self.assertEqual(now[t], kept[t], t)
            self.assertGreaterEqual(now["audit"], kept["audit"])
            self.assertTrue(env.ctx.db.query("SELECT * FROM audit WHERE action = 'history.storage.cleanup'"))
            self.assertTrue(rec(env).alive)


if __name__ == "__main__":
    unittest.main()
