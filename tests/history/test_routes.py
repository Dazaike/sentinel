"""FP journal, watchlist routes, detector health, storage/retention, composition and idle behaviour."""
import sqlite3
import time
import unittest

import sentinel.ai as ai
import sentinel.history as history
import sentinel.intel as intel
import sentinel.rules as rules
from tests.history.helpers import SHA_A, approve, conn, feed, history_env, proc, rec
from tests.history.test_recorder import autoruns
from tests.support import FakeResolver, FakeTransport


class FpReviewTests(unittest.TestCase):
    def test_journal_append_only(self):
        with history_env() as env:
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()
            r = env.client.post("/fp-reviews", {"investigation_id": inv["id"], "decision": "false_positive", "rule_id": "proc.unsigned",
                                                "note": "internal tool", "evidence_refs": [inv["snapshot_evidence_id"]]})
            self.assertEqual(r.status, 201, r.body)
            first = r.json()
            r = env.client.post("/fp-reviews", {"investigation_id": inv["id"], "decision": "true_positive", "supersedes": first["id"]})
            self.assertEqual(r.status, 201)
            items = env.client.get(f"/fp-reviews?investigation_id={inv['id']}").json()["items"]
            self.assertEqual([i["decision"] for i in items], ["true_positive", "false_positive"])
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("UPDATE hist_fp_review SET decision = 'x'")
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("DELETE FROM hist_fp_review")
            self.assertEqual(env.client.post("/fp-reviews", {"decision": "false_positive"}).status, 422)
            self.assertEqual(env.client.post("/fp-reviews", {"investigation_id": inv["id"], "decision": "false_positive",
                                                             "evidence_refs": ["ev_" + "0" * 28]}).status, 422)
            hist = env.client.get(f"/investigations/{inv['id']}/history").json()
            self.assertEqual(len(hist["fp_reviews"]), 2)
            # a review never changes rule severity
            self.assertEqual(env.client.get(f"/investigations/{inv['id']}").json()["rule_severity"], inv["rule_severity"])


class WatchlistRouteTests(unittest.TestCase):
    def test_host_wildcard_needs_a_registrable_name_beyond_the_public_suffix(self):
        """QA-50: '*.co.uk' watches a whole registry, like '*.com'."""
        with history_env() as env:
            for v in ("*.com", "*.co.uk", "*.COM.AU", "*.ne.jp", "*.org.br.", "*.github.io", "*.blogspot.com"):
                r = env.client.post("/watchlists", {"name": "w", "kind": "host", "value": v})
                self.assertEqual(r.status, 422, (v, r.body[:200]))
            for v in ("*.example.co.uk", "*.example.com.au", "*.example.com", "*.example.test", "*.user.github.io",
                      "co.uk", "*.kyoto.jp"):
                r = env.client.post("/watchlists", {"name": "w", "kind": "host", "value": v})
                self.assertEqual(r.status, 201, (v, r.body[:200]))

    def test_crud(self):
        with history_env() as env:
            w = env.client.post("/watchlists", {"name": "hash", "kind": "sha256", "value": "A" * 64}).json()
            self.assertEqual(env.client.post("/watchlists", {"name": "dup", "kind": "sha256", "value": "a" * 64}).status, 409)
            self.assertEqual(env.client.get("/watchlists").json()["page"]["total"], 1)
            r = env.client.post(f"/watchlists/{w['id']}/delete", {})
            self.assertEqual(r.json()["status"], "deleted")
            self.assertEqual(env.client.post(f"/watchlists/{w['id']}/delete", {}).status, 409)
            self.assertEqual(env.client.get("/watchlists").json()["page"]["total"], 0)
            self.assertEqual(env.client.get("/watchlists?include_deleted=true").json()["page"]["total"], 1)
            for bad in ({"kind": "port", "value": "70000"}, {"kind": "ip", "value": "1.2.3"}, {"kind": "sha256", "value": "zz"},
                        {"kind": "regex", "value": ".*"}, {"kind": "name", "value": "*.exe"}, {"kind": "host", "value": "*.com"},
                        {"kind": "host", "value": "*.test."}, {"kind": "host", "value": "*"}, {"kind": "host", "value": "localhost"}):
                self.assertEqual(env.client.post("/watchlists", {"name": "b", **bad}).status, 422, bad)
            env.client.post("/watchlists", {"name": "host", "kind": "host", "value": "*.example.test"})
            feed(env, [proc()], [conn(host="a.example.test")])
            hits = env.client.get("/watchlists/hits?after=0").json()
            self.assertEqual(len(hits["items"]), 1)
            self.assertEqual(hits["next_after"], hits["items"][0]["seq"])
            self.assertEqual(env.client.get(f"/watchlists/hits?after={hits['next_after']}").json()["items"], [])


class HealthStorageTests(unittest.TestCase):
    def test_detector_health(self):
        with history_env() as env:
            h = env.client.get("/detectors/health").json()
            live = next(d for d in h["detectors"] if d["id"] == "live")
            self.assertEqual(live["status"], "never")
            persistence = next(d for d in h["detectors"] if d["id"] == "module:persistence")
            self.assertEqual(persistence["status"], "ok")  # lazily recorded from module_raw
            feed(env, [proc()])
            feed(env, [proc()], advance=200)
            feed(env, [proc()], advance=3)
            env.legacy.modules["autoruns"] = {**autoruns("c" * 64), "status": "error", "error": "Interrupted (server restarted)"}
            h = env.client.get("/detectors/health").json()
            live = next(d for d in h["detectors"] if d["id"] == "live")
            self.assertEqual(live["status"], "ok")
            self.assertEqual(len(live["gaps"]), 1)
            self.assertGreater(live["coverage_ratio"], 0)
            ar = next(d for d in h["detectors"] if d["id"] == "module:autoruns")
            self.assertEqual((ar["status"], ar["reason"]), ("error", "Interrupted (server restarted)"))
            env.ctx.clock.advance(600)
            self.assertEqual(next(d for d in env.client.get("/detectors/health").json()["detectors"] if d["id"] == "live")["status"],
                             "stale")

    def test_storage_and_cleanup_requires_approval(self):
        with history_env() as env:
            feed(env, [proc()], [conn()])
            env.ctx.clock.advance(200 * 86400)
            feed(env, [proc(99, "2026-07-01T00:00:00.0000000+00:00", name="new.exe", path=r"C:\Fixtures\new.exe")])
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            env.client.post("/fp-reviews", {"investigation_id": inv, "decision": "inconclusive"})
            s = env.client.get("/storage").json()
            self.assertGreater(s["database"]["size_bytes"], 0)
            self.assertEqual(s["retention"]["days"], 90)
            self.assertGreater(s["retention"]["eligible"]["hist_process"], 0)
            r = env.client.post("/storage/cleanup", {})
            self.assertEqual(r.status, 403)
            self.assertEqual(r.json()["error"]["code"], "approval_required")
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process"), 2)
            req = r.json()["error"]["details"]["approval_request"]
            apv = approve(env, req["action"], req["target"], req["params"])
            # data changing after approval invalidates it (bound to the exact row counts)
            env.ctx.clock.advance(1)
            r = env.client.post("/storage/cleanup", {"approval_id": apv, "before": req["params"]["before"]})
            self.assertEqual(r.status, 200, r.body)
            self.assertGreater(r.json()["deleted"]["hist_process"], 0)
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process WHERE name = 'new.exe'"), 1)
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_fp_review"), 1)
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM evidence WHERE investigation_id = ?", (inv,)), 1)
            r = env.client.post("/storage/cleanup", {"approval_id": apv, "before": req["params"]["before"]})
            self.assertEqual(r.status, 403)
            # recording keeps working after cleanup (in-memory state reset)
            feed(env, [proc()])
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process WHERE pid = 4242"), 1)

    def test_cleanup_approval_stale_when_rows_change(self):
        with history_env() as env:
            feed(env, [proc()])
            env.ctx.clock.advance(100 * 86400)
            apv = approve(env, "history.storage_cleanup", {"scope": "history"}, {})
            feed(env, [proc(5, None, name="late.exe")], advance=0)  # not older than cutoff: counts unchanged
            rec(env).process_module("autoruns", autoruns("d" * 64, finished="2026-01-01T01:00:00"))  # old scan: counts change
            r = env.client.post("/storage/cleanup", {"approval_id": apv})
            self.assertEqual(r.status, 403)
            self.assertEqual(r.json()["error"]["details"]["reason"], "changed")

    def test_cleanup_binder_requires_history_scope_target(self):
        with history_env() as env:
            for target in ({}, {"scope": "all"}, {"scope": "history", "extra": 1}, {"investigation_id": "inv_" + "0" * 28}):
                r = env.client.post("/approvals", {"action": "history.storage_cleanup", "target": target, "params": {},
                                                   "confirm": True})
                self.assertEqual(r.status, 422, (target, r.body[:200]))
            approve(env, "history.storage_cleanup", {"scope": "history"}, {})


class CompositionTests(unittest.TestCase):
    def test_with_all_merged_packages_and_idle_no_outbound(self):
        transport, resolver = FakeTransport(), FakeResolver({})
        with history_env(packages=[intel, ai, rules, history], transport=transport, resolver=resolver) as env:
            health = env.client.get("/health").json()
            self.assertTrue(all(p["ok"] for p in health["packages"]), health["packages"])
            feats = env.client.get("/features").json()
            self.assertIn("history.timeline", feats["features"])
            acts = {a["name"]: a for a in feats["actions"]}
            for a in ("history.baseline_approve", "history.export_raw", "history.storage_cleanup"):
                self.assertTrue(acts[a]["has_binder"], a)
            feed(env, [proc()], [conn()])
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            for path in (f"/investigations/{inv}/timeline", f"/investigations/{inv}/history", f"/investigations/{inv}/graph",
                         "/baselines", "/watchlists", "/watchlists/hits", "/detectors/health", "/fp-reviews", "/storage"):
                r = env.client.get(path)
                self.assertEqual(r.status, 200, (path, r.body))
            env.client.post("/baselines", {"name": "ws"})
            env.client.post(f"/investigations/{inv}/export", {"format": "html"})
            time.sleep(0.5)  # idle: the recorder worker is running
            self.assertEqual(transport.sent, [])
            self.assertEqual(resolver.calls, [])
            self.assertFalse([a for a in env.ctx.audit.list(category="outbound")[0]])

    def test_rule_journal_in_timeline_and_history(self):
        with history_env(packages=[rules, history]) as env:
            feed(env, [proc()])
            rec(env).process_module("autoruns", autoruns(SHA_A))
            env.ctx.db.execute("INSERT INTO rule_events(id, at, type, proposal_id, exception_id, rule_id, sha256, rule_revision, actor,"
                               " request_id, details) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                               ("revt_fixture", "2026-01-01T00:00:30.000Z", "accepted", "rprop_x", "rexc_x", "proc.unsigned", SHA_A,
                                "rev", "user", None, "{}"))
            env.ctx.db.execute("INSERT INTO rule_events(id, at, type, proposal_id, exception_id, rule_id, sha256, rule_revision, actor,"
                               " request_id, details) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                               ("revt_other", "2026-01-01T00:00:31.000Z", "accepted", "rprop_y", "rexc_y", "proc.unsigned", "e" * 64,
                                "rev", "user", None, "{}"))
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            hist = env.client.get(f"/investigations/{inv}/history").json()
            self.assertEqual([(e["id"], e["basis"]) for e in hist["rule_events"]], [("revt_fixture", "same_sha256")])
            tl = env.client.get(f"/investigations/{inv}/timeline").json()
            self.assertEqual([i["history_ref"] for i in tl["items"] if i["kind"] == "rules.accepted"], ["revt_fixture"])

    def test_requires_auth(self):
        with history_env() as env:
            self.assertEqual(env.client.get("/storage", auth=False).status, 401)
            self.assertEqual(env.client.get("/storage", headers={"Origin": "http://evil.example"}).status, 403)


if __name__ == "__main__":
    unittest.main()
