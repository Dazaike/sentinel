"""Baselines: draft -> approval (history.baseline_approve) -> compare; nothing is ever trusted or applied."""
import sqlite3
import unittest

from tests.history.helpers import SHA_A, SHA_B, approve, conn, feed, history_env, proc, rec
from tests.history.test_recorder import autoruns


def seed(env):
    feed(env, [proc(), proc(100, "2026-01-01T00:00:01.0000000+00:00", name="tool.exe", path=r"C:\Fixtures\tool.exe")],
         [conn(), conn(100, st="Listen", la="0.0.0.0", lp=8080, ra="", rp=0, public=False)])
    rec(env).process_module("autoruns", autoruns(SHA_A, finished="2026-01-01T01:00:00"))


class BaselineTests(unittest.TestCase):
    def test_draft_approve_compare(self):
        with history_env() as env:
            seed(env)
            excl_before = env.legacy.exclusions()
            r = env.client.post("/baselines", {"name": "workstation", "window_days": 7})
            self.assertEqual(r.status, 201, r.body)
            b = r.json()
            self.assertEqual((b["status"], b["version"], b["trusted"]), ("draft", 1, False))
            self.assertEqual(b["counts"]["executables"], 2)
            self.assertEqual(b["counts"]["autoruns"], 1)
            self.assertEqual(b["counts"]["network"], 2)
            items = env.client.get(f"/baselines/{b['id']}/items?limit=200").json()
            self.assertEqual(items["page"]["total"], b["item_count"])

            # approval is required, bound to the action and content; nothing auto-trusted
            r = env.client.post(f"/baselines/{b['id']}/approve", {})
            self.assertEqual(r.status, 403)
            self.assertEqual(r.json()["error"]["code"], "approval_required")
            self.assertEqual(env.client.get(f"/baselines/{b['id']}").json()["status"], "draft")
            wrong = approve(env, "history.export_raw", {"investigation_id": env.client.post(
                "/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]}, {"format": "json"})
            r = env.client.post(f"/baselines/{b['id']}/approve", {"approval_id": wrong})
            self.assertEqual(r.json()["error"]["details"]["reason"], "wrong_action")
            apv = approve(env, "history.baseline_approve", {"baseline_id": b["id"]})
            r = env.client.post(f"/baselines/{b['id']}/approve", {"approval_id": apv})
            self.assertEqual(r.status, 200, r.body)
            self.assertEqual(r.json()["status"], "approved")
            self.assertFalse(r.json()["trusted"])
            r = env.client.post(f"/baselines/{b['id']}/approve", {"approval_id": apv})  # replay
            self.assertEqual(r.status, 409)
            # approving changed no exclusion, rule or grading
            self.assertEqual(env.legacy.exclusions(), excl_before)
            self.assertNotIn("rules", env.ctx.services)

            # content is immutable once stored
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("UPDATE hist_baseline SET items = '[]' WHERE id = ?", (b["id"],))
            with self.assertRaises(sqlite3.Error):
                env.ctx.db.execute("DELETE FROM hist_baseline WHERE id = ?", (b["id"],))

            # new observations: added process, removed process, autorun hash changed
            env.ctx.clock.advance(2 * 86400)  # tool.exe is not observed within the 1-day comparison window
            feed(env, [proc(), proc(200, "2026-01-01T02:00:00.0000000+00:00", name="new.exe", path=r"C:\Fixtures\new.exe")],
                 [conn()])
            rec(env).process_module("autoruns", autoruns(SHA_B, finished="2026-01-02T23:00:00"))
            cmp_ = env.client.post(f"/baselines/{b['id']}/compare", {"window_days": 1}).json()
            added = {i["key"] for i in cmp_["added"]}
            self.assertIn(r"exe:c:\fixtures\new.exe", added)
            removed = {i["key"] for i in cmp_["removed"]}
            self.assertIn(r"exe:c:\fixtures\tool.exe", removed)
            ch = [c for c in cmp_["changed"] if c["scope"] == "autoruns"]
            self.assertEqual(len(ch), 1)
            kinds = {x["kind"] for x in ch[0]["changes"]}
            self.assertIn("hash_changed", kinds)
            exe = [c for c in cmp_["changed"] if c["key"] == r"exe:c:\fixtures\sample.exe"]
            self.assertTrue(exe and any(x["kind"] == "hash_changed" for x in exe[0]["changes"]))
            self.assertIn("Nothing was trusted", cmp_["limitations"][-1])

    def test_versions_supersede_and_draft_compare_warns(self):
        with history_env() as env:
            seed(env)
            b1 = env.client.post("/baselines", {"name": "ws", "scope": ["executables"]}).json()
            env.client.post(f"/baselines/{b1['id']}/approve", {"approval_id": approve(env, "history.baseline_approve",
                                                                                     {"baseline_id": b1["id"]})})
            b2 = env.client.post("/baselines", {"name": "ws", "scope": ["executables"]}).json()
            self.assertEqual(b2["version"], 2)
            c = env.client.post(f"/baselines/{b2['id']}/compare", {}).json()
            self.assertTrue(any("has not been approved" in x for x in c["limitations"]))
            env.client.post(f"/baselines/{b2['id']}/approve", {"approval_id": approve(env, "history.baseline_approve",
                                                                                     {"baseline_id": b2["id"]})})
            self.assertEqual(env.client.get(f"/baselines/{b1['id']}").json()["status"], "superseded")
            self.assertEqual(env.client.get("/baselines?status=approved").json()["page"]["total"], 1)
            r = env.client.post("/approvals", {"action": "history.baseline_approve", "target": {"baseline_id": b1["id"]},
                                               "params": {}, "confirm": True})
            self.assertEqual(r.status, 409)  # superseded baselines cannot be approved again

    def test_approval_bound_to_content(self):
        with history_env() as env:
            seed(env)
            b = env.client.post("/baselines", {"name": "ws"}).json()
            apv = approve(env, "history.baseline_approve", {"baseline_id": b["id"]})
            other = env.client.post("/baselines", {"name": "other"}).json()
            r = env.client.post(f"/baselines/{other['id']}/approve", {"approval_id": apv})
            self.assertEqual(r.status, 403)
            self.assertEqual(r.json()["error"]["code"], "approval_invalid")

    def test_not_rechecked_is_not_removed(self):
        with history_env() as env:
            seed(env)
            b = env.client.post("/baselines", {"name": "ws", "scope": ["autoruns"]}).json()
            c = env.client.post(f"/baselines/{b['id']}/compare", {}).json()
            self.assertEqual(c["removed"], [])
            self.assertEqual(c["added"], [])

    def test_stale_exclusions(self):
        with history_env() as env:
            env.legacy.excl = [{"id": "e1", "kind": "process", "value": "sample.exe"},
                               {"id": "e2", "kind": "process", "value": r"C:\Gone\old.exe"},
                               {"id": "e3", "kind": "host", "value": "*.example.test"},
                               {"id": "e4", "kind": "finding", "module": "tasks", "value": "never"}]
            seed(env)
            b = env.client.post("/baselines", {"name": "ws", "scope": ["executables"]}).json()
            c = env.client.post(f"/baselines/{b['id']}/compare", {}).json()
            by = {s["id"]: s for s in c["stale_exclusions"]}
            self.assertNotIn("e1", by)  # matched sample.exe
            self.assertEqual(by["e2"]["status"], "stale")
            self.assertEqual(by["e3"]["status"], "stale")
            self.assertEqual(by["e4"]["status"], "unverifiable")  # module never ran: unknown, not stale
            self.assertEqual(c["counts"]["stale_exclusions"], 2)
            # an exclusion that matched long ago but nothing in the window is stale ("expired" in practice)
            env.ctx.clock.advance(10 * 86400)
            feed(env, [proc(300, "2026-01-11T00:00:00.0000000+00:00", name="other.exe", path=r"C:\Fixtures\other.exe")])
            c = env.client.post(f"/baselines/{b['id']}/compare", {"window_days": 1}).json()
            by = {s["id"]: s for s in c["stale_exclusions"]}
            self.assertEqual(by["e1"]["status"], "stale")
            self.assertIsNotNone(by["e1"]["last_matched_at"])

    def test_compare_records_evidence(self):
        with history_env() as env:
            seed(env)
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            b = env.client.post("/baselines", {"name": "ws"}).json()
            c = env.client.post(f"/baselines/{b['id']}/compare", {"investigation_id": inv}).json()
            ev = env.client.get(f"/investigations/{inv}/evidence?kind=history.baseline_diff").json()["items"]
            self.assertEqual([e["id"] for e in ev], [c["evidence_id"]])
            self.assertEqual(ev[0]["trust_class"], "machine_observation")

    def test_validation(self):
        with history_env() as env:
            self.assertEqual(env.client.post("/baselines", {"name": "x", "scope": ["everything"]}).status, 422)
            self.assertEqual(env.client.post("/baselines", {"name": "x", "auto_trust": True}).status, 422)
            self.assertEqual(env.client.get("/baselines/hbl_missing").status, 404)


if __name__ == "__main__":
    unittest.main()
