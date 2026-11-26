"""Approvals: issued only via the route with confirm, bound to session/target digest/config revision/scope,
single use, atomically consumed, and invalidated by artifact changes."""
import os
import shutil
import tempfile
import threading
import unittest

from sentinel.foundation.errors import ApiError, ApprovalInvalid, NotFound
from sentinel.foundation.policy import Binding
from tests.support import AppEnv, ManualClock

TARGET_SCHEMA = {"type": "object", "required": ["scope"], "properties": {"scope": {"type": "string"}, "provider": {"type": "string"}},
                 "additionalProperties": False}


def artifact_binder(ctx, target, params):
    """Test binder: binds the artifact's re-verified sha256, the requested scope and provider."""
    art = ctx.artifacts.revalidate(target["artifact_id"])
    return Binding(target_digest=art["sha256"], scope=params["scope"], destination=params.get("provider"),
                   budget={"max_requests": 1}, preview={"sha256": art["sha256"], "provider": params.get("provider")})


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-apv-"))
        self.file = os.path.join(self.dir, "sample.bin")
        with open(self.file, "wb") as fh:
            fh.write(b"harmless bytes")
        self.clock = ManualClock()
        self.env = AppEnv(clock=self.clock).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client
        self.ctx.policy.register_binder("intel.lookup", artifact_binder, params_schema=TARGET_SCHEMA, ttl_s=120)
        self.art = self.c.post("/artifacts", {"path": self.file}).json()
        self.target = {"artifact_id": self.art["id"]}
        self.params = {"scope": f"artifact:{self.art['id']}", "provider": "fixture"}

    def tearDown(self):
        self.env.__exit__(None, None, None)
        shutil.rmtree(self.dir, ignore_errors=True)

    def issue(self, **over):
        body = {"action": "intel.lookup", "target": self.target, "params": self.params, "confirm": True}
        body.update(over)
        return self.c.post("/approvals", body)

    def consume(self, approval_id, params=None, target=None, action="intel.lookup"):
        try:
            return self.ctx.approvals.consume(approval_id, action=action, target=target or self.target, params=params or self.params)
        finally:
            self.ctx.db.close_thread()

    def reason(self, approval_id, **kw):
        with self.assertRaises(ApprovalInvalid) as cm:
            self.consume(approval_id, **kw)
        return cm.exception.details["reason"]

    def test_issue_requires_confirm_and_route(self):
        r = self.issue(confirm=False)
        self.assertEqual(r.status, 422)
        r = self.issue()
        self.assertEqual(r.status, 201, r.body)
        a = r.json()["approval"]
        self.assertRegex(a["id"], r"^apv_")
        self.assertEqual(a["preview"], {"sha256": self.art["sha256"], "provider": "fixture"})
        self.assertEqual(a["expires_at"], "2026-01-01T00:02:00.000Z")
        self.assertEqual(a["status"], "active")
        self.assertNotIn("session", a["binding"])
        # not via the route (e.g. job code / model output): refused
        with self.assertRaises(PermissionError):
            self.ctx.approvals.issue(None, action="intel.lookup", target=self.target, params=self.params)

    def test_single_use_and_replay(self):
        a = self.issue().json()["approval"]
        self.assertEqual(self.consume(a["id"])["status"], "consumed")
        self.assertEqual(self.reason(a["id"]), "consumed")
        self.assertEqual(self.reason("apv_missing"), "not_found")
        actions = [i["action"] for i in self.ctx.audit.list(category="approval")[0]]
        self.assertEqual(actions, ["approval.reject", "approval.reject", "approval.consume", "approval.issue"])

    def test_expired(self):
        a = self.issue().json()["approval"]
        self.clock.advance(121)
        self.assertEqual(self.reason(a["id"]), "expired")

    def test_stale_config_revision(self):
        a = self.issue().json()["approval"]
        self.ctx.settings.set("network.outbound_enabled", True)
        self.assertEqual(self.reason(a["id"]), "stale")

    def test_wrong_scope_and_action(self):
        a = self.issue().json()["approval"]
        self.assertEqual(self.reason(a["id"], params={"scope": "artifact:other", "provider": "fixture"}), "wrong_scope")
        self.ctx.policy.register_binder("rules.rollback", artifact_binder, params_schema=TARGET_SCHEMA)
        self.assertEqual(self.reason(a["id"], action="rules.rollback"), "wrong_action")
        self.assertEqual(self.reason(a["id"], params={"scope": self.params["scope"], "provider": "other"}), "binding_mismatch")
        self.assertEqual(self.consume(a["id"])["status"], "consumed")  # failures did not consume it

    def test_wrong_session(self):
        a = self.issue().json()["approval"]
        with AppEnv(data_dir=self.env.data_dir, serve=False, clock=self.clock) as other:  # new run, new token
            other.ctx.policy.register_binder("intel.lookup", artifact_binder, params_schema=TARGET_SCHEMA)
            with self.assertRaises(ApprovalInvalid) as cm:
                other.ctx.approvals.consume(a["id"], action="intel.lookup", target=self.target, params=self.params)
            self.assertEqual(cm.exception.details["reason"], "wrong_session")

    def test_get_is_scoped_to_the_current_session(self):
        a = self.issue().json()["approval"]
        self.assertEqual(self.c.get(f"/approvals/{a['id']}").json()["status"], "active")
        with AppEnv(data_dir=self.env.data_dir, serve=False, clock=self.clock) as other:  # new run, new token
            with self.assertRaises(NotFound):
                other.ctx.approvals.get(a["id"])

    def test_artifact_change_invalidates_approval(self):
        a = self.issue().json()["approval"]
        with open(self.file, "wb") as fh:
            fh.write(b"different bytes!")
        with self.assertRaises(ApiError) as cm:
            self.consume(a["id"])
        self.assertEqual(cm.exception.code, "artifact_changed")
        with open(self.file, "wb") as fh:
            fh.write(b"harmless bytes")  # restoring the exact bytes restores the identity
        self.assertEqual(self.consume(a["id"])["status"], "consumed")

    def test_concurrent_consume_exactly_one_wins(self):
        a = self.issue().json()["approval"]
        n = 16
        barrier = threading.Barrier(n)
        wins, reasons = [], []

        def go():
            barrier.wait()
            try:
                self.consume(a["id"])
                wins.append(1)
            except ApprovalInvalid as e:
                reasons.append(e.details["reason"])

        ts = [threading.Thread(target=go) for _ in range(n)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        self.assertEqual(len(wins), 1)
        self.assertEqual(reasons, ["consumed"] * (n - 1))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM approvals WHERE consumed_at IS NOT NULL"), 1)

    def test_disabled_unbound_and_no_approval_actions(self):
        r = self.issue(action="intel.binary_upload")
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        with self.assertRaises(ValueError):
            self.ctx.policy.register_binder("intel.binary_upload", artifact_binder)
        with self.assertRaises(ValueError):
            self.ctx.policy.set_enabled("intel.binary_upload", True)
        r = self.issue(action="sandbox.start")
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        r = self.issue(action="history.export_raw")  # no binder registered
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        r = self.issue(action="ai.analyze_local")
        self.assertEqual((r.status, r.json()["error"]["code"]), (409, "conflict"))
        r = self.issue(action="nope.nothing")
        self.assertEqual(r.status, 404)
        r = self.issue(params={"bad": 1})
        self.assertEqual(r.status, 422)
        # an approval for an action disabled after issue cannot be consumed
        a = self.issue().json()["approval"]
        self.ctx.policy.set_enabled("intel.lookup", False, "turned off")
        self.assertEqual(self.reason(a["id"]), "action_disabled")

    def test_list_routes(self):
        self.issue()
        lst = self.c.get("/approvals").json()
        self.assertEqual(lst["page"]["total"], 1)
        self.assertEqual(self.c.get(f"/approvals/{lst['items'][0]['id']}").json()["action"], "intel.lookup")
        feats = self.c.get("/features").json()
        actions = {a["name"]: a for a in feats["actions"]}
        self.assertFalse(actions["intel.binary_upload"]["enabled"])
        self.assertTrue(actions["intel.binary_upload"]["locked"])
        self.assertTrue(actions["intel.lookup"]["has_binder"])
        from sentinel.foundation.policy import DEFAULT_ACTIONS
        self.assertEqual(set(actions), set(DEFAULT_ACTIONS))


if __name__ == "__main__":
    unittest.main()
