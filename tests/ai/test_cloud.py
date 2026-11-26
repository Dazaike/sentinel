"""Cloud providers: redaction, approval binding (payload + provider/model + budget), outbound gate, no fallback."""
import json
import unittest

from sentinel.foundation.util import digest
from tests.ai.helpers import API_KEY, AIEnv, completion, verdict
from tests.support import fake_process

SECRET_CMD = r'sample.exe --password=hunter2 /token:abcdef123456 C:\Users\alice\AppData\Roaming\cfg.dat'
SECRET_PATH = r"C:\Users\alice\AppData\Local\Temp\sample.exe"


class CloudTests(unittest.TestCase):
    def _env(self):
        return AIEnv(procs=[fake_process(cmd=SECRET_CMD, path=SECRET_PATH)])

    def _estimate(self, env, inv, c, **body):
        r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": c["id"], **body})
        self.assertEqual(r.status, 200, r.body)
        return r.json()["estimate"]

    def test_secret_bearing_command_line_redacted_in_payload(self):
        with self._env() as env:
            c, inv = env.enable_cloud(pricing={"input_per_mtok": 1.0, "output_per_mtok": 4.0}), env.investigate()
            est = self._estimate(env, inv, c)
            self.assertTrue(est["requires_approval"])
            self.assertEqual(est["approval_action"], "ai.cloud_transfer")
            tp = est["transfer_preview"]
            self.assertTrue(tp["redacted"])
            self.assertIn("$.subject.command_line[0].value", tp["fields_redacted"])
            self.assertIn("$.subject.path[0].value", tp["fields_redacted"])
            self.assertNotIn("hunter2", tp["preview_text"])
            apv = env.approve(est["approval_request"])
            # QA-15: the binding covers the operation and every target, not only the payload digest
            self.assertEqual(apv["binding"]["target_digest"], digest({
                "operation": "explain", "targets": [[c["id"], "cloud-model"]],
                "payloads": [[f"{c['id']}|cloud-model|{c['endpoint']}", tp["payload_digest"]]]}))
            env.transport.responses.append(completion(verdict(inv["snapshot_evidence_id"])))
            job = env.run_explain(inv["id"], c["id"], approval_id=apv["id"])
            self.assertEqual(job["state"], "completed", job)
            req = env.transport.sent[0]
            self.assertEqual((req.scheme, req.host, req.ip, req.target), ("https", "api.cloud.test", "93.184.216.34", "/v1/chat/completions"))
            self.assertEqual(req.headers["Authorization"], f"Bearer {API_KEY}")
            body = req.body.decode()
            for secret in ("hunter2", "abcdef123456", "alice"):
                self.assertNotIn(secret, body)
            data = env.sent_block()
            self.assertIn("--password=<redacted>", data["subject"]["command_line"][0]["value"])
            self.assertEqual(data["subject"]["path"][0]["value"], r"C:\Users\<user>\AppData\Local\Temp\sample.exe")
            an = env.analysis_of(job)
            self.assertTrue(an["transfer"]["redacted"])
            self.assertEqual(an["transfer"]["approval_id"], apv["id"])
            self.assertEqual(an["transfer"]["payload_digest"], tp["payload_digest"])
            self.assertIsNotNone(an["usage"]["cost"])
            # the key never appears in stored results or the audit log
            self.assertNotIn(API_KEY, json.dumps(an))
            self.assertNotIn(API_KEY.encode(), env.client.get("/audit").body)
            # the approval was consumed and cannot be replayed
            r = env.explain(inv["id"], c["id"], expect=403, approval_id=apv["id"], mode="deep")
            self.assertEqual(r["error"]["code"], "approval_invalid")

    def test_cloud_without_approval_refused_without_transport_call(self):
        with self._env() as env:
            c, inv = env.enable_cloud(), env.investigate()
            r = env.explain(inv["id"], c["id"], expect=403)
            self.assertEqual(r["error"]["code"], "approval_required")
            self.assertEqual(r["error"]["details"]["approval_request"]["action"], "ai.cloud_transfer")
            self.assertEqual(env.transport.sent, [])
            self.assertEqual(env.client.get("/jobs?type=ai.explain").json()["items"], [])

    def test_approval_for_different_payload_model_or_budget_refused(self):
        with self._env() as env:
            c, inv = env.enable_cloud(), env.investigate()
            est = self._estimate(env, inv, c, budget={"max_tokens": 50000})
            apv = env.approve(est["approval_request"])
            for body, reason in (({"model": "other-model", "budget": {"max_tokens": 50000}}, "changed"),
                                 ({"budget": {"max_tokens": 60000}}, "binding_mismatch"),
                                 ({"budget": {"max_tokens": 50000}, "mode": "deep"}, "changed")):
                r = env.explain(inv["id"], c["id"], expect=403, approval_id=apv["id"], **body)
                self.assertEqual((r["error"]["code"], r["error"]["details"]["reason"]), ("approval_invalid", reason), body)
            # payload change: new evidence after the approval was issued
            env.ctx.evidence.add(kind="intel.reputation", source="intel.test", trust_class="external_claim",
                                 investigation_id=inv["id"], data={"provider": "example", "verdict": "unknown"})
            r = env.explain(inv["id"], c["id"], expect=403, approval_id=apv["id"], budget={"max_tokens": 50000})
            self.assertEqual(r["error"]["details"]["reason"], "changed")
            self.assertEqual(env.transport.sent, [])
            self.assertEqual(env.client.get(f"/approvals/{apv['id']}").json()["status"], "active")
            # a fresh approval for the current payload works
            est = self._estimate(env, inv, c, budget={"max_tokens": 50000})
            apv2 = env.approve(est["approval_request"])
            env.transport.responses.append(completion(verdict(inv["snapshot_evidence_id"])))
            job = env.run_explain(inv["id"], c["id"], approval_id=apv2["id"], budget={"max_tokens": 50000})
            self.assertEqual(job["state"], "completed", job)
            self.assertEqual(len(env.transport.sent), 1)

    def test_local_works_with_outbound_disabled_cloud_unavailable(self):
        with self._env() as env:
            c = env.enable_cloud()
            env.ctx.settings.set("network.outbound_enabled", False)
            p, inv = env.add_provider(), env.investigate()
            est = self._estimate(env, inv, c)
            self.assertFalse(est["available"])
            r = env.explain(inv["id"], c["id"], expect=503)
            self.assertEqual(r["error"]["code"], "feature_unavailable")
            self.assertEqual(env.transport.sent, [])
            env.transport.responses.append(completion(verdict(inv["snapshot_evidence_id"])))
            self.assertEqual(env.run_explain(inv["id"], p["id"])["state"], "completed")
            self.assertEqual([s.host for s in env.transport.sent], ["127.0.0.1"])

    def test_cloud_job_blocked_when_outbound_turned_off_after_approval(self):
        with AIEnv(procs=[fake_process(cmd=SECRET_CMD, path=SECRET_PATH)], start_jobs=False) as env:
            c, inv = env.enable_cloud(), env.investigate()
            apv = env.approve(self._estimate(env, inv, c)["approval_request"])
            r = env.explain(inv["id"], c["id"], approval_id=apv["id"])  # queued; no workers yet
            env.ctx.settings.set("network.outbound_enabled", False)
            env.ctx.jobs.start()
            job = env.wait(r["job"]["id"])
            self.assertEqual(job["state"], "blocked")
            self.assertEqual(job["error"]["code"], "feature_unavailable")
            self.assertEqual(env.transport.sent, [])

    def test_approval_binder_refuses_local_providers(self):
        with self._env() as env:
            p, inv = env.add_provider(), env.investigate()
            r = env.client.post("/approvals", {"action": "ai.cloud_transfer", "target": {"investigation_id": inv["id"]},
                                               "params": {"operation": "explain", "provider_id": p["id"]}, "confirm": True})
            self.assertEqual(r.status, 409)

    def test_approval_bound_to_operation_and_targets(self):
        """QA-15: an explain approval cannot back compare-models (same cloud payload) or chat, and stays unconsumed."""
        with self._env() as env:
            c, p, inv = env.enable_cloud(), env.add_provider(), env.investigate()
            apv = env.approve(self._estimate(env, inv, c)["approval_request"])
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "approval_id": apv["id"],
                                                             "targets": [{"provider_id": c["id"]}, {"provider_id": p["id"]}]})
            self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "changed"), r.body)
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "why?", "provider_id": c["id"],
                                                                      "approval_id": apv["id"]})
            self.assertEqual(r.status, 403, r.body)
            self.assertEqual(env.client.get(f"/approvals/{apv['id']}").json()["status"], "active")
            self.assertEqual(env.transport.sent, [])
            # a compare approval is bound to its exact target list (a different local partner is refused)
            p2 = env.add_provider(name="Other", endpoint="http://localhost:8081/v1", default_model="other")
            targets = [{"provider_id": c["id"]}, {"provider_id": p["id"]}]
            est = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "operation": "compare",
                                                         "targets": targets}).json()["estimate"]
            capv = env.approve(est["approval_request"])
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "approval_id": capv["id"],
                                                             "targets": [{"provider_id": c["id"]}, {"provider_id": p2["id"]}]})
            self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "changed"), r.body)
            r = env.explain(inv["id"], c["id"], expect=403, approval_id=capv["id"])
            self.assertEqual(r["error"]["details"]["reason"], "changed")
            self.assertEqual(env.transport.sent, [])

    def test_cloud_key_required(self):
        with self._env() as env:
            c = env.enable_cloud()
            env.add_provider(expect=200, id=c["id"], clear_api_key=True)
            inv = env.investigate()
            r = env.explain(inv["id"], c["id"], expect=503)
            self.assertIn("API key", r["error"]["message"])
            self.assertEqual(env.transport.sent, [])


if __name__ == "__main__":
    unittest.main()
