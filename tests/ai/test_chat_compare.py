"""Evidence-scoped chat; Compare Models is removed (legacy stored comparisons stay readable)."""
import unittest

from tests.ai.helpers import AIEnv, completion


class ChatTests(unittest.TestCase):
    def test_chat_stores_validated_answers_with_history(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            ev = inv["snapshot_evidence_id"]
            env.transport.responses.append(completion({"answer": "It is unsigned.", "evidence_refs": [ev], "unknowns": []}))
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "Is it signed?", "provider_id": p["id"]})
            self.assertEqual(r.status, 202, r.body)
            job = env.wait(r.json()["job"]["id"])
            self.assertEqual(job["state"], "completed", job)
            items = env.client.get(f"/investigations/{inv['id']}/chat").json()["items"]
            self.assertEqual([(m["role"], m["status"]) for m in items], [("user", "answered"), ("assistant", "answered")])
            self.assertEqual(items[0]["content"], "Is it signed?")
            self.assertEqual(items[1]["answer"]["evidence_refs"], [ev])
            self.assertEqual(items[1]["in_reply_to"], items[0]["id"])
            self.assertEqual(env.analysis(items[1]["analysis_id"])["kind"], "ai.chat")
            # second turn carries the first turn as history, roles alternate
            env.transport.responses.append(completion({"answer": "No network links are recorded.", "evidence_refs": [ev]}))
            job = env.wait(env.client.post(f"/investigations/{inv['id']}/chat",
                                           {"message": "Any network?", "provider_id": p["id"]}).json()["job"]["id"])
            self.assertEqual(job["state"], "completed")
            msgs = env.sent_json()["messages"]
            self.assertEqual([m["role"] for m in msgs], ["system", "user", "assistant", "user"])
            self.assertIn("Is it signed?", msgs[1]["content"])
            self.assertEqual(msgs[3]["content"], "Analyst question: Any network?")
            # chat never creates ai.interpretation evidence
            self.assertEqual(env.client.get(f"/investigations/{inv['id']}/evidence?kind=ai.interpretation").json()["items"], [])

    def test_chat_fabricated_reference_rejected(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            env.transport.responses.append(completion({"answer": "See ev_fake.", "evidence_refs": ["ev_fake"], "unknowns": []}))
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "Why?", "provider_id": p["id"]})
            job = env.wait(r.json()["job"]["id"])
            self.assertEqual(job["state"], "failed")
            items = env.client.get(f"/investigations/{inv['id']}/chat").json()["items"]
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["status"], "failed")
            self.assertEqual(items[0]["error"]["code"], "invalid_model_output")

    def test_chat_cloud_needs_approval(self):
        with AIEnv() as env:
            c, inv = env.enable_cloud(), env.investigate()
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "Is it signed?", "provider_id": c["id"]})
            self.assertEqual(r.status, 403)
            self.assertEqual(env.client.get(f"/investigations/{inv['id']}/chat").json()["items"], [])
            est = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": c["id"], "operation": "chat",
                                                         "message": "Is it signed?"}).json()["estimate"]
            apv = env.approve(est["approval_request"])
            env.transport.responses.append(completion({"answer": "No.", "evidence_refs": [inv["snapshot_evidence_id"]], "unknowns": []}))
            r = env.client.post(f"/investigations/{inv['id']}/chat",
                                {"message": "Is it signed?", "provider_id": c["id"], "approval_id": apv["id"]})
            self.assertEqual(r.status, 202, r.body)
            self.assertEqual(env.wait(r.json()["job"]["id"])["state"], "completed")
            self.assertEqual(env.transport.sent[0].host, "api.cloud.test")


class RemovedCompareTests(unittest.TestCase):
    def test_compare_route_estimate_and_feature_are_gone(self):
        with AIEnv() as env:
            a, inv = env.add_provider(), env.investigate()
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": [
                {"provider_id": a["id"]}, {"provider_id": a["id"], "model": "other"}]})
            self.assertIn(r.status, (404, 405), r.body)  # /analysis/:id only answers GET
            r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "operation": "compare",
                                                       "provider_id": a["id"]})
            self.assertEqual(r.status, 422, r.body)
            self.assertNotIn("ai.compare_models", env.svc.features())

    def test_legacy_compare_analysis_still_loads_and_lists(self):
        with AIEnv() as env:
            inv = env.investigate()
            an = env.ctx.analyses.create(kind="ai.compare", tool="sentinel.ai/openai_compatible", investigation_id=inv["id"],
                                         evidence_digest="d" * 64, tool_version="sentinel-ai-prompt/1", model="a:m,b:m",
                                         config_digest="c" * 64, status="completed",
                                         result={"analyses": [], "agreement": False, "disagreements": [], "failed": [],
                                                 "targets": [], "note": "legacy"},
                                         limitations=[], provenance={"source": "sentinel.ai", "tool": "x", "tool_version": "1",
                                                                     "collected_at": "2026-01-01T00:00:00.000Z"})
            env.ctx.db.execute("INSERT INTO ai_analyses(analysis_id, kind, investigation_id, locality, model, mode, prompt_version,"
                               " output_schema_version, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                               (an["id"], "ai.compare", inv["id"], "local", "a:m,b:m", "quick", "sentinel-ai-prompt/1", 1,
                                an["created_at"]))
            got = env.analysis(an["id"])
            self.assertEqual(got["kind"], "ai.compare")
            self.assertEqual(got["reasoning"]["requested"], "off")  # rows from before reasoning levels read as off
            listed = env.client.get(f"/analysis?investigation_id={inv['id']}&kind=ai.compare").json()["items"]
            self.assertEqual([x["id"] for x in listed], [an["id"]])


if __name__ == "__main__":
    unittest.main()
