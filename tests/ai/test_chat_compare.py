"""Evidence-scoped chat and independent Compare Models."""
import unittest

from tests.ai.helpers import LOCAL2, AIEnv, completion, verdict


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


class CompareTests(unittest.TestCase):
    def test_disagreement_shown_never_averaged(self):
        with AIEnv() as env:
            a, b = env.add_provider(name="A"), env.add_provider(name="B", endpoint=LOCAL2, default_model="other")
            inv = env.investigate()
            ev = inv["snapshot_evidence_id"]
            env.transport.responses += [completion(verdict(ev)), completion(verdict(ev, verdict="likely_legitimate", confidence="low"))]
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"],
                                                             "targets": [{"provider_id": a["id"]}, {"provider_id": b["id"]}]})
            self.assertEqual(r.status, 202, r.body)
            job = env.wait(r.json()["job"]["id"])
            self.assertEqual(job["state"], "completed", job)
            res = job["result"]
            self.assertFalse(res["agreement"])
            self.assertEqual(len(res["analyses"]), 2)
            fields = {d["field"]: d for d in res["disagreements"]}
            self.assertEqual({v["value"] for v in fields["verdict"]["values"]}, {"suspicious", "likely_legitimate"})
            self.assertIn("confidence", fields)
            self.assertEqual(sorted(s.port for s in env.transport.sent), [8081, 11434])
            verdicts = {env.analysis(x)["result"]["verdict"] for x in res["analyses"]}
            self.assertEqual(verdicts, {"suspicious", "likely_legitimate"})
            cmp_ = env.analysis(res["comparison_id"])
            self.assertEqual(cmp_["kind"], "ai.compare")
            self.assertNotIn("verdict", cmp_["result"])  # no merged/averaged verdict

    def test_partial_when_one_model_fails(self):
        with AIEnv() as env:
            a, b = env.add_provider(name="A"), env.add_provider(name="B", endpoint=LOCAL2)
            inv = env.investigate()
            env.transport.responses += [completion(verdict(inv["snapshot_evidence_id"])), ConnectionRefusedError()]
            job = env.wait(env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": [
                {"provider_id": a["id"]}, {"provider_id": b["id"]}]}).json()["job"]["id"])
            self.assertEqual(job["state"], "partial")
            self.assertFalse(job["result"]["agreement"])
            self.assertEqual(job["result"]["failed"][0]["provider_id"], b["id"])
            self.assertEqual(len(env.transport.sent), 2)

    def test_duplicate_targets_and_cloud_approval(self):
        with AIEnv() as env:
            a, inv = env.add_provider(), env.investigate()
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": [
                {"provider_id": a["id"]}, {"provider_id": a["id"], "model": "test-model"}]})
            self.assertEqual(r.status, 422)
            c = env.enable_cloud()
            targets = [{"provider_id": a["id"]}, {"provider_id": c["id"]}]
            r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": targets})
            self.assertEqual(r.status, 403)
            est = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "operation": "compare",
                                                         "targets": targets}).json()["estimate"]
            self.assertEqual(est["locality"], "mixed")
            apv = env.approve(est["approval_request"])
            ev = inv["snapshot_evidence_id"]
            env.transport.responses += [completion(verdict(ev)), completion(verdict(ev))]
            job = env.wait(env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": targets,
                                                                        "approval_id": apv["id"]}).json()["job"]["id"])
            self.assertEqual(job["state"], "completed", job)
            self.assertTrue(job["result"]["agreement"])
            self.assertEqual(sorted(s.host for s in env.transport.sent), ["127.0.0.1", "api.cloud.test"])


if __name__ == "__main__":
    unittest.main()
