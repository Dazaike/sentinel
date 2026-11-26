"""Reasoning levels: request parameter, estimate allowance, stored (untrusted) reasoning text, rejection fallback."""
import json
import unittest

from sentinel.ai import estimate as est
from tests.ai.helpers import AIEnv, completion, verdict


def completion_with_reasoning(content, text, *, key="reasoning_content", tokens=321, **kw):
    status, headers, body = completion(content, **kw)
    obj = json.loads(body)
    obj["choices"][0]["message"][key] = text
    obj["usage"]["completion_tokens_details"] = {"reasoning_tokens": tokens}
    return status, headers, json.dumps(obj).encode()


def rejection(param="reasoning_effort"):
    return 400, {"content-type": "application/json"}, json.dumps({"error": {"message": f"unknown parameter: {param}"}}).encode()


class ReasoningTests(unittest.TestCase):
    def estimate(self, env, inv, p, **body):
        r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": p["id"], **body})
        self.assertEqual(r.status, 200, r.body)
        return r.json()["estimate"]

    def test_high_sends_reasoning_effort_and_stores_returned_text(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            text = "Step one.\u202e hidden \u200bbidi\x07 and controls\nStep two."
            env.transport.responses.append(completion_with_reasoning(verdict(inv["snapshot_evidence_id"]), text))
            job = env.run_explain(inv["id"], p["id"], reasoning="high")
            self.assertEqual(job["state"], "completed", job)
            self.assertEqual(env.sent_json()["reasoning_effort"], "high")
            r = env.analysis_of(job)["reasoning"]
            self.assertEqual((r["requested"], r["applied"], r["effort"], r["reason"], r["tokens"]), ("high", True, "high", None, 321))
            self.assertEqual(r["text"], "Step one. hidden bidi and controls\nStep two.")
            self.assertFalse(r["text_truncated"])
            self.assertNotIn("reasoning", env.analysis_of(job)["result"])  # never part of the validated answer

    def test_off_omits_parameter_and_alternate_field_name_is_read(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            env.transport.responses.append(completion_with_reasoning(verdict(inv["snapshot_evidence_id"]), "thinking", key="reasoning"))
            job = env.run_explain(inv["id"], p["id"])
            self.assertNotIn("reasoning_effort", env.sent_json())
            r = env.analysis_of(job)["reasoning"]
            self.assertEqual((r["requested"], r["applied"], r["text"]), ("off", False, "thinking"))

    def test_levels_map_and_text_is_capped(self):
        self.assertEqual(est.REASONING_EFFORT["max"], "xhigh")
        for level in est.REASONING_LEVELS:
            self.assertEqual(est.REASONING_EFFORT[level] is None, level == "off")
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            env.transport.responses.append(completion_with_reasoning(verdict(inv["snapshot_evidence_id"]), "x" * 30000))
            r = env.analysis_of(env.run_explain(inv["id"], p["id"], reasoning="medium"))["reasoning"]
            self.assertEqual((len(r["text"]), r["text_truncated"]), (20000, True))

    def test_rejected_parameter_is_retried_once_without_it(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            env.transport.responses += [rejection(), completion(verdict(inv["snapshot_evidence_id"]))]
            job = env.run_explain(inv["id"], p["id"], reasoning="high")
            self.assertEqual(job["state"], "completed", job)
            self.assertEqual(len(env.transport.sent), 2)
            self.assertEqual(env.sent_json(0)["reasoning_effort"], "high")
            self.assertNotIn("reasoning_effort", env.sent_json(1))
            an = env.analysis_of(job)
            self.assertEqual((an["reasoning"]["requested"], an["reasoning"]["applied"], an["reasoning"]["reason"]),
                             ("high", False, "provider_rejected_parameter"))
            self.assertTrue(any("reasoning_effort" in x for x in an["limitations"]))

    def test_unrelated_400_is_not_retried(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            bad = 400, {"content-type": "application/json"}, b'{"error": "context length exceeded"}'
            env.transport.responses += [bad, completion(verdict(inv["snapshot_evidence_id"]))]
            job = env.run_explain(inv["id"], p["id"], reasoning="high")
            self.assertEqual(job["state"], "failed", job)
            self.assertEqual(len(env.transport.sent), 1)

    def test_estimate_shows_level_and_adds_allowance(self):
        with AIEnv() as env:
            p, inv = env.add_provider(max_output_tokens=32768), env.investigate()
            base, high = self.estimate(env, inv, p), self.estimate(env, inv, p, reasoning="high")
            self.assertEqual(base["reasoning"], {"level": "off", "effort": None, "allowance_tokens": 0})
            self.assertEqual(high["reasoning"], {"level": "high", "effort": "high", "allowance_tokens": 8192})
            self.assertEqual(high["output_tokens"] - base["output_tokens"], 8192)
            self.assertTrue(any("Reasoning level high" in x for x in high["limitations"]))
            small = env.add_provider(name="Small", endpoint="http://localhost:8081/v1", max_output_tokens=2048)
            self.assertEqual(self.estimate(env, inv, small, reasoning="max")["output_tokens"], 2048)  # provider cap wins
            r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": p["id"], "reasoning": "ultra"})
            self.assertEqual(r.status, 422)

    def test_cache_does_not_cross_reasoning_levels(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            ev = inv["snapshot_evidence_id"]
            env.transport.responses += [completion(verdict(ev)), completion(verdict(ev))]
            env.run_explain(inv["id"], p["id"])
            self.assertTrue(self.estimate(env, inv, p)["cache"]["hit"])
            self.assertFalse(self.estimate(env, inv, p, reasoning="low")["cache"]["hit"])
            env.run_explain(inv["id"], p["id"], reasoning="low")
            self.assertEqual(len(env.transport.sent), 2)

    def test_cached_analysis_keeps_reasoning_and_chat_answer_exposes_it(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            ev = inv["snapshot_evidence_id"]
            env.transport.responses.append(completion_with_reasoning(verdict(ev), "why"))
            env.run_explain(inv["id"], p["id"], reasoning="low")
            cached = env.analysis_of(env.run_explain(inv["id"], p["id"], reasoning="low"))
            self.assertTrue(cached["cached"])
            self.assertEqual((cached["reasoning"]["requested"], cached["reasoning"]["text"]), ("low", "why"))
            env.transport.responses.append(completion_with_reasoning({"answer": "No.", "evidence_refs": [ev], "unknowns": []}, "chat why"))
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "Signed?", "provider_id": p["id"], "reasoning": "medium"})
            self.assertEqual(env.wait(r.json()["job"]["id"])["state"], "completed")
            self.assertEqual(env.sent_json()["reasoning_effort"], "medium")
            answer = env.client.get(f"/investigations/{inv['id']}/chat").json()["items"][-1]
            self.assertEqual(answer["reasoning"]["text"], "chat why")

    def test_reasoning_text_is_never_sent_back_to_the_model(self):
        with AIEnv() as env:
            p, inv = env.add_provider(), env.investigate()
            ev = inv["snapshot_evidence_id"]
            env.transport.responses.append(completion_with_reasoning({"answer": "No.", "evidence_refs": [ev], "unknowns": []}, "SECRET-THOUGHT"))
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "one?", "provider_id": p["id"], "reasoning": "high"})
            env.wait(r.json()["job"]["id"])
            env.transport.responses.append(completion({"answer": "Still no.", "evidence_refs": [ev], "unknowns": []}))
            r = env.client.post(f"/investigations/{inv['id']}/chat", {"message": "two?", "provider_id": p["id"]})
            env.wait(r.json()["job"]["id"])
            self.assertNotIn("SECRET-THOUGHT", json.dumps(env.sent_json()))


if __name__ == "__main__":
    unittest.main()
