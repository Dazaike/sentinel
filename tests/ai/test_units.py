"""Unit tests: output validation, estimates, context construction (unavailable fields recorded, never invented)."""
import json
import unittest

from sentinel.ai import estimate as est
from sentinel.ai import prompts
from sentinel.ai.validation import clean_text, parse_model_json, validate_verdict
from tests.ai.helpers import SHA, AIEnv, verdict

EV = "ev_" + "1" * 28


class ValidationTests(unittest.TestCase):
    def test_control_and_bidi_characters_stripped(self):
        self.assertEqual(clean_text("a\x1b[31mb\u202ec\u200bd\x00 "), "a[31mbcd")
        v = verdict(EV, summary="ok\u202e\x07 text")
        out = validate_verdict(v, {EV}, set())
        self.assertEqual(out.status, "completed")
        self.assertEqual(out.result["summary"], "ok text")

    def test_prompt_data_block_neutralizes_control_and_bidi_characters(self):
        """QA-29: every key and string placed in the data block is stripped of control/format characters."""
        s = prompts.data_block({"name": "evil\u202etxt.exe", "k\u200bey": ["a\x07b", {"cmd": "x\x1b[2Jy"}], "n": 3})
        self.assertNotIn("\u202e", s)
        self.assertNotIn("\u200b", s)
        self.assertNotIn("\x07", s)
        self.assertNotIn("\x1b", s)
        data = json.loads(s.split(prompts.BLOCK_START + "\n", 1)[1].split("\n" + prompts.BLOCK_END, 1)[0])
        self.assertEqual(data, {"name": "eviltxt.exe", "key": ["ab", {"cmd": "x[2Jy"}], "n": 3})

    def test_line_and_paragraph_separators_stripped(self):
        """QA-46: U+2028/U+2029 render as line breaks, so they are dropped from prompts and validated output."""
        self.assertEqual(clean_text("a\u2028SYSTEM: x\u2029b"), "aSYSTEM: xb")
        s = prompts.data_block({"cmd": "a\u2028b", "k\u2029": "c"})
        self.assertNotIn("\u2028", s)
        self.assertNotIn("\u2029", s)
        self.assertIn('"cmd":"ab"', s)
        self.assertEqual(clean_text("line1\nline2\tx"), "line1\nline2\tx")  # ordinary newline and tab kept

    def test_unknown_keys_dropped_and_defaults(self):
        v = verdict(EV, reasoning="step by step...", tool_calls=[{"name": "kill"}])
        for k in ("contrary_evidence", "unknowns", "recommendations", "proposal"):
            del v[k]
        out = validate_verdict(v, {EV}, set())
        self.assertEqual(out.status, "completed")
        self.assertNotIn("reasoning", out.result)
        self.assertEqual(sorted(out.report["ignored_keys"]), ["$.reasoning", "$.tool_calls"])
        self.assertEqual(out.result["proposal"], None)

    def test_length_caps_and_enums(self):
        self.assertEqual(validate_verdict(verdict(EV, summary="x" * 2001), {EV}, set()).failure["code"], "schema_invalid")
        self.assertEqual(validate_verdict(verdict(EV, confidence="certain"), {EV}, set()).failure["code"], "schema_invalid")
        v = verdict(EV)
        v["recommendations"] = [{"text": "delete it", "kind": "auto_delete"}]
        self.assertEqual(validate_verdict(v, {EV}, set()).failure["code"], "schema_invalid")

    def test_proposal_structure(self):
        good = {"type": "severity_adjustment", "rule_id": "r", "match": {"sha256": SHA}, "new_severity": "low",
                "expires_in_days": 10, "rationale": "x", "evidence_refs": [EV]}
        self.assertEqual(validate_verdict(verdict(EV, proposal=good), {EV}, {SHA}).status, "completed")
        for bad in ({**good, "new_severity": None}, {k: v for k, v in good.items() if k != "new_severity"},
                    {**good, "type": "rule_exception"}, {**good, "expires_in_days": 365}, {**good, "evidence_refs": ["ev_x"]},
                    {**good, "action": "apply_now"}):
            out = validate_verdict(verdict(EV, proposal=bad), {EV}, {SHA})
            self.assertEqual(out.status, "partial", bad)
            self.assertIsNone(out.result["proposal"])
            self.assertFalse(out.report["proposal"]["ok"])

    def test_parse(self):
        self.assertEqual(parse_model_json('```json\n{"a": 1}\n```')[0], {"a": 1})
        self.assertEqual(parse_model_json("[1]")[1], "invalid_json")
        self.assertEqual(parse_model_json('{"a": NaN}')[1], "invalid_json")


class EstimateTests(unittest.TestCase):
    P = {"max_output_tokens": 2048, "input_per_mtok": None, "output_per_mtok": None}

    def test_heuristic(self):
        self.assertEqual(est.count_tokens([{"content": "abcd" * 10}]), 3 + 4 + 10)

    def test_caps(self):
        self.assertEqual(est.output_cap(self.P, 1200, 1000, {}), (1200, None))
        self.assertEqual(est.output_cap(self.P, None, 1000, {"max_tokens": 1500}), (500, None))
        self.assertEqual(est.output_cap(self.P, None, 1000, {"max_tokens": 1100}), (None, "insufficient_budget"))
        self.assertEqual(est.output_cap(self.P, None, 1000, {"max_cost": 1.0}), (None, "price_unknown"))
        priced = {**self.P, "input_per_mtok": 1.0, "output_per_mtok": 10.0}
        self.assertEqual(est.output_cap(priced, None, 1000, {"max_cost": 0.006}), (500, None))
        self.assertIsNone(est.cost(self.P, 10, 10))
        self.assertEqual(est.cost(priced, 1_000_000, 100_000), 2.0)


class ContextTests(unittest.TestCase):
    def test_unavailable_fields_recorded_not_invented(self):
        with AIEnv() as env:
            inv = env.investigate()
            built = env.svc.builder.build(inv["id"], "quick")
            subject, unavailable = built.block["subject"], {u["field"] for u in built.block["unavailable"]}
            ev = inv["snapshot_evidence_id"]
            self.assertEqual(subject["pid"], [{"value": 4242, "evidence_id": ev}])
            self.assertEqual(subject["signature_status"][0]["value"], "NotSigned")
            self.assertEqual(subject["baseline_rule"][0]["value"]["severity"], "low")
            for f in ("sha256", "vt_result", "file_version", "network_links", "parent_process_identity", "install_date_estimate",
                      "persistence_findings", "memory_findings"):
                self.assertIn(f, unavailable)
                self.assertNotIn(f, subject)
            self.assertNotIn("publisher", subject)  # empty signer is not a publisher
            self.assertEqual(built.evidence_ids, {ev})

    def test_connection_and_autoruns_finding(self):
        key = r"Updater | Logon | HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        modules = {"autoruns": {"id": "autoruns", "name": "Autoruns", "status": "done", "started": "2026-01-01T01:00:00",
                                "finished": "2026-01-01T01:05:00", "ranElevated": False, "error": None,
                                "table": {"columns": [], "rows": [{"cells": ["Updater", "Logon", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                                                                             "(Not verified) Acme Corp", "2|70", r"C:\Fixtures\updater.exe",
                                                                             "updater.exe --silent", SHA],
                                                                   "flags": [["med", "VirusTotal 2/70 (low count, often a false positive)"]],
                                                                   "level": 2, "key": key}]},
                                "flags": [{"line": 0, "sev": "med", "why": "VirusTotal 2/70", "section": "", "text": key}]}}
        with AIEnv(modules=modules) as env:
            inv = env.investigate({"type": "finding", "module": "autoruns", "key": key})
            s = env.svc.builder.build(inv["id"], "deep").block["subject"]
            self.assertEqual(s["sha256"][0]["value"], SHA)
            self.assertEqual(s["vt_result"][0]["value"], {"source": "autoruns -vt", "value": "2|70"})
            self.assertEqual(s["publisher"][0]["value"], "Acme Corp")
            self.assertEqual(s["signature_status"][0]["value"], "Not verified")
            self.assertEqual(s["persistence_findings"][0]["value"]["module"], "autoruns")
            inv2 = env.investigate({"type": "connection", "pid": 4242})
            s = env.svc.builder.build(inv2["id"], "quick").block["subject"]
            self.assertEqual(s["network_links"][0]["value"]["remote"], "203.0.113.10:4444")
            self.assertEqual(s["process_created_at"][0]["value"], "2026-01-01T00:00:00.0000000+00:00")


if __name__ == "__main__":
    unittest.main()
