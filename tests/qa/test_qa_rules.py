"""QA audit (Agent 10 sub-audit): sentinel.rules proposals, exceptions, expiry, hooks and the server.py wiring.

Harmless synthetic fixtures only (temp files with fixed bytes), FakeLegacyBridge / LegacyServer without background loops,
ManualClock for expiry, no network. ``test_finding_*`` tests assert the secure / contract behavior and FAIL while the
finding is open; ``test_ok_*`` tests document verified behavior.
"""
import copy
import hashlib
import json
import os
import re
import unittest
from unittest import mock

import sentinel.rules as rules
from sentinel.rules import hooks
from tests.rules.test_hooks import Files, sigcheck_result
from tests.support import AppEnv, FakeLegacyBridge, ManualClock, fake_connection, fake_process
from tests.support.legacy_server import LegacyServer

A_BYTES = b"MZ qa fixture A (harmless)"
B_BYTES = b"MZ qa fixture B (harmless, different bytes)"
STAGING = "Runs from a user-writable staging folder"
SIG_STAGING = "Unsigned executable in a staging folder"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RulesQaBase(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.a = self.files.make("a.exe", A_BYTES)
        self.b = self.files.make("b.exe", B_BYTES)
        self.c_copy = self.files.make("c.exe", A_BYTES)  # same bytes as a.exe, different path
        self.clock = ManualClock()
        pa = fake_process(100, path=self.a, name="a.exe", flags=[["low", "Unsigned binary"], ["med", STAGING]], level=2)
        pb = fake_process(200, path=self.b, name="b.exe", flags=[["low", "Unsigned binary"]], level=1)
        pc = fake_process(400, path=self.c_copy, name="c.exe", flags=[["low", "Unsigned binary"]], level=1,
                          start="2026-01-01T00:00:02.0000000+00:00")
        conns = [fake_connection(100, flags=[["low", "Uncommon remote port 4444"]], level=1),
                 fake_connection(200, flags=[["low", "Uncommon remote port 5555"]], level=1, rp=5555)]
        live = {"procs": [pa, pb, pc], "conns": conns, "consent": [], "ts": 1767225600.0, "error": None, "defender": {}}
        modules = {"sigcheck": sigcheck_result([(self.a, sha(A_BYTES), "med", SIG_STAGING),
                                                (self.b, sha(B_BYTES), "med", SIG_STAGING)])}
        self.legacy = FakeLegacyBridge(live=live, modules=modules)
        self.env = AppEnv(packages=[rules], legacy=self.legacy, clock=self.clock).__enter__()
        self.c = self.env.client
        self.svc = self.env.ctx.services["rules"]

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.files.close()

    # helpers -------------------------------------------------------------------------------------------------------
    def proposal(self, **kw):
        p = {"type": "rule_exception", "rule_id": "proc.unsigned", "match": {"sha256": sha(A_BYTES)}, "expires_in_days": 30,
             "rationale": "Internal build tool; unsigned by design.", "evidence_refs": []}
        p.update(kw)
        return p

    def post_proposal(self, proposal, **body):
        return self.c.post("/rule-proposals", {"proposal": proposal, **body})

    def codes(self, r):
        return {e["code"] for e in r.json()["error"]["details"]["errors"]}

    def propose(self, proposal=None, expect=201, **body):
        r = self.post_proposal(proposal or self.proposal(), **body)
        self.assertEqual(r.status, expect, r.body)
        return r.json()

    def preview(self, pid):
        r = self.c.post(f"/rule-proposals/{pid}/preview", {})
        self.assertEqual(r.status, 200, r.body)
        return r.json()["preview"]

    def approve(self, action, target, params=None, expect=201):
        r = self.c.post("/approvals", {"action": action, "target": target, "params": params or {}, "confirm": True})
        self.assertEqual(r.status, expect, r.body)
        return r.json()["approval"]["id"] if expect == 201 else r.json()

    def accept(self, pid, preview_id, approval_id=None, expect=200):
        body = {"preview_id": preview_id}
        if approval_id:
            body["approval_id"] = approval_id
        r = self.c.post(f"/rule-proposals/{pid}/accept", body)
        self.assertEqual(r.status, expect, r.body)
        return r.json()

    def full_accept(self, proposal=None, **body):
        p = self.propose(proposal, **body)
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        return p, pv, self.accept(p["id"], pv["id"], apv)

    def rollback(self, eid):
        apv = self.approve("rules.rollback", {"exception_id": eid})
        r = self.c.post(f"/rules/{eid}/rollback", {"approval_id": apv})
        self.assertEqual(r.status, 200, r.body)
        return r.json()["exception"]

    def engine(self):
        return hooks.engine_for(self.env.app)

    def live(self):
        snap = self.legacy.live_snapshot()
        return snap["procs"], snap["conns"]

    def hooked(self):
        procs, conns = self.live()
        p2, c2 = hooks.apply_live(procs, conns, self.engine())
        return {p["pid"]: p for p in p2}, c2

    def exception_total(self):
        return self.c.get("/rule-exceptions").json()["page"]["total"]


# ==================================================================================================== 1. validation
class ProposalValidationQa(RulesQaBase):
    def assert_rejected(self, prop, code, source=None):
        body = {"source": source} if source else {}
        r = self.post_proposal(prop, **body)
        self.assertEqual(r.status, 422, f"{code}: {r.body[:300]}")
        self.assertIn(code, self.codes(r), r.body[:400])

    def test_ok_broad_and_malformed_hash_scopes_rejected(self):
        A = sha(A_BYTES)
        cases = [
            (self.proposal(match={"path": self.a}), "missing_hash"),
            (self.proposal(match={"sha256": None}), "missing_hash"),
            (self.proposal(match={"sha256": "*"}), "wildcard"),
            (self.proposal(match={"sha256": A[:63] + "*"}), "wildcard"),
            (self.proposal(match={"sha256": "?" * 64}), "wildcard"),
            (self.proposal(match={"sha256": A[:63]}), "invalid_hash"),
            (self.proposal(match={"sha256": A + "0"}), "invalid_hash"),
            (self.proposal(match={"sha256": "g" * 64}), "invalid_hash"),
            (self.proposal(match={"sha256": " " + A}), "invalid_hash"),
            (self.proposal(match={"sha256": [A]}), "invalid_hash"),
            (self.proposal(match={"sha256": "0" * 64}), "invalid_hash"),
            (self.proposal(match={"sha256": "all"}), "wildcard"),
            (self.proposal(match={"sha256": A.upper()[:60]}), "invalid_hash"),
            (self.proposal(match={"sha256": "AB" * 32}), "unverified_identity"),
        ]
        for prop, code in cases:
            with self.subTest(code=code, match=str(prop["match"])[:80]):
                self.assert_rejected(prop, code)
        self.assertEqual(self.c.get("/rule-proposals").json()["page"]["total"], 0)

    def test_ok_uppercase_sha_is_normalized_not_broadened(self):
        p = self.propose(self.proposal(match={"sha256": sha(A_BYTES).upper()}))
        self.assertEqual(p["proposal"]["match"]["sha256"], sha(A_BYTES))

    def test_ok_path_signer_directory_publisher_scopes_rejected(self):
        A = sha(A_BYTES)
        cases = [
            (self.proposal(match={"sha256": A, "path": "C:\\*"}), "wildcard"),
            (self.proposal(match={"sha256": A, "path": "*.exe"}), "wildcard"),
            (self.proposal(match={"sha256": A, "path": "%TEMP%\\a.exe"}), "wildcard"),
            (self.proposal(match={"sha256": A, "path": "C:\\Windows\\"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "path": "relative\\a.exe"}), "invalid_path"),
            (self.proposal(match={"sha256": A, "path": "\\\\server\\share\\a.exe"}), "invalid_path"),
            (self.proposal(match={"sha256": A, "path": "\\\\?\\C:\\a.exe"}), "wildcard"),
            (self.proposal(match={"signer": "Microsoft Windows"}), "missing_hash"),
            (self.proposal(match={"sha256": A, "signer": "*"}), "wildcard"),
            (self.proposal(match={"sha256": A, "signer": "   "}), "invalid_signer"),
            (self.proposal(match={"sha256": A, "directory": "C:\\Tools"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "publisher": "Fixture Corp"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "extension": ".exe"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "glob": "*"}), "wildcard"),
            (self.proposal(publisher="Fixture Corp"), "broad_scope"),
            (self.proposal(directory="C:\\Tools"), "broad_scope"),
        ]
        for prop, code in cases:
            with self.subTest(code=code, prop=str(prop)[:120]):
                self.assert_rejected(prop, code)

    def test_ok_rule_id_expiry_severity_and_extra_fields_rejected(self):
        cases = [
            (self.proposal(rule_id="proc.nope"), "unknown_rule"),
            (self.proposal(rule_id="Proc.Unsigned"), "invalid_rule_id"),
            (self.proposal(rule_id="proc.unsigned; drop"), "invalid_rule_id"),
            (self.proposal(rule_id="proc"), "invalid_rule_id"),
            (self.proposal(rule_id="proc.all"), "scanner_disable"),
            (self.proposal(rule_id=None), "missing_rule"),
            (self.proposal(rule_id=["proc.unsigned"]), "invalid_rule_id"),
            (self.proposal(expires_in_days=0), "invalid_expiry"),
            (self.proposal(expires_in_days=-1), "invalid_expiry"),
            (self.proposal(expires_in_days=91), "expiry_too_long"),
            (self.proposal(expires_in_days=10 ** 18), "expiry_too_long"),
            (self.proposal(expires_in_days=30.5), "invalid_type"),
            (self.proposal(expires_in_days=True), "invalid_type"),
            (self.proposal(expires_in_days=None), "invalid_type"),
            (self.proposal(type="severity_adjustment", rule_id="proc.staging_folder", new_severity="critical"), "invalid_severity"),
            (self.proposal(type="severity_adjustment", rule_id="proc.staging_folder", new_severity="high"), "severity_not_lower"),
            (self.proposal(type="severity_adjustment", rule_id="proc.staging_folder", new_severity="med"), "severity_not_lower"),
            (self.proposal(type="severity_adjustment", rule_id="proc.unsigned", new_severity="low"), "severity_not_lower"),
            (self.proposal(type="severity_adjustment", rule_id="proc.unsigned"), "missing_severity"),
            (self.proposal(type="severity_adjustment", rule_id="proc.unsigned", new_severity="INFO"), "invalid_severity"),
            (self.proposal(new_severity="info"), "unexpected_field"),
            (self.proposal(foo="bar"), "unknown_field"),
            (self.proposal(match={"sha256": sha(A_BYTES), "extra": 1}), "unknown_field"),
            (self.proposal(rationale=["not", "a", "string"]), "invalid_type"),
        ]
        for prop, code in cases:
            with self.subTest(code=code, prop=str(prop)[:140]):
                self.assert_rejected(prop, code)
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(), "extra": True})
        self.assertEqual(r.status, 422, r.body)
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(), "source": {"kind": "model", "approved": True}})
        self.assertIn("unknown_field", self.codes(r))

    def test_ok_injected_rationale_content_rejected(self):
        cases = [
            ("x" * 2001, "too_long"),
            ("nul\x00byte", "invalid_characters"),
            ("escape\x1b[31mred", "invalid_characters"),
            ("bell\x07", "invalid_characters"),
            ("rtl\u202eoverride", "invalid_characters"),
            ("<script>alert(1)</script>", "executable_content"),
            ("<img src=x onerror=alert(1)>", "executable_content"),
            ("<iframe src=//example.test>", "executable_content"),
            ("javascript:alert(1)", "executable_content"),
        ]
        for text, code in cases:
            with self.subTest(code=code, text=text[:40]):
                self.assert_rejected(self.proposal(rationale=text), code, source={"kind": "model"})

    def test_finding_html_event_handler_markup_in_rationale_accepted(self):
        """Expected: rationale markup with active content is rejected like ``onerror=``/``<script>`` (422
        executable_content). Actual: EXEC_RE only lists onerror/onload/onclick, so other event handlers and markup are
        stored verbatim in a pending proposal and served back by GET /rule-proposals (rendering then depends entirely on
        frontend escaping)."""
        accepted = []
        for text in ('<img src=x onmouseover="alert(1)">', "<svg><animate onbegin=alert(1) attributeName=x></svg>",
                     '<a href="https://phish.example.test/">click to verify</a>', "<body onfocus=alert(1)>"):
            r = self.post_proposal(self.proposal(rationale=text), source={"kind": "model"})
            if r.status == 201:
                accepted.append(text)
                self.c.post(f"/rule-proposals/{r.json()['id']}/reject", {"reason": "qa"})
        self.assertEqual(accepted, [], f"markup accepted into proposals: {accepted}")

    def test_finding_evidence_refs_from_other_investigation_accepted(self):
        """Expected: evidence_refs must belong to the proposal's investigation (422). Actual: with an explicit
        investigation_id the refs are only checked for existence, so a proposal (and its later ``rules.decision``
        evidence) for investigation 1 cites evidence of investigation 2."""
        inv1 = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        inv2 = self.c.post("/investigations", {"target": {"type": "process", "pid": 200}}).json()
        r = self.post_proposal(self.proposal(evidence_refs=[inv2["snapshot_evidence_id"]]), investigation_id=inv1["id"])
        self.assertEqual(r.status, 422, f"cross-investigation evidence ref accepted: {r.body[:300]}")

    def test_ok_mixed_investigation_refs_do_not_link_any_investigation(self):
        inv1 = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        inv2 = self.c.post("/investigations", {"target": {"type": "process", "pid": 200}}).json()
        p = self.propose(self.proposal(evidence_refs=[inv1["snapshot_evidence_id"], inv2["snapshot_evidence_id"]]))
        self.assertIsNone(p["investigation_id"])

    def test_ok_model_source_gets_same_validation_and_needs_approval(self):
        self.assert_rejected(self.proposal(match={"sha256": "*"}), "wildcard", source={"kind": "model"})
        p = self.propose(source={"kind": "model"})
        self.assertEqual((p["status"], p["source"]["kind"]), ("pending", "model"))
        self.assertEqual(self.engine().active(), [])
        pv = self.preview(p["id"])
        r = self.accept(p["id"], pv["id"], None, expect=403)
        self.assertEqual(r["error"]["code"], "approval_required")
        r = self.accept(p["id"], pv["id"], "apv_forged", expect=403)
        self.assertEqual(r["error"]["code"], "approval_invalid")
        r = self.c.post("/approvals", {"action": "rules.accept", "target": {"proposal_id": p["id"]},
                                        "params": {"preview_id": pv["id"]}})
        self.assertNotEqual(r.status, 201, "approval without confirm must not be issued")
        self.assertEqual(self.exception_total(), 0)
        procs, _ = self.hooked()
        self.assertNotIn("suppressedFlags", procs[100])

    def test_ok_no_internal_auto_accept_path(self):
        root = os.path.dirname(os.path.dirname(rules.__file__))
        hits = []
        for dirpath, _dirs, names in os.walk(root):
            for n in names:
                if not n.endswith(".py") or os.path.join("sentinel", "rules") in dirpath:
                    continue
                with open(os.path.join(dirpath, n), encoding="utf-8") as fh:
                    text = fh.read()
                if re.search(r"\.(accept|create_proposal|rollback)\s*\(", text) and 'services["rules"]' in text:
                    hits.append(n)
        self.assertEqual(hits, [], "packages outside sentinel/rules calling rules accept/create/rollback")


# ==================================================================================================== 2. narrow scope
class NarrowScopeQa(RulesQaBase):
    def test_ok_exception_affects_only_target_rule_and_hash(self):
        procs_before, conns_before = self.live()
        _, _, out = self.full_accept()
        eid = out["exception"]["id"]
        procs, conns = self.hooked()
        a = procs[100]
        self.assertEqual(a["flags"], [["med", STAGING]], "other rule on the same hash must stay")
        self.assertEqual(a["suppressedFlags"], [{"sev": "low", "why": "Unsigned binary", "ruleId": "proc.unsigned",
                                                  "exceptionId": eid}])
        self.assertEqual((a["baselineLevel"], a["level"]), (2, 2))
        self.assertEqual(procs[200], {p["pid"]: p for p in procs_before}[200], "same rule, different hash untouched")
        self.assertNotIn("suppressedFlags", procs[200])
        # exact-hash semantics: the same bytes at a different path are covered (no path condition was given)
        self.assertEqual(procs[400]["suppressedFlags"][0]["ruleId"], "proc.unsigned")
        self.assertEqual(procs[400]["baselineLevel"], 1)
        self.assertEqual(conns, conns_before, "connection rules are a different rule id")
        mod = hooks.apply_module("sigcheck", self.legacy.module_detail("sigcheck"), self.engine())
        self.assertNotIn("suppressedFlags", mod)
        self.assertEqual(len(mod["flags"]), 2, "sig.* rules on the same hash untouched")

    def test_ok_path_condition_excludes_same_hash_elsewhere(self):
        self.full_accept(self.proposal(match={"sha256": sha(A_BYTES), "path": self.a}))
        procs, _ = self.hooked()
        self.assertIn("suppressedFlags", procs[100])
        self.assertNotIn("suppressedFlags", procs[400])

    def test_ok_same_path_different_content_not_suppressed(self):
        self.full_accept()
        pa = {p["pid"]: p for p in self.live()[0]}[100]
        twins = [copy.deepcopy(pa), dict(copy.deepcopy(pa), pid=101)]
        out, _ = hooks.apply_live(twins, [], self.engine())
        self.assertTrue(all("suppressedFlags" in p for p in out))
        with open(self.a, "wb") as fh:
            fh.write(b"MZ qa replaced content")
        out, _ = hooks.apply_live(twins, [], self.engine())
        self.assertIs(out, twins, "a different hash at the same path must not match")

    def test_ok_severity_adjustment_keeps_baseline_visible(self):
        _, _, out = self.full_accept(self.proposal(type="severity_adjustment", rule_id="proc.staging_folder", new_severity="low"))
        eid = out["exception"]["id"]
        a = self.hooked()[0][100]
        self.assertIn(["low", STAGING], a["flags"])
        self.assertIn(["low", "Unsigned binary"], a["flags"])
        self.assertEqual(a["adjustedFlags"], [{"sev": "low", "baselineSev": "med", "why": STAGING, "ruleId": "proc.staging_folder",
                                                "exceptionId": eid}])
        self.assertEqual((a["baselineLevel"], a["level"]), (2, 1))
        self.assertEqual(out["exception"]["baseline_severity"], "med")

    def test_ok_legacy_server_module_detail_and_summary(self):
        """server.py module_detail/module_summary wired to the v1 rules engine (server.V1 patched to the AppEnv app)."""
        art = self.c.post("/artifacts", {"path": self.a})
        self.assertEqual(art.status, 201, art.body)
        res = sigcheck_result([(self.a, sha(A_BYTES), "med", SIG_STAGING), (self.b, sha(B_BYTES), "med", SIG_STAGING)])
        with LegacyServer(res={"sigcheck": res}, start_http=False) as legacy:
            s = legacy.server
            with mock.patch.object(s, "V1", self.env.app):
                before_detail = json.dumps(s.module_detail("sigcheck"), sort_keys=True)
                _, _, out = self.full_accept(self.proposal(rule_id="sig.staging_unsigned"))
                d = s.module_detail("sigcheck")
                rows = {r["cells"][0]: r for r in d["table"]["rows"]}
                self.assertEqual(rows[self.a]["flags"], [])
                self.assertEqual(rows[self.a]["suppressedFlags"][0]["sev"], "med")
                self.assertEqual(rows[self.a]["baselineLevel"], 2)
                self.assertEqual(rows[self.b]["flags"], [("med", SIG_STAGING)])
                self.assertEqual([f["text"] for f in d["flags"]], [f"{self.b} | Unsigned"])
                self.assertEqual(d["suppressedFlags"][0]["sev"], "med")
                self.assertEqual(d["suppressedCount"], 1)
                summ = s.module_summary(s.MOD_BY_ID["sigcheck"])
                self.assertEqual((summ["counts"]["med"], summ["excludedCount"]), (1, 0))
                self.assertEqual(json.dumps(s.RES["sigcheck"], sort_keys=True), json.dumps(res, sort_keys=True))
                self.rollback(out["exception"]["id"])
                self.assertEqual(json.dumps(s.module_detail("sigcheck"), sort_keys=True), before_detail)


# ==================================================================================================== 3. expiry/staleness
class ExpiryAndStalenessQa(RulesQaBase):
    def test_ok_expiry_boundary_without_sweep(self):
        self.full_accept(self.proposal(expires_in_days=1))
        self.clock.advance(86400 - 1)
        self.assertIn("suppressedFlags", self.hooked()[0][100])
        self.clock.advance(1)  # exactly expires_at: no longer active
        procs, conns = self.live()
        self.assertIs(hooks.apply_live(procs, conns, self.engine())[0], procs)

    def test_ok_rollback_restores_identical_output(self):
        _, _, out = self.full_accept()
        self.rollback(out["exception"]["id"])
        procs, conns = self.live()
        p2, c2 = hooks.apply_live(procs, conns, self.engine())
        self.assertIs(p2, procs)
        self.assertIs(c2, conns)

    def test_ok_stale_preview_after_other_exception_rolled_back(self):
        _, _, other = self.full_accept(self.proposal(rule_id="proc.staging_folder"))
        p = self.propose()
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        self.rollback(other["exception"]["id"])
        r = self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "rule_revision_changed")
        self.assertEqual(self.c.get(f"/approvals/{apv}").json()["status"], "active")
        self.assertEqual(self.c.get(f"/rule-proposals/{p['id']}").json()["status"], "previewed")

    def test_ok_stale_preview_after_other_exception_expired(self):
        self.full_accept(self.proposal(rule_id="proc.staging_folder", expires_in_days=1))
        self.clock.advance(86400 - 300)
        p = self.propose()
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        self.clock.advance(301)  # other exception expires; approval TTL (300 s) not the reason: issue a fresh one
        r = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]}, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "rule_revision_changed")
        self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertEqual(self.exception_total(), 1)

    def test_ok_stale_preview_after_legacy_rule_source_change(self):
        p = self.propose()
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        src = self.legacy.rules_source()
        src["text_rules"] = [["WINLOGON", "Shell=", "high", "QA changed rule source"]]
        with mock.patch.object(self.legacy, "rules_source", return_value=src):
            r = self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertIn(r["error"]["details"].get("reason"), ("rule_revision_changed", None))
        self.assertEqual(self.exception_total(), 0)

    def test_ok_accept_after_reject_with_previously_issued_approval(self):
        p = self.propose()
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        self.assertEqual(self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "qa"}).status, 200)
        r = self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "not_open")
        self.assertEqual(self.exception_total(), 0)

    def test_ok_accept_after_proposal_expired(self):
        p = self.propose()
        pv = self.preview(p["id"])
        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        self.clock.advance(7 * 86400 + 1)
        self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertEqual(self.c.get(f"/rule-proposals/{p['id']}").json()["status"], "expired")
        self.assertEqual(self.exception_total(), 0)

    def test_ok_approval_bound_to_one_proposal(self):
        p1 = self.propose()
        p2 = self.propose(self.proposal(rule_id="proc.staging_folder"))
        pv1, pv2 = self.preview(p1["id"]), self.preview(p2["id"])
        apv1 = self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv1["id"]})
        r = self.accept(p2["id"], pv2["id"], apv1, expect=403)
        self.assertEqual(r["error"]["code"], "approval_invalid")
        r = self.accept(p1["id"], pv2["id"], apv1, expect=409)
        self.assertEqual(self.exception_total(), 0)
        self.accept(p1["id"], pv1["id"], apv1)
        r = self.accept(p1["id"], pv1["id"], apv1, expect=409)  # replay
        self.assertEqual(self.exception_total(), 1)

    def test_ok_rollback_approval_not_replayable(self):
        _, _, out = self.full_accept()
        eid = out["exception"]["id"]
        apv = self.approve("rules.rollback", {"exception_id": eid})
        self.assertEqual(self.c.post(f"/rules/{eid}/rollback", {"approval_id": apv}).status, 200)
        _, _, out2 = self.full_accept()
        eid2 = out2["exception"]["id"]
        r = self.c.post(f"/rules/{eid2}/rollback", {"approval_id": apv})
        self.assertEqual(r.status, 403, r.body)
        self.assertEqual(self.c.get(f"/rule-exceptions/{eid2}").json()["status"], "active")


# ==================================================================================================== 4. hook identity
class HookIdentityQa(RulesQaBase):
    def test_ok_identity_without_exceptions(self):
        procs, conns = self.live()
        snap = json.dumps([procs, conns], sort_keys=True)
        p2, c2 = hooks.apply_live(procs, conns, self.engine())
        self.assertIs(p2, procs)
        self.assertIs(c2, conns)
        mod = self.legacy.module_detail("sigcheck")
        self.assertIs(hooks.apply_module("sigcheck", mod, self.engine()), mod)
        self.assertIs(hooks.active_flags("sigcheck", mod["flags"], mod["table"], self.engine()), mod["flags"])
        self.assertEqual(json.dumps([procs, conns], sort_keys=True), snap)

    def test_ok_identity_with_unrelated_active_exception(self):
        self.full_accept(self.proposal(rule_id="sig.staging_unsigned"))
        self.legacy.live["procs"] = [p for p in self.legacy.live["procs"] if p["pid"] == 200]
        self.legacy.live["conns"] = [c for c in self.legacy.live["conns"] if c["pid"] == 200]
        procs, conns = self.live()
        p2, c2 = hooks.apply_live(procs, conns, self.engine())
        self.assertIs(p2, procs)
        self.assertIs(c2, conns)

    def test_ok_matcher_errors_fail_open(self):
        self.full_accept()
        eng = self.engine()
        procs, conns = self.live()
        mod = self.legacy.module_detail("sigcheck")
        with mock.patch.object(eng, "find", side_effect=RuntimeError("boom")):
            self.assertIs(hooks.apply_live(procs, conns, eng)[0], procs)
            self.assertIs(hooks.apply_module("sigcheck", mod, eng), mod)
            self.assertIs(hooks.active_flags("sigcheck", mod["flags"], mod["table"], eng), mod["flags"])
        with mock.patch.object(eng.hasher, "sha256", side_effect=MemoryError("hash failure")):
            self.assertIs(hooks.apply_live(procs, conns, eng)[0], procs)

    def test_ok_database_errors_do_not_reach_hook_path(self):
        self.full_accept()
        with mock.patch.object(self.env.ctx.db, "query", side_effect=RuntimeError("database is locked")), \
                mock.patch.object(self.env.ctx.db, "query_one", side_effect=RuntimeError("database is locked")):
            procs = self.hooked()[0]
        self.assertIn("suppressedFlags", procs[100])

    def test_finding_engine_state_errors_escape_hooks(self):
        """Expected (hooks docstring / bullet "never break grading"): any error inside the hook returns the original
        flags. Actual: ``engine.mark_hook``/``engine.has_active`` run outside the try/except in apply_live and
        apply_module, so an error there (synthetic trigger: clock/lock failure) propagates; in server.py live_loop this
        aborts the whole LIVE update and module_summary/module_detail would 500."""
        eng = self.engine()
        procs, conns = self.live()
        mod = self.legacy.module_detail("sigcheck")
        escaped = []
        for attr in ("has_active", "mark_hook"):
            with mock.patch.object(eng, attr, side_effect=RuntimeError("engine state failure")):
                for name, call in (("apply_live", lambda: hooks.apply_live(procs, conns, eng)),
                                   ("apply_module", lambda: hooks.apply_module("sigcheck", mod, eng))):
                    try:
                        call()
                    except RuntimeError:
                        escaped.append(f"{name}<-{attr}")
        self.assertEqual(escaped, [], f"hook errors escaped: {escaped}")

    def test_ok_server_module_detail_survives_matcher_error(self):
        self.c.post("/artifacts", {"path": self.a})
        res = sigcheck_result([(self.a, sha(A_BYTES), "med", SIG_STAGING)])
        with LegacyServer(res={"sigcheck": res}, start_http=False) as legacy:
            s = legacy.server
            with mock.patch.object(s, "V1", self.env.app):
                self.full_accept(self.proposal(rule_id="sig.staging_unsigned"))
                with mock.patch.object(self.engine(), "find", side_effect=RuntimeError("boom")):
                    d = s.module_detail("sigcheck")
                    summ = s.module_summary(s.MOD_BY_ID["sigcheck"])
        self.assertEqual(len(d["flags"]), 1)
        self.assertEqual(summ["counts"]["med"], 1)


# ==================================================================================================== 5. audit
class AuditQa(RulesQaBase):
    SECRET = "hunter2-QA-SECRET-value"

    def audit_items(self):
        return self.env.ctx.audit.list(category="rules", limit=200)[0]

    def test_ok_accept_reject_rollback_audited_without_token(self):
        _, _, out = self.full_accept()
        self.rollback(out["exception"]["id"])
        p = self.propose(self.proposal(rule_id="proc.staging_folder"))
        self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "not needed"})
        items = self.audit_items()
        actions = {i["action"] for i in items}
        self.assertTrue({"rules.exception.accept", "rules.exception.rollback", "rules.proposal.reject"} <= actions, actions)
        acc = next(i for i in items if i["action"] == "rules.exception.accept")
        self.assertEqual(acc["details"]["rule_id"], "proc.unsigned")
        self.assertEqual(acc["details"]["sha256"], sha(A_BYTES))
        self.assertTrue(acc["details"]["approval_id"].startswith("apv_"))
        blob = json.dumps(self.env.ctx.audit.list(limit=500)[0])
        self.assertNotIn(self.env.token, blob)

    def test_ok_secret_in_reject_reason_redacted_in_audit(self):
        p = self.propose()
        r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": f"false positive password={self.SECRET}"})
        self.assertEqual(r.status, 200, r.body)
        blob = json.dumps(self.audit_items())
        self.assertNotIn(self.SECRET, blob)

    def test_finding_secret_in_reject_reason_stored_unredacted(self):
        """Expected: free-text reject reasons are redacted like audit details before being persisted and served.
        Actual: the reason is stored verbatim in rule_proposals.decision_reason and the rule_events journal, and returned by
        GET /rule-proposals/:id and GET /rules/events (audit itself is redacted)."""
        p = self.propose()
        self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": f"false positive password={self.SECRET}"})
        leaks = []
        if self.SECRET in self.c.get(f"/rule-proposals/{p['id']}").body.decode("utf-8", "replace"):
            leaks.append("GET /rule-proposals/:id")
        if self.SECRET in self.c.get("/rules/events").body.decode("utf-8", "replace"):
            leaks.append("GET /rules/events")
        self.assertEqual(leaks, [], f"secret-looking reason served verbatim by {leaks}")


if __name__ == "__main__":
    unittest.main()
