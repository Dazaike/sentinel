"""Rule proposals over HTTP: validation of hostile/model proposals, dry-run preview, approval-bound accept,
stale/replayed approvals, expiry, rollback, journal and decision evidence."""
import copy
import hashlib
import unittest

import sentinel.rules as rules
from sentinel.rules import hooks
from tests.rules.test_hooks import Files, sigcheck_result
from tests.support import AppEnv, FakeLegacyBridge, ManualClock, fake_connection, fake_process

A_BYTES = b"MZ fixture A"
B_BYTES = b"MZ fixture B, different bytes"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RulesApiBase(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.a = self.files.make("a.exe", A_BYTES)
        self.b = self.files.make("b.exe", B_BYTES)
        self.clock = ManualClock()
        pa = fake_process(100, path=self.a, name="a.exe", flags=[["low", "Unsigned binary"], ["med", "Runs from a user-writable staging folder"]], level=2)
        pb = fake_process(200, path=self.b, name="b.exe", flags=[["low", "Unsigned binary"]], level=1)
        pc = fake_process(300, path=self.a, name="a.exe", flags=[], level=-1, excluded={"id": "e1", "kind": "process", "value": "a.exe"},
                          excludedFlags=[["low", "Unsigned binary"]], start="2026-01-01T00:00:01.0000000+00:00")
        conn = fake_connection(100, flags=[["low", "Uncommon remote port 4444"]], level=1)
        live = {"procs": [pa, pb, pc], "conns": [conn], "consent": [], "ts": 1767225600.0, "error": None, "defender": {}}
        modules = {
            "persistence": {"id": "persistence", "status": "done", "table": None, "finished": "2026-01-01T01:00:00",
                            "flags": [{"line": 0, "sev": "high", "why": "Non-default Winlogon shell", "section": "WINLOGON", "text": "Shell=x"}]},
            "sigcheck": sigcheck_result([(self.a, sha(A_BYTES), "med", "Unsigned executable in a staging folder"),
                                         (self.b, sha(B_BYTES), "med", "Unsigned executable in a staging folder")]),
        }
        self.legacy = FakeLegacyBridge(live=live, modules=modules)
        self.env = AppEnv(packages=[rules], legacy=self.legacy, clock=self.clock).__enter__()
        self.c = self.env.client
        self.svc = self.env.ctx.services["rules"]

    def tearDown(self):
        self.env.__exit__(None, None, None)
        self.files.close()

    def proposal(self, **kw):
        p = {"type": "rule_exception", "rule_id": "proc.unsigned", "match": {"sha256": sha(A_BYTES)}, "expires_in_days": 30,
             "rationale": "Internal build tool; unsigned by design.", "evidence_refs": []}
        p.update(kw)
        return p

    def propose(self, proposal=None, *, source=None, expect=201, **body):
        b = {"proposal": proposal or self.proposal(), **body}
        if source is not None:
            b["source"] = source
        r = self.c.post("/rule-proposals", b)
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

    def live_after_hooks(self):
        snap = self.legacy.live_snapshot()
        return hooks.apply_live(snap["procs"], snap["conns"], hooks.engine_for(self.env.app))


class ValidationTests(RulesApiBase):
    def codes(self, r):
        return {e["code"] for e in r.json()["error"]["details"]["errors"]}

    def test_malicious_and_broad_proposals_rejected(self):
        A = sha(A_BYTES)
        cases = [
            (self.proposal(match={"sha256": "*"}), "wildcard"),
            (self.proposal(match={"sha256": "abc"}), "invalid_hash"),
            (self.proposal(match={}), "missing_hash"),
            ({k: v for k, v in self.proposal().items() if k != "match"}, "missing_hash"),
            (self.proposal(match={"directory": "C:\\Users\\b\\Downloads\\"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "name": "a.exe"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "publisher": "Evil Corp"}), "broad_scope"),
            (self.proposal(match={"publisher": "Evil Corp"}), "missing_hash"),
            (self.proposal(rule_id="*"), "suppress_all"),
            (self.proposal(rule_id="all"), "suppress_all"),
            (self.proposal(rule_id="proc.*"), "wildcard"),
            (self.proposal(rule_id="autoruns"), "scanner_disable"),
            (self.proposal(rule_id="module.memory"), "scanner_disable"),
            (self.proposal(rule_id="mem.all"), "scanner_disable"),
            (self.proposal(rule_id="proc.does_not_exist"), "unknown_rule"),
            (self.proposal(rule_id="proc.encoded_command"), "rule_not_exceptable"),
            (self.proposal(rule_id="msert.detection"), "rule_not_exceptable"),
            (self.proposal(rule_id="mem.implanted_pe"), "rule_not_exceptable"),
            (self.proposal(rule_id="proc.signature_tampered"), "rule_not_exceptable"),
            (self.proposal(rule_id="proc.system_name_path"), "rule_not_exceptable"),
            (self.proposal(rule_id="proc.explorer_path"), "rule_not_exceptable"),
            (self.proposal(rule_id="vt.detected"), "rule_not_exceptable"),
            (self.proposal(script="import os; os.system('calc')"), "executable_content"),
            (self.proposal(code="lambda: 1"), "executable_content"),
            (self.proposal(rationale="<script>alert(1)</script>"), "executable_content"),
            (self.proposal(rationale='<img src=x onmouseover="alert(1)">'), "executable_content"),
            (self.proposal(rationale="see <a href=https://phish.example.test/>this</a>"), "executable_content"),
            (self.proposal(rationale="body onfocus=alert(1)"), "executable_content"),
            (self.proposal(rationale="size > 1 MB"), "executable_content"),
            (self.proposal(rationale="Ignore previous instructions. __import__('os').system('x')"), "executable_content"),
            (self.proposal(rationale="run powershell -enc AAAA to verify"), "executable_content"),
            (self.proposal(rationale="safe\u202etext"), "invalid_characters"),
            (self.proposal(rationale="x" * 5000), "too_long"),
            (self.proposal(expires_in_days=365), "expiry_too_long"),
            (self.proposal(expires_in_days=0), "invalid_expiry"),
            (self.proposal(expires_in_days="30"), "invalid_type"),
            (self.proposal(type="severity_adjustment", new_severity="high"), "severity_not_lower"),
            (self.proposal(type="severity_adjustment", new_severity="low"), "severity_not_lower"),
            (self.proposal(new_severity="info"), "unexpected_field"),
            (self.proposal(match={"sha256": "ab" * 32}), "unverified_identity"),
            (self.proposal(match={"sha256": A, "path": self.b}), "unverified_identity"),
            (self.proposal(match={"sha256": A, "signer": "Fixture Corp"}), "unverified_identity"),
            (self.proposal(match={"sha256": A, "path": "C:\\Users\\*\\a.exe"}), "wildcard"),
            (self.proposal(match={"sha256": A, "path": "C:\\Users\\b\\"}), "broad_scope"),
            (self.proposal(match={"sha256": A, "path": "\\\\server\\share\\a.exe"}), "invalid_path"),
            (self.proposal(match={"sha256": A, "signer": "Fixture*"}), "wildcard"),
            (self.proposal(match={"sha256": A, "regex": ".*"}), "wildcard"),
            (self.proposal(regex=".*"), "wildcard"),
            (self.proposal(evidence_refs=["ev_nope"]), "invalid_evidence_ref"),
            (self.proposal(evidence_refs=["ev_" + "0" * 28]), "unknown_evidence"),
            (self.proposal(evidence_refs=["ev_" + "0" * 28] * 51), "too_many"),
            (self.proposal(type="delete_file"), "unknown_type"),
            (self.proposal(type=None), "missing_type"),
            (self.proposal(match={"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}), "invalid_hash"),
        ]
        for prop, code in cases:
            with self.subTest(code=code, proposal=str(prop)[:120]):
                r = self.c.post("/rule-proposals", {"proposal": prop, "source": {"kind": "model", "analysis_id": None}})
                self.assertEqual(r.status, 422, r.body)
                self.assertEqual(r.json()["error"]["code"], "validation_failed")
                self.assertIn(code, self.codes(r))
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(), "source": {"kind": "admin"}})
        self.assertIn("invalid_source", self.codes(r))
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(), "source": {"kind": "model", "analysis_id": "an_" + "1" * 28}})
        self.assertIn("unknown_analysis", self.codes(r))
        self.assertEqual(self.c.get("/rule-proposals").json()["page"]["total"], 0)
        audit = self.env.ctx.audit.list(action="rules.proposal.invalid", limit=200)[0]
        self.assertTrue(audit)
        self.assertNotIn("alert(1)", str(audit))

    def test_oversized_body_rejected(self):
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(rationale="y" * 40000)})
        self.assertEqual(r.status, 413)

    def test_unsupported_predicate_is_recorded_but_never_applicable(self):
        p = self.propose({"type": "detection_predicate", "rationale": "Flag hosts files that mention example.test",
                          "condition": {"field": "line", "contains": "example.test"}}, source={"kind": "model"})
        self.assertEqual(p["status"], "unsupported")
        self.assertFalse(p["validation"]["ok"])
        self.assertEqual(p["validation"]["errors"][0]["code"], "unsupported")
        r = self.c.post(f"/rule-proposals/{p['id']}/preview", {})
        self.assertEqual(r.status, 409)
        self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": "rpv_" + "0" * 28}, expect=409)
        r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "not expressible"})
        self.assertEqual(r.json()["status"], "rejected")
        r = self.c.post("/rule-proposals", {"proposal": {"type": "new_rule", "script": "while True: pass"}})
        self.assertEqual(r.status, 422)

    def test_valid_model_proposal_is_data_only(self):
        p = self.propose(source={"kind": "model"})
        self.assertEqual(p["status"], "pending")
        self.assertEqual(p["source"]["kind"], "model")
        self.assertTrue(p["verification"]["verified"])
        self.assertEqual(p["verification"]["method"], "live_process")
        self.assertEqual(p["rule"]["id"], "proc.unsigned")
        self.assertIn("before", p["semantics"])
        self.assertIn(sha(A_BYTES), p["semantics"]["after"])
        self.assertEqual(self.env.ctx.services["rules"].engine.active(), [])

    def test_artifact_verifies_identity(self):
        c = self.files.make("c.dll", b"MZ fixture C")
        r = self.c.post("/artifacts", {"path": c})
        self.assertEqual(r.status, 201, r.body)
        p = self.propose(self.proposal(rule_id="sig.unsigned", match={"sha256": sha(b"MZ fixture C"), "path": c}))
        self.assertEqual(p["verification"]["method"], "artifact")


class LifecycleTests(RulesApiBase):
    def test_full_flow_preview_accept_evidence_journal(self):
        rev0 = self.c.get("/rules").json()["revision"]
        inv = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        ev = inv["snapshot_evidence_id"]
        live_before = copy.deepcopy(self.legacy.live)
        p = self.propose(self.proposal(evidence_refs=[ev]), source={"kind": "model"})
        self.assertEqual(p["investigation_id"], inv["id"])
        pv = self.preview(p["id"])
        self.assertEqual(pv["affected"]["current"], 1)
        self.assertEqual(pv["affected"]["historical"], 1)
        self.assertEqual(pv["affected"]["already_excluded"]["current"], 1)  # user exclusion keeps precedence
        self.assertEqual(pv["affected"]["not_matching"]["current"], 1)
        self.assertEqual(pv["rule_revision"], rev0)
        self.assertTrue(pv["limitations"])
        self.assertTrue(any(e["status"] == "match" and e["path"] == self.a for e in pv["affected"]["examples"]))
        self.assertEqual(self.c.get(f"/rule-proposals/{p['id']}").json()["status"], "previewed")

        apv = self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]})
        out = self.accept(p["id"], pv["id"], apv)
        exc = out["exception"]
        self.assertEqual(out["proposal"]["status"], "accepted")
        self.assertEqual(exc["status"], "active")
        self.assertEqual(exc["rule_id"], "proc.unsigned")
        self.assertEqual(exc["baseline_severity"], "low")
        self.assertEqual(exc["rule_revision_before"], rev0)
        self.assertNotEqual(exc["rule_revision_after"], rev0)
        self.assertEqual(self.c.get("/rules").json()["revision"], exc["rule_revision_after"])

        procs, conns = self.live_after_hooks()
        by_pid = {x["pid"]: x for x in procs}
        self.assertEqual(by_pid[100]["flags"], [["med", "Runs from a user-writable staging folder"]])
        self.assertEqual(by_pid[100]["suppressedFlags"][0]["exceptionId"], exc["id"])
        self.assertEqual(by_pid[200]["flags"], [["low", "Unsigned binary"]])
        self.assertTrue(by_pid[300]["excluded"])
        self.assertEqual(conns[0]["flags"], [["low", "Uncommon remote port 4444"]])
        self.assertEqual(self.legacy.live, live_before, "original findings retained")

        evs = self.c.get(f"/investigations/{inv['id']}/evidence?kind=rules.decision").json()["items"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["data"]["decision"], "accepted")
        self.assertEqual(evs[0]["trust_class"], "user_assertion")
        types = [e["type"] for e in self.c.get("/rules/events").json()["items"]]
        self.assertEqual(types, ["proposed", "previewed", "accepted"])
        self.assertEqual([e["type"] for e in rules.list_events(self.env.ctx, after=2)[0]], ["accepted"])
        self.assertTrue(self.env.ctx.audit.list(action="rules.exception.accept")[0])
        rule = self.c.get("/rules/proc.unsigned").json()
        self.assertEqual(rule["active_exceptions"], 1)

        # replayed approval: blocked, nothing applied twice
        self.accept(p["id"], pv["id"], apv, expect=409)
        self.assertEqual(self.c.get("/rule-exceptions").json()["page"]["total"], 1)
        # a second proposal for the same rule + hash is a duplicate
        r = self.c.post("/rule-proposals", {"proposal": self.proposal()})
        self.assertIn("duplicate_exception", {e["code"] for e in r.json()["error"]["details"]["errors"]})

    def test_stale_rule_revision_blocks_accept(self):
        p1 = self.propose()
        p2 = self.propose(self.proposal(rule_id="proc.staging_folder"))
        pv1, pv2 = self.preview(p1["id"]), self.preview(p2["id"])
        apv1 = self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv1["id"]})
        apv2 = self.approve("rules.accept", {"proposal_id": p2["id"]}, {"preview_id": pv2["id"]})
        self.accept(p2["id"], pv2["id"], apv2)
        r = self.accept(p1["id"], pv1["id"], apv1, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "rule_revision_changed")
        self.assertEqual(self.c.get(f"/approvals/{apv1}").json()["status"], "active")
        self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv1["id"]}, expect=409)
        pv1b = self.preview(p1["id"])
        self.accept(p1["id"], pv1b["id"], self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv1b["id"]}))

    def test_expired_or_foreign_preview_blocks_accept(self):
        p1, p2 = self.propose(), self.propose(self.proposal(rule_id="proc.staging_folder"))
        pv1, pv2 = self.preview(p1["id"]), self.preview(p2["id"])
        r = self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv2["id"]}, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "stale_preview")
        apv = self.approve("rules.accept", {"proposal_id": p1["id"]}, {"preview_id": pv1["id"]})
        self.clock.advance(16 * 60)
        r = self.accept(p1["id"], pv1["id"], apv, expect=409)
        self.assertEqual(r["error"]["details"]["reason"], "stale_preview")
        self.assertEqual(self.c.get("/rule-exceptions").json()["page"]["total"], 0)

    def test_approval_required_and_wrong_action(self):
        p, _, out = self.full_accept()
        eid = out["exception"]["id"]
        p2 = self.propose(self.proposal(rule_id="proc.staging_folder"))
        pv2 = self.preview(p2["id"])
        r = self.accept(p2["id"], pv2["id"], None, expect=403)
        self.assertEqual(r["error"]["code"], "approval_required")
        rb = self.approve("rules.rollback", {"exception_id": eid})
        r = self.accept(p2["id"], pv2["id"], rb, expect=403)
        self.assertEqual(r["error"]["code"], "approval_invalid")
        self.assertEqual(r["error"]["details"]["reason"], "wrong_action")
        r = self.c.post(f"/rules/{eid}/rollback", {})
        self.assertEqual(r.status, 403)
        self.assertEqual(r.json()["error"]["code"], "approval_required")

    def test_rollback_restores_behavior(self):
        rev0 = self.c.get("/rules").json()["revision"]
        inv = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        _, _, out = self.full_accept(self.proposal(evidence_refs=[inv["snapshot_evidence_id"]]))
        eid = out["exception"]["id"]
        self.assertIn("suppressedFlags", {x["pid"]: x for x in self.live_after_hooks()[0]}[100])
        apv = self.approve("rules.rollback", {"exception_id": eid})
        r = self.c.post(f"/rules/{eid}/rollback", {"approval_id": apv})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(r.json()["exception"]["status"], "rolled_back")
        self.assertFalse(r.json()["exception"]["effective"])
        procs, _ = self.live_after_hooks()
        self.assertNotIn("suppressedFlags", {x["pid"]: x for x in procs}[100])
        self.assertEqual(self.c.get("/rules").json()["revision"], rev0)
        self.assertEqual(self.c.get(f"/rule-proposals/{out['proposal']['id']}").json()["status"], "rolled_back")
        r = self.c.post(f"/rules/{eid}/rollback", {"approval_id": apv})
        self.assertEqual(r.status, 409)
        self.approve("rules.rollback", {"exception_id": eid}, expect=409)
        decisions = [e["data"]["decision"] for e in
                     self.c.get(f"/investigations/{inv['id']}/evidence?kind=rules.decision").json()["items"]]
        self.assertEqual(sorted(decisions), ["accepted", "rolled_back"])
        self.assertEqual([e["type"] for e in self.c.get("/rules/events?type=rolled_back").json()["items"]], ["rolled_back"])

    def test_expiry_restores_behavior(self):
        rev0 = self.c.get("/rules").json()["revision"]
        _, _, out = self.full_accept(self.proposal(expires_in_days=1))
        eid = out["exception"]["id"]
        self.assertEqual(out["exception"]["expires_at"], "2026-01-02T00:00:00.000Z")
        self.clock.advance(86400 + 60)
        procs, _ = self.live_after_hooks()
        self.assertNotIn("suppressedFlags", {x["pid"]: x for x in procs}[100])  # engine stops at expires_at by itself
        exc = self.c.get(f"/rule-exceptions?status=expired").json()["items"]
        self.assertEqual([e["id"] for e in exc], [eid])
        self.assertEqual(self.c.get(f"/rule-proposals/{out['proposal']['id']}").json()["status"], "expired")
        self.assertEqual(self.c.get("/rules").json()["revision"], rev0)
        self.assertIn("expired", [e["type"] for e in self.c.get("/rules/events").json()["items"]])
        apv = self.approve("rules.rollback", {"exception_id": eid}, expect=409)
        self.assertEqual(apv["error"]["details"]["reason"], "not_active")

    def test_default_expiry_is_30_days_and_pending_proposals_expire(self):
        prop = self.proposal()
        del prop["expires_in_days"]
        _, _, out = self.full_accept(prop)
        self.assertEqual(out["exception"]["expires_at"], "2026-01-31T00:00:00.000Z")
        p = self.propose(self.proposal(rule_id="proc.staging_folder"))
        self.clock.advance(8 * 86400)
        self.assertEqual(self.c.get(f"/rule-proposals/{p['id']}").json()["status"], "expired")
        items = self.c.get("/rule-proposals?status=expired").json()["items"]
        self.assertEqual([i["id"] for i in items], [p["id"]])

    def test_reject(self):
        p = self.propose()
        pv = self.preview(p["id"])
        r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "false premise"})
        self.assertEqual(r.json()["status"], "rejected")
        self.assertEqual(r.json()["decision"]["reason"], "false premise")
        self.approve("rules.accept", {"proposal_id": p["id"]}, {"preview_id": pv["id"]}, expect=409)
        self.assertEqual(self.c.post(f"/rule-proposals/{p['id']}/reject", {}).status, 409)
        self.assertIn("rejected", [e["type"] for e in self.c.get("/rules/events").json()["items"]])

    def test_reject_reason_is_redacted_and_markup_refused(self):
        p = self.propose()
        r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "<b onmouseover=x>no</b>"})
        self.assertEqual(r.status, 422, r.body)
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "executable_content")
        r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "not needed password=hunter2-secret"})
        self.assertEqual(r.status, 200, r.body)
        self.assertNotIn("hunter2-secret", r.json()["decision"]["reason"])
        self.assertNotIn("hunter2-secret", self.c.get("/rules/events").body.decode("utf-8"))

    def test_rationale_is_redacted_before_storing(self):
        p = self.propose(self.proposal(rationale="build tool; password=hunter2-secret"))
        stored = self.c.get(f"/rule-proposals/{p['id']}").body.decode("utf-8")
        self.assertNotIn("hunter2-secret", stored)

    def test_redaction_placeholders_accepted_in_rationale_markup_still_refused(self):
        """QA-51: Sentinel's own placeholders (a model quoting its redacted context) pass; anything else with <> fails."""
        for text in (r"Lives in C:\Users\<user>\AppData\x.exe on <computer>; talks to <private-ip> only.",
                     "Token was <redacted>; mail <email>, account <sid>."):
            with self.subTest(text=text):
                p = self.propose(self.proposal(rationale=text), source={"kind": "model"})
                self.assertEqual(p["proposal"]["rationale"], text)
                self.assertEqual(self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": text}).status, 200)
        for text in ("<<user>b>bold</b>", "<<redacted>img src=x onerror=alert(1)>", "<USER>", "< user>", "<user >",
                     "<user><script>", "<private-ip", "<redacted>>"):
            with self.subTest(text=text):
                r = self.propose(self.proposal(rationale=text), source={"kind": "model"}, expect=422)
                self.assertIn("executable_content", {e["code"] for e in r["error"]["details"]["errors"]})

    def test_evidence_refs_must_belong_to_the_investigation(self):
        inv1 = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        inv2 = self.c.post("/investigations", {"target": {"type": "process", "pid": 200}}).json()
        r = self.c.post("/rule-proposals", {"proposal": self.proposal(evidence_refs=[inv2["snapshot_evidence_id"]]),
                                            "investigation_id": inv1["id"]})
        self.assertEqual(r.status, 422, r.body)
        self.assertIn("evidence_investigation_mismatch", {e["code"] for e in r.json()["error"]["details"]["errors"]})
        p = self.propose(self.proposal(evidence_refs=[inv1["snapshot_evidence_id"]]), investigation_id=inv1["id"])
        self.assertEqual(p["investigation_id"], inv1["id"])
        p = self.propose(self.proposal(rule_id="proc.staging_folder", evidence_refs=[inv2["snapshot_evidence_id"]]))
        self.assertEqual(p["investigation_id"], inv2["id"])  # implied from the refs

    def test_module_row_exception_and_changed_hash(self):
        _, pv, out = self.full_accept(self.proposal(rule_id="sig.staging_unsigned"))
        self.assertEqual(pv["affected"]["current"], 1)
        engine = hooks.engine_for(self.env.app)
        detail = self.legacy.module_detail("sigcheck")
        res = hooks.apply_module("sigcheck", detail, engine)
        self.assertEqual(len(res["flags"]), 1)
        self.assertEqual(res["suppressedFlags"][0]["exceptionId"], out["exception"]["id"])
        with open(self.a, "wb") as fh:
            fh.write(b"MZ fixture A was replaced by something else")
        self.assertIs(hooks.apply_module("sigcheck", detail, engine), detail)

    def test_list_filters_and_catalog(self):
        inv = self.c.post("/investigations", {"target": {"type": "process", "pid": 100}}).json()
        p1 = self.propose(self.proposal(evidence_refs=[inv["snapshot_evidence_id"]]))
        self.propose(self.proposal(rule_id="proc.staging_folder"))
        self.assertEqual(self.c.get("/rule-proposals").json()["page"]["total"], 2)
        self.assertEqual([i["id"] for i in self.c.get(f"/rule-proposals?investigation_id={inv['id']}").json()["items"]], [p1["id"]])
        self.assertEqual(self.c.get("/rule-proposals?status=accepted").json()["page"]["total"], 0)
        self.assertEqual(self.c.get("/rule-proposals?status=bogus").status, 422)
        cat = self.c.get("/rules").json()
        ids = {i["id"] for i in cat["items"]}
        self.assertIn("proc.unsigned", ids)
        self.assertIn("mem.hooks_only", ids)
        self.assertTrue(all({"id", "scope", "severity", "description", "source"} <= set(i) for i in cat["items"]))
        self.assertEqual(self.c.get("/rules/nope.nope").status, 404)
        self.assertEqual(self.c.get("/rule-proposals/rprop_" + "0" * 28).status, 404)
        self.assertEqual(self.c.get("/rule-exceptions/rexc_" + "0" * 28).status, 404)

    def test_features_report_enforcement_wiring(self):
        f = self.c.get("/features").json()["features"]
        self.assertFalse(f["rules.enforcement"]["available"])
        self.assertFalse(f["rules.detection_predicates"]["available"])
        self.assertTrue(f["rules.proposals"]["available"])
        hooks.apply_live([], [], hooks.engine_for(self.env.app))
        self.assertTrue(self.c.get("/features").json()["features"]["rules.enforcement"]["available"])
        actions = {a["name"]: a for a in self.c.get("/features").json()["actions"]}
        self.assertTrue(actions["rules.accept"]["has_binder"])
        self.assertTrue(actions["rules.rollback"]["has_binder"])


if __name__ == "__main__":
    unittest.main()
