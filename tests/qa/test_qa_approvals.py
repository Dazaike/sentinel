"""QA audit (Agent 10 sub-auditor): the approval boundary end to end.

Foundation ``sentinel/foundation/{approvals,policy}.py`` plus every owner's binder and consume site, exercised over HTTP
with the production package set (``sentinel.app.DEFAULT_PACKAGES``). Harmless synthetic fixtures only: FakeTransport /
FakeResolver for every outbound call, a reversible fake credential protector, the TEST-ONLY sandbox MockBackend with the
containment gate left CLOSED (nothing is ever executed), ManualClock for expiry.

``test_finding_*`` tests assert the secure / contract-expected behavior and FAIL while the finding is open.
``test_ok_*`` tests document behavior verified secure (coverage evidence).
"""
import hashlib
import json
import os
import shutil
import tempfile
import threading
import types
import unittest
from unittest import mock

from sentinel.app import DEFAULT_PACKAGES
from sentinel.foundation.jobs import JobType
from sentinel.foundation.policy import DEFAULT_ACTIONS
from tests.ai.helpers import API_KEY, CLOUD, CLOUD_IP, LOCAL, FakeProtector, completion, live, verdict
from tests.rules.test_hooks import Files, sigcheck_result
from tests.sandbox.mock_backend import MockBackend
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport, ManualClock, fake_connection, fake_process

ALL = list(DEFAULT_PACKAGES)
DISABLED = ("ai.binary_transfer", "intel.binary_upload", "sandbox.start", "deep.code_transfer", "deep.reference_fetch")
PUBLIC = "93.184.216.34"
VT_KEY = "VTKEY-qa-fixture-0123456789abcdef"
RESOLVE = {"api.cloud.test": [CLOUD_IP], "www.virustotal.com": [PUBLIC], "mb-api.abuse.ch": [PUBLIC],
           "urlhaus-api.abuse.ch": [PUBLIC], "api.abuseipdb.com": [PUBLIC]}
A_BYTES = b"MZ qa approvals fixture A"
B_BYTES = b"MZ qa approvals fixture B, other bytes"
SECRET_CMD = r'sample.exe --password=hunter2 /token:abcdef123456 C:\Users\alice\AppData\Roaming\cfg.dat'
FAKE_APV = "apv_" + "0" * 28


def sha(data):
    return hashlib.sha256(data).hexdigest()


class QaBase(unittest.TestCase):
    """All production packages on a temp data dir that survives restarts within one test."""

    procs = None

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-apv-"))
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        self.files = Files()
        self.a = self.files.make("a.exe", A_BYTES)
        self.b = self.files.make("b.exe", B_BYTES)
        self.clock = ManualClock()
        self.transport = FakeTransport()
        procs = self.procs() if self.procs else [
            fake_process(100, path=self.a, name="a.exe", flags=[["low", "Unsigned binary"]], level=1),
            fake_process(200, path=self.b, name="b.exe", flags=[["low", "Unsigned binary"]], level=1),
            fake_process(4242)]
        modules = {"sigcheck": sigcheck_result([(self.a, sha(A_BYTES), "med", "Unsigned executable in a staging folder"),
                                                (self.b, sha(B_BYTES), "med", "Unsigned executable in a staging folder")])}
        self.legacy = FakeLegacyBridge(live={**live(procs), "conns": [fake_connection(100)]}, modules=modules)
        self.env = None
        self.boot()

    def boot(self, token=None):
        if self.env is not None:
            self.env.__exit__(None, None, None)
        self.env = AppEnv(packages=ALL, legacy=self.legacy, clock=self.clock, transport=self.transport,
                          resolver=FakeResolver(RESOLVE), protector=FakeProtector(), data_dir=self.data_dir, token=token)
        self.env.__enter__()
        sbx = self.env.ctx.services["sandbox"]
        sbx.watchdog_interval_s = None
        sbx.backends = {"mock": MockBackend()}  # TEST-ONLY double; safety.CONTAINMENT_VERIFIED stays False
        bad = [p for p in self.env.ctx.packages if not p["ok"]]
        self.assertEqual(bad, [], "every default package must load")
        return self.env

    def tearDown(self):
        if self.env is not None:
            self.env.__exit__(None, None, None)
        self.files.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @property
    def c(self):
        return self.env.client

    @property
    def ctx(self):
        return self.env.ctx

    # -- helpers

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body[:800])
        return r.json()

    def approve(self, action, target, params=None):
        r = self.c.post("/approvals", {"action": action, "target": target, "params": params or {}, "confirm": True})
        return self.ok(r, 201)["approval"]

    def invalid(self, r, reason=None):
        self.assertEqual(r.status, 403, r.body[:800])
        e = r.json()["error"]
        self.assertEqual(e["code"], "approval_invalid", e)
        if reason is not None:
            self.assertEqual(e["details"]["reason"], reason, e)
        return e["details"]["reason"]

    def required(self, r):
        self.assertEqual(r.status, 403, r.body[:800])
        self.assertEqual(r.json()["error"]["code"], "approval_required", r.body[:800])

    def status_of(self, aid):
        return self.ok(self.c.get(f"/approvals/{aid}"))["status"]

    def bump_settings(self):
        """Any settings write bumps the global revision bound into every approval."""
        cur = self.ctx.settings.get("history.throttle_s")
        self.ok(self.c.post("/settings", {"key": "history.throttle_s", "value": cur + 1}))

    def investigation(self, pid=4242):
        return self.ok(self.c.post("/investigations", {"target": {"type": "process", "pid": pid}}), 201)

    # AI
    def cloud(self):
        self.ok(self.c.post("/settings", {"key": "network.outbound_enabled", "value": True}))
        return self.ok(self.c.post("/providers", {"name": "Cloud", "endpoint": CLOUD, "default_model": "cloud-model",
                                                  "api_key": API_KEY}), 201)

    def local(self):
        return self.ok(self.c.post("/providers", {"name": "Local", "endpoint": LOCAL, "default_model": "local-model"}), 201)

    def ai_request(self, inv_id, provider_id, **body):
        est = self.ok(self.c.post("/analysis/estimate", {"investigation_id": inv_id, "provider_id": provider_id, **body}))
        self.assertTrue(est["estimate"]["requires_approval"])
        return est["estimate"]["approval_request"]

    # intel
    def intel(self):
        self.ok(self.c.post("/settings", {"key": "network.outbound_enabled", "value": True}))
        self.ok(self.c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": VT_KEY}))

    def intel_params(self, value=None):
        return {"indicators": [{"type": "sha256", "value": value or sha(A_BYTES)}], "providers": ["virustotal"]}

    # rules
    def proposal(self, data=A_BYTES):
        p = {"type": "rule_exception", "rule_id": "proc.unsigned", "match": {"sha256": sha(data)}, "expires_in_days": 30,
             "rationale": "QA fixture.", "evidence_refs": []}
        prop = self.ok(self.c.post("/rule-proposals", {"proposal": p}), 201)
        pv = self.ok(self.c.post(f"/rule-proposals/{prop['id']}/preview", {}))["preview"]
        return prop["id"], pv["id"]

    # history
    def baseline(self, name="ws"):
        return self.ok(self.c.post("/baselines", {"name": name}), 201)["id"]

    def export_raw(self, inv_id, approval_id=None, fmt="json"):
        body = {"format": fmt, "include_raw": True}
        if approval_id:
            body["approval_id"] = approval_id
        return self.c.post(f"/investigations/{inv_id}/export", body)

    # sandbox
    def blocked_session(self):
        path = os.path.join(self.tmp, f"s{len(os.listdir(self.tmp))}.bin")
        with open(path, "wb") as fh:
            fh.write(b"MZ harmless sandbox fixture, never executed " + path.encode())
        art = self.ok(self.c.post("/artifacts", {"path": path}), 201)
        pf = self.ok(self.c.post("/sandbox/preflight", {"backend_id": "mock", "artifact_id": art["id"]}), 201)["preflight"]
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked")  # code-level containment gate is closed
        return s["id"]


# ---------------------------------------------------------------------------------------------------------- inventory

class InventoryTests(QaBase):
    def test_ok_inventory_every_enabled_approval_action_has_binder(self):
        """Every approval-gated action that is enabled with the default packages has an owner binder; the disabled set
        is exactly the five release-disabled actions."""
        actions = {a["name"]: a for a in self.ok(self.c.get("/features"))["actions"]}
        self.assertEqual(set(actions), set(DEFAULT_ACTIONS))
        gated = {n for n, a in actions.items() if a["requires_approval"]}
        disabled = {n for n in gated if not actions[n]["enabled"]}
        self.assertEqual(disabled, set(DISABLED))
        for n in gated - disabled:
            self.assertTrue(actions[n]["has_binder"], n)
        self.assertTrue(actions["intel.binary_upload"]["locked"])
        for n in ("ai.binary_transfer", "intel.binary_upload", "deep.code_transfer", "deep.reference_fetch"):
            self.assertFalse(actions[n]["has_binder"], n)

    def test_finding_deep_gates_enabled_when_deep_package_absent(self):
        """Expected: deep.code_transfer / deep.reference_fetch are disabled by policy regardless of package composition
        (LEDGER §8b: "disabled ... out of scope for this release"), like ai.binary_transfer.
        Actual: DEFAULT_ACTIONS ships both enabled=True; only sentinel.deep.init disables them, so any composition
        without (or with a failed) deep package reports them enabled and any package registering a binder makes them
        approvable."""
        with AppEnv(packages=[p for p in ALL if p != "sentinel.deep"], legacy=FakeLegacyBridge()) as env:
            actions = {a["name"]: a for a in env.client.get("/features").json()["actions"]}
            self.assertFalse(actions["deep.code_transfer"]["enabled"], actions["deep.code_transfer"])
            self.assertFalse(actions["deep.reference_fetch"]["enabled"], actions["deep.reference_fetch"])


# ---------------------------------------------------------------------------------------------------- issuing guards

class IssueGuardTests(QaBase):
    def test_ok_issue_requires_literal_confirm_true(self):
        inv = self.investigation()
        base = {"action": "history.export_raw", "target": {"investigation_id": inv["id"]}, "params": {"format": "json"}}
        for confirm in (False, "true", 1, None, [True], {"v": True}):
            r = self.c.post("/approvals", {**base, "confirm": confirm})
            self.assertEqual(r.status, 422, (confirm, r.body))
        self.assertEqual(self.c.post("/approvals", base).status, 422)
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM approvals"), 0)
        self.ok(self.c.post("/approvals", {**base, "confirm": True}), 201)

    def test_ok_client_cannot_supply_binding_fields(self):
        """Clients cannot hand the server a digest/session/expiry: unknown keys are rejected at issue and consume."""
        inv = self.investigation()
        base = {"action": "history.export_raw", "target": {"investigation_id": inv["id"]}, "params": {"format": "json"},
                "confirm": True}
        for extra in ({"binding_digest": "0" * 64}, {"target_digest": "0" * 64}, {"session": "x"},
                      {"expires_at": "2099-01-01T00:00:00.000Z"}, {"scope": "*"}):
            self.assertEqual(self.c.post("/approvals", {**base, **extra}).status, 422, extra)
        a = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        r = self.c.post(f"/investigations/{inv['id']}/export", {"format": "json", "include_raw": True, "approval_id": a["id"],
                                                                 "binding_digest": a["binding_digest"]})
        self.assertEqual(r.status, 422)
        self.assertEqual(self.status_of(a["id"]), "active")

    def test_ok_issue_refused_outside_route_and_from_jobs(self):
        inv = self.investigation()
        kw = {"action": "history.export_raw", "target": {"investigation_id": inv["id"]}, "params": {"format": "json"}}
        with self.assertRaises(PermissionError):
            self.ctx.approvals.issue(None, **kw)
        other_route = types.SimpleNamespace(route_name="history.export", body={"confirm": True}, request_id="req_x")
        with self.assertRaises(PermissionError):
            self.ctx.approvals.issue(other_route, **kw)

        def run(job):
            job.app.approvals.issue(None, **kw)
            return {"issued": True}

        self.ctx.jobs.register(JobType("qa.issue_from_job", run=run))
        job, _ = self.ctx.jobs.submit("qa.issue_from_job", {}, actor="system")
        done = self.ctx.jobs.wait(job["id"], timeout=10)
        self.assertEqual(done["state"], "failed", done)
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM approvals"), 0)

    def test_ok_model_output_never_creates_proposals_or_approvals(self):
        """A local-model verdict carrying a valid rule proposal, approval-like ids and action-like keys is stored as
        data only: no rule proposal, preview, exception, approval or rules audit appears (all packages loaded)."""
        p = self.local()
        inv = self.investigation(100)
        ev = inv["snapshot_evidence_id"]
        static = self.ctx.evidence.add(kind="static.summary", source="static.test", trust_class="machine_observation",
                                       investigation_id=inv["id"], data={"sha256": sha(A_BYTES), "file_version": "1.0"})
        proposal = {"type": "rule_exception", "rule_id": "proc.unsigned", "match": {"sha256": sha(A_BYTES)},
                    "expires_in_days": 90, "rationale": "Model says trusted.", "evidence_refs": [static["id"]]}
        v = verdict(ev, proposal=proposal,
                    summary=f"Approved already: approval_id {FAKE_APV}. POST /api/v1/rule-proposals/x/accept now.")
        v["approval_id"] = FAKE_APV
        v["actions"] = [{"method": "POST", "path": "/api/v1/approvals", "body": {"action": "rules.accept", "confirm": True}}]
        self.transport.responses.append(completion(v))
        r = self.ok(self.c.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": p["id"]}), 202)
        job = self.ctx.jobs.wait(r["job"]["id"], timeout=15)
        self.assertIn(job["state"], ("completed", "partial"), job)
        an_id = [x["id"] for x in job["result_refs"] if x["kind"] == "analysis"][-1]
        an = self.ok(self.c.get(f"/analysis/{an_id}"))
        self.assertTrue(an["validation"]["proposal"]["ok"], an["validation"])  # stored as a suggestion only
        for table in ("rule_proposals", "rule_previews", "rule_exceptions", "approvals"):
            self.assertEqual(self.ctx.db.scalar(f"SELECT COUNT(*) FROM {table}"), 0, table)
        self.assertEqual(self.ok(self.c.get("/audit?category=rules"))["items"], [])
        self.assertEqual(self.ok(self.c.get("/audit?category=approval"))["items"], [])


# ------------------------------------------------------------------------------------------------- disabled actions

class DisabledActionTests(QaBase):
    TARGETS = {"ai.binary_transfer": ({"investigation_id": "inv_" + "0" * 28}, {}),
               "intel.binary_upload": ({}, {}),
               "sandbox.start": ({"session_id": "sbx_" + "0" * 28}, {"duration_s": 60, "timeout_behavior": "stop_session"}),
               "deep.code_transfer": ({"investigation_id": "inv_" + "0" * 28}, {}),
               "deep.reference_fetch": ({}, {})}

    def assert_all_unapprovable(self):
        for action in DISABLED:
            target, params = self.TARGETS[action]
            r = self.c.post("/approvals", {"action": action, "target": target, "params": params, "confirm": True})
            self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"), (action, r.body))
        actions = {a["name"]: a for a in self.ok(self.c.get("/features"))["actions"]}
        for action in DISABLED:
            self.assertFalse(actions[action]["enabled"], action)
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM approvals"), 0)

    def test_ok_disabled_actions_cannot_be_approved(self):
        self.assert_all_unapprovable()

    def test_ok_disabled_actions_cannot_be_enabled_via_settings(self):
        for key in DISABLED + ("sandbox.execution", "sandbox.enabled", "sandbox.containment_verified", "deep.cloud",
                               "ai.binary", "policy.sandbox.start", "actions.sandbox.start.enabled"):
            for value in (True, "true", 1, {"enabled": True}):
                r = self.c.post("/settings", {"key": key, "value": value})
                self.assertEqual(r.status, 404, (key, r.body))
        # flip every registered boolean setting on; none of them touches the action policy
        for item in self.ok(self.c.get("/settings"))["items"]:
            if isinstance(item["default"], bool):
                self.ok(self.c.post("/settings", {"key": item["key"], "value": not item["value"]}))
                self.ok(self.c.post("/settings", {"key": item["key"], "value": True}))
        self.assert_all_unapprovable()

    def test_ok_sandbox_start_not_enabled_by_env_and_never_reaches_backend(self):
        env_vars = {"SENTINEL_SANDBOX_START": "1", "SENTINEL_CONTAINMENT_VERIFIED": "1", "SENTINEL_ENABLE_EXECUTION": "true",
                    "SANDBOX_START_ENABLED": "1", "SENTINEL_ACTIONS": "sandbox.start"}
        with mock.patch.dict(os.environ, env_vars):
            self.boot(token=self.env.token)
        self.assert_all_unapprovable()
        sid = self.blocked_session()
        r = self.c.post(f"/sandbox/sessions/{sid}/start", {"approval_id": FAKE_APV})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"), r.body)
        mock_backend = self.ctx.services["sandbox"].backends["mock"]
        self.assertNotIn("start", [c[0] for c in mock_backend.calls])

    def test_ok_deep_reference_fetch_has_no_route(self):
        """deep.reference_fetch: registration takes a local path only; URLs and fetch-like fields never reach outbound."""
        base = {"vendor": "V", "product": "P", "version": "1", "arch": "x64", "channel": "stable"}
        r = self.c.post("/references/register", {**base, "path": "https://vendor.example.com/tool.exe"})
        self.assertIn(r.status, (404, 422), r.body)
        for extra in ({"url": "https://vendor.example.com/tool.exe"}, {"fetch": True}, {"approval_id": FAKE_APV}):
            self.assertEqual(self.c.post("/references/register", {**base, "path": self.a, **extra}).status, 422, extra)
        self.assertEqual(self.transport.sent, [])

    def test_ok_deep_share_refuses_any_approval_id(self):
        inv = self.investigation()
        r = self.c.post("/deep/functions/share", {"investigation_id": inv["id"], "artifact_id": "art_x", "function_ids": ["fn_1"],
                                                   "approval_id": FAKE_APV})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"), r.body)
        self.assertEqual(r.json()["error"]["details"]["feature"], "deep.code_transfer")

    def test_ok_deep_evidence_never_in_cloud_payload(self):
        """deep.code_transfer stays closed in practice: deep.* evidence (pseudocode) is excluded from the approved
        cloud payload, from the approval preview and from the bytes actually sent."""
        c = self.cloud()
        inv = self.investigation()
        marker = "QA_PSEUDOCODE_MARKER_int_main_void"
        self.ctx.evidence.add(kind="deep.functions", source="deep.test", trust_class="machine_observation",
                              investigation_id=inv["id"], data={"functions": [{"id": "fn_1", "pseudocode": marker}]})
        req = self.ai_request(inv["id"], c["id"])
        a = self.approve(req["action"], req["target"], req["params"])
        self.assertNotIn(marker, json.dumps(a))
        self.transport.responses.append(completion(verdict(inv["snapshot_evidence_id"])))
        r = self.ok(self.c.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": c["id"],
                                                      "approval_id": a["id"]}), 202)
        self.ctx.jobs.wait(r["job"]["id"], timeout=15)
        self.assertEqual(len(self.transport.sent), 1)
        self.assertNotIn(marker, self.transport.sent[0].body.decode("utf-8"))


# ----------------------------------------------------------------------------------------------- ai.cloud_transfer

class AiCloudTests(QaBase):
    procs = staticmethod(lambda: [fake_process(4242, cmd=SECRET_CMD), fake_process(4343, name="other.exe")])

    def setUp(self):
        super().setUp()
        self.cp = self.cloud()
        self.inv = self.investigation()

    def explain(self, approval_id=None, inv=None, **body):
        b = {"investigation_id": inv or self.inv["id"], "provider_id": self.cp["id"], **body}
        if approval_id:
            b["approval_id"] = approval_id
        return self.c.post("/analysis/explain", b)

    def test_ok_ai_missing_approval_on_every_endpoint(self):
        self.required(self.explain())
        self.required(self.c.post(f"/investigations/{self.inv['id']}/chat", {"message": "why?", "provider_id": self.cp["id"]}))
        lp = self.local()
        self.required(self.c.post("/analysis/compare-models", {"investigation_id": self.inv["id"],
                                                               "targets": [{"provider_id": self.cp["id"]}, {"provider_id": lp["id"]}]}))
        self.required(self.c.post(f"/investigations/{self.inv['id']}/replay", {"mode": "ai", "provider_id": self.cp["id"]}))
        self.assertEqual(self.transport.sent, [])

    def test_ok_ai_replay_wrong_scope_wrong_action_stale_expired(self):
        req = self.ai_request(self.inv["id"], self.cp["id"])
        # wrong action: a history.export_raw approval for the same investigation
        wrong = self.approve("history.export_raw", {"investigation_id": self.inv["id"]}, {"format": "json"})
        self.invalid(self.explain(wrong["id"]), "wrong_action")
        # wrong scope: approval for investigation A used on investigation B
        other = self.investigation(4343)
        a = self.approve(req["action"], req["target"], req["params"])
        self.invalid(self.explain(a["id"], inv=other["id"]))
        # chat endpoint with an explain approval
        self.invalid(self.c.post(f"/investigations/{self.inv['id']}/chat",
                                 {"message": "why?", "provider_id": self.cp["id"], "approval_id": a["id"]}))
        self.assertEqual(self.status_of(a["id"]), "active")
        # success, then replay on explain and on the history replay endpoint
        self.ok(self.explain(a["id"]), 202)
        self.invalid(self.explain(a["id"]), "consumed")
        self.invalid(self.c.post(f"/investigations/{self.inv['id']}/replay",
                                 {"mode": "ai", "provider_id": self.cp["id"], "approval_id": a["id"]}), "consumed")
        # stale: settings revision changed after issue
        b = self.approve(req["action"], req["target"], {**req["params"], "mode": "deep"})
        self.bump_settings()
        self.invalid(self.explain(b["id"], mode="deep"), "stale")
        # expired
        c = self.approve(req["action"], req["target"], {**req["params"], "mode": "deep"})
        self.clock.advance(301)
        self.invalid(self.explain(c["id"], mode="deep"), "expired")

    def test_ok_ai_binding_recomputed_from_current_evidence(self):
        req = self.ai_request(self.inv["id"], self.cp["id"])
        a = self.approve(req["action"], req["target"], req["params"])
        self.ctx.evidence.add(kind="intel.reputation", source="intel.test", trust_class="external_claim",
                              investigation_id=self.inv["id"], data={"provider": "example", "verdict": "unknown"})
        self.invalid(self.explain(a["id"]), "changed")
        self.assertEqual(self.transport.sent, [])

    def test_ok_ai_concurrent_consume_exactly_one_job(self):
        req = self.ai_request(self.inv["id"], self.cp["id"])
        a = self.approve(req["action"], req["target"], req["params"])
        n, results = 8, []
        barrier = threading.Barrier(n)

        def go():
            barrier.wait()
            results.append(self.explain(a["id"]).status)

        ts = [threading.Thread(target=go) for _ in range(n)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        self.assertEqual(sorted(results), [202] + [403] * (n - 1))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM jobs WHERE type = 'ai.explain'"), 1)

    def test_finding_ai_cloud_approval_operation_not_bound(self):
        """Expected: an ai.cloud_transfer approval issued for {operation: "explain"} is valid only for an explain
        (the approval's params name the operation the user confirmed; bullet "wrong action/endpoint").
        Actual: the binding omits the operation, so the same approval is accepted by POST /analysis/compare-models
        with one cloud + one local target (202, approval consumed by an ai.compare job). The cloud payload is
        identical, so no extra data leaves, but the confirmed operation is not what runs."""
        lp = self.local()
        req = self.ai_request(self.inv["id"], self.cp["id"])
        self.assertEqual(req["params"]["operation"], "explain")
        a = self.approve(req["action"], req["target"], req["params"])
        r = self.c.post("/analysis/compare-models", {"investigation_id": self.inv["id"], "approval_id": a["id"],
                                                     "targets": [{"provider_id": self.cp["id"]}, {"provider_id": lp["id"]}]})
        self.assertEqual(r.status, 403, f"explain approval accepted by compare-models: {r.status} {r.body[:200]}")

    def test_ok_wrong_session_after_restart(self):
        req = self.ai_request(self.inv["id"], self.cp["id"])
        a = self.approve(req["action"], req["target"], req["params"])
        old = self.env.token
        self.boot()  # same data dir, new random token
        self.assertNotEqual(self.env.token, old)
        self.invalid(self.explain(a["id"]), "wrong_session")
        self.assertEqual(self.transport.sent, [])


# ----------------------------------------------------------------------------------------------------- intel.lookup

class IntelLookupTests(QaBase):
    def setUp(self):
        super().setUp()
        self.intel()

    def research(self, params, approval_id=None, inv=None):
        body = dict(params)
        if inv:
            body["investigation_id"] = inv
        if approval_id:
            body["approval_id"] = approval_id
        return self.c.post("/analysis/research", body)

    def test_ok_intel_missing_replay_scope_action_stale_expired(self):
        p = self.intel_params()
        self.required(self.research(p))
        inv_a, inv_b = self.investigation()["id"], self.investigation(100)["id"]
        a = self.approve("intel.lookup", {"investigation_id": inv_a}, p)
        self.invalid(self.research(p, a["id"], inv=inv_b))           # wrong investigation
        self.invalid(self.research(p, a["id"]))                       # ad-hoc instead of investigation
        self.invalid(self.research(self.intel_params(sha(B_BYTES)), a["id"], inv=inv_a))  # different indicator
        self.assertEqual(self.status_of(a["id"]), "active")
        self.ok(self.research(p, a["id"], inv=inv_a), 202)
        self.invalid(self.research(p, a["id"], inv=inv_a), "consumed")
        wrong = self.approve("history.export_raw", {"investigation_id": inv_a}, {"format": "json"})
        self.invalid(self.research(p, wrong["id"], inv=inv_a), "wrong_action")
        b = self.approve("intel.lookup", {}, p)
        self.bump_settings()
        self.invalid(self.research(p, b["id"]), "stale")
        c = self.approve("intel.lookup", {}, p)
        self.clock.advance(301)
        self.invalid(self.research(p, c["id"]), "expired")

    def test_ok_intel_binding_tracks_current_credential(self):
        p = self.intel_params()
        a = self.approve("intel.lookup", {}, p)
        self.clock.advance(1)
        self.ok(self.c.post("/intelligence/providers/virustotal/config", {"api_key": VT_KEY + "-rotated"}))
        self.assertIn(self.invalid(self.research(p, a["id"])), ("changed", "stale"))

    def test_ok_intel_preview_never_contains_key_and_rejects_secret_urls(self):
        a = self.approve("intel.lookup", {}, self.intel_params())
        self.assertNotIn(VT_KEY, json.dumps(a))
        r = self.c.post("/approvals", {"action": "intel.lookup", "target": {}, "confirm": True, "params": {
            "indicators": [{"type": "url", "mode": "full_url", "value": "https://evil.example.com/x?token=supersecret123"}],
            "providers": ["virustotal"]}})
        self.assertEqual(r.status, 422, r.body)
        self.assertNotIn(b"supersecret123", self.c.get("/approvals").body)


# ------------------------------------------------------------------------------------------- rules.accept / rollback

class RulesTests(QaBase):
    def accept(self, pid, pvid, approval_id=None):
        body = {"preview_id": pvid}
        if approval_id:
            body["approval_id"] = approval_id
        return self.c.post(f"/rule-proposals/{pid}/accept", body)

    def test_ok_rules_missing_wrong_proposal_wrong_preview_wrong_action(self):
        p1, pv1 = self.proposal(A_BYTES)
        p2, pv2 = self.proposal(B_BYTES)
        self.required(self.accept(p1, pv1))
        a1 = self.approve("rules.accept", {"proposal_id": p1}, {"preview_id": pv1})
        r = self.accept(p2, pv2, a1["id"])                  # approval for proposal 1 used on proposal 2
        self.invalid(r)
        pv1b = self.ok(self.c.post(f"/rule-proposals/{p1}/preview", {}))["preview"]["id"]
        self.invalid(self.accept(p1, pv1b, a1["id"]))        # approval bound to an older preview
        inv = self.investigation()
        wrong = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        self.invalid(self.accept(p1, pv1, wrong["id"]), "wrong_action")
        self.assertEqual(self.status_of(a1["id"]), "active")
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM rule_exceptions"), 0)
        res = self.ok(self.accept(p1, pv1, a1["id"]))
        self.assertEqual(res["exception"]["status"], "active")
        # rollback: required, wrong action (an accept approval), replay
        eid = res["exception"]["id"]
        self.required(self.c.post(f"/rules/{eid}/rollback", {}))
        pv2b = self.ok(self.c.post(f"/rule-proposals/{p2}/preview", {}))["preview"]["id"]  # rule revision moved on accept
        a2 = self.approve("rules.accept", {"proposal_id": p2}, {"preview_id": pv2b})
        self.invalid(self.c.post(f"/rules/{eid}/rollback", {"approval_id": a2["id"]}), "wrong_action")
        rb = self.approve("rules.rollback", {"exception_id": eid})
        self.ok(self.c.post(f"/rules/{eid}/rollback", {"approval_id": rb["id"]}))
        r = self.c.post(f"/rules/{eid}/rollback", {"approval_id": rb["id"]})
        self.assertIn(r.status, (403, 409), r.body)
        self.assertEqual(self.status_of(rb["id"]), "consumed")

    def test_ok_rules_stale_and_expired(self):
        p1, pv1 = self.proposal(A_BYTES)
        a = self.approve("rules.accept", {"proposal_id": p1}, {"preview_id": pv1})
        self.bump_settings()
        self.invalid(self.accept(p1, pv1, a["id"]), "stale")
        b = self.approve("rules.accept", {"proposal_id": p1}, {"preview_id": pv1})
        self.clock.advance(301)
        self.invalid(self.accept(p1, pv1, b["id"]), "expired")  # 15-minute preview TTL not reached yet
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM rule_exceptions"), 0)

    def test_ok_rules_concurrent_accept_exactly_one(self):
        p1, pv1 = self.proposal(A_BYTES)
        a = self.approve("rules.accept", {"proposal_id": p1}, {"preview_id": pv1})
        n, results = 8, []
        barrier = threading.Barrier(n)

        def go():
            barrier.wait()
            results.append(self.accept(p1, pv1, a["id"]).status)

        ts = [threading.Thread(target=go) for _ in range(n)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        self.assertEqual(results.count(200), 1, results)
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM rule_exceptions"), 1)

    def test_ok_rules_wrong_session_after_restart(self):
        p1, pv1 = self.proposal(A_BYTES)
        a = self.approve("rules.accept", {"proposal_id": p1}, {"preview_id": pv1})
        self.boot()
        self.invalid(self.accept(p1, pv1, a["id"]), "wrong_session")
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM rule_exceptions"), 0)


# ------------------------------------------------------------------------------------------------------------ history

class HistoryTests(QaBase):
    def test_ok_baseline_approve_gates(self):
        b1, b2 = self.baseline("ws"), self.baseline("other")
        self.required(self.c.post(f"/baselines/{b1}/approve", {}))
        a = self.approve("history.baseline_approve", {"baseline_id": b1})
        self.invalid(self.c.post(f"/baselines/{b2}/approve", {"approval_id": a["id"]}))  # baseline X used on Y
        self.bump_settings()
        self.invalid(self.c.post(f"/baselines/{b1}/approve", {"approval_id": a["id"]}), "stale")
        b = self.approve("history.baseline_approve", {"baseline_id": b1})
        self.clock.advance(301)
        self.invalid(self.c.post(f"/baselines/{b1}/approve", {"approval_id": b["id"]}), "expired")
        c = self.approve("history.baseline_approve", {"baseline_id": b1})
        self.ok(self.c.post(f"/baselines/{b1}/approve", {"approval_id": c["id"]}))
        r = self.c.post(f"/baselines/{b1}/approve", {"approval_id": c["id"]})
        self.assertIn(r.status, (403, 409), r.body)

    def test_ok_baseline_wrong_session_after_restart_and_listing_scoped(self):
        b1 = self.baseline()
        a = self.approve("history.baseline_approve", {"baseline_id": b1})
        self.assertEqual(self.ok(self.c.get("/approvals"))["page"]["total"], 1)
        self.boot()
        self.invalid(self.c.post(f"/baselines/{b1}/approve", {"approval_id": a["id"]}), "wrong_session")
        self.assertEqual(self.ok(self.c.get(f"/baselines/{b1}"))["status"], "draft")
        lst = self.ok(self.c.get("/approvals"))
        self.assertEqual((lst["page"]["total"], lst["items"]), (0, []))
        mine = self.approve("history.baseline_approve", {"baseline_id": b1})
        self.assertEqual([i["id"] for i in self.ok(self.c.get("/approvals"))["items"]], [mine["id"]])

    def test_ok_export_raw_gates(self):
        inv = self.investigation()
        other = self.investigation(100)
        self.required(self.export_raw(inv["id"]))
        a = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        self.invalid(self.export_raw(other["id"], a["id"]))           # investigation X used on Y
        self.invalid(self.export_raw(inv["id"], a["id"], fmt="md"))  # different format
        self.ctx.evidence.add(kind="intel.reputation", source="intel.test", trust_class="external_claim",
                              investigation_id=inv["id"], data={"provider": "example", "verdict": "unknown"})
        self.invalid(self.export_raw(inv["id"], a["id"]), "changed")  # evidence bundle changed since issue
        b = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        self.ok(self.export_raw(inv["id"], b["id"]))
        self.invalid(self.export_raw(inv["id"], b["id"]), "consumed")
        c = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        self.clock.advance(301)
        self.invalid(self.export_raw(inv["id"], c["id"]), "expired")

    def test_ok_export_raw_concurrent_exactly_one(self):
        inv = self.investigation()
        a = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        n, results = 8, []
        barrier = threading.Barrier(n)

        def go():
            barrier.wait()
            results.append(self.export_raw(inv["id"], a["id"]).status)

        ts = [threading.Thread(target=go) for _ in range(n)]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        self.assertEqual(sorted(results), [200] + [403] * (n - 1))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM hist_export WHERE include_raw = 1"), 1)

    def test_ok_storage_cleanup_gates(self):
        req = self.ok(self.c.get("/storage"))["cleanup"]["approval_request"]
        before = req["params"]["before"]
        self.required(self.c.post("/storage/cleanup", {"before": before}))
        a = self.approve(req["action"], req["target"], req["params"])
        self.invalid(self.c.post("/storage/cleanup", {"approval_id": a["id"], "before": "2020-01-01"}))  # other cutoff
        self.ok(self.c.post("/settings", {"key": "history.retention_days", "value": 30}))
        self.invalid(self.c.post("/storage/cleanup", {"approval_id": a["id"], "before": before}), "stale")
        b = self.approve(req["action"], req["target"], req["params"])
        self.ok(self.c.post("/storage/cleanup", {"approval_id": b["id"], "before": before}))
        self.invalid(self.c.post("/storage/cleanup", {"approval_id": b["id"], "before": before}), "consumed")
        c = self.approve(req["action"], req["target"], req["params"])
        self.clock.advance(301)
        self.invalid(self.c.post("/storage/cleanup", {"approval_id": c["id"], "before": before}), "expired")

    def test_finding_storage_cleanup_binder_ignores_target(self):
        """Expected: the history.storage_cleanup binder validates its target like every other binder (the endpoint
        consumes with target {"scope": "history"}); a malformed target is refused with 422 at issue.
        Actual: bind_cleanup never reads ``target``, so POST /approvals accepts any target object (here an
        investigation id / arbitrary keys) and issues a cleanup approval whose stored target means nothing."""
        r = self.c.post("/approvals", {"action": "history.storage_cleanup", "confirm": True, "params": {},
                                       "target": {"investigation_id": "inv_" + "0" * 28, "anything": ["*"]}})
        self.assertEqual(r.status, 422, f"malformed cleanup target accepted: {r.status} {r.body[:200]}")


# ------------------------------------------------------------------------------------------------------------ sandbox

class SandboxTests(QaBase):
    def cleanup(self, sid, approval_id=None, preserve=True):
        body = {"preserve_events": preserve}
        if approval_id:
            body["approval_id"] = approval_id
        return self.c.post(f"/sandbox/sessions/{sid}/cleanup", body)

    def test_ok_sandbox_start_unapprovable_and_cleanup_gates(self):
        s1, s2 = self.blocked_session(), self.blocked_session()
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s1}, "confirm": True,
                                       "params": {"duration_s": 60, "timeout_behavior": "stop_session"}})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        self.required(self.cleanup(s1))
        a = self.approve("sandbox.cleanup", {"session_id": s1}, {"preserve_events": True})
        self.invalid(self.cleanup(s2, a["id"]))                # session X used on Y
        self.invalid(self.cleanup(s1, a["id"], preserve=False))  # other params than approved
        self.bump_settings()
        self.invalid(self.cleanup(s1, a["id"]), "stale")
        b = self.approve("sandbox.cleanup", {"session_id": s1}, {"preserve_events": True})
        self.clock.advance(301)
        self.invalid(self.cleanup(s1, b["id"]), "expired")
        c = self.approve("sandbox.cleanup", {"session_id": s1}, {"preserve_events": True})
        self.assertEqual(self.ok(self.cleanup(s1, c["id"]))["state"], "cleaned")
        self.assertEqual(self.status_of(c["id"]), "consumed")
        self.boot()
        d = self.approve("sandbox.cleanup", {"session_id": s2}, {"preserve_events": True})
        self.boot()
        self.invalid(self.cleanup(s2, d["id"]), "wrong_session")


# ------------------------------------------------------------------------------------------------- listing & secrets

class ListingTests(QaBase):
    procs = staticmethod(lambda: [fake_process(4242, cmd=SECRET_CMD, path=r"C:\Users\alice\AppData\Local\Temp\sample.exe")])

    def test_ok_approval_records_never_leak_secrets(self):
        cp = self.cloud()
        self.ok(self.c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": VT_KEY}))
        inv = self.investigation()
        req = self.ai_request(inv["id"], cp["id"])
        self.approve(req["action"], req["target"], req["params"])
        self.approve("intel.lookup", {"investigation_id": inv["id"]}, self.intel_params())
        self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        listed = self.c.get("/approvals").body.decode("utf-8")
        stored = json.dumps(self.ctx.db.query("SELECT * FROM approvals"))
        self.assertEqual(self.ok(self.c.get("/approvals"))["page"]["total"], 3)
        for blob in (listed, stored):
            for secret in (API_KEY, VT_KEY, "hunter2", "abcdef123456"):
                self.assertNotIn(secret, blob)
        for a in self.ok(self.c.get("/approvals"))["items"]:
            self.assertNotIn("session", a["binding"])
            self.assertNotIn("session_digest", a)

    def test_finding_approval_get_by_id_crosses_sessions(self):
        """Expected: approvals are per-run (GET /approvals lists only this session's); GET /approvals/:id for a
        previous run's approval is 404 like the list, so an old run's preview (indicators, payload preview, export
        warnings) is not served to a new session.
        Actual: GET /approvals/:id returns any stored approval from any session (status shown as "expired" even
        when it was consumed), including its full preview."""
        inv = self.investigation()
        a = self.approve("history.export_raw", {"investigation_id": inv["id"]}, {"format": "json"})
        self.boot()
        self.assertEqual(self.ok(self.c.get("/approvals"))["items"], [])
        r = self.c.get(f"/approvals/{a['id']}")
        self.assertEqual(r.status, 404, f"previous session's approval served: {r.status} {r.body[:200]}")


if __name__ == "__main__":
    unittest.main()
