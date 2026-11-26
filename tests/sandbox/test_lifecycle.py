"""Session lifecycle driven by the TEST-ONLY MockBackend: every state, fail-closed preflight, approval binding,
scoped stop, timeout, telemetry gaps, restart reconciliation, cleanup and reports. Nothing is ever executed."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

import sentinel.sandbox as sandbox
from sentinel.sandbox import safety
from tests.sandbox.mock_backend import MockBackend, benign_events
from tests.support import AppEnv, ManualClock

SAMPLE = b"MZ benign Sentinel sandbox fixture; never executed"


class ProcessGuard:
    """Patches every process-creation / termination primitive and records calls."""

    TARGETS = [("subprocess.Popen", False), ("subprocess.run", False), ("subprocess.call", False),
               ("subprocess.check_call", False), ("subprocess.check_output", False), ("os.kill", False),
               ("os.system", False), ("os.startfile", True)]

    def __enter__(self):
        self.patches = [mock.patch(t, create=c) for t, c in self.TARGETS]
        self.mocks = [p.start() for p in self.patches]
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()

    def assert_untouched(self, tc):
        for (name, _), m in zip(self.TARGETS, self.mocks):
            tc.assertFalse(m.called, f"{name} was called")


class SandboxTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sbx-"))
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE)
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        self.clock = ManualClock()
        self.env = None
        self.boot()
        self.art = self.c.post("/artifacts", {"path": self.sample}).json()

    def boot(self):
        if self.env:
            self.env.__exit__(None, None, None)
        self.env = AppEnv(packages=[sandbox], clock=self.clock, data_dir=self.data_dir).__enter__()
        self.c = self.env.client
        self.svc = self.env.ctx.services["sandbox"]
        self.svc.watchdog_interval_s = None
        self.mock = MockBackend()
        self.svc.backends = {"mock": self.mock}
        self.env.ctx.policy.set_enabled("sandbox.start", True, "enabled for MockBackend tests only")

    def tearDown(self):
        self.env.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers
    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def err(self, r, status, code):
        self.assertEqual(r.status, status, r.body)
        self.assertEqual(r.json()["error"]["code"], code, r.body)
        return r.json()["error"]

    def preflight(self, backend="mock"):
        return self.ok(self.c.post("/sandbox/preflight", {"backend_id": backend, "artifact_id": self.art["id"]}), 201)["preflight"]

    def session(self, duration=60, **kw):
        pf = self.preflight()
        return self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": duration, "network": "off", **kw}), 201)

    def approve_start(self, sid, duration=60, expect=201):
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": sid},
                                        "params": {"duration_s": duration, "timeout_behavior": "stop_session"}, "confirm": True})
        self.assertEqual(r.status, expect, r.body)
        return r.json()["approval"]["id"] if expect == 201 else r.json()

    def approve_cleanup(self, sid, preserve=True, expect=201):
        r = self.c.post("/approvals", {"action": "sandbox.cleanup", "target": {"session_id": sid},
                                        "params": {"preserve_events": preserve}, "confirm": True})
        self.assertEqual(r.status, expect, r.body)
        return r.json()["approval"]["id"] if expect == 201 else r.json()

    def running(self, duration=60, **kw):
        s = self.session(duration, **kw)
        s = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"], duration)}))
        self.assertEqual(s["state"], "running")
        return s

    def states(self, sid):
        return [t["to"] for t in self.ok(self.c.get(f"/sandbox/sessions/{sid}"))["transitions"]]


class LifecycleTests(SandboxTestBase):
    def test_full_lifecycle_with_report_evidence_and_cleanup(self):
        inv = self.ok(self.c.post("/investigations", {"target": {"type": "artifact", "artifact_id": self.art["id"]}}), 201)
        s = self.session(investigation_id=inv["id"])
        self.assertEqual(s["state"], "awaiting_approval")
        self.assertTrue(s["execution_enabled"])
        sid = s["id"]
        self.assertEqual([t["to"] for t in s["transitions"]], ["prepared", "awaiting_approval"])
        s = self.ok(self.c.post(f"/sandbox/sessions/{sid}/start", {"approval_id": self.approve_start(sid)}))
        self.assertEqual(s["state"], "running")
        self.assertIsNotNone(s["deadline_at"])
        self.mock.push(sid, benign_events())
        ev = self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
        self.assertEqual(len(ev["items"]), 7)
        self.assertEqual(ev["next_after"], 7)
        self.assertEqual({e["status"] for e in ev["items"]}, {"successful", "blocked", "missing", "inferred"})
        self.assertTrue(all(e["untrusted"] and e["id"].startswith("sbe_") for e in ev["items"]))
        self.assertEqual(ev["coverage"]["module"], "partial")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{sid}/events?after=7"))["items"], [])
        prov = self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))["report"]
        self.assertFalse(prov["final"])
        self.assertIsNone(prov["evidence_id"])
        s = self.ok(self.c.post(f"/sandbox/sessions/{sid}/stop", {}))
        self.assertEqual(s["state"], "stopped")
        rep = self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))["report"]
        self.assertTrue(rep["final"])
        self.assertTrue(rep["executed"])
        self.assertFalse(rep["observation"]["complete"])
        self.assertNotIn("verdict", rep)
        self.assertEqual(rep["network_policy"], "off")
        self.assertFalse(rep["simulated_internet"]["available"])
        self.assertTrue(rep["escalation"]["recommended"])
        kinds = {h["kind"] for h in rep["highlights"]}
        self.assertTrue({"process_activity", "network_attempts", "persistence_locations", "enforcement"} <= kinds)
        self.assertTrue(any(g["reason"] == "partial_visibility" and g["category"] == "module" for g in rep["gaps"]))
        evidence = self.ok(self.c.get(f"/investigations/{inv['id']}/evidence?kind=sandbox.report"))["items"]
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["id"], rep["evidence_id"])
        self.assertEqual(evidence[0]["trust_class"], "machine_observation")
        # report is immutable once final
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))["report"]["id"], rep["id"])
        s = self.ok(self.c.post(f"/sandbox/sessions/{sid}/cleanup", {"approval_id": self.approve_cleanup(sid)}))
        self.assertEqual(s["state"], "cleaned")
        self.assertEqual(self.mock.instances[f"mock-{sid}"], "removed")
        self.assertEqual(self.states(sid), ["prepared", "awaiting_approval", "starting", "running", "stopping", "stopped",
                                            "cleanup_pending", "cleaned"])
        self.assertEqual(len(self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))["items"]), 7)  # preserved
        self.assertEqual(len(self.ok(self.c.get(f"/investigations/{inv['id']}/evidence?kind=sandbox.report"))["items"]), 1)
        audit = self.ok(self.c.get("/audit?category=execution&limit=200"))["items"]
        self.assertTrue({"sandbox.preflight", "sandbox.session.running", "sandbox.session.cleaned"} <= {a["action"] for a in audit})

    def test_list_and_status_views(self):
        self.session()
        lst = self.ok(self.c.get("/sandbox/sessions?state=awaiting_approval"))
        self.assertEqual(lst["page"]["total"], 1)
        self.err(self.c.get("/sandbox/sessions?state=bogus"), 422, "validation_failed")
        st = self.ok(self.c.get("/sandbox/status"))
        self.assertTrue(st["execution"]["available"])
        self.assertEqual(st["sessions"]["by_state"]["awaiting_approval"], 1)
        self.assertEqual(st["network_policy"], "off")

    def test_stop_before_start_runs_nothing(self):
        s = self.session()
        s = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        self.assertEqual(s["state"], "stopped")
        self.assertNotIn(("start", f"mock-{s['id']}"), self.mock.calls)
        self.assertNotIn(("stop", f"mock-{s['id']}"), self.mock.calls)
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"}), 409, "conflict")

    def test_start_failure_marks_failed_and_stops_only_its_instance(self):
        s = self.session()
        self.mock.fail_start = True
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"])}), 502, "upstream_error")
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual(got["state"], "failed")
        self.assertEqual([c for c in self.mock.calls if c[0] == "stop"], [("stop", f"mock-{s['id']}")])

    def test_prepare_failure_marks_failed(self):
        self.mock.prepare = mock.Mock(side_effect=RuntimeError("no instance"))
        s = self.session()
        self.assertEqual(s["state"], "failed")


class PreflightTests(SandboxTestBase):
    def test_ready_preflight_lists_every_check(self):
        pf = self.preflight()
        self.assertEqual(pf["result"], "ready")
        self.assertEqual([c["id"] for c in pf["checks"]],
                         ["backend_health", "dedicated_session", "artifact_identity", "network_denial", "host_secrets_isolation",
                          "least_privilege", "host_mappings", "resource_limits", "collector_readiness",
                          "execution_gate"])
        self.assertEqual(pf["artifact_sha256"], self.art["sha256"])
        self.assertEqual(self.ok(self.c.get(f"/sandbox/preflight/{pf['id']}"))["preflight"]["id"], pf["id"])

    def test_failed_check_blocks(self):
        self.mock.overrides["network_denial"] = ("fail", "network reachable")
        pf = self.preflight()
        self.assertEqual(pf["result"], "blocked")
        self.assertTrue(any(b.startswith("network_denial") for b in pf["blockers"]))
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked")
        self.assertNotIn("prepare", [c[0] for c in self.mock.calls])
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"}), 409, "conflict")
        self.approve_start(s["id"], expect=409)

    def test_unknown_and_unreported_checks_block(self):
        self.mock.overrides["host_mappings"] = ("unknown", "cannot tell")
        self.mock.overrides["collector_readiness"] = None
        self.mock.overrides["least_privilege"] = ("maybe", "invalid status")
        pf = self.preflight()
        self.assertEqual(pf["result"], "blocked")
        st = {c["id"]: c["status"] for c in pf["checks"]}
        self.assertEqual((st["host_mappings"], st["collector_readiness"], st["least_privilege"]), ("unknown",) * 3)

    def test_backend_error_blocks(self):
        self.mock.raise_on_checks = True
        pf = self.preflight()
        self.assertEqual(pf["result"], "blocked")
        self.assertEqual(pf["checks"][0]["status"], "fail")

    def test_failing_readiness_step_blocks_and_carries_a_fix_hint(self):
        self.mock.steps = [safety.step("box_ready", "The safe box is ready", "fail", "The safe box is missing.",
                                       safety.fix("prepare_box", "Prepare safe box", True))]
        pf = self.preflight()
        self.assertEqual(pf["result"], "blocked")
        last = pf["checks"][-1]
        self.assertEqual((last["id"], last["status"], last["detail"]), ("execution_gate", "fail", "The safe box is missing."))
        self.assertEqual(last["fix"], {"action": "prepare_box", "label": "Prepare safe box", "needs_admin": True})
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked")
        self.assertFalse(s["execution_enabled"])

    def test_gate_is_recomputed_at_start_time(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.mock.steps = [safety.step("engine_running", "The engine is running", "fail", "The engine stopped.")]
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 503, "feature_unavailable")
        self.assertEqual(e["details"]["reason"], "The engine stopped.")
        self.assertNotIn("start", [c[0] for c in self.mock.calls])
        self.assertEqual(self.ok(self.c.get(f"/approvals/{apv}"))["status"], "active")  # never consumed

    def test_policy_disabled_blocks(self):
        self.env.ctx.policy.set_enabled("sandbox.start", False)
        self.assertEqual(self.preflight()["result"], "blocked")

    def test_preflight_single_use_and_expiry(self):
        pf = self.preflight()
        self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        e = self.err(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 409, "conflict")
        self.assertEqual(e["details"]["reason"], "preflight_used")
        pf2 = self.preflight()
        self.clock.advance(601)
        e = self.err(self.c.post("/sandbox/sessions", {"preflight_id": pf2["id"], "duration_s": 60, "network": "off"}), 409, "conflict")
        self.assertEqual(e["details"]["reason"], "preflight_expired")

    def test_request_validation(self):
        pf = self.preflight()
        for body in ({"preflight_id": pf["id"], "duration_s": 60, "network": "on"},
                     {"preflight_id": pf["id"], "duration_s": 5, "network": "off"},
                     {"preflight_id": pf["id"], "duration_s": 601, "network": "off"},
                     {"preflight_id": pf["id"], "duration_s": 60, "network": "off", "timeout_behavior": "keep_running"},
                     {"preflight_id": pf["id"], "duration_s": 60, "network": "off", "mapped_folders": ["C:\\"]}):
            self.err(self.c.post("/sandbox/sessions", body), 422, "validation_failed")
        self.err(self.c.post("/sandbox/preflight", {"backend_id": "nope", "artifact_id": self.art["id"]}), 404, "not_found")

    def test_config_change_between_preflight_and_session_blocks(self):
        pf = self.preflight()
        self.mock.config["network"] = "on"
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual((s["state"], s["state_reason"]), ("blocked", "config_changed"))


class ApprovalAndChangeTests(SandboxTestBase):
    def test_unauthorized_start_rejected(self):
        s = self.session()
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {}), 403, "approval_required")
        self.assertEqual(e["details"]["action"], "sandbox.start")
        r = self.c.request("POST", f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"}, auth=False)
        self.assertEqual(r.status, 401)
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_doesnotexist"}), 403, "approval_invalid")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "awaiting_approval")
        self.assertNotIn("start", [c[0] for c in self.mock.calls])

    def test_changed_artifact_after_preflight_blocks_start(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE + b" tampered")
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 409, "artifact_changed")
        self.assertEqual(e["details"]["artifact_id"], self.art["id"])
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual((got["state"], got["state_reason"]), ("blocked", "artifact_changed"))
        self.assertEqual(self.ok(self.c.get(f"/approvals/{apv}"))["status"], "active")  # never consumed
        self.assertNotIn("start", [c[0] for c in self.mock.calls])

    def test_changed_artifact_before_approval_rejected(self):
        s = self.session()
        with open(self.sample, "wb") as fh:
            fh.write(b"different bytes")
        r = self.approve_start(s["id"], expect=409)
        self.assertEqual(r["error"]["code"], "artifact_changed")

    def test_changed_config_after_preflight_blocks_start(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.mock.config["box"] = "other-box"
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 409, "conflict")
        self.assertEqual(e["details"]["reason"], "config_changed")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "blocked")
        self.assertNotIn("start", [c[0] for c in self.mock.calls])

    def test_check_regression_after_preflight_blocks_start(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.mock.overrides["network_denial"] = ("unknown", "lost certainty")
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 409, "conflict")
        self.assertEqual(e["details"]["reason"], "preflight_blocked")

    def test_replayed_wrong_scope_and_expired_approvals_rejected(self):
        a = self.session()
        b = self.session()
        apv_a = self.approve_start(a["id"])
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/start", {"approval_id": apv_a}), 403, "approval_invalid")
        self.assertIn(e["details"]["reason"], ("changed", "wrong_scope"))
        self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/start", {"approval_id": apv_a}))
        # replay over HTTP and directly against the approvals service: both refused, nothing starts twice
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/start", {"approval_id": apv_a}), 409, "conflict")
        from sentinel.foundation.errors import ApiError
        with self.assertRaises(ApiError) as cm:
            self.env.ctx.approvals.consume(apv_a, action="sandbox.start", target={"session_id": a["id"]},
                                           params={"duration_s": 60, "timeout_behavior": "stop_session"})
        self.assertIn(cm.exception.code, ("approval_invalid", "conflict"))
        self.assertEqual([c for c in self.mock.calls if c[0] == "start"], [("start", f"mock-{a['id']}")])
        apv_b = self.approve_start(b["id"])
        self.clock.advance(301)
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/start", {"approval_id": apv_b}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "expired")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{b['id']}"))["state"], "awaiting_approval")

    def test_approval_params_must_match_session(self):
        s = self.session(duration=60)
        r = self.approve_start(s["id"], duration=120, expect=422)
        self.assertEqual(r["error"]["code"], "validation_failed")
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s["id"], "pid": 4},
                                        "params": {"duration_s": 60, "timeout_behavior": "stop_session"}, "confirm": True})
        self.err(r, 422, "validation_failed")

    def test_cleanup_approval_cannot_start(self):
        a = self.running()
        self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {}))
        cl = self.approve_cleanup(a["id"])
        b = self.session()
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/start", {"approval_id": cl}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "wrong_action")


class StopTimeoutTests(SandboxTestBase):
    def test_stop_touches_only_the_dedicated_session(self):
        a = self.running()
        b = self.running()
        with ProcessGuard() as guard:
            self.err(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {"pid": 4}), 422, "validation_failed")
            self.err(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {"instance": f"mock-{b['id']}"}), 422, "validation_failed")
            s = self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {}))
            guard.assert_untouched(self)
        self.assertEqual(s["state"], "stopped")
        self.assertEqual([c for c in self.mock.calls if c[0] == "stop"], [("stop", f"mock-{a['id']}")])
        self.assertEqual(self.mock.instances[f"mock-{b['id']}"], "running")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{b['id']}"))["state"], "running")
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {}), 409, "conflict")

    def test_unconfirmed_stop_stays_stopping_until_retry(self):
        s = self.running()
        self.mock.fail_stop = True
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}), 502, "upstream_error")
        self.assertEqual(e["details"]["reason"], "stop_unconfirmed")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "stopping")
        self.mock.fail_stop = False
        self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))["state"], "stopped")

    def test_timeout_stops_only_its_session(self):
        a = self.running(duration=10)
        b = self.running(duration=600)
        with ProcessGuard() as guard:
            self.clock.advance(11)
            got = self.ok(self.c.get(f"/sandbox/sessions/{a['id']}"))
            guard.assert_untouched(self)
        self.assertEqual(got["state"], "timed_out")
        self.assertEqual(got["transitions"][-2:], [
            {"from": "running", "to": "stopping", "reason": "timeout", "actor": "timeout", "at": got["transitions"][-2]["at"]},
            {"from": "stopping", "to": "timed_out", "reason": "timeout", "actor": "timeout", "at": got["transitions"][-1]["at"]}])
        self.assertEqual(self.mock.instances[f"mock-{a['id']}"], "stopped")
        self.assertEqual(self.mock.instances[f"mock-{b['id']}"], "running")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{b['id']}"))["state"], "running")

    def test_watchdog_enforces_timeout_without_reads(self):
        a = self.running(duration=10)
        self.svc.watchdog_interval_s = 0.02
        self.svc._ensure_watchdog()
        wd = self.svc._wd
        self.assertIsNotNone(wd)
        self.clock.advance(11)
        deadline = time.monotonic() + 5
        state = None
        while time.monotonic() < deadline:
            state = self.env.ctx.db.query_one("SELECT state FROM sandbox_sessions WHERE id = ?", (a["id"],))["state"]
            if state == "timed_out":
                break
            time.sleep(0.02)
        self.env.ctx.db.close_thread()
        self.assertEqual(state, "timed_out")
        self.svc.close()
        wd.join(2)
        self.assertFalse(wd.is_alive())


class TelemetryTests(SandboxTestBase):
    def test_telemetry_loss_reported_as_gaps(self):
        s = self.running()
        sid = s["id"]
        evs = benign_events()
        evs[3]["seq"] = 10  # collector sequence jumps 3 -> 10: 6 events lost in transit
        for i, e in enumerate(evs[4:]):
            e["seq"] = 11 + i
        evs.append({"kind": "process.inject", "status": "successful"})  # malformed / unknown kind
        evs.append({"kind": "file.write", "status": "maybe"})
        self.mock.push(sid, evs)
        self.mock.lost[f"mock-{sid}"] = [{"category": "network", "count": 7, "reason": "ring buffer overflow"}]
        ev = self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
        self.assertEqual(len(ev["items"]), 7)
        reasons = {g["reason"]: g for g in ev["gaps"]}
        self.assertEqual(reasons["sequence_gap"]["lost_count"], 6)
        self.assertEqual(reasons["telemetry_lost"]["category"], "network")
        self.assertEqual(reasons["telemetry_lost"]["lost_count"], 7)
        self.assertEqual(reasons["malformed_events"]["lost_count"], 2)
        self.mock.healthy = False
        self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
        self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))  # repeated outage is coalesced into one gap
        gaps = self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))["gaps"]
        self.assertEqual(sum(1 for g in gaps if g["reason"] == "collector_unhealthy"), 1)
        self.ok(self.c.post(f"/sandbox/sessions/{sid}/stop", {}))
        rep = self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))["report"]
        self.assertTrue({"sequence_gap", "telemetry_lost", "malformed_events", "collector_unhealthy"}
                        <= {g["reason"] for g in rep["gaps"]})
        self.assertTrue(any("telemetry gap" in w for w in rep["warnings"]))

    def test_collector_error_and_untrusted_fields(self):
        s = self.running()
        self.mock.push(s["id"], [{"seq": 1, "kind": "file.create", "status": "successful", "at": "not-a-time",
                                  "target": {"path": "C:\\x\u202e\x00" + "A" * 5000, "evil": "<script>"},
                                  "process": {"pid": 5, "image": "<img src=x>"}}])
        items = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/events"))["items"]
        e = items[0]
        self.assertEqual(e["at_quality"], "collected")
        self.assertNotIn("evil", e["target"])
        self.assertNotIn("\u202e", e["target"]["path"])
        self.assertLess(len(e["target"]["path"]), 1100)
        self.mock.collect = mock.Mock(side_effect=RuntimeError("pipe closed"))
        gaps = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/events"))["gaps"]
        self.assertIn("collector_error", {g["reason"] for g in gaps})

    def test_quiet_session_is_not_clean(self):
        s = self.running()
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        rep = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/report"))["report"]
        self.assertEqual(rep["summary"]["events_total"], 0)
        self.assertTrue(any("Quiet is not clean" in w for w in rep["warnings"]))
        self.assertTrue(rep["escalation"]["recommended"])  # executable content (sniffed format) or unknown risk
        self.assertNotIn("verdict", rep)


class RestartAndCleanupTests(SandboxTestBase):
    def test_restart_marks_interrupted_never_resumes_and_blocks_new_starts(self):
        s = self.running()
        waiting = self.session()
        old_mock = self.mock
        self.boot()  # simulated server restart on the same data dir
        self.assertIsNot(self.mock, old_mock)
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual(got["state"], "interrupted")
        self.assertTrue(got["requires_reconciliation"])
        self.assertEqual(self.mock.calls, [])  # nothing resumed, nothing re-started
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{waiting['id']}"))["state"], "awaiting_approval")
        apv = self.approve_start(waiting["id"])
        e = self.err(self.c.post(f"/sandbox/sessions/{waiting['id']}/start", {"approval_id": apv}), 409, "conflict")
        self.assertEqual(e["details"]["reason"], "unreconciled_sessions")
        self.assertEqual(self.ok(self.c.get("/sandbox/status"))["sessions"]["unreconciled"], [s["id"]])
        # instance status unknown/present -> reconcile refused; absent -> allowed
        self.mock.instances[f"mock-{s['id']}"] = "running"
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/reconcile", {}), 409, "conflict")
        del self.mock.instances[f"mock-{s['id']}"]
        self.assertIsNotNone(self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/reconcile", {}))["reconciled_at"])
        self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{waiting['id']}/start", {"approval_id": apv}))["state"], "running")

    def test_approvals_die_on_restart(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.boot()
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "wrong_session")

    def test_interrupted_session_cleanup_stops_its_instance(self):
        s = self.running()
        self.boot()
        self.mock.instances[f"mock-{s['id']}"] = "running"  # the new process's backend still sees the instance
        got = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": self.approve_cleanup(s["id"])}))
        self.assertEqual(got["state"], "cleaned")
        self.assertIsNotNone(got["reconciled_at"])
        self.assertEqual(self.mock.calls, [("stop", f"mock-{s['id']}"), ("cleanup", f"mock-{s['id']}")])

    def test_cleanup_needs_its_own_approval(self):
        s = self.running()
        self.approve_cleanup(s["id"], expect=409)  # cannot even approve cleanup of a running session
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": "apv_x"}), 409, "conflict")
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {}), 403, "approval_required")
        other = self.session()
        start_apv = self.approve_start(other["id"])
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": start_apv}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "wrong_action")
        keep = self.approve_cleanup(s["id"], preserve=True)
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": keep, "preserve_events": False}),
                     403, "approval_invalid")
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "stopped")
        self.assertNotIn("cleanup", [c[0] for c in self.mock.calls])
        got = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": keep}))
        self.assertEqual(got["state"], "cleaned")
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": keep}), 409, "conflict")

    def test_cleanup_without_event_preservation_keeps_report(self):
        s = self.running()
        self.mock.push(s["id"], benign_events())
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup",
                            {"approval_id": self.approve_cleanup(s["id"], preserve=False), "preserve_events": False}))
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/events"))["items"], [])
        rep = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/report"))["report"]
        self.assertEqual(rep["summary"]["events_total"], 7)
        self.assertEqual(rep["state"], "stopped")

    def test_failed_cleanup_is_visible(self):
        s = self.running()
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        self.mock.cleanup = mock.Mock(side_effect=RuntimeError("locked"))
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": self.approve_cleanup(s["id"])}),
                 502, "upstream_error")
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual(got["state"], "failed")
        self.assertEqual(got["transitions"][-2:][0]["to"], "cleanup_pending")


class AllStatesCovered(unittest.TestCase):
    def test_state_vocabulary_matches_ledger_plus_starting(self):
        from sentinel.sandbox.service import STATES, TRANSITIONS
        ledger = {"prepared", "awaiting_approval", "running", "stopping", "stopped", "timed_out", "failed", "interrupted",
                  "cleanup_pending", "cleaned", "blocked"}
        self.assertEqual(set(STATES), ledger | {"starting"})
        self.assertEqual(set(TRANSITIONS) - {None}, set(STATES))
        self.assertEqual(TRANSITIONS["cleaned"], set())
        for frm in ("blocked", "interrupted", "stopped", "timed_out", "failed"):
            self.assertNotIn("starting", TRANSITIONS[frm])  # no path back to execution once ended
            self.assertNotIn("running", TRANSITIONS[frm])


if __name__ == "__main__":
    unittest.main()
