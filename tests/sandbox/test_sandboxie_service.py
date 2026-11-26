"""End to end through the HTTP API with the real SandboxService and the Sandboxie-Plus backend on fakes: approval-gated
setup, the full run (upload-less, registered file) with live events, scoped stop, timeout, report, cleanup, one session at a
time, and restart semantics. No process is created and no Sandboxie binary is touched."""
import ntpath
import os
import shutil
import tempfile
import unittest

import sentinel.sandbox as sandbox
from sentinel.sandbox import safety
from sentinel.sandbox.backends import WindowsSandboxBackend
from sentinel.sandbox.sandboxie import BOX
from tests.sandbox.fakes import DATA_DIR, ROOT, START, Env
from tests.sandbox.test_lifecycle import SAMPLE, ProcessGuard
from tests.sandbox.test_production_gate import wsb_probe
from tests.support import AppEnv, ManualClock

STAGING_ROOT = ntpath.join(DATA_DIR, "sandbox", "staging")


class Base(unittest.TestCase):
    ready = True

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sbx-svc-"))
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE)
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        self.clock = ManualClock()
        self.fx = Env(ready=self.ready)
        self.app = None
        self.boot()
        self.art = self.c.post("/artifacts", {"path": self.sample}).json()
        self.ok(self.c.post("/settings", {"key": safety.ACK_SETTING, "value": True}))

    def boot(self):
        if self.app:
            self.app.__exit__(None, None, None)
        self.app = AppEnv(packages=[sandbox], clock=self.clock, data_dir=self.data_dir).__enter__()
        self.c = self.app.client
        self.svc = self.app.ctx.services["sandbox"]
        self.svc.watchdog_interval_s = None
        self.svc.backends = {"sandboxie_plus": self.fx.backend, "windows_sandbox": WindowsSandboxBackend(wsb_probe())}

    def tearDown(self):
        self.app.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def err(self, r, status, code):
        self.assertEqual(r.status, status, r.body)
        self.assertEqual(r.json()["error"]["code"], code, r.body)
        return r.json()["error"]

    def session(self, duration=60):
        pf = self.ok(self.c.post("/sandbox/preflight", {"backend_id": "sandboxie_plus", "artifact_id": self.art["id"]}), 201)["preflight"]
        self.assertEqual(pf["result"], "ready", pf["blockers"])
        return self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": duration, "network": "off"}), 201)

    def approve(self, action, target, params):
        r = self.c.post("/approvals", {"action": action, "target": target, "params": params, "confirm": True})
        self.assertEqual(r.status, 201, r.body)
        return r.json()["approval"]

    def approve_start(self, sid, duration=60):
        return self.approve("sandbox.start", {"session_id": sid}, {"duration_s": duration, "timeout_behavior": "stop_session"})["id"]

    def approve_cleanup(self, sid):
        return self.approve("sandbox.cleanup", {"session_id": sid}, {"preserve_events": True})["id"]

    def run_session(self, duration=60):
        s = self.session(duration)
        return self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"], duration)}))

    def tick(self, seconds=1.0):
        self.fx.time.t += seconds  # backend poll throttle uses the fake monotonic clock


class FullRunTests(Base):
    def test_register_run_watch_stop_report_cleanup(self):
        with ProcessGuard() as guard:
            s = self.run_session(60)
            guard.assert_untouched(self)
        sid = s["id"]
        self.assertEqual(s["state"], "running")
        staged = ntpath.join(STAGING_ROOT, sid, "sample.bin")
        launch = self.fx.runner.launches[0]
        self.assertEqual(launch["argv"], [START, f"/box:{BOX}", "/silent", "/hide_window", staged])
        self.assertEqual(self.fx.files.data(staged), SAMPLE)
        # the sample starts a child, drops a file in the user's Startup folder and a temp file
        self.fx.procs.add(5001, staged, parent=4)
        self.fx.runner.pids = [5001, 5002]
        self.fx.procs.add(5002, "C:\\Windows\\System32\\cmd.exe", parent=5001, created="2026-01-01T00:00:02.000Z")
        self.fx.files.put(ROOT + "\\user\\current\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.lnk")
        self.fx.files.put(ROOT + "\\drive\\C\\Windows\\Temp\\drop.tmp")
        self.tick()
        ev = self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
        kinds = sorted(e["kind"] for e in ev["items"])
        self.assertEqual(kinds, ["file.create", "file.create", "process.start", "process.start"])
        self.assertEqual(ev["coverage"], {"process": "partial", "file": "partial", "registry": "none", "network": "none",
                                          "module": "none", "enforcement": "none"})
        self.assertTrue(all(e["untrusted"] for e in ev["items"]))
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{sid}/events?after={ev['next_after']}"))["items"], [])
        # stop affects only this box
        n = len(self.fx.runner.calls)
        stopped = self.ok(self.c.post(f"/sandbox/sessions/{sid}/stop", {}))
        self.assertEqual(stopped["state"], "stopped")
        scoped = [c for c in self.fx.runner.calls[n:] if c[0] == START]
        self.assertTrue(scoped and all(c[1] == f"/box:{BOX}" for c in scoped))
        self.assertIn([START, f"/box:{BOX}", "/terminate"], scoped)
        ev = self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
        self.assertEqual(sum(1 for e in ev["items"] if e["kind"] == "process.exit"), 2)  # recorded by the poll right after the stop
        rep = self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))["report"]
        self.assertTrue(rep["final"] and rep["executed"])
        self.assertEqual(rep["coverage"]["registry"], "none")
        self.assertTrue(any(h["kind"] == "persistence_locations" for h in rep["highlights"]))
        self.assertTrue(any("shared-kernel" in w or "shared kernel" in w.lower() for w in rep["warnings"]))
        self.assertTrue(rep["escalation"]["recommended"])
        self.assertNotIn("independently verified", repr(rep))
        self.assertNotIn("verdict", rep)
        self.assertEqual({g["category"] for g in rep["gaps"] if g["reason"] == "no_visibility"}, {"registry", "network", "module", "enforcement"})
        # cleanup deletes the box contents and the staging folder
        n = len(self.fx.runner.calls)
        done = self.ok(self.c.post(f"/sandbox/sessions/{sid}/cleanup", {"approval_id": self.approve_cleanup(sid)}))
        self.assertEqual(done["state"], "cleaned")
        self.assertIn([START, f"/box:{BOX}", "delete_sandbox_silent"], [c for c in self.fx.runner.calls[n:] if c[0] == START])
        self.assertEqual(self.fx.files.removed, [ntpath.join(STAGING_ROOT, sid)])
        self.assertFalse(self.fx.files.exists(ROOT))
        self.assertEqual(len(self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))["items"]), len(ev["items"]))  # preserved

    def test_artifact_change_after_preflight_blocks_and_nothing_launches(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE + b" tampered")
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 409, "artifact_changed")
        self.assertEqual(self.fx.runner.launches, [])
        self.assertEqual(self.fx.files.written, [])  # nothing was even staged

    def test_box_drift_between_approval_and_start_blocks(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.fx.runner.config[BOX]["NetworkAccess"] = ["*,Allow"]
        self.fx.backend.invalidate()
        self.svc._gate_cache.clear()
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 503, "feature_unavailable")
        self.assertIn("settings", e["details"]["reason"])
        self.assertEqual(self.fx.runner.launches, [])
        self.assertEqual(self.ok(self.c.get(f"/approvals/{apv}"))["status"], "active")

    def test_engine_stopping_between_preflight_and_start_blocks(self):
        s = self.session()
        apv = self.approve_start(s["id"])
        self.fx.runner.states = {"SbieDrv": "stopped", "SbieSvc": "stopped"}
        self.svc._gate_cache.clear()
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 503, "feature_unavailable")
        self.assertIn("engine", e["details"]["reason"])
        self.assertEqual(self.fx.runner.launches, [])

    def test_launch_failure_fails_the_session_and_stops_only_the_box(self):
        self.fx.runner.start_exit = 9
        s = self.session()
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"])}), 502, "upstream_error")
        self.assertEqual(e["details"]["reason"], "start_failed")
        self.assertIn("exit code 9", e["details"]["why"])
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual(got["state"], "failed")
        self.assertIn("exit code 9", got["state_reason"])

    def test_timeout_stops_the_box_session_and_marks_timed_out(self):
        s = self.run_session(10)
        self.clock.advance(11)
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual(got["state"], "timed_out")
        self.assertEqual(self.fx.runner.pids, [])

    def test_unconfirmed_stop_stays_stopping_with_a_plain_reason(self):
        s = self.run_session()
        self.fx.runner.terminate_works = False
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}), 502, "upstream_error")
        self.assertEqual(e["details"]["reason"], "stop_unconfirmed")
        self.assertIn("could not confirm", e["details"]["why"])
        self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "stopping")
        self.fx.runner.terminate_works = True
        self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))["state"], "stopped")

    def test_collect_running_polls_without_a_ui_request(self):
        s = self.run_session()
        self.fx.files.put(ROOT + "\\drive\\C\\late.txt")
        self.tick()
        self.svc.collect_running()  # what the watchdog thread does every second
        # the events are stored already: the watchdog tick polled, no UI request was needed
        rows = self.app.ctx.db.query("SELECT kind FROM sandbox_events WHERE session_id = ?", (s["id"],))
        self.assertEqual([r["kind"] for r in rows], ["process.start", "file.create"])  # the launched program and the file


class OneSessionAtATimeTests(Base):
    def test_second_start_and_other_cleanup_are_refused_while_the_box_is_in_use(self):
        a = self.run_session()
        b = self.session()
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/start", {"approval_id": self.approve_start(b["id"])}), 409, "conflict")
        self.assertEqual((e["details"]["reason"], e["details"]["session_id"]), ("session_active", a["id"]))
        self.assertEqual(len(self.fx.runner.launches), 1)
        self.ok(self.c.post(f"/sandbox/sessions/{b['id']}/stop", {}))  # stopped before start: nothing ran
        c2 = self.session()
        self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {}))
        self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{c2['id']}/start", {"approval_id": self.approve_start(c2["id"])}))["state"], "running")
        # a is stopped and c2 now owns the box: cleaning a up would wipe c2's contents, so it is refused
        apv = self.approve_cleanup(a["id"])
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {"approval_id": apv}), 409, "conflict")


class SetupApprovalTests(Base):
    ready = False

    def approve_setup(self, step, backend="sandboxie_plus"):
        return self.approve("sandbox.setup", {"backend_id": backend, "step": step}, {})

    def test_setup_actions_are_registered_and_enabled_by_default(self):
        spec = self.app.ctx.policy.get("sandbox.setup")
        self.assertTrue(spec.requires_approval and spec.enabled and spec.binder is not None)
        self.assertTrue(self.app.ctx.policy.get("sandbox.start").enabled)

    def test_start_services_needs_a_bound_single_use_approval(self):
        self.err(self.c.post("/sandbox/setup/start-services", {}), 403, "approval_required")
        self.err(self.c.post("/sandbox/setup/start-services", {"approval_id": "apv_nope"}), 403, "approval_invalid")
        self.assertEqual(self.fx.runner.states["SbieDrv"], "stopped")
        apv = self.approve_setup("start_services")
        self.assertEqual(apv["preview"]["preview"]["commands"], ["sc.exe start SbieDrv", "sc.exe start SbieSvc"])
        # an approval for one step cannot run the other
        e = self.err(self.c.post("/sandbox/setup/prepare-box", {"approval_id": apv["id"]}), 403, "approval_invalid")
        self.assertIn(e["details"]["reason"], ("changed", "wrong_scope", "binding_mismatch"))
        self.assertEqual(self.fx.runner.states["SbieDrv"], "stopped")
        res = self.ok(self.c.post("/sandbox/setup/start-services", {"approval_id": apv["id"]}))
        self.assertTrue(res["setup"]["ok"], res)
        self.assertEqual(res["status"]["setup"]["steps"][1]["status"], "pass")
        self.err(self.c.post("/sandbox/setup/start-services", {"approval_id": apv["id"]}), 403, "approval_invalid")  # single use

    def test_start_services_without_admin_is_reported_clearly_and_audited(self):
        self.fx.runner.elevated = False
        apv = self.approve_setup("start_services")["id"]
        res = self.ok(self.c.post("/sandbox/setup/start-services", {"approval_id": apv}))
        self.assertFalse(res["setup"]["ok"])
        self.assertTrue(res["setup"]["needs_admin"])
        self.assertIn("administrator", res["setup"]["message"])
        self.assertEqual(res["status"]["setup"]["steps"][1]["status"], "fail")
        audit = self.ok(self.c.get("/audit?category=execution&action=sandbox.setup.start_services"))["items"]
        self.assertEqual([a["outcome"] for a in audit], ["failed"])

    def test_prepare_box_then_everything_but_the_acknowledgement_is_ready(self):
        self.fx.runner.run_engine()
        apv = self.approve_setup("prepare_box")
        names = [s["name"] for s in apv["preview"]["preview"]["settings"]]
        self.assertIn("NetworkAccess", names)
        self.assertEqual(apv["preview"]["preview"]["box"], BOX)
        res = self.ok(self.c.post("/sandbox/setup/prepare-box", {"approval_id": apv["id"]}))
        self.assertTrue(res["setup"]["ok"], res)
        steps = {s["id"]: s["status"] for s in res["status"]["setup"]["steps"]}
        self.assertEqual(steps, {"installed": "pass", "engine_running": "pass", "box_ready": "pass", "limits_accepted": "pass"})
        self.assertTrue(res["status"]["execution"]["available"])
        writes = [c for c in self.fx.runner.calls if c[0].endswith("SbieIni.exe") and c[1] in ("set", "append")]
        self.assertEqual({c[2] for c in writes}, {BOX})

    def test_prepare_box_is_refused_while_a_session_runs(self):
        self.fx.runner.make_ready()
        s = self.session()
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"])}))
        r = self.c.post("/approvals", {"action": "sandbox.setup", "target": {"backend_id": "sandboxie_plus", "step": "prepare_box"},
                                        "params": {}, "confirm": True})
        self.assertEqual(r.status, 409, r.body)

    def test_unsupported_backend_or_step_is_refused(self):
        r = self.c.post("/approvals", {"action": "sandbox.setup", "target": {"backend_id": "windows_sandbox", "step": "prepare_box"},
                                        "params": {}, "confirm": True})
        self.assertEqual(r.status, 503, r.body)
        for target in ({"backend_id": "sandboxie_plus", "step": "format_disk"}, {"backend_id": "sandboxie_plus", "step": "prepare_box", "box": "DefaultBox"}):
            r = self.c.post("/approvals", {"action": "sandbox.setup", "target": target, "params": {}, "confirm": True})
            self.assertEqual(r.status, 422, r.body)
        self.err(self.c.post("/sandbox/setup/prepare-box", {"approval_id": "apv_x", "box": "DefaultBox"}), 422, "validation_failed")

    def test_approval_dies_when_the_plan_changes(self):
        self.fx.runner.run_engine()
        apv = self.approve_setup("prepare_box")["id"]
        self.app.ctx.settings.set(safety.ACK_SETTING, False)  # any settings change makes the approval stale
        self.err(self.c.post("/sandbox/setup/prepare-box", {"approval_id": apv}), 403, "approval_invalid")


class RestartTests(Base):
    def test_restart_interrupts_never_resumes_and_reconcile_needs_an_empty_box(self):
        s = self.run_session()
        self.boot()
        got = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))
        self.assertEqual((got["state"], got["requires_reconciliation"]), ("interrupted", True))
        self.assertEqual(len(self.fx.runner.launches), 1)  # nothing re-launched
        # the sample is still running in the box: reconcile is refused, status is not 'absent'
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/reconcile", {}), 409, "conflict")
        # an approved cleanup stops only this box and deletes it
        done = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": self.approve_cleanup(s["id"])}))
        self.assertEqual(done["state"], "cleaned")
        self.assertEqual(self.fx.runner.pids, [])
        self.assertIsNotNone(done["reconciled_at"])

    def test_reconcile_succeeds_when_the_box_is_gone(self):
        s = self.run_session()
        self.fx.runner.pids = []
        self.fx.files.clear_root(ROOT)
        self.fx.backend._runs.clear()  # a restarted Sentinel has no in-memory collector state
        self.boot()
        got = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/reconcile", {}))
        self.assertIsNotNone(got["reconciled_at"])


if __name__ == "__main__":
    unittest.main()
