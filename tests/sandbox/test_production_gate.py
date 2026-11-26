"""Production backends through the API: the live readiness gate fails closed with a plain reason and a fix hint for every
unmet prerequisite, Windows Sandbox stays detection-only, nothing can be marked "verified" through settings or the API,
and no real process is ever created (fakes replace the command runner)."""
import os
import pathlib
import re
import shutil
import tempfile
import unittest

import sentinel.sandbox as sandbox
from sentinel.foundation.errors import FeatureUnavailable
from sentinel.sandbox import safety
from sentinel.sandbox.backends import WindowsSandboxBackend, production_backends
from sentinel.sandbox.sandboxie import BOX, SandboxiePlusBackend
from tests.sandbox.fakes import Env
from tests.sandbox.test_detection import InertProcs, InertRunner, FakeProbe, pe_with_version
from tests.sandbox.test_lifecycle import SAMPLE, ProcessGuard
from tests.support import AppEnv, ManualClock

PKG_DIR = pathlib.Path(sandbox.__file__).parent
ACK = safety.ACK_SETTING


def wsb_probe():
    return FakeProbe(files={"C:\\Windows\\System32\\WindowsSandbox.exe": pe_with_version(10, 0, 22621, 1)},
                     env={"SystemRoot": "C:\\Windows"})


class GateBase(unittest.TestCase):
    ready = True

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sbx-prod-"))
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE)
        self.app = AppEnv(packages=[sandbox], clock=ManualClock()).__enter__()
        self.c = self.app.client
        self.svc = self.app.ctx.services["sandbox"]
        self.svc.watchdog_interval_s = None
        self.fx = Env(ready=self.ready)
        self.svc.backends = {"sandboxie_plus": self.fx.backend, "windows_sandbox": WindowsSandboxBackend(wsb_probe())}
        self.art = self.c.post("/artifacts", {"path": self.sample}).json()

    def tearDown(self):
        self.app.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def preflight(self, backend="sandboxie_plus"):
        return self.ok(self.c.post("/sandbox/preflight", {"backend_id": backend, "artifact_id": self.art["id"]}), 201)["preflight"]

    def set_ack(self, value=True):
        self.ok(self.c.post("/settings", {"key": ACK, "value": value}))

    def status(self):
        return self.ok(self.c.get("/sandbox/status"))

    def blocked_session(self, backend="sandboxie_plus"):
        pf = self.preflight(backend)
        self.assertEqual(pf["result"], "blocked")
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked")
        return s


class FreshBoxGateTests(GateBase):
    ready = True

    def test_backend_classes_and_default_composition(self):
        self.assertTrue(SandboxiePlusBackend.supports_execution)
        self.assertFalse(WindowsSandboxBackend.supports_execution)
        with AppEnv(packages=[sandbox]) as env:
            self.assertEqual(sorted(env.ctx.services["sandbox"].backends), ["sandboxie_plus", "windows_sandbox"])

    def test_acknowledgement_is_a_registered_boolean_setting_defaulting_to_false(self):
        item = next(i for i in self.ok(self.c.get("/settings"))["items"] if i["key"] == ACK)
        self.assertIs(item["value"], False)
        self.assertEqual(item["owner"], "sandbox")
        self.assertEqual(self.c.post("/settings", {"key": ACK, "value": "yes"}).status, 422)
        self.set_ack(True)
        self.assertIs(next(i for i in self.ok(self.c.get("/settings"))["items"] if i["key"] == ACK)["value"], True)

    def test_unacknowledged_limits_block_with_a_fix_hint(self):
        st = self.status()
        self.assertFalse(st["execution"]["available"])
        self.assertEqual(st["execution"]["fix"]["action"], "accept_limits")
        self.assertIn("kernel", st["execution"]["reason"])
        setup = st["setup"]
        self.assertEqual(setup["backend_id"], "sandboxie_plus")
        self.assertEqual([(s["id"], s["status"]) for s in setup["steps"]],
                         [("installed", "pass"), ("engine_running", "pass"), ("box_ready", "pass"), ("limits_accepted", "fail")])
        self.assertEqual(setup["setup_steps"], ["start_services", "prepare_box"])
        pf = self.preflight()
        gate = next(c for c in pf["checks"] if c["id"] == "execution_gate")
        self.assertEqual((gate["status"], gate["fix"]["action"]), ("fail", "accept_limits"))
        self.assertEqual({c["id"]: c["status"] for c in pf["checks"] if c["id"] != "execution_gate"},
                         {c["id"]: "pass" for c in pf["checks"] if c["id"] != "execution_gate"})
        s = self.blocked_session()
        r = self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_anything"})
        self.assertEqual(r.status, 503, r.body)
        self.assertEqual(r.json()["error"]["details"]["feature"], "sandbox.execution")

    def test_acknowledged_and_ready_means_available(self):
        self.set_ack(True)
        st = self.status()
        self.assertTrue(st["execution"]["available"])
        self.assertEqual(st["execution"]["fix"], None)
        self.assertTrue(st["setup"]["ready"])
        self.assertEqual(self.preflight()["result"], "ready")
        feats = self.ok(self.c.get("/features"))["features"]
        self.assertTrue(feats["sandbox.execution"]["available"])
        self.assertFalse(feats["sandbox.network_simulation"]["available"])
        sbx = next(i for i in self.ok(self.c.get("/sandbox/backends"))["items"] if i["id"] == "sandboxie_plus")
        self.assertEqual((sbx["status"], sbx["execution_enabled"], sbx["isolation_model"]), ("ready", True, "shared_kernel"))
        self.assertEqual(sbx["coverage"]["registry"], "none")
        self.assertEqual(sbx["coverage"]["network"], "none")

    def test_retracting_the_acknowledgement_closes_the_gate_again(self):
        self.set_ack(True)
        self.assertEqual(self.preflight()["result"], "ready")
        self.set_ack(False)
        self.assertEqual(self.preflight()["result"], "blocked")

    def test_policy_can_still_disable_starting(self):
        self.set_ack(True)
        self.assertEqual(self.app.ctx.policy.get("sandbox.start").enabled, True)  # enabled by default now
        self.app.ctx.policy.set_enabled("sandbox.start", False, "owner turned the sandbox off")
        st = self.status()
        self.assertFalse(st["execution"]["available"])
        self.assertIn("owner turned the sandbox off", st["execution"]["reason"])

    def test_a_check_that_is_not_a_pass_blocks_even_when_the_rest_is_ready(self):
        self.set_ack(True)
        self.fx.runner.config[BOX]["NetworkAccess"] = ["*,Allow"]
        pf = self.preflight()
        self.assertEqual(pf["result"], "blocked")
        net = next(c for c in pf["checks"] if c["id"] == "network_denial")
        self.assertEqual((net["status"], net["fix"]["action"]), ("fail", "prepare_box"))
        self.assertTrue(any(b.startswith("network_denial") for b in pf["blockers"]))

    def test_unknown_settings_cannot_declare_containment_verified(self):
        for key in ("sandbox.containment_verified", "sandbox.execution_enabled"):
            self.assertEqual(self.c.post("/settings", {"key": key, "value": True}).status, 404)
        self.assertFalse(hasattr(safety, "CONTAINMENT_VERIFIED"))
        routes = [str(getattr(r, "path", r)) for r in self.app.app.router._routes if "sandbox" in str(getattr(r, "path", r))]
        self.assertFalse([r for r in routes if re.search(r"verif|enable|config", r)])

    def test_backends_are_described_without_verification_language(self):
        self.set_ack(True)
        text = repr(self.ok(self.c.get("/sandbox/backends"))) + repr(self.status())
        self.assertNotIn("independently verified", text)
        self.assertNotIn("release blocker", text.lower())
        self.assertNotIn("RB-", text)
        self.assertNotIn("containment_verified", text)


class NotReadyGateTests(GateBase):
    ready = False

    def test_each_unmet_prerequisite_has_a_reason_and_a_fix(self):
        self.set_ack(True)
        st = self.status()
        steps = {s["id"]: s for s in st["setup"]["steps"]}
        self.assertEqual(steps["engine_running"]["fix"]["action"], "start_services")
        self.assertEqual(steps["box_ready"]["status"], "unknown")
        self.assertEqual(st["execution"]["fix"]["action"], "start_services")
        self.assertIn("not running", st["execution"]["reason"])
        pf = self.preflight()
        checks = {c["id"]: c for c in pf["checks"]}
        self.assertEqual(checks["backend_health"]["fix"]["action"], "start_services")
        self.assertEqual(checks["execution_gate"]["fix"]["action"], "start_services")
        self.assertEqual(checks["dedicated_session"]["status"], "unknown")
        self.fx.runner.run_engine()
        self.svc._gate_cache.clear()  # the gate of a slow backend is cached for a few seconds
        self.fx.backend.invalidate()
        st = self.status()
        self.assertEqual(st["execution"]["fix"]["action"], "prepare_box")

    def test_start_is_refused_with_503_and_nothing_runs(self):
        self.set_ack(True)
        s = self.blocked_session()
        with ProcessGuard() as guard:
            for body in ({"approval_id": "apv_anything"}, {}):
                r = self.c.post(f"/sandbox/sessions/{s['id']}/start", body)
                self.assertEqual(r.status, 503, r.body)
                self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
            guard.assert_untouched(self)
        self.assertEqual(self.fx.runner.launches, [])
        audit = self.ok(self.c.get("/audit?category=execution&action=sandbox.start"))["items"]
        self.assertTrue(audit and all(a["outcome"] == "rejected" for a in audit))

    def test_start_approval_cannot_be_issued_while_not_ready(self):
        self.set_ack(True)
        s = self.blocked_session()
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s["id"]},
                                        "params": {"duration_s": 60, "timeout_behavior": "stop_session"}, "confirm": True})
        self.assertEqual(r.status, 503, r.body)
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")

    def test_not_installed_reports_install_fix(self):
        self.svc.backends["sandboxie_plus"] = Env(installed=False, ready=False).backend
        st = self.status()
        self.assertEqual(st["execution"]["fix"]["action"], "install_sandboxie")
        sbx = next(i for i in self.ok(self.c.get("/sandbox/backends"))["items"] if i["id"] == "sandboxie_plus")
        self.assertEqual(sbx["status"], "unavailable")


class WindowsSandboxStaysDetectionOnlyTests(GateBase):
    def test_reported_as_not_supported_for_running(self):
        self.set_ack(True)
        wsb = next(i for i in self.ok(self.c.get("/sandbox/backends"))["items"] if i["id"] == "windows_sandbox")
        self.assertTrue(wsb["installed"])
        self.assertEqual((wsb["status"], wsb["execution_enabled"]), ("not_supported", False))
        self.assertIn("not supported yet", wsb["execution_blocker"])
        self.assertIsNone(wsb["execution_fix"])
        self.assertEqual(set(wsb["coverage"].values()), {"none"})

    def test_preflight_blocks_and_start_and_approval_are_refused(self):
        self.set_ack(True)
        s = self.blocked_session("windows_sandbox")
        r = self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"})
        self.assertEqual(r.status, 503, r.body)
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s["id"]},
                                        "params": {"duration_s": 60, "timeout_behavior": "stop_session"}, "confirm": True})
        self.assertEqual(r.status, 503, r.body)

    def test_backend_methods_refuse_directly(self):
        with ProcessGuard() as guard:
            b = WindowsSandboxBackend(wsb_probe())
            with self.assertRaises(FeatureUnavailable):
                b.prepare({"session_id": "sbx_x"})
            with self.assertRaises(FeatureUnavailable):
                b.start({"instance": "x"}, {"sha256": "0" * 64}, {}, lambda n: b"")
            with self.assertRaises(FeatureUnavailable):
                b.stop({"instance": "x"})
            with self.assertRaises(FeatureUnavailable):
                b.setup("prepare_box")
            self.assertEqual(b.status({"instance": "x"}), "absent")
            self.assertFalse(b.collect(None, None)["healthy"])
            self.assertEqual(b.cleanup(None, True)["removed"], [])
            guard.assert_untouched(self)

    def test_blocked_session_cleanup_touches_nothing(self):
        s = self.blocked_session("windows_sandbox")
        rep = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/report"))["report"]
        self.assertFalse(rep["executed"])
        self.assertIn("not executed", rep["warnings"][0])
        apv = self.ok(self.c.post("/approvals", {"action": "sandbox.cleanup", "target": {"session_id": s["id"]},
                                                  "params": {"preserve_events": True}, "confirm": True}), 201)["approval"]["id"]
        n = len(self.fx.runner.calls)
        with ProcessGuard() as guard:
            self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": apv}))["state"], "cleaned")
            guard.assert_untouched(self)
        self.assertEqual(len(self.fx.runner.calls), n)


class ReadOnlyDetectionTests(unittest.TestCase):
    def test_real_host_detection_creates_no_process_when_the_runner_is_inert(self):
        probe_backends = {b.id: b for b in production_backends(runner=InertRunner(), procs=InertProcs())}  # real read-only probe
        with AppEnv(packages=[sandbox]) as env:
            svc = env.ctx.services["sandbox"]
            svc.backends = probe_backends
            with ProcessGuard() as guard:
                items = env.client.get("/sandbox/backends").json()["items"]
                guard.assert_untouched(self)
        for item in items:
            self.assertIn(item["status"], ("unavailable", "not_supported", "needs_setup"))
            self.assertFalse(item["execution_enabled"])  # the acknowledgement alone keeps a fresh install closed


class SourceSafetyTests(unittest.TestCase):
    """Process creation and ctypes live in exactly one module each; nothing in the package can kill, inject or write."""
    FORBIDDEN_EVERYWHERE = [r"\bPopen\b", r"startfile", r"CreateProcess", r"ShellExecute", r"\bos\.system\b", r"\bos\.spawn",
                            r"\bos\.exec", r"\bos\.kill\b", r"WinExec", r"\bsignal\.", r"TerminateProcess", r"taskkill",
                            r"SetValue", r"CreateKey", r"DeleteKey", r"shell\s*=\s*True", r"/elevate", r"terminate_all",
                            r"\bDISM\b.*\(", r"\breg\s+load\b", r"RegLoadKey", r"/unmount"]

    def test_package_has_no_kill_inject_or_registry_write_primitives(self):
        for path in PKG_DIR.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for pat in self.FORBIDDEN_EVERYWHERE:
                hits = [ln for ln in text.splitlines() if re.search(pat, ln) and not ln.lstrip().startswith(("#", '"""'))]
                # prose that documents what is NOT done is fine; code lines are not
                code = [ln for ln in hits if not re.search(r"never|not\b|no\b|cannot|\"\"\"|'''", ln, re.I)]
                self.assertEqual(code, [], f"{path.name} matches forbidden pattern {pat}")

    def test_subprocess_only_in_host_and_ctypes_only_in_procinfo(self):
        for path in PKG_DIR.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            uses_sub = re.search(r"^\s*(import subprocess|from subprocess)", text, re.M)
            uses_ctypes = re.search(r"^\s*(import ctypes|from ctypes)", text, re.M)
            self.assertEqual(bool(uses_sub), path.name == "host.py", path.name)
            self.assertEqual(bool(uses_ctypes), path.name == "procinfo.py", path.name)

    def test_runner_only_runs_the_three_allowed_tools_without_a_shell(self):
        from sentinel.sandbox.host import CommandRunner
        with ProcessGuard() as guard:
            for bad in (["cmd.exe", "/c", "calc"], ["powershell.exe"], ["C:\\x\\Start.exe.bat"], [], ["C:\\Windows\\System32\\reg.exe"]):
                with self.assertRaises(ValueError):
                    CommandRunner().run(bad)
            guard.assert_untouched(self)

    def test_file_writes_are_limited_to_host_py(self):
        for path in PKG_DIR.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            writes = re.findall(r"open\([^)]*['\"][wax+][b]?['\"]", text)
            self.assertEqual(bool(writes), path.name == "host.py", path.name)


if __name__ == "__main__":
    unittest.main()
