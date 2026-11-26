"""Production backends: execution fails closed with 503 before any backend call, nothing can start a process, and
containment cannot be marked verified through the API or settings."""
import os
import pathlib
import re
import shutil
import tempfile
import unittest
from unittest import mock

import sentinel.sandbox as sandbox
from sentinel.foundation.errors import FeatureUnavailable
from sentinel.sandbox import safety
from sentinel.sandbox.backends import SandboxiePlusBackend, WindowsSandboxBackend, production_backends
from tests.sandbox.test_detection import SBIE_DIR, SBIE_UNINSTALL, FakeProbe, pe_with_version, sbie_files
from tests.sandbox.test_lifecycle import SAMPLE, ProcessGuard
from tests.support import AppEnv, ManualClock

PKG_DIR = pathlib.Path(sandbox.__file__).parent


def installed_probe():
    files = sbie_files()
    files["C:\\Windows\\System32\\WindowsSandbox.exe"] = pe_with_version(10, 0, 22621, 1)
    return FakeProbe(files=files, env={"SystemRoot": "C:\\Windows"}, reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR})


class ProductionGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sbx-prod-"))
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE)
        self.env = AppEnv(packages=[sandbox], clock=ManualClock()).__enter__()
        self.c = self.env.client
        self.svc = self.env.ctx.services["sandbox"]
        self.svc.watchdog_interval_s = None
        self.probe = installed_probe()
        self.svc.backends = {b.id: b for b in production_backends(self.probe)}
        self.art = self.c.post("/artifacts", {"path": self.sample}).json()

    def tearDown(self):
        self.env.__exit__(None, None, None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def blocked_session(self, backend):
        pf = self.ok(self.c.post("/sandbox/preflight", {"backend_id": backend, "artifact_id": self.art["id"]}), 201)["preflight"]
        self.assertEqual(pf["result"], "blocked")
        st = {c["id"]: c["status"] for c in pf["checks"]}
        self.assertEqual(st["containment_verification"], "fail")
        self.assertEqual(st["artifact_identity"], "pass")
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked")
        self.assertFalse(s["execution_enabled"])
        return s

    def test_default_composition_uses_production_backends(self):
        with AppEnv(packages=[sandbox]) as env:
            self.assertEqual(sorted(env.ctx.services["sandbox"].backends), ["sandboxie_plus", "windows_sandbox"])
            self.assertFalse(any(b.supports_execution or b.containment_verified
                                 for b in env.ctx.services["sandbox"].backends.values()))

    def test_composes_with_merged_packages(self):
        with AppEnv(packages=["sentinel.intel", "sentinel.ai", "sentinel.rules", sandbox]) as env:
            self.assertTrue(all(p["ok"] for p in env.ctx.packages), env.ctx.packages)
            self.assertEqual(env.client.get("/sandbox/status").status, 200)

    def test_backends_report_detected_unverified(self):
        items = {i["id"]: i for i in self.ok(self.c.get("/sandbox/backends"))["items"]}
        self.assertEqual(set(items), {"sandboxie_plus", "windows_sandbox"})
        for item in items.values():
            self.assertTrue(item["installed"])
            self.assertEqual(item["status"], "detected_unverified")
            self.assertIs(item["execution_enabled"], False)
            self.assertEqual(item["execution_blocker"], safety.EXECUTION_BLOCKER)
            self.assertEqual(item["network_policy"], "off")
            self.assertEqual(set(item["coverage"].values()), {"none"})
        self.assertEqual(items["sandboxie_plus"]["isolation_model"], "shared_kernel")
        self.assertEqual(items["sandboxie_plus"]["version"], "1.15.2.3")

    def test_absent_backends_are_unavailable(self):
        self.svc.backends = {b.id: b for b in production_backends(FakeProbe(env={"SystemRoot": "C:\\Windows"}))}
        self.assertEqual({i["status"] for i in self.ok(self.c.get("/sandbox/backends"))["items"]}, {"unavailable"})

    def test_features_and_status_report_execution_unavailable(self):
        feats = self.ok(self.c.get("/features"))["features"]
        self.assertFalse(feats["sandbox.execution"]["available"])
        self.assertEqual(feats["sandbox.execution"]["reason"], safety.EXECUTION_BLOCKER)
        self.assertFalse(feats["sandbox.network_simulation"]["available"])
        self.assertTrue(feats["sandbox.detection"]["available"])
        st = self.ok(self.c.get("/sandbox/status"))
        self.assertFalse(st["execution"]["available"])
        self.assertFalse(st["containment_verified"])
        self.assertEqual([b["id"] for b in st["release_blockers"]], ["RB-1", "RB-2", "RB-3", "RB-4", "RB-5", "RB-6"])
        self.assertFalse(st["simulated_internet"]["available"])
        self.assertFalse(st["public_internet"]["available"])

    def test_start_fails_closed_without_any_process_creation(self):
        for backend in ("sandboxie_plus", "windows_sandbox"):
            s = self.blocked_session(backend)
            with ProcessGuard() as guard:
                r = self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_anything"})
                self.assertEqual(r.status, 503, r.body)
                self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
                self.assertEqual(r.json()["error"]["details"]["feature"], "sandbox.execution")
                r = self.c.post(f"/sandbox/sessions/{s['id']}/start", {})
                self.assertEqual(r.status, 503)
                guard.assert_untouched(self)
            self.assertEqual(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["state"], "blocked")
        audit = self.ok(self.c.get("/audit?category=execution&action=sandbox.start"))["items"]
        self.assertTrue(audit and all(a["outcome"] == "rejected" for a in audit))

    def test_gate_constant_and_policy_alone_do_not_enable_production_backends(self):
        s = self.blocked_session("sandboxie_plus")
        self.env.ctx.policy.set_enabled("sandbox.start", True)
        with mock.patch.object(safety, "CONTAINMENT_VERIFIED", True), ProcessGuard() as guard:
            r = self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_anything"})
            self.assertEqual(r.status, 503, r.body)
            self.assertIn("not been independently verified", r.json()["error"]["details"]["reason"])
            for b in self.svc.backends.values():
                self.assertIsNotNone(safety.execution_block_reason(b))
                b.containment_verified = True  # instance attributes cannot open the gate
                self.assertIsNotNone(safety.execution_block_reason(b))
            guard.assert_untouched(self)

    def test_backend_methods_refuse_directly(self):
        with ProcessGuard() as guard:
            for b in production_backends(self.probe):
                with self.assertRaises(FeatureUnavailable):
                    b.prepare({"session_id": "sbx_x"})
                with self.assertRaises(FeatureUnavailable):
                    b.start({"instance": "x"}, {"sha256": "0" * 64, "path": self.sample}, {}, lambda n: b"")
                with self.assertRaises(FeatureUnavailable):
                    b.stop({"instance": "x"})
                self.assertEqual(b.status({"instance": "x"}), "absent")
                self.assertEqual(b.collect(None, None)["events"], [])
                self.assertFalse(b.collect(None, None)["healthy"])
                self.assertEqual(b.cleanup(None, True)["removed"], [])
            guard.assert_untouched(self)

    def test_start_approval_cannot_be_issued(self):
        s = self.blocked_session("windows_sandbox")
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s["id"]},
                                        "params": {"duration_s": 60, "timeout_behavior": "stop_session"}, "confirm": True})
        self.assertEqual(r.status, 503, r.body)
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")

    def test_containment_cannot_be_verified_via_settings_or_api(self):
        keys = [i["key"] for i in self.ok(self.c.get("/settings"))["items"]]
        self.assertFalse([k for k in keys if k.startswith("sandbox")])
        for key in ("sandbox.containment_verified", "sandbox.execution_enabled"):
            r = self.c.post("/settings", {"key": key, "value": True})
            self.assertEqual(r.status, 404, r.body)
        routes = [r for r in self.env.app.router._routes if "sandbox" in str(getattr(r, "path", r))]
        self.assertTrue(routes)
        self.assertFalse([r for r in routes if re.search(r"verif|enable|config", str(getattr(r, "path", r)))])
        self.assertIs(safety.CONTAINMENT_VERIFIED, False)
        self.assertFalse(SandboxiePlusBackend.containment_verified or WindowsSandboxBackend.containment_verified)
        self.assertFalse(SandboxiePlusBackend.supports_execution or WindowsSandboxBackend.supports_execution)

    def test_blocked_production_session_cleanup_touches_nothing(self):
        s = self.blocked_session("sandboxie_plus")
        rep = self.ok(self.c.get(f"/sandbox/sessions/{s['id']}/report"))["report"]
        self.assertFalse(rep["executed"])
        self.assertTrue(rep["escalation"]["recommended"])
        self.assertIn("not executed", rep["warnings"][0])
        r = self.c.post("/approvals", {"action": "sandbox.cleanup", "target": {"session_id": s["id"]},
                                        "params": {"preserve_events": True}, "confirm": True})
        apv = self.ok(r, 201)["approval"]["id"]
        before = len(self.probe.calls)
        with ProcessGuard() as guard:
            got = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": apv}))
            guard.assert_untouched(self)
        self.assertEqual(got["state"], "cleaned")
        self.assertEqual(self.probe.calls[before:], [])  # no backend interaction at all

    def test_real_host_detection_is_read_only(self):
        self.svc.backends = {b.id: b for b in production_backends()}  # real read-only probe of this machine
        with ProcessGuard() as guard:
            items = self.ok(self.c.get("/sandbox/backends"))["items"]
            guard.assert_untouched(self)
        for item in items:
            self.assertIn(item["status"], ("unavailable", "detected_unverified"))
            self.assertFalse(item["execution_enabled"])


class SourceSafetyTests(unittest.TestCase):
    FORBIDDEN = [r"\bsubprocess\b", r"\bPopen\b", r"startfile", r"CreateProcess", r"ShellExecute", r"\bos\.system\b",
                 r"\bos\.spawn", r"\bos\.exec", r"\bos\.kill\b", r"WinExec", r"ctypes", r"Start\.exe\"", r"\bDISM\b.*\(",
                 r"\bsignal\.", r"TerminateProcess", r"taskkill", r"SetValue", r"CreateKey", r"DeleteKey", r"\bopen\([^)]*['\"][wa]"]

    def test_package_has_no_process_or_write_primitives(self):
        for path in PKG_DIR.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            for pat in self.FORBIDDEN:
                self.assertIsNone(re.search(pat, text), f"{path.name} matches forbidden pattern {pat}")


if __name__ == "__main__":
    unittest.main()
