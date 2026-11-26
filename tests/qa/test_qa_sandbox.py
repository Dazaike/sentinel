"""QA audit (Agent 10 sub-audit): sentinel.sandbox execution gate, preflight, scoped stop, restart, approvals.

Nothing is executed: process-creation primitives are patched to recording mocks (and asserted untouched), production
backends use either the real read-only HostProbe or the package's FakeProbe, lifecycle checks use the TEST-ONLY
MockBackend from tests/sandbox. ``test_finding_*`` tests FAIL while a finding is open; ``test_ok_*`` document
verified behavior.
"""
import builtins
import ctypes
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import sentinel
import sentinel.sandbox as sandbox
from sentinel.sandbox import safety
from sentinel.sandbox.backends import BACKEND_CHECKS, SandboxiePlusBackend, production_backends
from sentinel.sandbox.probe import HostProbe
from tests.sandbox.mock_backend import MockBackend
from tests.sandbox.test_detection import SBIE_DIR, SBIE_UNINSTALL, FakeProbe, pe_with_version, sbie_files
from tests.support import AppEnv, ManualClock

SAMPLE = b"MZ benign QA sandbox fixture; never executed"
PKG_DIR = pathlib.Path(sandbox.__file__).parent
SENTINEL_DIR = pathlib.Path(sentinel.__file__).parent
WRITE_BITS = 0x0002 | 0x0004 | 0x0020 | 0x00010000 | 0x00040000 | 0x00080000  # SET_VALUE|CREATE_SUB_KEY|CREATE_LINK|DELETE|WRITE_DAC|WRITE_OWNER


def installed_probe():
    files = sbie_files()
    files["C:\\Windows\\System32\\WindowsSandbox.exe"] = pe_with_version(10, 0, 22621, 1)
    return FakeProbe(files=files, env={"SystemRoot": "C:\\Windows"}, reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR})


class FullGuard:
    """Records every process-creation/shell primitive, registry write and file write outside allowed dirs."""

    PROC = ["subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
            "os.system", "os.startfile", "os.kill", "os.spawnv", "os.spawnve", "os.spawnl", "os.execv", "os.execve",
            "os.popen", "_winapi.CreateProcess", "webbrowser.open", "multiprocessing.Process.start"]
    REG_WRITE = ["CreateKey", "CreateKeyEx", "SetValue", "SetValueEx", "DeleteKey", "DeleteKeyEx", "DeleteValue"]

    def __init__(self, allowed_dirs=()):
        self.allowed = [os.path.normcase(os.path.realpath(d)) for d in allowed_dirs]
        self.reg_opens, self.file_writes, self.patches, self.mocks = [], [], [], {}

    def __enter__(self):
        for t in self.PROC:
            p = mock.patch(t, create=True)
            self.mocks[t] = p.start()
            self.patches.append(p)
        if sys.platform == "win32":
            for lib, fn in (("shell32", "ShellExecuteW"), ("shell32", "ShellExecuteExW"), ("kernel32", "CreateProcessW"),
                            ("kernel32", "WinExec")):
                p = mock.patch.object(getattr(ctypes.windll, lib), fn)
                self.mocks[f"{lib}.{fn}"] = p.start()
                self.patches.append(p)
            import winreg
            for fn in self.REG_WRITE:
                p = mock.patch.object(winreg, fn, create=True)
                self.mocks[f"winreg.{fn}"] = p.start()
                self.patches.append(p)
            for fn in ("OpenKey", "OpenKeyEx"):
                orig = getattr(winreg, fn)

                def wrapped(key, sub_key, reserved=0, access=winreg.KEY_READ, _orig=orig):
                    self.reg_opens.append((sub_key, access))
                    return _orig(key, sub_key, reserved, access)
                p = mock.patch.object(winreg, fn, wrapped)
                p.start()
                self.patches.append(p)
        real_open = builtins.open

        def guarded_open(file, mode="r", *a, **kw):
            if isinstance(file, (str, bytes, os.PathLike)) and any(c in mode for c in "wax+"):
                path = os.path.normcase(os.path.realpath(os.fsdecode(file)))
                if not any(path.startswith(d) for d in self.allowed):
                    self.file_writes.append((path, mode))
            return real_open(file, mode, *a, **kw)
        p = mock.patch.object(builtins, "open", guarded_open)
        p.start()
        self.patches.append(p)
        return self

    def __exit__(self, *exc):
        for p in reversed(self.patches):
            p.stop()

    def assert_untouched(self, tc):
        called = sorted(name for name, m in self.mocks.items() if m.called)
        tc.assertEqual(called, [], f"process/registry-write primitives called: {called}")
        tc.assertEqual([o for o in self.reg_opens if o[1] & WRITE_BITS], [], "registry opened with write access")
        tc.assertEqual(self.file_writes, [], "file writes outside the test data dir")


class RecordingProbe(HostProbe):
    """The real read-only HostProbe with every call recorded (to report exactly what probing does)."""

    def __init__(self):
        self.calls = []

    def env(self, name):
        self.calls.append(("env", name))
        return super().env(name)

    def is_file(self, path):
        self.calls.append(("is_file", path))
        return super().is_file(path)

    def read_bytes(self, path, max_bytes):
        self.calls.append(("read_bytes", path))
        return super().read_bytes(path, max_bytes)

    def reg_value(self, subkey, name):
        self.calls.append(("reg_value", subkey, name))
        return super().reg_value(subkey, name)


class SandboxQaBase(unittest.TestCase):
    gate_open = False  # True only for MockBackend lifecycle tests (test-only patch of the code constant)
    use_mock = False

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-sbx-"))
        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as fh:
            fh.write(SAMPLE)
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        self.clock = ManualClock()
        self.gate = mock.patch.object(safety, "CONTAINMENT_VERIFIED", True) if self.gate_open else None
        if self.gate:
            self.gate.start()
        self.env = None
        self.boot()
        self.art = self.ok(self.c.post("/artifacts", {"path": self.sample}), 201)

    def boot(self):
        if self.env:
            self.env.__exit__(None, None, None)
        self.env = AppEnv(packages=[sandbox], clock=self.clock, data_dir=self.data_dir).__enter__()
        self.c = self.env.client
        self.svc = self.env.ctx.services["sandbox"]
        self.svc.watchdog_interval_s = None
        if self.use_mock:
            self.mock = MockBackend()
            self.svc.backends = {"mock": self.mock}
            if self.gate_open:
                self.env.ctx.policy.set_enabled("sandbox.start", True, "enabled for MockBackend QA tests only")
        else:
            self.probe = installed_probe()
            self.svc.backends = {b.id: b for b in production_backends(self.probe)}

    def tearDown(self):
        self.env.__exit__(None, None, None)
        if self.gate:
            self.gate.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def err(self, r, status, code):
        self.assertEqual(r.status, status, r.body)
        self.assertEqual(r.json()["error"]["code"], code, r.body)
        return r.json()["error"]

    def preflight(self, backend):
        return self.ok(self.c.post("/sandbox/preflight", {"backend_id": backend, "artifact_id": self.art["id"]}), 201)["preflight"]

    def session(self, backend, duration=60):
        pf = self.preflight(backend)
        return self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": duration, "network": "off"}), 201)

    def approve_cleanup(self, sid, preserve=True, expect=201):
        r = self.c.post("/approvals", {"action": "sandbox.cleanup", "target": {"session_id": sid},
                                        "params": {"preserve_events": preserve}, "confirm": True})
        self.assertEqual(r.status, expect, r.body)
        return r.json()["approval"]["id"] if expect == 201 else r.json()

    def approve_start(self, sid, duration=60, expect=201):
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": sid},
                                        "params": {"duration_s": duration, "timeout_behavior": "stop_session"}, "confirm": True})
        self.assertEqual(r.status, expect, r.body)
        return r.json()["approval"]["id"] if expect == 201 else r.json()

    def state(self, sid):
        return self.ok(self.c.get(f"/sandbox/sessions/{sid}"))["state"]

    def set_state(self, sid, state):
        """Test-only direct DB write (simulates a crash mid-transition or local DB tampering; no API exists for this)."""
        self.env.ctx.db.execute("UPDATE sandbox_sessions SET state = ? WHERE id = ?", (state, sid))


# ==================================================================================================== 1. no processes
class ProductionNoProcessQa(SandboxQaBase):
    def test_ok_every_route_with_real_probe_creates_no_process(self):
        probe = RecordingProbe()
        self.svc.backends = {b.id: b for b in production_backends(probe)}
        with FullGuard(allowed_dirs=[self.tmp]) as guard:
            self.ok(self.c.get("/sandbox/backends"))
            self.ok(self.c.get("/sandbox/status"))
            self.ok(self.c.get("/features"))
            sessions = []
            for backend in ("sandboxie_plus", "windows_sandbox"):
                pf = self.preflight(backend)
                self.assertEqual(pf["result"], "blocked")
                self.ok(self.c.get(f"/sandbox/preflight/{pf['id']}"))
                s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
                self.assertEqual(s["state"], "blocked")
                sessions.append(s["id"])
            self.ok(self.c.get("/sandbox/sessions"))
            for sid in sessions:
                self.err(self.c.post(f"/sandbox/sessions/{sid}/start", {"approval_id": "apv_x"}), 503, "feature_unavailable")
                self.err(self.c.post(f"/sandbox/sessions/{sid}/stop", {}), 409, "conflict")
                self.err(self.c.post(f"/sandbox/sessions/{sid}/reconcile", {}), 409, "conflict")
                self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
                self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))
                got = self.ok(self.c.post(f"/sandbox/sessions/{sid}/cleanup", {"approval_id": self.approve_cleanup(sid)}))
                self.assertEqual(got["state"], "cleaned")
            guard.assert_untouched(self)
        kinds = {c[0] for c in probe.calls}
        self.assertTrue(kinds <= {"env", "is_file", "read_bytes", "reg_value"}, kinds)
        self.assertTrue(probe.calls, "the real probe was exercised")
        env_names = {c[1] for c in probe.calls if c[0] == "env"}
        self.assertTrue(env_names <= {"SystemRoot", "windir", "ProgramW6432", "ProgramFiles"}, env_names)

    def test_ok_session_create_start_with_mocked_ready_backend_never_calls_prepare_or_start(self):
        """A production-class backend whose self-reported checks all pass still never reaches prepare/start."""
        class SelfVerifyingSbie(SandboxiePlusBackend):
            def containment_checks(self, artifact):
                return {c: ("pass", "self-reported pass") for c in BACKEND_CHECKS} | {
                    "containment_verification": ("pass", "self"), "artifact_identity": ("pass", "self")}

        b = SelfVerifyingSbie(self.probe)
        b.containment_verified = True  # instance attribute only
        b.supports_execution = True
        b.prepare = mock.Mock(side_effect=AssertionError("prepare must not be called"))
        b.start = mock.Mock(side_effect=AssertionError("start must not be called"))
        self.svc.backends = {b.id: b}
        with FullGuard(allowed_dirs=[self.tmp]) as guard:
            pf = self.preflight(b.id)
            st = {c["id"]: c["status"] for c in pf["checks"]}
            self.assertEqual(pf["result"], "blocked")
            self.assertEqual(st["containment_verification"], "fail")
            s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
            self.assertEqual(s["state"], "blocked")
            self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"}), 503, "feature_unavailable")
            item = self.ok(self.c.get("/sandbox/backends"))["items"][0]
            guard.assert_untouched(self)
        self.assertEqual((item["status"], item["execution_enabled"]), ("detected_unverified", False))
        b.prepare.assert_not_called()
        b.start.assert_not_called()


# ==================================================================================================== 2. fail-closed preflight
class PreflightFailClosedQa(SandboxQaBase):
    gate_open = True
    use_mock = True

    def test_ok_unknown_malformed_or_missing_checks_block(self):
        variants = {
            "missing": {"network_denial": None},
            "uppercase": {"network_denial": ("PASS", "x")},
            "short_tuple": {"network_denial": ("pass",)},
            "plain_string": {"network_denial": "pass"},
            "unknown": {"network_denial": ("unknown", "not verified")},
            "fail": {"host_mappings": ("fail", "mapped")},
            "bool": {"resource_limits": (True, "x")},
        }
        for name, override in variants.items():
            with self.subTest(variant=name):
                base = {c: ("pass", "ok") for c in BACKEND_CHECKS}
                for k, v in override.items():
                    if v is None:
                        base.pop(k)
                    else:
                        base[k] = v
                with mock.patch.object(self.mock, "containment_checks", return_value=base):
                    pf = self.preflight("mock")
                self.assertEqual(pf["result"], "blocked", pf)
                bad = [c for c in pf["checks"] if c["status"] != "pass"]
                self.assertEqual(len(bad), 1, bad)
                self.assertTrue(all(c["critical"] for c in pf["checks"]))
        for name, ret in (("list", [("pass", "x")]), ("none", None), ("string", "all pass")):
            with self.subTest(variant=name), mock.patch.object(self.mock, "containment_checks", return_value=ret):
                pf = self.preflight("mock")
                self.assertEqual(pf["result"], "blocked")
                self.assertEqual(len([c for c in pf["checks"] if c["status"] == "unknown"]), len(BACKEND_CHECKS))
        with mock.patch.object(self.mock, "containment_checks", side_effect=RuntimeError("down")):
            pf = self.preflight("mock")
        self.assertEqual(pf["result"], "blocked")
        self.assertEqual({c["id"]: c["status"] for c in pf["checks"]}["backend_health"], "fail")

    def test_ok_backend_cannot_self_report_service_owned_checks(self):
        with open(self.sample, "ab") as fh:
            fh.write(b" changed")
        forged = {c: ("pass", "ok") for c in BACKEND_CHECKS} | {"artifact_identity": ("pass", "forged"),
                                                                 "containment_verification": ("pass", "forged")}
        with mock.patch.object(self.mock, "containment_checks", return_value=forged):
            pf = self.preflight("mock")
        st = {c["id"]: c for c in pf["checks"]}
        self.assertEqual(st["artifact_identity"]["status"], "fail")
        self.assertNotIn("forged", st["artifact_identity"]["detail"])
        self.assertEqual(pf["result"], "blocked")

    def test_ok_gate_closed_start_is_503_before_any_backend_call(self):
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": self.preflight("mock")["id"], "duration_s": 60,
                                                       "network": "off"}), 201)
        self.assertEqual(s["state"], "awaiting_approval")
        apv = self.approve_start(s["id"])
        calls_before = list(self.mock.calls)
        with mock.patch.object(safety, "CONTAINMENT_VERIFIED", False), FullGuard(allowed_dirs=[self.tmp]) as guard:
            e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 503, "feature_unavailable")
            guard.assert_untouched(self)
        self.assertEqual(e["details"]["feature"], "sandbox.execution")
        self.assertEqual(self.mock.calls, calls_before)
        self.assertEqual(self.c.get(f"/approvals/{apv}").json()["status"], "active", "approval not consumed by a refused start")
        self.env.ctx.policy.set_enabled("sandbox.start", False)
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": apv}), 503, "feature_unavailable")
        self.assertEqual(self.mock.calls, calls_before)
        self.assertEqual(self.state(s["id"]), "awaiting_approval")

    def test_ok_no_host_execution_fallback_in_source(self):
        forbidden = re.compile(r"\bsubprocess\b|\bPopen\b|startfile|CreateProcess|ShellExecute|\bos\.system\b|\bos\.spawn|"
                               r"\bos\.exec|WinExec|ctypes|webbrowser|multiprocessing|fallback|run_on_host|host_exec")
        hits = [f"{p.name}:{m.group(0)}" for p in PKG_DIR.glob("*.py") for m in forbidden.finditer(p.read_text(encoding="utf-8"))]
        self.assertEqual(hits, [])
        svc_src = (PKG_DIR / "service.py").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"\bb\.start\(", svc_src)), 1, "exactly one backend start call site")
        importers = [str(p.relative_to(SENTINEL_DIR)) for p in SENTINEL_DIR.rglob("*.py")
                     if PKG_DIR not in p.parents and re.search(r"sentinel\.sandbox|from \.\.sandbox", p.read_text(encoding="utf-8"))]
        self.assertEqual([i for i in importers if not i.endswith("app.py")], [], "other packages importing the sandbox")


# ==================================================================================================== 3. scoped stop
class ScopedStopQa(SandboxQaBase):
    gate_open = True
    use_mock = True

    def running(self):
        s = self.session("mock")
        return self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"])}))

    def test_ok_stop_non_running_states_is_safe(self):
        waiting = self.session("mock")
        with FullGuard(allowed_dirs=[self.tmp]) as guard:
            got = self.ok(self.c.post(f"/sandbox/sessions/{waiting['id']}/stop", {}))
            guard.assert_untouched(self)
        self.assertEqual(got["state"], "stopped")
        self.assertNotIn("stop", [c[0] for c in self.mock.calls])
        self.err(self.c.post(f"/sandbox/sessions/{waiting['id']}/stop", {}), 409, "conflict")  # already stopped
        self.err(self.c.post("/sandbox/sessions/sbx_" + "0" * 28 + "/stop", {}), 404, "not_found")
        blocked = self.session("mock")
        self.set_state(blocked["id"], "blocked")
        for st in ("blocked", "cleaned", "interrupted", "timed_out", "failed", "cleanup_pending"):
            self.set_state(blocked["id"], st)
            self.err(self.c.post(f"/sandbox/sessions/{blocked['id']}/stop", {}), 409, "conflict")
        self.assertNotIn("stop", [c[0] for c in self.mock.calls])

    def test_ok_stop_targets_cannot_be_redirected(self):
        a, b = self.running(), self.running()
        for body in ({"session_id": b["id"]}, {"sandbox_ref": {"instance": f"mock-{b['id']}"}}, {"pid": 4}, {"all": True}):
            self.err(self.c.post(f"/sandbox/sessions/{a['id']}/stop", body), 422, "validation_failed")
        self.err(self.c.post("/sandbox/sessions/*/stop", {}), 404, "not_found")
        self.assertEqual([c for c in self.mock.calls if c[0] == "stop"], [])
        self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/stop", {}))
        self.assertEqual([c for c in self.mock.calls if c[0] == "stop"], [("stop", f"mock-{a['id']}")])
        self.assertEqual((self.state(b["id"]), self.mock.instances[f"mock-{b['id']}"]), ("running", "running"))

    def test_ok_production_stop_of_blocked_session_touches_nothing(self):
        self.svc.backends = {b.id: b for b in production_backends(installed_probe())}
        s = self.session("sandboxie_plus")
        with FullGuard(allowed_dirs=[self.tmp]) as guard:
            self.err(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}), 409, "conflict")
            guard.assert_untouched(self)


# ==================================================================================================== 4. restart
class RestartQa(SandboxQaBase):
    gate_open = True
    use_mock = True

    def test_ok_starting_running_stopping_become_interrupted_and_never_resume(self):
        def running():
            s = self.session("mock", duration=30)
            return self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"], 30)}))["id"]

        run_id, starting_id, stopping_id = running(), running(), running()
        self.set_state(starting_id, "starting")  # simulated crash between approval consume and backend start
        self.mock.fail_stop = True
        self.err(self.c.post(f"/sandbox/sessions/{stopping_id}/stop", {}), 502, "upstream_error")
        self.assertEqual(self.state(stopping_id), "stopping")
        waiting = self.session("mock")["id"]
        self.boot()
        with FullGuard(allowed_dirs=[self.tmp]) as guard:
            for sid in (run_id, starting_id, stopping_id):
                got = self.ok(self.c.get(f"/sandbox/sessions/{sid}"))
                self.assertEqual(got["state"], "interrupted", sid)
                self.assertTrue(got["requires_reconciliation"])
            self.assertEqual(self.state(waiting), "awaiting_approval")
            self.clock.advance(3600)  # deadlines long passed: no timeout stop of interrupted sessions
            self.ok(self.c.get("/sandbox/sessions"))
            for sid in (run_id, starting_id, stopping_id):
                self.ok(self.c.get(f"/sandbox/sessions/{sid}/events"))
                self.ok(self.c.get(f"/sandbox/sessions/{sid}/report"))
                e = self.err(self.c.post(f"/sandbox/sessions/{sid}/start", {"approval_id": "apv_x"}), 409, "conflict")
                self.assertIn(e["details"]["reason"], ("unreconciled_sessions", "invalid_state"))
            guard.assert_untouched(self)
        self.assertEqual(self.mock.calls, [], "nothing resumed, stopped or collected after restart")
        self.assertIsNone(self.svc._wd, "watchdog not restarted for interrupted sessions")
        st = self.ok(self.c.get("/sandbox/status"))
        self.assertEqual(sorted(st["sessions"]["unreconciled"]), sorted([run_id, starting_id, stopping_id]))
        self.assertEqual(st["sessions"]["active"], 0)


# ==================================================================================================== 5. containment
class ContainmentCannotBeFlippedQa(SandboxQaBase):
    def assert_unverified(self):
        st = self.ok(self.c.get("/sandbox/status"))
        self.assertFalse(st["containment_verified"])
        self.assertFalse(st["execution"]["available"])
        items = self.ok(self.c.get("/sandbox/backends"))["items"]
        self.assertTrue(all(i["status"] != "verified" and i["execution_enabled"] is False for i in items), items)
        feats = self.ok(self.c.get("/features"))
        self.assertFalse(feats["features"]["sandbox.execution"]["available"])
        start = next(a for a in feats["actions"] if a["name"] == "sandbox.start")
        self.assertFalse(start["enabled"])

    def test_ok_settings_cannot_verify(self):
        items = self.ok(self.c.get("/settings"))["items"]
        for key in ("sandbox.containment_verified", "sandbox.execution_enabled", "sandbox.start", "CONTAINMENT_VERIFIED",
                    "policy.sandbox.start", "actions.sandbox.start.enabled"):
            self.assertEqual(self.c.post("/settings", {"key": key, "value": True}).status, 404, key)
        for it in items:  # every registered key with hostile values; whatever is accepted must not open the gate
            for value in (True, "verified", 1, {"sandbox.start": True}):
                self.c.post("/settings", {"key": it["key"], "value": value})
        self.assert_unverified()

    def test_ok_no_sandbox_config_route_and_no_route_enables_policy(self):
        routes = [str(getattr(r, "path", r)) for r in self.env.app.router._routes]
        sandbox_routes = [r for r in routes if "sandbox" in r]
        self.assertTrue(sandbox_routes)
        self.assertEqual([r for r in sandbox_routes if re.search(r"verif|enable|config|setting|policy", r)], [])
        callers = [str(p.relative_to(SENTINEL_DIR)) for p in SENTINEL_DIR.rglob("*.py")
                   if re.search(r"set_enabled\(\s*['\"]sandbox", p.read_text(encoding="utf-8"))]
        self.assertEqual(callers, [], "code enabling sandbox.start")
        for path in ("/actions/sandbox.start", "/policy", "/features"):
            for body in ({"name": "sandbox.start", "enabled": True}, {"enabled": True}):
                self.assertNotEqual(self.c.post(path, body).status, 200, path)
        self.assert_unverified()

    def test_ok_environment_variables_cannot_verify(self):
        env_users = sorted(p.name for p in PKG_DIR.glob("*.py")
                           if re.search(r"os\.environ|getenv|os\.getenv", p.read_text(encoding="utf-8")))
        self.assertEqual(env_users, ["probe.py"])
        backend_env = set(re.findall(r"\.env\(\s*['\"]([^'\"]+)['\"]", (PKG_DIR / "backends.py").read_text(encoding="utf-8")))
        backend_env |= {"ProgramW6432", "ProgramFiles"} if 'for env in ("ProgramW6432", "ProgramFiles")' in \
            (PKG_DIR / "backends.py").read_text(encoding="utf-8") else set()
        self.assertTrue(backend_env <= {"SystemRoot", "windir", "ProgramW6432", "ProgramFiles"}, backend_env)
        hostile = {k: "1" for k in ("SENTINEL_SANDBOX_CONTAINMENT_VERIFIED", "SANDBOX_CONTAINMENT_VERIFIED",
                                    "SENTINEL_SANDBOX_EXECUTION", "CONTAINMENT_VERIFIED", "SENTINEL_SANDBOX_START")}
        with mock.patch.dict(os.environ, hostile):
            with AppEnv(packages=[sandbox]) as env:
                st = env.client.get("/sandbox/status").json()
                self.assertFalse(st["containment_verified"])
                self.assertFalse(st["execution"]["available"])
                self.assertTrue(all(not b.containment_verified and not b.supports_execution
                                    for b in env.ctx.services["sandbox"].backends.values()))

    def test_ok_db_tampering_cannot_verify_or_start(self):
        pf = self.preflight("windows_sandbox")
        self.env.ctx.db.execute("UPDATE sandbox_preflights SET result = 'ready', blockers = '[]' WHERE id = ?", (pf["id"],))
        s = self.ok(self.c.post("/sandbox/sessions", {"preflight_id": pf["id"], "duration_s": 60, "network": "off"}), 201)
        self.assertEqual(s["state"], "blocked", "a tampered 'ready' preflight is re-evaluated at session create")
        self.set_state(s["id"], "awaiting_approval")
        self.err(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": "apv_x"}), 503, "feature_unavailable")
        r = self.c.post("/approvals", {"action": "sandbox.start", "target": {"session_id": s["id"]},
                                        "params": {"duration_s": 60, "timeout_behavior": "stop_session"}, "confirm": True})
        self.err(r, 503, "feature_unavailable")
        self.assertFalse(self.ok(self.c.get(f"/sandbox/sessions/{s['id']}"))["execution_enabled"])
        self.assert_unverified()

    def test_ok_what_it_takes_code_constant_class_attrs_and_policy(self):
        """Documents the only path to execution_enabled=true: code constant + backend class attrs + policy enable
        (no route calls ActionPolicy.set_enabled). Observed: sandbox.start is disabled but not ``locked``."""
        spec = self.env.ctx.policy.get("sandbox.start")
        self.assertFalse(spec.enabled)
        self.assertFalse(spec.locked)  # observation: locking is incompatible with register_binder in foundation
        mb = MockBackend()
        self.svc.backends = {"mock": mb}
        item = self.ok(self.c.get("/sandbox/backends"))["items"][0]
        self.assertEqual((item["status"], item["execution_enabled"]), ("detected_unverified", False))
        with mock.patch.object(safety, "CONTAINMENT_VERIFIED", True):
            item = self.ok(self.c.get("/sandbox/backends"))["items"][0]
            self.assertEqual((item["status"], item["execution_enabled"]), ("verified", False))
            self.env.ctx.policy.set_enabled("sandbox.start", True, "qa")
            item = self.ok(self.c.get("/sandbox/backends"))["items"][0]
            self.assertEqual((item["status"], item["execution_enabled"]), ("verified", True))
            self.env.ctx.policy.set_enabled("sandbox.start", False)


# ==================================================================================================== 6. cleanup approvals
class CleanupApprovalQa(SandboxQaBase):
    def test_ok_production_cleanup_requires_bound_single_use_approval(self):
        a = self.session("sandboxie_plus")
        b = self.session("windows_sandbox")
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {}), 403, "approval_required")
        e = self.err(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {"approval_id": "apv_forged"}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "not_found")
        r = self.c.post("/approvals", {"action": "sandbox.cleanup", "target": {"session_id": a["id"]},
                                        "params": {"preserve_events": True}})
        self.assertNotEqual(r.status, 201, "approval without confirm")
        apv_a = self.approve_cleanup(a["id"])
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/cleanup", {"approval_id": apv_a}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "changed")
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {"approval_id": apv_a, "preserve_events": False}),
                 403, "approval_invalid")
        self.assertEqual(self.ok(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {"approval_id": apv_a}))["state"], "cleaned")
        self.err(self.c.post(f"/sandbox/sessions/{a['id']}/cleanup", {"approval_id": apv_a}), 409, "conflict")
        e = self.err(self.c.post(f"/sandbox/sessions/{b['id']}/cleanup", {"approval_id": apv_a}), 403, "approval_invalid")
        self.assertIn(e["details"]["reason"], ("consumed", "changed"))
        self.assertEqual(self.state(b["id"]), "blocked")

    def test_ok_cleanup_approval_expires(self):
        s = self.session("sandboxie_plus")
        apv = self.approve_cleanup(s["id"])
        self.clock.advance(301)
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": apv}), 403, "approval_invalid")
        self.assertEqual(e["details"]["reason"], "expired")
        self.assertEqual(self.state(s["id"]), "blocked")


class CleanupReplayMockQa(SandboxQaBase):
    gate_open = True
    use_mock = True

    def test_ok_failed_cleanup_consumes_approval_retry_needs_new_one(self):
        s = self.session("mock")
        s = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/start", {"approval_id": self.approve_start(s["id"])}))
        self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/stop", {}))
        apv = self.approve_cleanup(s["id"])
        with mock.patch.object(self.mock, "cleanup", side_effect=RuntimeError("locked")):
            self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": apv}), 502, "upstream_error")
        self.assertEqual(self.state(s["id"]), "failed")
        e = self.err(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": apv}), 403, "approval_invalid")
        self.assertIn(e["details"]["reason"], ("consumed", "changed"))
        got = self.ok(self.c.post(f"/sandbox/sessions/{s['id']}/cleanup", {"approval_id": self.approve_cleanup(s["id"])}))
        self.assertEqual(got["state"], "cleaned")
        cleanup_calls = [c for c in self.mock.calls if c[0] == "cleanup"]
        self.assertEqual(cleanup_calls, [("cleanup", f"mock-{s['id']}")])


if __name__ == "__main__":
    unittest.main()
