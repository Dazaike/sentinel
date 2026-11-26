"""TEST-ONLY sandbox backend. It exists solely under tests/ to drive the full session lifecycle.

It never executes anything: ``start`` reads the verified artifact bytes (to prove staging uses the verified identity)
and flips an in-memory flag. Telemetry is synthetic and benign (TEST-NET addresses, fixture paths).
"""
import hashlib

from sentinel.sandbox.backends import BACKEND_CHECKS, SandboxBackend, check
from sentinel.sandbox.telemetry import CATEGORIES


class MockBackend(SandboxBackend):
    id = "mock"
    name = "Mock sandbox (tests only)"
    isolation_model = "test_double"
    production = False
    supports_execution = True
    collector_name = "mock-collector"
    collector_version = "1"

    def __init__(self):
        self.instances = {}
        self.calls = []
        self.config = {"box": "mock-box", "network": "off"}
        self.overrides = {}
        self.feeds = {}
        self.lost = {}
        self.healthy = True
        self.steps = []
        self.fail_start = self.fail_stop = self.raise_on_checks = False
        self.cov = {c: "observed" for c in CATEGORIES}
        self.cov["module"] = "partial"

    def inspect(self):
        return {"installed": True, "version": "0.0-test", "checks": [check("installed", "pass", "test double")],
                "limitations": ["test double; never executes anything"], "details": {}}

    def readiness(self):
        return list(self.steps)

    def config_snapshot(self):
        return dict(self.config)

    def containment_checks(self, artifact):
        if self.raise_on_checks:
            raise RuntimeError("backend down")
        r = {c: ("pass", "mock check passed") for c in BACKEND_CHECKS}
        r.update(self.overrides)
        return r

    def coverage(self):
        return dict(self.cov)

    def prepare(self, session):
        name = f"mock-{session['session_id']}"
        self.instances[name] = "prepared"
        self.calls.append(("prepare", name))
        return {"instance": name}

    def start(self, sandbox_ref, artifact, session, read_verified):
        data = read_verified(1 << 20)  # staging uses verified bytes only; nothing is executed
        assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
        name = sandbox_ref["instance"]
        self.calls.append(("start", name))
        if self.fail_start:
            raise RuntimeError("mock start failure")
        self.instances[name] = "running"
        return {"instance": name}

    def status(self, sandbox_ref):
        return self.instances.get(sandbox_ref["instance"], "absent")

    def collect(self, sandbox_ref, cursor):
        name = sandbox_ref["instance"]
        feed = self.feeds.get(name, [])
        cur = cursor or 0
        return {"events": feed[cur:], "cursor": len(feed), "healthy": self.healthy,
                "reason": None if self.healthy else "mock collector disconnected", "lost": self.lost.pop(name, [])}

    def stop(self, sandbox_ref):
        name = sandbox_ref["instance"]
        self.calls.append(("stop", name))
        if self.fail_stop:
            raise RuntimeError("mock stop failure")
        if self.instances.get(name) == "running":
            self.instances[name] = "stopped"
        return {"instance": name}

    def cleanup(self, sandbox_ref, preserve_events):
        name = sandbox_ref["instance"]
        self.calls.append(("cleanup", name))
        self.instances[name] = "removed"
        return {"removed": [name]}

    def push(self, session_id, events):
        self.feeds.setdefault(f"mock-{session_id}", []).extend(events)


def benign_events(start_seq=1, at="2026-01-01T00:00:01.000Z"):
    """Synthetic benign telemetry covering every category and status."""
    proc = {"pid": 1200, "parent_pid": 1100, "image": "C:\\Sandbox\\fixture\\sample.exe", "created_at": at}
    evs = [
        {"kind": "process.start", "status": "successful", "process": proc,
         "target": {"image": "C:\\Sandbox\\fixture\\sample.exe", "command_line": "sample.exe --fixture"}},
        {"kind": "file.write", "status": "successful", "process": proc,
         "target": {"path": "C:\\Users\\sandbox\\AppData\\Local\\Temp\\fixture.txt"}},
        {"kind": "registry.set", "status": "successful", "process": proc,
         "target": {"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value_name": "fixture"}},
        {"kind": "network.attempt", "status": "blocked", "process": proc,
         "target": {"protocol": "tcp", "remote_host": "203.0.113.10", "remote_port": 443}},
        {"kind": "module.load", "status": "inferred", "process": proc, "target": {"path": "C:\\Windows\\System32\\kernel32.dll"}},
        {"kind": "enforcement", "status": "blocked", "process": proc,
         "target": {"action": "network_connect", "policy": "network_off", "outcome": "denied"}},
        {"kind": "file.delete", "status": "missing", "process": proc, "target": {}, "detail": "details not captured"},
    ]
    for i, e in enumerate(evs):
        e["seq"] = start_seq + i
        e["at"] = at
    return evs
