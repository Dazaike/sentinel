"""Test doubles shared by every package's tests: clock, legacy bridge, outbound resolver/transport."""
import copy
import threading
from datetime import datetime, timedelta, timezone


class ManualClock:
    """Deterministic clock: ``now()`` only moves when ``advance(seconds)`` is called."""

    def __init__(self, start=None):
        self._now = start or datetime(2026, 1, 1, tzinfo=timezone.utc)
        self._lock = threading.Lock()

    def now(self):
        with self._lock:
            return self._now

    def advance(self, seconds):
        with self._lock:
            self._now += timedelta(seconds=seconds)

    def monotonic(self):
        return self.now().timestamp()


def fake_process(pid=4242, **kw):
    p = {"pid": pid, "ppid": 1, "name": "sample.exe", "path": r"C:\Fixtures\sample.exe", "cmd": "sample.exe --flag",
         "start": "2026-01-01T00:00:00.0000000+00:00", "cpu": 0.0, "mem": 1024, "title": "",
         "sig": {"status": "NotSigned", "signer": ""}, "ext": 0, "cpuPct": 0.0,
         "flags": [["low", "Unsigned binary"]], "level": 1}
    p.update(kw)
    return p


def fake_connection(pid=4242, **kw):
    c = {"pid": pid, "proto": "tcp", "la": "10.0.0.2", "lp": 50000, "ra": "203.0.113.10", "rp": 4444, "st": "Established",
         "name": "sample.exe", "host": "", "public": True, "flags": [["low", "Uncommon remote port 4444"]], "level": 1}
    c.update(kw)
    return c


class FakeLegacyBridge:
    """In-memory LegacyBridge. Mutate ``live``, ``modules`` and ``excl`` directly in tests."""

    def __init__(self, *, live=None, modules=None, excl=None, port=8765):
        self.live = live if live is not None else {
            "procs": [fake_process()], "conns": [fake_connection()], "consent": [], "ts": 1767225600.0, "error": None, "defender": {}}
        self.modules = modules if modules is not None else {
            "persistence": {"id": "persistence", "name": "Persistence", "status": "done", "started": "2026-01-01T01:00:00",
                            "finished": "2026-01-01T01:05:00", "ranElevated": False, "error": None, "table": None,
                            "flags": [{"line": 3, "sev": "high", "why": "Non-default Winlogon shell", "section": "WINLOGON",
                                       "text": "Shell=evil.exe"}]},
        }
        self.excl = excl or []
        self.port = port
        self.calls = []

    def live_snapshot(self):
        self.calls.append("live_snapshot")
        return copy.deepcopy(self.live)

    def module_ids(self):
        return list(self.modules)

    def module_detail(self, mid):
        self.calls.append(("module_detail", mid))
        return copy.deepcopy(self.modules.get(mid))

    def module_raw(self, mid):
        """Fixture modules hold raw results; ``module_detail`` above returns them unchanged (no exclusions applied)."""
        self.calls.append(("module_raw", mid))
        return copy.deepcopy(self.modules.get(mid))

    def exclusions(self):
        return copy.deepcopy(self.excl)

    def rules_source(self):
        return {"text_rules": [], "sev": {"high": 3, "med": 2, "low": 1, "info": 0}, "functions": {}}

    def server_info(self):
        return {"port": self.port, "elevated": False, "modules": self.module_ids()}


class FakeResolver:
    """``resolver(host, port)`` returning fixed addresses; a list value per call simulates DNS rebinding."""

    def __init__(self, table=None):
        self.table = dict(table or {})
        self.calls = []

    def __call__(self, host, port):
        self.calls.append((host, port))
        v = self.table.get(host)
        if v is None:
            raise OSError("NXDOMAIN (fake)")
        if v and isinstance(v[0], list):  # sequence of answers, one per call
            return v.pop(0) if len(v) > 1 else v[0]
        return list(v)


class FakeTransport:
    """Records PinnedRequests and returns scripted ``(status, headers, body)`` responses (or raises)."""

    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.sent = []

    def send(self, req):
        self.sent.append(req)
        if not self.responses:
            return 200, {"content-type": "application/json"}, b"{}"
        r = self.responses.pop(0)
        if isinstance(r, BaseException):
            raise r
        return r
