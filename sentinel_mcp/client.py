"""Loopback HTTP client for the running Sentinel server (stdlib only).

``v1`` talks to ``/api/v1`` (typed JSON errors); ``legacy`` talks to the older ``/api/*`` endpoints that only
``server.py`` implements. ``legacy`` is the single seam tests override to feed canned live and module data.
"""
import copy
import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
from urllib.parse import quote, urlencode

TOKEN_RE = re.compile(r'<meta\s+name="sentinel-token"\s+content="([0-9a-f]{32})"')
TERMINAL_JOB_STATES = frozenset({"cancelled", "partial", "completed", "failed", "interrupted", "blocked"})
TRANSIENT = frozenset({"sentinel_unreachable", "sentinel_timeout", "db_busy"})
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def python_exe():
    """The running interpreter with the windowless ``pythonw.exe`` swapped for ``python.exe`` (stdio needs a console)."""
    head, tail = os.path.split(sys.executable)
    return os.path.join(head, "python.exe") if tail.lower() == "pythonw.exe" else sys.executable


class SentinelError(Exception):
    """A failure reported by (or while reaching) Sentinel. ``code`` is the v1 error code when there is one."""

    def __init__(self, code, message, status=None, details=None, hint=None):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status
        self.details = details or {}
        self.hint = hint


class CallCancelled(Exception):
    """Raised inside a worker thread when the MCP request that started it was cancelled."""


class SentinelClient:
    RETRY_SLEEPS = (0.5, 1.0, 2.0)  # connection retries; tests shorten this
    CONNECT_TIMEOUT_S = 1.0  # loopback connects instantly; a refused port takes Windows seconds to report
    KILL_POLL = (5, 1.5)  # (attempts, seconds) re-reading the process list after a kill

    def __init__(self, port=None, token=None, client_name="sentinel-mcp", transport="stdio", autostart=False):
        self.port = int(port or os.environ.get("SENTINEL_PORT") or 8765)
        self.token = token if token is not None else (os.environ.get("SENTINEL_TOKEN") or None)
        self.client_name, self.transport, self.autostart = client_name, transport, autostart
        self._lock = threading.Lock()
        self._autostarted = False
        # per-call state, see for_call()
        self.progress_cb = None
        self.cancel_event = threading.Event()
        self.jobs = []

    def for_call(self, progress_cb=None):
        """A view for one tool call: same endpoint and token, its own progress callback, cancel flag and started-job list."""
        c = copy.copy(self)
        c.progress_cb, c.cancel_event, c.jobs = progress_cb, threading.Event(), []
        return c

    # ------------------------------------------------------------------ transport

    def _unreachable(self):
        return SentinelError("sentinel_unreachable", f"Sentinel is not running on 127.0.0.1:{self.port}",
                             hint="Start it with Sentinel.cmd (or pass --autostart to the MCP server).")

    def _maybe_autostart(self):
        with self._lock:
            if not self.autostart or self._autostarted:
                return
            self._autostarted = True
        exe = sys.executable.replace("python.exe", "pythonw.exe")
        subprocess.Popen([exe, os.path.join(REPO, "server.py")], cwd=REPO, creationflags=0x08000000, close_fds=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                http.client.HTTPConnection("127.0.0.1", self.port, timeout=1).connect()
                return
            except OSError:
                time.sleep(0.5)

    def _http(self, method, path, body=None, headers=None, timeout=15):
        """One HTTP exchange -> (status, bytes). Retries only failures to connect; a request that reached the server is
        never repeated (a POST could run twice)."""
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        hdrs = {"Accept": "application/json", **(headers or {})}
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        attempts = 1 + len(self.RETRY_SLEEPS)
        for attempt in range(attempts):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.CONNECT_TIMEOUT_S)
            try:
                try:
                    conn.connect()
                    conn.sock.settimeout(timeout)
                except OSError:
                    if attempt == 0:
                        self._maybe_autostart()
                    if attempt + 1 < attempts:
                        time.sleep(self.RETRY_SLEEPS[attempt])
                        continue
                    raise self._unreachable() from None
                try:
                    conn.request(method, path, body=data, headers=hdrs)
                    resp = conn.getresponse()
                    return resp.status, resp.read()
                except TimeoutError:
                    raise SentinelError("sentinel_timeout", f"Sentinel did not answer {method} {path.split('?')[0]} in {timeout}s") from None
                except (OSError, http.client.HTTPException):
                    raise self._unreachable() from None
            finally:
                conn.close()
        raise self._unreachable()

    def _scrape_token(self):
        status, data = self._http("GET", "/")
        m = TOKEN_RE.search(data.decode("utf-8", "replace")) if status == 200 else None
        if not m:
            raise SentinelError("sentinel_unreachable", "Could not read Sentinel's session token from its dashboard page",
                                hint="Build the UI (ui/dist) or pass SENTINEL_TOKEN.")
        return m.group(1)

    def _get_token(self, force=False):
        with self._lock:
            if self.token and not force:
                return self.token
        tok = self._scrape_token()
        with self._lock:
            self.token = tok
        return tok

    @staticmethod
    def _auth_failed(kind, status, parsed):
        if kind == "v1":
            return status == 401
        return status == 403 and isinstance(parsed, dict) and parsed.get("error") in ("token", "forbidden")

    def _request(self, kind, method, path, body=None, query=None, timeout=15):
        if query:
            q = {k: ("true" if v is True else "false" if v is False else v) for k, v in query.items() if v is not None and v != ""}
            if q:
                path += ("&" if "?" in path else "?") + urlencode(q)
        for attempt in (0, 1):
            tok = self._get_token(force=attempt == 1)
            status, raw = self._http(method, path, body, {"X-Token": tok}, timeout)
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if attempt == 0 and self._auth_failed(kind, status, parsed):
                continue  # Sentinel restarted and minted a new token: scrape it and retry once
            break
        if status >= 400:
            if kind == "v1" and isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                e = parsed["error"]
                raise SentinelError(e.get("code") or "error", e.get("message") or f"HTTP {status}", status, e.get("details"))
            msg = ""
            if isinstance(parsed, dict):
                msg = str(parsed.get("error") or parsed.get("msg") or "")
            code = {404: "not_found", 409: "conflict"}.get(status, "legacy_error")
            raise SentinelError(code, msg or f"HTTP {status}", status)
        if parsed is None:
            raise SentinelError("bad_response", f"Sentinel returned a non-JSON answer for {method} {path.split('?')[0]}", status)
        return parsed

    def v1(self, method, path, body=None, query=None, timeout=15):
        """Call ``/api/v1<path>``; returns the parsed JSON or raises SentinelError(code, ...)."""
        return self._request("v1", method, "/api/v1" + path, body, query, timeout)

    def legacy(self, method, path, body=None):
        """Call a legacy ``/api/*`` endpoint (path includes ``/api/...`` and any query string)."""
        return self._request("legacy", method, path, body, None, 30)

    def ping(self):
        """One quick liveness probe of ``/api/v1/health`` (no retries): True when Sentinel answers at all."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request("GET", "/api/v1/health", headers={"X-Token": self.token or "-"})
            return conn.getresponse().status < 500
        except (OSError, http.client.HTTPException):
            return False
        finally:
            conn.close()

    # ------------------------------------------------------------------ legacy helpers

    def live(self):
        return self.legacy("GET", "/api/live")

    def modules(self):
        return self.legacy("GET", "/api/modules")

    def module(self, mid):
        return self.legacy("GET", "/api/module/" + quote(mid, safe=""))

    # ------------------------------------------------------------------ progress, jobs, modules

    def report(self, progress, stage=None):
        cb = self.progress_cb
        if cb is not None:
            try:
                cb(progress, stage)
            except Exception:  # noqa: BLE001 - progress is best effort
                pass

    def _sleep(self, seconds):
        """Sleep, waking immediately when the call is cancelled; raises CallCancelled in that case."""
        if self.cancel_event.wait(seconds):
            raise CallCancelled()

    def cancel_started_jobs(self):
        started, self.jobs[:] = list(self.jobs), []
        for jid in started:
            try:
                self.v1("POST", f"/jobs/{jid}/cancel", {})
            except SentinelError:
                pass

    def wait_job(self, job, timeout_s, progress_cb=None):
        """Poll a job until it is terminal. Cancel or timeout cancels the job (best effort) and raises."""
        jid = job["id"] if isinstance(job, dict) else job
        if jid not in self.jobs:
            self.jobs.append(jid)
        cb = progress_cb or self.progress_cb
        deadline = time.monotonic() + timeout_s
        errors = 0
        while True:
            try:
                j = self.v1("GET", f"/jobs/{jid}")
                errors = 0
            except SentinelError as e:
                errors += 1
                if e.code not in TRANSIENT or errors > 3:
                    raise
                self._sleep(1.0)
                continue
            except CallCancelled:
                raise
            if cb is not None:
                try:
                    cb(j.get("progress"), j.get("stage"))
                except Exception:  # noqa: BLE001
                    pass
            if j.get("state") in TERMINAL_JOB_STATES:
                return j
            if time.monotonic() >= deadline:
                self.cancel_started_jobs()
                raise TimeoutError(f"job {jid} did not finish within {timeout_s}s")
            try:
                self._sleep(1.0)
            except CallCancelled:
                self.cancel_started_jobs()
                raise

    def wait_module(self, mid, timeout_s, progress_cb=None):
        """Poll a legacy scan module until it leaves ``running``. A running module cannot be cancelled: on cancel or
        timeout this stops waiting and the module continues in the background."""
        cb = progress_cb or self.progress_cb
        deadline = time.monotonic() + timeout_s
        t0 = time.monotonic()
        errors = 0
        while True:
            try:
                r = self.module(mid)
                errors = 0
            except SentinelError as e:
                errors += 1
                if e.code not in TRANSIENT or errors > 3:
                    raise
                self._sleep(2.0)
                continue
            if cb is not None:
                try:
                    cb(None, f"module {mid} running ({int(time.monotonic() - t0)}s)")
                except Exception:  # noqa: BLE001
                    pass
            if r.get("status") != "running":
                return r
            if time.monotonic() >= deadline:
                raise TimeoutError(f"module {mid} is still running after {timeout_s}s (it continues in the background)")
            self._sleep(2.0)
