"""Runs inside Sentinel (``server.py``): keeps the HTTP MCP child process in line with the MCP settings.

Every 2 s it computes what should be running (``mcp.enabled`` and ``mcp.http_enabled``, SDK installed, credential store
available, port different from Sentinel's) and starts, restarts or stops one ``mcp_server.py --http`` child. Crashes are
retried with backoff 2/4/8/16/32 s; after five consecutive failures it stops until the settings change.
"""
import os
import subprocess
import sys
import threading
import time
from collections import deque

from .client import REPO, python_exe

CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200
BACKOFF_S = (2, 4, 8, 16, 32)
TICK_S = 2
STOP_WAIT_S = 5
STABLE_S = 30  # a child that ran this long counts as healthy and resets the failure count


class Supervisor:
    def __init__(self, app, sentinel_port, sentinel_token, root):
        self.app, self.port, self.token, self.root = app, sentinel_port, sentinel_token, root
        self.proc = None
        self.running_for = None  # (port, token) of the live child
        self.started_at = 0.0
        self.failures = 0
        self.retry_at = 0.0
        self.gave_up_for = None  # desired config for which retries were exhausted
        self.tail = deque(maxlen=50)

    # -- what should run

    def gate(self):
        return self.app.ctx.services.get("mcpgate")

    def desired(self):
        """``(http_port, bearer_token)`` when the HTTP child should run, else None."""
        ctx, gate = self.app.ctx, self.gate()
        if gate is None:
            return None
        s = ctx.settings
        if not (s.get("mcp.enabled") and s.get("mcp.http_enabled")):
            return None
        port = s.get("mcp.http_port")
        if port == self.port or not gate.sdk()["installed"] or not ctx.credentials.available:
            return None
        token = gate.http_token()
        return (port, token) if token else None

    # -- child management

    def event(self, level, message):
        gate = self.gate()
        if gate is not None:
            try:
                gate.event(level, "mcp.supervisor", message)
            except Exception:  # noqa: BLE001 - logging must never break supervision
                pass

    def drain(self, proc):
        for line in iter(proc.stdout.readline, b""):
            self.tail.append(line.decode("utf-8", "replace").rstrip())

    def start(self, want):
        port, bearer = want
        env = {**os.environ, "SENTINEL_PORT": str(self.port), "SENTINEL_TOKEN": self.token, "SENTINEL_MCP_HTTP_TOKEN": bearer}
        self.tail.clear()
        self.proc = subprocess.Popen(
            [python_exe(), os.path.join(self.root or REPO, "mcp_server.py"), "--http", "--port", str(port), "--parent-pid", str(os.getpid())],
            cwd=self.root or REPO, env=env, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        threading.Thread(target=self.drain, args=(self.proc,), daemon=True).start()
        self.running_for, self.started_at = want, time.monotonic()
        self.event("info", f"started the HTTP MCP server on 127.0.0.1:{port} (pid {self.proc.pid})")

    def stop(self, why):
        proc, self.proc, self.running_for = self.proc, None, None
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            proc.kill()
        self.event("info", f"stopped the HTTP MCP server ({why})")

    def tick(self):
        want = self.desired()
        if self.proc is not None and self.proc.poll() is not None:  # child exited by itself
            code, ran = self.proc.returncode, time.monotonic() - self.started_at
            self.proc, self.running_for = None, None
            if ran >= STABLE_S:
                self.failures = 0
            self.failures += 1
            self.event("error", f"the HTTP MCP server exited with code {code} after {int(ran)}s: " + " | ".join(list(self.tail)[-8:]))
            if self.failures > len(BACKOFF_S):
                self.gave_up_for = want
                self.event("error", "giving up restarting the HTTP MCP server until the MCP settings change")
            else:
                self.retry_at = time.monotonic() + BACKOFF_S[self.failures - 1]
        if want is None:
            if self.proc is not None:
                self.stop("not wanted by the settings")
            self.failures, self.gave_up_for = 0, None
            return
        if self.running_for is not None and self.running_for != want:
            self.stop("port or token changed")
            self.failures, self.gave_up_for, self.retry_at = 0, None, 0.0
        if self.gave_up_for is not None and self.gave_up_for != want:
            self.failures, self.gave_up_for, self.retry_at = 0, None, 0.0
        if self.proc is None and self.gave_up_for is None and time.monotonic() >= self.retry_at:
            try:
                self.start(want)
            except OSError as e:
                self.failures += 1
                self.event("error", f"could not start the HTTP MCP server: {e}")
                self.retry_at = time.monotonic() + BACKOFF_S[min(self.failures, len(BACKOFF_S)) - 1]

    def loop(self):
        while True:
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - the supervisor must survive anything
                print(f"MCP supervisor error: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
            time.sleep(TICK_S)


def start_supervisor(app, sentinel_port, sentinel_token, root):
    """Start the supervisor thread (daemon) and return it."""
    sup = Supervisor(app, sentinel_port, sentinel_token, root)
    threading.Thread(target=sup.loop, daemon=True, name="mcp-supervisor").start()
    return sup
