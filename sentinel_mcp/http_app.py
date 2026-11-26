"""Streamable-HTTP transport: loopback only, bearer token, DNS-rebinding checks, and a watchdog so the process never
outlives the Sentinel that started it. The bearer token and Sentinel's session token come from the environment
(``SENTINEL_MCP_HTTP_TOKEN``, ``SENTINEL_TOKEN``), never from argv.
"""
import ctypes
import hmac
import os
import sys
import threading
import time
from ctypes import wintypes

try:
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.responses import PlainTextResponse
except ImportError:
    print("Install the MCP SDK: pip install -r requirements-mcp.txt", file=sys.stderr)
    raise SystemExit(2)

from . import VERSION
from .server import create_server, iso_now

STILL_ACTIVE = 259
ACCESS_DENIED = 5
HEARTBEAT_S = 5
HEALTH_POLL_S = 5
HEALTH_FAILS = 5
AUTH_REPORT_EVERY_S = 60


class Guard:
    """ASGI middleware: Host (421) and Origin (403) first, then the bearer token (401). Constant-time token compare."""

    def __init__(self, app, bearer, hosts, origins, on_auth_failed):
        self.app, self.bearer = app, bearer.encode("utf-8")
        self.hosts, self.origins, self.on_auth_failed = hosts, origins, on_auth_failed

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        if headers.get("host", "").lower() not in self.hosts:
            return await PlainTextResponse("Invalid Host header", status_code=421)(scope, receive, send)
        origin = headers.get("origin")
        if origin is not None and origin.rstrip("/").lower() not in self.origins:
            return await PlainTextResponse("Invalid Origin header", status_code=403)(scope, receive, send)
        auth = headers.get("authorization", "")
        supplied = auth[7:].strip().encode("utf-8", "replace") if auth[:7].lower() == "bearer " else b""
        if not supplied or not hmac.compare_digest(supplied, self.bearer):
            self.on_auth_failed()
            return await PlainTextResponse("Unauthorized", status_code=401, headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
        return await self.app(scope, receive, send)


def auth_reporter(client):
    """Callback that tells Sentinel about rejected requests, at most once a minute."""
    state = {"last": 0.0, "count": 0}
    lock = threading.Lock()

    def report():
        with lock:
            state["count"] += 1
            if time.monotonic() - state["last"] < AUTH_REPORT_EVERY_S:
                return
            n, state["count"], state["last"] = state["count"], 0, time.monotonic()

        def send():
            try:
                client.v1("POST", "/mcp/events", {"level": "warn", "source": "mcp.http.auth_failed",
                                                  "message": f"{n} HTTP request(s) rejected: missing or wrong bearer token"})
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=send, daemon=True).start()
    return report


def build_app(client, bearer, port):
    """The Starlette app serving ``/mcp`` on 127.0.0.1:``port`` behind the guard."""
    hosts = [f"127.0.0.1:{port}", f"localhost:{port}"]
    origins = [f"http://127.0.0.1:{port}", f"http://localhost:{port}"]
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)
    mcp = create_server(client, host="127.0.0.1", port=port, streamable_http_path="/mcp", stateless_http=False, transport_security=security)
    app = mcp.streamable_http_app()
    app.add_middleware(Guard, bearer=bearer, hosts=set(hosts), origins=set(origins), on_auth_failed=auth_reporter(client))
    return app


def pid_alive(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ctypes.get_last_error() == ACCESS_DENIED  # exists, but owned by another account
    try:
        code = wintypes.DWORD()
        return bool(k32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(handle)


def watchdog(client, parent_pid):
    """Exit when the parent Sentinel is gone, or when its health endpoint has failed five polls in a row."""
    fails, last_poll = 0, 0.0
    while True:
        time.sleep(2)
        if parent_pid and not pid_alive(parent_pid):
            os._exit(0)
        if time.monotonic() - last_poll >= HEALTH_POLL_S:
            last_poll = time.monotonic()
            fails = 0 if client.ping() else fails + 1
            if fails >= HEALTH_FAILS:
                os._exit(0)


def heartbeat(client, port, started):
    while True:
        try:
            client.v1("POST", "/mcp/heartbeat", {"transport": "http", "pid": os.getpid(), "port": port, "version": VERSION, "started_at": started})
        except Exception:  # noqa: BLE001 - Sentinel may be restarting; the watchdog decides when to give up
            pass
        time.sleep(HEARTBEAT_S)


def run_http(client, port, parent_pid):
    import uvicorn
    bearer = os.environ.get("SENTINEL_MCP_HTTP_TOKEN")
    if not bearer:
        print("SENTINEL_MCP_HTTP_TOKEN is not set; refusing to serve HTTP without a bearer token", file=sys.stderr)
        raise SystemExit(2)
    app = build_app(client, bearer, port)
    threading.Thread(target=watchdog, args=(client, parent_pid), daemon=True).start()
    threading.Thread(target=heartbeat, args=(client, port, iso_now()), daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
