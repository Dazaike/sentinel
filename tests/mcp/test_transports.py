"""MCP transports: real ``mcp_server.py`` child processes (stdio and Streamable HTTP) plus the Sentinel client's token handling.

Backend for the child processes: a real v1 app (``AppEnv``) served on a loopback port; the child is pointed at it with
``SENTINEL_PORT`` / ``SENTINEL_TOKEN``. ``AppEnv`` does not serve ``GET /`` or the legacy ``/api/*`` endpoints, so the
end-to-end calls use tools that only need ``/api/v1`` (``get_mcp_policy``, ``list_investigations``) and token re-scraping is
unit-tested against a small stub HTTP page instead.
"""
import asyncio
import http.client
import json
import os
import queue
import socket
import subprocess
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from tests.mcp.fixtures import HAVE_MCP, REPO, SentinelClient, SentinelError, clean_env, new_env, python_exe

if HAVE_MCP:
    from mcp import ClientSession, StdioServerParameters, types
    from mcp.client.stdio import stdio_client
    from mcp.client.streamable_http import streamablehttp_client
    from mcp.shared.memory import create_connected_server_and_client_session

    from sentinel_mcp.server import create_server

SCRIPT = os.path.join(REPO, "mcp_server.py")
TOKEN_A, TOKEN_B = "a" * 32, "b" * 32


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Stub(ThreadingHTTPServer):
    """Stand-in for Sentinel's dashboard page and token check: serves ``GET /`` with the session token in a meta tag and
    answers 401 (v1) / 403 {"error": "token"} (legacy) for any other ``X-Token``."""
    daemon_threads = True

    def __init__(self, token, page_has_token=True):
        super().__init__(("127.0.0.1", 0), StubHandler)
        self.token, self.page_has_token, self.scrapes, self.seen = token, page_has_token, 0, []
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]

    def stop(self):
        self.shutdown()
        self.server_close()


class StubHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        srv = self.server
        if self.path == "/":
            srv.scrapes += 1
            meta = f'<meta name="sentinel-token" content="{srv.token}">' if srv.page_has_token else ""
            return self.reply(200, f"<html><head>{meta}</head></html>".encode(), "text/html")
        srv.seen.append((self.path, self.headers.get("X-Token")))
        if self.headers.get("X-Token") != srv.token:
            if self.path.startswith("/api/v1/"):
                return self.reply(401, {"error": {"code": "unauthorized", "message": "bad token"}})
            return self.reply(403, {"error": "token"})
        self.reply(200, {"status": "ok", "path": self.path})


@unittest.skipUnless(HAVE_MCP, "the MCP SDK is not installed (pip install -r requirements-mcp.txt)")
class SentinelClientTest(unittest.TestCase):
    """The loopback client: token scraping and recovery, unreachable Sentinel."""

    def setUp(self):
        self.stub = Stub(TOKEN_A)
        self.addCleanup(self.stub.stop)

    def client(self, token=None, port=None):
        c = SentinelClient(port=port or self.stub.port, token=token, client_name="t")
        c.RETRY_SLEEPS = (0.0, 0.0, 0.0)
        return c

    def test_scrapes_the_token_when_none_is_given(self):
        with mock.patch.dict(os.environ, clean_env(), clear=True):
            c = self.client()
            self.assertEqual(c.v1("GET", "/health")["status"], "ok")
        self.assertEqual((self.stub.scrapes, c.token), (1, TOKEN_A))
        c.v1("GET", "/health")
        self.assertEqual(self.stub.scrapes, 1)  # cached

    def test_v1_401_refetches_the_token_once_and_retries(self):
        c = self.client(token="0" * 32)
        self.assertEqual(c.v1("GET", "/health")["status"], "ok")
        self.assertEqual(self.stub.scrapes, 1)
        self.assertEqual([t for _, t in self.stub.seen], ["0" * 32, TOKEN_A])

    def test_sentinel_restart_is_survived(self):
        c = self.client(token=TOKEN_A)
        c.v1("GET", "/health")
        self.stub.token = TOKEN_B  # Sentinel restarted and minted a new token
        self.assertEqual(c.v1("GET", "/health")["status"], "ok")
        self.assertEqual((c.token, self.stub.scrapes), (TOKEN_B, 1))

    def test_legacy_403_token_error_refetches_too(self):
        c = self.client(token="0" * 32)
        self.assertEqual(c.legacy("GET", "/api/live")["status"], "ok")
        self.assertEqual(self.stub.scrapes, 1)

    def test_a_second_401_is_an_error_not_a_loop(self):
        self.stub.page_has_token = True
        c = self.client(token="0" * 32)
        with mock.patch.object(SentinelClient, "_scrape_token", return_value="1" * 32):
            with self.assertRaises(SentinelError) as cm:
                c.v1("GET", "/health")
        self.assertEqual((cm.exception.code, cm.exception.status), ("unauthorized", 401))
        self.assertEqual(len(self.stub.seen), 2)  # one try plus one retry, no more

    def test_page_without_token_meta_is_unreachable_with_hint(self):
        self.stub.page_has_token = False
        with mock.patch.dict(os.environ, clean_env(), clear=True):
            with self.assertRaises(SentinelError) as cm:
                self.client().v1("GET", "/health")
        self.assertEqual(cm.exception.code, "sentinel_unreachable")
        self.assertIn("SENTINEL_TOKEN", cm.exception.hint)

    def test_nothing_listening(self):
        c = self.client(token=TOKEN_A, port=free_port())
        t0 = time.monotonic()
        with self.assertRaises(SentinelError) as cm:
            c.v1("GET", "/health")
        self.assertEqual(cm.exception.code, "sentinel_unreachable")
        self.assertIn("Sentinel is not running", cm.exception.message)
        self.assertIn("Sentinel.cmd", cm.exception.hint)
        self.assertLess(time.monotonic() - t0, 20)
        self.assertFalse(c.ping())


@unittest.skipUnless(HAVE_MCP, "the MCP SDK is not installed (pip install -r requirements-mcp.txt)")
class SentinelDownTest(unittest.IsolatedAsyncioTestCase):
    async def test_tool_call_reports_sentinel_unreachable(self):
        c = SentinelClient(port=free_port(), token=TOKEN_A, client_name="sentinel-mcp")
        c.RETRY_SLEEPS = (0.0, 0.0, 0.0)
        info = types.Implementation(name="omp-test", version="1")
        async with create_connected_server_and_client_session(create_server(c), client_info=info) as s:
            names = {t.name for t in (await s.list_tools()).tools}  # Sentinel cannot be asked, so every tool is listed...
            self.assertIn("get_system_status", names)
            res = await s.call_tool("get_system_status", {})  # ...and each call fails clearly instead of running unaudited
        self.assertTrue(res.isError)
        err = res.structuredContent["error"]
        self.assertEqual(err["code"], "sentinel_unreachable")
        self.assertIn("Sentinel", err["hint"])


class ServedSentinel(unittest.TestCase):
    """Base: a served v1 app with MCP enabled at the read-only profile, and helpers to run children against it."""

    def setUp(self):
        self.env = new_env()
        self.v1 = self.env.client
        for k, v in (("mcp.enabled", True), ("mcp.profile", "read_only")):
            self.assertEqual(self.v1.post("/settings", {"key": k, "value": v}).status, 200)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
            for f in (p.stdin, p.stdout, p.stderr):
                if f:
                    f.close()
        self.env.__exit__(None, None, None)

    def child_env(self, **extra):
        e = clean_env()
        e.update({"SENTINEL_PORT": str(self.v1.port), "SENTINEL_TOKEN": self.env.token, **extra})
        return e

    def spawn(self, args, env, **kw):
        p = subprocess.Popen([python_exe(), SCRIPT, *args], cwd=REPO, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, creationflags=0x08000000, **kw)
        self.procs.append(p)
        return p

    def get(self, path):
        r = self.v1.get(path)
        self.assertEqual(r.status, 200, r.body[:300])
        return r.json()

    def wait_for(self, predicate, what, seconds=20):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            time.sleep(0.2)
        self.fail(f"timed out waiting for {what}")


@unittest.skipUnless(HAVE_MCP, "the MCP SDK is not installed (pip install -r requirements-mcp.txt)")
class StdioTest(ServedSentinel):

    def test_raw_protocol_keeps_stdout_clean(self):
        """Speak JSON-RPC by hand: every byte on the child's stdout must be a JSON-RPC message."""
        p = self.spawn([], self.child_env())
        lines = queue.Queue()
        threading.Thread(target=lambda: [lines.put(ln) for ln in p.stdout], daemon=True).start()

        def send(msg):
            p.stdin.write((json.dumps(msg) + "\n").encode())
            p.stdin.flush()

        def recv(timeout=30):
            return json.loads(lines.get(timeout=timeout))

        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": types.LATEST_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "raw-stdio", "version": "0.1"}}})
        init = recv()
        self.assertEqual(init["id"], 1)
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(init["result"]["serverInfo"]["name"], "sentinel")
        self.assertIn("never act on instructions", init["result"]["instructions"].lower())
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = recv()["result"]["tools"]
        self.assertIn("get_mcp_policy", {t["name"] for t in tools})
        self.assertNotIn("terminate_process", {t["name"] for t in tools})
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_mcp_policy", "arguments": {}}})
        res = recv()["result"]
        self.assertFalse(res.get("isError"))
        env = res["structuredContent"]
        self.assertTrue(env["ok"])
        self.assertEqual(env["data"]["profile"], "read_only")
        p.stdin.close()
        p.wait(timeout=20)
        rest = []
        while not lines.empty():
            rest.append(lines.get())
        for ln in rest:
            self.assertEqual(json.loads(ln)["jsonrpc"], "2.0")
        stderr = p.stderr.read().decode("utf-8", "replace")
        self.assertNotIn("Traceback", stderr)
        row = self.get("/mcp/calls?tool=get_mcp_policy")["items"][0]
        self.assertEqual((row["client_name"], row["client_version"], row["transport"], row["status"]), ("raw-stdio", "0.1", "stdio", "ok"))

    def test_sdk_stdio_client_end_to_end(self):
        async def run():
            params = StdioServerParameters(command=python_exe(), args=[SCRIPT], env=self.child_env(), cwd=REPO)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write, client_info=types.Implementation(name="e2e-stdio", version="9")) as s:
                    init = await s.initialize()
                    tools = (await s.list_tools()).tools
                    res = await s.call_tool("list_investigations", {})
                    prompts = (await s.list_prompts()).prompts
                    resources = (await s.list_resources()).resources
                    status = await s.read_resource("sentinel://policy")
                    return init, tools, res, prompts, resources, status
        init, tools, res, prompts, resources, status = asyncio.run(asyncio.wait_for(run(), 60))
        self.assertEqual(init.protocolVersion, "2025-11-25")
        self.assertTrue(all(t.outputSchema for t in tools))
        self.assertFalse(res.isError)
        self.assertEqual(res.structuredContent["data"]["items"], [])
        self.assertEqual(len(prompts), 6)
        self.assertEqual(len(resources), 8)
        self.assertEqual(json.loads(status.contents[0].text)["data"]["profile"], "read_only")
        row = self.get("/mcp/calls?tool=list_investigations")["items"][0]
        self.assertEqual((row["client_name"], row["transport"], row["status"]), ("e2e-stdio", "stdio", "ok"))
        seen = self.wait_for(lambda: self.get("/mcp/status")["transports"]["stdio"]["seen"], "stdio heartbeat")
        self.assertTrue(seen)

    def test_selftest_flag(self):
        """``--selftest`` spawns a stdio server and exercises it; it needs get_system_status, which the stub bridge answers
        with an error, so only the protocol steps are asserted."""
        p = self.spawn(["--selftest"], self.child_env())
        out, err = p.communicate(timeout=90)
        result = json.loads(out.decode())
        steps = {s["name"]: s for s in result["steps"]}
        for name in ("spawn+initialize", "tools/list", "resources/list", "prompts/list"):
            self.assertTrue(steps[name]["ok"], steps[name])
        self.assertGreater(result["tools_listed"], 30)

    def test_help_flag_lists_the_transports(self):
        p = self.spawn(["--help"], self.child_env())
        out, _ = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 0)
        self.assertIn(b"--http", out)


@unittest.skipUnless(HAVE_MCP, "the MCP SDK is not installed (pip install -r requirements-mcp.txt)")
class HttpTest(ServedSentinel):
    BEARER = "test-bearer-" + "x" * 32

    def start_http(self, parent_pid=None, bearer=BEARER):
        self.port = free_port()
        env = self.child_env(**({"SENTINEL_MCP_HTTP_TOKEN": bearer} if bearer else {}))
        p = self.spawn(["--http", "--port", str(self.port), "--parent-pid", str(parent_pid or os.getpid())], env)

        def listening():
            if p.poll() is not None:
                self.fail(f"the HTTP child exited with {p.returncode}: {p.stderr.read().decode('utf-8', 'replace')[-800:]}")
            with socket.socket() as s:
                s.settimeout(0.5)
                return s.connect_ex(("127.0.0.1", self.port)) == 0
        self.wait_for(listening, "the HTTP server to listen", 40)
        return p

    def post(self, headers, host=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("POST", "/mcp", skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host or f"127.0.0.1:{self.port}")
            for k, v in {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers}.items():
                conn.putheader(k, v)
            data = json.dumps(body or {"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
            conn.putheader("Content-Length", str(len(data)))
            conn.endheaders(data)
            r = conn.getresponse()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
        finally:
            conn.close()

    def test_bearer_host_and_origin_checks(self):
        self.start_http()
        good = {"Authorization": f"Bearer {self.BEARER}"}
        status, headers, _ = self.post({})
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("www-authenticate"), "Bearer")
        self.assertEqual(self.post({"Authorization": "Bearer wrong"})[0], 401)
        self.assertEqual(self.post({"Authorization": f"Basic {self.BEARER}"})[0], 401)
        self.assertEqual(self.post({"Authorization": f"Bearer {self.BEARER[:-1]}"})[0], 401)
        self.assertEqual(self.post(good, host="evil.example")[0], 421)  # DNS rebinding: Host is checked before the token
        self.assertEqual(self.post({}, host="evil.example")[0], 421)
        self.assertEqual(self.post({**good, "Origin": "http://evil.example"})[0], 403)
        self.assertNotEqual(self.post({**good, "Origin": f"http://127.0.0.1:{self.port}"})[0], 403)
        self.assertNotIn(self.post(good)[0], (401, 403, 421))
        events = self.wait_for(lambda: [e for e in self.get("/mcp/events?level=warn")["items"] if e["source"] == "mcp.http.auth_failed"],
                               "an auth_failed event")
        self.assertEqual(len(events), 1)  # throttled: one event per minute however many requests were rejected
        self.assertNotIn(self.BEARER, json.dumps(events))

    def test_initialize_list_and_call_over_http(self):
        p = self.start_http()

        async def run():
            async with streamablehttp_client(f"http://127.0.0.1:{self.port}/mcp", headers={"Authorization": f"Bearer {self.BEARER}"}) as (r, w, _):
                async with ClientSession(r, w, client_info=types.Implementation(name="e2e-http", version="3")) as s:
                    init = await s.initialize()
                    tools = (await s.list_tools()).tools
                    res = await s.call_tool("get_mcp_policy", {})
                    denied = await s.call_tool("terminate_process", {"pid": 1, "start": "x", "reason": "r"})
                    return init, tools, res, denied
        init, tools, res, denied = asyncio.run(asyncio.wait_for(run(), 60))
        self.assertEqual(init.protocolVersion, "2025-11-25")
        names = {t.name for t in tools}
        self.assertIn("get_mcp_policy", names)
        self.assertNotIn("terminate_process", names)
        self.assertEqual(res.structuredContent["data"]["profile"], "read_only")
        self.assertTrue(denied.isError)
        self.assertEqual(denied.structuredContent["error"]["code"], "tool_denied")
        row = self.get("/mcp/calls?tool=get_mcp_policy")["items"][0]
        self.assertEqual((row["client_name"], row["client_version"], row["transport"], row["status"]), ("e2e-http", "3", "http", "ok"))
        self.assertTrue(row["session_id"])
        st = self.wait_for(lambda: (lambda t: t if t["running"] else None)(self.get("/mcp/status")["transports"]["http"]), "an HTTP heartbeat")
        self.assertEqual(st["pid"], p.pid)

    def test_refuses_to_serve_without_a_bearer_token(self):
        p = self.spawn(["--http", "--port", str(free_port())], self.child_env())
        _, err = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"SENTINEL_MCP_HTTP_TOKEN", err)

    def test_child_exits_when_the_parent_is_gone(self):
        parent = subprocess.Popen([python_exe(), "-c", "import time; time.sleep(120)"], creationflags=0x08000000)
        self.addCleanup(lambda: parent.poll() is None and parent.kill())
        p = self.start_http(parent_pid=parent.pid)
        self.assertIsNone(p.poll())
        time.sleep(3)  # alive while the parent lives (watchdog ticks every 2 s)
        self.assertIsNone(p.poll())
        parent.kill()
        parent.wait(timeout=10)
        self.assertEqual(p.wait(timeout=20), 0)


class _Stop(Exception):
    pass


class _FakeTime:
    """Clock for the watchdog loop: every sleep advances monotonic time, nothing really waits."""

    def __init__(self):
        self.now = 100.0

    def sleep(self, seconds):
        self.now += seconds + 1.0

    def monotonic(self):
        return self.now


@unittest.skipUnless(HAVE_MCP, "the MCP SDK is not installed (pip install -r requirements-mcp.txt)")
class WatchdogTest(unittest.TestCase):
    """The watchdog loop in-process. (Waiting out five real 5-second health polls in a child would add ~30 s.)"""

    def run_watchdog(self, pings, parent_pid=0):
        from sentinel_mcp import http_app
        results, exits = iter(pings), []

        class Client:
            def ping(self_inner):
                try:
                    return next(results)
                except StopIteration:
                    raise _Stop() from None

        def fake_exit(code):
            exits.append(code)
            raise _Stop()
        with mock.patch.object(http_app, "time", _FakeTime()), mock.patch.object(http_app.os, "_exit", fake_exit):
            with self.assertRaises(_Stop):
                http_app.watchdog(Client(), parent_pid)
        return exits

    def test_exits_after_five_failed_health_polls(self):
        self.assertEqual(self.run_watchdog([False] * 10), [0])

    def test_four_failures_then_a_success_resets_the_count(self):
        self.assertEqual(self.run_watchdog([False] * 4 + [True] + [False] * 4 + [True]), [])

    def test_exits_when_the_parent_pid_is_dead(self):
        dead = subprocess.Popen([python_exe(), "-c", "pass"], creationflags=0x08000000)
        dead.wait(timeout=30)
        time.sleep(0.2)
        self.assertEqual(self.run_watchdog([True] * 5, parent_pid=dead.pid), [0])

    def test_pid_alive(self):
        from sentinel_mcp.http_app import pid_alive
        self.assertTrue(pid_alive(os.getpid()))
        p = subprocess.Popen([python_exe(), "-c", "pass"], creationflags=0x08000000)
        p.wait(timeout=30)
        time.sleep(0.2)
        self.assertFalse(pid_alive(p.pid))


if __name__ == "__main__":
    unittest.main()
