"""Build a real v1 App on a temp data dir, optionally served by an in-process loopback HTTP server.

    from tests.support import AppEnv
    with AppEnv(packages=[my_pkg]) as env:
        r = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}})
        env.ctx.jobs.register(JobType("test.echo", run=...))   # test-only job types live in tests

``AppEnv`` never touches the real results/ folder, never opens sockets except its own 127.0.0.1 test server,
and closes the app (job workers, DB connections) and deletes the temp dir on exit.
"""
import json
import os
import secrets
import shutil
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinel.app import build_app
from sentinel.foundation.context import AppConfig
from tests.support.fakes import FakeLegacyBridge
from tests.support.http import raw_request


class _Handler(BaseHTTPRequestHandler):
    app = None

    def log_message(self, *a):
        pass

    def _go(self):
        if not (self.server.app and self.server.app.handle(self)):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    do_GET = do_POST = _go


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    app = None


class TestClient:
    def __init__(self, port, token):
        self.port, self.token = port, token

    def request(self, method, path, body=None, *, auth=True, headers=None, raw_body=None, host=None, prefix=True):
        h = dict(headers or {})
        if auth:
            h.setdefault("X-Token", self.token)
        data = raw_body
        if body is not None:
            data = json.dumps(body).encode()
        if method == "POST":
            h.setdefault("Content-Type", "application/json")
            if data is None:
                data = b""
        return raw_request(self.port, method, ("/api/v1" + path) if prefix else path, body=data, headers=h, host=host)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body if body is not None else {}, **kw)


class AppEnv:
    def __init__(self, packages=(), *, legacy=None, serve=True, data_dir=None, token=None, clock=None, resolver=None,
                 transport=None, protector=None, **config):
        self.packages, self.serve = list(packages), serve
        self.legacy = legacy if legacy is not None else FakeLegacyBridge()
        self.token = token or secrets.token_hex(16)
        self._own_dir = data_dir is None
        self.data_dir = data_dir
        self.kw = {"clock": clock, "resolver": resolver, "transport": transport, "protector": protector}
        self.config_overrides = config
        self.httpd = self.app = self.client = None

    def __enter__(self):
        if self._own_dir:
            self.data_dir = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-test-"))
        port = 0
        if self.serve:
            self.httpd = _Server(("127.0.0.1", 0), _Handler)
            port = self.httpd.server_address[1]
        cfg = AppConfig(data_dir=self.data_dir, port=port, token=self.token, **self.config_overrides)
        try:
            self.app = build_app(cfg, self.packages, legacy=self.legacy, **self.kw)
        except BaseException:
            self._cleanup()
            raise
        if self.serve:
            self.httpd.app = self.app
            threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
            self.client = TestClient(port, self.token)
        return self

    @property
    def ctx(self):
        return self.app.ctx

    def _cleanup(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
        if self.app:
            self.app.close(timeout=2)
        if self._own_dir and self.data_dir:
            shutil.rmtree(self.data_dir, ignore_errors=True)

    def __exit__(self, *exc):
        self._cleanup()
