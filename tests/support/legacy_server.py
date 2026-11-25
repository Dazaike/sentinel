"""In-process legacy ``server.Server`` on an ephemeral loopback port, isolated from real user data.

``server.RESULTS``/``server.EXCL_FILE`` point at a temp dir and the mutable globals (EXCL, RES, LIVE, SIG,
SIG_PENDING) are replaced for the duration. Background loops (live/sig/status) are never started.
"""
import json
import os
import shutil
import tempfile
import threading
from unittest import mock

from tests.support.http import raw_request


def import_server():
    import server  # noqa: PLC0415 - imported lazily so test collection never depends on it
    return server


class LegacyServer:
    def __init__(self, *, res=None, excl=None, live=None, start_http=True):
        self.server = import_server()
        self._res, self._excl, self._live, self._start_http = res or {}, excl or [], live, start_http
        self.tmp = None
        self.httpd = None
        self.port = None
        self._patches = []

    def __enter__(self):
        s = self.server
        self.tmp = tempfile.mkdtemp(prefix="sentinel-legacy-")
        live = self._live or {"procs": [], "conns": [], "consent": [], "ts": 0, "error": None, "defender": {}}
        for name, value in (("RESULTS", self.tmp), ("EXCL_FILE", os.path.join(self.tmp, "exclusions.json")),
                            ("EXCL", list(self._excl)), ("RES", dict(self._res)), ("LIVE", live),
                            ("SIG", {}), ("SIG_PENDING", set())):
            p = mock.patch.object(s, name, value)
            p.start()
            self._patches.append(p)
        if self._start_http:
            self.httpd = s.Server(("127.0.0.1", 0), s.H)
            self.port = self.httpd.server_address[1]
            threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *exc):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        for p in reversed(self._patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def request(self, method, path, body=None, *, token=True, host=None, headers=None):
        h = dict(headers or {})
        if token:
            h.setdefault("X-Token", self.server.TOKEN)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        return raw_request(self.port, method, path, body=data, headers=h, host=host)
