"""Lead integration: one real server.py live_loop iteration (collector output faked) feeds the history recorder and the
rules hook, publishes LIVE unchanged in shape, and makes no network calls."""
import json
import os
import socket
import threading
import unittest
from unittest import mock

from tests.support.legacy_server import LegacyServer

SNAPSHOT = {
    "procs": [{"pid": 4242, "ppid": 1, "name": "fixture-sample.exe", "path": r"C:\Fixtures\fixture-sample.exe",
               "cmd": "fixture-sample.exe", "start": "2026-01-01T00:00:00.0000000+00:00", "cpu": 0.0, "mem": 1024, "title": ""}],
    "conns": [{"pid": 4242, "proto": "tcp", "la": "10.0.0.2", "lp": 50000, "ra": "10.0.0.9", "rp": 4444, "st": "Established"}],
    "consent": [],
}


class HistoryServerWiringTests(unittest.TestCase):
    def setUp(self):
        self.legacy = LegacyServer().__enter__()
        self.s = self.legacy.server
        self.stopping = threading.Event()
        self._patches = [mock.patch.object(self.s, "V1", None), mock.patch.object(self.s, "PORT", self.legacy.port),
                         mock.patch.object(self.s, "STOPPING", self.stopping),
                         mock.patch.object(self.s, "run_ps", lambda *a, **kw: json.dumps(SNAPSHOT)),
                         mock.patch.object(self.s.time, "sleep", lambda s: self.stopping.set())]
        for p in self._patches:
            p.start()
        os.environ.pop("SENTINEL_DATA_DIR", None)
        self.s.start_v1()
        self.assertIsNotNone(self.s.V1)
        self.assertTrue(all(p["ok"] for p in self.s.V1.ctx.packages), self.s.V1.ctx.packages)

    def tearDown(self):
        if self.s.V1 is not None:
            self.s.V1.close()
        for p in reversed(self._patches):
            p.stop()
        self.legacy.__exit__(None, None, None)

    def test_live_iteration_records_observations_without_network(self):
        calls = []
        real_connect = socket.socket.connect

        def connect(sock, addr, *a):
            calls.append(addr)
            return real_connect(sock, addr, *a)

        with mock.patch.object(socket.socket, "connect", connect), \
                mock.patch.object(socket, "gethostbyaddr", side_effect=AssertionError("no DNS")):
            self.s.live_loop()  # one iteration: the patched sleep sets STOPPING
        self.assertEqual(calls, [])
        live = self.s.LIVE
        self.assertIsNone(live["error"])
        self.assertEqual([p["pid"] for p in live["procs"]], [4242])
        self.assertIn("flags", live["procs"][0])

        svc = self.s.V1.ctx.services["history"]
        svc.recorder.drain(timeout=5)
        r = self.legacy.request("POST", "/api/v1/watchlists", {"name": "fixture", "kind": "name", "value": "fixture-sample.exe"})
        self.assertEqual(r.status, 201, r.body)
        self.assertGreaterEqual(r.json()["retroactive_hits"], 1)  # the live iteration was recorded
        health = self.legacy.request("GET", "/api/v1/detectors/health").json()
        self.assertTrue(health["hooks"]["live"])


if __name__ == "__main__":
    unittest.main()
