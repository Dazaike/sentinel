"""server.py v1 hook: /api/v1 routed to the v1 app, typed 503 when unavailable, legacy endpoints unchanged."""
import os
import unittest
from unittest import mock

from tests.support.fakes import fake_process
from tests.support.legacy_server import LegacyServer

LIVE = {"procs": [fake_process()], "conns": [], "consent": [], "ts": 5.0, "error": None, "defender": {}}


class ServerHookTests(unittest.TestCase):
    def setUp(self):
        self.legacy = LegacyServer(live=LIVE).__enter__()
        self.s = self.legacy.server
        self._patches = [mock.patch.object(self.s, "V1", None), mock.patch.object(self.s, "PORT", self.legacy.port),
                         mock.patch.dict(os.environ, {}, clear=False)]
        for p in self._patches:
            p.start()
        os.environ.pop("SENTINEL_DATA_DIR", None)

    def tearDown(self):
        if self.s.V1 is not None:
            self.s.V1.close()
        for p in reversed(self._patches):
            p.stop()
        self.legacy.__exit__(None, None, None)

    def test_unavailable_is_typed_503_and_legacy_unaffected(self):
        r = self.legacy.request("GET", "/api/v1/health")
        self.assertEqual(r.status, 503)
        self.assertEqual(r.json()["error"]["code"], "v1_unavailable")
        r = self.legacy.request("POST", "/api/v1/investigations", {"target": {"type": "process", "pid": 4242}})
        self.assertEqual(r.json()["error"]["code"], "v1_unavailable")
        self.assertEqual(self.legacy.request("GET", "/api/live").status, 200)
        self.assertEqual(self.legacy.request("GET", "/api/v1x").status, 404)  # not a v1 path: legacy 404

    def test_build_failure_keeps_legacy_running(self):
        with mock.patch("sentinel.app.build_app", side_effect=RuntimeError("boom")):
            self.s.start_v1()
        self.assertIsNone(self.s.V1)
        self.assertEqual(self.legacy.request("GET", "/api/v1/health").status, 503)
        self.assertEqual(self.legacy.request("GET", "/api/modules").status, 200)

    def test_v1_served_through_legacy_server(self):
        self.s.start_v1()
        self.assertIsNotNone(self.s.V1)
        self.assertTrue(os.path.isfile(os.path.join(self.legacy.tmp, "sentinel.db")))  # data dir = (patched) RESULTS
        r = self.legacy.request("GET", "/api/v1/health")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json()["status"], "ok")
        self.assertEqual(self.legacy.request("GET", "/api/v1/health", token=False).status, 401)
        self.assertEqual(self.legacy.request("GET", "/api/v1/health", host="evil.example").json()["error"]["code"], "bad_host")
        r = self.legacy.request("POST", "/api/v1/investigations", {"target": {"type": "process", "pid": 4242}})
        self.assertEqual(r.status, 201, r.body)
        self.assertEqual(r.json()["snapshot"]["data"]["record"]["name"], "sample.exe")
        # legacy endpoints keep their exact behavior with v1 attached
        live = self.legacy.request("GET", "/api/live")
        self.assertEqual((live.status, live.header("Content-Type")), (200, "application/json"))
        self.assertEqual(live.json()["procs"][0]["pid"], 4242)
        self.assertEqual(self.legacy.request("GET", "/api/live", token=False).json(), {"error": "token"})
        r = self.legacy.request("POST", "/api/exclusions", {"kind": "ip", "value": "203.0.113.5"})
        self.assertEqual(r.json()["exclusion"]["value"], "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
