"""Pin the legacy HTTP surface (token, Host check, exclusions round trip) against an in-process server.Server."""
import json
import os
import unittest

from tests.support.legacy_server import LegacyServer

LIVE = {"procs": [{"pid": 4242, "name": "a.exe", "path": r"C:\a\a.exe", "start": "2026-01-01T00:00:00.0000000+00:00",
                   "flags": [], "level": -1}],
        "conns": [], "consent": [], "ts": 1.5, "error": None, "defender": {}}


class LegacyHttpTests(unittest.TestCase):
    def setUp(self):
        self.env = LegacyServer(live=LIVE).__enter__()

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def test_get_endpoints_require_token(self):
        for path in ("/api/modules", "/api/exclusions", "/api/live", "/api/module/persistence"):
            with self.subTest(path=path):
                r = self.env.request("GET", path, token=False)
                self.assertEqual(r.status, 403)
                self.assertEqual(r.json(), {"error": "token"})
                r = self.env.request("GET", path, headers={"X-Token": "0" * 32}, token=False)
                self.assertEqual(r.status, 403)

    def test_bad_host_rejected(self):
        r = self.env.request("GET", "/api/live", host="evil.example:80")
        self.assertEqual(r.status, 403)
        self.assertEqual(r.json(), {"error": "bad host"})
        r = self.env.request("POST", "/api/exclusions", {"kind": "ip", "value": "1.2.3.4"}, host="evil.example")
        self.assertEqual(r.status, 403)
        self.assertEqual(r.json(), {"error": "forbidden"})

    def test_localhost_host_accepted(self):
        r = self.env.request("GET", "/api/live", host=f"localhost:{self.env.port}")
        self.assertEqual(r.status, 200)

    def test_live(self):
        r = self.env.request("GET", "/api/live")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.header("Content-Type"), "application/json")
        self.assertEqual(r.header("Cache-Control"), "no-store")
        d = r.json()
        self.assertEqual(d["procs"][0]["pid"], 4242)
        self.assertIn("elevated", d)
        self.assertEqual(d["sigPending"], 0)

    def test_modules(self):
        r = self.env.request("GET", "/api/modules")
        self.assertEqual(r.status, 200)
        mods = r.json()
        self.assertEqual([m["id"] for m in mods], ["persistence", "tasks", "network", "artifacts", "autoruns", "sigcheck",
                                                   "memory", "msert_quick", "msert_full"])
        self.assertEqual(mods[0]["status"], "idle")
        self.assertEqual(set(mods[0]), {"id", "name", "desc", "admin", "confirm", "status", "started", "finished", "error",
                                        "counts", "ranElevated", "excludedCount", "top"})
        self.assertEqual(self.env.request("GET", "/api/module/nope").status, 404)
        self.assertEqual(self.env.request("GET", "/api/nope").status, 404)

    def test_exclusions_round_trip(self):
        self.assertEqual(self.env.request("GET", "/api/exclusions").json(), [])
        r = self.env.request("POST", "/api/exclusions", {"kind": "ip", "value": " 203.0.113.9 ", "note": "n"})
        self.assertEqual(r.status, 200)
        e = r.json()["exclusion"]
        self.assertEqual((e["kind"], e["value"], e["module"], e["note"]), ("ip", "203.0.113.9", None, "n"))
        self.assertRegex(e["id"], r"^[0-9a-f]{12}$")
        # duplicate (case-insensitive) returns the existing entry
        dup = self.env.request("POST", "/api/exclusions", {"kind": "ip", "value": "203.0.113.9"}).json()
        self.assertEqual(dup, {"ok": True, "exclusion": e})
        self.assertEqual(len(self.env.request("GET", "/api/exclusions").json()), 1)
        with open(os.path.join(self.env.tmp, "exclusions.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), [e])
        r = self.env.request("POST", "/api/exclusions/delete", {"id": e["id"]})
        self.assertEqual(r.json(), {"ok": True})
        self.assertEqual(self.env.request("GET", "/api/exclusions").json(), [])

    def test_exclusion_validation(self):
        r = self.env.request("POST", "/api/exclusions", {"kind": "bogus", "value": "x"})
        self.assertEqual((r.status, r.json()["ok"]), (400, False))
        r = self.env.request("POST", "/api/exclusions", {"kind": "finding", "value": "x", "module": "nope"})
        self.assertEqual(r.status, 400)
        r = self.env.request("POST", "/api/exclusions", {"kind": "port", "value": "http"})
        self.assertEqual(r.json(), {"ok": False, "msg": "port must be a number"})
        r = self.env.request("POST", "/api/exclusions", {"kind": "ip", "value": "1.2.3.4"}, token=False)
        self.assertEqual((r.status, r.json()), (403, {"error": "forbidden"}))

    def test_finding_exclusion_applies_to_module_detail(self):
        self.env.server.RES["persistence"] = {"status": "done", "flags": [
            {"line": 0, "sev": "high", "why": "w", "section": "S", "text": "Shell=evil.exe"}]}
        self.assertEqual(self.env.request("GET", "/api/module/persistence").json()["counts"]["high"], 1)
        self.env.request("POST", "/api/exclusions", {"kind": "finding", "value": "Shell=evil.exe", "module": "persistence"})
        d = self.env.request("GET", "/api/module/persistence").json()
        self.assertEqual((d["counts"]["high"], d["excludedCount"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
