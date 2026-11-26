"""/api/v1 request pipeline: Host, Origin, Sec-Fetch-Site, auth, token-in-URL, bodies, envelopes."""
import json
import unittest

from sentinel.foundation.http import Router
from tests.support import AppEnv


class HttpSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = AppEnv().__enter__()
        cls.c = cls.env.client

    @classmethod
    def tearDownClass(cls):
        cls.env.__exit__(None, None, None)

    def err(self, r, status, code):
        self.assertEqual(r.status, status, r.body)
        body = r.json()
        self.assertEqual(body["error"]["code"], code)
        self.assertEqual(body["error"]["request_id"], r.header("X-Request-Id"))
        self.assertRegex(r.header("X-Request-Id"), r"^req_[0-9a-f]{16}$")
        return body["error"]

    def test_ok_with_x_token_and_bearer(self):
        r = self.c.get("/health")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.header("Content-Type"), "application/json; charset=utf-8")
        self.assertEqual(r.header("Cache-Control"), "no-store")
        self.assertRegex(r.header("X-Request-Id"), r"^req_")
        r = self.c.get("/health", auth=False, headers={"Authorization": f"Bearer {self.env.token}"})
        self.assertEqual(r.status, 200)

    def test_authorization_failures(self):
        self.err(self.c.get("/health", auth=False), 401, "unauthorized")
        self.err(self.c.get("/health", auth=False, headers={"X-Token": "x" * 32}), 401, "unauthorized")
        self.err(self.c.get("/health", auth=False, headers={"Authorization": "Bearer nope"}), 401, "unauthorized")
        self.err(self.c.get("/health", auth=False, headers={"Authorization": f"Basic {self.env.token}"}), 401, "unauthorized")
        self.err(self.c.post("/investigations", {"target": {"type": "process", "pid": 1}}, auth=False), 401, "unauthorized")
        # unknown routes do not reveal existence before auth
        self.err(self.c.get("/does-not-exist", auth=False), 401, "unauthorized")

    def test_token_in_url_rejected_even_with_header(self):
        self.err(self.c.get(f"/health?token={self.env.token}"), 401, "token_in_url")
        self.err(self.c.get("/health?access_token=abc"), 401, "token_in_url")
        self.err(self.c.get(f"/health?x={self.env.token}"), 401, "token_in_url")

    def test_wrong_host(self):
        for host in ("evil.example", f"evil.example:{self.c.port}", "127.0.0.1", f"127.0.0.1:{self.c.port + 1}", ""):
            with self.subTest(host=host):
                self.err(self.c.get("/health", host=host), 403, "bad_host")
        self.assertEqual(self.c.get("/health", host=f"localhost:{self.c.port}").status, 200)

    def test_cross_origin_blocked(self):
        self.err(self.c.get("/health", headers={"Origin": "https://evil.example"}), 403, "forbidden_origin")
        self.err(self.c.get("/health", headers={"Origin": "null"}), 403, "forbidden_origin")
        self.err(self.c.post("/investigations", {"target": {"type": "process", "pid": 4242}},
                             headers={"Origin": "http://localhost:5173"}), 403, "forbidden_origin")
        self.err(self.c.get("/health", headers={"Sec-Fetch-Site": "cross-site"}), 403, "forbidden_origin")
        self.assertEqual(self.c.get("/health", headers={"Origin": f"http://127.0.0.1:{self.c.port}",
                                                         "Sec-Fetch-Site": "same-origin"}).status, 200)

    def test_bodies(self):
        self.err(self.c.request("POST", "/investigations", raw_body=b"{}", headers={"Content-Type": "text/plain"}),
                 415, "unsupported_media_type")
        self.err(self.c.request("POST", "/investigations", raw_body=b"{not json", headers={"Content-Type": "application/json"}),
                 400, "invalid_json")
        self.err(self.c.request("POST", "/investigations", raw_body=b"[1,2]"), 422, "validation_failed")
        self.err(self.c.request("POST", "/investigations", raw_body=b'{"a": NaN}'), 400, "invalid_json")
        big = json.dumps({"target": {"type": "process", "pid": 1}, "notes": "x" * 70000}).encode()
        e = self.err(self.c.request("POST", "/investigations", raw_body=big), 413, "payload_too_large")
        self.assertEqual(e["details"]["max_bytes"], 65536)
        e = self.err(self.c.post("/investigations", {"target": {"type": "bogus"}, "extra": 1}), 422, "validation_failed")
        self.assertEqual(sorted(x["path"] for x in e["details"]["errors"]), ["$.extra", "$.target.type"])
        self.err(self.c.post("/jobs/job_x/cancel", {"unexpected": True}), 422, "validation_failed")

    def test_encoded_token_in_url_and_deeply_nested_json(self):
        enc = "".join(f"%{b:02x}" for b in self.env.token.encode())
        self.err(self.c.get(f"/health?q={enc}"), 401, "token_in_url")
        self.err(self.c.get(f"/health?q={enc.replace('%', '%25')}"), 401, "token_in_url")  # double-encoded
        self.err(self.c.request("POST", "/investigations", raw_body=b"[" * 20000 + b"]" * 20000), 400, "invalid_json")

    def test_not_found_and_method(self):
        self.err(self.c.get("/nope"), 404, "not_found")
        self.err(self.c.post("/health", {}), 405, "method_not_allowed")
        self.err(self.c.get("/jobs/job_doesnotexist"), 404, "not_found")
        self.err(self.c.get("/jobs/bad%20id"), 404, "not_found")
        self.assertEqual(self.c.request("GET", "/api/v1x", prefix=False).status, 404)  # not owned by v1

    def test_pagination_validation(self):
        r = self.c.get("/audit?limit=2&offset=0")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json()["page"]["limit"], 2)
        self.err(self.c.get("/audit?limit=0"), 422, "validation_failed")
        self.err(self.c.get("/audit?limit=201"), 422, "validation_failed")
        self.err(self.c.get("/audit?offset=-1"), 422, "validation_failed")


class RouterTests(unittest.TestCase):
    def test_specific_routes_win_and_conflicts_rejected(self):
        r = Router()
        r.get("/jobs/:id", lambda req: "param", name="a")
        r.get("/jobs/types", lambda req: "literal", name="b")
        self.assertEqual(r.match("GET", "/jobs/types")[0].name, "b")
        self.assertEqual(r.match("GET", "/jobs/job_1")[1], {"id": "job_1"})
        with self.assertRaises(ValueError):
            r.get("/jobs/:other", lambda req: None, name="c")
        with self.assertRaises(ValueError):
            r.add("DELETE", "/x", lambda req: None, name="d")
        with self.assertRaises(ValueError):
            r.get("/api/v1/x", lambda req: None, name="e")


if __name__ == "__main__":
    unittest.main()
