"""Lead integration tests: the production package set composes cleanly and stays quiet while idle."""
import socket
import time
import unittest
from unittest import mock

from sentinel.app import DEFAULT_PACKAGES
from tests.support import AppEnv


class CompositionTests(unittest.TestCase):
    def test_every_default_package_loads_and_routes_are_unique(self):
        with AppEnv(packages=DEFAULT_PACKAGES) as env:
            bad = [p for p in env.ctx.packages if not p["ok"]]
            self.assertEqual(bad, [], "a production package failed to compose")
            names = {p["name"] for p in env.ctx.packages}
            self.assertTrue(set(DEFAULT_PACKAGES) <= names)
            routes = env.app.router.routes()
            keys = [(r["method"], r["path"]) for r in routes]
            self.assertEqual(len(keys), len(set(keys)))
            r = env.client.get("/features")
            self.assertEqual(r.status, 200)
            feats = r.json()
            flags = feats.get("features", feats) if isinstance(feats, dict) else feats
            self.assertFalse(any(k.endswith(".package") for k in flags), "a package reported itself unavailable")

    def test_unauthenticated_requests_rejected_on_every_feature_route(self):
        with AppEnv(packages=DEFAULT_PACKAGES) as env:
            for r in env.app.router.routes():
                path = r["path"][len("/api/v1"):].replace(":", "x_")
                reply = env.client.request(r["method"], path, {} if r["method"] == "POST" else None, auth=False)
                self.assertEqual(reply.status, 401, f"{r['method']} {r['path']} answered {reply.status} without a token")

    def test_early_rejection_with_unread_body_is_delivered_not_reset(self):
        """401/403 before the body is read: the server drains it, so Windows never RSTs the reply away."""
        with AppEnv() as env:
            body = {"target": {"type": "process", "pid": 1}, "pad": "x" * 30000}
            for _ in range(40):
                self.assertEqual(env.client.post("/investigations", body, auth=False).status, 401)
                self.assertEqual(env.client.post("/investigations", body, headers={"Origin": "http://evil.example"}).status, 403)

    def test_idle_production_app_makes_no_network_calls(self):
        calls = []
        real_connect, real_gai = socket.socket.connect, socket.getaddrinfo

        def connect(sock, addr, *a):
            calls.append(("connect", addr))
            return real_connect(sock, addr, *a)

        def gai(*a, **kw):
            calls.append(("getaddrinfo", a[:2]))
            return real_gai(*a, **kw)

        with mock.patch.object(socket.socket, "connect", connect), mock.patch.object(socket, "getaddrinfo", gai):
            with AppEnv(packages=DEFAULT_PACKAGES, serve=False):
                time.sleep(2.0)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
