"""Package composition (LEDGER §4), failure isolation and idle-network behavior."""
import socket
import time
import types
import unittest
from unittest import mock

from tests.support import AppEnv


def make_pkg(name, *, migrations=(), fail_init=False, fail_register_after_one=False, feature=True):
    m = types.ModuleType(name)
    m.MIGRATIONS = list(migrations)

    def init(ctx):
        if fail_init:
            raise RuntimeError("init boom")
        ctx.services[name.rsplit(".", 1)[-1]] = {"ready": True}

    def register(router, ctx):
        router.get("/" + name.rsplit(".", 1)[-1] + "/ping", lambda req: {"pong": True}, name=name + ".ping")
        if fail_register_after_one:
            raise RuntimeError("register boom")

    m.init, m.register = init, register
    if feature:
        m.features = lambda ctx: {name.rsplit(".", 1)[-1] + ".thing": {"available": True, "enabled": True, "reason": "ok"}}
    return m


class CompositionTests(unittest.TestCase):
    def test_packages_register_routes_migrations_features(self):
        a = make_pkg("sentinel.ai", migrations=[(101, "ai_two", "CREATE TABLE ai_b(x);"), (100, "ai_one", "CREATE TABLE ai_a(x);")])
        b = make_pkg("sentinel.intel", migrations=[(200, "intel_one", "CREATE TABLE intel_a(id TEXT REFERENCES investigations(id));")])
        with AppEnv(packages=[b, a]) as env:
            self.assertEqual(env.client.get("/ai/ping").json(), {"pong": True})
            self.assertEqual(env.client.get("/intel/ping").json(), {"pong": True})
            self.assertEqual(env.ctx.services["ai"], {"ready": True})
            versions = [r["version"] for r in env.ctx.db.query("SELECT version FROM schema_migrations ORDER BY applied_at, version")]
            self.assertEqual(sorted(versions), [1, 100, 101, 200])
            feats = env.client.get("/features").json()["features"]
            self.assertTrue(feats["ai.thing"]["enabled"])
            self.assertEqual(feats["ai.thing"]["owner"], "ai")
            names = [p["name"] for p in env.client.get("/health").json()["packages"] if p["ok"]]
            self.assertEqual(names, ["sentinel.foundation", "sentinel.ai", "sentinel.intel"])  # migration-range order

    def test_failing_packages_are_isolated(self):
        good = make_pkg("sentinel.history", migrations=[(700, "h", "CREATE TABLE h(x);")])
        bad_init = make_pkg("sentinel.deep", fail_init=True)
        bad_reg = make_pkg("sentinel.sandbox", fail_register_after_one=True)
        bad_mig = make_pkg("sentinel.rules", migrations=[(400, "broken", "CREATE TABLE nope(;")])
        bad_range = make_pkg("sentinel.staticanalysis", migrations=[(5, "steals_foundation_range", "SELECT 1;")])
        with AppEnv(packages=[good, bad_init, bad_reg, bad_mig, bad_range, "sentinel.does_not_exist"]) as env:
            c = env.client
            self.assertEqual(c.get("/history/ping").status, 200)
            self.assertEqual(c.get("/sandbox/ping").status, 404)  # partially registered routes are removed
            self.assertEqual(c.get("/deep/ping").status, 404)
            self.assertEqual(c.get("/rules/ping").status, 404)
            status = {p["name"]: p for p in c.get("/health").json()["packages"]}
            self.assertTrue(status["sentinel.history"]["ok"])
            for n in ("sentinel.deep", "sentinel.sandbox", "sentinel.rules", "sentinel.staticanalysis", "sentinel.does_not_exist"):
                self.assertFalse(status[n]["ok"], n)
            feats = c.get("/features").json()["features"]
            self.assertFalse(feats["sandbox.package"]["available"])
            self.assertNotIn("sandbox.thing", feats)
            self.assertIsNone(env.ctx.db.scalar("SELECT name FROM sqlite_master WHERE name='nope'"))
            self.assertEqual(c.get("/health").status, 200)

    def test_idle_app_opens_no_sockets(self):
        calls = []
        real_init = socket.socket.__init__

        def rec(name):
            def f(*a, **kw):
                calls.append(name)
                raise AssertionError(f"unexpected network call: {name}")
            return f

        def rec_init(self, *a, **kw):
            calls.append("socket")
            return real_init(self, *a, **kw)

        with mock.patch.object(socket.socket, "connect", rec("connect")), \
                mock.patch.object(socket.socket, "connect_ex", rec("connect_ex")), \
                mock.patch.object(socket, "getaddrinfo", rec("getaddrinfo")), \
                mock.patch.object(socket, "create_connection", rec("create_connection")), \
                mock.patch.object(socket, "gethostbyaddr", rec("gethostbyaddr")), \
                mock.patch.object(socket.socket, "__init__", rec_init):
            with AppEnv(serve=False, protector="default") as env:
                time.sleep(2.5)
                self.assertEqual(env.ctx.jobs.stats()["light"]["running"], 0)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
