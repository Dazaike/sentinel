"""v1 next to the real legacy server.py: the bridge copies state, and monitoring stays responsive under job load."""
import time
import unittest

from sentinel.foundation.jobs import JobType
from sentinel.foundation.legacy import LegacyBridge, ServerLegacyBridge
from tests.support import AppEnv
from tests.support.fakes import fake_process
from tests.support.legacy_server import LegacyServer


def burn(job):
    """CPU-bound fixture work that only stops when cancelled (or times out)."""
    x = 0
    while True:
        for i in range(20000):
            x += i * i
        job.check()


class LegacyBridgeTests(unittest.TestCase):
    def test_bridge_returns_copies(self):
        live = {"procs": [fake_process()], "conns": [], "consent": [], "ts": 5.0, "error": None, "defender": {}}
        with LegacyServer(live=live, start_http=False,
                          excl=[{"id": "e", "kind": "finding", "value": "Shell=evil.exe", "module": "persistence"}]) as legacy:
            bridge = ServerLegacyBridge(legacy.server)
            self.assertIsInstance(bridge, LegacyBridge)
            snap = bridge.live_snapshot()
            snap["procs"][0]["name"] = "mutated"
            self.assertEqual(legacy.server.LIVE["procs"][0]["name"], "sample.exe")
            self.assertEqual(bridge.module_ids()[0], "persistence")
            self.assertIsNone(bridge.module_detail("nope"))
            legacy.server.RES["persistence"] = {"status": "done", "flags": [
                {"line": 0, "sev": "high", "why": "w", "section": "S", "text": "Shell=evil.exe"}]}
            self.assertEqual(bridge.module_detail("persistence")["excludedCount"], 1)
            self.assertEqual(bridge.exclusions()[0]["id"], "e")
            src = bridge.rules_source()
            self.assertEqual(len(src["text_rules"]), len(legacy.server.RULES))
            self.assertIs(src["functions"]["assess_proc"], legacy.server.assess_proc)
            self.assertEqual(bridge.server_info()["port"], legacy.server.PORT)

    def test_investigation_from_real_legacy_state(self):
        live = {"procs": [fake_process()], "conns": [], "consent": [], "ts": 5.0, "error": None, "defender": {}}
        with LegacyServer(live=live, start_http=False) as legacy, \
                AppEnv(serve=False, legacy=ServerLegacyBridge(legacy.server)) as env:
            inv = env.ctx.investigations.create({"type": "process", "pid": 4242})
            self.assertEqual(inv["snapshot"]["data"]["collected_at"], "1970-01-01T00:00:05.000Z")


class ResponsivenessTests(unittest.TestCase):
    def test_live_endpoint_responsive_while_heavy_jobs_run(self):
        with LegacyServer() as legacy, AppEnv(serve=False, heavy_workers=1, light_workers=2, heavy_queue=4,
                                              legacy=ServerLegacyBridge(legacy.server)) as env:
            jobs = env.ctx.jobs
            jobs.register(JobType("test.burn_heavy", run=burn, pool="heavy", timeout_s=30))
            jobs.register(JobType("test.burn_light", run=burn, pool="light", timeout_s=30))
            ids = [jobs.submit("test.burn_heavy")[0]["id"] for _ in range(3)] + \
                  [jobs.submit("test.burn_light")[0]["id"] for _ in range(2)]
            deadline = time.monotonic() + 5
            while sum(1 for j in ids if jobs.get(j)["state"] == "running") < 3 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(jobs.stats()["heavy"]["running"], 1)  # bounded: one heavy worker
            self.assertEqual(jobs.stats()["heavy"]["queued"], 2)
            worst = 0.0
            for _ in range(10):
                t0 = time.monotonic()
                r = legacy.request("GET", "/api/live")
                worst = max(worst, time.monotonic() - t0)
                self.assertEqual(r.status, 200)
            self.assertLess(worst, 1.0)
            for j in ids:
                jobs.cancel(j)
            for j in ids:
                self.assertEqual(jobs.wait(j, timeout=5)["state"], "cancelled")


if __name__ == "__main__":
    unittest.main()
