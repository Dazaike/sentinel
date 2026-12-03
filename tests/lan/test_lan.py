"""Home network inventory: scan merge and identity, busy guard, private-range refusal, approved OUI-only vendor lookup.

The PowerShell collector, reverse DNS and TCP probes are replaced through the service seams; the vendor API is a
FakeTransport. Nothing here touches the real network.
"""
import threading
import unittest

import sentinel.lan as lan
from sentinel.lan.classify import classify
from tests.support import AppEnv
from tests.support.fakes import FakeResolver, FakeTransport

IFACE = {"ip": "192.168.1.166", "prefix": 24, "gateway": "192.168.1.1", "mac": "CC-96-E5-00-00-01", "alias": "Wi-Fi"}
NEIGHBORS = [("192.168.1.1", "04-70-56-00-00-02"), ("192.168.1.179", "10-5A-17-00-00-03"), ("192.168.1.173", "86-8E-F9-00-00-04"),
             ("192.168.1.255", "FF-FF-FF-FF-FF-FF"), ("192.168.1.50", "01-00-5E-00-00-16")]
FULL_MACS = ("00:00:02", "00:00:03", "00:00:04", "00:00:01", "00-00-02", "00-00-03", "00-00-01", "000002", "000003", "000001")


def collected(neighbors=NEIGHBORS, iface=IFACE):
    return {"interface": dict(iface), "alive": [ip for ip, _ in neighbors],
            "neighbors": [{"ip": ip, "mac": mac, "state": "Reachable"} for ip, mac in neighbors]}


class LanTest(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport()
        self.env = AppEnv(packages=[lan], resolver=FakeResolver({"api.macvendors.com": ["104.16.0.1"]}),
                          transport=self.transport).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["lan"]
        self.svc.collect = lambda: collected()
        self.svc.reverse_dns = lambda ip: {"192.168.1.1": "router.lan"}.get(ip)
        self.svc.probe = lambda ip, p: (ip, p) in {("192.168.1.179", 554), ("192.168.1.1", 80)}
        self.svc.pause = lambda s: None

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def scan(self):
        r = self.c.post("/lan/scans")
        self.assertEqual(r.status, 202, r.body[:400])
        body = r.json()
        job = self.ctx.jobs.wait(body["job"]["id"], timeout=20)
        return job, self.c.get(f"/lan/scans/{body['scan_id']}").json()

    def devices(self, **q):
        qs = "&".join(f"{k}={v}" for k, v in q.items())
        r = self.c.get("/lan/devices" + (f"?{qs}" if qs else ""))
        self.assertEqual(r.status, 200, r.body[:400])
        return {d["ip"]: d for d in r.json()["items"]}

    def approve(self, ouis):
        r = self.c.post("/approvals", {"action": "lan.vendor_lookup", "target": {"scope": "lan"}, "params": {"ouis": ouis},
                                       "confirm": True})
        self.assertEqual(r.status, 201, r.body[:400])
        return r.json()["approval"]["id"]

    def enable_outbound(self):
        r = self.c.post("/settings", {"key": "network.outbound_enabled", "value": True})
        self.assertEqual(r.status, 200, r.body[:400])

    def test_scan_builds_inventory(self):
        job, scan = self.scan()
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual((scan["status"], scan["subnet"], scan["device_count"], scan["new_count"]),
                         ("completed", "192.168.1.0/24", 4, 4))
        devs = self.devices()
        self.assertEqual(list(devs), ["192.168.1.1", "192.168.1.166", "192.168.1.173", "192.168.1.179"])
        self.assertTrue(devs["192.168.1.1"]["is_gateway"])
        self.assertEqual(devs["192.168.1.1"]["hostname"], "router.lan")
        self.assertEqual(devs["192.168.1.1"]["open_ports"], [80])
        self.assertTrue(devs["192.168.1.166"]["is_self"])
        self.assertEqual(devs["192.168.1.166"]["mac"], "cc:96:e5:00:00:01")
        cam = devs["192.168.1.179"]["classification"]
        self.assertEqual((cam["capture"], cam["severity"]), ("camera", "med"))
        self.assertTrue(devs["192.168.1.173"]["randomized"])
        self.assertEqual(devs["192.168.1.173"]["vendor_status"], "randomized")
        self.assertEqual(devs["192.168.1.179"]["vendor_status"], "not_looked_up")
        self.assertTrue(all(d["new"] and d["online"] for d in devs.values()))

    def test_rescan_keeps_names_and_marks_offline(self):
        self.scan()
        r = self.c.post("/lan/devices/105a17000003", {"name": "  Tuya thing ", "notes": "kitchen"})
        self.assertEqual(r.status, 200, r.body[:400])
        self.assertEqual((r.json()["name"], r.json()["notes"]), ("Tuya thing", "kitchen"))
        self.svc.collect = lambda: collected([n for n in NEIGHBORS if n[0] != "192.168.1.173"])
        self.svc.reverse_dns = lambda ip: None
        _, scan = self.scan()
        self.assertEqual((scan["device_count"], scan["new_count"]), (3, 0))
        devs = self.devices()
        self.assertEqual(devs["192.168.1.179"]["name"], "Tuya thing")
        self.assertEqual(devs["192.168.1.1"]["hostname"], "router.lan")  # a failed lookup keeps the last known name
        self.assertFalse(devs["192.168.1.173"]["online"])
        self.assertEqual(list(devs)[-1], "192.168.1.173")  # offline devices sort last
        self.assertFalse(any(d["new"] for d in devs.values()))
        self.assertEqual(set(self.devices(online="false")), {"192.168.1.173"})
        r = self.c.post("/lan/devices/105a17000003", {"name": ""})
        self.assertIsNone(r.json()["name"])

    def test_second_scan_while_running_is_refused(self):
        gate, entered = threading.Event(), threading.Event()

        def blocking():
            entered.set()
            gate.wait(10)
            return collected()

        self.svc.collect = blocking
        r = self.c.post("/lan/scans")
        self.assertEqual(r.status, 202)
        self.assertTrue(entered.wait(10))
        try:
            busy = self.c.post("/lan/scans")
            self.assertEqual(busy.status, 409, busy.body[:400])
            self.assertEqual(busy.json()["error"]["code"], "lan_scan_busy")
        finally:
            gate.set()
        self.assertEqual(self.ctx.jobs.wait(r.json()["job"]["id"], timeout=20)["state"], "completed")

    def test_public_network_is_not_scanned(self):
        self.svc.collect = lambda: collected(iface={**IFACE, "ip": "8.8.8.8"})
        job, scan = self.scan()
        self.assertEqual(job["state"], "blocked", job)
        self.assertEqual((scan["status"], scan["error"]), ("failed", "not_private"))
        self.assertEqual(self.devices(), {})

    def test_vendor_lookup_sends_only_approved_ouis(self):
        self.scan()
        r = self.c.post("/lan/vendors/lookup", {})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        self.enable_outbound()
        r = self.c.post("/lan/vendors/lookup", {})
        self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_required"))
        req = r.json()["error"]["details"]["approval_request"]
        ouis = ["04:70:56", "10:5a:17", "cc:96:e5"]
        self.assertEqual(req["params"]["ouis"], ouis)
        self.transport.responses = [(200, {}, b"Arcadyan Corporation"), (404, {}, b"{}"), (200, {}, b"Dell Inc.")]
        r = self.c.post("/lan/vendors/lookup", {"approval_id": self.approve(ouis), "ouis": ouis})
        self.assertEqual(r.status, 202, r.body[:400])
        job = self.ctx.jobs.wait(r.json()["job"]["id"], timeout=20)
        self.assertEqual((job["state"], job["result"]), ("completed", {"looked_up": 3, "requested": 3}))
        self.assertEqual([s.target for s in self.transport.sent], ["/04:70:56", "/10:5a:17", "/cc:96:e5"])
        sent = repr([(s.target, s.headers, s.body) for s in self.transport.sent]).lower()
        self.assertFalse([m for m in FULL_MACS if m in sent])
        devs = self.devices()
        self.assertEqual((devs["192.168.1.1"]["vendor"], devs["192.168.1.1"]["vendor_status"]), ("Arcadyan Corporation", "found"))
        self.assertEqual(devs["192.168.1.179"]["vendor_status"], "not_found")
        self.assertEqual(devs["192.168.1.166"]["vendor"], "Dell Inc.")
        self.assertEqual(self.c.get("/lan/vendors/pending").json(), {"ouis": [], "outbound_enabled": True})

    def test_failed_lookup_stays_pending_and_approval_is_single_use(self):
        self.scan()
        self.enable_outbound()
        self.transport.responses = [(500, {}, b"oops")]
        apv = self.approve(["04:70:56"])
        r = self.c.post("/lan/vendors/lookup", {"approval_id": apv, "ouis": ["04:70:56"]})
        self.assertEqual(r.status, 202, r.body[:400])
        job = self.ctx.jobs.wait(r.json()["job"]["id"], timeout=20)
        self.assertEqual(job["result"], {"looked_up": 0, "requested": 1})
        self.assertIn("04:70:56", self.c.get("/lan/vendors/pending").json()["ouis"])
        r = self.c.post("/lan/vendors/lookup", {"approval_id": apv, "ouis": ["04:70:56"]})
        self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_invalid"))

    def test_rate_limit_stops_the_batch(self):
        self.scan()
        self.enable_outbound()
        self.transport.responses = [(429, {}, b"")]
        ouis = ["04:70:56", "10:5a:17"]
        r = self.c.post("/lan/vendors/lookup", {"approval_id": self.approve(ouis), "ouis": ouis})
        job = self.ctx.jobs.wait(r.json()["job"]["id"], timeout=20)
        self.assertEqual(job["state"], "partial")
        self.assertEqual(len(self.transport.sent), 1)

    def test_binder_rejects_unknown_oui(self):
        self.scan()
        self.enable_outbound()
        for ouis in (["aa:bb:cc"], ["86:8e:f9"], ["04:70:56", "04:70:56"]):
            r = self.c.post("/approvals", {"action": "lan.vendor_lookup", "target": {"scope": "lan"}, "params": {"ouis": ouis},
                                           "confirm": True})
            self.assertEqual(r.json()["error"]["code"], "validation_failed", ouis)


class ClassifyTest(unittest.TestCase):
    def dev(self, **kw):
        return {"open_ports": [], "randomized": False, "is_self": False, **kw}

    def test_cases(self):
        self.assertEqual(classify(self.dev(open_ports=[8009]), "Google, Inc.")["capture"], "microphone")
        self.assertEqual(classify(self.dev(), "Meta Platforms, Inc.")["capture"], "camera_or_microphone")
        self.assertEqual(classify(self.dev(is_self=True, open_ports=[554]), "Dell Inc."),
                         {"capture": "none", "severity": "info", "reasons": ["This PC"]})
        self.assertEqual(classify(self.dev(open_ports=[23]), None)["severity"], "high")
        self.assertEqual(classify(self.dev(), "Tuya Smart Inc.")["capture"], "camera_or_microphone")
        self.assertEqual(classify(self.dev(), "Acme Engineering GmbH")["capture"], "none")  # "ring" is matched as a word
        self.assertEqual(classify(self.dev(randomized=True), None)["capture"], "unknown")


if __name__ == "__main__":
    unittest.main()
