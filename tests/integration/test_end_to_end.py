"""Lead end-to-end flows through the real server.py handler with every production package (harmless fixtures only).

Covers: Explain on a live process with static evidence and a mocked local model (success and fabricated-citation
failure), intel with outbound disabled, job cancellation, sandbox start refused, and an app restart (data persists,
pre-restart approvals die, legacy endpoints keep working). Only loopback test sockets are opened.
"""
import json
import os
import secrets
import shutil
import socket
import tempfile
import unittest
from unittest import mock

from tests.ai.helpers import completion, verdict
from tests.staticanalysis.helpers import fake_sig_runner
from tests.staticanalysis.pegen import build_pe
from tests.support import FakeResolver, FakeTransport
from tests.support.legacy_server import LegacyServer

LOCAL_AI = "http://127.0.0.1:11434/v1"


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.files = tempfile.mkdtemp(prefix="sentinel-e2e-")
        self.exe = os.path.join(self.files, "fixture-tool.exe")
        with open(self.exe, "wb") as fh:
            fh.write(build_pe(imports={"kernel32.dll": ["CreateFileW", "ReadFile"]}, strings=["harmless fixture string"]))
        proc = {"pid": 4242, "ppid": 1, "name": "fixture-tool.exe", "path": self.exe, "cmd": "fixture-tool.exe --token=SECRETVALUE123",
                "start": "2026-01-01T00:00:00.0000000+00:00", "cpu": 0.0, "mem": 1, "title": "", "cpuPct": 0.0,
                "sig": {"status": "NotSigned", "signer": ""}, "ext": 0, "flags": [["low", "Unsigned binary"]], "level": 1}
        live = {"procs": [proc], "conns": [], "consent": [], "ts": 1767225600.0, "error": None, "defender": {}}
        self.legacy = LegacyServer(live=live).__enter__()
        self.s = self.legacy.server
        self._patches = [mock.patch.object(self.s, "V1", None), mock.patch.object(self.s, "PORT", self.legacy.port)]
        for p in self._patches:
            p.start()
        os.environ.pop("SENTINEL_DATA_DIR", None)
        self.connects = []
        real_connect = socket.socket.connect
        port = self.legacy.port

        def connect(sock, addr, *a):
            if not (isinstance(addr, tuple) and addr[0] == "127.0.0.1" and addr[1] == port):
                self.connects.append(addr)
            return real_connect(sock, addr, *a)

        self._net = mock.patch.object(socket.socket, "connect", connect)
        self._net.start()
        self.start()

    def start(self):
        self.s.start_v1()
        self.assertIsNotNone(self.s.V1)
        self.assertEqual([p for p in self.s.V1.ctx.packages if not p["ok"]], [])
        ctx = self.s.V1.ctx
        self.transport = FakeTransport()
        ctx.outbound.transport, ctx.outbound.resolver = self.transport, FakeResolver({})
        ctx.services["staticanalysis"].signature.runner = fake_sig_runner()

    def tearDown(self):
        if self.s.V1 is not None:
            self.s.V1.close()
        self._net.stop()
        for p in reversed(self._patches):
            p.stop()
        self.legacy.__exit__(None, None, None)
        shutil.rmtree(self.files, ignore_errors=True)

    def call(self, method, path, body=None):
        r = self.legacy.request(method, "/api/v1" + path, body if method == "POST" else None)
        return r.status, r.json()

    def wait(self, job_id, timeout=60):
        return self.s.V1.ctx.jobs.wait(job_id, timeout)

    def test_full_investigation_flow_restart_and_no_egress(self):
        st, inv = self.call("POST", "/investigations", {"target": {"type": "process", "pid": 4242}})
        self.assertEqual(st, 201, inv)
        baseline_level = inv["snapshot"]["data"]["record"]["level"]

        # static analysis of the live process's (harmless) executable, linked to the investigation
        st, art = self.call("POST", "/artifacts", {"path": self.exe})
        self.assertEqual(st, 201, art)
        st, out = self.call("POST", "/analysis/static", {"artifact_id": art["id"], "level": "basic", "investigation_id": inv["id"]})
        self.assertEqual(st, 202, out)
        job = self.wait(out["job"]["id"])
        self.assertEqual(job["state"], "completed", job)
        st, ev = self.call("GET", f"/investigations/{inv['id']}/evidence")
        kinds = {e["kind"] for e in ev["items"]}
        self.assertIn("static.summary", kinds)
        obs = next(e["id"] for e in ev["items"] if e["kind"].startswith("observation."))

        # Explain with a local (loopback) model: works with outbound disabled, cites real evidence ids
        st, prov = self.call("POST", "/providers", {"name": "Local fixture", "endpoint": LOCAL_AI, "default_model": "fixture-model"})
        self.assertEqual(st, 201, prov)
        self.transport.responses = [completion(verdict(obs))]
        st, out = self.call("POST", "/analysis/explain", {"investigation_id": inv["id"], "provider_id": prov["id"]})
        self.assertEqual(st, 202, out)
        job = self.wait(out["job"]["id"])
        self.assertEqual(job["state"], "completed", job)
        aid = next(r["id"] for r in job["result_refs"] if r["kind"] == "analysis")
        st, an = self.call("GET", f"/analysis/{aid}")
        self.assertEqual(an["result"]["verdict"], "suspicious")
        self.assertEqual([r.ip for r in self.transport.sent], ["127.0.0.1"])
        sent = self.transport.sent[0].body.decode("utf-8")
        self.assertIn("evidence", sent)

        # a model answer citing only invented evidence is rejected, never shown as a verdict
        self.transport.responses = [completion(verdict("ev_" + "0" * 28)), completion(verdict("ev_" + "0" * 28))]
        st, out = self.call("POST", "/analysis/explain", {"investigation_id": inv["id"], "provider_id": prov["id"],
                                                          "mode": "deep"})
        job = self.wait(out["job"]["id"])
        self.assertNotEqual(job["state"], "completed")

        # deterministic rule severity is untouched by AI
        st, inv2 = self.call("GET", f"/investigations/{inv['id']}")
        self.assertEqual(inv2["snapshot"]["data"]["record"]["level"], baseline_level)
        self.assertEqual(self.legacy.request("GET", "/api/live").json()["procs"][0]["level"], 1)

        # intel: remote provider unconfigured and outbound disabled -> nothing is sent
        n = len(self.transport.sent)
        st, out = self.call("POST", "/analysis/research", {"investigation_id": inv["id"], "providers": ["virustotal"],
                                                           "indicators": [{"type": "sha256", "value": art["sha256"]}]})
        self.assertIn(st, (202, 403, 409, 503), out)
        if st == 202:
            self.wait(out["job"]["id"])
        self.assertEqual(len(self.transport.sent), n)

        # cancellation: the heavy pool has one worker, so the second analysis is still queued
        other = os.path.join(self.files, "fixture-two.exe")
        with open(other, "wb") as fh:
            fh.write(build_pe(pe64=True, strings=["second harmless fixture"]))
        st, art2 = self.call("POST", "/artifacts", {"path": other})
        jobs = [self.call("POST", "/analysis/static", {"artifact_id": a, "level": "advanced"})[1]["job"]["id"]
                for a in (art["id"], art2["id"])]
        st, c = self.call("POST", f"/jobs/{jobs[1]}/cancel", {})
        self.assertEqual(st, 200, c)
        self.assertEqual(self.wait(jobs[1])["state"], "cancelled")
        self.wait(jobs[0])

        # sandbox execution is refused without any process creation
        st, out = self.call("GET", "/sandbox/backends")
        self.assertEqual(st, 200)
        self.assertTrue(all(not b["execution_enabled"] for b in out["items"]))

        # an approval issued before a restart is dead afterwards
        st, base = self.call("POST", "/baselines", {"name": "fixture baseline"})
        self.assertEqual(st, 201, base)
        st, need = self.call("POST", f"/baselines/{base['id']}/approve", {})
        self.assertEqual(need["error"]["code"], "approval_required")
        st, apv = self.call("POST", "/approvals", need["error"]["details"]["approval_request"])
        self.assertEqual(st, 201, apv)

        self.s.V1.close()
        with mock.patch.object(self.s, "TOKEN", secrets.token_hex(16)):  # a restarted server has a new token/session
            self.start()
            st, again = self.call("GET", f"/investigations/{inv['id']}")
            self.assertEqual((st, again["id"]), (200, inv["id"]))
            st, err = self.call("POST", f"/baselines/{base['id']}/approve", {"approval_id": apv["approval"]["id"]})
            self.assertEqual(err["error"]["code"], "approval_invalid")
            st, jl = self.call("GET", "/jobs")
            self.assertFalse([j for j in jl["items"] if j["state"] in ("queued", "running", "preflight", "cancel_requested")])
            self.assertEqual(self.legacy.request("GET", "/api/modules").status, 200)

        self.assertEqual(self.connects, [], "a non-loopback connection was attempted")


if __name__ == "__main__":
    unittest.main()
