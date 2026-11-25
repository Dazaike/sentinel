"""Shared helpers for static-analysis tests: app env, fake signature runner, Popen spy, temp files."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import sentinel.staticanalysis as sa
from sentinel.staticanalysis.runner import RunResult
from tests.support import AppEnv, FakeResolver, FakeTransport


def sig_doc(status="NotSigned", sig_type="None", signer=None, timestamper=None, ok=True):
    return {"ok": ok, "status": status, "status_message": "fixture", "signature_type": sig_type, "is_os_binary": False,
            "signer": signer, "timestamper": timestamper}


def fake_sig_runner(doc=None, calls=None):
    """Signature runner seam: records argv and returns a canned Get-AuthenticodeSignature JSON line."""
    payload = json.dumps(doc or sig_doc()).encode()

    def run(argv, timeout_s):
        if calls is not None:
            calls.append(list(argv))
        return RunResult(0, payload, b"")
    return run


class PopenSpy:
    """Records every argv handed to subprocess.Popen while still running it (used to prove what was executed)."""

    def __init__(self):
        self.calls = []
        self._real = subprocess.Popen

    def __enter__(self):
        spy = self

        def popen(args, *a, **kw):
            spy.calls.append({"argv": list(args) if isinstance(args, (list, tuple)) else args, "shell": kw.get("shell", False)})
            return spy._real(args, *a, **kw)
        self._patch = mock.patch.object(subprocess, "Popen", side_effect=popen)
        self._patch.start()
        return self

    def __exit__(self, *exc):
        self._patch.stop()


class TempDir:
    def __init__(self):
        self.path = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-static-"))

    def write(self, name, data):
        p = os.path.join(self.path, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def cleanup(self):
        shutil.rmtree(self.path, ignore_errors=True)


class StaticTestCase(unittest.TestCase):
    """AppEnv with the static package, fake outbound seams and a fake signature runner."""

    env_config = {}

    def setUp(self):
        self.transport, self.resolver = FakeTransport(), FakeResolver({})
        self.env = AppEnv(packages=[sa], transport=self.transport, resolver=self.resolver, **self.env_config).__enter__()
        self.addCleanup(self.env.__exit__, None, None, None)
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["staticanalysis"]
        self.sig_calls = []
        self.svc.signature.runner = fake_sig_runner(calls=self.sig_calls)
        self.tmp = TempDir()
        self.addCleanup(self.tmp.cleanup)

    def register(self, name, data):
        r = self.c.post("/artifacts", {"path": self.tmp.write(name, data)})
        self.assertEqual(r.status, 201, r.body)
        return r.json()

    def analyze(self, artifact_id, level="basic", investigation_id=None, timeout=60):
        body = {"artifact_id": artifact_id, "level": level}
        if investigation_id:
            body["investigation_id"] = investigation_id
        r = self.c.post("/analysis/static", body)
        self.assertEqual(r.status, 202, r.body)
        return self.ctx.jobs.wait(r.json()["job"]["id"], timeout)

    def static(self, artifact_id):
        r = self.c.get(f"/artifacts/{artifact_id}/static")
        self.assertEqual(r.status, 200, r.body)
        return r.json()

    def assert_no_network(self):
        self.assertEqual(self.transport.sent, [])
        self.assertEqual(self.resolver.calls, [])
        self.assertEqual(self.ctx.audit.list(category="outbound")[1], 0)
