"""Shared helpers for triage tests: app env with the static and triage packages, temp trees, harmless fixture files."""
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

import sentinel.staticanalysis as sa
import sentinel.triage as tr
from tests.staticanalysis.helpers import fake_sig_runner
from tests.support import AppEnv, FakeLegacyBridge
from tests.support.fakes import fake_connection, fake_process

PE_STUB = b"MZ" + b"\0" * 0x3A + (0x40).to_bytes(4, "little") + b"PE\0\0" + b"\0" * 200  # sniffs as a PE; not parseable


def make_link(link, target):
    """A directory symlink, or a junction when symlinks need privileges; None when neither can be created."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return link
    except (OSError, NotImplementedError):
        pass
    r = subprocess.run(["cmd", "/c", "mklink", "/J", link, target], capture_output=True)
    return link if r.returncode == 0 and os.path.isdir(link) else None


class TriageCase(unittest.TestCase):
    packages = (sa, tr)

    def make_legacy(self):
        return FakeLegacyBridge(live={"procs": [], "conns": [], "consent": [], "ts": 1767225600.0, "error": None, "defender": {}})

    def setUp(self):
        self.legacy = self.make_legacy()
        self.env = AppEnv(packages=list(self.packages), legacy=self.legacy).__enter__()
        self.addCleanup(self.env.__exit__, None, None, None)
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["triage"]
        self.ctx.services["staticanalysis"].signature.runner = fake_sig_runner()
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-triage-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.svc.locations = lambda: []  # never walk the real user profile

    # -- files

    def write(self, rel, data=b"x"):
        p = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def setting(self, key, value):
        self.ctx.settings.set(key, value)

    # -- api

    def start(self, kind, body, expect=202):
        r = self.c.post(f"/investigations/{kind}", body)
        self.assertEqual(r.status, expect, r.body)
        return r.json()

    def finish(self, started, timeout=60):
        job = self.ctx.jobs.wait(started["job"]["id"], timeout)
        self.assertIn(job["state"], ("completed", "partial", "failed", "cancelled", "blocked"), job)
        return job

    def search(self, query, scopes=(), **kw):
        started = self.start("search", {"query": query, **({"scopes": list(scopes)} if scopes else {})})
        return started, self.finish(started, **kw)

    def folder(self, path, **body):
        started = self.start("folder", {"path": path, **body})
        return started, self.finish(started)

    def hits(self, started, **q):
        qs = "&".join(f"{k}={v}" for k, v in q.items())
        r = self.c.get(f"/investigations/{started['investigation']['id']}/triage/hits?limit=200" + (f"&{qs}" if qs else ""))
        self.assertEqual(r.status, 200, r.body)
        return r.json()

    def files(self, started, **q):
        qs = "&".join(f"{k}={v}" for k, v in q.items())
        r = self.c.get(f"/investigations/{started['investigation']['id']}/triage/files?limit=200" + (f"&{qs}" if qs else ""))
        self.assertEqual(r.status, 200, r.body)
        return r.json()

    def evidence(self, started, kind=None):
        items, _ = self.ctx.evidence.list(investigation_id=started["investigation"]["id"], kind=kind, limit=200)
        return items

    def wait_state(self, job_id, state, timeout=20):
        import time
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.ctx.jobs.get(job_id, include_result=False)["state"] == state:
                return
            time.sleep(0.02)
        self.fail(f"job never reached {state}")


class BlockingLegacy(FakeLegacyBridge):
    """live_snapshot blocks until released, so a test can cancel a running job deterministically."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.entered, self.release = threading.Event(), threading.Event()

    def live_snapshot(self):
        self.entered.set()
        self.release.wait(10)
        return super().live_snapshot()


__all__ = ["TriageCase", "BlockingLegacy", "PE_STUB", "make_link", "fake_process", "fake_connection"]
