"""QA (Agent 10): legacy compatibility, server.py hooks, v1 failure isolation, migrations, restart, DB integrity,
monitoring latency. Uses the real server.py on temp dirs (``LegacyServer``); the PowerShell collector is faked and the
monitoring loops are never started (one ``live_loop`` iteration is driven by a patched ``time.sleep``).
"""
import copy
import json
import os
import shutil
import sqlite3
import statistics
import tempfile
import threading
import time
import unittest
from unittest import mock

from sentinel.app import DEFAULT_PACKAGES, build_app
from sentinel.foundation.context import AppConfig
from sentinel.foundation.jobs import JobType
from sentinel.rules.engine import ActiveException
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport
from tests.support.legacy_server import LegacyServer
from tests.staticanalysis.pegen import build_pe

SNAPSHOT = {
    "procs": [
        {"pid": 4242, "ppid": 1, "name": "fixture-sample.exe", "path": r"C:\Fixtures\fixture-sample.exe",
         "cmd": "fixture-sample.exe -enc AAAA", "start": "2026-01-01T00:00:00.0000000+00:00", "cpu": 0.0, "mem": 1024, "title": ""},
        {"pid": 4343, "ppid": 1, "name": "svchost.exe", "path": r"C:\Users\Public\svchost.exe",
         "cmd": "svchost.exe", "start": "2026-01-01T00:00:01.0000000+00:00", "cpu": 0.0, "mem": 1024, "title": ""}],
    "conns": [{"pid": 4242, "proto": "tcp", "la": "10.0.0.2", "lp": 50000, "ra": "10.0.0.9", "rp": 4444, "st": "Established"},
              {"pid": 4343, "proto": "tcp", "la": "0.0.0.0", "lp": 4444, "ra": "", "rp": 0, "st": "Listen"}],
    "consent": [],
}

AUTORUNS = {"status": "done", "started": "2026-01-01T01:00:00", "finished": "2026-01-01T01:05:00", "text": "",
            "flags": [{"line": 0, "sev": "high", "why": "VirusTotal: 5/70 engines", "section": "", "text": "Run | fixture"}],
            "table": {"columns": ["Entry Location", "Entry", "Image Path", "Signer", "VT detection", "SHA-256"],
                      "rows": [{"cells": ["HKCU\\Run", "fixture", r"C:\Fixtures\fixture.exe", "", "5|70", "0" * 64],
                                "flags": [["high", "VirusTotal: 5/70 engines"]], "level": 3}]}}


def close_v1(app):
    """Stop the history recorder before ``App.close()``: close() has no history hook, so ``db.close_all()`` can close
    the recorder thread's in-use connection (observed here as an interpreter access violation; finding QA-CLOSE)."""
    rec = getattr(app.ctx.services.get("history"), "recorder", None)
    if rec is not None:
        rec.stop(10)
    app.close()


class _ServerCase(unittest.TestCase):
    """server.py on a temp results dir with V1 initially None and loops never started."""

    def setUp(self):
        self.legacy = LegacyServer(res={"autoruns": copy.deepcopy(AUTORUNS)}).__enter__()
        self.s = self.legacy.server
        self.stopping = threading.Event()
        self._patches = [mock.patch.object(self.s, "V1", None), mock.patch.object(self.s, "PORT", self.legacy.port),
                         mock.patch.object(self.s, "STOPPING", self.stopping),
                         mock.patch.object(self.s, "PREV_CPU", {}),
                         mock.patch.object(self.s, "run_ps", lambda *a, **kw: json.dumps(SNAPSHOT)),
                         mock.patch.object(self.s.time, "sleep", lambda s: self.stopping.set()),
                         mock.patch.dict(os.environ, {}, clear=False)]
        for p in self._patches:
            p.start()
        os.environ.pop("SENTINEL_DATA_DIR", None)

    def tearDown(self):
        if self.s.V1 is not None:
            close_v1(self.s.V1)
        for p in reversed(self._patches):
            p.stop()
        self.legacy.__exit__(None, None, None)

    def one_iteration(self):
        self.stopping.clear()
        self.s.PREV_CPU.clear()
        self.s.live_loop()
        with self.s.LOCK:
            return copy.deepcopy({k: self.s.LIVE.get(k) for k in ("procs", "conns", "error")})


class HookIdentityTests(_ServerCase):
    def test_ok_hooks_are_identity_when_no_exception_is_active(self):
        before = self.one_iteration()
        mod_before = self.legacy.request("GET", "/api/module/autoruns").json()
        mods_before = self.legacy.request("GET", "/api/modules").json()
        self.s.start_v1()
        self.assertIsNotNone(self.s.V1)
        self.assertTrue(all(p["ok"] for p in self.s.V1.ctx.packages), self.s.V1.ctx.packages)
        after = self.one_iteration()
        self.assertIsNone(after["error"])
        self.assertEqual(before, after)  # byte-identical legacy grading with v1 + rules + history attached
        self.assertEqual(self.legacy.request("GET", "/api/module/autoruns").json(), mod_before)
        self.assertEqual(self.legacy.request("GET", "/api/modules").json(), mods_before)
        self.assertTrue(before["procs"][1]["flags"], "fixture should carry legacy flags")

    def test_finding_rules_hook_errors_break_live_publication(self):
        """QA-LEG: ``apply_live`` calls ``engine.mark_hook``/``engine.has_active`` outside its try/except, and server.py
        calls it inside live_loop's try block before ``LIVE.update``. Expected: any rules-engine failure leaves legacy
        grading published (hooks 'never break the monitoring loop'). Actual: the whole iteration is lost; LIVE keeps the
        previous procs and ``LIVE.error`` is set. Same for ``apply_module`` in module_detail (500/connection drop)."""
        self.s.start_v1()
        engine = self.s.V1.ctx.services["rules"].engine
        with mock.patch.object(engine, "has_active", side_effect=RuntimeError("engine fault")):
            live = self.one_iteration()
            self.assertIsNone(live["error"], live["error"])
            self.assertEqual([p["pid"] for p in live["procs"]], [4242, 4343])
            r = self.legacy.request("GET", "/api/module/autoruns")
            self.assertEqual(r.status, 200)

    def test_ok_history_hook_failure_never_breaks_live_loop(self):
        self.s.start_v1()
        rec = self.s.V1.ctx.services["history"].recorder
        with mock.patch.object(rec, "offer_live", side_effect=RuntimeError("recorder fault")):
            live = self.one_iteration()
        self.assertIsNone(live["error"])
        self.assertEqual(len(live["procs"]), 2)

    def test_ok_engine_find_failure_is_contained(self):
        self.s.start_v1()
        engine = self.s.V1.ctx.services["rules"].engine
        engine.load([ActiveException(id="exc_qa", rule_id="proc.unsigned", type="rule_exception", sha256="a" * 64)])
        with mock.patch.object(engine, "find", side_effect=RuntimeError("find fault")):
            live = self.one_iteration()
        self.assertIsNone(live["error"])
        self.assertEqual(len(live["procs"]), 2)

    def test_finding_v1_unavailable_503_lacks_request_id(self):
        """QA-HTTP: server.py's ``v1_dispatch`` answers 503 ``v1_unavailable`` with ``request_id: null`` and no
        ``X-Request-Id`` header. Expected (LEDGER §5): every /api/v1 response carries ``X-Request-Id`` and the envelope's
        ``request_id`` equals it. Actual: header missing, ``request_id`` null."""
        r = self.legacy.request("GET", "/api/v1/health")
        self.assertEqual(r.status, 503)
        rid = r.header("X-Request-Id")
        self.assertTrue(rid, r.headers)
        self.assertEqual(r.json()["error"]["request_id"], rid)

    def test_ok_v1_unavailable_when_db_is_corrupt_and_legacy_keeps_working(self):
        with open(os.path.join(self.legacy.tmp, "sentinel.db"), "wb") as f:
            f.write(b"this is not a sqlite database" * 100)
        self.s.start_v1()
        self.assertIsNone(self.s.V1)
        r = self.legacy.request("GET", "/api/v1/health")
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "v1_unavailable"))
        live = self.one_iteration()
        self.assertIsNone(live["error"])
        self.assertEqual(self.legacy.request("GET", "/api/live").status, 200)
        self.assertEqual(self.legacy.request("GET", "/api/modules").status, 200)

    def test_ok_startup_without_optional_tools_spawns_nothing(self):
        """start_v1 with an empty PATH and no configured tools: every package composes; no process is created."""
        import subprocess
        calls = []
        real = subprocess.Popen

        def spy(*a, **kw):
            calls.append(a[0] if a else kw.get("args"))
            return real(*a, **kw)

        with mock.patch.dict(os.environ, {"PATH": ""}), mock.patch.object(subprocess, "Popen", side_effect=spy):
            t0 = time.monotonic()
            self.s.start_v1()
            elapsed = time.monotonic() - t0
            self.assertIsNotNone(self.s.V1)
            self.assertTrue(all(p["ok"] for p in self.s.V1.ctx.packages), self.s.V1.ctx.packages)
            for path in ("/api/v1/tools", "/api/v1/deep/tools", "/api/v1/sandbox/backends", "/api/v1/features",
                         "/api/v1/health"):
                r = self.legacy.request("GET", path)
                self.assertEqual(r.status, 200, (path, r.body[:300]))
        self.assertEqual(calls, [])
        print(f"\n[QA-PERF] start_v1 (DEFAULT_PACKAGES, fresh DB) took {elapsed:.3f}s")


class MonitoringCostTests(unittest.TestCase):
    def test_finding_rules_hook_hashes_files_synchronously_on_live_loop(self):
        """QA-PERF: an accepted exception without an exact ``path`` (path is optional in the proposal schema) makes
        ``apply_live`` SHA-256 every process executable that carries the same rule flag, synchronously in live_loop
        (cache keyed by path/size/mtime, per-file cap 512 MiB). Expected: the monitoring hook stays well under the
        3 s live interval (bounded/off-thread hashing). Actual: measured below with 24 x 24 MiB fixtures."""
        from sentinel.rules.engine import ExceptionEngine
        from sentinel.rules.hooks import apply_live
        from sentinel.foundation.util import Clock
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-hash-"))
        try:
            procs = []
            blob = os.urandom(1 << 20) * 24
            for i in range(24):
                p = os.path.join(d, f"unsigned{i}.exe")
                with open(p, "wb") as f:
                    f.write(blob + bytes([i]))
                procs.append({"pid": 5000 + i, "name": f"unsigned{i}.exe", "path": p, "start": "x",
                              "sig": {"status": "NotSigned", "signer": ""}, "flags": [("low", "Unsigned binary")], "level": 1})
            engine = ExceptionEngine(Clock())
            engine.load([ActiveException(id="exc_qa", rule_id="proc.unsigned", type="rule_exception", sha256="b" * 64)])
            t0 = time.monotonic()
            apply_live(procs, [], engine)
            first = time.monotonic() - t0
            t0 = time.monotonic()
            apply_live(procs, [], engine)
            second = time.monotonic() - t0
            print(f"\n[QA-PERF] apply_live, 24 procs x 24 MiB, one pathless exception: first {first:.3f}s, cached {second:.4f}s,"
                  f" files hashed {engine.hasher.hashed}")
            self.assertLess(first, 0.25, f"live hook hashed {engine.hasher.hashed} files ({first:.2f}s) on the monitoring thread")
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_ok_hook_overhead_large_snapshot(self):
        """2000 processes / 4000 connections through apply_live (no active exception) + record_live."""
        with LegacyServer(start_http=False) as legacy:
            s = legacy.server
            with mock.patch.object(s, "V1", None), mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SENTINEL_DATA_DIR", None)
                with mock.patch.object(s, "PORT", 18765):
                    s.start_v1()
                try:
                    from sentinel.history.hooks import record_live
                    from sentinel.rules.hooks import apply_live, engine_for
                    procs = [{"pid": i, "name": f"p{i}.exe", "path": f"C:\\Fixtures\\p{i}.exe", "start": f"t{i}",
                              "flags": [["low", "Unsigned binary"]], "level": 1, "sig": None} for i in range(2000)]
                    conns = [{"pid": i % 2000, "ra": "10.0.0.9", "rp": 443, "st": "Established", "flags": [], "level": -1}
                             for i in range(4000)]
                    samples = []
                    for _ in range(20):
                        t0 = time.perf_counter()
                        pl, cl = apply_live(procs, conns, engine_for(s.V1))
                        record_live(s.V1, pl, cl, time.time())
                        samples.append(time.perf_counter() - t0)
                    print(f"\n[QA-PERF] apply_live+record_live, 2000 procs/4000 conns: median {statistics.median(samples)*1000:.2f} ms,"
                          f" max {max(samples)*1000:.2f} ms")
                    self.assertLess(max(samples), 0.05)
                finally:
                    close_v1(s.V1)


class LatencyUnderLoadTests(unittest.TestCase):
    def test_ok_api_live_latency_while_heavy_jobs_run(self):
        """Legacy /api/live latency while: 3 real static-analysis jobs (subprocess parser worker on a benign PE fixture),
        history ingest of large snapshots, and v1 GET traffic. Real numbers are printed. (CPU-bound in-process jobs are
        measured separately: tests/qa/perf_static_store_contention.py, finding QA-DB in the report.)"""
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-load-"))
        fixtures = []
        for i in range(3):
            p = os.path.join(d, f"fixture{i}.exe")
            with open(p, "wb") as f:
                f.write(build_pe(imports={"kernel32.dll": ["CreateFileW", "ReadFile"]}, strings=[f"fixture {i}".encode()] * 2000))
            fixtures.append(p)
        live = {"procs": [{"pid": i, "name": f"p{i}.exe", "path": f"C:\\Fixtures\\p{i}.exe", "start": f"t{i}", "flags": [],
                           "level": -1} for i in range(1500)], "conns": [], "consent": [], "ts": 5.0, "error": None, "defender": {}}
        try:
            with LegacyServer(live=live) as legacy:
                s = legacy.server
                with mock.patch.object(s, "V1", None), mock.patch.object(s, "PORT", legacy.port), \
                        mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("SENTINEL_DATA_DIR", None)
                    s.start_v1()
                    try:
                        self._measure(legacy, s, fixtures, live)
                    finally:
                        close_v1(s.V1)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def _measure(self, legacy, s, fixtures, live):
        from sentinel.history.hooks import record_live
        jobs = s.V1.ctx.jobs

        def burn(job):
            x = 0
            while True:
                for i in range(20000):
                    x += i * i
                job.check()

        jobs.register(JobType("qa.burn_light", run=burn, pool="light", timeout_s=60))
        baseline = []
        for _ in range(30):
            t0 = time.perf_counter()
            self.assertEqual(legacy.request("GET", "/api/live").status, 200)
            baseline.append(time.perf_counter() - t0)
        ids = []
        for p in fixtures:
            r = legacy.request("POST", "/api/v1/artifacts", {"path": p})
            self.assertEqual(r.status, 201, r.body)
            r = legacy.request("POST", "/api/v1/analysis/static", {"artifact_id": r.json()["id"], "level": "basic"})
            self.assertIn(r.status, (202, 429), r.body)
            if r.status == 202:
                ids.append(r.json()["job"]["id"])
        burners = []
        stop = threading.Event()

        def noise():
            while not stop.is_set():
                record_live(s.V1, live["procs"], [], time.time())
                legacy.request("GET", "/api/v1/jobs?limit=200")
                time.sleep(0.05)

        th = threading.Thread(target=noise, daemon=True)
        th.start()
        loaded = []
        try:
            for _ in range(60):
                t0 = time.perf_counter()
                self.assertEqual(legacy.request("GET", "/api/live").status, 200)
                loaded.append(time.perf_counter() - t0)
                time.sleep(0.03)
        finally:
            stop.set()
            th.join(5)
            for j in burners + ids:
                try:
                    jobs.cancel(j)
                except Exception:  # noqa: BLE001 - already terminal (409)
                    pass
        states = [jobs.wait(j, timeout=30)["state"] for j in ids]

        def q(v, p):
            v = sorted(v)
            return v[min(len(v) - 1, int(round(p * (len(v) - 1))))] * 1000

        print(f"\n[QA-PERF] /api/live (1500 procs) idle: p50 {q(baseline, .5):.1f} ms p95 {q(baseline, .95):.1f} ms "
              f"max {max(baseline)*1000:.1f} ms | under load (static jobs {states}, history ingest, "
              f"v1 polling): p50 {q(loaded, .5):.1f} ms p95 {q(loaded, .95):.1f} ms max {max(loaded)*1000:.1f} ms")
        self.assertLess(max(loaded), 1.0)


class MigrationRestartTests(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-mig-"))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _app(self, packages, **kw):
        cfg = AppConfig(data_dir=self.dir, port=0, token="t" * 32, **kw)
        return build_app(cfg, packages, legacy=FakeLegacyBridge(), protector=None, resolver=FakeResolver({}),
                         transport=FakeTransport([]))

    def test_ok_upgrade_existing_foundation_db_and_restart(self):
        app = self._app([], start_jobs=False)
        inv = app.ctx.investigations.create({"type": "process", "pid": 4242})
        app.ctx.jobs.register(JobType("qa.never", run=lambda job: None))
        jid = app.ctx.jobs.submit("qa.never")[0]["id"]  # queued, workers not started
        app.close()
        app = self._app(DEFAULT_PACKAGES, start_jobs=False)
        try:
            self.assertTrue(all(p["ok"] for p in app.ctx.packages), app.ctx.packages)
            self.assertEqual(app.ctx.investigations.get(inv["id"])["id"], inv["id"])
            job = app.ctx.jobs.get(jid)
            self.assertEqual(job["state"], "interrupted")  # never resumed
            self.assertTrue(os.listdir(os.path.join(self.dir, "backups")))  # pre-upgrade copy exists
            self.assertEqual(app.ctx.db.scalar("PRAGMA integrity_check"), "ok")
            self.assertEqual(app.ctx.db.query("PRAGMA foreign_key_check"), [])
            versions = [r["version"] for r in app.ctx.db.query("SELECT version FROM schema_migrations ORDER BY version")]
            self.assertEqual(versions, sorted(set(versions)))
            self.assertTrue(any(v >= 700 for v in versions))
        finally:
            app.close()
        n_backups = len(os.listdir(os.path.join(self.dir, "backups")))
        app = self._app(DEFAULT_PACKAGES, start_jobs=False)  # second restart: nothing pending, no new backup
        try:
            self.assertEqual(len(os.listdir(os.path.join(self.dir, "backups"))), n_backups)
            self.assertEqual(app.ctx.jobs.get(jid)["state"], "interrupted")
        finally:
            app.close()

    def test_finding_one_full_backup_per_package_on_every_upgrade(self):
        """QA-MIG: ``build_app`` calls ``db.migrate`` once per package and each call with pending versions writes a full
        SQLite backup. Expected: at most one pre-upgrade backup per startup and none for a brand-new database (nothing to
        back up); backups never pruned, and start_v1 runs before the legacy server binds. Actual: a fresh install writes
        one backup per package and an upgrade of an existing DB writes one full copy per package."""
        app = self._app(DEFAULT_PACKAGES, start_jobs=False)
        app.close()
        bdir = os.path.join(self.dir, "backups")
        fresh = sorted(os.listdir(bdir)) if os.path.isdir(bdir) else []
        self.assertEqual(fresh, [], f"fresh install wrote {len(fresh)} backups: {fresh}")

    def test_ok_failed_package_migration_isolated(self):
        import types
        bad = types.ModuleType("sentinel.qa_badpkg")
        bad.MIGRATIONS = [(150, "broken", "CREATE TABLE qa_x(a); THIS IS NOT SQL;")]
        app = self._app(["sentinel.ai", bad], start_jobs=False)
        try:
            st = {p["name"]: p["ok"] for p in app.ctx.packages}
            self.assertTrue(st["sentinel.ai"])
            self.assertFalse(st["sentinel.qa_badpkg"])
            self.assertIsNone(app.ctx.db.scalar("SELECT name FROM sqlite_master WHERE name='qa_x'"))
        finally:
            app.close()


class DbConcurrencyTests(unittest.TestCase):
    def test_ok_concurrent_http_writes_keep_db_consistent(self):
        with AppEnv(packages=DEFAULT_PACKAGES, resolver=FakeResolver({}), transport=FakeTransport([])) as env:
            c = env.client
            rev = c.get("/settings").json()["revision"]
            results, invs, errors = [], [], []

            def setter(i):
                r = c.post("/settings", {"key": "network.outbound_enabled", "value": False, "expected_revision": rev})
                results.append(r.status)

            def creator(i):
                for _ in range(5):
                    r = c.post("/investigations", {"target": {"type": "process", "pid": 4242}})
                    (invs if r.status == 201 else errors).append((r.status, r.body[:200]))

            ts = [threading.Thread(target=setter, args=(i,)) for i in range(16)] + \
                 [threading.Thread(target=creator, args=(i,)) for i in range(8)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
            self.assertEqual(errors, [])
            self.assertEqual(sorted(results).count(200), 1, results)  # optimistic concurrency: exactly one winner
            self.assertTrue(all(s in (200, 409) for s in results), results)
            self.assertEqual(len(invs), 40)
            db = env.ctx.db
            self.assertEqual(db.scalar("PRAGMA integrity_check"), "ok")
            self.assertEqual(db.query("PRAGMA foreign_key_check"), [])
            self.assertEqual(c.get("/investigations?limit=1").json()["page"]["total"], 40)


class JobLockTests(unittest.TestCase):
    def test_finding_lock_timeout_leaves_job_running_forever(self):
        """QA-DB: ``JobManager._execute`` cancels the job's timeout timer and then calls ``_finish`` outside any error
        handling; a ``sqlite3.OperationalError: database is locked`` (write lock held past busy_timeout, observed under
        GIL contention with static-analysis string inserts) escapes to ``_worker``, which only logs it. Expected: the job
        reaches a terminal state (retry, or failed/interrupted) and ``POST /jobs/:id/cancel`` answers with a typed error.
        Actual: the job stays ``running`` forever (cancel then leaves it ``cancel_requested`` forever, no worker owns it)
        and cancel during the lock returns 500 ``internal``. Reproduced here with busy_timeout lowered to 200 ms and an
        external connection holding ``BEGIN IMMEDIATE`` for 1 s."""
        with AppEnv() as env:
            db = env.ctx.db
            db.busy_timeout_ms = 200  # worker threads open their connection lazily, after this
            gate = threading.Event()
            env.ctx.jobs.register(JobType("qa.gate", run=lambda job: gate.wait(10) and {"ok": True}, pool="light", timeout_s=30))
            time.sleep(0.2)
            jid = env.ctx.jobs.submit("qa.gate")[0]["id"]
            deadline = time.monotonic() + 5
            while env.ctx.jobs.get(jid)["state"] != "running" and time.monotonic() < deadline:
                time.sleep(0.02)
            ext = sqlite3.connect(db.path, isolation_level=None, timeout=5)
            try:
                ext.execute("BEGIN IMMEDIATE")
                gate.set()
                time.sleep(1.0)
                during = env.client.post(f"/jobs/{jid}/cancel", {})
            finally:
                ext.execute("COMMIT")
                ext.close()
            final = env.ctx.jobs.wait(jid, timeout=3)
            self.assertIn(final["state"], ("completed", "failed", "cancelled", "interrupted"),
                          f"job stuck in {final['state']} after the lock was released")
            self.assertNotEqual(during.status, 500, during.body)


class WriteLockHoldTests(unittest.TestCase):
    def test_finding_static_store_holds_db_write_lock_under_gil_contention(self):
        """QA-DB: ``StaticService._store`` inserts every extracted string with ``executemany`` inside one ``BEGIN
        IMMEDIATE`` transaction. sqlite3 releases the GIL around each row's step, so with any CPU-bound Python thread
        running (here: one CPU-bound light job) each row waits for a GIL switch interval (~5 ms) while the database write
        lock is held. Expected: write lock held well under busy_timeout (10 s) regardless of other jobs. Actual: with
        1000 strings the hold is seconds; with the default ``static.strings_max`` = 20000 the probe measured 150.8 s
        (perf_static_store_contention.py), so every other writer (job state changes, history recorder, approvals, settings)
        fails with ``database is locked``."""
        from contextlib import contextmanager
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-qa-lock-"))
        try:
            p = os.path.join(d, "fixture.exe")
            with open(p, "wb") as f:
                f.write(build_pe(strings=[b"qa fixture string %06d" % i for i in range(1000)]))
            with AppEnv(packages=DEFAULT_PACKAGES, resolver=FakeResolver({}), transport=FakeTransport([])) as env:
                db, holds = env.ctx.db, []
                orig = db.transaction

                @contextmanager
                def timed():
                    outer = not getattr(db._local, "depth", 0)
                    with orig() as conn:
                        t0 = time.perf_counter()
                        try:
                            yield conn
                        finally:
                            if outer:
                                holds.append(time.perf_counter() - t0)

                db.transaction = timed

                def burn(job):
                    x = 0
                    while True:
                        for i in range(20000):
                            x += i * i
                        job.check()

                env.ctx.jobs.register(JobType("qa.burn", run=burn, pool="light", timeout_s=120))
                bid = env.ctx.jobs.submit("qa.burn")[0]["id"]
                try:
                    aid = env.client.post("/artifacts", {"path": p}).json()["id"]
                    jid = env.client.post("/analysis/static", {"artifact_id": aid, "level": "basic"}).json()["job"]["id"]
                    state = env.ctx.jobs.wait(jid, timeout=60)["state"]
                finally:
                    env.ctx.jobs.cancel(bid)
                    env.ctx.jobs.wait(bid, timeout=10)
                print(f"\n[QA-PERF] static basic (1000 strings) + 1 CPU-bound job: state {state}, longest write tx {max(holds):.2f}s")
                self.assertLess(max(holds), 1.0)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class CloseRaceTests(unittest.TestCase):
    def test_finding_app_close_while_history_recorder_writes_crashes_process(self):
        """QA-CLOSE: ``App.close()`` calls package ``close()`` hooks, ``jobs.shutdown`` and then ``db.close_all()``, which
        closes every thread's SQLite connection. The history package has no ``close()`` (the recorder only watches
        ``jobs._stopping`` and is never joined), so a recorder mid-transaction has its connection closed under it.
        Expected: close() stops/joins the recorder first; the process survives. Actual: the child process dies with a
        native crash (observed 0xC0000374 heap corruption / 0xC0000005 access violation, or ProgrammingError in the
        recorder log). server.py never calls V1.close() today (it exits via os._exit), so impact is tests/embedding."""
        import subprocess
        import sys
        child = os.path.join(os.path.dirname(os.path.abspath(__file__)), "close_race_child.py")
        try:
            r = subprocess.run([sys.executable, child], capture_output=True, timeout=120, cwd=os.getcwd(), shell=False)
        except subprocess.TimeoutExpired:
            self.fail("child hung for 120 s in App.close()/recorder shutdown")
        self.assertEqual(r.returncode, 0, f"child exit {r.returncode & 0xFFFFFFFF:#x}; stderr tail: {r.stderr[-400:]!r}")
        self.assertIn(b"survived", r.stdout)
        self.assertNotIn(b"history recorder failed", r.stderr, r.stderr[-400:])  # connection closed under the recorder


if __name__ == "__main__":
    unittest.main()
