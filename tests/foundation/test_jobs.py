"""JobManager: completion, cancellation, timeouts, partial results, bounded queues, restart reconciliation, SSE."""
import http.client
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest

from sentinel.foundation.jobs import JobBlocked, JobType
from tests.support import AppEnv


def _echo(job):
    job.stage("echo", progress=None)
    job.stage("done", progress=1.0)
    return {"echo": job.params.get("x")}


def _blocker(release):
    def run(job):
        job.stage("waiting")
        job.partial({"seen": 1})
        while not release.wait(0.02):
            job.check()
        return {"released": True}
    return run


class JobTests(unittest.TestCase):
    def setUp(self):
        self.env = AppEnv(heavy_workers=1, heavy_queue=1, light_workers=2, sse_heartbeat_s=0.2).__enter__()
        self.jobs = self.env.ctx.jobs
        self.c = self.env.client
        self.release = threading.Event()
        self.jobs.register(JobType("test.echo", run=_echo, params_schema={"type": "object", "properties": {"x": {"type": "integer"}}},
                                   estimate=lambda p: {"seconds": None}))
        self.jobs.register(JobType("test.block", run=_blocker(self.release), pool="heavy", timeout_s=30))
        self.jobs.register(JobType("test.light_block", run=_blocker(self.release), pool="light", timeout_s=30))

    def tearDown(self):
        self.release.set()
        self.env.__exit__(None, None, None)

    def wait_state(self, jid, states, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.jobs.get(jid)
            if job["state"] in states:
                return job
            time.sleep(0.01)
        self.fail(f"job {jid} never reached {states}: {self.jobs.get(jid)['state']}")

    def test_complete_with_events(self):
        job, est = self.jobs.submit("test.echo", {"x": 7})
        self.assertEqual(job["state"], "queued")
        self.assertEqual(est, {"seconds": None})
        done = self.jobs.wait(job["id"])
        self.assertEqual(done["state"], "completed")
        self.assertEqual(done["result"], {"echo": 7})
        self.assertEqual(done["progress"], 1.0)
        evs = self.jobs.events(job["id"])
        self.assertEqual([e["seq"] for e in evs], list(range(1, len(evs) + 1)))
        self.assertEqual([(e["type"], e["data"].get("state") or e["data"].get("stage")) for e in evs],
                         [("state", "queued"), ("state", "running"), ("stage", "echo"), ("stage", "done"), ("state", "completed")])
        self.assertIsNone(evs[2]["data"]["progress"])  # unknown progress stays null
        self.assertEqual(self.jobs.events(job["id"], after=3)[0]["seq"], 4)

    def test_progress_must_be_measured_fraction(self):
        def bad(job):
            job.progress(42)
        self.jobs.register(JobType("test.bad_progress", run=bad))
        job, _ = self.jobs.submit("test.bad_progress")
        done = self.jobs.wait(job["id"])
        self.assertEqual(done["state"], "failed")
        self.assertEqual(done["error"]["code"], "internal")

    def test_cancel_running_is_cooperative_and_keeps_partial(self):
        job, _ = self.jobs.submit("test.block")
        self.wait_state(job["id"], {"running"})
        self.wait_until(lambda: self.jobs.get(job["id"])["partial"] is not None)
        r = self.c.post(f"/jobs/{job['id']}/cancel")
        self.assertEqual(r.status, 200)
        self.assertIn(r.json()["state"], ("cancel_requested", "cancelled"))
        done = self.jobs.wait(job["id"])
        self.assertEqual(done["state"], "cancelled")
        self.assertEqual(done["partial"], {"seen": 1})
        states = [e["data"]["state"] for e in self.jobs.events(job["id"]) if e["type"] == "state"]
        self.assertEqual(states, ["queued", "running", "cancel_requested", "cancelled"])
        r = self.c.post(f"/jobs/{job['id']}/cancel")
        self.assertEqual((r.status, r.json()["error"]["code"]), (409, "conflict"))

    def test_cancel_queued_never_runs(self):
        first, _ = self.jobs.submit("test.block")
        self.wait_state(first["id"], {"running"})
        queued, _ = self.jobs.submit("test.block")
        self.assertEqual(self.jobs.cancel(queued["id"])["state"], "cancelled")
        self.release.set()
        self.assertEqual(self.jobs.wait(first["id"])["state"], "completed")
        time.sleep(0.1)
        self.assertEqual(self.jobs.get(queued["id"])["state"], "cancelled")
        self.assertIsNone(self.jobs.get(queued["id"])["started_at"])

    def test_timeout_records_partial(self):
        stuck = threading.Event()

        def slow(job):
            job.partial({"step": 1})
            stuck.wait(5)  # ignores cancellation: the manager must still end the job at its deadline
            return {"late": True}
        self.jobs.register(JobType("test.slow", run=slow, timeout_s=0.3))
        job, _ = self.jobs.submit("test.slow")
        done = self.jobs.wait(job["id"], timeout=5)
        self.assertEqual(done["state"], "partial")
        self.assertEqual(done["error"]["code"], "timeout")
        self.assertEqual(done["partial"], {"step": 1})
        stuck.set()
        self.wait_until(lambda: any(e["type"] == "late_result_discarded" for e in self.jobs.events(job["id"])))
        self.assertIsNone(self.jobs.get(job["id"])["result"])

    def test_timeout_without_partial_fails(self):
        def spin(job):
            while True:
                job.check()
                time.sleep(0.01)
        self.jobs.register(JobType("test.spin", run=spin, timeout_s=0.2))
        job, _ = self.jobs.submit("test.spin")
        done = self.jobs.wait(job["id"], timeout=5)
        self.assertEqual((done["state"], done["error"]["code"]), ("failed", "timeout"))

    def test_blocked_and_failed(self):
        def blocked(job):
            raise JobBlocked("feature_unavailable", "tool not configured")

        def broken(job):
            raise RuntimeError("password=hunter2 exploded")
        self.jobs.register(JobType("test.blocked", run=blocked))
        self.jobs.register(JobType("test.broken", run=broken))
        a, _ = self.jobs.submit("test.blocked")
        b, _ = self.jobs.submit("test.broken")
        self.assertEqual(self.jobs.wait(a["id"])["state"], "blocked")
        fb = self.jobs.wait(b["id"])
        self.assertEqual(fb["state"], "failed")
        self.assertNotIn("hunter2", fb["error"]["message"])

    def test_error_never_stores_header_secrets(self):
        def leaky(job):
            raise ValueError("Invalid header value b'Bearer qa!LEAKED-key-value-0123\\r\\nX-Injected: 1'")
        self.jobs.register(JobType("test.leaky", run=leaky))
        job = self.jobs.wait(self.jobs.submit("test.leaky")[0]["id"])
        self.assertEqual(job["state"], "failed")
        self.assertNotIn("LEAKED", json.dumps(job["error"]) + json.dumps(self.jobs.events(job["id"])))

    def test_terminal_state_survives_a_database_lock(self):
        db = self.env.ctx.db
        db.busy_timeout_ms = 100  # connections are opened lazily per job/request, after this
        gate = threading.Event()
        self.jobs.register(JobType("test.gate", run=lambda job: gate.wait(10) and {"ok": True}, timeout_s=30))
        jid = self.jobs.submit("test.gate")[0]["id"]
        self.wait_state(jid, ("running",))
        ext = sqlite3.connect(db.path, isolation_level=None, timeout=5)
        try:
            ext.execute("BEGIN IMMEDIATE")
            gate.set()
            time.sleep(0.4)  # the worker's finish is now retrying against the lock
            r = self.c.post(f"/jobs/{jid}/cancel", {})
            self.assertEqual((r.status, r.json()["error"]["code"], r.header("Retry-After")), (503, "db_busy", "1"))
        finally:
            ext.execute("COMMIT")
            ext.close()
        self.assertEqual(self.jobs.wait(jid, timeout=5)["state"], "completed")

    def test_bounded_queue_rejects_when_full(self):
        running, _ = self.jobs.submit("test.block")
        self.wait_state(running["id"], {"running"})
        self.jobs.submit("test.block")  # fills the 1-slot heavy queue
        r_before = self.jobs.list()[1]
        with self.assertRaises(Exception) as cm:
            self.jobs.submit("test.block")
        self.assertEqual((cm.exception.code, cm.exception.status), ("queue_full", 429))
        self.assertEqual(self.jobs.list()[1], r_before)  # nothing half-created
        # the light pool is independent of the saturated heavy pool
        light, _ = self.jobs.submit("test.echo", {"x": 1})
        self.assertEqual(self.jobs.wait(light["id"])["state"], "completed")

    def test_params_validation_and_unknown_type(self):
        with self.assertRaises(Exception) as cm:
            self.jobs.submit("test.echo", {"x": "nope"})
        self.assertEqual(cm.exception.code, "validation_failed")
        with self.assertRaises(Exception) as cm:
            self.jobs.submit("test.unknown")
        self.assertEqual(cm.exception.code, "not_found")

    def test_http_job_routes_and_polling(self):
        job, _ = self.jobs.submit("test.echo", {"x": 3})
        self.jobs.wait(job["id"])
        r = self.c.get(f"/jobs/{job['id']}")
        self.assertEqual(r.json()["result"], {"echo": 3})
        lst = self.c.get("/jobs?state=completed").json()
        self.assertEqual(lst["items"][0]["id"], job["id"])
        self.assertNotIn("result", lst["items"][0])
        self.assertEqual(self.c.get("/jobs?state=bogus").status, 422)
        poll = self.c.get(f"/jobs/{job['id']}/events?after=2").json()
        self.assertEqual(poll["items"][0]["seq"], 3)
        self.assertTrue(poll["terminal"])
        self.assertEqual(poll["next_after"], poll["items"][-1]["seq"])

    def test_restart_reconciliation_marks_interrupted_without_resuming(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-restart-"))
        release = threading.Event()
        runs = []
        try:
            with AppEnv(data_dir=d, serve=False, heavy_workers=1, heavy_queue=4) as first:
                def run(job):
                    runs.append(job.job_id)
                    while not release.wait(0.02):
                        pass  # deliberately ignores cancellation (simulates a hung tool)
                    return {"done": True}
                first.ctx.jobs.register(JobType("test.hang", run=run, pool="heavy", timeout_s=60))
                a, _ = first.ctx.jobs.submit("test.hang")
                b, _ = first.ctx.jobs.submit("test.hang")
                self.wait_until(lambda: first.ctx.jobs.get(a["id"])["state"] == "running")
                # "crash": a new process opens the same data dir while the old one is still mid-job
                with AppEnv(data_dir=d, serve=False) as second:
                    resumed = []
                    second.ctx.jobs.register(JobType("test.hang", run=lambda job: resumed.append(job.job_id), pool="heavy"))
                    for jid in (a["id"], b["id"]):
                        j = second.ctx.jobs.get(jid)
                        self.assertEqual(j["state"], "interrupted")
                        self.assertEqual(j["error"]["code"], "interrupted")
                        previous = "running" if jid == a["id"] else "queued"
                        self.assertEqual(second.ctx.jobs.events(jid)[-1]["data"], {"state": "interrupted", "previous": previous})
                    time.sleep(0.5)
                    self.assertEqual(resumed, [])
                    release.set()
                    self.wait_until(lambda: any(e["type"] == "late_result_discarded" for e in second.ctx.jobs.events(a["id"])))
                    self.assertEqual(second.ctx.jobs.get(a["id"])["state"], "interrupted")
                    audit = [i["action"] for i in second.ctx.audit.list(category="job", limit=200)[0]]
                    self.assertEqual(audit.count("job.interrupted"), 2)
                self.assertEqual(runs, [a["id"]])
        finally:
            release.set()
            shutil.rmtree(d, ignore_errors=True)

    def wait_until(self, cond, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cond():
                return
            time.sleep(0.01)
        self.fail("condition not met")


class SSETests(unittest.TestCase):
    def setUp(self):
        self.env = AppEnv(sse_heartbeat_s=0.2, sse_max_streams=1).__enter__()
        self.jobs = self.env.ctx.jobs
        self.release = threading.Event()
        self.jobs.register(JobType("test.echo", run=_echo))
        self.jobs.register(JobType("test.block", run=_blocker(self.release), timeout_s=30))

    def tearDown(self):
        self.release.set()
        self.env.__exit__(None, None, None)

    def open(self, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.env.client.port, timeout=10)
        h = {"Accept": "text/event-stream", "X-Token": self.env.token}
        h.update(headers or {})
        conn.request("GET", "/api/v1" + path, headers=h)
        return conn, conn.getresponse()

    @staticmethod
    def read_events(resp, until="end"):
        events, cur, comments = [], {}, 0
        while True:
            line = resp.readline().decode("utf-8")
            if not line:
                return events, comments
            line = line.rstrip("\n")
            if line.startswith(":"):
                comments += 1
            elif line == "":
                if "data" in cur:
                    events.append(cur)
                    if cur.get("event") == until:
                        return events, comments
                cur = {}
            else:
                k, _, v = line.partition(": ")
                cur[k] = v

    def test_stream_replays_follows_and_ends(self):
        job, _ = self.jobs.submit("test.block")
        conn, resp = self.open(f"/jobs/{job['id']}/events")
        try:
            self.assertEqual(resp.status, 200)
            self.assertTrue(resp.getheader("Content-Type").startswith("text/event-stream"))
            time.sleep(0.5)  # at least one heartbeat while the job waits
            self.release.set()
            events, comments = self.read_events(resp)
        finally:
            conn.close()
        self.assertGreaterEqual(comments, 1)
        types = [e.get("event") for e in events]
        self.assertEqual(types[-1], "end")
        self.assertIn('"completed"', events[-1]["data"])
        ids = [int(e["id"]) for e in events if e.get("event") not in ("end",) and "id" in e]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(ids[0], 1)

    def test_last_event_id_resumes(self):
        job, _ = self.jobs.submit("test.echo")
        self.jobs.wait(job["id"])
        conn, resp = self.open(f"/jobs/{job['id']}/events", {"Last-Event-ID": "3"})
        try:
            events, _ = self.read_events(resp)
        finally:
            conn.close()
        self.assertEqual(int(events[0]["id"]), 4)

    def test_stream_requires_header_auth_and_rejects_token_in_url(self):
        job, _ = self.jobs.submit("test.echo")
        conn = http.client.HTTPConnection("127.0.0.1", self.env.client.port, timeout=10)
        conn.request("GET", f"/api/v1/jobs/{job['id']}/events?token={self.env.token}", headers={"Accept": "text/event-stream"})
        r = conn.getresponse()
        self.assertEqual(r.status, 401)
        self.assertIn(b"token_in_url", r.read())
        conn.close()
        conn, resp = self.open(f"/jobs/{job['id']}/events", {"X-Token": "wrong" * 8})
        self.assertEqual(resp.status, 401)
        conn.close()

    def test_stream_count_is_bounded(self):
        job, _ = self.jobs.submit("test.block")
        conn, resp = self.open(f"/jobs/{job['id']}/events")
        try:
            self.assertEqual(resp.status, 200)
            resp.readline()
            conn2, resp2 = self.open(f"/jobs/{job['id']}/events")
            self.assertEqual(resp2.status, 429)
            conn2.close()
        finally:
            self.release.set()
            self.read_events(resp)
            conn.close()


if __name__ == "__main__":
    unittest.main()
