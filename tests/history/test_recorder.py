"""Recorder: synthetic event streams (PID reuse, missing timestamps, duplicates, updated hash, expired exclusion), hook
latency and queue-full dropping."""
import threading
import time
import unittest

from sentinel.history import hooks
from sentinel.history.common import norm_ts, proc_key
from sentinel.history.recorder import Recorder, extract_items
from tests.history.helpers import SHA_A, SHA_B, conn, feed, history_env, proc, rec

START_A = "2026-01-01T00:00:00.0000000+00:00"
START_B = "2026-01-01T00:05:00.0000000+00:00"


def autoruns(sha, finished="2026-01-01T01:00:00", path=r"C:\Fixtures\sample.exe"):
    cols = ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"]
    row = {"cells": ["Sample", "Logon", r"HKCU\Run", "(Not verified) Fixture", "0|70", path, path, sha],
           "flags": [["low", "Unsigned"]], "level": 1, "key": r"Sample | Logon | HKCU\Run"}
    return {"status": "done", "started": "2026-01-01T00:59:00", "finished": finished, "text": "", "error": None,
            "elevated": True, "table": {"columns": cols, "rows": [row]},
            "flags": [{"line": 0, "sev": "low", "why": "Unsigned", "section": "", "text": row["key"]}]}


def kinds(env, **where):
    sql = "SELECT kind FROM hist_event" + (" WHERE " + " AND ".join(f"{k} = ?" for k in where) if where else "") + " ORDER BY seq"
    return [r["kind"] for r in env.ctx.db.query(sql, tuple(where.values()))]


class TimestampTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(norm_ts("2026-01-01T02:00:00.1234567+02:00"), ("2026-01-01T00:00:00.123Z", None))
        self.assertEqual(norm_ts(1767225600.0), ("2026-01-01T00:00:00.000Z", None))
        self.assertEqual(norm_ts("/Date(1767225600000)/"), ("2026-01-01T00:00:00.000Z", None))
        self.assertEqual(norm_ts(None), (None, "missing"))
        self.assertEqual(norm_ts(""), (None, "missing"))
        self.assertEqual(norm_ts("yesterday"), (None, "unparseable"))
        self.assertEqual(norm_ts(True), (None, "unparseable"))
        at, note = norm_ts("2026-01-01T01:00:00")
        self.assertEqual(note, "assumed_local_time")
        self.assertTrue(at.endswith("Z"))

    def test_identity_never_merges_on_pid_alone(self):
        self.assertNotEqual(proc_key(7, START_A), proc_key(7, START_B))
        k, q = proc_key(7, None, "a.exe", r"C:\a.exe")
        self.assertEqual(q, "pid_only")
        self.assertTrue(k.startswith("procx:7:"))
        self.assertNotEqual(k, proc_key(7, None, "b.exe", r"C:\b.exe")[0])


class StreamTests(unittest.TestCase):
    def test_pid_reuse_creates_new_identity(self):
        with history_env() as env:
            feed(env, [proc(4242, START_A, name="first.exe")])
            feed(env, [])  # first process exits
            feed(env, [proc(4242, START_B, name="second.exe", path=r"C:\Fixtures\second.exe")])
            rows = env.ctx.db.query("SELECT key, name, ended_at FROM hist_process WHERE pid = 4242 ORDER BY first_seen")
            self.assertEqual([r["name"] for r in rows], ["first.exe", "second.exe"])
            self.assertIsNotNone(rows[0]["ended_at"])
            ev = env.ctx.db.query("SELECT data FROM hist_event WHERE kind = 'process.first_seen' AND subject_key = ?", (rows[1]["key"],))
            self.assertIn("pid_previously_used_by", ev[0]["data"])
            self.assertIn("process.ended", kinds(env))
            # an investigation of the second process never claims the first one's history as its own
            env.legacy.live["procs"] = [proc(4242, START_B, name="second.exe", path=r"C:\Fixtures\second.exe")]
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            tl = env.client.get(f"/investigations/{inv}/timeline").json()
            first_key = rows[0]["key"]
            for it in tl["items"]:
                if it["relation"] == "same_identity" and it["process"]:
                    self.assertEqual(it["process"]["created"], START_B)
            reuse = [it for it in tl["items"] if (it["correlation"] or {}).get("basis") == "pid_reuse_different_process"]
            self.assertEqual(len(reuse), 1)
            self.assertIsNone(reuse[0]["relation"])
            hist = env.client.get(f"/investigations/{inv}/history").json()
            self.assertEqual([p["key"] for p in hist["pid_reuse"]], [first_key])
            self.assertEqual(hist["identity"]["quality"], "pid_created")

    def test_missing_timestamps(self):
        with history_env() as env:
            rec(env).process(("live", [proc(10, None, name="nostart.exe", path=r"C:\Fixtures\nostart.exe")], [], None))
            r = env.ctx.db.query_one("SELECT identity_quality, created FROM hist_process WHERE pid = 10")
            self.assertEqual(r["identity_quality"], "pid_only")
            e = env.ctx.db.query_one("SELECT at, at_quality FROM hist_event WHERE kind = 'process.first_seen'")
            self.assertEqual(e["at_quality"], "estimated")
            self.assertIsNotNone(e["at"])
            res = autoruns(SHA_A, finished=None)
            res["status"] = "done"
            rec(env).process_module("autoruns", res)
            s = env.ctx.db.query_one("SELECT at, at_quality FROM hist_event WHERE kind = 'scan.completed'")
            self.assertEqual((s["at"], s["at_quality"]), (None, "missing"))
            env.legacy.live["procs"] = [proc(10, None, name="nostart.exe", path=r"C:\Fixtures\nostart.exe")]
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 10}}).json()["id"]
            tl = env.client.get(f"/investigations/{inv}/timeline").json()
            self.assertEqual(tl["identity"]["quality"], "pid_only")
            self.assertTrue(any("creation time is unknown" in x for x in tl["limitations"]))
            self.assertFalse(any(i["relation"] == "same_identity" and i["history_ref"] for i in tl["items"]))
            # a finding whose scan has no finish time: the scan event is untimed and sorted after timed items
            env.legacy.modules["autoruns"] = res
            inv = env.client.post("/investigations", {"target": {"type": "finding", "module": "autoruns",
                                                                 "key": res["table"]["rows"][0]["key"]}}).json()["id"]
            tl = env.client.get(f"/investigations/{inv}/timeline").json()
            snap = next(i for i in tl["items"] if i["kind"] == "observation.finding")
            self.assertEqual(snap["at_quality"], "estimated")  # no collection time: snapshot time, marked estimated
            untimed = [i for i in tl["items"] if i["at"] is None]
            self.assertEqual([i["kind"] for i in untimed], ["scan.completed"])
            self.assertEqual(tl["items"][-1], untimed[0])
            self.assertEqual(untimed[0]["at_quality"], "missing")
            self.assertTrue(any("no timestamp" in x for x in tl["limitations"]))

    def test_duplicate_observations_and_throttle(self):
        with history_env() as env:
            env.ctx.settings.set("history.throttle_s", 30)
            for _ in range(5):
                feed(env, [proc()], [conn()], advance=3)
            self.assertEqual(kinds(env), ["process.first_seen", "connection.first_seen"])
            r = env.ctx.db.query_one("SELECT first_seen, last_seen FROM hist_process")
            self.assertEqual(r["first_seen"], r["last_seen"])  # unchanged + within throttle: no write
            feed(env, [proc()], [conn()], advance=30)
            r = env.ctx.db.query_one("SELECT first_seen, last_seen, seen_count FROM hist_process")
            self.assertGreater(r["last_seen"], r["first_seen"])
            self.assertEqual(r["seen_count"], 6)
            # the same module result recorded twice (hook + lazy module_raw) is stored once
            res = autoruns(SHA_A)
            self.assertIsNotNone(rec(env).process_module("autoruns", res))
            self.assertIsNone(rec(env).process_module("autoruns", res))
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_scan"), 1)

    def test_timeline_dedup_is_conservative(self):
        from sentinel.history.timeline import _dedup, _item
        a = _item(id="1", kind="k", history_ref="h1", _dedup=("k", "s", "d", "t", "proc:1:x"))
        b = _item(id="2", kind="k", history_ref="h2", _dedup=("k", "s", "d", "t", "proc:1:x"))
        c = _item(id="3", kind="k", history_ref="h3", _dedup=("k", "s", "d", "t", "proc:1:y"))  # other identity
        d = _item(id="4", kind="k", history_ref="h4", _dedup=("k", "s", "d", "t2", "proc:1:x"))  # other time
        out = _dedup([a, b, c, d])
        self.assertEqual([i["id"] for i in out], ["1", "3", "4"])
        self.assertEqual(out[0]["duplicates"], ["h2"])

    def test_updated_file_hash(self):
        with history_env() as env:
            feed(env, [proc()])
            rec(env).process_module("autoruns", autoruns(SHA_A, finished="2026-01-01T01:00:00"))
            feed(env, [proc(flags=[["med", "changed"]], level=2)])  # change forces a write; hash learned from the scan
            rec(env).process_module("autoruns", autoruns(SHA_B, finished="2026-01-02T01:00:00"))
            feed(env, [proc(flags=[["high", "changed again"]], level=3)])
            ks = kinds(env)
            self.assertIn("file.hash_changed", ks)
            self.assertIn("item.changed", ks)
            self.assertIn("process.hash_learned", ks)
            self.assertIn("process.hash_changed", ks)
            hc = env.ctx.db.query_one("SELECT data FROM hist_event WHERE kind = 'file.hash_changed'")
            self.assertIn(SHA_A, hc["data"])
            self.assertIn(SHA_B, hc["data"])
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            hist = env.client.get(f"/investigations/{inv}/history").json()
            self.assertEqual(sorted(v["sha256"] for v in hist["versions"]), sorted([SHA_A, SHA_B]))
            self.assertTrue(any(h["kind"] == "file.hash_changed" for h in hist["hash_changes"]))

    def test_expired_exclusion(self):
        excl = {"id": "x1", "kind": "process", "value": "sample.exe"}
        with history_env() as env:
            feed(env, [proc(flags=[], level=-1, excluded=excl, excludedFlags=[["low", "Unsigned binary"]])])
            row = env.ctx.db.query_one("SELECT flags, excluded FROM hist_process")
            self.assertEqual(row["flags"], "[]")
            self.assertIn("Unsigned binary", row["excluded"])  # original flags kept
            feed(env, [proc()])  # exclusion removed/expired: grading back
            ks = kinds(env)
            self.assertIn("process.exclusion_changed", ks)
            self.assertIn("process.flags_changed", ks)
            ev = env.ctx.db.query_one("SELECT summary FROM hist_event WHERE kind = 'process.exclusion_changed'")
            self.assertIn("no longer applies", ev["summary"])

    def test_rule_suppression_and_signature_changes(self):
        with history_env() as env:
            feed(env, [proc()])
            feed(env, [proc(flags=[], level=-1, baselineLevel=1, suppressedFlags=[{"sev": "low", "why": "Unsigned binary",
                                                                                 "ruleId": "proc.unsigned", "exceptionId": "rexc_1"}])])
            feed(env, [proc(sig={"status": "Valid", "signer": "Fixture Corp"}, flags=[], level=-1)])
            ks = kinds(env)
            self.assertIn("process.rule_exception_changed", ks)
            self.assertIn("process.signature_changed", ks)

    def test_connection_tracking(self):
        with history_env() as env:
            feed(env, [proc()], [conn()])
            feed(env, [proc()], [conn(host="c2.example.test")])
            feed(env, [proc()], [conn(host="c2.example.test", st="TimeWait")])
            c = env.ctx.db.query_one("SELECT proc_key, host, state FROM hist_conn")
            self.assertEqual(c["proc_key"], proc_key(4242, START_A)[0])
            self.assertEqual((c["host"], c["state"]), ("c2.example.test", "TimeWait"))
            self.assertEqual(kinds(env).count("connection.changed"), 2)

    def test_collection_gap(self):
        with history_env() as env:
            feed(env, [proc()])
            feed(env, [proc()], advance=3)
            feed(env, [proc()], advance=600)
            self.assertIn("monitor.gap", kinds(env))
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_coverage WHERE source = 'live'"), 2)
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
            tl = env.client.get(f"/investigations/{inv}/timeline").json()
            self.assertTrue(tl["gaps"])

    def test_error_tracking(self):
        with history_env() as env:
            feed(env, [proc()])
            rec(env).process(("error", "live", "JSONDecodeError: boom", env.ctx.clock.now().timestamp()))
            self.assertEqual(env.ctx.db.scalar("SELECT SUM(errors) FROM hist_coverage WHERE source = 'live'"), 1)
            self.assertIn("monitor.error", kinds(env))

    def test_scan_items_added_removed(self):
        with history_env() as env:
            r1 = autoruns(SHA_A, finished="2026-01-01T01:00:00")
            rec(env).process_module("autoruns", r1)
            self.assertNotIn("item.added", kinds(env))  # first scan is the reference, not "added"
            r2 = autoruns(SHA_A, finished="2026-01-02T01:00:00")
            r2["table"]["rows"][0]["key"] = "Other | Logon | HKCU\\Run"
            r2["table"]["rows"][0]["cells"][0] = "Other"
            rec(env).process_module("autoruns", r2)
            ks = kinds(env)
            self.assertIn("item.added", ks)
            self.assertIn("item.removed", ks)

    def test_text_module_items(self):
        res = {"status": "done", "finished": "2026-01-01T01:00:00", "text": "=== SERVICES ===\nsvc A\n--- x\n=== TASKS ===\ntask B\n",
               "flags": [{"line": 1, "sev": "med", "why": "w", "section": "SERVICES", "text": "svc A"}], "table": None}
        items, trunc = extract_items("persistence", res)
        self.assertFalse(trunc)
        self.assertEqual([(i["category"], i["level"]) for i in items], [("service", 2), ("scheduled_task", -1)])

    def test_recording_disabled(self):
        with history_env() as env:
            env.ctx.settings.set("history.recording_enabled", False)
            feed(env, [proc()])
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process"), 0)

    def test_watchlist_hits_local_only(self):
        with history_env() as env:
            r = env.client.post("/watchlists", {"name": "c2", "kind": "ip", "value": "203.0.113.10"})
            self.assertEqual(r.status, 201, r.body)
            feed(env, [proc()], [conn()])
            hits = env.client.get("/watchlists/hits").json()
            self.assertEqual(len(hits["items"]), 1)
            self.assertFalse(hits["items"][0]["retroactive"])
            feed(env, [proc()], [conn()])  # same subject again: one hit only
            self.assertEqual(len(env.client.get("/watchlists/hits").json()["items"]), 1)
            # retroactive match against what was already recorded
            r = env.client.post("/watchlists", {"name": "exe", "kind": "path", "value": r"C:\Fixtures\sample.exe"})
            self.assertEqual(r.json()["retroactive_hits"], 1)
            r = env.client.post("/watchlists", {"name": "bad", "kind": "host", "value": "*"})
            self.assertEqual(r.status, 422)
            r = env.client.post("/watchlists", {"name": "bad", "kind": "path", "value": r"C:\Users\*"})
            self.assertEqual(r.status, 422)


class HookTests(unittest.TestCase):
    def test_hooks_are_inert_without_app(self):
        self.assertFalse(hooks.record_live(None, [], [], 0))
        self.assertFalse(hooks.record_module(None, "tasks", {}))
        self.assertFalse(hooks.record_live_error(None, "x"))

        class Broken:
            @property
            def ctx(self):
                raise RuntimeError("boom")
        self.assertFalse(hooks.record_live(Broken(), [], [], 0))

    def test_hook_latency_and_drop_when_full(self):
        with history_env() as env:
            app = env.app
            r = rec(env)
            r.stop()  # no consumer: the queue fills up and further calls must drop, not block
            r.min_interval_s = 0.0
            procs = [proc(pid=i, start=START_A) for i in range(300)]
            conns = [conn(pid=i) for i in range(300)]
            n = 5000
            durations = []
            for _ in range(n):
                t0 = time.perf_counter()
                hooks.record_live(app, procs, conns, 1767225600.0)
                durations.append(time.perf_counter() - t0)
            durations.sort()
            self.assertLess(max(durations), 0.05)
            self.assertLess(durations[int(n * 0.99)], 0.001, "p99 hook latency must stay under 1 ms")
            self.assertLess(sum(durations) / n, 0.001)
            self.assertEqual(r.stats["accepted"], r.q.maxsize)
            self.assertEqual(r.stats["dropped_full"], n - r.q.maxsize)
            # module hook also drops when full
            self.assertFalse(hooks.record_module(app, "tasks", {"status": "done"}))

    def test_hook_throttle_and_worker(self):
        with history_env() as env:
            app = env.app
            r = rec(env)
            self.assertTrue(r.alive)
            self.assertTrue(hooks.record_live(app, [proc()], [conn()], env.ctx.clock.now().timestamp()))
            self.assertFalse(hooks.record_live(app, [proc()], [conn()], env.ctx.clock.now().timestamp()))  # within min interval
            self.assertEqual(r.stats["dropped_throttled"], 1)
            self.assertTrue(r.drain())
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process"), 1)
            feats = env.client.get("/features").json()["features"]
            self.assertTrue(feats["history.recording"]["enabled"])

    def test_hook_concurrent_callers_never_block(self):
        with history_env() as env:
            r = rec(env)
            r.stop()
            r.min_interval_s = 0.0
            worst = []

            def caller():
                m = 0.0
                for _ in range(500):
                    t0 = time.perf_counter()
                    hooks.record_live(env.app, [], [], 0)
                    m = max(m, time.perf_counter() - t0)
                worst.append(m)
            ts = [threading.Thread(target=caller) for _ in range(4)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(10)
            self.assertEqual(len(worst), 4)
            self.assertLess(max(worst), 0.05)
            self.assertEqual(r.stats["accepted"] + r.stats["dropped_full"] + r.stats["dropped_throttled"], 2000)

    def test_worker_survives_bad_input(self):
        with history_env() as env:
            r = rec(env)
            r.process(("live", [{"pid": "nope"}, None, 5], [None, {"pid": None}], "garbage"))
            r.process(("module", "autoruns", {"status": "done", "table": {"columns": ["a"], "rows": [None, {"cells": None}]}}, "t"))
            self.assertEqual(r.stats["errors"], 0)
            self.assertTrue(r.alive)

    def test_standalone_recorder_no_thread(self):
        with history_env() as env:
            r = Recorder(env.ctx, start=False)
            self.assertFalse(r.alive)
            self.assertTrue(r.offer_live([], [], 0))


class ShutdownTests(unittest.TestCase):
    def test_app_close_stops_and_joins_worker(self):
        with history_env() as env:
            r = rec(env)
            self.assertTrue(r.alive)
        self.assertFalse(r.alive)  # App.close() -> HistoryService.close() joined the worker before db.close_all()

    def test_close_aborts_batch_in_progress_and_rolls_back(self):
        with history_env() as env:
            svc = env.ctx.services["history"]
            r = svc.recorder
            started = threading.Event()
            original = r._process_proc

            def slow(*a, **kw):
                started.set()
                r._stop.wait(5)  # hold the batch open (inside its transaction) until close() is requested
                return original(*a, **kw)

            r._process_proc = slow
            self.assertTrue(r.offer_live([proc(pid=i, start=START_A) for i in range(50)], [], env.ctx.clock.now().timestamp()))
            self.assertTrue(started.wait(5))
            t0 = time.monotonic()
            svc.close()
            self.assertLess(time.monotonic() - t0, 5)
            self.assertFalse(r.alive)
            self.assertEqual(r.stats["errors"], 0)
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process"), 0)  # aborted batch rolled back
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_coverage"), 0)
            self.assertEqual(r._procs, {})
            # the recorder can still be driven synchronously (stop only aborts the worker thread)
            feed(env, [proc()])
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM hist_process"), 1)


if __name__ == "__main__":
    unittest.main()
