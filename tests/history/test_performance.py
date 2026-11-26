"""Query performance on a synthetic dataset (numbers reported in docs/api/history.md §11).

Dataset: 300 live processes + 400 connections per snapshot, 400 snapshots at 3 s with 3% process churn per tick (PID
reuse included), flag flips, 5 autoruns scans of 400 rows. Bounds are generous (CI noise); the printed numbers are
what the docs quote.
"""
import os
import random
import sys
import time
import unittest

from tests.history.helpers import feed, history_env, rec
from tests.history.test_recorder import autoruns
from tests.support import fake_connection, fake_process

TICKS = int(os.environ.get("SENTINEL_HISTORY_PERF_TICKS", "400"))


def _scan(n, gen):
    res = autoruns(f"{gen:02x}" * 32, finished=f"2026-01-0{gen + 1}T12:00:00")
    base = res["table"]["rows"][0]
    rows = []
    for i in range(n):
        r = {**base, "cells": list(base["cells"]), "key": f"Entry{i} | Logon | HKCU\\Run"}
        r["cells"][0] = f"Entry{i}"
        r["cells"][5] = fr"C:\Fixtures\autorun{i}.exe"
        r["cells"][7] = (f"{(i + gen * (i % 7 == 0)) % 256:02x}" * 32)
        rows.append(r)
    res["table"]["rows"] = rows
    return res


class PerformanceTests(unittest.TestCase):
    def test_synthetic_dataset(self):
        rnd = random.Random(7)
        with history_env() as env:
            env.ctx.settings.set("history.throttle_s", 60)
            r = rec(env)
            procs = {}
            next_pid = 1000
            for i in range(300):
                procs[i] = fake_process(pid=next_pid, start=f"2026-01-01T00:00:{i % 60:02d}.{i:07d}+00:00", ppid=1000 + (i // 10),
                                        name=f"p{i}.exe", path=fr"C:\Fixtures\p{i}.exe")
                next_pid += 4
            batch = []
            for t in range(TICKS):
                for i in rnd.sample(range(300), 9):  # churn: new process in the slot, sometimes reusing an old PID
                    pid = rnd.choice([procs[i]["pid"], next_pid])
                    next_pid += 4
                    procs[i] = fake_process(pid=pid, start=f"2026-01-01T{1 + t // 60:02d}:{t % 60:02d}:00.{i:07d}+00:00",
                                            ppid=procs[(i + 1) % 300]["pid"], name=f"p{i}.exe", path=fr"C:\Fixtures\p{i}.exe")
                if t % 10 == 0:
                    j = rnd.randrange(300)
                    procs[j] = {**procs[j], "flags": [["med", "flip"]] if procs[j]["flags"] == [["low", "Unsigned binary"]]
                                else [["low", "Unsigned binary"]]}
                plist = list(procs.values())
                conns = [fake_connection(pid=plist[k % 300]["pid"], lp=40000 + k, ra=f"203.0.113.{k % 250}",
                                         host=f"h{k % 50}.example.test") for k in range(400)]
                t0 = time.perf_counter()
                feed(env, plist, conns)
                batch.append(time.perf_counter() - t0)
                if t % (TICKS // 5) == 0:
                    r.process_module("autoruns", _scan(400, t // (TICKS // 5)))
            db = env.ctx.db
            sizes = {t: db.scalar(f"SELECT COUNT(*) FROM {t}") for t in ("hist_process", "hist_conn", "hist_event", "hist_item",
                                                                        "hist_file_version", "hist_coverage")}
            target = list(procs.values())[0]
            env.legacy.live["procs"] = [target]
            env.legacy.live["conns"] = []
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": target["pid"]}}).json()["id"]

            def timed(fn, n=5):
                ds = []
                for _ in range(n):
                    t0 = time.perf_counter()
                    out = fn()
                    ds.append(time.perf_counter() - t0)
                ds.sort()
                return ds[len(ds) // 2] * 1000, out

            res = {}
            res["timeline"], tl = timed(lambda: env.client.get(f"/investigations/{inv}/timeline?limit=200"))
            res["history"], _ = timed(lambda: env.client.get(f"/investigations/{inv}/history"))
            res["graph_d2_l100"], g = timed(lambda: env.client.get(f"/investigations/{inv}/graph?depth=2&limit=100"))
            res["graph_d4_l500"], _ = timed(lambda: env.client.get(f"/investigations/{inv}/graph?depth=4&limit=500"))
            res["baseline_create"], b = timed(lambda: env.client.post("/baselines", {"name": "perf"}), n=3)
            bid = b.json()["id"]
            res["baseline_compare"], _ = timed(lambda: env.client.post(f"/baselines/{bid}/compare", {}), n=3)
            res["export_html"], _ = timed(lambda: env.client.post(f"/investigations/{inv}/export", {"format": "html"}), n=3)
            res["detectors_health"], _ = timed(lambda: env.client.get("/detectors/health"))
            res["storage"], _ = timed(lambda: env.client.get("/storage"))
            self.assertEqual(tl.status, 200)
            self.assertEqual(g.status, 200)
            batch.sort()
            res["worker_batch_p50"] = batch[len(batch) // 2] * 1000
            res["worker_batch_p95"] = batch[int(len(batch) * 0.95)] * 1000
            print(f"\n[history perf] ticks={TICKS} sizes={sizes}", file=sys.stderr)
            print("[history perf] " + ", ".join(f"{k}={v:.1f}ms" for k, v in res.items()), file=sys.stderr)
            for k, v in res.items():
                self.assertLess(v, 5000, k)


if __name__ == "__main__":
    unittest.main()
