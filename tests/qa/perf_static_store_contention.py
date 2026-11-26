"""QA (Agent 10) measurement script, not a unit test (slow: ~2.5 min).

Longest SQLite write transaction during one static-analysis job (benign generated PE, 20000 distinct strings = the
default ``static.strings_max``), with 0 and then 1 CPU-bound Python job running beside it.

    python tests/qa/perf_static_store_contention.py
"""
import os
import shutil
import sys
import tempfile
import time
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sentinel.app import DEFAULT_PACKAGES  # noqa: E402
from sentinel.foundation.jobs import JobType  # noqa: E402
from tests.staticanalysis.pegen import build_pe  # noqa: E402
from tests.support import AppEnv, FakeResolver, FakeTransport  # noqa: E402


def burn(job):
    x = 0
    while True:
        for i in range(20000):
            x += i * i
        job.check()


def main(n_strings=20000):
    d = tempfile.mkdtemp(prefix="sentinel-qa-perf-")
    p = os.path.join(d, "fixture.exe")
    with open(p, "wb") as f:
        f.write(build_pe(strings=[b"qa fixture string %06d" % i for i in range(n_strings)]))
    try:
        for burners in (0, 1):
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
                env.ctx.jobs.register(JobType("qa.burn", run=burn, pool="light", timeout_s=600))
                bids = [env.ctx.jobs.submit("qa.burn")[0]["id"] for _ in range(burners)]
                aid = env.client.post("/artifacts", {"path": p}).json()["id"]
                t0 = time.perf_counter()
                jid = env.client.post("/analysis/static", {"artifact_id": aid, "level": "basic"}).json()["job"]["id"]
                job = env.ctx.jobs.wait(jid, timeout=600)
                wall = time.perf_counter() - t0
                for b in bids:
                    env.ctx.jobs.cancel(b)
                n = env.ctx.db.scalar("SELECT COUNT(*) FROM static_strings")
                print(f"burners={burners} job={job['state']} wall={wall:.2f}s longest write tx={max(holds):.2f}s strings={n}")
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
