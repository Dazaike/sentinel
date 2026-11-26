"""Child process for test_qa_legacy.CloseRaceTests (run as a script, never imported by discovery).

Builds the history package on a temp dir, hands the recorder a large synthetic snapshot, then calls App.close() while
the recorder thread is still writing. Exit code 0 and the line ``survived`` mean no crash.
"""
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import sentinel.history as history  # noqa: E402
from tests.support import AppEnv  # noqa: E402

for i in range(10):
    env = AppEnv(packages=[history], serve=False).__enter__()
    rec = env.ctx.services["history"].recorder
    procs = [{"pid": n, "name": f"p{n}.exe", "path": f"C:\\Fixtures\\p{n}.exe", "start": f"t{n}-{i}", "flags": [],
              "level": -1} for n in range(5000)]
    rec.offer_live(procs, [], time.time())
    time.sleep(0.05)
    env.app.close(timeout=0.01)
    time.sleep(0.5)
    shutil.rmtree(env.data_dir, ignore_errors=True)
print("survived", flush=True)
