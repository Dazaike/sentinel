"""The server.py patch documented in docs/api/history.md §9 applies cleanly to the current server.py (anchors exist exactly
once) and the patched module compiles. Nothing is executed and server.py on disk is not modified."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

IMPORT_ANCHOR = "    def active_flags(mid, flags, table, engine): return flags\n"
IMPORT_ADD = """
try:  # sentinel.history observation recording; legacy behaviour is unchanged if unavailable
    from sentinel.history.hooks import record_live, record_live_error, record_module
except Exception:  # noqa: BLE001
    def record_live(app, procs, conns, ts): return False
    def record_live_error(app, message): return False
    def record_module(app, mid, result): return False
"""
LIVE_ANCHOR = """                LIVE.update(procs=plist, conns=conns, consent=consent, ts=now, error=None)
"""
LIVE_ADD = """            record_live(V1, plist, conns, now)
"""
ERROR_ANCHOR = """                LIVE["error"] = f"{type(e).__name__}: {e}"
"""
ERROR_ADD = """            record_live_error(V1, f"{type(e).__name__}: {e}")
"""
MODULE_ANCHOR = """    r["finished"] = datetime.now().isoformat(timespec="seconds")
    save_result(mid)
"""
MODULE_ADD = """    record_module(V1, mid, dict(r))
"""


def patched_source():
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8") as fh:
        src = fh.read()
    for anchor, add in ((IMPORT_ANCHOR, IMPORT_ADD), (LIVE_ANCHOR, LIVE_ADD), (ERROR_ANCHOR, ERROR_ADD), (MODULE_ANCHOR, MODULE_ADD)):
        if src.count(anchor) != 1:
            raise AssertionError(f"anchor not found exactly once: {anchor!r}")
        src = src.replace(anchor, anchor + add)
    return src


class ServerPatchTests(unittest.TestCase):
    def test_patch_applies_and_compiles(self):
        src = patched_source()
        compile(src, "server.py", "exec")
        self.assertIn("record_live(V1, plist, conns, now)", src)
        # the live hook runs after the snapshot is published, outside the lock
        i_update = src.index("LIVE.update(procs=plist")
        i_hook = src.index("record_live(V1, plist, conns, now)")
        self.assertLess(i_update, i_hook)
        line = next(ln for ln in src.splitlines() if "record_live(V1, plist" in ln)
        self.assertEqual(len(line) - len(line.lstrip()), 12)  # try-block level, not inside `with LOCK:`


if __name__ == "__main__":
    unittest.main()
