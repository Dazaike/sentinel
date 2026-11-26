"""server.py hook functions: identity with no exceptions, hash-exact suppression, precedence of legacy exclusions,
re-enable on hash change, expiry, and no mutation of stored legacy results."""
import copy
import hashlib
import json
import os
import shutil
import time
from datetime import timedelta
import tempfile
import unittest
from unittest import mock

from sentinel.rules import hooks
from sentinel.rules.engine import ActiveException, ExceptionEngine
from sentinel.rules.hashing import LIVE_INLINE_BYTES, HashBudget, HashCache
from sentinel.foundation.util import iso
from tests.support import ManualClock, fake_connection, fake_process
from tests.support.legacy_server import LegacyServer


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Files:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="sentinel-rules-files-")

    def make(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class HookTestBase(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.a = self.files.make("a.exe", b"MZ fixture A")
        self.b = self.files.make("b.exe", b"MZ fixture B, different bytes")
        self.clock = ManualClock()
        self.engine = ExceptionEngine(self.clock, HashCache())

    def tearDown(self):
        self.files.close()

    def exc(self, rule_id, data, *, type_="rule_exception", days=30, **kw):
        self._n = getattr(self, "_n", 0) + 1
        return ActiveException(id=f"rexc_{self._n:028x}", rule_id=rule_id, type=type_, sha256=sha(data),
                               expires_at=iso(self.clock.now() + timedelta(days=days)), **kw)

    def procs(self):
        pa = fake_process(100, path=self.a, name="a.exe", flags=[["low", "Unsigned binary"], ["med", "Runs from a user-writable staging folder"]], level=2)
        pb = fake_process(200, path=self.b, name="b.exe", flags=[["low", "Unsigned binary"]], level=1)
        ca = fake_connection(100, flags=[["med", "Unsigned process talking to the internet"], ["low", "Uncommon remote port 4444"]], level=2)
        return [pa, pb], [ca]


class LiveHookTests(HookTestBase):
    def test_no_engine_or_no_exceptions_is_identity(self):
        procs, conns = self.procs()
        before = json.dumps([procs, conns])
        for engine in (None, self.engine):
            p2, c2 = hooks.apply_live(procs, conns, engine)
            self.assertIs(p2, procs)
            self.assertIs(c2, conns)
            self.assertEqual(json.dumps([p2, c2]), before)
        m = {"flags": [{"line": 0, "sev": "low", "why": "Unsigned executable", "section": "", "text": "k"}],
             "table": {"columns": ["Path"], "rows": [{"cells": [self.a], "flags": [("low", "Unsigned executable")], "level": 1, "key": "k"}]}}
        self.assertIs(hooks.apply_module("sigcheck", m, self.engine), m)
        self.assertIs(hooks.apply_module("sigcheck", m, None), m)

    def test_hash_exact_exception_suppresses_only_intended_rule_and_hash(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        procs, conns = self.procs()
        pristine = copy.deepcopy([procs, conns])
        p2, c2 = hooks.apply_live(procs, conns, self.engine)
        self.assertEqual([procs, conns], pristine, "inputs must not be mutated")
        a, b = p2
        self.assertEqual(a["flags"], [["med", "Runs from a user-writable staging folder"]])  # unrelated rule stays active
        self.assertEqual(a["level"], 2)
        self.assertEqual(a["baselineLevel"], 2)
        self.assertEqual(a["suppressedFlags"][0]["ruleId"], "proc.unsigned")
        self.assertEqual(a["suppressedFlags"][0]["why"], "Unsigned binary")
        self.assertTrue(a["suppressedFlags"][0]["exceptionId"].startswith("rexc_"))
        self.assertIs(b, procs[1], "another hash stays untouched")
        self.assertIs(c2[0], conns[0], "connection rules are different rules")

    def test_level_recomputed_and_baseline_kept(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture B, different bytes")])
        procs, conns = self.procs()
        p2, _ = hooks.apply_live(procs, conns, self.engine)
        self.assertEqual(p2[1]["flags"], [])
        self.assertEqual(p2[1]["level"], -1)
        self.assertEqual(p2[1]["baselineLevel"], 1)

    def test_connection_matches_through_owner_executable(self):
        self.engine.load([self.exc("conn.uncommon_port", b"MZ fixture A")])
        procs, conns = self.procs()
        p2, c2 = hooks.apply_live(procs, conns, self.engine)
        self.assertIs(p2[0], procs[0])
        self.assertEqual(c2[0]["flags"], [["med", "Unsigned process talking to the internet"]])
        self.assertEqual(c2[0]["suppressedFlags"][0]["ruleId"], "conn.uncommon_port")

    def test_changed_file_hash_reenables_rule(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        procs, conns = self.procs()
        self.assertIn("suppressedFlags", hooks.apply_live(procs, conns, self.engine)[0][0])
        with open(self.a, "wb") as fh:
            fh.write(b"MZ fixture A, now tampered with")
        p2, _ = hooks.apply_live(procs, conns, self.engine)
        self.assertIs(p2[0], procs[0])
        self.assertIn(["low", "Unsigned binary"], p2[0]["flags"])

    def test_missing_file_never_matches(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        procs, conns = self.procs()
        os.remove(self.a)
        p2, _ = hooks.apply_live(procs, conns, self.engine)
        self.assertIs(p2, procs)

    def test_legacy_exclusion_takes_precedence(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        procs, conns = self.procs()
        ex = procs[0]
        ex.update(excluded={"id": "e1", "kind": "process", "value": "a.exe"}, excludedFlags=ex["flags"], flags=[], level=-1)
        p2, _ = hooks.apply_live(procs, conns, self.engine)
        self.assertIs(p2[0], ex)
        self.assertNotIn("suppressedFlags", p2[0])

    def test_path_and_signer_conditions_only_narrow(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A", path=r"C:\Elsewhere\a.exe")])
        procs, conns = self.procs()
        self.assertIs(hooks.apply_live(procs, conns, self.engine)[0], procs)
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A", signer="Fixture Corp")])
        self.assertIs(hooks.apply_live(procs, conns, self.engine)[0], procs, "unsigned process has no verified signer")
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A", path=self.a)])
        self.assertIn("suppressedFlags", hooks.apply_live(procs, conns, self.engine)[0][0])

    def test_severity_adjustment_lowers_and_keeps_baseline(self):
        self.engine.load([self.exc("proc.staging_folder", b"MZ fixture A", type_="severity_adjustment", new_severity="low",
                                   baseline_severity="med")])
        procs, conns = self.procs()
        a = hooks.apply_live(procs, conns, self.engine)[0][0]
        self.assertIn(["low", "Runs from a user-writable staging folder"], a["flags"])
        self.assertEqual(a["level"], 1)
        self.assertEqual(a["baselineLevel"], 2)
        self.assertEqual(a["adjustedFlags"][0]["baselineSev"], "med")

    def test_expiry_restores_behavior(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A", days=1)])
        procs, conns = self.procs()
        self.assertIn("suppressedFlags", hooks.apply_live(procs, conns, self.engine)[0][0])
        self.clock.advance(86400 + 1)
        self.assertIs(hooks.apply_live(procs, conns, self.engine)[0], procs)

    def test_hook_call_is_recorded_for_feature_flag(self):
        hooks.apply_live([], [], self.engine)
        self.assertIn("live", self.engine.hooks_seen)

    def test_engine_state_faults_leave_flags_unchanged(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        procs, conns = self.procs()
        m = sigcheck_result([(self.a, "", "low", "Unsigned executable")])
        for attr in ("mark_hook", "has_active"):
            with mock.patch.object(self.engine, attr, side_effect=RuntimeError("engine fault")):
                self.assertIs(hooks.apply_live(procs, conns, self.engine)[0], procs)
                self.assertIs(hooks.apply_module("sigcheck", m, self.engine), m)
                self.assertIs(hooks.active_flags("sigcheck", m["flags"], m["table"], self.engine), m["flags"])

    def test_large_file_is_hashed_off_thread_and_matches_later(self):
        data = b"MZ" + b"\0" * (LIVE_INLINE_BYTES + 1)
        big = self.files.make("big.exe", data)
        self.engine.load([self.exc("proc.unsigned", data)])
        procs = [fake_process(500, path=big, name="big.exe", flags=[["low", "Unsigned binary"]], level=1)]
        self.assertIs(hooks.apply_live(procs, [], self.engine)[0], procs, "graded normally until hashed")
        deadline = time.monotonic() + 10
        while self.engine.hasher.sha256(big, budget=HashBudget(self.engine.hasher, 0, 0)) == (None, "pending"):
            self.assertLess(time.monotonic(), deadline, "background hash never finished")
            time.sleep(0.01)
        out = hooks.apply_live(procs, [], self.engine)[0][0]
        self.assertEqual(out["suppressedFlags"][0]["ruleId"], "proc.unsigned")
        self.assertEqual(self.engine.hasher.hashed, 1)


def sigcheck_result(rows_spec):
    rows, flags = [], []
    for i, (path, recorded, sev, why) in enumerate(rows_spec):
        key = f"{path} | Unsigned"
        rows.append({"cells": [path, "Unsigned", "", "", recorded], "flags": [(sev, why)], "level": {"med": 2, "low": 1}[sev], "key": key})
        flags.append({"line": i, "sev": sev, "why": why, "section": "", "text": key})
    return {"status": "done", "started": "2026-01-01T00:00:00", "finished": "2026-01-01T00:01:00", "text": "", "error": None,
            "elevated": False, "flags": flags, "table": {"columns": ["Path", "Verified", "Publisher", "Date", "SHA256"], "rows": rows}}


class ModuleHookTests(HookTestBase):
    def test_table_row_exception_with_recorded_hash(self):
        res = sigcheck_result([(self.a, sha(b"MZ fixture A").upper(), "med", "Unsigned executable in a staging folder"),
                               (self.b, sha(b"MZ fixture B, different bytes"), "med", "Unsigned executable in a staging folder")])
        res.update(counts={"high": 0, "med": 2, "low": 0, "info": 0}, top=list(res["flags"]))
        pristine = copy.deepcopy(res)
        self.engine.load([self.exc("sig.staging_unsigned", b"MZ fixture A")])
        out = hooks.apply_module("sigcheck", res, self.engine)
        self.assertEqual(res, pristine, "stored result must not be mutated")
        self.assertEqual(out["table"]["rows"][0]["flags"], [])
        self.assertEqual(out["table"]["rows"][0]["baselineLevel"], 2)
        self.assertEqual(out["table"]["rows"][0]["level"], -1)
        self.assertEqual(out["table"]["rows"][1], res["table"]["rows"][1])
        self.assertEqual([f["text"] for f in out["flags"]], [res["flags"][1]["text"]])
        self.assertEqual(out["suppressedFlags"][0]["ruleId"], "sig.staging_unsigned")
        self.assertEqual(out["suppressedCount"], 1)
        self.assertEqual(out["counts"]["med"], 1)
        self.assertEqual(len(out["top"]), 1)

    def test_recorded_hash_mismatch_does_not_match(self):
        res = sigcheck_result([(self.a, "0" * 63 + "1", "med", "Unsigned executable in a staging folder")])
        self.engine.load([self.exc("sig.staging_unsigned", b"MZ fixture A")])
        self.assertIs(hooks.apply_module("sigcheck", res, self.engine), res)

    def test_text_modules_untouched(self):
        self.engine.load([self.exc("proc.unsigned", b"MZ fixture A")])
        res = {"flags": [{"line": 0, "sev": "high", "why": "Non-default Winlogon shell", "section": "WINLOGON", "text": "Shell=x"}],
               "table": None}
        self.assertIs(hooks.apply_module("persistence", res, self.engine), res)

    def test_active_flags_for_module_summary(self):
        res = sigcheck_result([(self.a, "", "low", "Unsigned executable"), (self.b, "", "low", "Unsigned executable")])
        self.engine.load([self.exc("sig.unsigned", b"MZ fixture A")])
        kept = hooks.active_flags("sigcheck", res["flags"], res["table"], self.engine)
        self.assertEqual([f["text"] for f in kept], [res["flags"][1]["text"]])
        self.assertIs(hooks.active_flags("sigcheck", res["flags"], res["table"], None), res["flags"])


class RealServerWiringTests(HookTestBase):
    """The documented server.py wiring, simulated on the real legacy functions (no server.py edits)."""

    def test_module_detail_wiring_with_legacy_exclusions(self):
        res = sigcheck_result([(self.a, "", "med", "Unsigned executable in a staging folder"),
                               (self.b, "", "med", "Unsigned executable in a staging folder")])
        excl = [{"id": "e1", "kind": "finding", "value": f"{self.b} | Unsigned", "module": "sigcheck"}]
        with LegacyServer(res={"sigcheck": res}, excl=excl, start_http=False) as legacy:
            s = legacy.server
            detail = s.module_detail("sigcheck")
            baseline = json.dumps(detail, sort_keys=True)
            self.assertEqual(json.dumps(hooks.apply_module("sigcheck", detail, self.engine), sort_keys=True), baseline)
            self.engine.load([self.exc("sig.staging_unsigned", b"MZ fixture A"), self.exc("sig.unsigned", b"MZ fixture B, different bytes")])
            out = hooks.apply_module("sigcheck", s.module_detail("sigcheck"), self.engine)
            rows = {r["cells"][0]: r for r in out["table"]["rows"]}
            self.assertEqual(rows[self.a]["flags"], [])
            self.assertEqual(rows[self.a]["suppressedFlags"][0]["ruleId"], "sig.staging_unsigned")
            self.assertTrue(rows[self.b]["excluded"])  # legacy exclusion still applies and wins
            self.assertNotIn("suppressedFlags", rows[self.b])
            self.assertEqual(out["flags"], [])
            self.assertEqual(out["counts"]["med"], 0)
            self.assertEqual(json.dumps(s.RES["sigcheck"], sort_keys=True), json.dumps(res, sort_keys=True))

    def test_live_wiring_on_real_assessments(self):
        from tests.support.legacy_server import import_server
        s = import_server()
        p = {"pid": 7, "name": "a.exe", "path": self.a, "cmd": "", "start": "t", "sig": {"status": "NotSigned", "signer": ""}, "ext": 1}
        p["flags"] = s.assess_proc(p, p["sig"], 1)
        p["level"] = s.level(p["flags"])
        procs = [p]
        before = copy.deepcopy(procs)
        self.assertIs(hooks.apply_live(procs, [], self.engine)[0], procs)
        self.engine.load([self.exc("proc.unsigned_internet", b"MZ fixture A")])
        out = hooks.apply_live(procs, [], self.engine)[0][0]
        self.assertIn(("med", "Unsigned process with 1 internet connection(s)"), p["flags"])
        self.assertEqual(out["flags"], [f for f in p["flags"] if not f[1].startswith("Unsigned process")])
        self.assertEqual(out["suppressedFlags"][0]["why"], "Unsigned process with 1 internet connection(s)")
        self.assertEqual(procs, before)


if __name__ == "__main__":
    unittest.main()
