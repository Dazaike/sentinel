"""Lead integration: rule exceptions accepted through /api/v1 take effect in server.py's legacy grading (ledger D8)."""
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from tests.support.legacy_server import LegacyServer


def sigcheck_result(paths):
    rows = []
    flags = []
    for i, p in enumerate(paths):
        key = f"{p} | Unsigned"
        rows.append({"cells": [p, "Unsigned", "", "", ""], "flags": [["med", "Unsigned executable in a staging folder"]],
                     "level": 2, "key": key})
        flags.append({"line": i, "sev": "med", "why": "Unsigned executable in a staging folder", "section": "", "text": key})
    return {"status": "done", "started": "2026-01-01T00:00:00", "finished": "2026-01-01T00:01:00", "text": "", "error": None,
            "elevated": False, "flags": flags, "table": {"columns": ["Path", "Verified", "Publisher", "Date", "SHA256"], "rows": rows}}


class RulesServerWiringTests(unittest.TestCase):
    def setUp(self):
        self.files = tempfile.mkdtemp(prefix="sentinel-wiring-")
        self.a = os.path.join(self.files, "a.exe")
        self.b = os.path.join(self.files, "b.exe")
        for p, data in ((self.a, b"MZ harmless fixture A"), (self.b, b"MZ harmless fixture B")):
            with open(p, "wb") as fh:
                fh.write(data)
        self.sha_a = hashlib.sha256(b"MZ harmless fixture A").hexdigest()
        self.legacy = LegacyServer(res={"sigcheck": sigcheck_result([self.a, self.b])}).__enter__()
        self.s = self.legacy.server
        self._patches = [mock.patch.object(self.s, "V1", None), mock.patch.object(self.s, "PORT", self.legacy.port),
                         mock.patch("sentinel.app.DEFAULT_PACKAGES", ("sentinel.rules",))]
        for p in self._patches:
            p.start()
        os.environ.pop("SENTINEL_DATA_DIR", None)
        self.s.start_v1()
        self.assertIsNotNone(self.s.V1)
        self.assertTrue(all(p["ok"] for p in self.s.V1.ctx.packages), self.s.V1.ctx.packages)

    def tearDown(self):
        if self.s.V1 is not None:
            self.s.V1.close()
        for p in reversed(self._patches):
            p.stop()
        self.legacy.__exit__(None, None, None)
        shutil.rmtree(self.files, ignore_errors=True)

    def v1(self, method, path, body=None):
        r = self.legacy.request(method, "/api/v1" + path, body if body is not None or method == "GET" else {})
        return r.status, r.json()

    def module(self):
        return self.legacy.request("GET", "/api/module/sigcheck").json()

    def test_accepted_exception_suppresses_only_target_row_then_rollback_restores(self):
        before = self.module()
        stored = json.dumps(self.s.RES["sigcheck"], sort_keys=True)
        self.assertEqual(before["counts"]["med"], 2)

        st, prop = self.v1("POST", "/rule-proposals", {"proposal": {
            "type": "rule_exception", "rule_id": "sig.staging_unsigned", "match": {"sha256": self.sha_a},
            "expires_in_days": 7, "rationale": "harmless fixture"}, "source": {"kind": "user"}})
        self.assertEqual(st, 201, prop)
        st, pv = self.v1("POST", f"/rule-proposals/{prop['id']}/preview", {})
        self.assertEqual(st, 200, pv)
        preview = pv["preview"]
        self.assertEqual(preview["affected"]["current"], 1)

        # no approval -> refused, grading unchanged
        st, err = self.v1("POST", f"/rule-proposals/{prop['id']}/accept", {"preview_id": preview["id"]})
        self.assertEqual(err["error"]["code"], "approval_required")
        self.assertEqual(self.module()["counts"]["med"], 2)

        st, apv = self.v1("POST", "/approvals", {"action": "rules.accept", "target": {"proposal_id": prop["id"]},
                                                 "params": {"preview_id": preview["id"]}, "confirm": True})
        self.assertIn(st, (200, 201), apv)
        approval_id = apv["approval"]["id"]
        st, acc = self.v1("POST", f"/rule-proposals/{prop['id']}/accept", {"approval_id": approval_id, "preview_id": preview["id"]})
        self.assertEqual(st, 200, acc)

        after = self.module()
        rows = {r["cells"][0]: r for r in after["table"]["rows"]}
        self.assertEqual(rows[self.a]["flags"], [])
        self.assertEqual(rows[self.a]["suppressedFlags"][0]["ruleId"], "sig.staging_unsigned")
        self.assertEqual(rows[self.b]["flags"], [["med", "Unsigned executable in a staging folder"]])  # other hash untouched
        self.assertEqual(after["counts"]["med"], 1)
        summary = next(m for m in self.legacy.request("GET", "/api/modules").json() if m["id"] == "sigcheck")
        self.assertEqual(summary["counts"]["med"], 1)
        self.assertEqual(json.dumps(self.s.RES["sigcheck"], sort_keys=True), stored)  # stored result never rewritten

        # replayed approval is refused
        st, err = self.v1("POST", f"/rule-proposals/{prop['id']}/accept", {"approval_id": approval_id, "preview_id": preview["id"]})
        self.assertNotEqual(st, 200)

        # a changed file hash re-enables the rule
        with open(self.a, "ab") as fh:
            fh.write(b" changed")
        os.utime(self.a, ns=(1, 1))
        rows = {r["cells"][0]: r for r in self.module()["table"]["rows"]}
        self.assertEqual(rows[self.a]["flags"], [["med", "Unsigned executable in a staging folder"]])
        with open(self.a, "wb") as fh:
            fh.write(b"MZ harmless fixture A")

        exc_id = acc["exception"]["id"]
        st, apv = self.v1("POST", "/approvals", {"action": "rules.rollback", "target": {"exception_id": exc_id}, "params": {},
                                                 "confirm": True})
        self.assertIn(st, (200, 201), apv)
        st, rb = self.v1("POST", f"/rules/{exc_id}/rollback", {"approval_id": apv["approval"]["id"]})
        self.assertEqual(st, 200, rb)
        self.assertEqual(json.dumps(self.module(), sort_keys=True), json.dumps(before, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
