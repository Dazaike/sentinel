"""QA phase 3 (Agent 10): fix-round re-verification for static/deep (QA-01, QA-31, QA-32, QA-33, QA-34, QA-35) and rules
(QA-06, QA-08, QA-09, QA-25, QA-26, high-severity rules not exceptable).

``test_ok_*`` = verified fixed / correct behaviour (must pass). ``test_finding_*`` = a new problem; asserts the correct
behaviour and fails now. Fixtures are synthetic (``tests/staticanalysis/pegen.py``, fake tool/signature/Ghidra runners);
no sample is executed, nothing touches the network.
"""
import json
import mmap
import os
import random
import threading
import time
import types
import unittest
from unittest import mock

from sentinel.rules import hooks
from sentinel.rules.hashing import HashBudget, HashCache
from sentinel.staticanalysis import peparse
from sentinel.staticanalysis import service as static_service
from sentinel.staticanalysis.runner import RunResult
from tests.deep.helpers import ART_FUNCTIONS, DeepTestCase, Gate, reference_pe, sig_doc
from tests.qa.test_qa_rules import A_BYTES, RulesQaBase, sha as rsha
from tests.qa.test_qa_static_deep import flip_last_byte, overlapped_sections, rewrite_same_size, sha
from tests.staticanalysis import pegen
from tests.support import fake_process

STALE = "artifact is now"


def _wait_until(pred, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


# ==================================================================================================== QA-31
class EntropyAmplificationFixQa(unittest.TestCase):
    def _scan(self, data):
        scanned = [0]
        real = peparse._histogram

        def counting(mv, a, b):
            scanned[0] += max(0, b - a)
            return real(mv, a, b)
        with mock.patch.object(peparse, "_histogram", counting):
            t0 = time.perf_counter()
            doc = peparse.analyze(data)
            dt = time.perf_counter() - t0
        return scanned[0] / len(data), dt, doc

    def test_ok_overlapping_sections_scan_each_byte_a_bounded_number_of_times(self):
        """QA-31: 96 section headers mapping the whole file. The phase-1 test counted bytes through ``peparse.entropy``,
        which the section path no longer calls, so this counts at the histogram primitive instead."""
        data96 = overlapped_sections(2 * 1024 * 1024)
        data1 = overlapped_sections(2 * 1024 * 1024, nsec=1)
        ratio96, t96, doc = self._scan(data96)
        ratio1, t1, _ = self._scan(data1)
        t96 = min(t96, self._scan(data96)[1])
        t1 = min(t1, self._scan(data1)[1])
        secs = doc["pe"]["sections"]
        self.assertEqual(len(secs), 96)
        self.assertTrue(all(s["entropy"] is not None for s in secs))
        self.assertEqual(len({s["entropy"] for s in secs}), 1)  # identical ranges, identical entropy
        self.assertLessEqual(ratio96, 4.0, f"histogrammed {ratio96:.1f}x the file size")
        self.assertLessEqual(ratio96, ratio1 + 0.01)
        self.assertLess(t96, 4 * t1 + 0.2, f"96 sections {t96:.3f}s vs 1 section {t1:.3f}s")

    def test_ok_span_entropies_equal_per_span_reference_with_gaps_overlaps_and_empties(self):
        rng = random.Random(31)
        buf = bytes(rng.randrange(256) for _ in range(6000)) + b"\0" * 2000
        for _ in range(400):
            spans = []
            for _ in range(rng.randrange(1, 14)):
                a = rng.randrange(0, len(buf) + 1)
                r = rng.random()
                b = a if r < 0.1 else (rng.randrange(0, a + 1) if r < 0.2 else rng.randrange(a, len(buf) + 1))
                spans.append((a, b))
            if rng.random() < 0.3:
                spans.append(spans[0])  # exact duplicate header
            want = [peparse.entropy(buf, [(a, b)]) if b > a else None for a, b in spans]
            self.assertEqual(peparse.span_entropies(buf, spans), want, spans)

    def test_ok_per_section_entropy_still_reported_for_normal_pe(self):
        data = pegen.build_pe(imports=pegen.HARMLESS_IMPORTS, strings=["section entropy fixture"], overlay=b"\x90" * 64)
        doc = peparse.analyze(data)
        secs = doc["pe"]["sections"]
        self.assertTrue(secs)
        for s in secs:
            start = min(s["raw_offset"] & ~0x1FF, len(data))
            end = min(start + s["raw_size"], len(data))
            want = peparse.entropy(data, [(start, end)]) if end > start else None
            self.assertEqual(s["entropy"], want, s["name"])


# ==================================================================================================== static / deep app
class StaticFixRoundQa(DeepTestCase):
    def setUp(self):
        super().setUp()
        self.tooldir = os.path.join(self.tmp.path, "tools")
        os.makedirs(self.tooldir)
        self.tool_hook = None
        self.static.tools.runner = self._tool_runner

    def _tool_runner(self, argv, **kw):
        if "--version" in argv:
            return RunResult(0, b"capa v7.0.1\n", b"")
        if self.tool_hook:
            self.tool_hook(argv)
        return RunResult(0, json.dumps({"meta": {}, "rules": {}}).encode(), b"", contained=True)

    def make_capa(self):
        p = os.path.join(self.tooldir, "capa.exe")
        with open(p, "wb") as fh:
            fh.write(pegen.build_pe(strings=["fake capa tool"]))
        self.assertEqual(self.c.post("/tools/capa/config", {"path": p}).status, 200)
        r = self.c.post("/tools/capa/test", {})
        self.assertEqual(self.wait(r.json()["job"]["id"])["state"], "completed")

    def register_in_subdir(self, data, sub="case", name="sample.exe"):
        d = os.path.join(self.tmp.path, sub)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name)
        with open(p, "wb") as fh:
            fh.write(data)
        r = self.c.post("/artifacts", {"path": p})
        self.assertEqual(r.status, 201, r.body)
        return r.json()

    def submit(self, aid, level="basic"):
        r = self.c.post("/analysis/static", {"artifact_id": aid, "level": level})
        self.assertEqual(r.status, 202, r.body)
        return r.json()["job"]["id"]

    def run_static(self, aid, level="basic"):
        return self.wait(self.submit(aid, level))

    def assert_unpinned(self, path):
        """The pin handle is released: the file can be renamed back and forth and opened for writing."""
        os.rename(path, path + ".moved")
        os.rename(path + ".moved", path)
        with open(path, "r+b"):
            pass

    # -- QA-32 / QA-33: pinned bytes ----------------------------------------------------------------------------------

    def test_ok_qa32_tool_reads_registered_bytes_and_file_cannot_be_swapped_while_pinned(self):
        self.make_capa()
        art = self.register_in_subdir(reference_pe())
        attempts = {}

        def hook(argv):
            path = argv[-1]
            for name, fn in (("rewrite", lambda: rewrite_same_size(path, lambda b: b[:-16] + b"EVIL-SWAPPED-IN!")),
                             ("delete", lambda: os.remove(path)),
                             ("rename_file", lambda: os.rename(path, path + ".x")),
                             ("rename_parent", lambda: os.rename(os.path.dirname(path), os.path.dirname(path) + "_x"))):
                try:
                    fn()
                    attempts[name] = "succeeded"
                except OSError:
                    attempts[name] = "denied"
            with open(path, "rb") as fh:  # analysis tools read with read sharing: still allowed
                attempts["seen"] = sha(fh.read())
        self.tool_hook = hook
        job = self.run_static(art["id"], "advanced")
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(attempts, {"rewrite": "denied", "delete": "denied", "rename_file": "denied",
                                    "rename_parent": "denied", "seen": art["sha256"]})
        self.assert_unpinned(art["path"])

    def test_ok_qa33_signature_observed_on_pinned_registered_bytes(self):
        art = self.register_in_subdir(reference_pe())
        seen = {}

        def runner(argv, timeout_s):
            import base64
            path = base64.b64decode(argv[argv.index("-PathB64") + 1]).decode()
            try:
                rewrite_same_size(path, lambda b: b[:-16] + b"SIGNED-LOOKALIKE")
                seen["write"] = "succeeded"
            except OSError:
                seen["write"] = "denied"
            with open(path, "rb") as fh:
                seen["sha"] = sha(fh.read())
            return RunResult(0, json.dumps(sig_doc("Valid", "Authenticode")).encode(), b"")
        self.static.signature.runner = runner
        job = self.run_static(art["id"])
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(seen, {"write": "denied", "sha": art["sha256"]})
        st = self.c.get(f"/artifacts/{art['id']}/static").json()
        self.assertTrue(any("locked against writes" in x for x in st["signature"]["limitations"]), st["signature"])
        self.assert_unpinned(art["path"])

    def test_ok_pin_coexists_with_readers_and_read_only_mappings(self):
        """artifact_in_use must not block analysis when another process merely reads the file (share-read/write
        handle plus a read-only section, as an AV scanner or an image loader holds). Manual probe on this host
        (not automated, no sample run): open_pinned also succeeds on the image of a running copy of a system binary."""
        art = self.register_in_subdir(reference_pe())
        fh = open(art["path"], "rb")
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            job = self.run_static(art["id"])
        finally:
            mm.close()
            fh.close()
        self.assertEqual(job["state"], "completed", job)

    def test_ok_open_writer_gives_typed_artifact_in_use_without_marking_artifact_changed(self):
        art = self.register_in_subdir(reference_pe())
        with open(art["path"], "r+b"):
            job = self.run_static(art["id"])
        self.assertNotIn(job["state"], ("completed", "partial"), job)
        self.assertEqual(job["error"]["code"], "conflict", job)
        self.assertEqual(job["error"]["details"]["reason"], "artifact_in_use", job)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}").json()["status"], "valid")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/static").json()["status"], "failed")
        self.assert_unpinned(art["path"])
        self.assertEqual(self.run_static(art["id"])["state"], "completed")  # cache hit path also pins and succeeds
        self.assert_unpinned(art["path"])

    def test_ok_pin_released_when_a_step_inside_it_fails(self):
        art = self.register_in_subdir(reference_pe())

        def boom(argv, timeout_s):
            raise RuntimeError("signature runner failure (synthetic)")
        self.static.signature.runner = boom
        self.wait(self.submit(art["id"]))
        self.assert_unpinned(art["path"])
        self.static.signature.runner = self._sig_runner
        with mock.patch.object(self.ctx.artifacts, "revalidate", side_effect=RuntimeError("revalidate failure")):
            self.wait(self.submit(art["id"]))
        self.assert_unpinned(art["path"])

    # -- QA-01: batched store -------------------------------------------------------------------------------------------

    def _strings_pe(self):
        return pegen.build_pe(imports=pegen.HARMLESS_IMPORTS, strings=[f"qa staging string number {i:04d}" for i in range(300)])

    def _pending_count(self):
        return self.ctx.db.scalar("SELECT COUNT(*) FROM static_results WHERE status = 'pending'")

    def _orphans(self):
        return self.ctx.db.scalar("SELECT (SELECT COUNT(*) FROM static_strings WHERE result_id NOT IN (SELECT id FROM "
                                  "static_results WHERE status != 'pending')) + (SELECT COUNT(*) FROM static_imports WHERE "
                                  "result_id NOT IN (SELECT id FROM static_results WHERE status != 'pending'))")

    def test_ok_qa01_partial_strings_never_visible_during_batched_store(self):
        art = self.register_in_subdir(self._strings_pe())
        gate, real = Gate(), self.static._insert_batched
        mid = {}

        def paused(sql, rows):
            real(sql, rows)
            if sql == static_service.STRINGS_SQL:
                gate.started.set()
                gate.release.wait(20)
        with mock.patch.object(self.static, "_insert_batched", paused):
            jid = self.submit(art["id"])
            self.assertTrue(gate.started.wait(20))
            try:
                mid["strings"] = self.c.get(f"/artifacts/{art['id']}/strings").status
                mid["static"] = self.c.get(f"/artifacts/{art['id']}/static").status
                mid["pending"] = self._pending_count()
                mid["pending_keyed"] = self.ctx.db.scalar(
                    "SELECT COUNT(*) FROM static_results WHERE status = 'pending' AND cache_key IS NOT NULL")
                mid["staged_rows"] = self.ctx.db.scalar("SELECT COUNT(*) FROM static_strings")
            finally:
                gate.release.set()
            job = self.wait(jid)
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual((mid["strings"], mid["static"], mid["pending"], mid["pending_keyed"]), (404, 404, 1, 0), mid)
        self.assertGreater(mid["staged_rows"], 0)
        page = self.c.get(f"/artifacts/{art['id']}/strings").json()
        self.assertEqual(page["page"]["total"], self.c.get(f"/artifacts/{art['id']}/static").json()["strings_summary"]["stored"])
        self.assertEqual(self._pending_count(), 0)

    def test_ok_qa01_failure_midway_leaves_no_staging_rows_and_a_new_process_sweeps_leftovers(self):
        art = self.register_in_subdir(self._strings_pe())
        real = self.static._insert_batched

        def fail_on_imports(sql, rows):
            if sql == static_service.IMPORTS_SQL:
                raise RuntimeError("synthetic failure after the strings batches")
            real(sql, rows)
        with mock.patch.object(self.static, "_insert_batched", fail_on_imports):
            job = self.wait(self.submit(art["id"]))
        self.assertNotIn(job["state"], ("completed", "partial"), job)
        self.assertEqual((self._pending_count(), self._orphans()), (0, 0))
        # a process that died while storing (discard never ran): its rows stay 'pending', unserved, then get swept
        with mock.patch.object(self.static, "_insert_batched", fail_on_imports), \
                mock.patch.object(self.static, "_discard", lambda rid: None):
            self.wait(self.submit(art["id"]))
        self.assertEqual(self._pending_count(), 1)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/strings").status, 404)
        self.static._swept = False  # as in a fresh process
        other = self.register_in_subdir(pegen.build_pe(strings=["other fixture"]), name="other.exe")
        self.assertEqual(self.run_static(other["id"])["state"], "completed")
        self.assertEqual((self._pending_count(), self._orphans()), (0, 0))
        self.assertEqual(self.run_static(art["id"])["state"], "completed")

    # -- QA-35 / QA-34: stale markers -----------------------------------------------------------------------------------

    def test_ok_qa35_every_static_sub_resource_marked_only_when_changed(self):
        art = self.register_in_subdir(reference_pe())
        self.assertEqual(self.run_static(art["id"])["state"], "completed")
        subs = ("strings", "imports", "capabilities")
        for sub in subs:
            body = self.c.get(f"/artifacts/{art['id']}/{sub}").json()
            self.assertEqual((body["artifact_status"], body["sha256"], body["limitations"]), ("valid", art["sha256"], []), sub)
        rewrite_same_size(art["path"], flip_last_byte)
        self.assertEqual(self.run_static(art["id"])["state"], "blocked")
        for sub in subs:
            r = self.c.get(f"/artifacts/{art['id']}/{sub}")
            self.assertEqual(r.status, 200, sub)
            body = r.json()
            self.assertNotEqual(body["artifact_status"], "valid", sub)
            self.assertEqual(body["sha256"], art["sha256"], sub)
            self.assertTrue(any(STALE in x.lower() for x in body["limitations"]), (sub, body["limitations"]))

    def test_ok_qa34_functions_list_detail_and_share_marked_only_when_changed(self):
        self.configure_ghidra()
        art = self.ready_artifact("sample.exe", reference_pe(), ART_FUNCTIONS)
        inv = self.investigate(art["id"])
        self.assertEqual(self.decompile(art["id"])["state"], "completed")
        lst = self.c.get(f"/artifacts/{art['id']}/functions").json()
        fid = lst["items"][0]["id"]
        det = self.c.get(f"/artifacts/{art['id']}/functions/{fid}").json()
        for name, body in (("list", lst), ("detail", det)):
            self.assertEqual(body["artifact_status"], "valid", name)
            self.assertFalse(any(STALE in x.lower() for x in body["limitations"]), name)
        rewrite_same_size(art["path"], flip_last_byte)
        self.assertEqual(self.decompile(art["id"])["state"], "blocked")
        lst = self.c.get(f"/artifacts/{art['id']}/functions").json()
        det = self.c.get(f"/artifacts/{art['id']}/functions/{fid}").json()
        sh = self.c.post("/deep/functions/share", {"investigation_id": inv["id"], "artifact_id": art["id"],
                                                    "function_ids": [fid]})
        self.assertEqual(sh.status, 200, sh.body)
        for name, body in (("list", lst), ("detail", det), ("share", sh.json()["evidence"])):
            self.assertTrue(any(STALE in x.lower() for x in body["limitations"]), (name, body.get("limitations")))
        for name, body in (("list", lst), ("detail", det)):
            self.assertEqual((body["artifact_status"] != "valid", body["sha256"]), (True, art["sha256"]), name)


# ==================================================================================================== rules
class RulesFixRoundQa(RulesQaBase):
    def investigation(self, pid):
        return self.c.post("/investigations", {"target": {"type": "process", "pid": pid}}).json()

    # -- QA-06 ------------------------------------------------------------------------------------------------------------
    def test_ok_qa06_refs_must_belong_to_the_given_investigation(self):
        inv1, inv2 = self.investigation(100), self.investigation(200)
        r = self.post_proposal(self.proposal(evidence_refs=[inv1["snapshot_evidence_id"], inv2["snapshot_evidence_id"]]),
                               investigation_id=inv1["id"])
        self.assertEqual(r.status, 422, r.body)
        errs = r.json()["error"]["details"]["errors"]
        self.assertEqual([(e["path"], e["code"]) for e in errs if e["code"] == "evidence_investigation_mismatch"],
                         [("$.proposal.evidence_refs[1]", "evidence_investigation_mismatch")])
        p = self.propose(self.proposal(evidence_refs=[inv1["snapshot_evidence_id"]]), investigation_id=inv1["id"])
        self.assertEqual(p["investigation_id"], inv1["id"])

    def test_ok_qa06_without_investigation_id_single_case_refs_link_that_case_mixed_link_none(self):
        inv1, inv2 = self.investigation(100), self.investigation(200)
        p = self.propose(self.proposal(evidence_refs=[inv2["snapshot_evidence_id"]]))
        self.assertEqual(p["investigation_id"], inv2["id"])
        self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": "qa"})
        p = self.propose(self.proposal(evidence_refs=[inv1["snapshot_evidence_id"], inv2["snapshot_evidence_id"]]))
        self.assertIsNone(p["investigation_id"])

    # -- QA-25 ------------------------------------------------------------------------------------------------------------
    MARKUP = ('<img src=x onmouseover="alert(1)">', "<svg><animate onbegin=alert(1)>", '<a href="https://x.test/">v</a>',
              "&lt;img src=x onerror=alert(1)&gt;", "\uff1cimg src=x onerror=alert(1)\uff1e", "ONMOUSEOVER = alert(1)",
              "<b>bold</b>", "JaVaScRiPt:alert(1)", "javascript :alert(1)", "x href= y", "x onfocus\n=alert(1)")

    def test_ok_qa25_markup_and_handler_variants_rejected_in_rationale_and_reason(self):
        for text in self.MARKUP:
            with self.subTest(where="rationale", text=text):
                r = self.post_proposal(self.proposal(rationale=text), source={"kind": "model"})
                self.assertEqual(r.status, 422, r.body[:200])
                self.assertIn("executable_content", self.codes(r))
        p = self.propose()
        for text in self.MARKUP:
            with self.subTest(where="reason", text=text):
                r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": text})
                self.assertEqual(r.status, 422, r.body[:200])
        self.assertEqual(self.c.get(f"/rule-proposals/{p['id']}").json()["status"], "pending")

    PLAIN = ("Don't flag it; it's an on-demand updater.", "config=default, honest=yes, onefile build",
             r"Lives in C:\Program Files\Fixture Tool\x.exe", "on = off toggles", "50% of hosts run it (ticket #12)")

    def test_ok_qa25_ordinary_text_still_accepted(self):
        for text in self.PLAIN:
            with self.subTest(text=text):
                p = self.propose(self.proposal(rationale=text))
                self.assertEqual(p["proposal"]["rationale"], text)
                r = self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": text})
                self.assertEqual(r.status, 200, r.body[:200])

    def test_finding_rationale_quoting_sentinel_redaction_placeholders_rejected(self):
        """Regression of the QA-25 fix. Expected: a model-sourced proposal whose rationale quotes the redacted context the
        cloud model was given (``<user>``, ``<private-ip>``, ``<redacted>``: foundation/redaction.py:10 PH) is accepted;
        these placeholders are Sentinel's own inert tokens, and docs/api/ai.md / ai/validation.py:80 tell the UI to submit
        the model's proposal with POST /rule-proposals (ui RulesTab.tsx:347 submitProposal(suggestion, {kind: "model"})).
        Actual: 422 executable_content, because validation.py:34 EXEC_RE now rejects any ``<``/``>`` (also plain
        comparisons such as ``size > 1 MB`` or ``parent -> child``). Fix: accept the exact redaction placeholders (and,
        if wanted, ``<``/``>`` not followed/preceded by a tag-like pattern, e.g. reject ``<\\s*[a-z!/?]``); the UI escapes
        text anyway. Owner: rules (Agent 5)."""
        texts = (r"Signed in-house updater at C:\Users\<user>\AppData\Local\Upd\upd.exe; it only talks to <private-ip>.",
                 "Build server token was <redacted> in the command line; the binary is our own tool.")
        rejected = []
        for text in texts:
            r = self.post_proposal(self.proposal(rationale=text), source={"kind": "model"})
            if r.status != 201:
                rejected.append((text[:40], r.status, sorted(self.codes(r)) if r.status == 422 else None))
            else:
                self.c.post(f"/rule-proposals/{r.json()['id']}/reject", {"reason": "qa"})
        self.assertEqual(rejected, [])

    # -- QA-26 ------------------------------------------------------------------------------------------------------------
    def test_ok_qa26_secrets_in_rationale_and_reason_never_served(self):
        secret = "hunter2-QA-FIXROUND-secret"
        p = self.propose(self.proposal(rationale=f"vendor build, password={secret}"))
        self.c.post(f"/rule-proposals/{p['id']}/reject", {"reason": f"duplicate; api_key={secret}"})
        for path in (f"/rule-proposals/{p['id']}", "/rule-proposals", "/rules/events"):
            self.assertNotIn(secret, self.c.get(path).body.decode("utf-8", "replace"), path)
        self.assertNotIn(secret, json.dumps(self.env.ctx.audit.list(limit=500)[0]))

    # -- high-severity rules not exceptable -------------------------------------------------------------------------------
    def test_ok_high_severity_identity_rules_not_exceptable_for_exception_or_severity(self):
        rules = {r["id"]: r for r in self.c.get("/rules").json()["items"]}
        for rid in ("proc.system_name_path", "proc.explorer_path", "proc.signature_tampered", "vt.detected"):
            self.assertFalse(rules[rid]["exceptable"], rid)
            self.assertTrue(rules[rid]["not_exceptable_reason"], rid)
            for prop in (self.proposal(rule_id=rid), self.proposal(rule_id=rid, type="severity_adjustment", new_severity="low")):
                r = self.post_proposal(prop, source={"kind": "model"})
                self.assertEqual(r.status, 422, (rid, r.body[:200]))
                self.assertIn("rule_not_exceptable", self.codes(r))
        for rid in ("proc.signature_other", "vt.low_count", "proc.unsigned"):
            self.assertTrue(rules[rid]["exceptable"], rid)

    # -- QA-08 ------------------------------------------------------------------------------------------------------------
    def test_ok_qa08_engine_state_faults_return_inputs_unchanged(self):
        self.full_accept()
        eng = self.engine()
        procs, conns = self.live()
        mod = self.legacy.module_detail("sigcheck")
        for attr in ("mark_hook", "has_active"):
            with mock.patch.object(eng, attr, side_effect=RuntimeError("engine state failure")):
                p2, c2 = hooks.apply_live(procs, conns, eng)
                self.assertIs(p2, procs, attr)
                self.assertIs(c2, conns, attr)
                self.assertIs(hooks.apply_module("sigcheck", mod, eng), mod, attr)
        class Raising:
            def get(self, name):
                raise RuntimeError("services failure")
        self.assertIsNone(hooks.engine_for(types.SimpleNamespace(ctx=types.SimpleNamespace(services=Raising()))))
        self.assertIn("suppressedFlags", self.hooked()[0][100])  # grading with the exception still works afterwards

    # -- QA-09 ------------------------------------------------------------------------------------------------------------
    def test_ok_qa09_large_file_hashed_off_thread_then_matches_on_a_later_iteration(self):
        big_bytes = b"MZ qa large harmless fixture " + bytes(random.Random(9).randrange(256) for _ in range(5 * 1024 * 1024))
        big = self.files.make("big.exe", big_bytes)
        self.assertEqual(self.c.post("/artifacts", {"path": big}).status, 201)
        self.full_accept(self.proposal(match={"sha256": rsha(big_bytes)}))
        eng = self.engine()
        eng.hasher.clear()
        procs = [fake_process(300, path=big, name="big.exe", flags=[["low", "Unsigned binary"]], level=1)]
        hashed_before = eng.hasher.hashed
        t0 = time.perf_counter()
        first = hooks.apply_live(procs, [], eng)[0][0]
        dt = time.perf_counter() - t0
        self.assertNotIn("suppressedFlags", first)  # pending: legacy grading kept (fail closed)
        self.assertLess(dt, 0.5)
        self.assertTrue(_wait_until(lambda: eng.hasher.hashed > hashed_before and not eng.hasher._pending))
        later = hooks.apply_live(procs, [], eng)[0][0]
        self.assertIn("suppressedFlags", later)

    def test_ok_qa09_background_queue_bounded_deduplicated_single_worker(self):
        cache = HashCache(max_pending=4)
        gate = threading.Event()
        real = cache.sha256
        drained = []

        def slow(path, budget=None):
            if budget is None:  # the background worker's call
                gate.wait(10)
                drained.append(path)
            return real(path, budget)
        cache.sha256 = slow
        paths = [self.files.make(f"q{i}.exe", b"MZ" + bytes([i]) * 4096) for i in range(12)]
        results = [cache.submit(p) for p in paths] + [cache.submit(paths[0])]
        workers = [t for t in threading.enumerate() if t.name == "sentinel-rules-hash"]
        self.assertEqual(results.count(True), 5)  # 4 queued + duplicate re-submit of a queued path
        self.assertEqual(len(cache._pending), 4)
        self.assertEqual(len(workers), 1)
        gate.set()
        self.assertTrue(_wait_until(lambda: cache._worker is None and not cache._pending))
        self.assertEqual(sorted(drained), sorted(paths[:4]))
        self.assertEqual(HashBudget(cache, max_bytes=0).sha256(paths[0])[1], None)  # now a cache hit

    def test_ok_qa09_budgeted_inline_hash_bounded_per_call(self):
        cache = HashCache()
        paths = [self.files.make(f"s{i}.exe", b"MZ" + bytes([i]) * 1024) for i in range(40)]
        budget = HashBudget(cache)
        out = [budget.sha256(p)[1] for p in paths]
        self.assertEqual(out.count(None), 32)
        self.assertEqual(out.count("pending"), 8)

    def test_ok_swapped_file_flag_returns_once_the_hash_is_recomputed(self):
        """Companion of the finding below: with a fresh hash the engine does re-enable the rule, so the cache key is
        the only cause."""
        self.full_accept()
        self.assertIn("suppressedFlags", self.hooked()[0][100])
        rewrite_same_size(self.a, lambda b: b"MZ qa fixture X (swapped!)"[:len(b)].ljust(len(b), b"!"))
        self.engine().hasher.clear()
        self.assertNotIn("suppressedFlags", self.hooked()[0][100])

    def test_finding_rules_hash_cache_trusts_size_and_mtime_so_swapped_file_stays_excepted(self):
        """Expected (engine.py:7-11 "the item's file *currently* hashes to the exception's SHA-256 ... a replaced or
        modified file automatically re-enables the rule"): after the excepted file's bytes change, its flags come back.
        Actual: HashCache keys entries by (path, size, mtime_ns) (hashing.py:6, :74-79), so an in-place same-size rewrite
        that restores the mtime (any process able to write the file, e.g. the sample itself, can do this) keeps the old
        hash: the swapped file stays excepted on every live iteration and module request until the LRU evicts it.
        Not a fix-round regression (baseline behaviour), but the QA-09 off-thread hashing makes a TTL re-hash cheap.
        Fix: give cache entries a short TTL (re-hash in the background worker, keep the old hash only while fresh) and/or
        add the file id and NTFS change time to the key. Owner: rules (Agent 5)."""
        self.full_accept()
        self.assertIn("suppressedFlags", self.hooked()[0][100])
        rewrite_same_size(self.a, lambda b: b"MZ qa fixture X (swapped!)"[:len(b)].ljust(len(b), b"!"))
        with open(self.a, "rb") as fh:
            self.assertNotEqual(rsha(fh.read()), rsha(A_BYTES))
        procs = self.hooked()[0]
        self.assertNotIn("suppressedFlags", procs[100], "swapped bytes still match the exception's SHA-256")


if __name__ == "__main__":
    unittest.main()
