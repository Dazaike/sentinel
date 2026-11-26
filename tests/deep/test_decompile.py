"""Decompilation jobs with a mocked Ghidra runner: no sample execution, storage/search, cache, partial analysis,
cancellation, identity mutation, unsupported formats and raw code transfer denial."""
import os
import time

import sentinel.ai as ai
import sentinel.deep as deep
import sentinel.staticanalysis as sa
from sentinel.staticanalysis.runner import RunResult
from tests.deep.helpers import (ART_FUNCTIONS, REF_FUNCTIONS, SECRET, DeepTestCase, Gate, PopenSpy, artifact_pe,
                                export_lines, pseudo_for, reference_pe)


class DecompileTests(DeepTestCase):
    def setUp(self):
        super().setUp()
        self.inst, _ = self.configure_ghidra()

    def test_decompile_never_executes_the_sample(self):
        art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)
        with PopenSpy() as spy:
            job = self.decompile(art["id"])
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(spy.calls, [])  # the runner seam is the only way anything could start
        self.assertEqual(len(self.ghidra.calls), 1)
        call = self.ghidra.calls[0]
        argv = call["argv"]
        headless = os.path.join(self.inst, "support", "analyzeHeadless.bat")
        self.assertEqual(argv[0], headless)  # the pinned tool, never the sample
        self.assertNotIn(art["path"], argv)  # the registered file is not even passed: a verified copy is
        sample = argv[argv.index("-import") + 1]
        self.assertEqual([i for i, a in enumerate(argv) if a == sample], [argv.index("-import") + 1])  # data argument only
        self.assertTrue(sample.startswith(os.path.join(self.ctx.config.data_dir, "deep_tmp")))
        self.assertEqual(os.path.basename(sample), "sample.bin")
        for flag in ("-deleteProject", "-postScript", "-scriptPath", "-analysisTimeoutPerFile", "-max-cpu"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("-postScript") + 1], "SentinelExport.java")
        self.assertEqual(call["timeout_s"], self.ctx.settings.get("deep.ghidra_timeout_s"))
        self.assertEqual(call["memory_mb"], self.ctx.settings.get("deep.ghidra_memory_mb"))
        self.assertTrue(call["ui_restricted"])
        self.assertTrue(callable(call["cancel_check"]))
        self.assertNotIn("SENTINEL_TOKEN", call["env"])
        self.assertEqual(self.deep_tmp_entries(), [])  # private work dir (copy, project, output) is deleted
        self.assertEqual(self.ctx.audit.list(category="execution", action="deep.ghidra_run")[1], 1)
        self.assert_no_network()

    def test_functions_are_stored_searchable_and_cached(self):
        art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)
        job = self.decompile(art["id"])
        did = next(r["id"] for r in job["result_refs"] if r["kind"] == "decompilation")
        dec = self.c.get(f"/decompilations/{did}").json()
        self.assertEqual((dec["status"], dec["function_count"], dec["pseudocode_count"], dec["cached"]),
                         ("completed", len(ART_FUNCTIONS), 6, False))
        self.assertEqual(dec["tool"]["version"], "11.1.2")
        self.assertTrue(any("not the original source" in x for x in dec["limitations"]))
        page = self.c.get(f"/artifacts/{art['id']}/functions?limit=3").json()
        self.assertEqual(page["page"], {"limit": 3, "offset": 0, "total": len(ART_FUNCTIONS)})
        self.assertEqual(set(page["items"][0]), {"id", "name", "address", "size", "is_thunk", "xrefs_in", "xrefs_out",
                                                 "capability_links", "capability_ids", "has_pseudocode", "imports"})
        self.assertNotIn(SECRET, page.__repr__())
        inj = self.c.get(f"/artifacts/{art['id']}/functions?capability=injection").json()["items"]
        self.assertEqual([f["address"] for f in inj], ["140001400"])
        self.assertTrue(inj[0]["capability_ids"])  # linked to static capability ids
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions?q=readsettings").json()["items"][0]["name"], "ReadSettings")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions?q=0x140001200").json()["page"]["total"], 1)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions?q=CredEnumerate").json()["items"][0]["name"], "ReadSettings")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions?capability=bogus").status, 422)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions?q=" + "x" * 201).status, 422)
        one = self.c.get(f"/artifacts/{art['id']}/functions/fn_140001000").json()
        self.assertEqual([c["name"] for c in one["calls"]], ["FUN_140001100", "FUN_140001200", "FUN_140001400"])
        self.assertIn(SECRET, one["pseudocode"])  # local read of untrusted pseudocode is allowed
        self.assertTrue(one["limitations"])
        callee = self.c.get(f"/artifacts/{art['id']}/functions/fn_140001400").json()
        self.assertEqual(callee["called_by"][0]["name"], "entry")
        self.assertEqual(callee["strings"], ["http://update.example.invalid/stage2.bin"])
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions/fn_dead").status, 404)
        # cache: same bytes + tool + script + settings -> no second Ghidra run
        again = self.decompile(art["id"])
        self.assertEqual(again["state"], "completed")
        self.assertTrue(again["result"]["cached"])
        self.assertEqual(len(self.ghidra.calls), 1)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions").json()["page"]["total"], len(ART_FUNCTIONS))
        # a settings change is part of the key
        self.c.post("/settings", {"key": "deep.max_pseudocode_functions", "value": 3})
        self.assertFalse(self.decompile(art["id"])["result"]["cached"])
        self.assertEqual(len(self.ghidra.calls), 2)
        self.assertEqual(self.c.get("/artifacts/art_00000000000000000000000000ff/functions").status, 404)

    def test_partial_analysis_is_marked_and_not_cached(self):
        art = self.ready_artifact("sample.exe", artifact_pe())
        self.ghidra.outputs[art["sha256"]] = export_lines(ART_FUNCTIONS[:3], end=False)
        self.ghidra.result = lambda: RunResult(1, b"", b"java.lang.OutOfMemoryError", duration_s=3.0, contained=True)
        job = self.decompile(art["id"])
        self.assertEqual(job["state"], "partial", job)
        dec = self.c.get(f"/decompilations/{job['result']['decompilation_id']}").json()
        self.assertEqual((dec["status"], dec["function_count"]), ("partial", 3))
        self.assertTrue(any("ended early" in x for x in dec["limitations"]))
        page = self.c.get(f"/artifacts/{art['id']}/functions").json()
        self.assertEqual((page["status"], page["page"]["total"]), ("partial", 3))
        self.decompile(art["id"])
        self.assertEqual(len(self.ghidra.calls), 2)  # partial results are never reused

    def test_timeout_and_garbage_output(self):
        art = self.ready_artifact("sample.exe", artifact_pe())
        self.ghidra.outputs[art["sha256"]] = export_lines(ART_FUNCTIONS)
        self.ghidra.result = lambda: RunResult(None, b"", b"", timed_out=True, duration_s=1800.0, contained=True)
        job = self.decompile(art["id"])
        self.assertEqual(job["state"], "partial", job)
        self.ghidra.outputs[art["sha256"]] = b"<html>not an export</html>\n"
        self.ghidra.result = lambda: RunResult(0, b"", b"", contained=True)
        job = self.decompile(art["id"])
        self.assertEqual(job["state"], "failed", job)
        self.assertEqual(job["error"]["code"], "tool_output_invalid")

    def test_cancellation_keeps_partial_output_and_cleans_up(self):
        art = self.ready_artifact("sample.exe", artifact_pe())
        gate = Gate()

        def slow(argv, kw, out):
            with open(out, "wb") as fh:
                fh.write(export_lines(ART_FUNCTIONS[:2], end=False))
            gate.started.set()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                kw["cancel_check"]()  # run_bounded polls this and kills the process tree when it raises
                time.sleep(0.02)
            raise AssertionError("cancellation was never delivered")

        self.ghidra.outputs[art["sha256"]] = slow
        r = self.c.post("/analysis/decompile", {"artifact_id": art["id"]})
        jid = r.json()["job"]["id"]
        self.assertTrue(gate.started.wait(20))
        self.assertEqual(self.c.post(f"/jobs/{jid}/cancel", {}).status, 200)
        job = self.wait(jid)
        self.assertEqual(job["state"], "cancelled", job)
        did = next(x["id"] for x in job["result_refs"] if x["kind"] == "decompilation")
        dec = self.c.get(f"/decompilations/{did}").json()
        self.assertEqual((dec["status"], dec["function_count"]), ("cancelled", 2))
        self.assertTrue(any("cancelled by the user" in x for x in dec["limitations"]))
        self.assertEqual(self.deep_tmp_entries(), [])

    def test_identity_mutation_blocks(self):
        art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)

        def mutate(argv, kw, out):
            with open(out, "wb") as fh:
                fh.write(export_lines(ART_FUNCTIONS))
            with open(art["path"], "ab") as fh:
                fh.write(b"changed during analysis")
            return RunResult(0, b"", b"", contained=True)

        self.ghidra.outputs[art["sha256"]] = mutate
        job = self.decompile(art["id"])
        self.assertEqual(job["state"], "blocked", job)
        self.assertEqual(job["error"]["code"], "artifact_changed")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions").status, 404)  # nothing describes unverified bytes
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}").json()["status"], "changed")
        self.assertEqual(self.c.post("/analysis/decompile", {"artifact_id": art["id"]}).status, 409)
        # changed before the run: the verified read refuses and Ghidra never starts
        art2 = self.ready_artifact("second.exe", reference_pe(), REF_FUNCTIONS)
        with open(art2["path"], "ab") as fh:
            fh.write(b"x")
        job = self.decompile(art2["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "artifact_changed"))
        self.assertEqual(len(self.ghidra.calls), 1)

    def test_functions_of_changed_artifact_are_marked(self):
        """QA-34: list and detail say the functions describe the previously registered bytes, like the decompilation."""
        art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)
        self.assertEqual(self.decompile(art["id"])["state"], "completed")
        page = self.c.get(f"/artifacts/{art['id']}/functions").json()
        self.assertEqual((page["artifact_status"], page["sha256"], page["limitations"]), ("valid", art["sha256"], []))
        fid = page["items"][0]["id"]
        one = self.c.get(f"/artifacts/{art['id']}/functions/{fid}").json()
        self.assertEqual(one["artifact_status"], "valid")
        self.assertFalse(any("artifact is now" in x for x in one["limitations"]))
        with open(art["path"], "ab") as fh:
            fh.write(b"x")
        self.assertEqual(self.decompile(art["id"])["state"], "blocked")
        page = self.c.get(f"/artifacts/{art['id']}/functions").json()
        one = self.c.get(f"/artifacts/{art['id']}/functions/{fid}").json()
        dec = self.c.get(f"/decompilations/{page['decompilation_id']}").json()
        for body in (page, one, dec):
            self.assertEqual((body["artifact_status"], body["sha256"]), ("changed", art["sha256"]))
            self.assertIn(f"describes the bytes registered as {art['sha256']}", body["limitations"][0])

    def test_tampered_working_copy_is_discarded(self):
        art = self.ready_artifact("sample.exe", artifact_pe())

        def tamper(argv, kw, out):
            with open(out, "wb") as fh:
                fh.write(export_lines(ART_FUNCTIONS))
            with open(argv[argv.index("-import") + 1], "ab") as fh:
                fh.write(b"tampered")
            return RunResult(0, b"", b"", contained=True)

        self.ghidra.outputs[art["sha256"]] = tamper
        job = self.decompile(art["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("failed", "analysis_input_changed"))
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/functions").status, 404)

    def test_preconditions(self):
        art = self.register("noscan.exe", artifact_pe())
        r = self.c.post("/analysis/decompile", {"artifact_id": art["id"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (409, "static_analysis_required"))
        txt = self.register("notes.txt", b"just some text, not a program at all")
        self.analyze(txt["id"])
        r = self.c.post("/analysis/decompile", {"artifact_id": txt["id"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["errors"][0]["code"]), (422, "unsupported_format"))
        self.assertEqual(self.c.post("/analysis/decompile", {"artifact_id": "art_x", "extra": 1}).status, 422)
        self.assertEqual(self.c.post("/analysis/decompile", {"artifact_id": "art_00000000000000000000000000ff"}).status, 404)
        self.ctx.policy.set_enabled("deep.decompile", False, "disabled for test")
        ok = self.ready_artifact("ok.exe", reference_pe())
        self.assertEqual(self.c.post("/analysis/decompile", {"artifact_id": ok["id"]}).status, 503)
        self.assertFalse(self.c.get("/features").json()["features"]["deep.decompile"]["available"])
        self.assertEqual(self.ghidra.calls, [])

    def test_dotnet_limitation(self):
        from tests.staticanalysis import pegen
        data = bytearray(artifact_pe())
        off = pegen.data_dir_offset(14, pe64=True)  # CLR runtime header directory -> parsed as .NET
        data[off:off + 8] = (0x2000).to_bytes(4, "little") + (72).to_bytes(4, "little")
        art = self.ready_artifact("managed.exe", bytes(data), ART_FUNCTIONS)
        if not self.c.get(f"/artifacts/{art['id']}/static").json()["pe"]["dotnet"]:
            self.skipTest("parser did not flag the fixture as .NET")
        job = self.decompile(art["id"])
        dec = self.c.get(f"/decompilations/{job['result']['decompilation_id']}").json()
        self.assertTrue(any(".NET" in x for x in dec["limitations"]))


class CodeTransferTests(DeepTestCase):
    packages = (sa, deep, ai)

    def setUp(self):
        super().setUp()
        self.configure_ghidra()
        self.art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)
        self.inv = self.investigate(self.art["id"])

    def test_pseudocode_never_enters_evidence_or_ai_context_by_default(self):
        job = self.decompile(self.art["id"], investigation_id=self.inv["id"])
        self.assertEqual(job["state"], "completed", job)
        evs = self.c.get(f"/investigations/{self.inv['id']}/evidence?kind=deep.functions").json()["items"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["data"]["pseudocode_included"], [])
        self.assertEqual([f["address"] for f in evs[0]["data"]["capability_linked_functions"]],
                         ["140001300", "140001400", "140001500"])
        self.assertNotIn(SECRET, self.all_evidence_json())
        self.assertNotIn("pseudocode\":\"", self.all_evidence_json())
        built = self.ctx.services["ai"].builder.build(self.inv["id"], "deep")
        self.assertNotIn(SECRET, str(built.block))
        self.assertTrue(any("deep-analysis evidence" in x for x in built.limitations))
        self.assert_no_network()

    def test_share_is_exact_scope_and_metadata_only_unless_named(self):
        self.decompile(self.art["id"])
        base = {"investigation_id": self.inv["id"], "artifact_id": self.art["id"]}
        r = self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_140001400", "fn_140001000"]})
        self.assertEqual(r.status, 200, r.body)
        ev = r.json()["evidence"]
        self.assertEqual(ev["kind"], "deep.functions")
        self.assertEqual([f["id"] for f in ev["data"]["functions"]], ["fn_140001400", "fn_140001000"])
        self.assertEqual(ev["data"]["pseudocode_included"], [])
        self.assertNotIn(SECRET, self.all_evidence_json())
        # include_pseudocode must be a subset of the selection
        r = self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_140001000"], "include_pseudocode": ["fn_140001400"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["errors"][0]["code"]), (422, "not_selected"))
        # explicit, named inclusion: only that function's pseudocode is recorded
        r = self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_140001400", "fn_140001000"],
                                                  "include_pseudocode": ["fn_140001400"]})
        ev = r.json()["evidence"]
        self.assertEqual(ev["data"]["pseudocode_included"], ["fn_140001400"])
        self.assertIn(SECRET, ev["data"]["functions"][0]["pseudocode"])
        self.assertNotIn("pseudocode", ev["data"]["functions"][1])
        self.assertTrue(any("pseudocode" in x for x in ev["limitations"]))
        # even when shared, it never reaches the AI context
        built = self.ctx.services["ai"].builder.build(self.inv["id"], "deep")
        self.assertNotIn(SECRET, str(built.block))
        # cloud transfer of code is disabled: no approval can be issued and approval_id is refused
        r = self.c.post("/approvals", {"action": "deep.code_transfer", "target": {"investigation_id": self.inv["id"]},
                                       "params": {}, "confirm": True})
        self.assertEqual(r.status, 503, r.body)
        r = self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_140001000"], "approval_id": "apv_x"})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        actions = {a["name"]: a for a in self.c.get("/features").json()["actions"]}
        self.assertFalse(actions["deep.code_transfer"]["enabled"])
        self.assertFalse(actions["deep.reference_fetch"]["enabled"])
        self.assertEqual(self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_dead"]}).status, 404)
        self.assertEqual(self.c.post("/deep/functions/share", {**base, "function_ids": ["fn_1"] * 51}).status, 422)
        self.assertEqual(self.ctx.audit.list(category="investigation", action="deep.functions.share")[1], 2)
        self.assert_no_network()

    def test_pseudocode_for_unshared_functions_is_not_reachable_from_evidence_after_share(self):
        self.decompile(self.art["id"], investigation_id=self.inv["id"])
        self.c.post("/deep/functions/share", {"investigation_id": self.inv["id"], "artifact_id": self.art["id"],
                                              "function_ids": ["fn_140001500"], "include_pseudocode": ["fn_140001500"]})
        shared = pseudo_for([f for f in ART_FUNCTIONS if f["address"] == "140001500"])["140001500"]
        all_ev = self.all_evidence_json()
        self.assertEqual(all_ev.count(SECRET), 1)  # exactly the one named function
        self.assertIn("FUN_140001500", shared)
