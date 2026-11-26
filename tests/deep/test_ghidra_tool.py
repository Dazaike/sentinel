"""Ghidra tool configuration: path validation, version from application.properties (never by executing), hash
pinning (a changed launcher blocks the run), the fixed export script and the export parser."""
import json
import os
import tempfile

from sentinel.deep import ghidra
from sentinel.foundation.errors import FeatureUnavailable
from sentinel.staticanalysis.runner import run_bounded
from tests.deep.helpers import DeepTestCase, PopenSpy, make_ghidra, reference_pe
from tests.deep.helpers import REF_FUNCTIONS, export_lines


class ToolConfigTests(DeepTestCase):
    def test_unconfigured_tool_reports_unavailable(self):
        items = self.c.get("/deep/tools").json()["items"]
        self.assertEqual([(i["id"], i["configured"], i["available"], i["status"]) for i in items],
                         [("ghidra", False, False, "unconfigured")])
        feats = self.c.get("/features").json()["features"]
        for k in ("deep.tool.ghidra", "deep.decompile", "deep.function_similarity", "deep.dotnet", "deep.code_transfer",
                  "deep.reference_fetch"):
            self.assertFalse(feats[k]["available"], k)
            self.assertTrue(feats[k]["reason"], k)
        self.assertTrue(feats["deep.references"]["available"])
        self.assertTrue(feats["deep.comparison"]["available"])
        self.assertEqual(self.c.post("/deep/tools/ghidra/test", {}).status, 503)
        self.assertEqual(self.c.get("/deep/tools/nope").status, 404)
        self.assertEqual(self.c.post("/deep/tools/nope/config", {"path": None}).status, 404)
        art = self.register("a.exe", reference_pe())
        self.analyze(art["id"])
        r = self.c.post("/analysis/decompile", {"artifact_id": art["id"]})
        self.assertEqual(r.status, 503, r.body)
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        self.assertEqual(self.ghidra.calls, [])

    def test_production_runner_is_static_run_bounded(self):
        self.assertIs(ghidra.GhidraTool(self.ctx).runner, run_bounded)

    def test_configure_reads_version_from_properties_without_executing(self):
        inst = make_ghidra(self.tmp.path)
        with PopenSpy() as spy:
            r = self.c.post("/deep/tools/ghidra/config", {"path": os.path.join(inst, "support", "analyzeHeadless.bat")})
            self.assertEqual(r.status, 200, r.body)
            item = r.json()
            job = self.wait(self.c.post("/deep/tools/ghidra/test", {}).json()["job"]["id"])
        self.assertEqual(spy.calls, [])  # neither configuration nor the test job starts any process
        self.assertEqual(self.ghidra.calls, [])
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual((item["configured"], item["available"], item["status"], item["version"], item["release"]),
                         (True, True, "ok", "11.1.2", "PUBLIC"))
        self.assertEqual(item["path"], inst)
        self.assertEqual(item["headless_path"], os.path.join(inst, "support", "analyzeHeadless.bat"))
        self.assertEqual(len(item["pin_digest"]), 64)
        feats = self.c.get("/features").json()["features"]
        self.assertTrue(feats["deep.tool.ghidra"]["available"])
        self.assertTrue(feats["deep.decompile"]["available"])
        self.assertEqual(self.ctx.audit.list(category="settings", action="deep.tool.configure")[1], 1)
        self.assertFalse(self.c.post("/deep/tools/ghidra/config", {"path": None}).json()["configured"])

    def test_invalid_install_paths_are_rejected(self):
        good = make_ghidra(self.tmp.path)
        notghidra = make_ghidra(self.tmp.path, name="other", app_name="NotGhidra")
        badver = make_ghidra(self.tmp.path, name="badver", version="eleven & calc")
        nolaunch = make_ghidra(self.tmp.path, name="nolaunch")
        os.remove(os.path.join(nolaunch, "support", "launch.bat"))
        amp = os.path.join(self.tmp.path, "gh&dra")
        os.makedirs(amp)
        loose = self.write("analyzeHeadless.bat", b"@echo off")
        cases = {
            good + " & calc.exe": "unsafe_path_characters",
            good + "\" --evil": "invalid_path",
            "ghidra": "not_absolute",
            "\\\\attacker\\share\\ghidra": "unc_path",
            "\\\\?\\" + good: "device_path",
            good + ":stream": "alternate_data_stream",
            good + "\\..\\other": "ambiguous_path",
            os.path.join(self.tmp.path, "missing"): "missing",
            amp: "unsafe_path_characters",
            notghidra: "not_ghidra",
            badver: "not_ghidra",
            nolaunch: "missing",
            loose: "unexpected_layout",
            os.path.join(good, "support", "launch.bat"): "not_directory",
        }
        for path, code in cases.items():
            with self.subTest(path=path):
                r = self.c.post("/deep/tools/ghidra/config", {"path": path})
                self.assertEqual(r.status, 422, r.body)
                self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], code)
        self.assertEqual(self.c.post("/deep/tools/ghidra/config", {"path": good, "extra": 1}).status, 422)
        self.assertEqual(self.ghidra.calls, [])

    def test_artifact_cannot_be_part_of_the_tool(self):
        inst = make_ghidra(self.tmp.path)
        self.c.post("/artifacts", {"path": os.path.join(inst, "support", "analyzeHeadless.bat")})
        r = self.c.post("/deep/tools/ghidra/config", {"path": inst})
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "tool_is_artifact")

    def test_changed_launcher_blocks_the_run(self):
        inst, _ = self.configure_ghidra()
        art = self.register("a.exe", reference_pe())
        self.analyze(art["id"])
        self.ghidra.outputs[art["sha256"]] = export_lines(REF_FUNCTIONS)
        bat = os.path.join(inst, "support", "analyzeHeadless.bat")
        with open(bat, "rb") as fh:
            original = fh.read()
        # same size, different bytes: the cheap listing check passes, the pre-run re-hash must refuse
        with open(bat, "wb") as fh:
            fh.write(original.replace(b"fixture", b"evilxxx"))
        r = self.c.post("/analysis/decompile", {"artifact_id": art["id"]})
        self.assertEqual(r.status, 202, r.body)
        job = self.wait(r.json()["job"]["id"])
        self.assertEqual(job["state"], "blocked", job)
        self.assertEqual(job["error"]["code"], "feature_unavailable")
        self.assertEqual(self.ghidra.calls, [])
        item = self.c.get("/deep/tools/ghidra").json()
        self.assertEqual((item["status"], item["available"]), ("changed", False))
        self.assertEqual(self.ctx.audit.list(category="execution", action="deep.tool.changed")[1], 1)
        # a size change is caught at submit time too
        with open(bat, "wb") as fh:
            fh.write(original + b"rem appended\r\n")
        self.assertEqual(self.c.post("/analysis/decompile", {"artifact_id": art["id"]}).status, 503)
        # a newly appearing optional launcher file is also a change
        with open(bat, "wb") as fh:
            fh.write(original)
        self.configure_ghidra_at(inst)
        with open(os.path.join(inst, "support", "launch.properties"), "w") as fh:
            fh.write("VMARGS=-javaagent:C:\\evil.jar\n")
        self.assertEqual(self.c.get("/deep/tools/ghidra").json()["status"], "changed")
        self.assertEqual(self.ghidra.calls, [])

    def configure_ghidra_at(self, inst):
        r = self.c.post("/deep/tools/ghidra/config", {"path": inst})
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(r.json()["status"], "ok")

    def test_tool_test_job_detects_changes(self):
        inst, _ = self.configure_ghidra()
        with open(os.path.join(inst, "Ghidra", "application.properties"), "a") as fh:
            fh.write("# x\n")
        job = self.wait(self.c.post("/deep/tools/ghidra/test", {}).json()["job"]["id"])
        self.assertEqual(job["state"], "blocked", job)
        self.assertEqual(job["error"]["code"], "feature_unavailable")


class ArgvTests(DeepTestCase):
    def test_argv_template_and_unsafe_work_dir(self):
        row = {"headless_path": "C:\\Tools\\ghidra\\support\\analyzeHeadless.bat"}
        argv, out = ghidra.GhidraTool.argv(row, "C:\\Data\\deep_tmp\\ghidra-1", sample="C:\\Data\\deep_tmp\\ghidra-1\\in\\sample.bin",
                                           max_functions=10, max_pseudo=2, max_chars=1000, analysis_timeout_s=60)
        self.assertEqual(argv[0], row["headless_path"])
        self.assertEqual(argv[argv.index("-import") + 1], "C:\\Data\\deep_tmp\\ghidra-1\\in\\sample.bin")
        self.assertIn("-deleteProject", argv)
        self.assertEqual(argv[argv.index("-postScript") + 1], "SentinelExport.java")
        self.assertEqual(out, "C:\\Data\\deep_tmp\\ghidra-1\\out\\functions.jsonl")
        with self.assertRaises(FeatureUnavailable):
            ghidra.GhidraTool.argv(row, "C:\\Data&calc\\w", sample="C:\\Data&calc\\w\\in\\sample.bin", max_functions=1,
                                   max_pseudo=1, max_chars=1000, analysis_timeout_s=60)
        with self.assertRaises(FeatureUnavailable):
            ghidra.GhidraTool.argv(row, "C:\\Data\\%PATH%", sample="C:\\Data\\%PATH%\\s", max_functions=1, max_pseudo=1,
                                   max_chars=1000, analysis_timeout_s=60)

    def test_export_script_is_read_only(self):
        src = ghidra.script_bytes().decode("utf-8")
        for forbidden in ("Runtime.getRuntime", "ProcessBuilder", "java.net", "Socket", "URL(", "setBytes", "clearListing",
                          "createFunction", "save(", "Files.delete", "System.exit"):
            self.assertNotIn(forbidden, src, forbidden)
        self.assertIn("getScriptArgs", src)


class ParserTests(DeepTestCase):
    def parse(self, data, **kw):
        fd, p = tempfile.mkstemp(dir=self.tmp.path)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        opts = {"max_bytes": 1 << 20, "max_functions": 100, "max_chars": 200}
        opts.update(kw)
        return ghidra.parse_export(p, **opts)

    def test_untrusted_records_are_sanitized_and_bounded(self):
        hostile = dict(REF_FUNCTIONS[1], name="evil\u202egnp.exe\x07<script>", strings=["a\u200bb", 5, None],
                       calls=["not-an-address", "140001000", "140001000"], imports=[{"dll": "K", "name": "X\nY"}, "bad"])
        lines = export_lines([REF_FUNCTIONS[0], hostile, {"type": "function", "address": "zz"}, REF_FUNCTIONS[0]],
                             pseudocode={"140001100": "line1\r\nline2\u202e\x1b[31m" + "x" * 500, "deadbeef": "orphan"})
        res = self.parse(lines + b"{not json}\n")
        self.assertTrue(res["complete"])
        self.assertEqual(len(res["functions"]), 2)
        f = res["functions"][1]
        self.assertEqual(f["name"], "evil\\u202egnp.exe\\x07<script>")
        self.assertEqual(f["strings"], ["a\\u200bb"])
        self.assertEqual(f["calls"], ["140001000"])
        self.assertEqual(f["imports"], [{"dll": "K", "name": "X\\x0aY"}])
        text, cut = res["pseudocode"]["140001100"]
        self.assertTrue(cut)
        self.assertTrue(text.startswith("line1\nline2\\u202e\\x1b[31m"))
        self.assertNotIn("deadbeef", res["pseudocode"])
        self.assertGreaterEqual(res["bad_lines"], 2)

    def test_wrong_header_trusts_nothing_and_cut_output_is_incomplete(self):
        res = self.parse(export_lines(REF_FUNCTIONS, header={"type": "header", "format": "other", "version": 1}))
        self.assertIsNone(res["header"])
        self.assertEqual(res["functions"], [])
        full = export_lines(REF_FUNCTIONS)
        res = self.parse(full[:-10])  # last line (the end record) cut mid-write
        self.assertFalse(res["complete"])
        self.assertEqual(len(res["functions"]), len(REF_FUNCTIONS))
        res = self.parse(full, max_bytes=len(full) // 2)
        self.assertTrue(res["output_truncated"])
        self.assertFalse(res["complete"])
        res = self.parse(full, max_functions=2)
        self.assertEqual(len(res["functions"]), 2)
        self.assertTrue(res["truncated"])
        self.assertEqual(json.loads(json.dumps(res["header"]))["ghidra_version"], "11.1.2")
