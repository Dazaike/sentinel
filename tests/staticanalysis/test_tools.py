"""Optional tool adapters: configuration validation (incl. path injection), hash pinning, version probe, fixed
argument templates, output parsing/limits and graceful unavailability. Tool processes are mocked: no tool runs."""
import json
import os

from sentinel.staticanalysis.runner import ENV_KEYS, RunResult
from sentinel.staticanalysis.tools import SPECS
from tests.staticanalysis import pegen
from tests.staticanalysis.helpers import StaticTestCase

CAPA_OUT = {"meta": {"version": "7.0.1"}, "rules": {
    "inject thread": {"meta": {"name": "inject thread", "namespace": "host-interaction/process/inject",
                               "attack": [{"id": "T1055"}, {"id": "bad id; rm"}]}},
    "encrypt data using AES": {"meta": {"namespace": "data-manipulation/encryption/aes"}},
    "contain loop": {"meta": {"namespace": "", "lib": True}},
    "<script>alert(1)</script>": {"meta": {"namespace": "anti-analysis"}}}}
FLOSS_OUT = {"strings": {"decoded_strings": [{"string": "http://decoded.example.com/x", "encoding": "ASCII"}],
                         "stack_strings": [{"string": "stackstring1"}], "tight_strings": [], "static_strings": [{"string": "ignored"}]}}
DIE_OUT = {"detects": [{"filetype": "PE32", "values": [{"type": "Compiler", "name": "MSVC", "version": "19.36"},
                                                        {"type": "Packer", "name": "UPX", "version": "3.96"}]}]}


class ToolTestCase(StaticTestCase):
    def setUp(self):
        super().setUp()
        self.tool_calls = []
        self.outputs = {}
        self.svc.tools.runner = self.fake_runner
        self.tooldir = os.path.join(self.tmp.path, "tools")
        os.makedirs(self.tooldir)

    def fake_runner(self, argv, **kw):
        self.tool_calls.append({"argv": list(argv), **{k: kw.get(k) for k in ("timeout_s", "max_stdout", "cwd", "env")}})
        name = os.path.basename(argv[0]).lower()
        if "--version" in argv:
            return RunResult(0, f"{name.split('.')[0]} v7.0.1\n".encode(), b"")
        out = self.outputs.get(name.split(".")[0], RunResult(0, b"{}", b""))
        return out(argv, kw) if callable(out) else out

    def make_tool(self, name):
        p = os.path.join(self.tooldir, name)
        with open(p, "wb") as fh:
            fh.write(pegen.build_pe(strings=[f"fake tool {name}"]))
        return p

    def configure(self, tool_id, path, rules_dir=None, status=200):
        body = {"path": path}
        if rules_dir is not None:
            body["rules_dir"] = rules_dir
        r = self.c.post(f"/tools/{tool_id}/config", body)
        self.assertEqual(r.status, status, r.body)
        return r.json()

    def run_tool_test(self, tool_id):
        r = self.c.post(f"/tools/{tool_id}/test", {})
        self.assertEqual(r.status, 202, r.body)
        return self.ctx.jobs.wait(r.json()["job"]["id"], 30)


class ConfigTests(ToolTestCase):
    def test_unconfigured_listing_and_features(self):
        items = self.c.get("/tools").json()["items"]
        self.assertEqual([i["id"] for i in items], list(SPECS))
        for i in items:
            self.assertEqual((i["configured"], i["available"], i["status"]), (False, False, "unconfigured"))
        feats = self.c.get("/features").json()["features"]
        for t in SPECS:
            self.assertFalse(feats[f"staticanalysis.tool.{t}"]["available"])
        self.assertEqual(self.c.post("/tools/capa/test", {}).status, 503)
        self.assertEqual(self.c.get("/tools/nope").status, 404)
        self.assertEqual(self.c.post("/tools/nope/config", {"path": None}).status, 404)

    def test_path_injection_and_invalid_paths_are_rejected(self):
        good = self.make_tool("capa.exe")
        os.makedirs(os.path.join(self.tmp.path, "capa_dir.exe"))
        with open(os.path.join(self.tooldir, "capa.txt"), "wb") as fh:
            fh.write(b"MZ not really")
        notpe = os.path.join(self.tooldir, "capa-notpe.exe")
        with open(notpe, "wb") as fh:
            fh.write(b"plain text")
        cases = {
            good + " & calc.exe": "missing",  # treated literally as a file name, never as a command
            good + "\" --evil": "invalid_path",
            good + "\n": "invalid_path",
            "capa.exe": "not_absolute",
            "..\\capa.exe": "not_absolute",
            self.tooldir + "\\..\\tools\\capa.exe": "ambiguous_path",
            "\\\\attacker\\share\\capa.exe": "unc_path",
            "\\\\?\\" + good: "device_path",
            good + ":stream": "alternate_data_stream",
            os.path.join(self.tooldir, "capa*.exe"): "invalid_path",
            os.path.join(self.tooldir, "missing", "capa.exe"): "missing",
            os.path.join(self.tmp.path, "capa_dir.exe"): "not_regular_file",
            notpe: "not_pe",
            os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "cmd.exe"): "unexpected_tool_name",
            os.path.realpath(os.sys.executable): "unexpected_tool_name",
        }
        for path, code in cases.items():
            with self.subTest(path=path):
                r = self.c.post("/tools/capa/config", {"path": path})
                self.assertEqual(r.status, 422, r.body)
                self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], code)
        self.assertEqual(self.c.post("/tools/capa/config", {"path": good, "extra": 1}).status, 422)
        self.assertEqual(self.c.post("/tools/capa/config", {"path": good, "rules_dir": self.tooldir}).status, 422)
        self.assertEqual(self.tool_calls, [])  # validation never runs anything

    def test_sample_cannot_be_configured_as_tool(self):
        p = self.make_tool("capa.exe")
        self.c.post("/artifacts", {"path": p})
        r = self.c.post("/tools/capa/config", {"path": p})
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "tool_is_artifact")

    def test_configure_probe_and_hash_pinning(self):
        p = self.make_tool("capa.exe")
        item = self.configure("capa", p)
        self.assertEqual((item["configured"], item["status"], item["available"], item["version"]), (True, "configured", False, None))
        self.assertEqual(len(item["sha256"]), 64)
        job = self.run_tool_test("capa")
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(job["result"]["tool"]["version"], "7.0.1")
        self.assertEqual(self.tool_calls[-1]["argv"], [p, "--version"])
        item = self.c.get("/tools/capa").json()
        self.assertTrue(item["available"])
        self.assertTrue(self.c.get("/features").json()["features"]["staticanalysis.tool.capa"]["available"])
        # replace the executable: listing notices, a run refuses, and nothing is executed
        with open(p, "ab") as fh:
            fh.write(b"tampered")
        self.assertEqual(self.c.get("/tools/capa").json()["status"], "changed")
        calls = len(self.tool_calls)
        job = self.run_tool_test("capa")
        self.assertEqual(job["state"], "blocked")
        self.assertEqual(job["error"]["code"], "feature_unavailable")
        self.assertEqual(len(self.tool_calls), calls)
        self.assertEqual(self.c.get("/tools/capa").json()["status"], "changed")
        # unconfigure
        self.assertFalse(self.configure("capa", None)["configured"])

    def test_tool_run_policy_disabled(self):
        self.configure("capa", self.make_tool("capa.exe"))
        self.ctx.policy.set_enabled("static.tool_run", False, "disabled for test")
        self.assertEqual(self.c.post("/tools/capa/test", {}).status, 503)

    def test_probe_without_version_is_error(self):
        self.configure("die", self.make_tool("diec.exe"))
        self.svc.tools.runner = lambda argv, **kw: RunResult(0, b"no version here", b"")
        job = self.run_tool_test("die")
        self.assertEqual(job["state"], "blocked")
        self.assertEqual(self.c.get("/tools/die").json()["status"], "error")

    def test_yara_rules_dir(self):
        exe = self.make_tool("yara64.exe")
        rules = os.path.join(self.tmp.path, "rules")
        os.makedirs(rules)
        self.assertEqual(self.c.post("/tools/yara/config", {"path": exe}).json()["error"]["details"]["errors"][0]["code"],
                         "rules_required")
        r = self.c.post("/tools/yara/config", {"path": exe, "rules_dir": rules})
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "no_rules")
        r = self.c.post("/tools/yara/config", {"path": exe, "rules_dir": "\\\\server\\rules"})
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "unc_path")
        with open(os.path.join(rules, "fixture.yar"), "w") as fh:
            fh.write("rule Fixture_Rule { strings: $a = \"fixture\" condition: $a }\n")
        with open(os.path.join(rules, "notes.txt"), "w") as fh:
            fh.write("ignored")
        item = self.configure("yara", exe, rules)
        self.assertEqual(item["rules_dir"], rules)


class AdvancedRunTests(ToolTestCase):
    def setUp(self):
        super().setUp()
        self.paths = {t: self.make_tool(n) for t, n in (("capa", "capa.exe"), ("floss", "floss.exe"), ("die", "diec.exe"),
                                                         ("yara", "yara64.exe"))}
        self.rules = os.path.join(self.tmp.path, "rules")
        os.makedirs(self.rules)
        with open(os.path.join(self.rules, "a.yar"), "w") as fh:
            fh.write("rule Fixture_A { condition: true }\n")
        for t, p in self.paths.items():
            self.configure(t, p, self.rules if t == "yara" else None)
        self.outputs = {"capa": RunResult(0, json.dumps(CAPA_OUT).encode(), b""),
                        "floss": RunResult(0, json.dumps(FLOSS_OUT).encode(), b""),
                        "diec": RunResult(0, json.dumps(DIE_OUT).encode(), b""),
                        "yara64": lambda argv, kw: RunResult(
                            0, f"Fixture_A {argv[-1]}\nbad rule name; x\nFixture_B C:\\other.exe\n".encode(), b"")}

    def test_advanced_runs_tools_with_fixed_args(self):
        art = self.register("sample.exe", pegen.build_pe(imports={"KERNEL32.dll": ["ExitProcess"]}))
        job = self.analyze(art["id"], "advanced")
        self.assertEqual(job["state"], "completed", job)
        runs = [c for c in self.tool_calls if "--version" not in c["argv"]]
        sample = art["path"]
        self.assertEqual(len(runs), 4)
        expected = {
            self.paths["capa"]: [self.paths["capa"], "-j", "-q", sample],
            self.paths["floss"]: [self.paths["floss"], "-j", "-q", "--no", "static", sample],
            self.paths["die"]: [self.paths["die"], "-j", sample],
            self.paths["yara"]: [self.paths["yara"], "-w", os.path.join(self.rules, "a.yar"), sample],
        }
        for c in runs:
            self.assertEqual(c["argv"], expected[c["argv"][0]])
            self.assertNotEqual(os.path.normcase(c["argv"][0]), os.path.normcase(sample))
            self.assertLessEqual(set(c["env"]), {k for k in os.environ if k.upper() in ENV_KEYS} | {"PATH", "TEMP", "TMP"})
            self.assertNotEqual(c["cwd"], os.path.dirname(sample))
        st = self.static(art["id"])
        tools = {t["id"]: t for t in st["tools"]}
        self.assertEqual({t: tools[t]["status"] for t in tools}, {"capa": "ok", "floss": "ok", "die": "ok", "yara": "ok"})
        self.assertEqual(tools["capa"]["version"], "7.0.1")
        self.assertEqual(tools["yara"]["findings"]["matches"], ["Fixture_A"])
        self.assertEqual(tools["die"]["findings"]["detections"][1]["name"], "UPX")
        capa_rules = [m["rule"] for m in tools["capa"]["findings"]["matches"]]
        self.assertNotIn("contain loop", capa_rules)
        self.assertIn("<script>alert(1)</script>", capa_rules)  # data, rendered as text by the UI
        self.assertEqual(tools["capa"]["findings"]["matches"][0]["attack"], ["T1055"])
        self.assertTrue(st["packing"]["suspected"])
        self.assertTrue(any("UPX" in r for r in st["packing"]["reasons"]))
        caps = self.c.get(f"/artifacts/{art['id']}/capabilities?basis=inferred").json()["items"]
        capa_caps = [c for c in caps if c["source"] == "capa"]
        self.assertEqual({c["category"] for c in capa_caps}, {"injection", "cryptography"})
        decoded = self.c.get(f"/artifacts/{art['id']}/strings?encoding=floss_decoded").json()["items"]
        self.assertEqual(decoded[0]["value"], "http://decoded.example.com/x")
        self.assertEqual(decoded[0]["kind"], "url")
        self.assertIn("decoded.example.com", [i["value"] for i in st["indicators"]])
        self.assert_no_network()
        # same inputs -> cache hit, tools not re-run
        before = len(self.tool_calls)
        job = self.analyze(art["id"], "advanced")
        self.assertTrue(job["result"]["cached"])
        self.assertEqual(len(self.tool_calls), before)

    def test_tool_failures_are_partial_and_typed(self):
        self.outputs["capa"] = RunResult(None, b"", b"", timed_out=True)
        self.outputs["floss"] = RunResult(None, b"x" * 10, b"", output_exceeded=True)
        self.outputs["diec"] = RunResult(0, b"not json", b"")
        art = self.register("sample.exe", pegen.build_pe())
        job = self.analyze(art["id"], "advanced")
        self.assertEqual(job["state"], "partial", job)
        st = self.static(art["id"])
        self.assertEqual(st["status"], "partial")
        status = {t["id"]: t["status"] for t in st["tools"]}
        self.assertEqual(status, {"capa": "timeout", "floss": "output_limit", "die": "error", "yara": "ok"})
        # partial results are not cached
        job = self.analyze(art["id"], "advanced")
        self.assertFalse(job["result"]["cached"])

    def test_rules_changed_and_tool_replaced(self):
        art = self.register("sample.exe", pegen.build_pe())
        with open(os.path.join(self.rules, "b.yar"), "w") as fh:
            fh.write("rule Fixture_B { condition: true }\n")
        with open(self.paths["capa"], "ab") as fh:
            fh.write(b"swap")
        job = self.analyze(art["id"], "advanced")
        self.assertIn(job["state"], ("completed", "partial"), job)
        st = self.static(art["id"])
        status = {t["id"]: (t["status"], t.get("reason") or "") for t in st["tools"]}
        self.assertEqual(status["capa"][0], "unavailable")
        self.assertEqual(status["yara"][0], "unavailable")
        self.assertIn("rules changed", status["yara"][1])
        self.assertFalse(any(c["argv"][0] == self.paths["capa"] and "--version" not in c["argv"] for c in self.tool_calls))

    def test_policy_disabled_skips_tools(self):
        self.ctx.policy.set_enabled("static.tool_run", False, "off")
        art = self.register("sample.exe", pegen.build_pe())
        job = self.analyze(art["id"], "advanced")
        self.assertEqual(job["state"], "completed")
        st = self.static(art["id"])
        self.assertEqual(st["tools"], [])
        self.assertTrue(any("Optional tools were not run" in l for l in st["limitations"]))
        self.assertEqual([c for c in self.tool_calls if "--version" not in c["argv"]], [])


class NoToolsTests(StaticTestCase):
    def test_advanced_without_tools_degrades(self):
        art = self.register("sample.exe", pegen.build_pe())
        job = self.analyze(art["id"], "advanced")
        self.assertEqual(job["state"], "completed", job)
        st = self.static(art["id"])
        self.assertEqual(st["level"], "advanced")
        self.assertEqual(st["tools"], [])
        self.assertTrue(any("No optional analysis tools are configured" in l for l in st["limitations"]))
