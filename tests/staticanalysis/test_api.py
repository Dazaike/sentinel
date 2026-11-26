"""End-to-end static analysis over /api/v1: jobs, persistence, pagination, cache, identity revalidation, evidence,
unsupported/malformed/oversized inputs, worker failures, and the no-execution / no-network guarantees."""
import ast
import os
import re
import struct
import unittest
import unittest.mock

import sentinel.staticanalysis as sa
from sentinel.staticanalysis import runner
from sentinel.staticanalysis.runner import RunResult, worker_argv
from tests.staticanalysis import pegen
from tests.staticanalysis.helpers import PopenSpy, StaticTestCase

PKG_DIR = os.path.dirname(sa.__file__)
HOSTILE_STRINGS = ["cmd.exe /c del /q C:\\Windows\\System32\\*", "powershell -enc SQBFAFgA",
                   "http://malware.example.invalid/payload.exe", "<script>alert(document.cookie)</script>",
                   "'; DROP TABLE static_strings; --", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "SeDebugPrivilege"]


def sample_pe(**kw):
    kw.setdefault("imports", pegen.HARMLESS_IMPORTS)
    kw.setdefault("strings", HOSTILE_STRINGS + ["contact 198.51.100.77", "beacon.example.com"])
    kw.setdefault("utf16_strings", ["wide fixture value"])
    kw.setdefault("manifest", '<assembly><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></assembly>')
    kw.setdefault("version", {"CompanyName": "Fixture\u202eexe.txt", "ProductName": "Fixture"})
    return pegen.build_pe(**kw)


class AnalysisFlowTests(StaticTestCase):
    def test_full_flow_with_investigation(self):
        art = self.register("fixture\u202etxt.exe", sample_pe())
        inv = self.c.post("/investigations", {"target": {"type": "artifact", "artifact_id": art["id"]}}).json()
        with PopenSpy() as spy:
            r = self.c.post("/analysis/static", {"artifact_id": art["id"], "level": "basic", "investigation_id": inv["id"]})
            self.assertEqual(r.status, 202)
            self.assertEqual(r.json()["estimate"]["seconds"], None)
            self.assertEqual(r.json()["job"]["type"], "static.analyze")
            job = self.ctx.jobs.wait(r.json()["job"]["id"], 60)
        self.assertEqual(job["state"], "completed", job)
        # the only process started is the fixed-argv parser worker; the sample is never argv[0] or any argument
        self.assertEqual([c["argv"] for c in spy.calls], [worker_argv()])
        self.assertFalse(any(c["shell"] for c in spy.calls))
        self.assertFalse(any(art["path"] in a for c in spy.calls for a in c["argv"]))
        self.assertEqual(len(self.sig_calls), 1)
        self.assertNotIn(art["path"], self.sig_calls[0])
        self.assert_no_network()

        st = self.static(art["id"])
        for key in ("artifact_id", "sha256", "level", "status", "format", "pe", "signature", "packing", "tools",
                    "limitations", "created_at", "schema_version", "id", "provenance"):
            self.assertIn(key, st)
        self.assertEqual((st["status"], st["format"], st["level"], st["sha256"]), ("completed", "pe", "basic", art["sha256"]))
        pe = st["pe"]
        for key in ("machine", "arch", "timestamp", "subsystem", "is_dll", "entry_point", "image_base", "sections",
                    "import_count", "export_count", "overlay_size", "resources"):
            self.assertIn(key, pe)
        for s in pe["sections"]:
            self.assertEqual(set(s) >= {"name", "virtual_size", "raw_size", "entropy", "characteristics"}, True)
        self.assertEqual(set(pe["resources"]) >= {"count", "types"}, True)
        self.assertEqual(pe["resources"]["version_info"]["CompanyName"], "Fixture\\u202eexe.txt")
        self.assertEqual(st["signature"]["status"], "unsigned")
        est = st["file_times"]["install_time_estimate"]
        self.assertEqual((est["confidence"], est["provenance"]["source"]), ("low", "filesystem"))
        self.assertTrue(est["limitations"])
        self.assertIn(st["signature"]["status"], ("valid", "invalid", "unsigned", "unverified", "error"))
        self.assertEqual(set(st["packing"]) >= {"suspected", "reasons"}, True)
        self.assertIn("http://malware.example.invalid/payload.exe", [i["value"] for i in st["indicators"]])
        self.assertEqual(st["evidence_refs"], job["result"]["evidence_refs"])

        refs = {r["kind"]: r["id"] for r in job["result_refs"]}
        self.assertEqual(refs["static"], st["id"])
        self.assertIn("analysis", refs)
        an = self.ctx.analyses.get(refs["analysis"])
        self.assertEqual((an["kind"], an["artifact_id"], an["investigation_id"]), ("static.analysis", art["id"], inv["id"]))

        evs = self.c.get(f"/investigations/{inv['id']}/evidence").json()["items"]
        kinds = {e["kind"]: e for e in evs}
        self.assertTrue({"static.summary", "static.capabilities", "static.signature"} <= set(kinds))
        for k in ("static.summary", "static.capabilities", "static.signature"):
            self.assertEqual(kinds[k]["trust_class"], "machine_observation")
            self.assertEqual(kinds[k]["data"]["sha256"], art["sha256"])
            self.assertIn(kinds[k]["id"], st["evidence_refs"])
        self.assertNotIn("strings", kinds["static.summary"]["data"])
        self.assertNotIn(art["path"], str(kinds["static.summary"]["data"]))
        self.assertTrue(kinds["static.capabilities"]["data"]["items"])

        # capabilities: categories, bases and evidence
        caps = self.c.get(f"/artifacts/{art['id']}/capabilities?limit=200").json()
        cats = {(c["category"], c["basis"]) for c in caps["items"]}
        for want in [("injection", "imported"), ("keyboard_monitoring", "imported"), ("network", "imported"),
                     ("network", "inferred"), ("persistence", "inferred"), ("privilege", "referenced"),
                     ("privilege", "inferred"), ("process_creation", "imported")]:
            self.assertIn(want, cats)
        self.assertEqual(caps["page"]["total"], len(caps["items"]))
        only = self.c.get(f"/artifacts/{art['id']}/capabilities?category=injection").json()["items"]
        self.assertTrue(only and all(c["category"] == "injection" for c in only))
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/capabilities?basis=observed").json()["items"], [])
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/capabilities?category=bogus").status, 422)

    def test_strings_and_imports_pagination(self):
        art = self.register("sample.exe", sample_pe())
        self.assertEqual(self.analyze(art["id"])["state"], "completed")
        base = f"/artifacts/{art['id']}"
        p1 = self.c.get(f"{base}/strings?limit=5").json()
        self.assertEqual(len(p1["items"]), 5)
        total = p1["page"]["total"]
        p2 = self.c.get(f"{base}/strings?limit=5&offset=5").json()
        self.assertNotEqual(p1["items"], p2["items"])
        self.assertEqual(sorted(p1["items"][0]), ["encoding", "kind", "length", "offset", "truncated", "value"])
        urls = self.c.get(f"{base}/strings?kind=url").json()["items"]
        self.assertEqual([u["value"] for u in urls], ["http://malware.example.invalid/payload.exe"])
        reg = self.c.get(f"{base}/strings?kind=registry").json()["items"]
        self.assertTrue(reg)
        wide = self.c.get(f"{base}/strings?encoding=utf16le").json()["items"]
        self.assertIn("wide fixture value", [w["value"] for w in wide])
        q = self.c.get(f"{base}/strings?q=" + "DROP%20TABLE").json()
        self.assertEqual(q["page"]["total"], 1)
        self.assertEqual(q["items"][0]["value"], "'; DROP TABLE static_strings; --")
        self.assertEqual(self.c.get(f"{base}/strings?q=%25").json()["page"]["total"], 0)
        self.assertEqual(self.c.get(f"{base}/strings?limit=500").status, 422)
        self.assertEqual(self.c.get(f"{base}/strings?kind=evil").status, 422)
        self.assertEqual(self.c.get(f"{base}/strings?q=" + "x" * 300).status, 422)
        self.assertEqual(self.c.get(f"{base}/strings?limit=200").json()["page"]["total"], total)
        imps = self.c.get(f"{base}/imports?limit=3").json()
        self.assertEqual(len(imps["items"]), 3)
        self.assertEqual(sorted(imps["items"][0]), ["delay_load", "dll", "name", "ordinal"])
        total_imps = imps["page"]["total"]
        self.assertEqual(total_imps, sum(len(v) for v in pegen.HARMLESS_IMPORTS.values()))
        ords = [i for i in self.c.get(f"{base}/imports?q=ws2_32").json()["items"]]
        self.assertEqual([(i["name"], i["ordinal"]) for i in ords], [(None, 3), (None, 4), (None, 23)])

    def test_not_found_and_validation(self):
        self.assertEqual(self.c.post("/analysis/static", {"artifact_id": "art_missing"}).status, 404)
        art = self.register("sample.exe", sample_pe())
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/static").status, 404)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/strings").status, 404)
        self.assertEqual(self.c.post("/analysis/static", {"artifact_id": art["id"], "level": "deep"}).status, 422)
        self.assertEqual(self.c.post("/analysis/static", {"artifact_id": art["id"], "path": "C:\\x.exe"}).status, 422)
        self.assertEqual(self.c.post("/analysis/static", {"artifact_id": art["id"], "investigation_id": "inv_missing"}).status, 404)
        self.assertEqual(self.c.get("/artifacts/art_missing/static").status, 404)

    def test_features(self):
        f = self.c.get("/features").json()["features"]
        self.assertTrue(f["staticanalysis.pe"]["available"])
        self.assertIn("staticanalysis.signature", f)
        self.assertEqual(f["staticanalysis.worker_containment"]["available"], runner.IS_WINDOWS)
        keys = {i["key"] for i in self.c.get("/settings").json()["items"]}
        self.assertTrue({"static.max_file_bytes", "static.worker_timeout_s", "static.strings_max"} <= keys)


class CacheAndIdentityTests(StaticTestCase):
    def count_worker(self):
        calls = []
        real = self.svc.worker_runner

        def spy(argv, **kw):
            calls.append(argv)
            return real(argv, **kw)
        self.svc.worker_runner = spy
        return calls

    def test_cache_hit_and_settings_invalidation(self):
        calls = self.count_worker()
        art = self.register("sample.exe", sample_pe())
        j1 = self.analyze(art["id"])
        j2 = self.analyze(art["id"])
        self.assertEqual((j1["result"]["cached"], j2["result"]["cached"]), (False, True))
        self.assertEqual(j1["result"]["result_id"], j2["result"]["result_id"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(self.sig_calls), 2)  # the signature is observed on every run
        self.assertTrue(self.static(art["id"])["cached"])
        self.ctx.settings.set("static.strings_min_length", 8)
        j3 = self.analyze(art["id"])
        self.assertFalse(j3["result"]["cached"])
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(len(s["value"]) >= 8 for s in self.c.get(f"/artifacts/{art['id']}/strings?limit=200").json()["items"]))
        j4 = self.analyze(art["id"], level="advanced")
        self.assertFalse(j4["result"]["cached"])

    def test_bytes_change_blocks_and_never_reuses_stale_cache(self):
        calls = self.count_worker()
        art = self.register("sample.exe", sample_pe())
        self.assertEqual(self.analyze(art["id"])["state"], "completed")
        with open(art["path"], "r+b") as fh:
            fh.seek(0x500)
            fh.write(b"CHANGED!")
        job = self.analyze(art["id"])
        self.assertEqual(job["state"], "blocked")
        self.assertEqual(job["error"]["code"], "artifact_changed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}").json()["status"], "changed")
        st = self.static(art["id"])
        self.assertEqual(st["artifact_status"], "changed")
        self.assertIn("this result describes the bytes registered as", st["limitations"][0])
        # a changed artifact is refused up front
        r = self.c.post("/analysis/static", {"artifact_id": art["id"]})
        self.assertEqual(r.status, 409)
        self.assertEqual(r.json()["error"]["code"], "artifact_changed")
        # re-registering the new content creates a new identity; its analysis is not served from the old cache
        art2 = self.c.post("/artifacts", {"path": art["path"]}).json()
        self.assertNotEqual(art2["sha256"], art["sha256"])
        j = self.analyze(art2["id"])
        self.assertFalse(j["result"]["cached"])
        self.assertEqual(len(calls), 2)

    def test_cached_reuse_still_revalidates_identity(self):
        art = self.register("sample.exe", sample_pe())
        self.analyze(art["id"])
        with open(art["path"], "ab") as fh:
            fh.write(b"appended")
        job = self.analyze(art["id"])
        self.assertEqual(job["state"], "blocked")
        self.assertEqual(job["error"]["code"], "artifact_changed")

    def test_file_cannot_change_during_signature_check(self):
        """The registered file is pinned (no write/delete sharing) while the path-based steps read it (QA-33)."""
        art = self.register("sample.exe", sample_pe())
        refused = []

        def sig_then_tamper(argv, timeout_s):
            try:
                with open(art["path"], "ab") as fh:
                    fh.write(b"race")
            except PermissionError:
                refused.append(True)
            with open(art["path"], "rb") as fh:  # readers are unaffected
                refused.append(fh.read() == sample_pe())
            return RunResult(0, b'{"ok":true,"status":"NotSigned","signature_type":"None"}', b"")
        self.svc.signature.runner = sig_then_tamper
        job = self.analyze(art["id"])
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(refused, [True, True])
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}").json()["status"], "valid")
        with open(art["path"], "ab") as fh:  # the pin is released after the step
            fh.write(b"later")

    def test_file_open_for_writing_elsewhere_fails_typed(self):
        art = self.register("sample.exe", sample_pe())
        with open(art["path"], "r+b"):
            job = self.analyze(art["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("failed", "conflict"), job)
        self.assertEqual(job["error"]["details"]["reason"], "artifact_in_use")
        self.assertEqual(self.sig_calls, [])
        self.assertEqual(self.static(art["id"])["status"], "failed")
        self.assertEqual(self.analyze(art["id"])["state"], "completed")

    def test_sub_resources_of_changed_artifact_are_marked(self):
        art = self.register("sample.exe", sample_pe())
        self.assertEqual(self.analyze(art["id"])["state"], "completed")
        base = f"/artifacts/{art['id']}"
        for sub in ("strings", "imports", "capabilities"):
            page = self.c.get(f"{base}/{sub}").json()
            self.assertEqual((page["artifact_status"], page["sha256"], page["limitations"]), ("valid", art["sha256"], []))
        with open(art["path"], "ab") as fh:
            fh.write(b"appended")
        self.assertEqual(self.analyze(art["id"])["state"], "blocked")
        for sub in ("strings", "imports", "capabilities"):
            page = self.c.get(f"{base}/{sub}").json()
            self.assertEqual(page["artifact_status"], "changed")
            self.assertIn(f"describes the bytes registered as {art['sha256']}", page["limitations"][0])
            self.assertTrue(page["items"])

    def test_store_uses_short_transactions_and_publishes_atomically(self):
        """QA-01: string/import rows go in in short transactions; readers never see a half-stored result."""
        from sentinel.staticanalysis import service
        art = self.register("many.exe", sample_pe(strings=[f"fixture string {i:05d}" for i in range(400)]))
        db, seen = self.ctx.db, []
        orig = db.transaction

        def spy():
            # at the start of every write transaction no non-pending result may lack rows it will later have
            seen.append(db.query("SELECT id, status, strings_count FROM static_results"))
            return orig()
        db.transaction = spy
        try:
            with unittest.mock.patch.object(service, "STORE_TX_SECONDS", 0.0):
                self.assertEqual(self.analyze(art["id"])["state"], "completed")
        finally:
            del db.transaction
        self.assertGreater(len(seen), 400 // service.STORE_CHUNK_ROWS)  # one chunk per transaction here
        self.assertTrue(any(r["status"] == service.PENDING for snap in seen for r in snap))
        for snap in seen:
            for r in snap:
                if r["status"] != service.PENDING:
                    got = db.scalar("SELECT COUNT(*) FROM static_strings WHERE result_id = ?", (r["id"],))
                    self.assertEqual(got, r["strings_count"])
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM static_results WHERE status = ?", (service.PENDING,)), 0)
        st = self.static(art["id"])
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/strings").json()["page"]["total"], st["strings_summary"]["stored"])

    def test_store_failure_and_stale_pending_rows_are_removed(self):
        from sentinel.staticanalysis import service
        db = self.ctx.db
        db.execute("INSERT INTO static_results(id, schema_version, sha256, level, cache_key, parser_version, format, status,"
                   " summary, capabilities, error, limitations, strings_count, imports_count, created_at)"
                   " VALUES ('sres_stale', 1, 'x', 'basic', NULL, '1', 'pe', 'pending', '{}', '[]', NULL, '[]', 1, 0, 'now')")
        db.execute("INSERT INTO static_strings VALUES ('sres_stale', 0, 0, 'ascii', 'plain', 'left over', 9)")
        art = self.register("sample.exe", sample_pe())
        with unittest.mock.patch.object(service, "IMPORTS_SQL", "INSERT INTO no_such_table VALUES (?,?,?,?,?,?)"):
            self.assertEqual(self.analyze(art["id"])["state"], "failed")
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM static_results"), 0)
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM static_strings"), 0)
        self.assertEqual(self.analyze(art["id"])["state"], "completed")


class InputSafetyTests(StaticTestCase):
    def test_unsupported_format(self):
        art = self.register("notes.txt", b"plain text file with http://text.example.com/ and some words\n" * 3)
        job = self.analyze(art["id"])
        self.assertEqual(job["state"], "completed", job)
        st = self.static(art["id"])
        self.assertEqual(st["status"], "unsupported")
        self.assertIsNone(st["pe"])
        self.assertEqual(st["error"]["code"], "unsupported_format")
        self.assertIn("text.example.com", [i["value"] for i in st["indicators"]])
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/imports").json()["items"], [])

    def test_malformed_and_truncated_pe(self):
        good = sample_pe()
        for name, data, code in [("trunc.exe", good[:pegen.OPT_OFF + 30], "truncated"),
                                 ("badsig.exe", pegen.patch(good, pegen.E_LFANEW, b"XX\0\0"), "bad_pe_signature"),
                                 ("badlfanew.exe", pegen.patch(good, 0x3C, struct.pack("<I", 0x7FFFFFFF)), "bad_dos_header")]:
            with self.subTest(name=name):
                art = self.register(name, data)
                job = self.analyze(art["id"])
                self.assertEqual(job["state"], "completed", job)
                st = self.static(art["id"])
                self.assertEqual((st["status"], st["format"], st["pe"]), ("malformed", "pe", None))
                self.assertEqual(st["error"]["code"], code)

    def test_huge_declared_counts_complete(self):
        data = pegen.patch(sample_pe(), pegen.NSEC_OFF, struct.pack("<H", 0xFFFF))
        art = self.register("hugecount.exe", data)
        job = self.analyze(art["id"])
        self.assertEqual(job["state"], "completed", job)
        st = self.static(art["id"])
        self.assertTrue(any("sections" in a for a in st["pe"]["anomalies"]))
        self.assertTrue(any("anomalies" in l for l in st["limitations"]))

    def test_oversized_is_rejected(self):
        self.ctx.settings.set("static.max_file_bytes", 1024 * 1024)
        art = self.register("big.bin", b"MZ" + b"\0" * (1024 * 1024 + 10))
        r = self.c.post("/analysis/static", {"artifact_id": art["id"]})
        self.assertEqual(r.status, 413)
        self.assertEqual(r.json()["error"]["code"], "payload_too_large")

    def test_worker_timeout_and_crash_are_typed(self):
        art = self.register("sample.exe", sample_pe())
        for res, code in [(RunResult(None, b"", b"", timed_out=True), "worker_timeout"),
                          (RunResult(3, b"", b"boom"), "worker_failed"),
                          (RunResult(0, b"x" * 100, b"", output_exceeded=True), "worker_output_limit")]:
            with self.subTest(code=code):
                self.svc.worker_runner = lambda argv, res=res, **kw: res
                job = self.analyze(art["id"])
                self.assertEqual(job["state"], "failed")
                self.assertEqual(job["error"]["code"], code)
                st = self.static(art["id"])
                self.assertEqual((st["status"], st["error"]["code"]), ("failed", code))
                self.assertEqual(st["signature"]["status"], "error")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}/strings").status, 404)

    def test_worker_timeout_real_process(self):
        """A real worker that never answers is stopped at the configured timeout."""
        art = self.register("sample.exe", sample_pe())
        self.ctx.settings.set("static.worker_timeout_s", 5)
        real = self.svc.worker_runner
        self.svc.worker_runner = lambda argv, **kw: real([argv[0], "-I", "-S", "-c", "import time; time.sleep(60)"], **kw)
        job = self.analyze(art["id"], timeout=60)
        self.assertEqual(job["error"]["code"], "worker_timeout")

    def test_failed_run_with_investigation_records_evidence(self):
        art = self.register("sample.exe", sample_pe())
        inv = self.c.post("/investigations", {"target": {"type": "artifact", "artifact_id": art["id"]}}).json()
        self.svc.worker_runner = lambda argv, **kw: RunResult(None, b"", b"", timed_out=True)
        job = self.analyze(art["id"], investigation_id=inv["id"])
        self.assertEqual(job["state"], "failed")
        evs = self.c.get(f"/investigations/{inv['id']}/evidence?kind=static.summary").json()["items"]
        self.assertEqual(evs[0]["data"]["status"], "failed")
        self.assertEqual(evs[0]["data"]["error"]["code"], "worker_timeout")


class SourceSafetyTests(unittest.TestCase):
    NETWORK_MODULES = {"socket", "ssl", "http", "urllib.request", "ftplib", "smtplib", "requests", "asyncio", "telnetlib"}

    def test_package_never_imports_network_or_execution_apis(self):
        for name in os.listdir(PKG_DIR):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(PKG_DIR, name), encoding="utf-8") as fh:
                src = fh.read()
            tree = ast.parse(src)
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods = [node.module]
                for m in mods:
                    self.assertFalse(m in self.NETWORK_MODULES or m.split(".")[0] in {"socket", "ssl", "http", "requests"},
                                     f"{name} imports {m}")
                    if m == "subprocess":
                        self.assertEqual(name, "runner.py", f"{name} imports subprocess")
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    self.assertIsInstance(node.value, ast.Constant)
                    self.assertIs(node.value.value, False, name)
            for bad in (r"\bos\.system\(", r"\bos\.startfile\(", r"\bos\.popen\(", r"\bLoadLibrary\w*\(", r"\bWinExec\(",
                        r"\bShellExecute\w*\(", r"(?<![\w.])eval\(", r"(?<![\w.])exec\("):
                self.assertIsNone(re.search(bad, src), f"{name} matches {bad}")
