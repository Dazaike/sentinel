import os
from sentinel.ai.context import ContextBuilder
from sentinel.foundation.legacy import UnavailableLegacyBridge
from tests.triage.helpers import BlockingLegacy, TriageCase, fake_connection, fake_process

QUESTION = "Is chrome_update.exe safe?"
PROC_PATH = r"C:\Users\x\AppData\Roaming\chrome_update.exe"


def module(mid, name, text="", table=None):
    return {"id": mid, "name": name, "status": "done", "started": "2026-01-01T01:00:00", "finished": "2026-01-01T01:05:00",
            "ranElevated": False, "error": None, "text": text, "table": table, "flags": []}


class SearchTests(TriageCase):
    def populate(self):
        self.legacy.live["procs"] = [
            fake_process(pid=100, name="chrome_update.exe", path=PROC_PATH, cmd="chrome_update.exe --silent", level=2),
            fake_process(pid=101, name="notepad.exe", path=r"C:\Windows\notepad.exe", cmd="notepad.exe")]
        self.legacy.live["conns"] = [fake_connection(pid=100, name="chrome_update.exe", ra="185.10.1.2", rp=443),
                                     fake_connection(pid=101, name="notepad.exe", ra="203.0.113.10", rp=80)]
        cols = ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"]
        self.legacy.modules = {
            "persistence": module("persistence", "Persistence", "=== RUN KEYS ===\nHKCU Run: chrome_update.exe\nHKCU Run: other.exe\n"),
            "autoruns": module("autoruns", "Autoruns", "1 entries\n", {"columns": cols, "rows": [
                {"cells": ["chrome_update", "Logon", "HKCU\\Run", "(Not verified)", "", PROC_PATH, PROC_PATH, "ab" * 32],
                 "key": "chrome_update | Logon | HKCU\\Run", "level": 2, "flags": []}]}),
            "tasks": {**module("tasks", "Tasks"), "status": "idle", "text": ""},
        }
        self.dl = self.write("Downloads/chrome_update.exe", b"MZ-not-run")
        self.write("Downloads/readme.txt", b"hello")

    def test_question_finds_hits_in_every_source_and_each_is_investigable(self):
        self.populate()
        art = self.c.post("/artifacts", {"path": self.write("keep/chrome_update.exe", b"abc")}).json()
        started, job = self.search(QUESTION, [self.root])
        self.assertEqual(job["state"], "completed", job)
        got = self.hits(started)
        by_source = {}
        for h in got["items"]:
            by_source.setdefault(h["source"], []).append(h)
        self.assertEqual(set(by_source), {"process", "connection", "scan_module", "artifact", "file"})
        self.assertEqual(by_source["process"][0]["target"], {"type": "process", "pid": 100, "start": "2026-01-01T00:00:00.0000000+00:00"})
        self.assertEqual(by_source["artifact"][0]["artifact_id"], art["id"])
        self.assertTrue({"module_line", "module_row"} <= {h["kind"] for h in by_source["scan_module"]})
        self.assertEqual(by_source["file"][0]["target"]["type"], "file")
        # the process result lists the process-name hit with a severity from the live rules
        self.assertEqual(by_source["process"][0]["severity"], "med")
        # every typed target can really be investigated
        for h in got["items"]:
            t = h["target"]
            if t["type"] == "file":
                r = self.c.post("/artifacts", {"path": t["path"]})
            else:
                r = self.c.post("/investigations", {"target": t})
            self.assertIn(r.status, (200, 201), (h, r.body))
        self.assertEqual(got["source_counts"]["process"], 1)

    def test_connection_question_with_ip_wildcard(self):
        self.populate()
        started, job = self.search("What is connecting to 185.x.x.x?")
        got = self.hits(started)
        self.assertEqual([(h["source"], h["target"]["ra"]) for h in got["items"]], [("connection", "185.10.1.2")])
        self.assertEqual(got["items"][0]["file_path"], PROC_PATH)

    def test_evidence_and_ai_context_carry_the_question_as_untrusted_data(self):
        self.populate()
        started, _ = self.search(QUESTION, [self.root])
        kinds = {e["kind"]: e for e in self.evidence(started)}
        self.assertEqual(kinds["observation.search"]["trust_class"], "user_assertion")
        self.assertEqual(kinds["observation.search"]["data"]["record"]["query"], QUESTION)
        summary = kinds["observation.search_summary"]["data"]
        self.assertEqual(summary["terms"], [{"kind": "filename", "value": "chrome_update.exe"}])
        self.assertTrue(summary["complete"])
        hit_rows = self.evidence(started, "observation.search_hit")
        self.assertEqual({e["data"]["source"] for e in hit_rows}, {"process", "connection", "scan_module", "file"})
        block = ContextBuilder(self.ctx).build(started["investigation"]["id"], "deep").block
        ctx_kinds = {e["kind"]: e for e in block["evidence"]}
        self.assertEqual(ctx_kinds["observation.search"]["trust_class"], "user_assertion")
        self.assertIn(QUESTION, str(ctx_kinds["observation.search"]["data"]))
        self.assertIn("observation.search_hit", ctx_kinds)
        self.assertEqual(block["investigation"]["target_type"], "search")

    def test_new_evidence_kinds_keep_the_ui_freshness_digest_in_step_with_the_ai_context(self):
        """ui/src/lib/v1/present.ts aiContextDigest replicates ContextBuilder's selection: current evidence without ai./deep.,
        observation-first then (created_at, id), capped at the mode's size, sha256 of the sorted [id, digest] pairs."""
        from sentinel.foundation.util import digest
        self.populate()
        started, _ = self.search(QUESTION, [self.root])
        iid = started["investigation"]["id"]
        rows = [e for e in self.evidence(started) if not e["superseded_by"] and not e["kind"].startswith(("ai.", "deep."))]
        for mode, cap in (("quick", 15), ("deep", 40)):
            usable = sorted(rows, key=lambda e: (not e["kind"].startswith("observation."), e["created_at"], e["id"]))[:cap]
            expected = digest([list(p) for p in sorted((e["id"], e["digest"]) for e in usable)])
            self.assertEqual(ContextBuilder(self.ctx).build(iid, mode).evidence_digest, expected, mode)

    def test_summary_is_honest_about_method_and_scope(self):
        self.populate()
        started, _ = self.search(QUESTION)
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertIn("deterministic", ev["data"]["method"])
        self.assertTrue(any("No folder was chosen" in x or "well-known" in x for x in ev["limitations"]) or ev["data"]["scope_mode"] == "default")
        self.assertTrue(any("not mean" in x and "safe" in x for x in ev["limitations"]))

    def test_total_and_per_source_caps(self):
        self.legacy.live["procs"] = [fake_process(pid=1000 + i, name="svchost.exe", start=f"2026-01-01T00:00:{i % 60:02d}.0Z") for i in range(150)]
        started, job = self.search("svchost")
        self.assertEqual(job["state"], "completed")  # capped results are not an incomplete search
        got = self.hits(started)
        self.assertEqual(got["page"]["total"], 100)  # per-source cap
        self.setting("triage.search_max_hits", 10)
        started, _ = self.search("svchost")
        self.assertEqual(self.hits(started)["page"]["total"], 10)
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertTrue(ev["data"]["results_capped"])

    def test_file_system_entry_cap_ends_partial_and_says_so(self):
        for i in range(1100):
            self.write(f"many/f{i:04d}.dat")
        self.setting("triage.search_max_entries", 1000)
        started, job = self.search("f0001.dat", [self.root])
        self.assertEqual(job["state"], "partial", job)
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertFalse(ev["data"]["complete"])
        self.assertEqual(ev["data"]["coverage"]["sources"]["files"]["roots"][0]["stopped_by"], "max_entries")

    def test_time_limit_ends_partial(self):
        for i in range(400):
            self.write(f"t/f{i:03d}.dat")
        self.setting("triage.search_max_seconds", 10)
        ticks = iter(range(0, 10000, 6))
        self.svc.monotonic = lambda: next(ticks)
        started, job = self.search("f001.dat", [self.root])
        self.assertEqual(job["state"], "partial", job)
        files = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")["data"]["coverage"]["sources"]["files"]
        self.assertEqual(files["stopped_by"], "time")

    def test_default_locations_are_used_when_no_folder_is_given(self):
        self.write("home/Downloads/chrome_update.exe", b"1")
        self.svc.locations = lambda: [{"label": "Downloads", "path": os.path.join(self.root, "home", "Downloads")}]
        started, _ = self.search(QUESTION)
        got = self.hits(started)
        self.assertEqual([h["kind"] for h in got["items"]], ["file"])
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertEqual(ev["data"]["scope_mode"], "default")
        self.assertEqual(ev["data"]["locations_searched"], [os.path.join(self.root, "home", "Downloads")])

    def test_path_in_question_registers_the_file_once(self):
        p = self.write("drop/payload.bin", b"harmless bytes")
        started, _ = self.search(f"what is {p}")
        got = self.hits(started)
        arts = [h for h in got["items"] if h["source"] == "artifact"]
        self.assertEqual(len(arts), 1)
        listed = self.c.get("/artifacts").json()["items"]
        self.assertEqual([a["id"] for a in listed], [arts[0]["artifact_id"]])
        self.assertEqual(self.c.post(f"/investigations/{started['investigation']['id']}/triage/run", {}).status, 202)

    def test_question_without_terms_completes_with_no_hits(self):
        started, job = self.search("is it safe?")
        self.assertEqual(job["state"], "completed")
        self.assertEqual(self.hits(started)["page"]["total"], 0)
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertTrue(any("no searchable terms" in x for x in ev["limitations"]))

    def test_unavailable_legacy_monitor_is_reported_not_fatal(self):
        self.ctx.legacy = UnavailableLegacyBridge()
        self.write("a/svchost.exe")
        started, job = self.search("svchost", [self.root])
        self.assertIn(job["state"], ("completed", "partial"))
        self.assertEqual([h["source"] for h in self.hits(started)["items"]], ["file"])

    def test_rerun_shows_only_the_latest_run(self):
        self.populate()
        started, _ = self.search(QUESTION)
        r = self.c.post(f"/investigations/{started['investigation']['id']}/triage/run", {})
        self.finish({"job": r.json()["job"]})
        total = self.hits(started)["page"]["total"]
        self.assertEqual(total, sum(self.hits(started)["source_counts"].values()))
        self.assertEqual(total, 4)  # one process, its connection, two scan lines: not doubled by the first run

    def test_validation(self):
        self.assertEqual(self.c.post("/investigations/search", {"query": "x" * 501}).status, 422)
        self.assertEqual(self.c.post("/investigations/search", {"query": "   "}).status, 422)
        self.assertEqual(self.c.post("/investigations/search", {"query": "a", "scopes": ["relative\\dir"]}).status, 422)
        self.assertEqual(self.c.post("/investigations/search", {"query": "a", "scopes": [self.write("f.txt")]}).status, 422)
        self.assertEqual(self.c.post("/investigations/search", {"query": "a", "scopes": [self.root] * 6}).status, 422)
        self.assertEqual(self.c.get("/triage/terms?q=").status, 422)

    def test_terms_preview_has_no_side_effects(self):
        r = self.c.get("/triage/terms?q=Is%20chrome_update.exe%20safe%3F")
        self.assertEqual(r.json()["terms"], [{"kind": "filename", "value": "chrome_update.exe"}])
        self.assertEqual(self.ctx.jobs.list()[1], 0)


class CancelTests(TriageCase):
    def make_legacy(self):
        return BlockingLegacy(live={"procs": [fake_process(pid=7, name="svchost.exe")], "conns": [], "consent": [], "ts": 1.0,
                                    "error": None, "defender": {}})

    def test_cancel_keeps_partial_evidence(self):
        started = self.start("search", {"query": "svchost"})
        jid = started["job"]["id"]
        self.assertTrue(self.legacy.entered.wait(10))
        self.assertEqual(self.c.post(f"/jobs/{jid}/cancel").status, 200)
        self.legacy.release.set()
        job = self.finish(started)
        self.assertEqual(job["state"], "cancelled")
        ev = next(e for e in self.evidence(started) if e["kind"] == "observation.search_summary")
        self.assertFalse(ev["data"]["complete"])
        self.assertIn("stopped early", ev["limitations"][0])


if __name__ == "__main__":
    import unittest
    unittest.main()
