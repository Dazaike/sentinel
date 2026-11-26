import hashlib
import os
import time
import unittest

from sentinel.foundation.errors import ApiError
from sentinel.triage.scoring import band_of, score_file
from tests.staticanalysis.helpers import PopenSpy
from tests.staticanalysis.pegen import build_pe
from tests.triage.helpers import PE_STUB, TriageCase, make_link

INJECT = {"kernel32.dll": ["WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx"]}


def by_name(files):
    return {f["name"]: f for f in files["items"]}


class FolderTests(TriageCase):
    @staticmethod
    def sha(path):
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def populate(self):
        self.dropper = self.write("scan/Downloads/dropper.exe", build_pe(imports=INJECT))
        self.write("scan/ok.exe", build_pe())
        self.write("scan/photo.jpg", build_pe())
        self.write("scan/invoice.pdf.exe", PE_STUB)
        self.write("scan/run.ps1", b"Write-Host hello")
        self.write("scan/data.zip", b"PK\x03\x04" + b"\0" * 30)
        self.write("scan/notes.txt", b"just text")
        return os.path.join(self.root, "scan")

    def test_classifies_registers_analyses_and_ranks_with_explicit_factors(self):
        folder = self.populate()
        with PopenSpy() as spy:
            started, job = self.folder(folder)
        self.assertEqual(job["state"], "completed", job)
        files = self.files(started)
        rows = by_name(files)
        self.assertEqual({n: r["kind"] for n, r in rows.items()},
                         {"dropper.exe": "pe", "ok.exe": "pe", "photo.jpg": "pe", "invoice.pdf.exe": "pe", "run.ps1": "script",
                          "data.zip": "archive", "notes.txt": "other"})
        scores = [f["score"] for f in files["items"]]
        self.assertEqual(scores, sorted(scores, reverse=True))  # ranked by score, best first
        self.assertEqual({f["name"] for f in files["items"][:3]}, {"dropper.exe", "invoice.pdf.exe", "photo.jpg"})
        self.assertEqual(files["items"][-1]["name"], "notes.txt")
        ids = lambda n: {f["id"] for f in rows[n]["factors"]}  # noqa: E731
        self.assertIn("capability:injection", ids("dropper.exe"))
        self.assertIn("unsigned", ids("dropper.exe"))
        self.assertIn("disguised_extension", ids("photo.jpg"))
        self.assertIn("double_extension", ids("invoice.pdf.exe"))
        self.assertIn("malformed_pe", ids("invoice.pdf.exe"))
        self.assertIn("script_file", ids("run.ps1"))
        self.assertEqual([f["id"] for f in rows["notes.txt"]["factors"]], [])
        self.assertEqual(rows["notes.txt"]["status"], "listed")
        self.assertIsNone(rows["notes.txt"]["artifact_id"])
        self.assertEqual(rows["dropper.exe"]["status"], "analyzed")
        self.assertEqual(rows["dropper.exe"]["sha256"], self.sha(self.dropper))
        self.assertTrue(rows["dropper.exe"]["analysis"]["static_id"].startswith("sta_"))
        for f in rows["dropper.exe"]["factors"]:
            self.assertTrue(f["label"] and f["points"] > 0 and isinstance(f["evidence"], dict))
        self.assertEqual(rows["dropper.exe"]["score"], sum(f["points"] for f in rows["dropper.exe"]["factors"]))
        self.assertEqual(self.c.get("/artifacts").json()["page"]["total"], 6)  # every PE, script and archive; not the text file
        # nothing in the folder was started: the only processes spawned are the isolated parser workers (no sample path in argv)
        self.assertFalse([a for a in spy.calls if folder in " ".join(map(str, a))])
        # evidence
        scan = self.evidence(started, "observation.folder_scan")[0]
        self.assertTrue(scan["data"]["complete"])
        self.assertEqual(scan["data"]["files_listed"], 7)
        tops = [t["score"] for t in scan["data"]["top"]]
        self.assertEqual(tops, sorted(tops, reverse=True))
        self.assertTrue(any("not the same as clean" in x for x in scan["limitations"]))
        per_file = self.evidence(started, "observation.folder_file")
        self.assertEqual(len(per_file), 5)  # every file with a score above 0
        self.assertEqual(rows["dropper.exe"]["evidence_id"] is not None, True)

    def test_sorting_and_filters(self):
        folder = self.populate()
        started, _ = self.folder(folder)
        names = [f["name"] for f in self.files(started, sort="name", order="asc")["items"]]
        self.assertEqual(names, sorted(names, key=str.lower))
        self.assertEqual([f["name"] for f in self.files(started, kind="script")["items"]], ["run.ps1"])
        self.assertEqual(self.files(started)["band_counts"]["none"] + sum(v for k, v in self.files(started)["band_counts"].items() if k != "none"), 7)
        sizes = [f["size"] for f in self.files(started, sort="size")["items"]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))
        self.assertEqual(self.c.get(f"/investigations/{started['investigation']['id']}/triage/files?sort=bogus").status, 422)

    def test_local_autoruns_vt_result_adds_a_factor(self):
        folder = self.populate()
        sha = self.sha(self.dropper)
        cols = ["Entry", "SHA-256", "VT detection"]
        self.legacy.modules["autoruns"] = {"id": "autoruns", "name": "Autoruns", "status": "done", "finished": "2026-01-01T01:00:00",
                                           "table": {"columns": cols, "rows": [{"cells": ["dropper", sha, "7|70"], "key": "dropper"}]}}
        started, _ = self.folder(folder)
        row = by_name(self.files(started))["dropper.exe"]
        self.assertIn("intel_flagged", {f["id"] for f in row["factors"]})
        self.assertEqual(row["analysis"]["intel"]["vt"], "7/70")

    def test_one_failing_file_does_not_fail_the_scan(self):
        folder = self.populate()
        static = self.ctx.services["staticanalysis"]
        real = static.run_job

        def flaky(job):
            if job.params["artifact_id"] == self.c.post("/artifacts", {"path": os.path.join(folder, "ok.exe")}).json()["id"]:
                raise ApiError("conflict", "pretend the file is locked")
            return real(job)
        static.run_job = flaky
        started, job = self.folder(folder)
        self.assertEqual(job["state"], "completed", job)
        rows = by_name(self.files(started))
        self.assertEqual(rows["ok.exe"]["status"], "analysis_failed")
        self.assertIn("locked", rows["ok.exe"]["note"])
        self.assertEqual(rows["dropper.exe"]["status"], "analyzed")
        self.assertEqual(job["result"]["failed"], 1)

    def test_analysis_cap_hashes_and_lists_the_rest(self):
        folder = self.populate()
        self.setting("triage.folder_max_analyzed", 1)
        started, job = self.folder(folder)
        self.assertEqual(job["state"], "partial")
        statuses = [f["status"] for f in self.files(started)["items"] if f["kind"] == "pe"]
        self.assertEqual(len(statuses), 4)
        self.assertEqual(statuses.count("analyzed"), 1)
        self.assertEqual(statuses.count("hashed"), 3)
        scan = self.evidence(started, "observation.folder_scan")[0]
        self.assertFalse(scan["data"]["complete"])
        self.assertTrue(any("Only 1 of 4" in x for x in scan["limitations"]))

    def test_file_cap_marks_the_scan_partial(self):
        for i in range(6):
            self.write(f"cap/f{i}.txt")
        started, job = self.folder(os.path.join(self.root, "cap"), max_files=3)
        self.assertEqual(job["state"], "partial")
        self.assertEqual(self.files(started)["page"]["total"], 3)
        scan = self.evidence(started, "observation.folder_scan")[0]
        self.assertEqual(scan["data"]["walk"]["stopped_by"], "max_files")

    def test_not_recursive(self):
        self.write("flat/a.txt")
        self.write("flat/sub/b.txt")
        started, _ = self.folder(os.path.join(self.root, "flat"), recursive=False)
        self.assertEqual([f["name"] for f in self.files(started)["items"]], ["a.txt"])

    def test_large_files_are_only_listed(self):
        self.write("big/huge.exe", PE_STUB + b"\0" * (1024 * 1024 + 10))
        self.setting("triage.folder_max_file_bytes", 1024 * 1024)
        started, _ = self.folder(os.path.join(self.root, "big"))
        row = self.files(started)["items"][0]
        self.assertEqual(row["status"], "skipped_large")
        self.assertIsNone(row["artifact_id"])
        self.assertIsNone(row["sha256"])

    def test_links_are_not_followed(self):
        self.write("lnk/scan/own.txt")
        self.write("lnk/outside/secret.txt")
        if not make_link(os.path.join(self.root, "lnk", "scan", "link"), os.path.join(self.root, "lnk", "outside")):
            self.skipTest("cannot create a symlink or junction here")
        started, _ = self.folder(os.path.join(self.root, "lnk", "scan"))
        self.assertEqual([f["name"] for f in self.files(started)["items"]], ["own.txt"])
        scan = self.evidence(started, "observation.folder_scan")[0]
        self.assertEqual(scan["data"]["walk"]["skipped_links"], 1)

    def test_time_limit_leaves_remaining_files_listed(self):
        folder = self.populate()
        self.setting("triage.folder_max_seconds", 30)
        ticks = iter(range(0, 100000, 20))
        self.svc.monotonic = lambda: next(ticks)
        started, job = self.folder(folder)
        self.assertEqual(job["state"], "partial")
        rows = self.files(started)["items"]
        self.assertTrue([r for r in rows if r["kind"] == "pe" and r["status"] == "listed" and "time limit" in (r["note"] or "")])

    def test_cancel_stops_the_scan_and_keeps_what_was_found(self):
        folder = self.populate()
        static = self.ctx.services["staticanalysis"]
        import threading
        entered = threading.Event()

        def stuck(sub):
            entered.set()
            while not sub._p.cancelled:
                time.sleep(0.01)
            sub.check()
        static.run_job = stuck
        started = self.start("folder", {"path": folder})
        self.assertTrue(entered.wait(30))
        self.assertEqual(self.c.post(f"/jobs/{started['job']['id']}/cancel").status, 200)
        job = self.finish(started)
        self.assertEqual(job["state"], "cancelled")
        self.assertEqual(self.files(started)["page"]["total"], 7)
        scan = self.evidence(started, "observation.folder_scan")[0]
        self.assertFalse(scan["data"]["complete"])
        self.assertIn("stopped early", scan["limitations"][0])

    def test_without_static_analysis_files_are_hashed_and_listed(self):
        folder = self.populate()
        self.ctx.services.pop("staticanalysis")
        started, job = self.folder(folder)
        self.assertEqual(job["state"], "completed")
        self.assertEqual({f["status"] for f in self.files(started)["items"] if f["kind"] == "pe"}, {"hashed"})

    def test_validation(self):
        for bad in ("relative\\dir", self.write("afile.txt"), "C:\\", "\\\\server\\share\\x", os.path.join(self.root, "missing")):
            self.assertEqual(self.c.post("/investigations/folder", {"path": bad}).status, 422, bad)
        self.assertEqual(self.c.post("/investigations/folder", {"path": self.root, "max_files": 5000}).status, 422)

    def test_search_and_folder_filters_in_the_investigation_list(self):
        self.populate()
        self.start("folder", {"path": os.path.join(self.root, "scan")})
        self.start("search", {"query": "svchost"})
        for t in ("search", "folder"):
            self.assertEqual(self.c.get(f"/investigations?target_type={t}").json()["page"]["total"], 1)


class ScoringTests(unittest.TestCase):
    base = {"kind": "pe", "name": "a.exe", "path": "C:\\x\\a.exe", "ext": ".exe"}

    def test_nothing_examined_scores_zero_and_is_not_called_clean(self):
        score, factors = score_file({**self.base, "static": {"status": "completed", "signature": {"status": "valid"}}})
        self.assertEqual((score, factors, band_of(score)), (0, [], "none"))

    def test_capability_points_are_capped(self):
        caps = [{"category": c, "name": c, "basis": "imported", "confidence": "high"}
                for c in ("injection", "credential_access", "keyboard_monitoring", "privilege")]
        score, factors = score_file({**self.base, "static": {"capabilities": caps}})
        self.assertEqual(score, 8)
        self.assertEqual(band_of(score), "high")

    def test_inferred_or_low_confidence_capabilities_do_not_count(self):
        caps = [{"category": "injection", "name": "x", "basis": "inferred", "confidence": "high"},
                {"category": "credential_access", "name": "y", "basis": "imported", "confidence": "low"}]
        self.assertEqual(score_file({**self.base, "static": {"capabilities": caps}})[0], 0)

    def test_bands(self):
        self.assertEqual([band_of(s) for s in (0, 1, 3, 4, 7, 8, 20)], ["none", "low", "low", "medium", "medium", "high", "high"])

    def test_double_extension_and_bidi_name(self):
        score, factors = score_file({"kind": "other", "name": "report.pdf.exe", "path": "C:\\x", "ext": ".exe", "bidi_name": True})
        self.assertEqual({f["id"] for f in factors}, {"double_extension", "bidi_name"})
        self.assertEqual(score, 7)


if __name__ == "__main__":
    unittest.main()
