"""``triage.folder``: classify, hash and statically analyse the files of one folder. Nothing is ever executed.

Per file: the directory listing gives name and size; the first 4 KiB gives its type (PE, script, archive, other);
PE, script and archive files are registered as artifacts (hashed); PE files (up to a cap) go through the existing
non-executing static analysis in-process. Each file is then scored with the documented factors in ``scoring.py``.
A failure on one file never fails the scan. The result is a ranked list for review, not a verdict.
"""
import os

from sentinel.foundation.artifacts import sniff
from sentinel.foundation.errors import ApiError, NotFound
from sentinel.foundation.jobs import JobCancelled, JobTimeout
from sentinel.foundation.util import iso

from .common import clean_text
from .scoring import SCRIPT_EXT, band_of, score_file
from .walk import WalkStats, walk

MAX_ENTRIES = 50000  # files plus folders visited
MAX_DEPTH = 16
HEAD_BYTES = 4096
EVIDENCE_FILES = 15
KINDS = ("pe", "script", "archive", "elf", "other")
CANDIDATE_ORDER = ("pe", "script", "archive")


class _SubJob:
    """The slice of a job context the static service uses, bound to the parent's cancellation and timeout."""

    def __init__(self, parent, params):
        self._p, self.params, self.job_id = parent, params, parent.job_id
        self.partial_reason = None

    def check(self):
        self._p.check()

    def stage(self, *a, **k):
        pass

    def progress(self, *a, **k):
        pass

    def log(self, *a, **k):
        pass

    def add_result_ref(self, *a, **k):
        pass

    def mark_partial(self, reason):
        self.partial_reason = reason


def _kind_of(head, name):
    k = sniff(head, name)
    return k if k in ("pe", "script", "archive", "elf") else "other"


class FolderRunner:
    def __init__(self, service):
        self.t = service

    def run(self, job):
        t, ctx = self.t, self.t.ctx
        iid = job.params["investigation_id"]
        inv, rec = t.investigation(iid, "folder")
        root, recursive, max_files = rec["path"], bool(rec.get("recursive", True)), int(rec.get("max_files") or 500)
        if not os.path.isdir(root):
            raise NotFound("folder")
        start = t.monotonic()
        limit_s = t.setting("triage.folder_max_seconds")
        expired = lambda: t.monotonic() - start >= limit_s  # noqa: E731
        st = {"stats": WalkStats(), "limits": [], "truncated": False, "stopped": None, "registered": 0, "analyzed": 0, "failed": 0,
              "skipped_large": 0, "intel": None, "static": ctx.services.get("staticanalysis"), "rows": []}
        try:
            self._scan(job, iid, root, recursive, max_files, expired, st)
        except (JobCancelled, JobTimeout) as e:
            st["stopped"] = "cancelled" if isinstance(e, JobCancelled) else "time limit"
            st["truncated"] = True
            raise
        finally:
            refs = self._finalize(job, inv, root, recursive, max_files, st)
            for r in refs:
                job.add_result_ref("evidence", r)
        counts = self._counts(st["rows"])
        if st["truncated"]:
            job.mark_partial("; ".join(st["limits"]) or "The scan stopped at one of its limits.")
        return {"investigation_id": iid, "files": len(st["rows"]), "registered": st["registered"], "analyzed": st["analyzed"],
                "failed": st["failed"], **counts, "truncated": st["truncated"], "limits": st["limits"]}

    # -- stages

    def _scan(self, job, iid, root, recursive, max_files, expired, st):
        t = self.t
        stats = st["stats"]
        job.stage("enumerate")
        entries = list(walk(root, stats, recursive=recursive, max_files=max_files, max_entries=MAX_ENTRIES, max_depth=MAX_DEPTH,
                            check=job.check, expired=expired))
        if stats.stopped_by:
            st["truncated"] = True
            why = {"max_files": f"the {max_files}-file limit", "max_entries": f"the {MAX_ENTRIES}-entry limit", "time": "the time limit"}
            st["limits"].append(f"Enumeration stopped at {why[stats.stopped_by]}; files beyond it were not listed.")
        if stats.skipped_links:
            st["limits"].append(f"{stats.skipped_links} link(s) or junction(s) were skipped, not followed.")
        if stats.unreadable:
            st["limits"].append(f"{stats.unreadable} folder(s) or file(s) could not be read.")
        max_bytes = t.setting("triage.folder_max_file_bytes")

        job.stage("classify")
        for i, e in enumerate(entries):
            job.check()
            name, bidi = clean_text(e.name, 255)
            rel, _ = clean_text(os.path.relpath(e.path, root), 500)
            kind, status, note = "other", "listed", None
            if e.size > max_bytes:
                status, note = "skipped_large", f"larger than the {max_bytes // (1024 * 1024)} MiB limit; only listed"
                st["skipped_large"] += 1
                if os.path.splitext(e.name)[1].lower() in SCRIPT_EXT:
                    kind = "script"
            else:
                try:
                    with open(e.path, "rb") as fh:
                        kind = _kind_of(fh.read(HEAD_BYTES), e.name)
                except OSError:
                    status, note = "unreadable", "the file could not be opened"
            row = {"path": e.path, "rel_path": rel, "name": name, "kind": kind, "size": e.size, "status": status, "note": note,
                   "mtime": iso(_dt(e.mtime)), "bidi": bidi, "ext": os.path.splitext(e.name)[1], "analysis": None}
            self._rescore(row)
            row["id"] = t.store_file(iid, job.job_id, i, row)
            st["rows"].append(row)
        job.stage("register")
        cands = [r for k in CANDIDATE_ORDER for r in st["rows"] if r["kind"] == k and r["status"] == "listed"]
        for i, row in enumerate(cands):
            job.check()
            if expired():
                self._time_limit(st)
                for r in cands[i:]:
                    r["note"] = "not reached before the time limit; only listed"
                    t.update_file(r["id"], r)
                break
            try:
                art = t.ctx.artifacts.register(row["path"])
                row.update(artifact_id=art["id"], sha256=art["sha256"], status="hashed")
                st["registered"] += 1
            except ApiError as e:
                row.update(status="register_failed", note=f"could not be registered ({e.code})")
            self._rescore(row)
            t.update_file(row["id"], row)
            job.progress((i + 1) / len(cands))

        static = st["static"]
        pes = [r for r in st["rows"] if r["kind"] == "pe" and r["status"] == "hashed"]
        cap = t.setting("triage.folder_max_analyzed")
        if static is None and pes:
            st["limits"].append("Static analysis is not available, so executables were hashed and listed only.")
        elif pes:
            if len(pes) > cap:
                st["limits"].append(f"Only {cap} of {len(pes)} executables were analysed (limit); the rest are hashed and listed.")
                st["truncated"] = True
            job.stage("analyse", progress=0.0)
            intel = self._intel_reader()
            todo = pes[:cap]
            for i, row in enumerate(todo):
                job.check()
                if expired():
                    self._time_limit(st)
                    break
                self._analyze_one(job, static, intel, row, st)
                t.update_file(row["id"], row)
                job.progress((i + 1) / len(todo))
        job.stage("done", progress=1.0)

    def _time_limit(self, st):
        msg = "The time limit was reached; files not reached are only listed."
        if msg not in st["limits"]:
            st["limits"].append(msg)
        st["truncated"] = True

    def _intel_reader(self):
        """Autoruns VirusTotal results already stored from the user's last Autoruns scan (local, no request)."""
        try:
            from sentinel.intel.providers import AutorunsVT
            raw = self.t.ctx.legacy.module_raw("autoruns")
        except Exception:  # noqa: BLE001 - optional
            return None
        if not isinstance(raw, dict) or raw.get("status") != "done":
            return None
        provider = AutorunsVT()
        return lambda sha: provider.lookup(raw, {"type": "sha256", "value": sha}, raw.get("finished"))

    def _analyze_one(self, job, static, intel, row, st):
        sub = _SubJob(job, {"artifact_id": row["artifact_id"], "level": "basic"})
        try:
            static.run_job(sub)
            latest = static.latest(row["artifact_id"])
            caps = static.capabilities(row["artifact_id"], limit=200, offset=0)[0]
        except (JobCancelled, JobTimeout):
            raise
        except ApiError as e:
            row.update(status="analysis_failed", note=f"static analysis failed ({e.code}: {e.message})"[:300])
            st["failed"] += 1
            self._rescore(row)
            return
        except Exception as e:  # noqa: BLE001 - one bad file must not fail the scan
            row.update(status="analysis_failed", note=f"static analysis failed ({type(e).__name__})")
            st["failed"] += 1
            self._rescore(row)
            return
        pe = latest.get("pe") or {}
        sections = [s.get("entropy") for s in pe.get("sections") or [] if isinstance(s.get("entropy"), (int, float))]
        counts = {}
        for i in latest.get("indicators") or []:
            counts[i.get("type")] = counts.get(i.get("type"), 0) + 1
        analysis = {"static_id": latest["id"], "format": latest.get("format"), "status": latest["status"],
                    "signature": {"status": (latest.get("signature") or {}).get("status"),
                                  "signer": (latest.get("signature") or {}).get("signer")},
                    "packing": {k: (latest.get("packing") or {}).get(k) for k in ("suspected", "confidence")},
                    "file_entropy": (latest.get("file") or {}).get("entropy"), "section_entropy_max": max(sections) if sections else None,
                    "capabilities": [{k: c.get(k) for k in ("category", "name", "basis", "confidence")} for c in caps[:20]],
                    "indicator_counts": counts, "intel": None}
        if intel:
            try:
                res = intel(row["sha256"])
                s = res.get("summary") or {}
                vt = f"{s['vt_positives']}/{s['vt_total']}" if s.get("vt_positives") is not None else None
                analysis["intel"] = {"provider": "autoruns_vt", "status": res.get("status"), "assessment": res.get("assessment"),
                                     "vt": vt, "flagged": res.get("assessment") == "flagged"}
            except Exception:  # noqa: BLE001 - optional local lookup
                analysis["intel"] = None
        row["analysis"] = analysis
        row["status"] = "analyzed" if latest["status"] in ("completed", "partial", "malformed") else "analysis_failed"
        row["note"] = (latest.get("error") or {}).get("message") if latest["status"] != "completed" and latest.get("error") else row.get("note")
        st["analyzed"] += 1 if row["status"] == "analyzed" else 0
        self._rescore(row)

    # -- scoring and evidence

    @staticmethod
    def _rescore(row):
        a = row.get("analysis") or {}
        static = None
        if a:
            static = {"static_id": a.get("static_id"), "status": a.get("status"), "signature": a.get("signature"),
                      "packing": a.get("packing"), "file_entropy": a.get("file_entropy"),
                      "section_entropy_max": a.get("section_entropy_max"), "capabilities": a.get("capabilities"),
                      "indicators": [{"type": k} for k, n in (a.get("indicator_counts") or {}).items() if n]}
        row["score"], row["factors"] = score_file({"kind": row["kind"], "name": row["name"], "path": row["path"], "ext": row.get("ext"),
                                                   "bidi_name": row.get("bidi"), "static": static, "intel": a.get("intel")})
        row["band"] = band_of(row["score"])

    @staticmethod
    def _counts(rows):
        out = {"by_kind": {}, "by_status": {}, "by_band": {}}
        for r in rows:
            out["by_kind"][r["kind"]] = out["by_kind"].get(r["kind"], 0) + 1
            out["by_status"][r["status"]] = out["by_status"].get(r["status"], 0) + 1
            out["by_band"][r["band"]] = out["by_band"].get(r["band"], 0) + 1
        return out

    @staticmethod
    def _public(r):
        return {"path": clean_text(r["path"], 500)[0], "rel_path": r["rel_path"], "name": r["name"], "kind": r["kind"], "size": r["size"],
                "sha256": r.get("sha256"), "artifact_id": r.get("artifact_id"), "status": r["status"], "score": r["score"],
                "band": r["band"], "factors": [{"id": f["id"], "points": f["points"], "label": f["label"]} for f in r["factors"]],
                "analysis": r.get("analysis"), "note": r.get("note")}

    def _finalize(self, job, inv, root, recursive, max_files, st):
        t, ctx = self.t, self.t.ctx
        rows = st["rows"]
        ranked = sorted(rows, key=lambda r: (-r["score"], -r["size"], r["rel_path"].lower()))
        counts = self._counts(rows)
        now = iso(ctx.clock.now())
        prov = {"source": "sentinel.triage", "tool": "sentinel.triage", "tool_version": "1", "collected_at": now}
        lims = list(st["limits"])
        if st["stopped"]:
            lims.insert(0, f"The scan stopped early ({st['stopped']}); results are partial.")
        lims += ["Scores order files for review. They are not a verdict: a file with no factors was not found suspicious by these "
                 "checks, which is not the same as clean.",
                 "Nothing was executed. File names and paths are untrusted text from the file system; script contents were not analysed.",
                 "Static analysis only reads the bytes of PE files; it cannot see what a file does when run."]
        refs = []
        try:
            refs.append(ctx.evidence.add(
                kind="observation.folder_scan", source="sentinel.triage", trust_class="machine_observation",
                data={"folder": clean_text(root, 500)[0], "recursive": recursive, "max_files": max_files, "files_listed": len(rows),
                      **counts, "registered_artifacts": st["registered"], "analyzed": st["analyzed"], "analysis_failed": st["failed"],
                      "skipped_large": st["skipped_large"], "walk": st["stats"].as_dict(), "complete": not st["truncated"],
                      "top": [self._public(r) for r in ranked[:25] if r["score"] > 0],
                      "method": "file type from header, SHA-256, non-executing static analysis of PE files, documented additive factors"},
                investigation_id=inv["id"], observed_at=now, limitations=lims, provenance=prov)["id"])
            for r in [r for r in ranked if r["score"] > 0][:EVIDENCE_FILES]:
                ev = ctx.evidence.add(kind="observation.folder_file", source="sentinel.triage", trust_class="machine_observation",
                                      data=self._public(r), investigation_id=inv["id"], observed_at=now,
                                      limitations=["File name and path are untrusted text.", "A score is not a verdict."], provenance=prov)
                t.set_file_evidence(r["id"], ev["id"])
                refs.append(ev["id"])
        except Exception as e:  # noqa: BLE001 - evidence failure must not hide the stored rows
            job.log("folder evidence could not be written", error=type(e).__name__)
        return refs


def _dt(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc)
