"""Static analysis orchestration: verified bytes -> isolated parse -> optional tools -> signature -> persisted,
cached, paginated results and investigation evidence.

Every job re-reads the artifact through ``ctx.artifacts.read_verified`` (bytes must hash to the registered SHA-256)
and re-verifies the file after the path-based steps (tools, Authenticode), so a result can never describe bytes
other than the registered identity. Results are cached by SHA-256 + parser version + parse-affecting settings +
analysis level + tool versions/hashes/rule digests; signature observations are per run (they depend on the system).
"""
import os
import sqlite3
from datetime import datetime, timezone

from sentinel.foundation.errors import ApiError, ArtifactChanged, FeatureUnavailable, NotFound
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from . import capabilities as caps
from .classify import KINDS, classify, extract_indicators
from .peparse import LIMITS, PARSER_VERSION
from .runner import run_bounded
from .signature import SignatureObserver
from .tools import SPECS, ToolManager
from .workerio import WorkerError, run_worker

SOURCE = "sentinel.static"
TOOL = "sentinel.staticanalysis"
LEVELS = ("basic", "advanced")
STATUSES = ("completed", "partial", "malformed", "unsupported", "failed")
ENCODINGS = ("ascii", "utf16le", "floss_decoded", "floss_stack", "floss_tight")
MIB = 1024 * 1024

SETTINGS = {
    "static.max_file_bytes": ({"type": "integer", "minimum": MIB, "maximum": 512 * MIB}, 64 * MIB,
                              "Largest file (bytes) static analysis reads and parses."),
    "static.worker_timeout_s": ({"type": "integer", "minimum": 5, "maximum": 1800}, 120,
                                "Wall-clock limit for the isolated PE parser worker."),
    "static.worker_memory_mb": ({"type": "integer", "minimum": 128, "maximum": 8192}, 1024,
                                "Per-process memory limit of the parser worker (Windows job object)."),
    "static.strings_min_length": ({"type": "integer", "minimum": 4, "maximum": 64}, 5,
                                  "Minimum length of extracted ASCII/UTF-16LE strings."),
    "static.strings_max": ({"type": "integer", "minimum": 100, "maximum": 200000}, 20000,
                           "Maximum number of strings kept per file (raw strings stay local)."),
    "static.tool_timeout_s": ({"type": "integer", "minimum": 10, "maximum": 3600}, 600,
                              "Wall-clock limit for each optional analysis tool run."),
}
CACHE_SETTINGS = ("static.strings_min_length", "static.strings_max")

BASE_LIMITATIONS = [
    "Static analysis reads the file's bytes only; nothing was executed or loaded.",
    "Sample-controlled text (section and import names, strings, version information) is untrusted data and was "
    "escaped for display.",
    "Extracted URLs, domains and IP addresses are indicators only; Sentinel never contacts them. IP-like version "
    "numbers and file names that look like domains can appear.",
    "PE timestamps are set by the build tools and may be zero, forged or a reproducible-build hash; they are neither "
    "a build date nor an installation date.",
]


def _ev_pe(pe):
    if not pe:
        return None
    keep = ("pe_type", "machine", "arch", "timestamp", "subsystem", "is_dll", "entry_section", "import_count",
            "export_count", "overlay_size", "dotnet")
    out = {k: pe.get(k) for k in keep}
    out["sections"] = [{k: s[k] for k in ("name", "virtual_size", "raw_size", "entropy", "characteristics")}
                       for s in pe["sections"][:20]]
    out["tls_callbacks"] = (pe.get("tls") or {}).get("callbacks")
    out["has_certificate_table"] = pe.get("certificate") is not None
    out["version_info"] = (pe.get("resources") or {}).get("version_info")
    out["manifest"] = (pe.get("resources") or {}).get("manifest")
    out["resource_types"] = (pe.get("resources") or {}).get("types", [])[:30]
    out["anomalies"] = pe.get("anomalies", [])[:20]
    return out


class StaticService:
    def __init__(self, ctx):
        self.ctx = ctx
        self.signature = SignatureObserver(ctx.clock)
        self.tools = ToolManager(ctx)
        self.worker_runner = run_bounded  # test seam for the parser worker process

    # -- settings / cache

    def settings(self):
        return {k: self.ctx.settings.get(k) for k in SETTINGS}

    @staticmethod
    def cache_key(sha256, level, settings, tools):
        return digest({"sha256": sha256, "level": level, "parser": PARSER_VERSION, "limits": LIMITS,
                       "settings": {k: settings[k] for k in CACHE_SETTINGS},
                       "tools": sorted(tools, key=lambda t: t["id"])})

    def _cached(self, key):
        return self.ctx.db.query_one("SELECT id, status FROM static_results WHERE cache_key = ?", (key,))

    # -- job

    def run_job(self, job):
        ctx, p = self.ctx, job.params
        aid, level, iid = p["artifact_id"], p.get("level", "basic"), p.get("investigation_id")
        job.stage("verify")
        art = ctx.artifacts.get(aid)
        try:
            return self._analyze(job, art, level, iid)
        except ArtifactChanged as e:
            self._fail(job, art, level, iid, e.to_dict(), exc=e)

    def _analyze(self, job, art, level, iid):
        ctx, aid, sha = self.ctx, art["id"], art["sha256"]
        s = self.settings()
        if art["size"] > s["static.max_file_bytes"]:
            err = {"code": "payload_too_large",
                   "message": f"artifact is larger than the {s['static.max_file_bytes']}-byte static analysis limit",
                   "details": {"size": art["size"], "max_bytes": s["static.max_file_bytes"]}}
            self._fail(job, art, level, iid, err)
        run_lims, tools_snap, skipped = [], [], []
        if level == "advanced":
            try:
                ctx.policy.ensure_enabled("static.tool_run")
                tools_snap, skipped = self.tools.snapshot(cancel_check=job.check)
            except FeatureUnavailable as e:
                run_lims.append(f"Optional tools were not run: {e.message}.")
            if not tools_snap and not skipped and not run_lims:
                run_lims.append("No optional analysis tools are configured; the advanced level ran the built-in parser only.")
        key = self.cache_key(sha, level, s, tools_snap)
        job.check()
        hit = self._cached(key)
        if hit:
            ctx.artifacts.revalidate(aid)  # streamed re-hash: the cached result must still describe these bytes
            job.log("static result reused from cache", result_id=hit["id"])
            result_id, status = hit["id"], hit["status"]
        else:
            data = ctx.artifacts.read_verified(aid, s["static.max_file_bytes"])  # bytes hash to the registered identity
            job.stage("parse")
            try:
                parsed, wlims = run_worker(data, min_string_len=s["static.strings_min_length"],
                                           max_strings=s["static.strings_max"], timeout_s=s["static.worker_timeout_s"],
                                           memory_mb=s["static.worker_memory_mb"], cancel_check=job.check,
                                           runner=self.worker_runner)
            except WorkerError as e:
                self._fail(job, art, level, iid, e.to_dict(), exc=e)
            del data
            tool_results = []
            if tools_snap:
                job.stage("tools", progress=0.0)
                for i, snap in enumerate(tools_snap):
                    job.check()
                    tool_results.append(self.tools.run(snap, art["path"], sha, timeout_s=s["static.tool_timeout_s"],
                                                       cancel_check=job.check))
                    job.progress((i + 1) / len(tools_snap))
                ctx.artifacts.revalidate(aid)  # the tools read the path: make sure it still holds the same bytes
            result_id, status = self._store(sha, level, key, art["format"], parsed, tool_results, wlims, s)
        job.stage("signature")
        sig = self.signature.observe(art["path"])
        times = self._file_times(art["path"])
        ctx.artifacts.revalidate(aid)  # the signature check read the path
        run_status = status
        if sig["status"] == "error" and status == "completed":
            run_status = "partial"
            run_lims.append("The Authenticode check failed; the signature status is unknown.")
        run_id = self._record_run(art, level, result_id, run_status, bool(hit), sig, skipped, None, run_lims, iid, job.job_id,
                                  times)
        refs = self._evidence(run_id, iid) if iid else []
        an = ctx.analyses.create(kind="static.analysis", tool=TOOL, tool_version=PARSER_VERSION, artifact_id=aid,
                                 investigation_id=iid, config_digest=key, status=run_status, job_id=job.job_id,
                                 result={"static_id": run_id, "result_id": result_id, "status": run_status, "cached": bool(hit)},
                                 provenance={"source": SOURCE, "tool": TOOL, "tool_version": PARSER_VERSION,
                                             "collected_at": iso(ctx.clock.now())})
        job.add_result_ref("static", run_id)
        job.add_result_ref("analysis", an["id"])
        for ev in refs:
            job.add_result_ref("evidence", ev)
        if run_status == "partial":
            job.mark_partial("some static observations failed; see the result's tools/signature status")
        return {"static_id": run_id, "artifact_id": aid, "result_id": result_id, "status": run_status,
                "cached": bool(hit), "evidence_refs": refs}

    def _fail(self, job, art, level, iid, err, exc=None):
        run_id = self._record_run(art, level, None, "failed", False, None, [], err, [], iid, job.job_id)
        if iid:
            self._evidence(run_id, iid)
        job.add_result_ref("static", run_id)
        raise exc or ApiError(err["code"], err["message"], details=err.get("details"))

    # -- persistence

    def _store(self, sha, level, key, art_format, parsed, tool_results, wlims, s):
        ctx = self.ctx
        pe = parsed["pe"]
        rows = []
        for off, enc, value, length in parsed["strings"]:
            rows.append((off, enc, classify(value), value, length))
        for t in tool_results:
            for enc, value, length in t.pop("strings", []) or []:
                rows.append((None, enc, classify(value), value, length))
        indicators, ind_trunc = extract_indicators((r[0] or 0, r[3]) for r in rows)
        imports = parsed["imports"]
        cap_items, cap_lims = caps.classify_capabilities(imports=[(d, n, o) for d, n, o, _ in imports],
                                                         strings=(r[3] for r in rows), indicators=indicators, pe=pe,
                                                         tool_results=tool_results)
        packing = caps.packing(pe, [(d, n, o) for d, n, o, _ in imports], tool_results)
        tools_out = [{k: v for k, v in t.items() if k not in ("capabilities", "packing_reasons", "strings")} for t in tool_results]
        error = None
        if pe is not None:
            status, fmt = "completed", "pe"
        elif parsed["is_mz"] and parsed["pe_error"]:
            status, fmt = "malformed", "pe"
            error = {"code": parsed["pe_error"]["code"], "message": parsed["pe_error"]["message"]}
        else:
            status, fmt = "unsupported", art_format if art_format != "pe" else "unknown"
            error = {"code": "unsupported_format",
                     "message": "Only PE32/PE32+ images are parsed; strings, indicators and entropy were still extracted."}
        if any(t["status"] != "ok" for t in tool_results) and status == "completed":
            status = "partial"
        by_kind = {k: 0 for k in KINDS}
        by_enc = {}
        for r in rows:
            by_kind[r[2]] += 1
            by_enc[r[1]] = by_enc.get(r[1], 0) + 1
        dll_counts = {}
        for d, _, _, _ in imports:
            dll_counts[d] = dll_counts.get(d, 0) + 1
        limitations = list(BASE_LIMITATIONS) + list(wlims) + cap_lims
        limitations.insert(1, f"Strings are printable ASCII and UTF-16LE runs of at least {s['static.strings_min_length']} "
                              f"characters, at most {s['static.strings_max']} per file, each cut at "
                              f"{LIMITS['max_string_len']} characters; raw strings stay in the local database.")
        if parsed["strings_truncated"]:
            limitations.append("String extraction stopped at the configured maximum; later strings are not included.")
        if ind_trunc:
            limitations.append("Only the first 500 distinct network indicators are listed.")
        if pe and pe["anomalies"]:
            limitations.append("The PE headers contain anomalies (see pe.anomalies); some fields may be unreliable.")
        if pe and (pe["imports_truncated"] or pe["exports_truncated"]):
            limitations.append("Import or export lists were truncated at the parser's limits.")
        summary = {
            "format": fmt, "file": parsed["file"], "pe": pe, "packing": packing,
            "indicators": indicators, "indicators_truncated": ind_trunc,
            "strings_summary": {"stored": len(rows), "seen": parsed["strings_seen"], "truncated": parsed["strings_truncated"],
                                "by_kind": by_kind, "by_encoding": by_enc,
                                "min_length": s["static.strings_min_length"], "max_kept": s["static.strings_max"]},
            "imports_summary": {"count": len(imports), "dll_count": len(dll_counts),
                                "truncated": bool(pe and pe["imports_truncated"]),
                                "dlls": [{"dll": d, "count": c} for d, c in sorted(dll_counts.items())][:100]},
            "tools": tools_out, "parser": {"name": TOOL, "version": PARSER_VERSION},
        }
        rid, now = new_id("sres"), iso(ctx.clock.now())
        cacheable = status != "partial"
        with ctx.db.transaction() as conn:
            if cacheable:
                existing = conn.execute("SELECT id, status FROM static_results WHERE cache_key = ?", (key,)).fetchone()
                if existing:
                    return existing[0], existing[1]
            try:
                conn.execute("INSERT INTO static_results(id, schema_version, sha256, level, cache_key, parser_version, format,"
                             " status, summary, capabilities, error, limitations, strings_count, imports_count, created_at)"
                             " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (rid, SCHEMA_VERSION, sha, level, key if cacheable else None, PARSER_VERSION, fmt, status,
                              dumps(summary), dumps(cap_items), dumps(error) if error else None, dumps(limitations),
                              len(rows), len(imports), now))
            except sqlite3.IntegrityError:
                row = conn.execute("SELECT id, status FROM static_results WHERE cache_key = ?", (key,)).fetchone()
                return row[0], row[1]
            conn.executemany("INSERT INTO static_strings(result_id, seq, file_offset, encoding, kind, value, length)"
                             " VALUES (?,?,?,?,?,?,?)", ((rid, i, *r) for i, r in enumerate(rows)))
            conn.executemany("INSERT INTO static_imports(result_id, seq, dll, name, ordinal, delay) VALUES (?,?,?,?,?,?)",
                             ((rid, i, d, n, o, int(dl)) for i, (d, n, o, dl) in enumerate(imports)))
        return rid, status

    def _file_times(self, path):
        """Filesystem timestamps of the registered copy and a low-confidence installation-time estimate."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        stamp = lambda t: iso(datetime.fromtimestamp(t, timezone.utc))  # noqa: E731
        windows = os.name == "nt"
        return {
            "modified": stamp(st.st_mtime), "created": stamp(st.st_ctime) if windows else None,
            "install_time_estimate": {
                "value": stamp(st.st_ctime) if windows else None, "confidence": "low",
                "basis": "creation time of this file on the local NTFS volume" if windows else "unavailable on this platform",
                "provenance": {"source": "filesystem", "tool": "os.stat", "tool_version": None,
                               "collected_at": iso(self.ctx.clock.now())},
                "limitations": ["An estimate only: installers, archive extractors and copy tools may preserve, reset or set "
                                "file times, and file times can be changed deliberately.",
                                "It is when this copy appeared on disk, not when the program first ran."]},
        }

    def _record_run(self, art, level, result_id, status, cached, signature, tools, error, limitations, iid, job_id,
                    file_times=None):
        rid = new_id("sta")
        self.ctx.db.execute(
            "INSERT INTO static_runs(id, schema_version, artifact_id, result_id, sha256, level, status, cached, signature,"
            " file_times, tools, error, limitations, evidence_refs, investigation_id, job_id, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'[]',?,?,?)",
            (rid, SCHEMA_VERSION, art["id"], result_id, art["sha256"], level, status, int(cached),
             dumps(signature) if signature else None, dumps(file_times) if file_times else None, dumps(tools),
             dumps(error) if error else None, dumps(limitations), iid, job_id, iso(self.ctx.clock.now())))
        return rid

    def _evidence(self, run_id, iid):
        ctx = self.ctx
        out = self._compose(self._run(run_id))
        caps_items = self._result_caps(out["result_id"])
        base = {"artifact_id": out["artifact_id"], "static_id": run_id, "sha256": out["sha256"], "level": out["level"]}
        prov = {"source": SOURCE, "tool": TOOL, "tool_version": PARSER_VERSION, "collected_at": out["created_at"]}
        lims = out["limitations"]
        refs = []
        summary = {**base, "status": out["status"], "format": out["format"], "error": out["error"], "file": out["file"],
                   "pe": _ev_pe(out["pe"]), "packing": out["packing"], "indicators": (out["indicators"] or [])[:50],
                   "indicators_truncated": out["indicators_truncated"], "strings_summary": out["strings_summary"],
                   "imports_summary": {k: v for k, v in (out["imports_summary"] or {}).items() if k != "dlls"} or None,
                   "imported_dlls": [d["dll"] for d in ((out["imports_summary"] or {}).get("dlls") or [])][:50],
                   "tools": [{"id": t["id"], "version": t.get("version"), "status": t["status"]} for t in out["tools"]],
                   "file_times": out["file_times"]}
        refs.append(ctx.evidence.add(kind="static.summary", source=SOURCE, trust_class="machine_observation", data=summary,
                                     investigation_id=iid, observed_at=out["created_at"], limitations=lims, provenance=prov)["id"])
        if out["result_id"]:
            refs.append(ctx.evidence.add(kind="static.capabilities", source=SOURCE, trust_class="machine_observation",
                                         data={**base, "items": caps_items[:200]}, investigation_id=iid,
                                         observed_at=out["created_at"], provenance=prov,
                                         limitations=["Capabilities describe what the code can do; they are not a verdict.",
                                                      "Basis 'imported'/'referenced'/'inferred' come from static evidence only."])["id"])
        if out["signature"] and out["signature"].get("observed_at"):
            refs.append(ctx.evidence.add(kind="static.signature", source=SOURCE, trust_class="machine_observation",
                                         data={**base, "signature": out["signature"]}, investigation_id=iid,
                                         observed_at=out["signature"]["observed_at"], limitations=out["signature"]["limitations"],
                                         provenance={**prov, "tool": "Get-AuthenticodeSignature", "tool_version": None})["id"])
        ctx.db.execute("UPDATE static_runs SET evidence_refs = ? WHERE id = ?", (dumps(refs), run_id))
        return refs

    # -- queries

    def _run(self, run_id):
        row = self.ctx.db.query_one("SELECT * FROM static_runs WHERE id = ?", (run_id,))
        if not row:
            raise NotFound("static analysis")
        return row

    def _latest(self, aid, *, with_result=False):
        self.ctx.artifacts.get(aid)  # 404 for unknown artifacts
        where = " AND result_id IS NOT NULL" if with_result else ""
        row = self.ctx.db.query_one(f"SELECT * FROM static_runs WHERE artifact_id = ?{where} ORDER BY created_at DESC, id DESC LIMIT 1",
                                    (aid,))
        if not row:
            raise NotFound("static analysis")
        return row

    def _result_caps(self, result_id):
        if not result_id:
            return []
        return loads(self.ctx.db.scalar("SELECT capabilities FROM static_results WHERE id = ?", (result_id,)), [])

    def _compose(self, run):
        res = self.ctx.db.query_one("SELECT * FROM static_results WHERE id = ?", (run["result_id"],)) if run["result_id"] else None
        art = self.ctx.artifacts.get(run["artifact_id"])
        summary = loads(res["summary"]) if res else {}
        limitations = (loads(res["limitations"], []) if res else []) + loads(run["limitations"], [])
        if art["status"] != "valid" or art["sha256"] != run["sha256"]:
            limitations.insert(0, f"The artifact is now {art['status']}; this result describes the bytes registered as {run['sha256']}.")
        sig = loads(run["signature"]) or {"status": "error", "signer": None, "observed_at": None,
                                          "limitations": ["The signature was not checked because the analysis did not complete. "
                                                          "Status is unknown, not clean."]}
        packing = summary.get("packing") or {"suspected": None, "confidence": None, "reasons": [],
                                             "limitations": ["Not evaluated: the analysis did not complete."]}
        error = loads(run["error"]) or (loads(res["error"]) if res else None)
        return {
            "schema_version": SCHEMA_VERSION, "id": run["id"], "artifact_id": run["artifact_id"], "sha256": run["sha256"],
            "level": run["level"], "status": run["status"], "format": summary.get("format") or art["format"],
            "artifact_status": art["status"], "cached": bool(run["cached"]), "result_id": run["result_id"],
            "file": summary.get("file"), "pe": summary.get("pe"), "signature": sig, "packing": packing,
            "file_times": loads(run["file_times"]),
            "imports_summary": summary.get("imports_summary"), "strings_summary": summary.get("strings_summary"),
            "indicators": summary.get("indicators", []), "indicators_truncated": summary.get("indicators_truncated", False),
            "capability_count": len(self._result_caps(run["result_id"])),
            "tools": (summary.get("tools") or []) + loads(run["tools"], []),
            "error": error, "evidence_refs": loads(run["evidence_refs"], []), "investigation_id": run["investigation_id"],
            "job_id": run["job_id"], "limitations": limitations,
            "provenance": {"source": SOURCE, "tool": TOOL, "tool_version": PARSER_VERSION,
                           "collected_at": res["created_at"] if res else run["created_at"]},
            "analyzed_at": res["created_at"] if res else None, "created_at": run["created_at"],
        }

    def latest(self, aid):
        return self._compose(self._latest(aid))

    def strings(self, aid, *, limit, offset, q=None, kind=None, encoding=None):
        run = self._latest(aid, with_result=True)
        where, params = ["result_id = ?"], [run["result_id"]]
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if encoding:
            where.append("encoding = ?")
            params.append(encoding)
        if q:
            where.append("instr(lower(value), lower(?)) > 0")
            params.append(q)
        w = " AND ".join(where)
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM static_strings WHERE {w}", params)
        rows = self.ctx.db.query(f"SELECT seq, file_offset, encoding, kind, value, length FROM static_strings WHERE {w}"
                                 " ORDER BY seq LIMIT ? OFFSET ?", [*params, limit, offset])
        items = [{"offset": r["file_offset"], "encoding": r["encoding"], "kind": r["kind"], "value": r["value"],
                  "length": r["length"], "truncated": r["length"] > len(r["value"])} for r in rows]
        return items, total, run

    def imports(self, aid, *, limit, offset, q=None):
        run = self._latest(aid, with_result=True)
        where, params = "result_id = ?", [run["result_id"]]
        if q:
            where += " AND (instr(lower(dll), lower(?)) > 0 OR instr(lower(COALESCE(name, '')), lower(?)) > 0)"
            params += [q, q]
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM static_imports WHERE {where}", params)
        rows = self.ctx.db.query(f"SELECT dll, name, ordinal, delay FROM static_imports WHERE {where} ORDER BY seq LIMIT ? OFFSET ?",
                                 [*params, limit, offset])
        return [{"dll": r["dll"], "name": r["name"], "ordinal": r["ordinal"], "delay_load": bool(r["delay"])} for r in rows], total, run

    def capabilities(self, aid, *, limit, offset, category=None, basis=None):
        run = self._latest(aid, with_result=True)
        items = [c for c in self._result_caps(run["result_id"])
                 if (not category or c["category"] == category) and (not basis or c["basis"] == basis)]
        return items[offset:offset + limit], len(items), run

    # -- feature flags

    def features(self):
        flags = {"staticanalysis.pe": {"available": True, "enabled": True,
                                       "reason": "stdlib PE32/PE32+ parser in an isolated worker process"},
                 "staticanalysis.signature": self.signature.feature()}
        for tool_id in SPECS:
            item = self.tools.item(tool_id)
            flags[f"staticanalysis.tool.{tool_id}"] = {"available": item["available"], "enabled": item["available"],
                                                        "reason": item["reason"] or f"{item['name']} {item['version']} ready"}
        return flags
