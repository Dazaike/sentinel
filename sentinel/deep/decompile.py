"""Decompilation jobs (Ghidra), function storage, paginated search and exact-scope sharing as evidence.

Pseudocode is untrusted decompiler output kept in the local database under the key ``pseudocode``. It is returned
only by ``GET /artifacts/:id/functions/:function_id`` and never enters evidence ``data`` unless the user names the
functions in ``POST /deep/functions/share`` (``include_pseudocode``). Nothing here sends anything over the network.
"""
import hashlib
import re

from sentinel.foundation.errors import ApiError, ArtifactChanged, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.jobs import JobCancelled, JobTimeout
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id
from sentinel.staticanalysis.capabilities import CATALOG, WS2_ORDINALS, normalize_api

from . import ghidra

SOURCE = "sentinel.deep"
MIB = 1024 * 1024
SHARE_MAX_FUNCTIONS = 50
SHARE_MAX_PSEUDOCODE = 10
SHARE_PSEUDOCODE_CHARS = 16000
ORDINAL_RE = re.compile(r"^Ordinal_(\d{1,5})$")
AUTO_NAME = re.compile(r"^(?:FUN|SUB|sub|thunk_FUN|LAB)_[0-9A-Fa-f]{4,16}$")

SETTINGS = {
    "deep.ghidra_timeout_s": ({"type": "integer", "minimum": 60, "maximum": 14400}, 1800,
                              "Wall-clock limit for one Ghidra headless run (import, analysis, export)."),
    "deep.ghidra_memory_mb": ({"type": "integer", "minimum": 1024, "maximum": 65536}, 8192,
                              "Per-process committed-memory limit for Ghidra's processes (Windows job object)."),
    "deep.max_file_bytes": ({"type": "integer", "minimum": MIB, "maximum": 512 * MIB}, 128 * MIB,
                            "Largest artifact (bytes) sent to decompilation."),
    "deep.max_functions": ({"type": "integer", "minimum": 100, "maximum": 200000}, 50000,
                           "Most functions exported per decompilation."),
    "deep.max_pseudocode_functions": ({"type": "integer", "minimum": 0, "maximum": 5000}, 200,
                                      "Functions decompiled to pseudocode per run (those calling the most imported APIs first)."),
    "deep.max_pseudocode_chars": ({"type": "integer", "minimum": 1000, "maximum": 200000}, 30000,
                                  "Characters of pseudocode kept per function."),
    "deep.max_output_bytes": ({"type": "integer", "minimum": MIB, "maximum": 1024 * MIB}, 256 * MIB,
                              "Largest export file read back from Ghidra."),
}

BASE_LIMITATIONS = [
    "Pseudocode is Ghidra's reconstruction from machine code; it is not the original source and may be wrong, "
    "incomplete or misleading. It is untrusted text: never run, compile or follow it.",
    "Function names are Ghidra's labels; names from symbols or exports are controlled by the file's author.",
    "Capability links map imported APIs a function calls to static capability categories; dynamically resolved APIs "
    "are not linked, and a link is not a verdict.",
    "Pseudocode stays in the local database; it is never part of evidence or AI context unless shared explicitly, and "
    "it is never sent to any network destination.",
]


def api_categories(dll, name):
    m = ORDINAL_RE.match(name or "")
    if m and (dll or "").lower() in ("ws2_32.dll", "wsock32.dll"):
        name = WS2_ORDINALS.get(int(m.group(1)), name)
    api = normalize_api(name)
    return sorted({c[1] for c in CATALOG if api in c[3]})


def function_id(address):
    return f"fn_{address}"


def is_auto_name(name):
    return bool(AUTO_NAME.match(name or ""))


class Decompiler:
    def __init__(self, ctx):
        self.ctx = ctx
        self.tool = ghidra.GhidraTool(ctx)

    def settings(self):
        return {k: self.ctx.settings.get(k) for k in SETTINGS}

    @property
    def static(self):
        svc = self.ctx.services.get("staticanalysis")
        if svc is None:
            raise FeatureUnavailable("deep.decompile", "the static analysis package is not loaded")
        return svc

    # -- preconditions

    def require_pe(self, art):
        """Decompilation needs a static result (format check) for these exact bytes."""
        try:
            st = self.static.latest(art["id"])
        except NotFound:
            raise ApiError("conflict", "run static analysis (POST /analysis/static) on this artifact first",
                           details={"reason": "static_analysis_required", "artifact_id": art["id"]}) from None
        if st["sha256"] != art["sha256"] or st["status"] == "failed":
            raise ApiError("conflict", "the latest static analysis of this artifact did not complete; run it again",
                           details={"reason": "static_analysis_required", "artifact_id": art["id"]})
        if not st.get("pe"):
            raise ValidationFailed("unsupported format", [{"path": "$.artifact_id", "code": "unsupported_format",
                                                           "message": "only PE32/PE32+ images can be decompiled"}])
        return st

    def check_submit(self, art):
        if art["status"] != "valid":
            raise ArtifactChanged(art["id"], art["status"])
        self.ctx.policy.ensure_enabled("deep.decompile")
        item = self.tool.item()
        if not item["available"]:
            raise FeatureUnavailable("tool ghidra", item["reason"] or item["status"])
        max_bytes = self.ctx.settings.get("deep.max_file_bytes")
        if art["size"] > max_bytes:
            raise ApiError("payload_too_large", "artifact is larger than the decompilation limit",
                           details={"size": art["size"], "max_bytes": max_bytes})
        return self.require_pe(art)

    # -- job

    def cache_key(self, sha, row, script_sha, eff):
        ver = loads(row["version"]) or {}
        return digest({"sha256": sha, "tool": "ghidra", "version": ver.get("version"), "pins": row["pin_digest"],
                       "script": script_sha, "export": [ghidra.EXPORT_FORMAT, ghidra.EXPORT_VERSION, ghidra.DECOMPILE_TIMEOUT_S],
                       "settings": eff})

    def run_job(self, job):
        ctx, p = self.ctx, job.params
        job.stage("verify")
        art = ctx.artifacts.get(p["artifact_id"])
        iid = p.get("investigation_id")
        s = self.settings()
        eff = {"max_functions": min(p.get("max_functions") or s["deep.max_functions"], s["deep.max_functions"]),
               "max_pseudocode_functions": s["deep.max_pseudocode_functions"],
               "max_pseudocode_chars": s["deep.max_pseudocode_chars"]}
        rec = {"art": art, "iid": iid, "job": job, "settings": eff, "row": None, "script_sha": None, "key": None}
        try:
            ctx.policy.ensure_enabled("deep.decompile")
            if art["size"] > s["deep.max_file_bytes"]:
                raise ApiError("payload_too_large", "artifact is larger than the decompilation limit",
                               details={"size": art["size"], "max_bytes": s["deep.max_file_bytes"]})
            st = self.require_pe(art)
            rec["row"] = row = self.tool.verify()  # re-hash the pinned launcher before every run
            rec["script_sha"] = script_sha = digest_bytes(ghidra.script_bytes())
            rec["key"] = key = self.cache_key(art["sha256"], row, script_sha, eff)
            hit = ctx.db.query_one("SELECT id, data_id FROM deep_decompilations WHERE cache_key = ? AND status = 'completed'"
                                   " AND data_id IS NOT NULL ORDER BY created_at DESC LIMIT 1", (key,))
            if hit:
                ctx.artifacts.revalidate(art["id"])
                src = self._get_row(hit["id"])
                job.log("decompilation reused from cache", decompilation_id=hit["id"])
                return self._finish(rec, "completed", data_id=src["data_id"], cached=True, program=loads(src["program"]),
                                    counts=(src["function_count"], src["pseudocode_count"]), truncated=bool(src["truncated"]),
                                    run=loads(src["run"]), limitations=loads(src["limitations"], []))
            data = ctx.artifacts.read_verified(art["id"], s["deep.max_file_bytes"])
            work = self.tool.workdir()
            try:
                sample, _ = ghidra.prepare_workdir(work, data, art["sha256"])
                del data
                argv, out = self.tool.argv(row, work, sample=sample, max_functions=eff["max_functions"],
                                           max_pseudo=eff["max_pseudocode_functions"], max_chars=eff["max_pseudocode_chars"],
                                           analysis_timeout_s=max(30, s["deep.ghidra_timeout_s"] * 2 // 3))
                if argv[0] in (art["path"], sample) or argv[0] != row["headless_path"]:
                    raise ApiError("internal", "refusing to run the analyzed file")  # defence in depth
                job.stage("decompile")
                parse = lambda: ghidra.parse_export(out, max_bytes=s["deep.max_output_bytes"],  # noqa: E731
                                                    max_functions=eff["max_functions"], max_chars=eff["max_pseudocode_chars"])
                try:
                    res = self.tool.run(argv, work, timeout_s=s["deep.ghidra_timeout_s"], memory_mb=s["deep.ghidra_memory_mb"],
                                        max_stdout=4 * MIB, cancel_check=job.check)
                except OSError as e:
                    raise ApiError("tool_start_failed", f"Ghidra could not be started ({type(e).__name__})") from None
                except (JobCancelled, JobTimeout) as e:
                    why = "cancelled by the user" if isinstance(e, JobCancelled) else "stopped at the job time limit"
                    lims = [f"Ghidra was {why}; only functions exported before that are stored."]
                    intact = ghidra.file_sha256(sample) == art["sha256"]
                    try:
                        ctx.artifacts.revalidate(art["id"])
                    except ArtifactChanged:
                        intact = False
                    if not intact:
                        lims.append("The file changed during the run; the partial export was discarded.")
                    self._finish(rec, "cancelled" if isinstance(e, JobCancelled) else "partial",
                                 parsed=parse() if intact else None, st=st, extra_lims=lims)
                    raise
                ctx.audit.record("execution", "deep.ghidra_run", target=art["id"],
                                 details={"exit_code": res.returncode, "duration_s": res.duration_s,
                                          "timed_out": res.timed_out, "output_exceeded": res.output_exceeded})
                job.stage("parse")
                parsed = parse()
                copy_intact = ghidra.file_sha256(sample) == art["sha256"]
            finally:
                ghidra.cleanup(work)
            ctx.artifacts.revalidate(art["id"])  # the registered file must still hold the analysed identity
            if not copy_intact:
                raise ApiError("analysis_input_changed", "the analysed copy changed during the run; results discarded")
            return self._conclude(rec, res, parsed, st)
        except ApiError as e:
            if not rec.get("done"):
                self._finish(rec, "blocked" if e.code in ("artifact_changed", "feature_unavailable") else "failed",
                             error=e.to_dict())
            raise

    def _conclude(self, rec, res, parsed, st):
        lims, status = [], "completed"
        if not res.contained and res.containment_error:
            lims.append("Ghidra ran without a job object: " + ghidra.sanitize(res.containment_error, 200))
        if res.timed_out:
            status = "partial"
            lims.append(f"Ghidra exceeded {self.ctx.settings.get('deep.ghidra_timeout_s')} s and was stopped.")
        if res.output_exceeded:
            status = "partial"
            lims.append("Ghidra's console output exceeded its cap and the run was stopped.")
        if parsed["output_truncated"]:
            status = "partial"
            lims.append("The export exceeded deep.max_output_bytes; later records were not read.")
        if parsed["header"] is None:
            err = {"code": "tool_output_invalid",
                   "message": f"Ghidra produced no usable export (exit code {res.returncode}); check that Java and Ghidra run."}
            self._finish(rec, "failed", error=err)
            raise ApiError("tool_output_invalid", err["message"], status=502)
        if not parsed["complete"]:
            status = "partial"
            lims.append(f"The export ended early (exit code {res.returncode}); functions after that point are missing.")
        elif res.returncode not in (0, None):
            lims.append(f"Ghidra exited with code {res.returncode} after writing a complete export.")
        if parsed["bad_lines"]:
            lims.append(f"{parsed['bad_lines']} malformed export record(s) were ignored.")
        return self._finish(rec, status, parsed=parsed, st=st, extra_lims=lims,
                            run={"exit_code": res.returncode, "duration_s": res.duration_s, "timed_out": res.timed_out,
                                 "contained": res.contained})

    # -- persistence

    def _function_rows(self, decomp_id, parsed, st):
        cap_ids = {}
        try:
            caps, _, _ = self.static.capabilities(st["artifact_id"], limit=10000, offset=0)
        except (NotFound, FeatureUnavailable):
            caps = []
        for c in caps:
            for ev in c.get("evidence") or []:
                if ev.get("type") in ("import", "api") and isinstance(ev.get("value"), str):
                    api = normalize_api(ev["value"].split("!")[-1].split(" ")[0])
                    cap_ids.setdefault(api, set()).add(c["id"])
        rows, n_pseudo = [], 0
        for i, f in enumerate(parsed["functions"]):
            cats, ids = set(), set()
            for imp in f["imports"]:
                cats.update(api_categories(imp["dll"], imp["name"]))
                ids.update(cap_ids.get(normalize_api(imp["name"]), ()))
            code = parsed["pseudocode"].get(f["address"])
            n_pseudo += bool(code)
            links = {"categories": sorted(cats), "capability_ids": sorted(ids)}
            rows.append((decomp_id, i, function_id(f["address"]), f["address"], f["name"], f["size"], int(f["is_thunk"]),
                         f["xrefs_in"], len(f["calls"]) + len(f["imports"]), f["signature"],
                         dumps(f["calls"]),
                         dumps(f["called_by"]), dumps(f["imports"]), dumps(f["strings"]), dumps(links),
                         code[0] if code else None, int(bool(code and code[1]))))
        return rows, n_pseudo

    def _finish(self, rec, status, *, parsed=None, st=None, data_id=None, cached=False, program=None, counts=(0, 0),
                truncated=False, run=None, error=None, extra_lims=(), limitations=None):
        ctx, art, job = self.ctx, rec["art"], rec["job"]
        rec["done"] = True
        did = new_id("dec")
        rows, n_pseudo = [], 0
        if parsed is not None and parsed.get("header") and parsed["functions"]:
            rows, n_pseudo = self._function_rows(did, parsed, st)
            data_id, counts, truncated = did, (len(rows), n_pseudo), parsed["truncated"]
            program = parsed["header"]
        lims = list(limitations) if limitations is not None else list(BASE_LIMITATIONS) + list(ghidra.LIMITATIONS)
        lims += list(extra_lims)
        if truncated and limitations is None:
            lims.append(f"Only the first {rec['settings']['max_functions']} functions were exported.")
        if st and (st.get("pe") or {}).get("dotnet"):
            lims.append("This is a .NET assembly: Ghidra decompiles native code only; managed (IL) code is not decompiled "
                        "and no .NET decompiler adapter is available.")
        row = rec["row"]
        ver = (loads(row["version"]) or {}).get("version") if row else None
        cacheable = status == "completed" and data_id is not None and not cached
        with ctx.db.transaction() as conn:
            conn.execute(
                "INSERT INTO deep_decompilations(id, schema_version, artifact_id, sha256, status, cached, data_id, cache_key, tool,"
                " tool_version, tool_digest, script_sha256, settings, program, function_count, pseudocode_count, truncated, run,"
                " error, limitations, evidence_refs, investigation_id, job_id, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'[]',?,?,?)",
                (did, SCHEMA_VERSION, art["id"], art["sha256"], status, int(cached), data_id,
                 rec["key"] if (cacheable or cached) else None, "ghidra", ver, row["pin_digest"] if row else None,
                 rec["script_sha"], dumps(rec["settings"]), dumps(program) if program else None, counts[0], counts[1],
                 int(bool(truncated)), dumps(run) if run else None, dumps(error) if error else None, dumps(lims),
                 rec["iid"], job.job_id, iso(ctx.clock.now())))
            if rows:
                conn.executemany(
                    "INSERT INTO deep_functions(decomp_id, seq, id, address, name, size, is_thunk, xrefs_in, xrefs_out, signature,"
                    " calls, called_by, imports, strings, capability_links, pseudocode, pseudocode_truncated)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        job.add_result_ref("decompilation", did)
        refs = []
        if rec["iid"] and data_id:
            refs.append(self._summary_evidence(did, rec["iid"]))
            ctx.db.execute("UPDATE deep_decompilations SET evidence_refs = ? WHERE id = ?", (dumps(refs), did))
            for ev in refs:
                job.add_result_ref("evidence", ev)
        if status in ("completed", "partial") or data_id:
            an = ctx.analyses.create(kind="deep.decompile", tool="ghidra", tool_version=ver, artifact_id=art["id"],
                                     investigation_id=rec["iid"], config_digest=rec["key"], status=status, job_id=job.job_id,
                                     result={"decompilation_id": did, "status": status, "cached": cached,
                                             "function_count": counts[0]},
                                     provenance={"source": SOURCE, "tool": "ghidra", "tool_version": ver,
                                                 "collected_at": iso(ctx.clock.now())})
            job.add_result_ref("analysis", an["id"])
        if status == "partial":
            job.mark_partial("the decompilation is incomplete; see its limitations")
        return {"decompilation_id": did, "artifact_id": art["id"], "status": status, "cached": cached,
                "function_count": counts[0], "pseudocode_count": counts[1], "evidence_refs": refs}

    # -- queries

    def _get_row(self, did):
        row = self.ctx.db.query_one("SELECT * FROM deep_decompilations WHERE id = ?", (did,))
        if not row:
            raise NotFound("decompilation")
        return row

    def latest_with_data(self, aid):
        self.ctx.artifacts.get(aid)
        row = self.ctx.db.query_one("SELECT * FROM deep_decompilations WHERE artifact_id = ? AND data_id IS NOT NULL"
                                    " ORDER BY created_at DESC, id DESC LIMIT 1", (aid,))
        if not row:
            raise NotFound("decompilation")
        return row

    def artifact_identity(self, row):
        """``{sha256, artifact_status, limitations}`` of a decompilation row: when the artifact changed since the run,
        one limitation says the data describes the previously registered bytes (QA-34)."""
        art = self.ctx.artifacts.get(row["artifact_id"])
        stale = art["status"] != "valid" or art["sha256"] != row["sha256"]
        return {"sha256": row["sha256"], "artifact_status": art["status"],
                "limitations": [f"The artifact is now {art['status']}; this result describes the bytes registered as "
                                f"{row['sha256']}."] if stale else []}

    def out(self, row):
        ident = self.artifact_identity(row)
        lims = ident["limitations"] + loads(row["limitations"], [])
        return {"schema_version": row["schema_version"], "id": row["id"], "artifact_id": row["artifact_id"],
                "sha256": row["sha256"], "artifact_status": ident["artifact_status"], "status": row["status"],
                "cached": bool(row["cached"]), "data_id": row["data_id"],
                "tool": {"id": row["tool"], "version": row["tool_version"], "pin_digest": row["tool_digest"],
                         "script_sha256": row["script_sha256"]},
                "settings": loads(row["settings"], {}), "program": loads(row["program"]),
                "function_count": row["function_count"], "pseudocode_count": row["pseudocode_count"],
                "truncated": bool(row["truncated"]), "run": loads(row["run"]), "error": loads(row["error"]),
                "evidence_refs": loads(row["evidence_refs"], []), "investigation_id": row["investigation_id"],
                "job_id": row["job_id"], "limitations": lims,
                "provenance": {"source": SOURCE, "tool": "ghidra", "tool_version": row["tool_version"],
                               "collected_at": row["created_at"]},
                "created_at": row["created_at"]}

    def get(self, did):
        return self.out(self._get_row(did))

    @staticmethod
    def _fn(r, *, detail=False):
        links = loads(r["capability_links"], {})
        out = {"id": r["id"], "name": r["name"], "address": r["address"], "size": r["size"], "is_thunk": bool(r["is_thunk"]),
               "xrefs_in": r["xrefs_in"], "xrefs_out": r["xrefs_out"], "capability_links": links.get("categories", []),
               "capability_ids": links.get("capability_ids", []), "has_pseudocode": r["pseudocode"] is not None,
               "imports": [f"{i['dll']}!{i['name']}" if i["dll"] else i["name"] for i in loads(r["imports"], [])]}
        if detail:
            out["signature"] = r["signature"]
        return out

    def functions(self, aid, *, limit, offset, q=None, capability=None):
        dec = self.latest_with_data(aid)
        where, params = ["decomp_id = ?"], [dec["data_id"]]
        if q:
            where.append("(instr(lower(name), lower(?)) > 0 OR instr(address, lower(?)) > 0 OR instr(lower(imports), lower(?)) > 0)")
            params += [q, q.removeprefix("0x"), q]
        if capability:
            where.append("instr(capability_links, ?) > 0")
            params.append(f'"{capability}"')
        w = " AND ".join(where)
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM deep_functions WHERE {w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM deep_functions WHERE {w} ORDER BY seq LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._fn(r) for r in rows], total, dec

    def _names(self, data_id, addresses):
        if not addresses:
            return []
        rows = self.ctx.db.query(f"SELECT id, name, address FROM deep_functions WHERE decomp_id = ? AND address IN"
                                 f" ({','.join('?' * len(addresses))})", [data_id, *addresses])
        known = {r["address"]: r for r in rows}
        return [{"id": known[a]["id"], "name": known[a]["name"], "address": a} if a in known
                else {"id": None, "name": None, "address": a} for a in addresses]

    def function(self, aid, fid):
        dec = self.latest_with_data(aid)
        r = self.ctx.db.query_one("SELECT * FROM deep_functions WHERE decomp_id = ? AND id = ?", (dec["data_id"], fid))
        if not r:
            raise NotFound("function")
        out = self._fn(r, detail=True)
        ident = self.artifact_identity(dec)
        out.update({"pseudocode": r["pseudocode"], "pseudocode_truncated": bool(r["pseudocode_truncated"]),
                    "calls": self._names(dec["data_id"], loads(r["calls"], [])[:500]),
                    "called_by": self._names(dec["data_id"], loads(r["called_by"], [])[:500]),
                    "strings": loads(r["strings"], []), "decompilation_id": dec["id"], "status": dec["status"],
                    "sha256": ident["sha256"], "artifact_status": ident["artifact_status"],
                    "limitations": ident["limitations"] + list(BASE_LIMITATIONS) + (
                        [] if dec["status"] == "completed" else
                        [f"The decompilation is {dec['status']}; call lists may be incomplete."])})
        return out

    def all_functions(self, data_id):
        return self.ctx.db.query("SELECT id, address, name, size, is_thunk, calls, imports, strings, capability_links"
                                 " FROM deep_functions WHERE decomp_id = ? ORDER BY seq", (data_id,))

    # -- evidence

    def _summary_evidence(self, did, iid):
        dec = self._get_row(did)
        linked = self.ctx.db.query("SELECT id, name, address, capability_links FROM deep_functions WHERE decomp_id = ?"
                                   " AND capability_links NOT LIKE '{\"categories\":[]%' ORDER BY seq LIMIT 50", (dec["data_id"],))
        thunks = self.ctx.db.scalar("SELECT COUNT(*) FROM deep_functions WHERE decomp_id = ? AND is_thunk = 1", (dec["data_id"],))
        data = {"decompilation_id": did, "artifact_id": dec["artifact_id"], "sha256": dec["sha256"], "status": dec["status"],
                "tool": {"id": "ghidra", "version": dec["tool_version"]}, "function_count": dec["function_count"],
                "thunk_count": thunks, "truncated": bool(dec["truncated"]),
                "capability_linked_functions": [{"id": r["id"], "name": r["name"], "address": r["address"],
                                                 "capability_links": loads(r["capability_links"], {}).get("categories", [])}
                                                for r in linked],
                "pseudocode_included": []}
        return self.ctx.evidence.add(kind="deep.functions", source=SOURCE, trust_class="machine_observation", data=data,
                                     investigation_id=iid, observed_at=dec["created_at"],
                                     limitations=["Function metadata only; pseudocode is kept locally and not included.",
                                                  "Capability links are static API-call observations, not a verdict."],
                                     provenance={"source": SOURCE, "tool": "ghidra", "tool_version": dec["tool_version"],
                                                 "collected_at": dec["created_at"]})["id"]

    def share(self, body, *, request_id=None):
        """Exact-scope evidence: named functions' metadata; pseudocode only for functions in ``include_pseudocode``."""
        if body.get("approval_id"):
            raise FeatureUnavailable("deep.code_transfer", "sending decompiled code to a cloud destination is disabled in "
                                                           "this release; sharing as local evidence needs no approval")
        iid, aid = body["investigation_id"], body["artifact_id"]
        self.ctx.investigations.get(iid, with_snapshot=False)
        fids = list(dict.fromkeys(body["function_ids"]))
        include = list(dict.fromkeys(body.get("include_pseudocode") or []))
        extra = [f for f in include if f not in fids]
        if extra:
            raise ValidationFailed("include_pseudocode must name functions listed in function_ids",
                                   [{"path": "$.include_pseudocode", "code": "not_selected", "message": f"{extra[0]} is not selected"}])
        dec = self.latest_with_data(aid)
        rows = self.ctx.db.query(f"SELECT * FROM deep_functions WHERE decomp_id = ? AND id IN ({','.join('?' * len(fids))})",
                                 [dec["data_id"], *fids])
        found = {r["id"]: r for r in rows}
        missing = [f for f in fids if f not in found]
        if missing:
            raise ApiError("not_found", "function not found in the latest decompilation", details={"function_ids": missing[:20]})
        functions, included, cut = [], [], []
        for fid in fids:
            r = found[fid]
            f = self._fn(r, detail=True)
            f.pop("has_pseudocode")
            if fid in include and r["pseudocode"] is not None:
                text = r["pseudocode"]
                if len(text) > SHARE_PSEUDOCODE_CHARS:
                    text = text[:SHARE_PSEUDOCODE_CHARS]
                    cut.append(fid)
                f["pseudocode"] = text
                included.append(fid)
            functions.append(f)
        art = self.ctx.artifacts.get(aid)
        data = {"decompilation_id": dec["id"], "artifact_id": aid, "sha256": dec["sha256"], "status": dec["status"],
                "tool": {"id": "ghidra", "version": dec["tool_version"]}, "functions": functions,
                "pseudocode_included": included, "pseudocode_truncated": cut}
        lims = ["Selected by the user; other functions are not included.",
                "Function names and pseudocode are untrusted, reconstructed text, not the original source."]
        if included:
            lims.append("Contains decompiled pseudocode for the listed functions at the user's request; it stays local and "
                        "is excluded from AI context.")
        if art["status"] != "valid":
            lims.append(f"The artifact is now {art['status']}; this describes the bytes registered as {dec['sha256']}.")
        ev = self.ctx.evidence.add(kind="deep.functions", source=SOURCE, trust_class="machine_observation", data=data,
                                   investigation_id=iid, observed_at=dec["created_at"], limitations=lims,
                                   provenance={"source": SOURCE, "tool": "ghidra", "tool_version": dec["tool_version"],
                                               "collected_at": dec["created_at"]})
        self.ctx.audit.record("investigation", "deep.functions.share", target=iid, request_id=request_id,
                              details={"artifact_id": aid, "functions": len(functions), "pseudocode_included": len(included)})
        return {"evidence": ev, "pseudocode_included": included}


def digest_bytes(b):
    return hashlib.sha256(b).hexdigest()
