"""Investigation replay on saved, immutable evidence. Nothing is ever executed and no sample is touched.

- ``rules``: re-runs the legacy deterministic functions (``ctx.legacy.rules_source()["functions"]``: ``assess_proc``,
  ``assess_conn``, ``flag_text``, ``judge_vt``, ``staging_grade``) on the stored ``observation.*`` records and compares
  the result with the stored grading (active + excluded + rule-suppressed flags, i.e. the baseline detection). Legacy
  exclusions and rule exceptions are not re-applied: the replay compares detection, not suppression. Memory and
  msert findings cannot be replayed (their inputs are tool reports that are not stored as evidence).
- ``ai``: explicitly requested only. Submitted through the AI package's public service (same checks as
  ``POST /analysis/explain``: provider, budget, cloud approval ``ai.cloud_transfer``); the AI is not reimplemented
  here. The comparison with the latest earlier AI analysis is finalized when the AI job ends.

Original evidence and analyses are never modified; each replay stores its own original snapshot, result, comparison
and versions, and becomes immutable once completed.
"""
import hashlib
import logging

from sentinel.foundation.errors import ApiError, FeatureUnavailable, NotFound
from sentinel.foundation.jobs import TERMINAL, JobBlocked
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from .common import norm_flags, proc_key

log = logging.getLogger("sentinel.history.replay")
REPLAY_VERSION = "sentinel.history.replay/1"
MAX_EVIDENCE = 500
RULES_LIMITATIONS = [
    "Replay re-runs the current legacy rule code on stored records; it never executes the sample or any tool.",
    "Legacy exclusions and rule exceptions are not re-applied: original and replayed values are baseline detection.",
    "The rule revision in effect when the evidence was captured was not recorded; differences can come from rule code "
    "changes or from inputs the stored record lacks (e.g. external-connection count, owner signature).",
    "Memory (hollows_hunter) and Microsoft Safety Scanner findings are not replayable: their tool reports are not evidence.",
]


def _code_digest(fn):
    code = getattr(fn, "__code__", None)
    if code is None:
        return None
    return hashlib.sha256(code.co_code + repr(code.co_consts).encode("utf-8", "replace")).hexdigest()[:16]


def legacy_source_digest(src):
    funcs = src.get("functions") or {}
    return digest({"text_rules": [list(map(str, r)) for r in src.get("text_rules") or []], "sev": src.get("sev") or {},
                   "functions": {k: _code_digest(v) for k, v in sorted(funcs.items())}})


def original_flags(ev):
    """Baseline detection stored in an observation: active + excluded + rule-suppressed flags, adjustments undone."""
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    rule = d.get("rule") if isinstance(d.get("rule"), dict) else {}
    rec = d.get("record") if isinstance(d.get("record"), dict) else {}
    adjusted = {(a.get("sev"), a.get("why")): a.get("baselineSev") for a in rec.get("adjustedFlags") or [] if isinstance(a, dict)}
    flags = []
    for f in norm_flags(rule.get("flags")):
        flags.append([adjusted.get(tuple(f), f[0]), f[1]])
    flags += norm_flags(rule.get("excluded_flags")) + norm_flags(rec.get("suppressedFlags"))
    return norm_flags(flags)


class Replays:
    def __init__(self, ctx):
        self.ctx = ctx

    # ---- creation

    def start_rules(self, inv_id, *, request_id=None):
        ctx = self.ctx
        ctx.investigations.get(inv_id, with_snapshot=False)
        src = self._source()
        evs = self._observations(inv_id)
        original = {"evidence": [{"id": e["id"], "kind": e["kind"], "digest": e["digest"], "observed_at": e["observed_at"],
                                  "flags": original_flags(e)} for e in evs],
                    "bundle_digest": ctx.evidence.bundle_digest(inv_id)}
        versions = {"replay_tool": REPLAY_VERSION, "legacy_source_digest": legacy_source_digest(src),
                    "rules_revision": self._rules_revision(), "original_rule_revision": None}
        rid = new_id("hrp")
        ctx.db.execute("INSERT INTO hist_replay(id, schema_version, investigation_id, mode, status, original, versions, limitations,"
                       " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                       (rid, SCHEMA_VERSION, inv_id, "rules", "queued", dumps(original), dumps(versions), dumps(RULES_LIMITATIONS),
                        iso(ctx.clock.now())))
        job, est = ctx.jobs.submit("history.replay_rules", {"investigation_id": inv_id, "replay_id": rid}, investigation_id=inv_id,
                                   actor="user", request_id=request_id)
        ctx.db.execute("UPDATE hist_replay SET job_id = ? WHERE id = ?", (job["id"], rid))
        return job, est, self.get(rid)

    def start_ai(self, inv_id, body, *, request_id=None):
        """Same gates as POST /analysis/explain, through the AI service's public methods; returns the ai.explain job."""
        ctx = self.ctx
        svc = ctx.services.get("ai")
        if svc is None:
            raise FeatureUnavailable("history.replay_ai", "the AI package is not installed")
        ctx.investigations.get(inv_id, with_snapshot=False)
        if not body.get("provider_id"):
            raise ApiError("validation_failed", "AI replay needs provider_id",
                           details={"errors": [{"path": "$.provider_id", "code": "required", "message": "provider_id is required"}]})
        from sentinel.ai import estimate as est  # noqa: PLC0415 - optional neighbour package
        from sentinel.ai.service import budget_error  # noqa: PLC0415
        p, model = svc.provider_for_use(body["provider_id"], body.get("model"))
        mode, budget = body.get("ai_mode") or "quick", est.normalize_budget(body.get("budget"))
        reasoning = est.normalize_reasoning(body.get("reasoning"))
        prior = [a for a in svc.list_analyses(investigation_id=inv_id, kind="ai.explain", limit=1, offset=0)[0]]
        plan = svc.plan("explain", inv_id, p, model, mode, budget, reasoning=reasoning)
        approval_id = None
        if not svc.cache_lookup(plan.cache_key):
            svc.check_reachable(p)
            if plan.budget_error:
                raise budget_error(plan.budget_error)
            if p["locality"] == "cloud":
                params = svc.canonical_params("explain", p["id"], model, mode, budget, reasoning=reasoning)
                svc.consume_cloud_approval(body.get("approval_id"), inv_id, params, request_id=request_id)
                approval_id = body["approval_id"]
        estimate = svc.estimate(plan)
        job, _ = ctx.jobs.submit("ai.explain", {"investigation_id": inv_id, "provider_id": p["id"], "model": model, "mode": mode,
                                                "budget": budget, "reasoning": reasoning, "approval_id": approval_id},
                                 investigation_id=inv_id, timeout_s=svc.job_timeout(p), actor="user", request_id=request_id)
        orig = prior[0] if prior else None
        original = {"analysis": None if orig is None else {
            "analysis_id": orig["id"], "status": orig["status"], "provider_id": orig["provider_id"], "model": orig["model"],
            "evidence_digest": orig["evidence_digest"], "prompt_version": orig["prompt_version"],
            "verdict": (orig.get("result") or {}).get("verdict"), "confidence": (orig.get("result") or {}).get("confidence"),
            "created_at": orig["created_at"]}, "bundle_digest": ctx.evidence.bundle_digest(inv_id)}
        rid = new_id("hrp")
        lims = ["AI output is a model interpretation, not proof; differences between runs are expected.",
                "A cache hit returns the stored result for identical evidence, model and settings (cached: true)."]
        if orig is None:
            lims.append("No earlier AI analysis exists for this investigation; nothing to compare against.")
        ctx.db.execute("INSERT INTO hist_replay(id, schema_version, investigation_id, mode, status, job_id, original, versions,"
                       " limitations, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (rid, SCHEMA_VERSION, inv_id, "ai", "running", job["id"], dumps(original),
                        dumps({"replay_tool": REPLAY_VERSION, "provider_id": p["id"], "model": model, "mode": mode,
                               "locality": p["locality"]}), dumps(lims), iso(ctx.clock.now())))
        return job, estimate, self.get(rid)

    # ---- reads (finalize AI replays lazily)

    def get(self, rid):
        r = self.ctx.db.query_one("SELECT * FROM hist_replay WHERE id = ?", (rid,))
        if not r:
            raise NotFound("replay")
        if r["mode"] == "ai" and r["completed_at"] is None:
            r = self._finalize_ai(r) or r
        return self._out(r)

    def list(self, inv_id, limit=100):
        return [self.get(r["id"]) for r in self.ctx.db.query("SELECT id FROM hist_replay WHERE investigation_id = ? ORDER BY created_at"
                                                             " LIMIT ?", (inv_id, limit))]

    @staticmethod
    def _out(r):
        return {"schema_version": r["schema_version"], "id": r["id"], "investigation_id": r["investigation_id"], "mode": r["mode"],
                "status": r["status"], "job_id": r["job_id"], "original": loads(r["original"], {}), "replayed": loads(r["replayed"]),
                "comparison": loads(r["comparison"]), "versions": loads(r["versions"], {}), "limitations": loads(r["limitations"], []),
                "created_at": r["created_at"], "completed_at": r["completed_at"], "executed_anything": False}

    def _finalize_ai(self, r):
        ctx = self.ctx
        try:
            job = ctx.jobs.get(r["job_id"])
        except NotFound:
            return None
        if job["state"] not in TERMINAL:
            return None
        aid = next((x["id"] for x in job.get("result_refs") or [] if x.get("kind") == "analysis"), None)
        new = None
        svc = ctx.services.get("ai")
        if aid and svc is not None:
            try:
                new = svc.get_analysis(aid)
            except NotFound:
                new = None
        orig = (loads(r["original"], {}) or {}).get("analysis")
        replayed = None if new is None else {
            "analysis_id": new["id"], "status": new["status"], "provider_id": new["provider_id"], "model": new["model"],
            "evidence_digest": new["evidence_digest"], "prompt_version": new["prompt_version"], "cached": new["cached"],
            "verdict": (new.get("result") or {}).get("verdict"), "confidence": (new.get("result") or {}).get("confidence")}
        comparison = None
        if replayed and orig:
            comparison = {"verdict_same": orig["verdict"] == replayed["verdict"],
                          "confidence_same": orig["confidence"] == replayed["confidence"],
                          "model_same": (orig["provider_id"], orig["model"]) == (replayed["provider_id"], replayed["model"]),
                          "evidence_same": orig["evidence_digest"] == replayed["evidence_digest"],
                          "prompt_same": orig["prompt_version"] == replayed["prompt_version"], "cached": replayed["cached"],
                          "from": {"verdict": orig["verdict"], "confidence": orig["confidence"]},
                          "to": {"verdict": replayed["verdict"], "confidence": replayed["confidence"]}}
        status = "completed" if new is not None and job["state"] in ("completed", "partial") else job["state"]
        now = iso(ctx.clock.now())
        ctx.db.execute("UPDATE hist_replay SET status = ?, replayed = ?, comparison = ?, completed_at = ? WHERE id = ? AND completed_at IS NULL",
                       (status, dumps(replayed) if replayed else dumps({"error": job.get("error")}),
                        dumps(comparison) if comparison else None, now, r["id"]))
        return ctx.db.query_one("SELECT * FROM hist_replay WHERE id = ?", (r["id"],))

    # ---- rules replay job

    def _source(self):
        try:
            src = self.ctx.legacy.rules_source()
        except ApiError as e:
            raise FeatureUnavailable("history.replay_rules", "the legacy rule source is not attached") from e
        funcs = src.get("functions") or {}
        if not any(k in funcs for k in ("assess_proc", "assess_conn", "flag_text")):
            raise FeatureUnavailable("history.replay_rules", "the legacy rule functions are not available")
        return src

    def _rules_revision(self):
        if self.ctx.services.get("rules") is None:
            return None
        try:
            import sentinel.rules as rules  # noqa: PLC0415
            return rules.current_revision(self.ctx)
        except Exception:  # noqa: BLE001
            return None

    def _observations(self, inv_id):
        items, _ = self.ctx.evidence.list(investigation_id=inv_id, limit=MAX_EVIDENCE)
        return [e for e in items if e["kind"].startswith("observation.")]

    def run_rules(self, job):
        ctx = self.ctx
        p = job.params
        row = ctx.db.query_one("SELECT * FROM hist_replay WHERE id = ?", (p["replay_id"],))
        if not row or row["investigation_id"] != p["investigation_id"]:
            raise JobBlocked("not_found", "replay record not found")
        try:
            src = self._source()
        except FeatureUnavailable as e:
            self._finish(row["id"], "blocked", None, None)
            raise JobBlocked("feature_unavailable", e.message) from e
        funcs = src.get("functions") or {}
        job.stage("replay", progress=0.0)
        evs = self._observations(p["investigation_id"])
        by_ident = {}
        for e in evs:
            if e["kind"] == "observation.process":
                by_ident[(e.get("data") or {}).get("process_identity")] = (e.get("data") or {}).get("record") or {}
        results = []
        for i, ev in enumerate(evs):
            job.check()
            results.append(self._replay_one(ev, funcs, by_ident))
            job.progress((i + 1) / max(len(evs), 1))
        counts = {s: sum(1 for r in results if r["status"] == s) for s in ("same", "different", "partial", "not_replayable")}
        comparison = {"counts": counts, "changed_evidence": [r["evidence_id"] for r in results if r["status"] == "different"],
                      "all_same": counts["different"] == 0 and counts["partial"] == 0}
        status = "completed" if counts["not_replayable"] < len(results) or not results else "partial"
        self._finish(row["id"], status, {"results": results}, comparison)
        job.add_result_ref("replay", row["id"])
        if status == "partial":
            job.mark_partial("no stored record could be replayed")
        return {"replay_id": row["id"], "counts": counts}

    def _finish(self, rid, status, replayed, comparison):
        self.ctx.db.execute("UPDATE hist_replay SET status = ?, replayed = ?, comparison = ?, completed_at = ? WHERE id = ?"
                            " AND completed_at IS NULL",
                            (status, dumps(replayed) if replayed is not None else None,
                             dumps(comparison) if comparison is not None else None, iso(self.ctx.clock.now()), rid))

    def _replay_one(self, ev, funcs, by_ident):
        d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        rec = d.get("record") if isinstance(d.get("record"), dict) else {}
        orig = original_flags(ev)
        out = {"evidence_id": ev["id"], "kind": ev["kind"], "original": orig, "replayed": None, "added": [], "removed": [],
               "status": "not_replayable", "notes": []}
        try:
            if ev["kind"] == "observation.process" and "assess_proc" in funcs:
                notes = []
                ext = rec.get("ext")
                if not isinstance(ext, int):
                    ext = 0
                    notes.append("external connection count not recorded; assumed 0")
                sig = rec.get("sig") if isinstance(rec.get("sig"), dict) else None
                if sig is None:
                    notes.append("signature not recorded at capture time")
                rp = {k: rec.get(k) for k in ("pid", "name", "path", "cmd")}
                replayed = norm_flags(funcs["assess_proc"](rp, sig, ext))
                out.update(replayed=replayed, notes=notes)
            elif ev["kind"] == "observation.connection" and "assess_conn" in funcs:
                owner = rec.get("owner_process") or {}
                proc = by_ident.get(owner.get("process_identity"))
                notes = []
                if proc is None and owner.get("pid") is not None and owner.get("start"):
                    key, _ = proc_key(owner["pid"], owner["start"])
                    h = self.ctx.db.query_one("SELECT path, sig_status, signer FROM hist_process WHERE key = ?", (key,))
                    if h:
                        proc = {"path": h["path"], "sig": {"status": h["sig_status"], "signer": h["signer"]} if h["sig_status"] else None}
                        notes.append("owner process path/signature taken from recorded history")
                sig = proc.get("sig") if isinstance(proc, dict) and isinstance(proc.get("sig"), dict) else None
                if proc is None:
                    notes.append("owner process record unavailable: signature-dependent rules cannot fire")
                c = {k: rec.get(k) for k in ("pid", "proto", "la", "lp", "ra", "rp", "st")}
                replayed = norm_flags(funcs["assess_conn"](c, proc, sig))
                out.update(replayed=replayed, notes=notes)
                if proc is None:
                    out["partial"] = True
            elif ev["kind"] == "observation.finding":
                mod = (rec.get("module") or {}).get("id") or ""
                replayed, notes = self._replay_finding(mod, rec, funcs)
                if replayed is None:
                    out["notes"] = notes
                    return out
                out.update(replayed=replayed, notes=notes)
            else:
                out["notes"].append("no deterministic rule grades this evidence kind")
                return out
        except Exception as e:  # noqa: BLE001 - a legacy function failing on stored data is a result, not a crash
            out["notes"].append(f"replay raised {type(e).__name__}")
            return out
        o, n = {tuple(f) for f in orig}, {tuple(f) for f in out["replayed"]}
        out["added"], out["removed"] = sorted(map(list, n - o)), sorted(map(list, o - n))
        out["status"] = "same" if o == n else "different"
        if out.pop("partial", False) and out["status"] == "different":
            out["status"] = "partial"
        return out

    def _replay_finding(self, mod, rec, funcs):
        rows = rec.get("rows") or []
        if mod == "memory" or mod.startswith("msert"):
            return None, [f"{mod} findings come from tool reports that are not stored; not replayable"]
        if rows:
            cols = None
            try:
                raw = self.ctx.legacy.module_raw(mod) or {}
                cols = (raw.get("table") or {}).get("columns")
            except Exception:  # noqa: BLE001
                cols = None
            if not cols:
                return None, ["table column names unavailable (module result not loaded); not replayable"]
            flags = []
            for row in rows:
                cells = {c: (row.get("cells") or [])[i] if i < len(row.get("cells") or []) else "" for i, c in enumerate(cols)}
                if mod == "autoruns" and "judge_vt" in funcs:
                    flags += norm_flags(funcs["judge_vt"](cells, "Signer"))
                elif mod == "sigcheck" and "staging_grade" in funcs:
                    flags += norm_flags([funcs["staging_grade"](cells.get("Path", ""))])
                else:
                    return None, [f"no replayable rule function for module {mod}"]
            return norm_flags(flags), ["column names taken from the module's current result (they are fixed in code)"]
        if "flag_text" not in funcs:
            return None, ["flag_text unavailable"]
        flags = []
        for f in rec.get("flags") or []:
            if not isinstance(f, dict):
                continue
            text = f"=== {f.get('section')} ===\n{f.get('text') or ''}" if f.get("section") else (f.get("text") or "")
            flags += norm_flags(funcs["flag_text"](text))
        return norm_flags(flags), ["text findings replayed line by line with their recorded section"]
