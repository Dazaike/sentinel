"""Rule proposals, dry-run previews, exceptions, rollback, expiry and the rule-event journal.

Lifecycle: ``POST /rule-proposals`` (validated, identity verified, stored ``pending``; predicate proposals stored
``unsupported``) -> ``preview`` (dry run against current + historical findings, stored with the current rule
revision, 15 min) -> ``accept`` with a ``rules.accept`` approval bound to proposal revision + preview + rule
revision (transactional: exception row, journal event, audit, ``rules.decision`` evidence) -> exception expires
(default 30 days, max 90) or is rolled back with a ``rules.rollback`` approval. Nothing here ever runs model output,
changes legacy detection or deletes a finding: suppressed flags stay visible through the hooks.
"""
import threading
from datetime import timedelta

from sentinel.foundation.errors import ApiError, Conflict, NotFound, ValidationFailed
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from .catalog import ADAPTER_VERSION, MODULE_FAMILY, TABLE_FAMILIES, RuleCatalog, map_function_flag
from .engine import ActiveException, ExceptionEngine, process_identity, row_identity, same_path
from .hashing import HashCache
from .hooks import _pair
from .validation import free_text_error, validate_proposal, validate_source

PROPOSAL_TTL = timedelta(days=7)
PREVIEW_TTL = timedelta(minutes=15)
APPROVAL_TTL_S = 300
MAX_CHECKS = 2000  # identity checks (each may hash one file) per preview pass
MAX_HISTORICAL_ROWS = 2000  # evidence rows read per kind
MAX_EXAMPLES = 10
PROPOSAL_STATUSES = ("pending", "previewed", "accepted", "rejected", "expired", "rolled_back", "unsupported")
OPEN = ("pending", "previewed")
EXCEPTION_STATUSES = ("active", "expired", "rolled_back")
EVENT_TYPES = ("proposed", "unsupported", "previewed", "accepted", "rejected", "expired", "rolled_back")
ACCEPT_PARAMS_SCHEMA = {"type": "object", "required": ["preview_id"], "additionalProperties": False,
                        "properties": {"preview_id": {"type": "string", "pattern": r"^rpv_[0-9a-f]{28}$"}}}
ROLLBACK_PARAMS_SCHEMA = {"type": "object", "additionalProperties": False, "properties": {}}
PROP_ID = r"^rprop_[0-9a-f]{28}$"
EXC_ID = r"^rexc_[0-9a-f]{28}$"

EXCEPTION_LIMITATIONS = [
    "Applies only where the item's file currently hashes to this exact SHA-256; a modified or replaced file re-enables the rule.",
    "Suppressed flags stay visible as suppressedFlags and the baseline level is kept as baselineLevel.",
    "Takes effect in legacy grading only once the lead has wired sentinel.rules.hooks into server.py.",
]
PREVIEW_LIMITATIONS = [
    "Live processes and connections match through the executable's SHA-256 computed now; items without a hashable path cannot match.",
    "Connections are matched through their owning process's executable.",
    "Scan module rows match on the scanner-recorded SHA-256 (autoruns, sigcheck) and the file's current hash; memory rows on the image path's current hash.",
    "Text-module findings carry no file identity and are never affected.",
    "Historical evidence did not record file bytes: historical matches hash the recorded path now, so a file changed or "
    "deleted since then is reported as unverifiable rather than assumed.",
    "This is not a prediction of future impact: any file with this exact SHA-256 will be affected wherever this rule fires "
    "until the exception expires or is rolled back.",
]


def _bad_target(path, message):
    return ValidationFailed("invalid approval target", [{"path": path, "code": "invalid", "message": message}])


def baseline_pairs(item):
    """``(sev, why)`` flags of a legacy item as originally graded: excluded items' ``excludedFlags``, adjusted flags at
    their baseline severity, plus flags already moved to ``suppressedFlags`` by an exception."""
    if not isinstance(item, dict):
        return []
    src = item.get("excludedFlags") if item.get("excluded") else item.get("flags")
    adj = {(a.get("sev"), a.get("why")): a.get("baselineSev") for a in item.get("adjustedFlags") or [] if isinstance(a, dict)}
    out = []
    for f in src or []:
        sev, why = _pair(f)
        if isinstance(f, dict) and f.get("baselineSev"):
            sev = f["baselineSev"]
        out.append((adj.get((sev, why), sev), why))
    for s in item.get("suppressedFlags") or []:
        if isinstance(s, dict):
            out.append((s.get("sev"), s.get("why")))
    return out


class RulesService:
    def __init__(self, ctx, *, hasher=None):
        self.ctx, self.db, self.clock = ctx, ctx.db, ctx.clock
        self.hasher = hasher or HashCache()
        self.engine = ExceptionEngine(ctx.clock, self.hasher)
        self._reload_lock = threading.Lock()
        self._cat_lock = threading.Lock()
        self._cat_key, self._cat = None, None
        self.reload_engine()

    # ------------------------------------------------------------------ catalog / revision

    def catalog(self):
        try:
            src, err = self.ctx.legacy.rules_source(), None
        except Exception as e:  # noqa: BLE001
            src, err = None, getattr(e, "message", None) or type(e).__name__
        try:
            key = (tuple(tuple(t) for t in (src or {}).get("text_rules") or []),
                   tuple(sorted((k, id(v)) for k, v in ((src or {}).get("functions") or {}).items())),
                   tuple(sorted(((src or {}).get("sev") or {}).items())), err)
        except TypeError:
            key = object()
        with self._cat_lock:
            if key != self._cat_key or self._cat is None:
                self._cat, self._cat_key = RuleCatalog(src, err), key
            return self._cat

    def _now(self):
        return self.clock.now()

    def _active_rows(self):
        return self.db.query("SELECT * FROM rule_exceptions WHERE status = 'active' AND expires_at > ? ORDER BY id",
                             (iso(self._now()),))

    def rule_revision(self, catalog=None):
        """Digest of the legacy rule source + adapter version + the active exception set."""
        catalog = catalog or self.catalog()
        rows = self._active_rows()
        return digest({"adapter": ADAPTER_VERSION, "source": catalog.source_digest,
                       "exceptions": [[r["id"], r["rule_id"], r["type"], r["sha256"], r["path"], r["signer"],
                                       r["new_severity"], r["expires_at"]] for r in rows]})

    def reload_engine(self):
        with self._reload_lock:
            rows = self.db.query("SELECT * FROM rule_exceptions WHERE status = 'active'")
            self.engine.load([ActiveException.from_row(r) for r in rows])

    def rules_view(self):
        self.sweep()
        cat = self.catalog()
        counts = {}
        for r in self._active_rows():
            counts[r["rule_id"]] = counts.get(r["rule_id"], 0) + 1
        lims = list(cat.limitations) + [
            "Rule IDs are assigned by the compatibility adapter; legacy detection itself is unchanged and authoritative.",
            "Only file-identity rules (live process/connection, autoruns, sigcheck, some memory rules) accept exceptions."]
        return {"schema_version": SCHEMA_VERSION, "revision": self.rule_revision(cat), "adapter_version": ADAPTER_VERSION,
                "source_digest": cat.source_digest, "items": [r.to_dict(counts.get(r.id, 0)) for r in cat.rules],
                "limitations": lims, "generated_at": iso(self._now())}

    def rule_detail(self, rule_id):
        cat = self.catalog()
        rule = cat.get(rule_id)
        if rule is None:
            raise NotFound("rule")
        active = [self._exc_out(r) for r in self._active_rows() if r["rule_id"] == rule_id]
        return {"schema_version": SCHEMA_VERSION, "revision": self.rule_revision(cat), **rule.to_dict(len(active)),
                "exceptions": active}

    # ------------------------------------------------------------------ journal / audit / evidence

    def _event(self, type_, *, proposal_id=None, exception_id=None, rule_id=None, sha256=None, rule_revision=None,
               actor="user", request_id=None, details=None):
        self.db.execute("INSERT INTO rule_events(id, at, type, proposal_id, exception_id, rule_id, sha256, rule_revision, actor,"
                        " request_id, details) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (new_id("revt"), iso(self._now()), type_, proposal_id, exception_id, rule_id, sha256, rule_revision,
                         actor, request_id, dumps(details or {})))

    def _decision_evidence(self, inv_id, data, *, trust_class="user_assertion"):
        if not inv_id:
            return None
        now = iso(self._now())
        return self.ctx.evidence.add(
            kind="rules.decision", source="sentinel.rules", trust_class=trust_class, data=data, investigation_id=inv_id,
            observed_at=now, limitations=["A rule decision changes how legacy flags are graded; it is not evidence about the file.",
                                          EXCEPTION_LIMITATIONS[0]],
            provenance={"source": "sentinel.rules", "tool": "sentinel.rules", "tool_version": ADAPTER_VERSION, "collected_at": now})

    def events(self, *, after=0, limit=200, types=None):
        """Stable journal read for history/correlation (Agent 9): events with ``seq > after`` in order."""
        where, params = ["seq > ?"], [int(after)]
        if types:
            where.append("type IN (%s)" % ",".join("?" * len(types)))
            params.extend(types)
        rows = self.db.query(f"SELECT * FROM rule_events WHERE {' AND '.join(where)} ORDER BY seq LIMIT ?", [*params, int(limit)])
        items = [{"schema_version": SCHEMA_VERSION, "seq": r["seq"], "id": r["id"], "at": r["at"], "type": r["type"],
                  "proposal_id": r["proposal_id"], "exception_id": r["exception_id"], "rule_id": r["rule_id"],
                  "sha256": r["sha256"], "rule_revision": r["rule_revision"], "actor": r["actor"],
                  "request_id": r["request_id"], "details": loads(r["details"], {})} for r in rows]
        return items, (items[-1]["seq"] if items else int(after))

    # ------------------------------------------------------------------ expiry

    def sweep(self, request_id=None):
        """Record expiry of exceptions and open proposals whose time has passed (the engine already ignores them)."""
        now = iso(self._now())
        changed = False
        for r in self.db.query("SELECT * FROM rule_exceptions WHERE status = 'active' AND expires_at <= ?", (now,)):
            with self.db.transaction():
                cur = self.db.execute("UPDATE rule_exceptions SET status = 'expired', ended_at = ?, end_reason = 'expired'"
                                      " WHERE id = ? AND status = 'active'", (now, r["id"]))
                if cur.rowcount != 1:
                    continue
                self.db.execute("UPDATE rule_proposals SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'accepted'",
                                (now, r["proposal_id"]))
                rev = self.rule_revision()
                self._event("expired", proposal_id=r["proposal_id"], exception_id=r["id"], rule_id=r["rule_id"],
                            sha256=r["sha256"], rule_revision=rev, actor="system", request_id=request_id,
                            details={"expires_at": r["expires_at"], "subject": "exception"})
                self.ctx.audit.record("rules", "rules.exception.expire", actor="system", target=r["id"], request_id=request_id,
                                      details={"rule_id": r["rule_id"], "sha256": r["sha256"], "rule_revision": rev})
                self._decision_evidence(r["investigation_id"], {
                    "decision": "expired", "exception_id": r["id"], "proposal_id": r["proposal_id"], "rule_id": r["rule_id"],
                    "sha256": r["sha256"], "expired_at": r["expires_at"], "rule_revision_after": rev}, trust_class="machine_observation")
            changed = True
        for p in self.db.query("SELECT id, rule_id, sha256, expires_at FROM rule_proposals WHERE status IN ('pending', 'previewed')"
                               " AND expires_at <= ?", (now,)):
            with self.db.transaction():
                cur = self.db.execute("UPDATE rule_proposals SET status = 'expired', updated_at = ?, decided_at = ?, decision_reason = ?"
                                      " WHERE id = ? AND status IN ('pending', 'previewed')",
                                      (now, now, "proposal expired before a decision", p["id"]))
                if cur.rowcount == 1:
                    self._event("expired", proposal_id=p["id"], rule_id=p["rule_id"], sha256=p["sha256"], actor="system",
                                request_id=request_id, details={"expires_at": p["expires_at"], "subject": "proposal"})
        if changed:
            self.reload_engine()

    # ------------------------------------------------------------------ current / historical findings

    def _current_items(self, lims):
        """Flagged items of the current live snapshot and every table module's stored result (raw, i.e. including rows a
        legacy exclusion hides; those are reported as already_excluded)."""
        legacy, h = self.ctx.legacy, self.hasher
        try:
            live = legacy.live_snapshot()
        except Exception:  # noqa: BLE001
            live = None
            lims.append("The live monitor is not attached: current processes and connections were not checked.")
        if live:
            procs = [p for p in live.get("procs") or [] if isinstance(p, dict)]
            by_pid = {p.get("pid"): p for p in procs}
            for p in procs:
                yield {"source": "live_process", "family": "proc", "label": f"{p.get('name') or '?'} (PID {p.get('pid')})",
                       "flags": baseline_pairs(p), "identity": process_identity(h, p), "excluded": bool(p.get("excluded")),
                       "ref": {"pid": p.get("pid"), "start": p.get("start")}}
            for c in live.get("conns") or []:
                if not isinstance(c, dict):
                    continue
                yield {"source": "live_connection", "family": "conn",
                       "label": f"{c.get('name') or '?'} {c.get('la')}:{c.get('lp')} -> {c.get('ra') or '*'}:{c.get('rp')}",
                       "flags": baseline_pairs(c), "identity": process_identity(h, by_pid.get(c.get("pid"))),
                       "excluded": bool(c.get("excluded")), "ref": {"pid": c.get("pid")}}
        try:
            mids = legacy.module_ids()
        except Exception:  # noqa: BLE001
            mids = []
            lims.append("Scan module results are unavailable: stored module findings were not checked.")
        for mid in mids:
            if MODULE_FAMILY.get(mid) not in TABLE_FAMILIES:
                continue
            raw = legacy.module_raw(mid)
            table = (raw or {}).get("table")
            if not isinstance(table, dict) or not table.get("rows"):
                continue
            detail = legacy.module_detail(mid) or {}
            excluded = {r.get("key") for r in ((detail.get("table") or {}).get("rows") or []) if isinstance(r, dict) and r.get("excluded")}
            cols = table.get("columns")
            for row in table["rows"]:
                if not isinstance(row, dict):
                    continue
                key = row.get("key") or " | ".join(x for x in (row.get("cells") or [])[:3] if isinstance(x, str) and x)[:300]
                yield {"source": f"module:{mid}", "family": MODULE_FAMILY[mid], "label": f"{mid}: {key[:160]}",
                       "flags": baseline_pairs(row), "identity": row_identity(h, mid, row, cols), "excluded": key in excluded,
                       "ref": {"module": mid, "key": key, "finished": (raw or {}).get("finished")}}

    def _historical_items(self, lims):
        h = self.hasher
        for kind in ("observation.process", "observation.connection", "observation.finding"):
            offset, seen = 0, 0
            while seen < MAX_HISTORICAL_ROWS:
                rows, total = self.ctx.evidence.list(kind=kind, limit=200, offset=offset)
                if not rows:
                    break
                for ev in rows:
                    seen += 1
                    data = ev.get("data") or {}
                    rec = data.get("record") or {}
                    base = {"evidence_id": ev["id"], "investigation_id": ev.get("investigation_id"), "observed_at": ev.get("observed_at")}
                    if kind == "observation.process":
                        yield {"source": "evidence:process", "family": "proc", "label": f"{rec.get('name') or '?'} (PID {rec.get('pid')})",
                               "flags": baseline_pairs(rec), "identity": process_identity(h, rec), "excluded": bool(rec.get("excluded")),
                               "ref": base}
                    elif kind == "observation.connection":
                        yield {"source": "evidence:connection", "family": "conn", "label": f"{rec.get('name') or '?'} -> {rec.get('ra')}:{rec.get('rp')}",
                               "flags": baseline_pairs(rec), "identity": None, "excluded": bool(rec.get("excluded")), "ref": base}
                    else:
                        mid = (rec.get("module") or {}).get("id")
                        fam = MODULE_FAMILY.get(mid)
                        if fam not in TABLE_FAMILIES:
                            continue
                        for row in rec.get("rows") or []:
                            if isinstance(row, dict):
                                yield {"source": f"evidence:module:{mid}", "family": fam, "label": f"{mid}: {(row.get('key') or '')[:160]}",
                                       "flags": baseline_pairs(row), "identity": row_identity(h, mid, row, None),
                                       "excluded": bool(row.get("excluded")), "ref": base}
                offset += len(rows)
                if offset >= total:
                    break
            if seen >= MAX_HISTORICAL_ROWS:
                lims.append(f"Only the first {MAX_HISTORICAL_ROWS} {kind} evidence rows were checked.")
        lims.append("Historical connection evidence records no owner executable path, so historical connections are unverifiable.")

    @staticmethod
    def _judge(item, exc):
        """match | already_excluded | unverifiable | no_match (+ reason)."""
        if item["identity"] is None:
            return "unverifiable", "no_file_identity"
        ok, why = item["identity"].check(exc)
        if ok:
            return ("already_excluded" if item["excluded"] else "match"), None
        if why and why.startswith("unverifiable"):
            return "unverifiable", why.split(":", 1)[1]
        return "no_match", why

    # ------------------------------------------------------------------ proposals

    def _verify_identity(self, rule, match, lims):
        """An identity is verified if a registered artifact with that SHA-256 re-hashes correctly now (and matches the
        exact path, if given), or a current item flagged by this rule hashes to it now (and satisfies path/signer)."""
        sha = match["sha256"]
        probe = ActiveException("(verify)", rule.id, "rule_exception", sha, match.get("path"), match.get("signer"))
        if not match.get("signer"):
            arts, _ = self.ctx.artifacts.list(sha256=sha, limit=20)
            for a in arts:
                if match.get("path") and not same_path(match["path"], a.get("path")):
                    continue
                try:
                    self.ctx.artifacts.revalidate(a["id"])
                except ApiError:
                    continue
                return {"verified": True, "method": "artifact", "artifact_id": a["id"], "at": iso(self._now())}
        checks = 0
        for item in self._current_items(lims):
            if not any(map_function_flag(item["family"], s, w) == rule.id for s, w in item["flags"]):
                continue
            checks += 1
            if checks > MAX_CHECKS:
                break
            status, _ = self._judge(item, probe)
            if status in ("match", "already_excluded"):
                return {"verified": True, "method": item["source"], "label": item["label"][:200], "at": iso(self._now())}
        return {"verified": False}

    def create_proposal(self, body, *, request_id=None, actor="user"):
        self.sweep(request_id)
        cat = self.catalog()
        source, errors = validate_source(body.get("source"))
        norm, perrors, unsupported = validate_proposal(body.get("proposal"), cat)
        errors = errors + perrors
        inv_id = body.get("investigation_id")
        refs = (norm or {}).get("evidence_refs") or []
        ref_invs = []  # (index, investigation_id) of refs that belong to an investigation
        if not errors:
            for i, ref in enumerate(refs):
                try:
                    ev = self.ctx.evidence.get(ref)
                except NotFound:
                    errors.append({"path": f"$.proposal.evidence_refs[{i}]", "code": "unknown_evidence", "message": "evidence not found"})
                    continue
                if ev.get("investigation_id"):
                    ref_invs.append((i, ev["investigation_id"]))
            inv_from_refs = {v for _, v in ref_invs}
            if source and source.get("analysis_id"):
                try:
                    self.ctx.analyses.get(source["analysis_id"])
                except NotFound:
                    errors.append({"path": "$.source.analysis_id", "code": "unknown_analysis", "message": "analysis not found"})
            if inv_id is not None:
                if not isinstance(inv_id, str):
                    errors.append({"path": "$.investigation_id", "code": "invalid_type", "message": "must be a string"})
                else:
                    try:
                        self.ctx.investigations.get(inv_id, with_snapshot=False)
                    except NotFound:
                        errors.append({"path": "$.investigation_id", "code": "unknown_investigation", "message": "investigation not found"})
                    else:
                        # QA-06: a proposal (and its later rules.decision evidence) may only cite its own investigation.
                        for i, other in ref_invs:
                            if other != inv_id:
                                errors.append({"path": f"$.proposal.evidence_refs[{i}]", "code": "evidence_investigation_mismatch",
                                               "message": "evidence belongs to a different investigation than investigation_id"})
            elif len(inv_from_refs) == 1:
                inv_id = next(iter(inv_from_refs))
        verification = {"verified": False}
        rule = cat.get(norm["rule_id"]) if norm and not unsupported else None
        lims = []
        if not errors and rule is not None:
            dup = self.db.query_one("SELECT id FROM rule_exceptions WHERE status = 'active' AND rule_id = ? AND sha256 = ? AND expires_at > ?",
                                    (rule.id, norm["match"]["sha256"], iso(self._now())))
            if dup:
                errors.append({"path": "$.proposal.match.sha256", "code": "duplicate_exception",
                               "message": f"an active exception for this rule and hash already exists ({dup['id']})"})
            else:
                verification = self._verify_identity(rule, norm["match"], lims)
                if not verification["verified"]:
                    errors.append({"path": "$.proposal.match", "code": "unverified_identity",
                                   "message": "no registered artifact or current finding for this rule verifies this exact "
                                              "SHA-256 (and path/signer); register the file as an artifact first"})
        if errors:
            self.ctx.audit.record("rules", "rules.proposal.invalid", outcome="rejected", actor=actor, request_id=request_id,
                                  details={"codes": sorted({e["code"] for e in errors})[:20],
                                           "source_kind": (source or {}).get("kind")})
            raise ValidationFailed("proposal rejected", errors[:50])

        now = self._now()
        status = "unsupported" if unsupported else "pending"
        validation = {"ok": not unsupported, "errors": [] if not unsupported else
                      [{"path": "$.proposal.type", "code": "unsupported", "message": unsupported}]}
        if unsupported:
            verification = {"verified": False, "method": None}
        norm["rationale"] = self._redact(norm.get("rationale"))  # QA-26: free text is stored and served redacted
        revision = digest({"proposal": norm, "source": source, "investigation_id": inv_id})
        pid = new_id("rprop")
        rule_rev = self.rule_revision(cat)
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO rule_proposals(id, schema_version, revision, status, type, rule_id, sha256, proposal, source_kind,"
                " analysis_id, investigation_id, evidence_refs, validation, verification, baseline_severity, rule_revision,"
                " created_at, updated_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pid, SCHEMA_VERSION, revision, status, norm["type"], norm.get("rule_id"), (norm.get("match") or {}).get("sha256"),
                 dumps(norm), source["kind"], source.get("analysis_id"), inv_id, dumps(refs), dumps(validation),
                 dumps(verification), rule.severity if rule else None, rule_rev, iso(now), iso(now), iso(now + PROPOSAL_TTL)))
            self._event("unsupported" if unsupported else "proposed", proposal_id=pid, rule_id=norm.get("rule_id"),
                        sha256=(norm.get("match") or {}).get("sha256"), rule_revision=rule_rev, actor=actor,
                        request_id=request_id, details={"type": norm["type"], "source_kind": source["kind"]})
            self.ctx.audit.record("rules", "rules.proposal.create", actor=actor, target=pid, request_id=request_id,
                                  details={"type": norm["type"], "rule_id": norm.get("rule_id"), "status": status,
                                           "source_kind": source["kind"], "analysis_id": source.get("analysis_id")})
        return self.get_proposal(pid)

    def _prop_row(self, pid):
        r = self.db.query_one("SELECT * FROM rule_proposals WHERE id = ?", (pid,))
        if not r:
            raise NotFound("rule proposal")
        return r

    def get_proposal(self, pid):
        return self._prop_out(self._prop_row(pid))

    def list_proposals(self, *, status=None, investigation_id=None, limit=50, offset=0):
        self.sweep()
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if investigation_id:
            where.append("investigation_id = ?")
            params.append(investigation_id)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM rule_proposals{w}", params)
        rows = self.db.query(f"SELECT * FROM rule_proposals{w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._prop_out(r) for r in rows], total

    def _semantics(self, rule, norm):
        if rule is None:
            return None
        m = norm.get("match") or {}
        cond = f"the file's SHA-256 is exactly {m.get('sha256')}"
        if m.get("path"):
            cond += f", its path is exactly {m['path']}"
        if m.get("signer"):
            cond += f", and its verified signer is exactly \"{m['signer']}\""
        days = norm.get("expires_in_days")
        before = (f"{rule.id} ({rule.severity}, {rule.source}): {rule.description} Flag text \"{rule.template}\". "
                  f"Fires for every matching item.")
        if norm["type"] == "rule_exception":
            after = (f"Same rule, except where {cond}: the flag moves to suppressedFlags (still shown, not graded) for "
                     f"{days} day(s) after acceptance. Baseline severity {rule.severity} is kept as baselineLevel.")
        else:
            after = (f"Same rule, except where {cond}: the flag is graded {norm.get('new_severity')} instead of "
                     f"{rule.severity} for {days} day(s) after acceptance. The baseline is kept as baselineSev / baselineLevel.")
        return {"before": before, "after": after,
                "condition": {"rule_id": rule.id, "sha256": m.get("sha256"), "path": m.get("path"), "signer": m.get("signer")},
                "effect": "suppress" if norm["type"] == "rule_exception" else "lower_severity",
                "baseline_severity": rule.severity, "new_severity": norm.get("new_severity")}

    def _prop_out(self, r):
        norm = loads(r["proposal"], {})
        rule = self.catalog().get(r["rule_id"]) if r["rule_id"] else None
        lims = []
        if r["status"] == "unsupported":
            lims.append("This proposal can never be applied: the legacy engine cannot express it safely.")
        if r["rule_id"] and rule is None:
            lims.append("The rule no longer exists in the current legacy catalog.")
        return {"schema_version": SCHEMA_VERSION, "id": r["id"], "revision": r["revision"], "status": r["status"],
                "type": r["type"], "proposal": norm, "source": {"kind": r["source_kind"], "analysis_id": r["analysis_id"]},
                "validation": loads(r["validation"], {}), "verification": loads(r["verification"], {}),
                "rule": {k: v for k, v in rule.to_dict().items() if k != "active_exceptions"} if rule else None,
                "baseline_severity": r["baseline_severity"],
                "semantics": self._semantics(rule, norm) if rule and r["status"] != "unsupported" else None,
                "investigation_id": r["investigation_id"], "evidence_refs": loads(r["evidence_refs"], []),
                "rule_revision": r["rule_revision"], "exception_id": r["exception_id"],
                "decision": {"reason": r["decision_reason"], "decided_at": r["decided_at"]} if r["decided_at"] else None,
                "created_at": r["created_at"], "updated_at": r["updated_at"], "expires_at": r["expires_at"],
                "limitations": lims}

    # ------------------------------------------------------------------ preview

    def preview(self, pid, *, request_id=None, actor="user"):
        self.sweep(request_id)
        prop = self._prop_row(pid)
        if prop["status"] not in OPEN:
            raise Conflict("proposal is not awaiting a decision", {"reason": "not_open", "status": prop["status"]})
        cat = self.catalog()
        rule = cat.get(prop["rule_id"])
        if rule is None or not rule.exceptable:
            raise Conflict("the proposal's rule is no longer available for exceptions", {"reason": "unknown_rule"})
        norm = loads(prop["proposal"], {})
        m = norm.get("match") or {}
        probe = ActiveException("(preview)", rule.id, norm["type"], m["sha256"], m.get("path"), m.get("signer"),
                                norm.get("new_severity"), rule.severity)
        effect = "suppressed" if norm["type"] == "rule_exception" else f"severity_lowered:{rule.severity}->{norm.get('new_severity')}"
        lims = list(PREVIEW_LIMITATIONS) + list(cat.limitations)
        stats = {"current": {"match": 0, "already_excluded": 0, "unverifiable": 0, "no_match": 0},
                 "historical": {"match": 0, "already_excluded": 0, "unverifiable": 0, "no_match": 0}}
        examples, unverifiable = [], []
        for phase, items in (("current", self._current_items(lims)), ("historical", self._historical_items(lims))):
            checks = 0
            for item in items:
                hits = [(s, w) for s, w in item["flags"] if map_function_flag(item["family"], s, w) == rule.id]
                if not hits:
                    continue
                checks += 1
                if checks > MAX_CHECKS:
                    lims.append(f"Stopped after {MAX_CHECKS} {phase} items flagged by this rule; counts are lower bounds.")
                    break
                status, why = self._judge(item, probe)
                stats[phase][status] += 1
                ex = {"phase": phase, "source": item["source"], "label": item["label"][:200], "rule_id": rule.id,
                      "flag": {"sev": hits[0][0], "why": hits[0][1]}, "status": status,
                      "path": item["identity"].path if item["identity"] else None, "ref": item["ref"]}
                if status in ("match", "already_excluded") and len(examples) < MAX_EXAMPLES:
                    examples.append({**ex, "effect": effect if status == "match" else "none (legacy exclusion takes precedence)"})
                elif status == "unverifiable" and len(unverifiable) < MAX_EXAMPLES:
                    unverifiable.append({**ex, "reason": why})
        now = self._now()
        rule_rev = self.rule_revision(cat)
        pvid = new_id("rpv")
        result = {"schema_version": SCHEMA_VERSION, "id": pvid, "proposal_id": pid, "proposal_revision": prop["revision"],
                  "rule_revision": rule_rev,
                  "affected": {"current": stats["current"]["match"], "historical": stats["historical"]["match"],
                               "examples": examples, "already_excluded": {k: v["already_excluded"] for k, v in stats.items()},
                               "unverifiable": {k: v["unverifiable"] for k, v in stats.items()},
                               "not_matching": {k: v["no_match"] for k, v in stats.items()},
                               "unverifiable_examples": unverifiable},
                  "semantics": self._semantics(rule, norm), "limitations": lims,
                  "created_at": iso(now), "expires_at": iso(now + PREVIEW_TTL)}
        with self.db.transaction():
            self.db.execute("INSERT INTO rule_previews(id, schema_version, proposal_id, proposal_revision, rule_revision, result, digest,"
                            " created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                            (pvid, SCHEMA_VERSION, pid, prop["revision"], rule_rev, dumps(result), digest(result),
                             result["created_at"], result["expires_at"]))
            self.db.execute("UPDATE rule_proposals SET status = 'previewed', updated_at = ? WHERE id = ? AND status IN ('pending', 'previewed')",
                            (iso(now), pid))
            self._event("previewed", proposal_id=pid, rule_id=rule.id, sha256=m["sha256"], rule_revision=rule_rev, actor=actor,
                        request_id=request_id, details={"preview_id": pvid, "current": result["affected"]["current"],
                                                        "historical": result["affected"]["historical"]})
            self.ctx.audit.record("rules", "rules.proposal.preview", actor=actor, target=pid, request_id=request_id,
                                  details={"preview_id": pvid, "rule_revision": rule_rev})
        return {"preview": result}

    # ------------------------------------------------------------------ approvals binders

    def _open_preview(self, pid, preview_id):
        """Validate proposal + preview for acceptance against the *current* state; returns (proposal, preview, revision)."""
        prop = self._prop_row(pid)
        now = iso(self._now())
        if prop["status"] not in OPEN:
            raise Conflict("proposal is not awaiting a decision", {"reason": "not_open", "status": prop["status"]})
        if prop["expires_at"] <= now:
            raise Conflict("proposal has expired", {"reason": "proposal_expired"})
        pv = self.db.query_one("SELECT * FROM rule_previews WHERE id = ?", (preview_id,)) if isinstance(preview_id, str) else None
        if not pv or pv["proposal_id"] != pid:
            raise Conflict("preview not found for this proposal; run a new preview", {"reason": "stale_preview"})
        if pv["expires_at"] <= now:
            raise Conflict("preview has expired; run a new preview", {"reason": "stale_preview"})
        if pv["proposal_revision"] != prop["revision"]:
            raise Conflict("proposal changed since the preview", {"reason": "stale_preview"})
        rev = self.rule_revision()
        if pv["rule_revision"] != rev:
            raise Conflict("rules changed since the preview; run a new preview", {"reason": "rule_revision_changed"})
        dup = self.db.query_one("SELECT id FROM rule_exceptions WHERE status = 'active' AND rule_id = ? AND sha256 = ? AND expires_at > ?",
                                (prop["rule_id"], prop["sha256"], now))
        if dup:
            raise Conflict("an active exception for this rule and hash already exists", {"reason": "duplicate_exception"})
        return prop, pv, rev

    def bind_accept(self, ctx, target, params):
        pid = (target or {}).get("proposal_id") if isinstance(target, dict) else None
        if not isinstance(pid, str) or len(pid) > 64:
            raise _bad_target("$.target.proposal_id", "proposal_id is required")
        if set(target) - {"proposal_id"}:
            raise _bad_target("$.target", "target accepts only proposal_id")
        prop, pv, rev = self._open_preview(pid, params.get("preview_id"))
        res = loads(pv["result"], {})
        norm = loads(prop["proposal"], {})
        return Binding(
            target_digest=digest({"proposal_id": pid, "proposal_revision": prop["revision"], "preview_id": pv["id"],
                                  "preview_digest": pv["digest"], "rule_revision": rev}),
            scope=f"rules.proposal:{pid}",
            preview={"proposal_id": pid, "type": norm.get("type"), "rule_id": norm.get("rule_id"), "match": norm.get("match"),
                     "new_severity": norm.get("new_severity"), "expires_in_days": norm.get("expires_in_days"),
                     "preview_id": pv["id"], "rule_revision": rev,
                     "affected": {"current": (res.get("affected") or {}).get("current"),
                                  "historical": (res.get("affected") or {}).get("historical")},
                     "semantics": (res.get("semantics") or {}).get("after")})

    def bind_rollback(self, ctx, target, params):
        eid = (target or {}).get("exception_id") if isinstance(target, dict) else None
        if not isinstance(eid, str) or len(eid) > 64:
            raise _bad_target("$.target.exception_id", "exception_id is required")
        if set(target) - {"exception_id"}:
            raise _bad_target("$.target", "target accepts only exception_id")
        exc = self._exc_row(eid)
        if exc["status"] != "active" or exc["expires_at"] <= iso(self._now()):
            raise Conflict("exception is not active", {"reason": "not_active", "status": exc["status"]})
        rev = self.rule_revision()
        return Binding(
            target_digest=digest({"exception_id": eid, "proposal_id": exc["proposal_id"], "proposal_revision": exc["proposal_revision"],
                                  "preview_id": exc["preview_id"], "rule_revision": rev}),
            scope=f"rules.exception:{eid}",
            preview={"exception_id": eid, "rule_id": exc["rule_id"], "sha256": exc["sha256"], "type": exc["type"],
                     "effect": "The rule grades this file again at its baseline severity.", "rule_revision": rev})

    # ------------------------------------------------------------------ decisions

    def accept(self, pid, *, approval_id, preview_id, request_id=None, actor="user"):
        self.sweep(request_id)
        prop = self._prop_row(pid)
        if prop["status"] not in OPEN:
            raise Conflict("proposal is not awaiting a decision", {"reason": "not_open", "status": prop["status"]})
        self.ctx.approvals.consume(approval_id, action="rules.accept", target={"proposal_id": pid},
                                   params={"preview_id": preview_id}, request_id=request_id)
        cat = self.catalog()
        norm = loads(prop["proposal"], {})
        m = norm.get("match") or {}
        rule = cat.get(prop["rule_id"])
        if rule is None or not rule.exceptable:
            raise Conflict("the proposal's rule is no longer available for exceptions", {"reason": "unknown_rule"})
        eid = new_id("rexc")
        with self.db.transaction():
            prop, pv, rev_before = self._open_preview(pid, preview_id)  # re-checked inside the write transaction
            now = self._now()
            cur = self.db.execute("UPDATE rule_proposals SET status = 'accepted', exception_id = ?, decided_at = ?, updated_at = ?,"
                                  " decision_reason = ? WHERE id = ? AND status IN ('pending', 'previewed') AND revision = ?",
                                  (eid, iso(now), iso(now), "accepted", pid, prop["revision"]))
            if cur.rowcount != 1:
                raise Conflict("proposal is not awaiting a decision", {"reason": "not_open"})
            expires = now + timedelta(days=int(norm.get("expires_in_days") or 30))
            self.db.execute(
                "INSERT INTO rule_exceptions(id, schema_version, proposal_id, proposal_revision, preview_id, approval_id, type, rule_id,"
                " sha256, path, signer, new_severity, baseline_severity, status, investigation_id, rule_revision_before,"
                " rule_revision_after, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (eid, SCHEMA_VERSION, pid, prop["revision"], pv["id"], approval_id, norm["type"], rule.id, m["sha256"], m.get("path"),
                 m.get("signer"), norm.get("new_severity"), rule.severity, "active", prop["investigation_id"], rev_before, "",
                 iso(now), iso(expires)))
            rev_after = self.rule_revision(cat)
            self.db.execute("UPDATE rule_exceptions SET rule_revision_after = ? WHERE id = ?", (rev_after, eid))
            self._event("accepted", proposal_id=pid, exception_id=eid, rule_id=rule.id, sha256=m["sha256"], rule_revision=rev_after,
                        actor=actor, request_id=request_id,
                        details={"type": norm["type"], "preview_id": pv["id"], "approval_id": approval_id, "expires_at": iso(expires),
                                 "rule_revision_before": rev_before, "source_kind": prop["source_kind"],
                                 "new_severity": norm.get("new_severity"), "baseline_severity": rule.severity})
            self.ctx.audit.record("rules", "rules.exception.accept", actor=actor, target=eid, request_id=request_id,
                                  details={"proposal_id": pid, "rule_id": rule.id, "sha256": m["sha256"], "type": norm["type"],
                                           "approval_id": approval_id, "preview_id": pv["id"], "expires_at": iso(expires),
                                           "rule_revision_before": rev_before, "rule_revision_after": rev_after})
            self._decision_evidence(prop["investigation_id"], {
                "decision": "accepted", "proposal_id": pid, "proposal_revision": prop["revision"], "exception_id": eid,
                "type": norm["type"], "rule_id": rule.id, "baseline_severity": rule.severity, "new_severity": norm.get("new_severity"),
                "match": m, "expires_at": iso(expires), "source_kind": prop["source_kind"], "preview_id": pv["id"],
                "rule_revision_before": rev_before, "rule_revision_after": rev_after})
        self.reload_engine()
        return {"proposal": self.get_proposal(pid), "exception": self.get_exception(eid)}

    def _redact(self, text):
        return self.ctx.redactor.text(text)[0] if isinstance(text, str) and text else text

    def reject(self, pid, *, reason="", request_id=None, actor="user"):
        if isinstance(reason, str) and reason:
            err = free_text_error(reason)  # QA-25: same markup/script rules as proposal free text
            if err:
                raise ValidationFailed("invalid reason", [{"path": "$.reason", "code": err[0], "message": err[1]}])
        reason = self._redact(reason)  # QA-26: never store or serve secrets typed into a reason
        self.sweep(request_id)
        prop = self._prop_row(pid)
        now = iso(self._now())
        with self.db.transaction():
            cur = self.db.execute("UPDATE rule_proposals SET status = 'rejected', decided_at = ?, updated_at = ?, decision_reason = ?"
                                  " WHERE id = ? AND status IN ('pending', 'previewed', 'unsupported')",
                                  (now, now, reason or "rejected", pid))
            if cur.rowcount != 1:
                raise Conflict("proposal is not awaiting a decision", {"reason": "not_open", "status": prop["status"]})
            self._event("rejected", proposal_id=pid, rule_id=prop["rule_id"], sha256=prop["sha256"], actor=actor,
                        request_id=request_id, details={"reason": reason, "source_kind": prop["source_kind"]})
            self.ctx.audit.record("rules", "rules.proposal.reject", actor=actor, target=pid, request_id=request_id,
                                  details={"rule_id": prop["rule_id"], "reason": reason})
            self._decision_evidence(prop["investigation_id"], {
                "decision": "rejected", "proposal_id": pid, "rule_id": prop["rule_id"], "sha256": prop["sha256"],
                "reason": reason, "source_kind": prop["source_kind"]})
        return self.get_proposal(pid)

    def rollback(self, eid, *, approval_id, request_id=None, actor="user"):
        self.sweep(request_id)
        exc = self._exc_row(eid)
        if exc["status"] != "active":
            raise Conflict("exception is not active", {"reason": "not_active", "status": exc["status"]})
        self.ctx.approvals.consume(approval_id, action="rules.rollback", target={"exception_id": eid}, params={},
                                   request_id=request_id)
        now = iso(self._now())
        with self.db.transaction():
            cur = self.db.execute("UPDATE rule_exceptions SET status = 'rolled_back', ended_at = ?, end_reason = 'rolled_back',"
                                  " rollback_approval_id = ? WHERE id = ? AND status = 'active'", (now, approval_id, eid))
            if cur.rowcount != 1:
                raise Conflict("exception is not active", {"reason": "not_active"})
            self.db.execute("UPDATE rule_proposals SET status = 'rolled_back', updated_at = ? WHERE id = ? AND status = 'accepted'",
                            (now, exc["proposal_id"]))
            rev = self.rule_revision()
            self._event("rolled_back", proposal_id=exc["proposal_id"], exception_id=eid, rule_id=exc["rule_id"], sha256=exc["sha256"],
                        rule_revision=rev, actor=actor, request_id=request_id, details={"approval_id": approval_id})
            self.ctx.audit.record("rules", "rules.exception.rollback", actor=actor, target=eid, request_id=request_id,
                                  details={"rule_id": exc["rule_id"], "sha256": exc["sha256"], "approval_id": approval_id,
                                           "rule_revision": rev})
            self._decision_evidence(exc["investigation_id"], {
                "decision": "rolled_back", "exception_id": eid, "proposal_id": exc["proposal_id"], "rule_id": exc["rule_id"],
                "sha256": exc["sha256"], "rule_revision_after": rev})
        self.reload_engine()
        return self.get_exception(eid)

    # ------------------------------------------------------------------ exceptions

    def _exc_row(self, eid):
        r = self.db.query_one("SELECT * FROM rule_exceptions WHERE id = ?", (eid,))
        if not r:
            raise NotFound("rule exception")
        return r

    def get_exception(self, eid):
        return self._exc_out(self._exc_row(eid))

    def list_exceptions(self, *, status=None, rule_id=None, limit=50, offset=0):
        self.sweep()
        where, params = [], []
        if status:
            where.append("status = ?")
            params.append(status)
        if rule_id:
            where.append("rule_id = ?")
            params.append(rule_id)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM rule_exceptions{w}", params)
        rows = self.db.query(f"SELECT * FROM rule_exceptions{w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._exc_out(r) for r in rows], total

    def _exc_out(self, r):
        now = iso(self._now())
        rule = self.catalog().get(r["rule_id"])
        return {"schema_version": SCHEMA_VERSION, "id": r["id"], "status": r["status"],
                "effective": r["status"] == "active" and r["expires_at"] > now, "type": r["type"], "rule_id": r["rule_id"],
                "rule": {"id": rule.id, "severity": rule.severity, "description": rule.description, "scope": rule.scope} if rule else None,
                "match": {"sha256": r["sha256"], "path": r["path"], "signer": r["signer"]},
                "baseline_severity": r["baseline_severity"], "new_severity": r["new_severity"], "proposal_id": r["proposal_id"],
                "proposal_revision": r["proposal_revision"], "preview_id": r["preview_id"], "approval_id": r["approval_id"],
                "investigation_id": r["investigation_id"], "rule_revision_before": r["rule_revision_before"],
                "rule_revision_after": r["rule_revision_after"], "created_at": r["created_at"], "expires_at": r["expires_at"],
                "ended_at": r["ended_at"], "end_reason": r["end_reason"], "rollback_approval_id": r["rollback_approval_id"],
                "limitations": list(EXCEPTION_LIMITATIONS)}
