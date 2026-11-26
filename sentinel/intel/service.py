"""Bounded intelligence research: planning, approval binding, cached provider lookups, sources and evidence.

Network access happens only inside a user-initiated ``intel.research`` job, only for lookups the user approved
(``intel.lookup`` binds the exact normalized indicator/provider set and credential revisions), only to fixed
provider endpoints via ``ctx.outbound.request(policy="public", max_redirects=0)``. Nothing runs at startup or idle.
"""
import json
import re
from datetime import timedelta
from email.utils import parsedate_to_datetime

from sentinel.foundation.errors import ApiError, Conflict, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.jobs import JobBlocked, JobCancelled, JobTimeout
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id, parse_iso

from . import indicators as I
from .providers import ALL, LOCAL, REMOTE, UNSUPPORTED, AutorunsVT
from .sanitize import EXCERPT_MAX, SANITIZER_VERSION, clean

VERSION = "1"
JOB_TYPE = "intel.research"
ACTION = "intel.lookup"
MAX_REMOTE_LOOKUPS = 60
TTL_SETTINGS = {"file": ("intel.cache.ttl_file_s", 24 * 3600), "network": ("intel.cache.ttl_network_s", 6 * 3600),
                "general": ("intel.cache.ttl_general_s", 7 * 24 * 3600)}
TTL_CLASS = {"sha256": "file", "domain": "network", "ip": "network", "url": "network", "text": "general"}
LIMITATIONS = [
    "Provider results are third-party claims (trust_class external_claim), not verified facts.",
    "A hash match means the provider has seen a file with the same bytes; vendor claims are not verified binary "
    "identity of the local file, and file identity is not runtime identity.",
    "IP/domain reputation and shared hosting or CDN use are not proof of compromise.",
    "Absence from a provider's data set (not_found) is not evidence that an indicator is safe.",
    "Contradicting provider claims are preserved side by side; nothing is averaged or overridden.",
]
TERMINAL_RESEARCH = ("completed", "partial", "cancelled", "failed", "blocked", "interrupted")

IND_SCHEMA = {"type": "object", "required": ["type", "value"], "additionalProperties": False,
              "properties": {"type": {"type": "string", "enum": list(I.TYPES)},
                             "value": {"type": "string", "minLength": 1, "maxLength": I.MAX_URL},
                             "mode": {"type": "string", "enum": list(I.URL_MODES)}}}
LOOKUP_PARAMS_SCHEMA = {"type": "object", "required": ["indicators", "providers"], "additionalProperties": False,
                        "properties": {"indicators": {"type": "array", "minItems": 1, "maxItems": 25, "items": IND_SCHEMA},
                                       "providers": {"type": "array", "minItems": 1, "maxItems": 10,
                                                     "items": {"type": "string", "enum": sorted(ALL)}}}}
RESEARCH_SCHEMA = {"type": "object", "required": ["indicators", "providers"], "additionalProperties": False,
                   "properties": {**LOOKUP_PARAMS_SCHEMA["properties"],
                                  "investigation_id": {"type": ["string", "null"], "pattern": r"^inv_[0-9a-f]{28}\Z"},
                                  "force_refresh": {"type": "boolean"},
                                  "approval_id": {"type": ["string", "null"], "maxLength": 64}}}
CONFIG_SCHEMA = {"type": "object", "additionalProperties": False,
                 "properties": {"enabled": {"type": "boolean"},
                                "api_key": {"type": "string", "minLength": 8, "maxLength": 512, "pattern": r"^[\x21-\x7e]+\Z"},
                                "clear_api_key": {"type": "boolean"}}}


def credential_name(pid):
    return f"intel.provider.{pid}"


def enabled_setting(pid):
    return f"intel.providers.{pid}.enabled"


def _legacy_iso(s):
    """Legacy module timestamps are naive local time (``datetime.now().isoformat``) -> UTC ``...Z``."""
    from datetime import datetime
    if not isinstance(s, str) or not s:
        return None
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return iso(dt if dt.tzinfo else dt.astimezone())


def _json(body):
    def reject(c):
        raise ValueError(c)
    try:
        return json.loads(body.decode("utf-8"), parse_constant=reject) if body else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def _retry_after(headers, now):
    v = (headers or {}).get("retry-after")
    if isinstance(v, str) and v.strip():
        v = v.strip()
        if re.fullmatch(r"\d{1,7}", v):
            return int(v)
        try:
            return max(0, int((parsedate_to_datetime(v) - now).total_seconds()))
        except (TypeError, ValueError, OverflowError):
            return None
    reset = (headers or {}).get("x-ratelimit-reset")
    if isinstance(reset, str) and re.fullmatch(r"\d{9,11}", reset.strip()):
        return max(0, int(reset.strip()) - int(now.timestamp()))
    return None


class IntelService:
    def __init__(self, ctx):
        self.ctx = ctx
        for key, default in TTL_SETTINGS.values():
            ctx.settings.register(key, schema={"type": "integer", "minimum": 60, "maximum": 90 * 86400}, default=default,
                                  owner="intel", description="Intelligence cache TTL in seconds (stale results are shown as stale).")
        for p in (*REMOTE, *LOCAL):
            ctx.settings.register(enabled_setting(p.id), schema={"type": "boolean"}, default=p.locality == "local", owner="intel",
                                  description=f"Use {p.name} for user-initiated intelligence lookups.")

    # ---------------------------------------------------------------- providers

    def ttl(self, ind_type):
        return int(self.ctx.settings.get(TTL_SETTINGS[TTL_CLASS[ind_type]][0]))

    def state(self, p):
        """Configuration state of one provider (never includes the secret)."""
        ctx = self.ctx
        if p.locality == "none":
            return {"enabled": False, "has_credential": False, "configured": False, "available": False,
                    "reason": "no general research/search provider is configured; research queries are reported unsupported"}
        enabled = bool(ctx.settings.get(enabled_setting(p.id)))
        if p.locality == "local":
            legacy_reason = getattr(ctx.legacy, "reason", None)
            return {"enabled": enabled, "has_credential": False, "configured": enabled, "available": legacy_reason is None,
                    "reason": legacy_reason or ("reads the last autoruns scan; no network" if enabled else "disabled")}
        has = ctx.credentials.has(credential_name(p.id))
        if not ctx.credentials.available:
            reason = f"secure credential store unavailable ({ctx.credentials.reason})"
        elif not enabled:
            reason = "disabled (enable it with POST /intelligence/providers/:id/config)"
        elif not has:
            reason = "no API key configured"
        else:
            reason = "configured; lookups need an intel.lookup approval and network.outbound_enabled"
        return {"enabled": enabled, "has_credential": has, "configured": enabled and has and ctx.credentials.available,
                "available": ctx.credentials.available, "reason": reason}

    def provider_info(self, p):
        ttl_by_type = {t: self.ttl(t) for t in p.indicator_types}
        return {**p.info(), **self.state(p), "ttl_s": min(ttl_by_type.values()) if ttl_by_type else None,
                "ttl_by_type": ttl_by_type}

    def providers(self):
        return [self.provider_info(p) for p in (*REMOTE, *LOCAL, *UNSUPPORTED)]

    def configure(self, pid, body, request_id=None):
        p = ALL.get(pid)
        if p is None:
            raise NotFound("intelligence provider")
        if p.locality == "none":
            raise FeatureUnavailable("intel.general_search", "no general research/search provider is implemented")
        if ("api_key" in body or body.get("clear_api_key")) and not p.requires_credential:
            raise ValidationFailed("this provider takes no API key",
                                   [{"path": "$.api_key", "code": "not_allowed", "message": "provider has no credential"}])
        if "api_key" in body and body.get("clear_api_key"):
            raise ValidationFailed("api_key and clear_api_key are mutually exclusive",
                                   [{"path": "$.clear_api_key", "code": "conflict", "message": "choose one"}])
        if "api_key" in body:
            self.ctx.credentials.set(credential_name(pid), body["api_key"], request_id=request_id)  # feature_unavailable w/o DPAPI
        if body.get("clear_api_key"):
            self.ctx.credentials.delete(credential_name(pid), request_id=request_id)
        if "enabled" in body and bool(self.ctx.settings.get(enabled_setting(pid))) != body["enabled"]:
            self.ctx.settings.set(enabled_setting(pid), body["enabled"], request_id=request_id)
        return self.provider_info(p)

    # ---------------------------------------------------------------- planning / approval binding

    def plan(self, raw_indicators, provider_ids):
        """Normalize + deduplicate indicators and route every (indicator, provider) pair. Raises 422 on bad input."""
        errors, inds, seen = [], [], set()
        for i, item in enumerate(raw_indicators):
            try:
                ind = I.normalize(item, self.ctx.redactor)
            except I.IndicatorError as e:
                errors.append({"path": f"$.indicators[{i}].value", "code": e.code, "message": e.message})
                continue
            if I.key(ind) not in seen:
                seen.add(I.key(ind))
                inds.append(ind)
        if errors:
            raise ValidationFailed("one or more indicators are invalid", errors)
        pids = []
        for pid in provider_ids:
            if pid not in ALL:
                raise ValidationFailed("unknown provider", [{"path": "$.providers", "code": "enum", "message": f"unknown provider {pid}"}])
            if pid not in pids:
                pids.append(pid)
        states = {pid: self.state(ALL[pid]) for pid in pids}
        lookups, limitations = [], []
        for ind in inds:
            if ind["type"] == "text":
                lookups.append({"indicator": ind, "provider": "general_search", "route": "unsupported",
                                "reason": "no general research/search provider is configured; nothing is searched"})
                continue
            applicable = [pid for pid in pids if ind["type"] in ALL[pid].indicator_types]
            if not applicable:
                limitations.append(f"No selected provider supports {ind['type']} indicators; {ind['value']} was not looked up.")
            for pid in applicable:
                p, st = ALL[pid], states[pid]
                if not st["configured"] or not st["available"]:
                    route = "unconfigured"
                else:
                    route = p.locality
                lookups.append({"indicator": ind, "provider": pid, "route": route,
                                "reason": None if route in ("remote", "local") else st["reason"]})
        remote = [lk for lk in lookups if lk["route"] == "remote"]
        if len(remote) > MAX_REMOTE_LOOKUPS:
            raise ValidationFailed("too many lookups", [{"path": "$.indicators", "code": "max_lookups",
                                                         "message": f"at most {MAX_REMOTE_LOOKUPS} remote lookups per research"}])
        return {"indicators": inds, "providers": pids, "lookups": lookups, "remote_count": len(remote),
                "limitations": limitations}

    def plan_digest(self, plan):
        """Binds the exact normalized (provider, type, value) set and the credential revision of each provider used."""
        remote = sorted([lk["provider"], lk["indicator"]["type"], lk["indicator"]["value"]]
                        for lk in plan["lookups"] if lk["route"] == "remote")
        creds = {c["name"]: c["updated_at"] for c in self.ctx.credentials.list()}
        used = sorted({r[0] for r in remote})
        return digest({"v": 1, "lookups": remote, "credentials": {pid: creds.get(credential_name(pid)) for pid in used}})

    def preview(self, plan):
        reqs = [ALL[lk["provider"]].preview(lk["indicator"]) for lk in plan["lookups"] if lk["route"] == "remote"]
        hosts = sorted({r["host"] for r in reqs})
        return {"action": ACTION, "summary": f"{len(reqs)} lookup request(s) to {', '.join(hosts) or 'no provider'}",
                "requests": reqs,
                "local_lookups": [{"provider": lk["provider"], "indicator": lk["indicator"]}
                                  for lk in plan["lookups"] if lk["route"] == "local"],
                "not_sent": [{"provider": lk["provider"], "indicator": lk["indicator"], "reason": lk["reason"]}
                             for lk in plan["lookups"] if lk["route"] in ("unconfigured", "unsupported")],
                "never_sent": ["files or file bytes", "paths, command lines, user or computer names",
                               "full URLs unless listed above as a url form field", "your API keys (sent only in the provider's own auth header)"],
                "redirects": "provider redirects are never followed",
                "outbound_enabled": self.ctx.outbound.enabled(), "limitations": plan["limitations"]}

    @staticmethod
    def _target(target):
        if not isinstance(target, dict) or set(target) - {"investigation_id"}:
            raise ValidationFailed("invalid approval target", [{"path": "$.target", "code": "shape",
                                                                "message": "target is {} or {investigation_id}"}])
        inv = target.get("investigation_id")
        if inv is not None and (not isinstance(inv, str) or not re.fullmatch(r"inv_[0-9a-f]{28}", inv)):
            raise ValidationFailed("invalid investigation id", [{"path": "$.target.investigation_id", "code": "pattern",
                                                                 "message": "expected inv_<28 hex>"}])
        return inv

    def bind(self, ctx, target, params):
        """``intel.lookup`` binder: recomputed from current state at issue and at consumption."""
        inv = self._target(target)
        if inv:
            ctx.investigations.get(inv, with_snapshot=False)
        plan = self.plan(params["indicators"], params["providers"])
        if not plan["remote_count"]:
            raise Conflict("this research makes no remote requests (no configured remote provider applies); no approval is needed")
        dest = sorted({lk["provider"] for lk in plan["lookups"] if lk["route"] == "remote"})
        return Binding(target_digest=self.plan_digest(plan), scope=f"investigation:{inv}" if inv else "intel:adhoc",
                       destination=",".join(dest), budget={"max_requests": plan["remote_count"]}, preview=self.preview(plan))

    # ---------------------------------------------------------------- research endpoint

    def start(self, body, request_id=None):
        """POST /analysis/research. Consumes the approval (when remote lookups are planned) and queues the job."""
        ctx = self.ctx
        inv = body.get("investigation_id")
        if inv:
            ctx.investigations.get(inv, with_snapshot=False)
        params = {"indicators": body["indicators"], "providers": body["providers"]}
        target = {"investigation_id": inv} if inv else {}
        plan = self.plan(params["indicators"], params["providers"])
        approval_id = None
        if plan["remote_count"]:
            if not ctx.outbound.enabled():
                raise FeatureUnavailable(ACTION, "outbound network access is disabled (network.outbound_enabled = false)")
            approval_id = body.get("approval_id")
            if not approval_id:
                raise ApiError("approval_required", "remote intelligence lookups need an intel.lookup approval",
                               details={"action": ACTION, "target": target, "params": params, "preview": self.preview(plan)})
            ctx.approvals.consume(approval_id, action=ACTION, target=target, params=params, request_id=request_id)
        rid, now = new_id("rsr"), iso(ctx.clock.now())
        request = {"indicators": plan["indicators"], "providers": plan["providers"], "force_refresh": bool(body.get("force_refresh")),
                   "investigation_id": inv, "plan": plan, "budget": {"max_requests": plan["remote_count"]}}
        ctx.db.execute("INSERT INTO intel_research(id, schema_version, status, investigation_id, approval_id, request, items,"
                       " contradictions, limitations, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (rid, SCHEMA_VERSION, "queued", inv, approval_id, dumps(request), "[]", "[]",
                        dumps(LIMITATIONS + plan["limitations"]), now, now))
        try:
            job, _ = ctx.jobs.submit(JOB_TYPE, {"research_id": rid}, investigation_id=inv, request_id=request_id)
        except ApiError as e:
            self._finish(rid, "failed", error=e.to_dict())
            raise
        ctx.db.execute("UPDATE intel_research SET job_id = ? WHERE id = ?", (job["id"], rid))
        ctx.audit.record("outbound", "intel.research.submit", actor="user", target=rid, request_id=request_id,
                         details={"purpose": "user-initiated intelligence lookup", "remote_lookups": plan["remote_count"],
                                  "providers": plan["providers"], "indicator_types": sorted({i["type"] for i in plan["indicators"]}),
                                  "approval_id": approval_id, "job_id": job["id"]})
        estimate = {"max_requests": plan["remote_count"], "local_lookups": sum(1 for lk in plan["lookups"] if lk["route"] == "local"),
                    "seconds": None, "cost": None, "price_known": False,
                    "note": "fresh or stale cache hits need no request (force_refresh skips the cache); provider pricing "
                            "depends on your plan and is unknown to Sentinel"}
        return job, estimate, rid

    # ---------------------------------------------------------------- job

    def run_job(self, job):
        ctx, rid = self.ctx, job.params["research_id"]
        row = ctx.db.query_one("SELECT * FROM intel_research WHERE id = ?", (rid,))
        if row is None:
            raise JobBlocked("not_found", "research record not found")
        req = loads(row["request"])
        plan = req["plan"]
        ctx.db.execute("UPDATE intel_research SET status = 'running', updated_at = ? WHERE id = ?", (iso(ctx.clock.now()), rid))
        items = []
        try:
            if plan["remote_count"]:
                self._verify_approval(row["approval_id"], plan)
            state = {"sent": 0, "budget": req["budget"]["max_requests"], "backoff": {}, "job_id": job.job_id,
                     "force": req["force_refresh"], "autoruns": None}
            job.stage("lookup", progress=0.0)
            n = len(plan["lookups"])
            for i, lk in enumerate(plan["lookups"]):
                job.check()
                items.append(self._lookup(lk, state))
                ctx.db.execute("UPDATE intel_research SET items = ?, updated_at = ? WHERE id = ?",
                               (dumps(items), iso(ctx.clock.now()), rid))
                job.progress((i + 1) / n)
            contradictions = self._contradictions(items)
            if req.get("investigation_id"):
                job.stage("evidence")
                self._write_evidence(rid, req, items, contradictions)
            failed = sum(1 for it in items if it["status"] in ("error", "rate_limited"))
            status = "partial" if failed else "completed"
            if failed:
                job.mark_partial(f"{failed} of {len(items)} lookups failed or were rate limited")
            self._finish(rid, status, items=items, contradictions=contradictions)
            job.add_result_ref("research", rid)
            return {"research_id": rid, "status": status, "requests_sent": state["sent"],
                    "counts": {s: sum(1 for it in items if it["status"] == s) for s in sorted({it["status"] for it in items})}}
        except JobCancelled:
            self._finish(rid, "cancelled", items=items, error={"code": "cancelled", "message": "Cancelled by user."})
            raise
        except JobTimeout:
            self._finish(rid, "failed", items=items, error={"code": "timeout", "message": "Research exceeded its time limit."})
            raise
        except JobBlocked as e:
            self._finish(rid, "blocked", items=items, error={"code": e.code, "message": e.message})
            raise
        except ApiError as e:
            self._finish(rid, "failed", items=items, error=e.to_dict())
            raise
        except Exception as e:  # noqa: BLE001 - recorded, then re-raised for the job manager
            self._finish(rid, "failed", items=items, error={"code": "internal", "message": type(e).__name__})
            raise

    def _verify_approval(self, approval_id, plan):
        """Defense in depth: the job only sends what a consumed intel.lookup approval bound."""
        try:
            a = self.ctx.approvals.get(approval_id) if approval_id else None
        except NotFound:
            a = None
        if (not a or a["action"] != ACTION or a["consumed_at"] is None
                or a["binding"].get("target_digest") != self.plan_digest(plan)
                or (a["binding"].get("budget") or {}).get("max_requests") != plan["remote_count"]):
            raise JobBlocked("approval_invalid", "research job does not match a consumed intel.lookup approval")

    def _finish(self, rid, status, *, items=None, contradictions=None, error=None):
        now = iso(self.ctx.clock.now())
        sets, vals = ["status = ?", "updated_at = ?", "finished_at = ?"], [status, now, now]
        if items is not None:
            sets.append("items = ?")
            vals.append(dumps(items))
        if contradictions is not None:
            sets.append("contradictions = ?")
            vals.append(dumps(contradictions))
        if error is not None:
            sets.append("error = ?")
            vals.append(dumps(error))
        self.ctx.db.execute(f"UPDATE intel_research SET {', '.join(sets)} WHERE id = ?", (*vals, rid))

    # ---------------------------------------------------------------- lookups

    @staticmethod
    def _item(lk, status, **kw):
        out = {"indicator": lk["indicator"], "provider": lk["provider"], "status": status, "cached_status": None,
               "assessment": "unknown", "fetched_at": None, "expires_at": None, "stale": False, "summary": {},
               "source_ids": [], "error": None, "retry_after_s": None, "cache_fallback": False, "evidence_id": None}
        out.update(kw)
        return out

    def _lookup(self, lk, state):
        route = lk["route"]
        if route == "unsupported":
            return self._item(lk, "unsupported", error={"code": "unsupported", "message": lk["reason"]})
        if route == "unconfigured":
            return self._item(lk, "unconfigured", error={"code": "unconfigured", "message": lk["reason"]})
        if route == "local":
            return self._local(lk, state)
        return self._remote(lk, state)

    def _local(self, lk, state):
        p, ind = ALL[lk["provider"]], lk["indicator"]
        assert isinstance(p, AutorunsVT)
        if state["autoruns"] is None:
            try:
                state["autoruns"] = (self.ctx.legacy.module_raw("autoruns"),)
            except ApiError:
                state["autoruns"] = (None,)
        raw = state["autoruns"][0]
        finished = _legacy_iso(raw.get("finished")) if isinstance(raw, dict) else None
        r = p.lookup(raw, ind, finished)
        if r["status"] not in ("ok", "not_found"):
            return self._item(lk, r["status"], error=r["error"])
        sid = self._store_source(p.id, r["source"], finished or iso(self.ctx.clock.now()))
        stale = bool(finished) and parse_iso(finished) + timedelta(seconds=self.ttl("sha256")) <= self.ctx.clock.now()
        return self._item(lk, r["status"], assessment=r["assessment"], fetched_at=finished, stale=stale or not finished,
                          summary=r["summary"], source_ids=[sid])

    def _cache_key(self, p, ind):
        """Includes the sanitizer version: summaries cached by an older sanitizer are never served again."""
        return digest(["intel-cache", p.id, p.adapter_version, f"sanitizer-{SANITIZER_VERSION}", ind["type"], ind["value"]])

    def _cache_get(self, p, ind):
        return self.ctx.db.query_one("SELECT * FROM intel_cache WHERE key = ?", (self._cache_key(p, ind),))

    def _from_cache(self, lk, row, now, **kw):
        stale = row["expires_at"] <= iso(now)
        fields = {"cached_status": row["status"], "assessment": row["assessment"], "fetched_at": row["fetched_at"],
                  "expires_at": row["expires_at"], "stale": stale, "summary": loads(row["summary"], {}),
                  "source_ids": loads(row["source_ids"], [])}
        status = kw.pop("status", None) or ("stale" if stale else "cached")
        fields.update(kw)
        return self._item(lk, status, **fields)

    def _remote(self, lk, state):
        ctx, p, ind = self.ctx, ALL[lk["provider"]], lk["indicator"]
        now = ctx.clock.now()
        cached = self._cache_get(p, ind)
        if cached and not state["force"]:
            return self._from_cache(lk, cached, now)

        def fail(status, error, retry=None):
            if cached:
                return self._from_cache(lk, cached, now, status=status, error=error, retry_after_s=retry, cache_fallback=True)
            return self._item(lk, status, error=error, retry_after_s=retry)

        if p.id in state["backoff"]:
            return fail("rate_limited", {"code": "rate_limited", "message": "provider rate limit reached earlier in this research; "
                                                                             "not retried automatically"}, state["backoff"][p.id])
        if state["sent"] >= state["budget"]:
            return fail("error", {"code": "budget_exceeded", "message": "approved request budget exhausted"})
        try:
            api_key = ctx.credentials.get(credential_name(p.id))
        except ApiError:
            api_key = None
        if not api_key:
            return self._item(lk, "unconfigured", error={"code": "unconfigured", "message": "no API key configured"})
        r = p.build(ind, api_key)
        if not r["url"].startswith(f"https://{p.host}/"):  # adapters only ever target their fixed endpoint
            raise AssertionError("provider request outside its fixed endpoint")
        state["sent"] += 1
        try:
            resp = ctx.outbound.request(r["method"], r["url"], purpose=f"intel.lookup {p.id} {ind['type']}", policy="public",
                                        headers=r["headers"], body=r["body"], timeout_s=p.timeout_s, max_bytes=p.max_bytes,
                                        max_redirects=0, actor="user", request_id=state["job_id"])
        except ApiError as e:
            reason = (e.details or {}).get("reason")
            msg = ("provider answered with a redirect; provider redirects are never followed" if reason == "redirect_limit"
                   else e.message)
            return fail("error", {"code": e.code, "message": msg, **({"reason": reason} if reason else {})})
        fetched = ctx.clock.now()
        if resp.status == 429:
            retry = _retry_after(resp.headers, fetched)
            state["backoff"][p.id] = retry
            return fail("rate_limited", {"code": "rate_limited", "message": f"{p.name} quota or rate limit reached"}, retry)
        if resp.status in (401, 403):
            return fail("error", {"code": "provider_auth_failed", "message": f"{p.name} rejected the API key (HTTP {resp.status})"})
        parsed = p.parse(ind, resp.status, _json(resp.body))
        if parsed is None:
            code = "bad_response" if resp.status == 200 else "upstream_status"
            return fail("error", {"code": code, "message": f"{p.name} returned an unusable response (HTTP {resp.status})"})
        if parsed["status"] not in ("ok", "not_found"):
            return fail("error", parsed["error"])
        sid = self._store_source(p.id, parsed["source"], iso(fetched))
        expires = fetched + timedelta(seconds=self.ttl(ind["type"]))
        ctx.db.execute("INSERT INTO intel_cache(key, provider, adapter_version, indicator_type, indicator_value, status, assessment,"
                       " summary, source_ids, fetched_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET"
                       " status=excluded.status, assessment=excluded.assessment, summary=excluded.summary,"
                       " source_ids=excluded.source_ids, fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
                       (self._cache_key(p, ind), p.id, p.adapter_version, ind["type"], ind["value"], parsed["status"],
                        parsed["assessment"], dumps(parsed["summary"]), dumps([sid]), iso(fetched), iso(expires)))
        return self._item(lk, parsed["status"], assessment=parsed["assessment"], fetched_at=iso(fetched), expires_at=iso(expires),
                          summary=parsed["summary"], source_ids=[sid])

    # ---------------------------------------------------------------- sources, contradictions, evidence

    def _store_source(self, provider, src, retrieved_at):
        """Deduplicated by (provider, url, content digest): identical claims share one immutable source id."""
        content = {"provider": provider, "url": src["url"], "title": src["title"], "excerpt": src["excerpt"],
                   "published_at": src["published_at"]}
        d = digest(content)
        dk = digest([provider, src["url"], d])
        row = self.ctx.db.query_one("SELECT id FROM intel_sources WHERE dedupe_key = ?", (dk,))
        if row:
            return row["id"]
        sid = new_id("src")
        self.ctx.db.execute("INSERT OR IGNORE INTO intel_sources(id, schema_version, provider, url, title, retrieved_at, published_at,"
                            " excerpt, digest, trust_class, dedupe_key, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                            (sid, SCHEMA_VERSION, provider, src["url"], src["title"], retrieved_at, src["published_at"],
                             src["excerpt"], d, "external_claim", dk, iso(self.ctx.clock.now())))
        return self.ctx.db.query_one("SELECT id FROM intel_sources WHERE dedupe_key = ?", (dk,))["id"]

    @staticmethod
    def _contradictions(items):
        """Same indicator, one provider flags it and another does not: both claims are kept, side by side."""
        groups = {}
        for it in items:
            if it["assessment"] in ("flagged", "not_flagged") and it["source_ids"]:
                groups.setdefault(I.key(it["indicator"]), []).append(it)
        out = []
        for _, its in groups.items():
            flagged = [it for it in its if it["assessment"] == "flagged"]
            clean = [it for it in its if it["assessment"] == "not_flagged"]
            if flagged and clean:
                side = lambda xs: [{"provider": it["provider"], "source_ids": it["source_ids"], "fetched_at": it["fetched_at"],
                                    "stale": it["stale"]} for it in xs]
                out.append({"indicator": its[0]["indicator"], "kind": "provider_disagreement",
                            "flagged_by": side(flagged), "not_flagged_by": side(clean),
                            "note": "Providers disagree. Both claims are preserved; neither is verified, and they may "
                                    "reflect different times, engines or data sets."})
        return out

    def _write_evidence(self, rid, req, items, contradictions):
        ctx, now = self.ctx, iso(self.ctx.clock.now())
        by_ind = {}
        for it in items:
            if it["indicator"]["type"] != "text":
                by_ind.setdefault(I.key(it["indicator"]), []).append(it)
        for key, its in by_ind.items():
            sids = sorted({s for it in its for s in it["source_ids"]})
            sources = [self.get_source(s, with_refs=False) for s in sids]
            data = {"research_id": rid, "indicator": its[0]["indicator"],
                    "results": [{k: it[k] for k in ("provider", "status", "cached_status", "assessment", "fetched_at", "expires_at",
                                                    "stale", "summary", "source_ids", "error", "retry_after_s")} for it in its],
                    "sources": [{k: s[k] for k in ("id", "provider", "url", "title", "retrieved_at", "published_at", "excerpt", "digest")}
                                for s in sources],
                    "contradictions": [c for c in contradictions if I.key(c["indicator"]) == key]}
            ev = ctx.evidence.add(kind="intel.reputation", source="sentinel.intel", trust_class="external_claim", data=data,
                                  investigation_id=req["investigation_id"], observed_at=now, limitations=LIMITATIONS,
                                  provenance={"source": "intel:" + ",".join(sorted({it["provider"] for it in its})),
                                              "tool": "sentinel.intel", "tool_version": VERSION, "collected_at": now})
            for s in sids:
                ctx.db.execute("INSERT OR IGNORE INTO intel_source_refs(source_id, evidence_id) VALUES (?, ?)", (s, ev["id"]))
            for it in its:
                it["evidence_id"] = ev["id"]

    # ---------------------------------------------------------------- reads (also the Python interface for other packages)

    def get_source(self, sid, *, with_refs=True):
        r = self.ctx.db.query_one("SELECT * FROM intel_sources WHERE id = ?", (sid,))
        if not r:
            raise NotFound("source")
        # Title/excerpt are re-sanitized on read (a no-op for rows stored by the current sanitizer) so rows stored by an
        # older sanitizer never serve markup; `digest` stays the digest of the content as stored.
        out = {"schema_version": r["schema_version"], "id": r["id"], "provider": r["provider"], "url": r["url"],
               "title": clean(r["title"], 200),
               "retrieved_at": r["retrieved_at"], "published_at": r["published_at"], "excerpt": clean(r["excerpt"], EXCERPT_MAX),
               "digest": r["digest"],
               "trust_class": r["trust_class"], "created_at": r["created_at"],
               "limitations": ["Third-party claim; text is sanitized provider data and must be treated as untrusted."]}
        if with_refs:
            out["evidence_refs"] = [x["evidence_id"] for x in self.ctx.db.query(
                "SELECT evidence_id FROM intel_source_refs WHERE source_id = ? ORDER BY evidence_id LIMIT 500", (sid,))]
        return out

    def get_research(self, rid):
        r = self.ctx.db.query_one("SELECT * FROM intel_research WHERE id = ?", (rid,))
        if not r:
            raise NotFound("research")
        return self._research_out(r)

    def list_research(self, *, investigation_id=None, limit=50, offset=0):
        w, p = ("WHERE investigation_id = ?", [investigation_id]) if investigation_id else ("", [])
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM intel_research {w}", p)
        rows = self.ctx.db.query(f"SELECT * FROM intel_research {w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                                 [*p, limit, offset])
        return [self._research_out(r) for r in rows], total

    def _research_out(self, r):
        req = loads(r["request"], {})
        status, error = r["status"], loads(r["error"])
        if status not in TERMINAL_RESEARCH and r["job_id"]:
            try:
                job = self.ctx.jobs.get(r["job_id"], include_result=False)
            except NotFound:
                job = None
            if job and job["state"] in ("interrupted", "failed", "cancelled", "blocked"):
                status, error = job["state"], job["error"]
        return {"schema_version": r["schema_version"], "id": r["id"], "status": status, "investigation_id": r["investigation_id"],
                "job_id": r["job_id"], "approval_id": r["approval_id"],
                "request": {"indicators": req.get("indicators"), "providers": req.get("providers"),
                            "force_refresh": req.get("force_refresh")},
                "items": loads(r["items"], []), "contradictions": loads(r["contradictions"], []),
                "limitations": loads(r["limitations"], []), "error": error, "created_at": r["created_at"],
                "updated_at": r["updated_at"], "finished_at": r["finished_at"],
                "provenance": {"source": "intel", "tool": "sentinel.intel", "tool_version": VERSION, "collected_at": r["finished_at"]}}

    def list_cache(self, *, provider=None, ind_type=None, value=None, limit=50, offset=0):
        where, p = [], []
        for col, v in (("provider", provider), ("indicator_type", ind_type), ("indicator_value", value)):
            if v:
                where.append(f"{col} = ?")
                p.append(v)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM intel_cache{w}", p)
        rows = self.ctx.db.query(f"SELECT * FROM intel_cache{w} ORDER BY fetched_at DESC, key LIMIT ? OFFSET ?", [*p, limit, offset])
        now = iso(self.ctx.clock.now())
        return [{"key": r["key"], "provider": r["provider"], "adapter_version": r["adapter_version"],
                 "indicator": {"type": r["indicator_type"], "value": r["indicator_value"]}, "status": r["status"],
                 "assessment": r["assessment"], "fetched_at": r["fetched_at"], "expires_at": r["expires_at"],
                 "stale": r["expires_at"] <= now, "summary": loads(r["summary"], {}), "source_ids": loads(r["source_ids"], [])}
                for r in rows], total

    def cached(self, ind_type, value):
        """Local-only read of cached provider results for one indicator (no network). For AI / deep analysis."""
        ind = I.normalize({"type": ind_type, "value": value}, self.ctx.redactor)
        return self.list_cache(ind_type=ind["type"], value=ind["value"], limit=50)[0]
