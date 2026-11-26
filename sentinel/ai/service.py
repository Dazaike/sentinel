"""AI service: planning (context -> prompt -> estimate), approvals binder, jobs (explain, chat, compare, model discovery,
connection test), cache, usage and storage of analyses.

Safety invariants enforced here:
* cloud transfers need a consumed ``ai.cloud_transfer`` approval whose binding (redacted payload digest, provider +
  model + endpoint, budget caps) matches what the job is about to send; the job re-derives the payload and refuses
  on any difference; each approval backs at most one job;
* the provider chosen by the user is the only provider called; a failure never falls back to another provider;
* budgets are checked before the first call and before the single retry;
* model output is validated before anything is stored as a result; proposals are stored, never applied;
* nothing here writes investigations, rule state or the legacy server; evidence is append-only.
"""
import statistics
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from sentinel.foundation.errors import ApiError, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.jobs import JobBlocked, JobType
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id, parse_iso

from . import estimate as est
from . import prompts, schemas
from .context import CONTEXT_VERSION, MODES, ContextBuilder
from .providers import MODEL_RE, OpenAICompatibleAdapter, ProviderFailure, ProviderStore
from .validation import OUTPUT_SCHEMA_VERSION, parse_model_json, validate_chat, validate_verdict

ACTION_CLOUD = "ai.cloud_transfer"
TOOL = "sentinel.ai/openai_compatible"
CHAT_OUTPUT_CAP = 800
CHAT_HISTORY_TURNS = 6
MAX_FIELDS_SENT = 400
MAX_PREVIEW_CHARS = 200_000
MODELS_STALE_S = 24 * 3600
INTERPRETATION_LIMITATION = ("Model interpretation: a second opinion only. Deterministic rule severity is unchanged and "
                             "remains authoritative.")


@dataclass
class Plan:
    operation: str
    investigation_id: str
    provider: dict
    model: str
    mode: str
    budget: dict
    built: object
    messages: list
    payload_digest: str
    input_tokens: int
    mode_cap: Optional[int]
    output_cap: Optional[int]
    budget_error: Optional[str]
    context_digest: str
    config_digest: str
    cache_key: Optional[str]
    redacted: bool
    fields_redacted: list
    fields_sent: list
    history_ids: list = field(default_factory=list)
    message: Optional[str] = None

    @property
    def locality(self):
        return self.provider["locality"]

    @property
    def destination(self):
        return f"{self.provider['id']}|{self.model}|{self.provider['endpoint']}"


def _leaf_paths(v, path, out):
    if len(out) >= MAX_FIELDS_SENT:
        return
    if isinstance(v, dict):
        for k, item in v.items():
            _leaf_paths(item, f"{path}.{k}", out)
    elif isinstance(v, list):
        for i, item in enumerate(v):
            _leaf_paths(item, f"{path}[{i}]", out)
    elif v is not None:
        out.append(path)


def budget_error(reason, **details):
    msg = {"price_unknown": "a cost cap was requested but this provider's price is unknown",
           "insufficient_budget": "the budget cannot cover the input plus the minimum output"}.get(reason, reason)
    return ApiError("budget_exceeded", msg, details={"reason": reason, **details})


class AIService:
    def __init__(self, ctx):
        self.ctx = ctx
        self.providers = ProviderStore(ctx)
        self.adapter = OpenAICompatibleAdapter(ctx)
        self.builder = ContextBuilder(ctx)

    # -- wiring

    def install(self):
        j = self.ctx.jobs
        j.register(JobType("ai.explain", run=self._job_explain, pool="light", timeout_s=300, description="AI explain"))
        j.register(JobType("ai.chat", run=self._job_chat, pool="light", timeout_s=300, description="AI investigation chat"))
        j.register(JobType("ai.compare", run=self._job_compare, pool="light", timeout_s=900, description="AI compare models"))
        j.register(JobType("ai.models", run=self._job_models, pool="light", timeout_s=120, description="AI model discovery"))
        j.register(JobType("ai.test", run=self._job_test, pool="light", timeout_s=120, description="AI provider connection test"))
        self.ctx.policy.register_binder(ACTION_CLOUD, self.bind_cloud, params_schema=schemas.APPROVAL_PARAMS, ttl_s=300)
        self.providers.sync_local_endpoints()

    def features(self):
        provs = [p for p in self.providers.list() if p["enabled"]]
        local = [p for p in provs if p["locality"] == "local"]
        cloud = [p for p in provs if p["locality"] == "cloud"]
        out_on = self.ctx.outbound.enabled()
        cred = self.ctx.credentials.available
        if not cred:
            cloud_reason = "secure credential storage (DPAPI) is unavailable, so cloud API keys cannot be stored"
        elif not cloud:
            cloud_reason = "no enabled cloud provider is configured"
        elif not out_on:
            cloud_reason = "network.outbound_enabled is false"
        else:
            cloud_reason = "cloud transfers require an ai.cloud_transfer approval each time"
        return {
            "ai.local": {"available": True, "enabled": bool(local),
                         "reason": f"{len(local)} enabled local provider(s)" if local else "no enabled local provider; add one with POST /providers"},
            "ai.cloud": {"available": cred, "enabled": cred and out_on and bool(cloud), "reason": cloud_reason},
            "ai.explain": {"available": True, "enabled": bool(provs), "reason": "evidence-only explain (never triggers research)"},
            "ai.chat": {"available": True, "enabled": bool(provs), "reason": "evidence-scoped investigation chat"},
            "ai.compare_models": {"available": True, "enabled": len(provs) >= 1, "reason": "independent analyses; disagreement shown, never averaged"},
            "ai.binary_transfer": {"available": False, "enabled": False,
                                   "reason": "Binaries and decompiled code are never sent to AI providers (ai.binary_transfer disabled; no transfer path exists)."},
            "ai.native_providers": {"available": False, "enabled": False, "reason": "only the OpenAI-compatible adapter is implemented"},
        }

    # -- lookup helpers

    def provider_for_use(self, provider_id, model=None):
        p = self.providers.get(provider_id)
        if not p["enabled"]:
            raise FeatureUnavailable("ai.provider", "this provider is disabled")
        model = model or p["default_model"]
        if not model:
            raise ValidationFailed("no model given and the provider has no default_model",
                                   [{"path": "$.model", "code": "required", "message": "is required"}])
        if not MODEL_RE.match(model):
            raise ValidationFailed("invalid model name", [{"path": "$.model", "code": "pattern", "message": "invalid model name"}])
        return p, model

    def check_reachable(self, provider):
        """Fail fast (before approvals are consumed) for cloud providers that cannot be used right now."""
        if provider["locality"] != "cloud":
            return
        if not self.ctx.outbound.enabled():
            raise FeatureUnavailable("network.outbound", "outbound network access is disabled (network.outbound_enabled = false)")
        if not (self.ctx.credentials.available and self.providers.has_credential(provider["id"])):
            raise FeatureUnavailable("ai.cloud", "no API key is stored for this cloud provider")

    # -- planning

    def plan(self, operation, investigation_id, provider, model, mode, budget, *, message=None, history_ids=None):
        built = self.builder.build(investigation_id, mode)
        redact = provider["locality"] == "cloud"
        block, fields_redacted = built.block, []
        if redact:
            block, fields_redacted = self.ctx.redactor.redact(block)
        if operation == "chat":
            history = self.load_history(investigation_id, history_ids or [])
            chat = {"history": history, "question": message}
            if redact:
                chat, extra = self.ctx.redactor.redact(chat, "$.chat")
                fields_redacted = fields_redacted + extra
            messages = prompts.chat_messages(block, chat["history"], chat["question"])
            mode_cap = CHAT_OUTPUT_CAP
        else:
            messages = prompts.explain_messages(block, mode)
            mode_cap = MODES[mode]["output_cap"]
        input_tokens = est.count_tokens(messages)
        cap, berr = est.output_cap(provider, mode_cap, input_tokens, budget)
        context_digest = digest({"evidence": [list(p) for p in built.evidence_pairs], "prompt_version": prompts.PROMPT_VERSION,
                                 "context_version": CONTEXT_VERSION, "output_schema_version": OUTPUT_SCHEMA_VERSION,
                                 "mode": mode, "redacted": redact})
        config_digest = digest({"kind": provider["kind"], "endpoint": provider["endpoint"], "json_mode": provider["json_mode"],
                                "temperature": 0, "max_output_tokens": provider["max_output_tokens"], "mode_cap": mode_cap})
        cache_key = None
        if operation == "explain":
            cache_key = digest({"context_digest": context_digest, "provider_id": provider["id"], "model": model,
                                "prompt_version": prompts.PROMPT_VERSION, "output_schema_version": OUTPUT_SCHEMA_VERSION,
                                "config_digest": config_digest, "operation": operation})
        sent = []
        _leaf_paths(block, "$", sent)
        return Plan(operation=operation, investigation_id=investigation_id, provider=provider, model=model, mode=mode,
                    budget=budget, built=built, messages=messages, payload_digest=digest({"messages": messages}),
                    input_tokens=input_tokens, mode_cap=mode_cap, output_cap=cap, budget_error=berr,
                    context_digest=context_digest, config_digest=config_digest, cache_key=cache_key, redacted=redact,
                    fields_redacted=fields_redacted, fields_sent=sent, history_ids=list(history_ids or []), message=message)

    def transfer_preview(self, plan):
        text = "\n\n".join(m["content"] for m in plan.messages if m["role"] != "system")
        return {"payload_digest": plan.payload_digest, "redacted": plan.redacted, "fields_sent": plan.fields_sent,
                "fields_sent_truncated": len(plan.fields_sent) >= MAX_FIELDS_SENT, "fields_redacted": plan.fields_redacted,
                "prompt_version": prompts.PROMPT_VERSION, "preview_text": text[:MAX_PREVIEW_CHARS],
                "preview_truncated": len(text) > MAX_PREVIEW_CHARS,
                "note": ("Exact redacted text that would be sent (system instructions are fixed and documented)."
                         if plan.redacted else "Local provider: data stays on this machine and is not redacted.")}

    def seconds_estimate(self, provider_id, model):
        rows = self.ctx.db.query("SELECT duration_ms FROM ai_calls WHERE provider_id = ? AND model = ? AND status = 'ok' AND "
                                 "purpose IN ('ai.explain','ai.chat','ai.compare') AND duration_ms IS NOT NULL "
                                 "ORDER BY created_at DESC LIMIT 20", (provider_id, model))
        if not rows:
            return None, "no timing history for this provider and model"
        return round(statistics.median(r["duration_ms"] for r in rows) / 1000.0, 1), f"median of the last {len(rows)} call(s)"

    def estimate(self, plan):
        p = plan.provider
        hit = self.cache_lookup(plan.cache_key) if plan.cache_key else None
        out_tokens = plan.output_cap if plan.output_cap is not None else (
            p["max_output_tokens"] if plan.mode_cap is None else min(p["max_output_tokens"], plan.mode_cap))
        one = est.cost(p, plan.input_tokens, out_tokens)
        retry_in = plan.input_tokens + est.count_tokens([{"content": prompts.REPAIR}]) - est.PER_REQUEST
        worst_tokens = plan.input_tokens + out_tokens + retry_in + out_tokens
        seconds, basis = self.seconds_estimate(p["id"], plan.model)
        requires = plan.locality == "cloud" and hit is None
        lims = list(plan.built.limitations)
        if not est.price_known(p):
            lims.append("Pricing is unknown for this provider; cost is null (unknown, not zero).")
        lims.append(f"Token counts are estimates ({est.HEURISTIC}); actual usage comes from the provider.")
        available, reason = True, None
        try:
            self.check_reachable(p)
        except ApiError as e:
            available, reason = False, e.message
        return {
            "operation": plan.operation, "mode": plan.mode, "provider_id": p["id"], "model": plan.model, "locality": plan.locality,
            "input_tokens": plan.input_tokens, "output_tokens": out_tokens, "max_attempts": est.MAX_ATTEMPTS,
            "worst_case_tokens": worst_tokens, "cost": one,
            "worst_case_cost": est.cost(p, plan.input_tokens + retry_in, 2 * out_tokens), "price_known": est.price_known(p),
            "currency": "USD", "seconds": seconds, "seconds_basis": basis, "token_heuristic": est.HEURISTIC,
            "budget": {**plan.budget, "ok": plan.budget_error is None, "reason": plan.budget_error},
            "requires_approval": requires, "approval_action": ACTION_CLOUD if requires else None,
            "approval_request": self.approval_request(plan) if requires else None,
            "cache": {"hit": hit is not None, "analysis_id": hit},
            "context_digest": plan.context_digest, "evidence_digest": plan.built.evidence_digest,
            "unavailable_fields": list(plan.built.unavailable), "available": available, "unavailable_reason": reason,
            "transfer_preview": self.transfer_preview(plan), "limitations": lims,
        }

    @staticmethod
    def canonical_params(operation, provider_id, model, mode, budget, message=None):
        params = {"operation": operation, "provider_id": provider_id, "model": model, "mode": mode, "budget": budget}
        if operation == "chat":
            params["message"] = message
        return params

    def approval_request(self, plan):
        return {"action": ACTION_CLOUD, "target": {"investigation_id": plan.investigation_id},
                "params": self.canonical_params(plan.operation, plan.provider["id"], plan.model, plan.mode, plan.budget, plan.message),
                "confirm": True}

    # -- approvals binder (ai.cloud_transfer): binds operation + every target + redacted payload digests +
    #    provider/model/endpoint + budget caps, so an approval confirmed for one operation cannot back another

    @staticmethod
    def _targets(plans):
        return [{"provider_id": p.provider["id"], "model": p.model} for p in plans]

    def _binding(self, operation, targets, plans, scope, budget):
        target_digest = digest({"operation": operation,
                                "targets": sorted([t["provider_id"], t["model"]] for t in targets),
                                "payloads": sorted([p.destination, p.payload_digest] for p in plans)})
        return Binding(target_digest=target_digest, scope=scope, destination=",".join(sorted(p.destination for p in plans)),
                       budget={**budget, "max_attempts": est.MAX_ATTEMPTS,
                               "output_caps": {p.destination: p.output_cap for p in plans}},
                       preview={"operation": operation,
                                "all_targets": sorted(targets, key=lambda t: (t["provider_id"], t["model"])),
                                "targets": [{"provider_id": p.provider["id"], "provider_name": p.provider["name"],
                                             "endpoint_host": urlsplit(p.provider["endpoint"]).hostname, "model": p.model,
                                             "input_tokens": p.input_tokens, "output_cap": p.output_cap,
                                             "cost_cap": est.cost(p.provider, p.input_tokens, p.output_cap),
                                             "price_known": est.price_known(p.provider)} for p in plans],
                                "transfer_preview": self.transfer_preview(plans[0])})

    def cloud_plans(self, target, params, *, history_ids=None):
        inv_id = (target or {}).get("investigation_id")
        if not isinstance(inv_id, str) or not inv_id.startswith("inv_"):
            raise ValidationFailed("target.investigation_id is required",
                                   [{"path": "$.target.investigation_id", "code": "required", "message": "is required"}])
        self.ctx.investigations.get(inv_id, with_snapshot=False)
        op, mode = params["operation"], params.get("mode") or "quick"
        budget = est.normalize_budget(params.get("budget"))
        if op == "compare":
            targets = params.get("targets") or []
        else:
            targets = [{"provider_id": params.get("provider_id"), "model": params.get("model")}]
        plans, resolved = [], []
        if op == "chat" and not params.get("message"):
            raise ValidationFailed("chat approvals need the exact message", [{"path": "$.params.message", "code": "required", "message": "is required"}])
        if history_ids is None and op == "chat":
            history_ids = self.current_history_ids(inv_id)
        for t in targets:
            if not t.get("provider_id"):
                raise ValidationFailed("provider_id is required", [{"path": "$.params.provider_id", "code": "required", "message": "is required"}])
            p, model = self.provider_for_use(t["provider_id"], t.get("model"))
            resolved.append({"provider_id": p["id"], "model": model})
            if p["locality"] != "cloud":
                continue
            plan = self.plan("chat" if op == "chat" else "explain", inv_id, p, model, mode, budget,
                             message=params.get("message"), history_ids=history_ids)
            if plan.budget_error:
                raise budget_error(plan.budget_error)
            plans.append(plan)
        if not plans:
            raise ApiError("conflict", "local providers need no approval; nothing would leave this machine")
        return inv_id, budget, op, resolved, plans

    def bind_cloud(self, ctx, target, params):
        inv_id, budget, op, targets, plans = self.cloud_plans(target, params)
        return self._binding(op, targets, plans, f"investigation:{inv_id}", budget)

    def consume_cloud_approval(self, approval_id, inv_id, params, *, request_id):
        if not approval_id:
            raise ApiError("approval_required", "cloud providers need an ai.cloud_transfer approval for this exact payload",
                           details={"action": ACTION_CLOUD, "approval_request": {"action": ACTION_CLOUD,
                                    "target": {"investigation_id": inv_id}, "params": params, "confirm": True}})
        self.ctx.approvals.consume(approval_id, action=ACTION_CLOUD, target={"investigation_id": inv_id}, params=params,
                                   request_id=request_id)

    def verify_cloud_approval(self, job, approval_id, inv_id, operation, targets, plans, budget):
        """Job-side check (no consumption): the consumed approval must bind exactly the operation, targets and payload
        about to be sent."""
        if not approval_id:
            raise JobBlocked("approval_required", "cloud transfer without an approval")
        try:
            a = self.ctx.approvals.get(approval_id)
        except NotFound:
            raise JobBlocked("approval_invalid", "approval not found") from None
        expected = self._binding(operation, targets, plans, f"investigation:{inv_id}", budget)
        b = a["binding"]
        if (a["action"] != ACTION_CLOUD or a["status"] != "consumed" or b.get("target_digest") != expected.target_digest
                or b.get("destination") != expected.destination or b.get("budget") != expected.budget
                or b.get("scope") != expected.scope):
            raise JobBlocked("approval_invalid", "the payload, destination or budget no longer matches the approval")
        try:
            with self.ctx.db.transaction() as conn:
                conn.execute("INSERT INTO ai_approval_uses(approval_id, job_id, created_at) VALUES (?,?,?)",
                             (approval_id, job.job_id, iso(self.ctx.clock.now())))
        except Exception:  # noqa: BLE001 - primary key violation: already used by another job
            raise JobBlocked("approval_invalid", "this approval already backed another AI job") from None

    # -- cache

    def cache_lookup(self, key):
        if not key:
            return None
        r = self.ctx.db.query_one("SELECT c.analysis_id FROM ai_cache c JOIN analyses a ON a.id = c.analysis_id "
                                  "WHERE c.cache_key = ? AND a.status = 'completed'", (key,))
        return r["analysis_id"] if r else None

    # -- chat storage

    def current_history_ids(self, inv_id):
        rows = self.ctx.db.query("SELECT id FROM ai_chat_messages WHERE investigation_id = ? AND role = 'user' AND status = 'answered' "
                                 "ORDER BY created_at DESC, id DESC LIMIT ?", (inv_id, CHAT_HISTORY_TURNS))
        return [r["id"] for r in reversed(rows)]

    def load_history(self, inv_id, ids):
        out = []
        for mid in ids:
            q = self.ctx.db.query_one("SELECT * FROM ai_chat_messages WHERE id = ? AND investigation_id = ? AND role = 'user'",
                                      (mid, inv_id))
            a = self.ctx.db.query_one("SELECT content FROM ai_chat_messages WHERE in_reply_to = ? AND role = 'assistant'", (mid,))
            if q and a:
                out.append({"question": q["content"], "answer": loads(a["content"])})
        return out

    def add_user_message(self, inv_id, message, provider_id, model):
        mid, now = new_id("aimsg"), iso(self.ctx.clock.now())
        self.ctx.db.execute("INSERT INTO ai_chat_messages(id, investigation_id, role, content, status, provider_id, model, created_at,"
                            " updated_at) VALUES (?,?,?,?,?,?,?,?,?)", (mid, inv_id, "user", message, "pending", provider_id, model, now, now))
        return mid

    def fail_message(self, mid, error, *, job_id=None):
        self.ctx.db.execute("UPDATE ai_chat_messages SET status = 'failed', error = ?, job_id = COALESCE(?, job_id), updated_at = ?"
                            " WHERE id = ? AND status = 'pending'", (dumps(error), job_id, iso(self.ctx.clock.now()), mid))

    def set_message_job(self, mid, job_id):
        self.ctx.db.execute("UPDATE ai_chat_messages SET job_id = ? WHERE id = ?", (job_id, mid))

    def chat_messages(self, inv_id, *, limit, offset):
        self.ctx.investigations.get(inv_id, with_snapshot=False)
        total = self.ctx.db.scalar("SELECT COUNT(*) FROM ai_chat_messages WHERE investigation_id = ?", (inv_id,))
        rows = self.ctx.db.query("SELECT * FROM ai_chat_messages WHERE investigation_id = ? ORDER BY created_at, id LIMIT ? OFFSET ?",
                                 (inv_id, limit, offset))
        items = []
        for r in rows:
            m = {"schema_version": SCHEMA_VERSION, "id": r["id"], "investigation_id": r["investigation_id"], "role": r["role"],
                 "status": r["status"], "job_id": r["job_id"], "analysis_id": r["analysis_id"], "provider_id": r["provider_id"],
                 "model": r["model"], "in_reply_to": r["in_reply_to"], "error": loads(r["error"]), "created_at": r["created_at"],
                 "updated_at": r["updated_at"]}
            if r["role"] == "user":
                m["content"] = r["content"]
            else:
                m["answer"] = loads(r["content"])
                m["limitations"] = [INTERPRETATION_LIMITATION]
            items.append(m)
        return items, total

    # -- analyses storage

    def _store(self, job, plan, kind, *, status, result, limitations, usage, attempts, failure=None, validation=None,
               cached_from=None, approval_id=None):
        p = plan.provider
        provenance = {"source": "sentinel.ai", "tool": TOOL, "tool_version": prompts.PROMPT_VERSION,
                      "collected_at": iso(self.ctx.clock.now()), "provider_id": p["id"], "model": plan.model,
                      "locality": p["locality"]}
        an = self.ctx.analyses.create(kind=kind, tool=TOOL, investigation_id=plan.investigation_id,
                                      evidence_digest=plan.built.evidence_digest, tool_version=prompts.PROMPT_VERSION,
                                      model=plan.model, config_digest=plan.config_digest, status=status, result=result,
                                      limitations=limitations, provenance=provenance, job_id=job.job_id if job else None)
        transfer = {"locality": p["locality"], "redacted": plan.redacted, "payload_digest": plan.payload_digest,
                    "fields_sent_count": len(plan.fields_sent), "fields_redacted": plan.fields_redacted[:200],
                    "approval_id": approval_id, "sent": cached_from is None and attempts > 0}
        self.ctx.db.execute(
            "INSERT INTO ai_analyses(analysis_id, kind, investigation_id, provider_id, provider_name, locality, model, mode,"
            " prompt_version, output_schema_version, context_digest, cache_key, cached, cache_source_id, input_tokens, output_tokens,"
            " cost, price_known, usage_estimated, attempts, failure, validation, transfer, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (an["id"], kind, plan.investigation_id, p["id"], p["name"], p["locality"], plan.model, plan.mode, prompts.PROMPT_VERSION,
             OUTPUT_SCHEMA_VERSION, plan.context_digest, plan.cache_key, int(cached_from is not None), cached_from,
             usage["input_tokens"], usage["output_tokens"], usage["cost"], int(usage["price_known"]), int(usage["estimated"]),
             attempts, dumps(failure) if failure else None, dumps(validation) if validation else None, dumps(transfer), an["created_at"]))
        if job:
            job.add_result_ref("analysis", an["id"])
        return an

    def _interpretation(self, an, plan, result):
        refs = sorted({r for k in ("claims", "contrary_evidence") for item in result.get(k, []) for r in item["evidence_refs"]})
        self.ctx.evidence.add(kind="ai.interpretation", source="sentinel.ai", trust_class="model_interpretation",
                              investigation_id=plan.investigation_id, observed_at=an["created_at"],
                              data={"analysis_id": an["id"], "status": an["status"], "verdict": result["verdict"],
                                    "confidence": result["confidence"], "summary": result["summary"],
                                    "provider_id": plan.provider["id"], "model": plan.model, "locality": plan.locality,
                                    "evidence_digest": plan.built.evidence_digest, "evidence_refs": refs},
                              limitations=[INTERPRETATION_LIMITATION],
                              provenance={"source": "sentinel.ai", "tool": TOOL, "tool_version": prompts.PROMPT_VERSION,
                                          "collected_at": an["created_at"], "analysis_id": an["id"]})

    def get_analysis(self, aid):
        an = self.ctx.analyses.get(aid)
        m = self.ctx.db.query_one("SELECT * FROM ai_analyses WHERE analysis_id = ?", (aid,))
        if not m:
            raise NotFound("AI analysis")
        return self._analysis_out(an, m)

    def list_analyses(self, *, investigation_id=None, kind=None, limit=50, offset=0):
        where, params = [], []
        if investigation_id:
            where.append("investigation_id = ?")
            params.append(investigation_id)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM ai_analyses{w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM ai_analyses{w} ORDER BY created_at DESC, analysis_id DESC LIMIT ? OFFSET ?",
                                 [*params, limit, offset])
        return [self._analysis_out(self.ctx.analyses.get(m["analysis_id"]), m) for m in rows], total

    @staticmethod
    def _analysis_out(an, m):
        return {"schema_version": OUTPUT_SCHEMA_VERSION, "id": an["id"], "investigation_id": an["investigation_id"],
                "kind": an["kind"], "status": an["status"], "evidence_digest": an["evidence_digest"],
                "context_digest": m["context_digest"], "provider_id": m["provider_id"], "provider_name": m["provider_name"],
                "locality": m["locality"], "model": an["model"], "mode": m["mode"], "prompt_version": m["prompt_version"],
                "config_digest": an["config_digest"], "cache_key": m["cache_key"], "cached": bool(m["cached"]),
                "cache_source_id": m["cache_source_id"],
                "usage": {"input_tokens": m["input_tokens"], "output_tokens": m["output_tokens"], "cost": m["cost"],
                          "price_known": bool(m["price_known"]), "currency": "USD", "estimated": bool(m["usage_estimated"]),
                          "attempts": m["attempts"]},
                "result": an["result"], "failure": loads(m["failure"]), "validation": loads(m["validation"]),
                "transfer": loads(m["transfer"]), "limitations": an["limitations"], "provenance": an["provenance"],
                "job_id": an["job_id"], "created_at": an["created_at"]}

    # -- usage

    def _record_call(self, provider, model, purpose, job, *, status, http_status=None, input_tokens=0, output_tokens=0,
                     estimated=False, duration_ms=None):
        c = est.cost(provider, input_tokens, output_tokens)
        known = c is not None or (input_tokens == 0 and output_tokens == 0)
        if c is None and known:
            c = 0.0
        cid = new_id("aicall")
        self.ctx.db.execute("INSERT INTO ai_calls(id, provider_id, locality, model, purpose, analysis_id, job_id, status, http_status,"
                            " input_tokens, output_tokens, cost, price_known, usage_estimated, duration_ms, created_at)"
                            " VALUES (?,?,?,?,?,NULL,?,?,?,?,?,?,?,?,?,?)",
                            (cid, provider["id"], provider["locality"], model, purpose, job.job_id if job else None, status,
                             http_status, input_tokens, output_tokens, c, int(known), int(estimated), duration_ms,
                             iso(self.ctx.clock.now())))
        return cid

    def usage(self, since=None):
        w, params = ("WHERE created_at >= ?", [since]) if since else ("", [])
        rows = self.ctx.db.query(
            "SELECT provider_id, locality, model, COUNT(*) AS calls, SUM(input_tokens) AS input_tokens,"
            " SUM(output_tokens) AS output_tokens, SUM(COALESCE(cost, 0)) AS cost,"
            " SUM(CASE WHEN price_known = 0 THEN 1 ELSE 0 END) AS unknown_price_calls,"
            " SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) AS failed_calls"
            f" FROM ai_calls {w} GROUP BY provider_id, locality, model ORDER BY provider_id, model", params)
        names = {p["id"]: p["name"] for p in self.providers.list()}
        items = [{**r, "provider_name": names.get(r["provider_id"]),
                  "cost": None if r["unknown_price_calls"] == r["calls"] else round(r["cost"] or 0.0, 6),
                  "cost_complete": r["unknown_price_calls"] == 0, "currency": "USD"} for r in rows]
        cached = self.ctx.db.scalar("SELECT COUNT(*) FROM ai_analyses WHERE cached = 1" + (" AND created_at >= ?" if since else ""),
                                    params)
        unknown = sum(i["unknown_price_calls"] for i in items)
        return {"schema_version": SCHEMA_VERSION, "since": since,
                "totals": {"calls": sum(i["calls"] for i in items), "input_tokens": sum(i["input_tokens"] or 0 for i in items),
                           "output_tokens": sum(i["output_tokens"] or 0 for i in items),
                           "cost": None if items and unknown == sum(i["calls"] for i in items) else
                           round(sum(i["cost"] or 0.0 for i in items), 6), "currency": "USD",
                           "cost_complete": unknown == 0, "unknown_price_calls": unknown,
                           "failed_calls": sum(i["failed_calls"] for i in items), "cache_hits": cached},
                "items": items,
                "limitations": ["Costs use the configured per-Mtok prices at call time; calls with unknown prices are counted "
                                "but contribute no cost (cost_complete=false).",
                                "Token counts come from the provider's usage report or, when absent, the local heuristic."]}

    # -- core execution

    def run_analysis(self, job, plan, kind, *, approval_id=None):
        """Call the plan's provider (only that provider), validate, store. Returns the stored analysis. On failure a
        ``failed`` analysis is stored and the typed error is raised (job ends failed/blocked)."""
        p, purpose = plan.provider, f"ai.{plan.operation}"
        validator = validate_chat if plan.operation == "chat" else validate_verdict
        if plan.budget_error:
            raise budget_error(plan.budget_error)
        messages, cap = list(plan.messages), plan.output_cap
        spent_in = spent_out = 0
        spent_cost, estimated, attempts = 0.0, False, 0
        limitations = list(plan.built.limitations)
        failure, job_error, parsed, finish = None, None, None, None
        while True:
            attempts += 1
            job.check()
            job.stage(f"calling {p['name']} ({plan.model})" + (" - retry" if attempts > 1 else ""))
            try:
                res = self.adapter.chat(p, plan.model, messages, max_tokens=cap, purpose=purpose)
            except ProviderFailure as pf:
                self._record_call(p, plan.model, purpose, job, status=pf.code, http_status=pf.http_status)
                failure, job_error = {"code": pf.code, "message": pf.message, "http_status": pf.http_status}, pf.job_error
                break
            used_in = res.input_tokens if res.input_tokens is not None else est.count_tokens(messages)
            used_out = res.output_tokens if res.output_tokens is not None else est.count_tokens(
                [{"content": res.content}]) - est.PER_REQUEST - est.PER_MESSAGE
            estimated = estimated or res.input_tokens is None or res.output_tokens is None
            spent_in, spent_out = spent_in + used_in, spent_out + used_out
            c = est.cost(p, used_in, used_out)
            spent_cost = None if c is None or spent_cost is None else spent_cost + c
            parsed, reason = parse_model_json(res.content)
            self._record_call(p, plan.model, purpose, job, status="ok" if parsed is not None else "invalid_json",
                              http_status=res.http_status, input_tokens=used_in, output_tokens=used_out,
                              estimated=res.input_tokens is None or res.output_tokens is None, duration_ms=res.duration_ms)
            if parsed is not None:
                finish = res.finish_reason
                break
            code = "truncated_output" if res.finish_reason == "length" else "invalid_json"
            if attempts < est.MAX_ATTEMPTS:
                retry = plan.messages + [{"role": "user", "content": prompts.REPAIR}]
                rcap, berr = est.output_cap(p, plan.mode_cap, est.count_tokens(retry), plan.budget,
                                            spent_tokens=spent_in + spent_out, spent_cost=spent_cost or 0.0)
                if rcap:
                    limitations.append("The first reply was not valid JSON; one bounded retry was made.")
                    messages, cap = retry, rcap
                    continue
                limitations.append(f"The reply was not valid JSON and the retry was skipped ({berr}).")
            failure = {"code": code, "message": "the model did not return a valid JSON object"
                       + (" (the reply was cut off at the token limit)" if code == "truncated_output" else "")}
            job_error = ApiError("invalid_model_output", failure["message"], status=502)
            break
        usage = {"input_tokens": spent_in, "output_tokens": spent_out, "cost": spent_cost if est.price_known(p) else None,
                 "price_known": est.price_known(p), "estimated": estimated}
        if not est.price_known(p):
            limitations.append("Provider price is unknown; cost is null.")
        if failure is None:
            outcome = validator(parsed, plan.built.evidence_ids, plan.built.sha256s)
            if outcome.failure:
                failure = outcome.failure
                job_error = ApiError("invalid_model_output", failure["message"], status=502, details={"reason": failure["code"]})
            validation = outcome.report
        else:
            validation = None
        if failure is not None:
            limitations.append(f"Analysis failed: {failure['code']}.")
            an = self._store(job, plan, kind, status="failed", result=None, limitations=limitations, usage=usage,
                             attempts=attempts, failure=failure, validation=validation, approval_id=approval_id)
            self._link_calls(job, an["id"])
            details = dict(job_error.details or {})
            details.update({"analysis_id": an["id"], "reason": failure["code"]})
            raise ApiError(job_error.code, job_error.message, status=job_error.status, details=details)
        status = outcome.status
        if finish == "length":
            status = "partial"
            limitations.append("The provider reported that the reply was cut off at the token limit.")
        if status == "partial":
            limitations.append("Partial result: parts of the model output were rejected or cut off (see validation).")
        if usage["cost"] is not None and plan.budget.get("max_cost") is not None and usage["cost"] > plan.budget["max_cost"]:
            limitations.append("Actual cost exceeded the budget because the provider counted more input tokens than estimated.")
        an = self._store(job, plan, kind, status=status, result=outcome.result, limitations=limitations, usage=usage,
                         attempts=attempts, validation=validation, approval_id=approval_id)
        self._link_calls(job, an["id"])
        if status == "completed" and plan.cache_key:
            self.ctx.db.execute("INSERT OR REPLACE INTO ai_cache(cache_key, analysis_id, created_at) VALUES (?,?,?)",
                                (plan.cache_key, an["id"], an["created_at"]))
        if plan.operation == "explain":
            self._interpretation(an, plan, outcome.result)
        return an

    def _link_calls(self, job, analysis_id):
        if job:
            self.ctx.db.execute("UPDATE ai_calls SET analysis_id = ? WHERE job_id = ? AND analysis_id IS NULL", (analysis_id, job.job_id))

    def serve_cached(self, job, plan, kind, source_id):
        src = self.ctx.analyses.get(source_id)
        lims = [x for x in src["limitations"]] + [f"Served from cache (analysis {source_id}): identical evidence context, "
                                                  "provider, model, prompt and schema version; nothing was sent."]
        return self._store(job, plan, kind, status=src["status"], result=src["result"], limitations=lims,
                           usage={"input_tokens": 0, "output_tokens": 0, "cost": 0.0, "price_known": True, "estimated": False},
                           attempts=0, validation=loads(self.ctx.db.scalar("SELECT validation FROM ai_analyses WHERE analysis_id = ?",
                                                                           (source_id,))), cached_from=source_id)

    # -- jobs

    def _job_plan(self, params, operation, provider_id, model):
        p, model = self.provider_for_use(provider_id, model)
        budget = est.normalize_budget(params.get("budget"))
        return self.plan(operation, params["investigation_id"], p, model, params.get("mode") or "quick", budget,
                         message=params.get("message"), history_ids=params.get("history_ids"))

    def _job_explain(self, job):
        params = job.params
        job.stage("building context")
        plan = self._job_plan(params, "explain", params["provider_id"], params.get("model"))
        hit = self.cache_lookup(plan.cache_key)
        if hit:
            an = self.serve_cached(job, plan, "ai.explain", hit)
            return {"analysis_id": an["id"], "cached": True}
        if plan.locality == "cloud":
            self.check_reachable(plan.provider)
            self.verify_cloud_approval(job, params.get("approval_id"), plan.investigation_id, "explain", self._targets([plan]),
                                       [plan], plan.budget)
        an = self.run_analysis(job, plan, "ai.explain", approval_id=params.get("approval_id"))
        if an["status"] == "partial":
            job.mark_partial("analysis result is partial")
        return {"analysis_id": an["id"], "cached": False, "status": an["status"]}

    def _job_chat(self, job):
        params = job.params
        mid = params["message_id"]
        try:
            job.stage("building context")
            plan = self._job_plan(params, "chat", params["provider_id"], params.get("model"))
            if plan.locality == "cloud":
                self.check_reachable(plan.provider)
                self.verify_cloud_approval(job, params.get("approval_id"), plan.investigation_id, "chat", self._targets([plan]),
                                           [plan], plan.budget)
            an = self.run_analysis(job, plan, "ai.chat", approval_id=params.get("approval_id"))
        except Exception as e:  # noqa: BLE001 - record the failure on the message, then let the job manager classify it
            code = getattr(e, "code", None) or {"JobCancelled": "cancelled", "JobTimeout": "timeout"}.get(type(e).__name__, "internal")
            self.fail_message(mid, {"code": code, "message": getattr(e, "message", None) or "the chat request did not complete"},
                              job_id=job.job_id)
            raise
        now = iso(self.ctx.clock.now())
        aid = new_id("aimsg")
        with self.ctx.db.transaction() as conn:
            conn.execute("INSERT INTO ai_chat_messages(id, investigation_id, role, content, status, in_reply_to, job_id, analysis_id,"
                         " provider_id, model, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (aid, plan.investigation_id, "assistant", dumps(an["result"]), "answered", mid, job.job_id, an["id"],
                          plan.provider["id"], plan.model, now, now))
            conn.execute("UPDATE ai_chat_messages SET status = 'answered', job_id = ?, analysis_id = ?, updated_at = ? WHERE id = ?",
                         (job.job_id, an["id"], now, mid))
        return {"analysis_id": an["id"], "message_id": aid}

    def _job_compare(self, job):
        params = job.params
        inv_id = params["investigation_id"]
        budget = est.normalize_budget(params.get("budget"))
        job.stage("building context")
        plans = []
        for t in params["targets"]:
            p, model = self.provider_for_use(t["provider_id"], t.get("model"))
            plans.append(self.plan("explain", inv_id, p, model, params.get("mode") or "quick", budget))
        cloud = [pl for pl in plans if pl.locality == "cloud"]
        if cloud:
            for pl in cloud:
                self.check_reachable(pl.provider)
            self.verify_cloud_approval(job, params.get("approval_id"), inv_id, "compare", self._targets(plans), cloud, budget)
        results, failed = [], []
        for i, pl in enumerate(plans):
            job.progress(i / len(plans))
            try:
                hit = self.cache_lookup(pl.cache_key)
                an = self.serve_cached(job, pl, "ai.explain", hit) if hit else self.run_analysis(
                    job, pl, "ai.explain", approval_id=params.get("approval_id") if pl.locality == "cloud" else None)
                results.append((pl, an))
            except ApiError as e:
                if e.code in ("feature_unavailable", "approval_invalid", "approval_required", "outbound_blocked"):
                    raise
                failed.append({"provider_id": pl.provider["id"], "model": pl.model, "code": e.code,
                               "reason": (e.details or {}).get("reason"), "analysis_id": (e.details or {}).get("analysis_id")})
        job.progress(1.0)
        usable = [(pl, an) for pl, an in results if an["result"]]
        disagreements = []
        for fld in ("verdict", "confidence"):
            values = [{"analysis_id": an["id"], "provider_id": pl.provider["id"], "model": pl.model, "value": an["result"][fld]}
                      for pl, an in usable]
            if len({v["value"] for v in values}) > 1:
                disagreements.append({"field": fld, "values": values})
        rec_kinds = [{"analysis_id": an["id"], "provider_id": pl.provider["id"], "model": pl.model,
                      "value": sorted({r["kind"] for r in an["result"]["recommendations"]})} for pl, an in usable]
        if len({tuple(v["value"]) for v in rec_kinds}) > 1:
            disagreements.append({"field": "recommendation_kinds", "values": rec_kinds})
        agreement = len(usable) >= 2 and len({an["result"]["verdict"] for _, an in usable}) == 1
        summary = {"analyses": [an["id"] for _, an in results], "agreement": agreement, "disagreements": disagreements,
                   "failed": failed, "targets": [{"provider_id": pl.provider["id"], "model": pl.model, "locality": pl.locality}
                                                 for pl in plans],
                   "note": "Each model analysed the same evidence independently; results are shown side by side and never averaged."}
        lims = ["agreement is true only when at least two analyses succeeded and all verdicts are identical."]
        if failed:
            lims.append(f"{len(failed)} of {len(plans)} model(s) failed; see failed.")
        an = self.ctx.analyses.create(kind="ai.compare", tool=TOOL, investigation_id=inv_id,
                                      evidence_digest=plans[0].built.evidence_digest, tool_version=prompts.PROMPT_VERSION,
                                      model=",".join(f"{pl.provider['id']}:{pl.model}" for pl in plans),
                                      config_digest=digest([pl.config_digest for pl in plans]),
                                      status="partial" if failed else "completed", result=summary, limitations=lims,
                                      provenance={"source": "sentinel.ai", "tool": TOOL, "tool_version": prompts.PROMPT_VERSION,
                                                  "collected_at": iso(self.ctx.clock.now())}, job_id=job.job_id)
        children = [self.get_analysis(x) for x in summary["analyses"]]
        known = all(c["usage"]["price_known"] for c in children)
        self.ctx.db.execute(
            "INSERT INTO ai_analyses(analysis_id, kind, investigation_id, provider_id, provider_name, locality, model, mode,"
            " prompt_version, output_schema_version, context_digest, cache_key, cached, cache_source_id, input_tokens, output_tokens,"
            " cost, price_known, usage_estimated, attempts, failure, validation, transfer, created_at)"
            " VALUES (?,?,?,NULL,NULL,?,?,?,?,?,?,NULL,0,NULL,?,?,?,?,?,0,NULL,NULL,NULL,?)",
            (an["id"], "ai.compare", inv_id, "mixed" if cloud and len(cloud) < len(plans) else plans[0].locality, an["model"],
             params.get("mode") or "quick", prompts.PROMPT_VERSION, OUTPUT_SCHEMA_VERSION, plans[0].context_digest,
             sum(c["usage"]["input_tokens"] for c in children), sum(c["usage"]["output_tokens"] for c in children),
             round(sum(c["usage"]["cost"] or 0.0 for c in children), 6) if known else None, int(known),
             int(any(c["usage"]["estimated"] for c in children)), an["created_at"]))
        job.add_result_ref("analysis", an["id"])
        if failed:
            job.mark_partial(f"{len(failed)} model(s) failed")
        return {"comparison_id": an["id"], **summary}

    def stored_models(self, provider_id):
        """Last discovered model list from storage only (never contacts the provider)."""
        p = self.providers.get(provider_id)
        at = p["models_fetched_at"]
        stale = at is None or (self.ctx.clock.now() - parse_iso(at)).total_seconds() > MODELS_STALE_S
        return {"provider_id": p["id"], "items": p["models"] or [], "discovered_at": at, "stale": stale}

    def _job_models(self, job):
        p = self.providers.get(job.params["provider_id"])
        job.stage("listing models")
        try:
            models, skipped, status, ms = self.adapter.list_models(p, purpose="ai.models")
        except ProviderFailure as pf:
            self._record_call(p, None, "ai.models", job, status=pf.code, http_status=pf.http_status)
            raise pf.job_error from None
        self._record_call(p, None, "ai.models", job, status="ok", http_status=status, duration_ms=ms)
        job.check()  # cancelled while the request was in flight: keep the stored list unchanged
        self.providers.set_models(p["id"], models)
        return {"provider_id": p["id"], "models": models, "skipped_invalid": skipped,
                "default_model_listed": (p["default_model"] in models) if p["default_model"] else None}

    def _job_test(self, job):
        p = self.providers.get(job.params["provider_id"])
        job.stage("testing connection")
        try:
            models, _, status, ms = self.adapter.list_models(p, purpose="ai.test")
        except ProviderFailure as pf:
            self._record_call(p, None, "ai.test", job, status=pf.code, http_status=pf.http_status)
            if pf.code in ("feature_unavailable", "outbound_blocked"):
                raise pf.job_error from None
            return {"provider_id": p["id"], "ok": False, "reason": pf.code, "message": pf.message, "http_status": pf.http_status,
                    "latency_ms": None, "models_listed": None, "default_model_listed": None,
                    "limitations": ["The test calls GET {endpoint}/models only; it does not run a completion."]}
        self._record_call(p, None, "ai.test", job, status="ok", http_status=status, duration_ms=ms)
        return {"provider_id": p["id"], "ok": True, "reason": None, "message": "provider reachable", "http_status": status,
                "latency_ms": ms, "models_listed": len(models),
                "default_model_listed": (p["default_model"] in models) if p["default_model"] else None,
                "limitations": ["The test calls GET {endpoint}/models only; it does not run a completion."]}

    @staticmethod
    def job_timeout(provider, attempts=est.MAX_ATTEMPTS):
        return provider["timeout_s"] * attempts + 30
