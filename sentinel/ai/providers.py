"""AI provider configuration and the OpenAI-compatible adapter.

Locality is derived from the endpoint, never declared by the user:
loopback host (``localhost``, 127.0.0.0/8, ::1) -> ``local`` (registered with ``ctx.outbound.allow_local_endpoint``,
requests use ``policy="configured_local"``); anything else -> ``cloud`` (HTTPS only, ``policy="public"``,
needs an ``ai.cloud_transfer`` approval for every evidence transfer). There is no fallback between providers.

API keys live only in ``ctx.credentials`` under ``ai.provider.<id>`` and are never returned, logged or stored
anywhere else. Requests never follow redirects.
"""
import ipaddress
import json
import re
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from sentinel.foundation.errors import ApiError, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.outbound import address_problem
from sentinel.foundation.util import SCHEMA_VERSION, dumps, iso, loads, new_id

from . import estimate as est
from .validation import clean_text

KIND = "openai_compatible"
MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}\Z")  # \Z, not $: $ also matches before a trailing newline
API_KEY_RE = re.compile(r"[\x21-\x7e]{1,1024}")  # same rule as schemas.PROVIDER.api_key (used with fullmatch)
DEFAULT_TIMEOUT_S = 60.0
DEFAULT_MAX_OUTPUT_TOKENS = 2048
MAX_CHAT_RESPONSE_BYTES = 1024 * 1024
MAX_MODELS_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_CONTENT_CHARS = 200_000
MAX_MODELS = 500
MAX_REASONING_CHARS = 20_000


def credential_name(provider_id):
    return f"ai.provider.{provider_id}"


def _bad(path, code, message):
    return ValidationFailed(message, [{"path": path, "code": code, "message": message}])


def derive_endpoint(endpoint, *, own_port=None):
    """Normalize a provider base URL and derive its locality. Returns ``(normalized, locality, host, port, scheme)``."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise _bad("$.endpoint", "required", "endpoint is required")
    u = urlsplit(endpoint.strip())
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise _bad("$.endpoint", "invalid_scheme", "endpoint must be an http(s) URL")
    if u.username is not None or u.password is not None:
        raise _bad("$.endpoint", "credentials_in_url", "credentials in the endpoint URL are not allowed; use api_key")
    if u.query or u.fragment:
        raise _bad("$.endpoint", "invalid_url", "endpoint must not contain a query string or fragment")
    try:
        host, port = (u.hostname or "").lower(), u.port
    except ValueError:
        raise _bad("$.endpoint", "invalid_url", "endpoint port is invalid") from None
    if not host:
        raise _bad("$.endpoint", "invalid_url", "endpoint has no host")
    port = port or (443 if scheme == "https" else 80)
    loopback = host == "localhost" or address_problem(host) == "loopback_address"
    if loopback:
        locality = "local"
        if own_port and port == int(own_port):
            raise _bad("$.endpoint", "own_port", "a provider endpoint cannot point at Sentinel itself")
    else:
        locality = "cloud"
        if scheme != "https":
            raise _bad("$.endpoint", "non_https", "non-loopback (cloud) endpoints must use HTTPS")
        try:
            ipaddress.ip_address(host)
            literal = True
        except ValueError:
            literal = False
        if literal and address_problem(host):
            raise _bad("$.endpoint", "non_public_address",
                       "only loopback (local) or public HTTPS (cloud) endpoints are supported; LAN/private addresses are refused")
    default_port = 443 if scheme == "https" else 80
    h = f"[{host}]" if ":" in host else host
    netloc = h if port == default_port else f"{h}:{port}"
    path = (u.path or "").rstrip("/")
    return f"{scheme}://{netloc}{path}", locality, host, port, scheme


@dataclass
class ChatResult:
    content: str
    finish_reason: Optional[str]
    input_tokens: Optional[int]
    output_tokens: Optional[int]
    http_status: int
    duration_ms: int
    # Reasoning (untrusted model output; never fed back into prompts, never used for validation or approvals).
    reasoning_text: Optional[str] = None  # sanitized, capped; None when the provider returned none
    reasoning_truncated: bool = False
    reasoning_tokens: Optional[int] = None
    reasoning_effort: Optional[str] = None  # the ``reasoning_effort`` value that was actually sent
    reasoning_rejected: bool = False  # the provider answered 400 naming the parameter; the call was repeated without it


class ProviderFailure(Exception):
    """A provider call failed. ``code`` is the analysis failure reason; ``job_error`` is the ApiError a job raises.
    ``detail`` is the lowercased start of the provider's error body, used only to recognise a rejected parameter; it is
    never stored or returned."""

    def __init__(self, code, message, job_error, http_status=None, detail=""):
        super().__init__(message)
        self.code, self.message, self.job_error, self.http_status, self.detail = code, message, job_error, http_status, detail


HTTP_REASONS = {401: "provider_auth_failed", 403: "provider_auth_failed", 404: "provider_model_not_found",
                429: "provider_rate_limited"}


class ProviderStore:
    def __init__(self, ctx):
        self.ctx = ctx
        self._registered = set()  # normalized local endpoints we registered with ctx.outbound

    # -- rows

    @staticmethod
    def _row(r):
        return {"id": r["id"], "name": r["name"], "kind": r["kind"], "endpoint": r["endpoint"], "locality": r["locality"],
                "default_model": r["default_model"], "models": loads(r["models"]), "models_fetched_at": r["models_fetched_at"],
                "timeout_s": float(r["timeout_s"]), "max_output_tokens": int(r["max_output_tokens"]),
                "input_per_mtok": r["input_per_mtok"], "output_per_mtok": r["output_per_mtok"],
                "json_mode": bool(r["json_mode"]), "enabled": bool(r["enabled"]), "revision": r["revision"],
                "created_at": r["created_at"], "updated_at": r["updated_at"]}

    def get(self, pid):
        r = self.ctx.db.query_one("SELECT * FROM ai_providers WHERE id = ?", (pid,))
        if not r:
            raise NotFound("AI provider")
        return self._row(r)

    def list(self):
        return [self._row(r) for r in self.ctx.db.query("SELECT * FROM ai_providers ORDER BY created_at, id")]

    def has_credential(self, pid):
        return self.ctx.credentials.has(credential_name(pid))

    def public(self, p):
        has_key = self.has_credential(p["id"])
        price_known = p["input_per_mtok"] is not None and p["output_per_mtok"] is not None
        lims = []
        if p["locality"] == "cloud":
            lims.append("Cloud provider: every evidence transfer is redacted and needs an ai.cloud_transfer approval; "
                        "requests also need network.outbound_enabled.")
            if not has_key:
                lims.append("No API key is stored; cloud requests will be refused.")
        if not price_known:
            lims.append("Pricing is unknown; cost estimates are null.")
        if p["models"] is None:
            lims.append("Models have not been discovered; run POST /providers/:id/models.")
        return {"schema_version": SCHEMA_VERSION, "id": p["id"], "name": p["name"], "kind": p["kind"], "locality": p["locality"],
                "endpoint": p["endpoint"], "endpoint_host": urlsplit(p["endpoint"]).hostname, "enabled": p["enabled"],
                "has_credential": has_key, "default_model": p["default_model"], "models": p["models"],
                "models_fetched_at": p["models_fetched_at"],
                "pricing": {"input_per_mtok": p["input_per_mtok"], "output_per_mtok": p["output_per_mtok"], "currency": "USD",
                            "price_known": price_known},
                "limits": {"timeout_s": p["timeout_s"], "max_output_tokens": p["max_output_tokens"]},
                "json_mode": p["json_mode"], "revision": p["revision"], "created_at": p["created_at"],
                "updated_at": p["updated_at"], "limitations": lims}

    # -- mutations

    def upsert(self, body, *, request_id=None):
        """Create (no ``id``) or update a provider. ``api_key`` goes to ctx.credentials only. Returns ``(provider, notes)``."""
        cur = self.get(body["id"]) if body.get("id") else None
        if cur is None:
            missing = [k for k in ("name", "endpoint") if not body.get(k)]
            if missing:
                raise ValidationFailed("name and endpoint are required to create a provider",
                                       [{"path": f"$.{k}", "code": "required", "message": "is required"} for k in missing])
        if body.get("api_key") is not None and not self.ctx.credentials.available:
            raise FeatureUnavailable("credentials", self.ctx.credentials.reason or "secure credential storage is unavailable")
        if body.get("api_key") is not None and body.get("clear_api_key"):
            raise _bad("$.clear_api_key", "conflict", "send either api_key or clear_api_key")
        endpoint_in = body.get("endpoint", cur["endpoint"] if cur else None)
        endpoint, locality, _, _, _ = derive_endpoint(endpoint_in, own_port=self.ctx.config.port)
        pricing = body.get("pricing") or {}
        merged = {
            "name": body.get("name", cur["name"] if cur else None),
            "endpoint": endpoint, "locality": locality,
            "default_model": body["default_model"] if "default_model" in body else (cur["default_model"] if cur else None),
            "timeout_s": float(body.get("timeout_s", cur["timeout_s"] if cur else DEFAULT_TIMEOUT_S)),
            "max_output_tokens": int(body.get("max_output_tokens", cur["max_output_tokens"] if cur else DEFAULT_MAX_OUTPUT_TOKENS)),
            "input_per_mtok": pricing["input_per_mtok"] if "input_per_mtok" in pricing else (cur["input_per_mtok"] if cur else None),
            "output_per_mtok": pricing["output_per_mtok"] if "output_per_mtok" in pricing else (cur["output_per_mtok"] if cur else None),
            "json_mode": bool(body.get("json_mode", cur["json_mode"] if cur else True)),
            "enabled": bool(body.get("enabled", cur["enabled"] if cur else True)),
        }
        notes = []
        endpoint_changed = cur is not None and _origin(cur["endpoint"]) != _origin(endpoint)
        now = iso(self.ctx.clock.now())
        pid = cur["id"] if cur else new_id("aip")
        with self.ctx.db.transaction() as conn:
            if cur is None:
                conn.execute("INSERT INTO ai_providers(id, name, kind, endpoint, locality, default_model, models, models_fetched_at,"
                             " timeout_s, max_output_tokens, input_per_mtok, output_per_mtok, json_mode, enabled, revision,"
                             " created_at, updated_at) VALUES (?,?,?,?,?,?,NULL,NULL,?,?,?,?,?,?,1,?,?)",
                             (pid, merged["name"], KIND, endpoint, locality, merged["default_model"], merged["timeout_s"],
                              merged["max_output_tokens"], merged["input_per_mtok"], merged["output_per_mtok"],
                              int(merged["json_mode"]), int(merged["enabled"]), now, now))
            else:
                reset_models = cur["endpoint"] != endpoint
                conn.execute("UPDATE ai_providers SET name=?, endpoint=?, locality=?, default_model=?, timeout_s=?, max_output_tokens=?,"
                             " input_per_mtok=?, output_per_mtok=?, json_mode=?, enabled=?, revision=revision+1, updated_at=?"
                             + (", models=NULL, models_fetched_at=NULL" if reset_models else "") + " WHERE id=?",
                             (merged["name"], endpoint, locality, merged["default_model"], merged["timeout_s"],
                              merged["max_output_tokens"], merged["input_per_mtok"], merged["output_per_mtok"],
                              int(merged["json_mode"]), int(merged["enabled"]), now, pid))
                if reset_models:
                    notes.append("Discovered models were cleared because the endpoint changed.")
        key_changed = False
        if body.get("api_key") is not None:
            self.ctx.credentials.set(credential_name(pid), body["api_key"], request_id=request_id)
            key_changed = True
        elif body.get("clear_api_key") or (endpoint_changed and self.has_credential(pid)):
            if self.ctx.credentials.delete(credential_name(pid), request_id=request_id):
                key_changed = True
                if not body.get("clear_api_key"):
                    notes.append("The stored API key was removed because the endpoint origin changed; send api_key again.")
        self.ctx.audit.record("settings", "ai.provider.create" if cur is None else "ai.provider.update", target=pid,
                              actor="user", request_id=request_id,
                              details={"name": merged["name"], "endpoint_host": urlsplit(endpoint).hostname, "locality": locality,
                                       "enabled": merged["enabled"], "credential_changed": key_changed})
        self.sync_local_endpoints()
        return self.get(pid), notes

    def delete(self, pid, *, request_id=None):
        self.get(pid)
        with self.ctx.db.transaction() as conn:
            conn.execute("DELETE FROM ai_providers WHERE id = ?", (pid,))
        self.ctx.credentials.delete(credential_name(pid), request_id=request_id)
        self.ctx.audit.record("settings", "ai.provider.delete", target=pid, actor="user", request_id=request_id)
        self.sync_local_endpoints()

    def set_models(self, pid, models):
        now = iso(self.ctx.clock.now())
        self.ctx.db.execute("UPDATE ai_providers SET models = ?, models_fetched_at = ?, updated_at = ? WHERE id = ?",
                            (dumps(models), now, now, pid))

    def sync_local_endpoints(self):
        """Keep ctx.outbound's configured-local allowlist equal to the enabled local providers' endpoints."""
        desired = {p["endpoint"] for p in self.list() if p["locality"] == "local" and p["enabled"]}
        keep = {_origin(u) for u in desired}
        for url in self._registered - desired:
            if _origin(url) not in keep:
                self.ctx.outbound.forget_local_endpoint(url)
        for url in desired:
            self.ctx.outbound.allow_local_endpoint(url)
        self._registered = desired


def _origin(url):
    u = urlsplit(url)
    scheme = u.scheme.lower()
    return scheme, (u.hostname or "").lower(), u.port or (443 if scheme == "https" else 80)


class OpenAICompatibleAdapter:
    """``POST {endpoint}/chat/completions`` and ``GET {endpoint}/models`` through ``ctx.outbound`` only."""

    def __init__(self, ctx):
        self.ctx = ctx

    def _policy(self, provider):
        return "configured_local" if provider["locality"] == "local" else "public"

    def _headers(self, provider):
        h = {"Accept": "application/json"}
        name = credential_name(provider["id"])
        key = self.ctx.credentials.get(name) if self.ctx.credentials.available and self.ctx.credentials.has(name) else None
        if provider["locality"] == "cloud" and not key:
            err = FeatureUnavailable("ai.cloud", "no API key is stored for this cloud provider")
            raise ProviderFailure("feature_unavailable", err.message, err)
        if key and not API_KEY_RE.fullmatch(key):  # stored before the header-safe key rule; never echo it in an error
            err = FeatureUnavailable("ai.cloud", "the stored API key contains characters that cannot be sent; store it again")
            raise ProviderFailure("feature_unavailable", err.message, err)
        if key:
            h["Authorization"] = f"Bearer {key}"
        return h

    def _send(self, provider, method, path, *, purpose, body=None, max_bytes, request_id=None):
        headers = self._headers(provider)
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        t0 = time.monotonic()
        try:
            resp = self.ctx.outbound.request(method, provider["endpoint"] + path, purpose=purpose, policy=self._policy(provider),
                                             headers=headers, body=data, timeout_s=provider["timeout_s"], max_bytes=max_bytes,
                                             max_redirects=0, actor="user", request_id=request_id)
        except ApiError as e:
            if e.code == "upstream_timeout":
                raise ProviderFailure("timeout", "the provider did not answer within the configured timeout", e) from None
            if e.code in ("feature_unavailable", "outbound_blocked"):
                raise ProviderFailure(e.code, e.message, e) from None
            if e.code == "payload_too_large":
                raise ProviderFailure("response_too_large", "the provider response exceeded the size limit", e) from None
            err = ApiError("upstream_error", "the provider could not be reached", details={"reason": "provider_unreachable"})
            raise ProviderFailure("provider_unreachable", err.message, err) from None
        ms = int((time.monotonic() - t0) * 1000)
        if not 200 <= resp.status < 300:
            code = HTTP_REASONS.get(resp.status, "provider_error")
            msg = f"the provider answered HTTP {resp.status}"
            raise ProviderFailure(code, msg, ApiError("upstream_error", msg, details={"reason": code, "http_status": resp.status}),
                                  resp.status, detail=resp.body[:2000].decode("utf-8", "replace").lower())
        return resp, ms

    def chat(self, provider, model, messages, *, max_tokens, purpose, reasoning="off", request_id=None):
        """One chat completion. ``reasoning`` != ``off`` adds ``reasoning_effort``; when the provider answers HTTP 400
        naming that parameter the call is repeated ONCE without it and the result has ``reasoning_rejected=True``."""
        body = {"model": model, "messages": messages, "temperature": 0, "max_tokens": int(max_tokens), "stream": False}
        if provider["json_mode"]:
            body["response_format"] = {"type": "json_object"}
        effort, rejected = est.REASONING_EFFORT[est.normalize_reasoning(reasoning)], False
        while True:
            if effort:
                body["reasoning_effort"] = effort
            try:
                resp, ms = self._send(provider, "POST", "/chat/completions", purpose=purpose, body=body,
                                      max_bytes=MAX_CHAT_RESPONSE_BYTES, request_id=request_id)
                break
            except ProviderFailure as pf:
                if not (effort and pf.http_status == 400 and "reasoning" in pf.detail):
                    raise
                body.pop("reasoning_effort", None)
                effort, rejected = None, True
        sent_effort = body.get("reasoning_effort")
        bad = ProviderFailure("bad_response", "the provider response is not an OpenAI-compatible chat completion",
                              ApiError("upstream_error", "the provider response is not an OpenAI-compatible chat completion",
                                       details={"reason": "bad_response"}), resp.status)
        try:
            obj = json.loads(resp.body.decode("utf-8"))
            choice = obj["choices"][0]
            content = choice["message"]["content"]
        except (ValueError, UnicodeDecodeError, KeyError, IndexError, TypeError):
            raise bad from None
        if isinstance(content, list):  # content parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
        if content is None:
            content = ""
        if not isinstance(content, str):
            raise bad
        usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {}
        finish = choice.get("finish_reason") if isinstance(choice.get("finish_reason"), str) else None
        message = choice["message"]
        text = next((message[k] for k in ("reasoning_content", "reasoning") if isinstance(message.get(k), str) and message[k].strip()), None)
        details = usage.get("completion_tokens_details") if isinstance(usage.get("completion_tokens_details"), dict) else {}
        return ChatResult(content[:MAX_CONTENT_CHARS], finish[:40] if finish else None, _count(usage.get("prompt_tokens")),
                          _count(usage.get("completion_tokens")), resp.status, ms,
                          reasoning_text=clean_text(text[:MAX_REASONING_CHARS]) or None if text else None,
                          reasoning_truncated=bool(text) and len(text) > MAX_REASONING_CHARS,
                          reasoning_tokens=_count(details.get("reasoning_tokens")), reasoning_effort=sent_effort,
                          reasoning_rejected=rejected)

    def list_models(self, provider, *, purpose, request_id=None):
        """Returns ``(models, skipped, http_status, duration_ms)``; ids are validated, never trusted blindly."""
        resp, ms = self._send(provider, "GET", "/models", purpose=purpose, max_bytes=MAX_MODELS_RESPONSE_BYTES,
                              request_id=request_id)
        try:
            obj = json.loads(resp.body.decode("utf-8"))
            data = obj["data"] if isinstance(obj, dict) else obj
            if not isinstance(data, list):
                raise TypeError()
        except (ValueError, UnicodeDecodeError, KeyError, TypeError):
            err = ApiError("upstream_error", "the provider's model list is not in OpenAI-compatible format",
                           details={"reason": "bad_response"})
            raise ProviderFailure("bad_response", err.message, err, resp.status) from None
        models, skipped = [], 0
        for item in data:
            mid = item.get("id") if isinstance(item, dict) else item
            if isinstance(mid, str) and MODEL_RE.match(mid) and mid not in models and len(models) < MAX_MODELS:
                models.append(mid)
            else:
                skipped += 1
        return sorted(models), skipped, resp.status, ms


def _count(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10 ** 9 else None
