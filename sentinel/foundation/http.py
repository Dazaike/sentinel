"""/api/v1 HTTP layer on top of ``BaseHTTPRequestHandler``: routing, security checks, bodies, envelopes, SSE.

Order of checks for every request: Host -> Origin / Sec-Fetch-Site -> token-in-URL -> auth (X-Token or
Authorization: Bearer, constant time) -> route -> body (Content-Type, Content-Length cap, JSON object, schema).
"""
import hmac
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

from .db import is_lock_error
from .errors import ApiError, NotFound, ValidationFailed
from .schema import check_schema, validate

log = logging.getLogger("sentinel.http")

PREFIX = "/api/v1"
MAX_BODY = 64 * 1024
MAX_LIMIT = 200
DEFAULT_LIMIT = 50
TOKEN_QUERY_KEYS = {"token", "access_token", "x-token", "x_token", "authorization", "bearer", "auth_token"}
PARAM_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")


@dataclass
class Request:
    method: str
    path: str  # path below the prefix, e.g. "/jobs/job_x"
    params: dict  # path params
    query: dict  # name -> [values]
    headers: Any
    body: Optional[dict]
    request_id: str
    route_name: str
    ctx: Any
    handler: Any = None

    def arg(self, name, default=None):
        v = self.query.get(name)
        return v[0] if v else default

    def wants_sse(self):
        return "text/event-stream" in (self.headers.get("Accept") or "")

    def stream_body(self, fp, chunk=1 << 20):
        """Raw routes only: copy the request body into ``fp`` (a binary file object) in chunks and return its length.
        Content-Type and Content-Length were validated before the handler ran."""
        n = getattr(self.handler, "_v1_raw_len", None)
        if n is None:
            raise ApiError("internal", "stream_body is only available on raw routes")
        left = n
        while left > 0:
            data = self.handler.rfile.read(min(left, chunk))
            if not data:
                raise ApiError("bad_request", "request body ended before Content-Length bytes were received")
            fp.write(data)
            left -= len(data)
        self.handler._v1_body_read = True
        return n


@dataclass
class Response:
    status: int = 200
    body: Any = None
    headers: dict = field(default_factory=dict)


class StreamClosed(Exception):
    pass


class SSEStream:
    """Writer for one Server-Sent Events response. ``expired`` turns True after the stream's max lifetime."""

    def __init__(self, handler, lifetime_s, heartbeat_s):
        self._h = handler
        self.heartbeat_s = heartbeat_s
        self._deadline = time.monotonic() + lifetime_s
        self._last = time.monotonic()

    @property
    def expired(self):
        return time.monotonic() >= self._deadline

    def _write(self, text):
        try:
            self._h.wfile.write(text.encode("utf-8"))
            self._h.wfile.flush()
        except (OSError, ValueError) as e:
            raise StreamClosed() from e
        self._last = time.monotonic()

    def send(self, data, *, event=None, id=None):
        lines = []
        if id is not None:
            lines.append(f"id: {id}")
        if event:
            lines.append(f"event: {event}")
        for line in json.dumps(data, separators=(",", ":")).splitlines() or [""]:
            lines.append(f"data: {line}")
        self._write("\n".join(lines) + "\n\n")

    def heartbeat_due(self):
        return time.monotonic() - self._last >= self.heartbeat_s

    def heartbeat(self):
        self._write(": keep-alive\n\n")

    def retry(self, ms):
        self._write(f"retry: {int(ms)}\n\n")


class SSEResponse:
    """Return from a route handler to stream; ``producer(stream: SSEStream)`` runs on the request thread."""

    def __init__(self, producer):
        self.producer = producer


@dataclass
class Route:
    method: str
    pattern: str
    segments: tuple
    handler: Callable
    name: str
    schema: Optional[dict]
    max_body: int
    owner: str
    raw: bool = False


class Router:
    def __init__(self):
        self._routes = []

    def add(self, method, path, handler, *, name, schema=None, max_body=MAX_BODY, owner="foundation", raw=False):
        """Register ``handler(req: Request) -> dict | Response | SSEResponse`` for ``path`` like ``/jobs/:id``."""
        method = method.upper()
        if method not in ("GET", "POST"):
            raise ValueError("only GET and POST routes are allowed")
        if not path.startswith("/") or path.startswith(PREFIX):
            raise ValueError("route paths are relative to /api/v1 and start with '/'")
        if schema is not None:
            check_schema(schema)
        segs = tuple(s for s in path.strip("/").split("/") if s)
        for r in self._routes:
            if r.method == method and _shape(r.segments) == _shape(segs):
                raise ValueError(f"route {method} {path} conflicts with {r.method} {r.pattern} ({r.owner})")
            if r.name == name:
                raise ValueError(f"route name {name!r} already used")
        if raw and method != "POST":
            raise ValueError("raw (binary) routes must be POST")
        self._routes.append(Route(method, path, segs, handler, name, schema, max_body, owner, raw))

    def get(self, path, handler, **kw):
        self.add("GET", path, handler, **kw)

    def post(self, path, handler, **kw):
        self.add("POST", path, handler, **kw)

    def remove_owner(self, owner):
        self._routes = [r for r in self._routes if r.owner != owner]

    def routes(self):
        return [{"method": r.method, "path": PREFIX + r.pattern, "name": r.name, "owner": r.owner} for r in self._routes]

    def match(self, method, path):
        """Most specific match wins (more literal segments), so ``/jobs/types`` beats ``/jobs/:id``."""
        segs = tuple(s for s in path.strip("/").split("/") if s)
        best, allowed = None, False
        for r in self._routes:
            params = _match(r.segments, segs)
            if params is None:
                continue
            if r.method != method:
                allowed = True
                continue
            score = sum(1 for s in r.segments if not s.startswith(":"))
            if best is None or score > best[0]:
                best = (score, r, params)
        if best:
            return best[1], best[2]
        if allowed:
            raise ApiError("method_not_allowed", "method not allowed for this resource")
        raise NotFound("route")


def _shape(segs):
    return tuple(":" if s.startswith(":") else s for s in segs)


def _match(pattern, segs):
    if len(pattern) != len(segs):
        return None
    params = {}
    for p, s in zip(pattern, segs):
        if p.startswith(":"):
            if not PARAM_RE.match(s):
                return None
            params[p[1:]] = s
        elif p != s:
            return None
    return params


def page_params(req, *, default=DEFAULT_LIMIT, max_limit=MAX_LIMIT):
    """``?limit=&offset=`` -> (limit, offset); limit 1..max_limit (default 50), offset >= 0."""
    def num(name, dflt, lo, hi):
        raw = req.arg(name)
        if raw is None:
            return dflt
        if not re.fullmatch(r"\d{1,9}", raw) or not lo <= int(raw) <= hi:
            raise ValidationFailed("invalid pagination", [{"path": f"$.query.{name}", "code": "range", "message": f"must be {lo}-{hi}"}])
        return int(raw)
    return num("limit", default, 1, max_limit), num("offset", 0, 0, 10 ** 9)


def paged(items, limit, offset, total):
    return {"items": items, "page": {"limit": limit, "offset": offset, "total": total}}


def accepted(job, estimate=None):
    """Standard 202 for long work."""
    return Response(202, {"job": job, "estimate": estimate})


class Api:
    def __init__(self, ctx, router, *, token, port, dev_origin=None, sse_max_streams=4, sse_max_lifetime_s=600, sse_heartbeat_s=15):
        if not token or len(token) < 16:
            raise ValueError("an API token of at least 16 characters is required")
        self.ctx, self.router = ctx, router
        self._token = token.encode("utf-8")
        self._token_str = token
        self.port = port
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        self.dev_origin = dev_origin.rstrip("/") if dev_origin else None
        if self.dev_origin:
            self.origins.add(self.dev_origin)
        self._sse = threading.BoundedSemaphore(sse_max_streams)
        self.sse_max_lifetime_s, self.sse_heartbeat_s = sse_max_lifetime_s, sse_heartbeat_s

    @staticmethod
    def owns(raw_path):
        p = urlsplit(raw_path).path
        return p == PREFIX or p.startswith(PREFIX + "/")

    def handle(self, handler):
        """Serve ``handler`` if its path is under /api/v1; returns False (untouched) otherwise. Never raises."""
        if not self.owns(handler.path):
            return False
        rid = "req_" + secrets.token_hex(8)
        try:
            self._dispatch(handler, rid)
        except ApiError as e:
            self._send_error(handler, e, rid)
        except Exception as e:  # noqa: BLE001
            if is_lock_error(e):  # write lock held past busy_timeout: retryable, nothing was changed
                log.warning("database busy (%s)", rid)
                err = ApiError("db_busy", "the database is busy; retry shortly", details={"retry_after_s": 1})
                self._send_json(handler, err.status, err.envelope(rid), rid, {"Retry-After": "1"})
            else:
                log.exception("unhandled /api/v1 error (%s)", rid)
                self._send_error(handler, ApiError("internal", "internal error"), rid)
        finally:
            try:
                self.ctx.db.close_thread()
            except Exception:  # noqa: BLE001
                pass
        return True

    # -- pipeline

    def _check_origin(self, h):
        host = (h.headers.get("Host") or "").strip().lower()
        if host not in self.hosts:
            raise ApiError("bad_host", "request Host is not this server")
        origin = h.headers.get("Origin")
        if origin is not None and origin.rstrip("/") not in self.origins:
            raise ApiError("forbidden_origin", "cross-origin requests are not allowed")
        sfs = (h.headers.get("Sec-Fetch-Site") or "").lower()
        if sfs == "cross-site" and not (self.dev_origin and origin and origin.rstrip("/") == self.dev_origin):
            raise ApiError("forbidden_origin", "cross-site requests are not allowed")

    def _token_in(self, raw):
        """The token anywhere in the URL, raw or percent/``+``-encoded (up to three decoding rounds)."""
        forms, cur = {raw}, raw
        for _ in range(3):
            nxt = unquote(cur)
            forms.update((nxt, unquote_plus(cur)))
            if nxt == cur:
                break
            cur = nxt
        return any(self._token_str in f for f in forms)

    def _check_auth(self, h, query, raw):
        if any(k.lower() in TOKEN_QUERY_KEYS for k in query) or self._token_in(raw):
            raise ApiError("token_in_url", "credentials must be sent in a header, never in the URL")
        supplied = h.headers.get("X-Token")
        if supplied is None:
            auth = h.headers.get("Authorization") or ""
            if auth[:7].lower() == "bearer ":
                supplied = auth[7:].strip()
        if not supplied or not hmac.compare_digest(supplied.encode("utf-8", "replace"), self._token):
            raise ApiError("unauthorized", "missing or invalid API token")

    @staticmethod
    def _check_raw(h, route):
        """Headers of a binary upload: octet-stream, Content-Length within the route cap, no chunking. The handler
        streams the body itself with ``Request.stream_body``."""
        if (h.headers.get("Transfer-Encoding") or "").strip():
            raise ApiError("length_required", "chunked request bodies are not accepted")
        ctype = (h.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/octet-stream":
            raise ApiError("unsupported_media_type", "Content-Type must be application/octet-stream")
        raw_len = h.headers.get("Content-Length")
        if raw_len is None:
            raise ApiError("length_required", "Content-Length is required")
        if not re.fullmatch(r"\d{1,12}", raw_len.strip()):
            raise ApiError("bad_request", "invalid Content-Length")
        n = int(raw_len)
        if n < 1:
            raise ApiError("bad_request", "empty upload")
        if n > route.max_body:
            raise ApiError("payload_too_large", f"upload exceeds {route.max_body} bytes", details={"max_bytes": route.max_body})
        h._v1_raw_len = n

    def _read_body(self, h, route):
        if (h.headers.get("Transfer-Encoding") or "").strip():
            raise ApiError("length_required", "chunked request bodies are not accepted")
        ctype = (h.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ApiError("unsupported_media_type", "Content-Type must be application/json")
        raw_len = h.headers.get("Content-Length")
        if raw_len is None:
            raise ApiError("length_required", "Content-Length is required")
        if not re.fullmatch(r"\d{1,12}", raw_len.strip()):
            raise ApiError("bad_request", "invalid Content-Length")
        n = int(raw_len)
        if n > route.max_body:
            raise ApiError("payload_too_large", f"request body exceeds {route.max_body} bytes", details={"max_bytes": route.max_body})
        data = h.rfile.read(n) if n else b""
        h._v1_body_read = True
        try:
            body = json.loads(data.decode("utf-8"), parse_constant=_reject_constant) if data else {}
        except (UnicodeDecodeError, ValueError, RecursionError):  # RecursionError: absurdly deep nesting
            raise ApiError("invalid_json", "request body is not valid JSON") from None
        if not isinstance(body, dict):
            raise ValidationFailed("request body must be a JSON object", [{"path": "$", "code": "type", "message": "expected object"}])
        if route.schema is not None:
            errors = validate(body, route.schema)
            if errors:
                raise ValidationFailed("request body failed validation", errors)
        return body

    def _dispatch(self, h, rid):
        method = h.command.upper()
        u = urlsplit(h.path)
        self._check_origin(h)
        query = parse_qs(u.query, keep_blank_values=True, max_num_fields=50) if u.query else {}
        self._check_auth(h, query, h.path)
        if method not in ("GET", "POST"):
            raise ApiError("method_not_allowed", "method not allowed")
        sub = u.path[len(PREFIX):] or "/"
        route, params = self.router.match(method, sub)
        if method != "POST":
            body = None
        elif route.raw:
            self._check_raw(h, route)
            body = None
        else:
            body = self._read_body(h, route)
        req = Request(method, sub, params, query, h.headers, body, rid, route.name, self.ctx, h)
        out = route.handler(req)
        if isinstance(out, SSEResponse):
            return self._stream(h, out, rid)
        if not isinstance(out, Response):
            out = Response(200, out)
        self._send_json(h, out.status, out.body, rid, out.headers)

    def _stream(self, h, resp, rid):
        if not self._sse.acquire(blocking=False):
            raise ApiError("rate_limited", "too many open event streams")
        try:
            h.close_connection = True
            h.send_response(200)
            for k, v in (("Content-Type", "text/event-stream; charset=utf-8"), ("Cache-Control", "no-store"),
                         ("X-Content-Type-Options", "nosniff"), ("X-Request-Id", rid), ("Connection", "close"),
                         ("X-Accel-Buffering", "no")):
                h.send_header(k, v)
            h.end_headers()
            stream = SSEStream(h, self.sse_max_lifetime_s, self.sse_heartbeat_s)
            try:
                resp.producer(stream)
            except StreamClosed:
                pass
            except Exception:  # noqa: BLE001 - headers are already sent; just end the stream
                log.exception("event stream failed (%s)", rid)
                try:
                    stream.send({"code": "internal", "message": "stream failed"}, event="error")
                except StreamClosed:
                    pass
        finally:
            self._sse.release()

    # -- output

    def _send_json(self, h, status, body, rid, headers=None):
        try:
            b = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            log.exception("unserializable /api/v1 response (%s)", rid)
            status, b = 500, json.dumps(ApiError("internal", "internal error").envelope(rid)).encode("utf-8")
        try:
            h.send_response(status)
            h.send_header("Content-Type", "application/json; charset=utf-8")
            h.send_header("Cache-Control", "no-store")
            h.send_header("X-Content-Type-Options", "nosniff")
            h.send_header("X-Request-Id", rid)
            for k, v in (headers or {}).items():
                h.send_header(k, v)
            if status >= 400 and h.command == "POST" and not getattr(h, "_v1_body_read", False):
                self._drain(h)
                h.close_connection = True
                h.send_header("Connection", "close")
            h.send_header("Content-Length", str(len(b)))
            h.end_headers()
            h.wfile.write(b)
        except (OSError, ValueError):
            pass

    def _send_error(self, h, err, rid):
        self._send_json(h, err.status, err.envelope(rid), rid)

    @staticmethod
    def _drain(h, limit=MAX_BODY, timeout_s=2.0):
        """Discard an unread request body (bounded size and time) before an early error reply. Closing a Windows socket
        with unread received data sends RST, which can abort the client before it reads the error response."""
        raw = (h.headers.get("Content-Length") or "").strip()
        if not re.fullmatch(r"\d{1,12}", raw) or not 0 < int(raw) <= limit:
            return
        h._v1_body_read = True
        try:
            h.connection.settimeout(timeout_s)
            left = int(raw)
            while left > 0:
                chunk = h.rfile.read(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
        except (OSError, ValueError):
            pass


def _reject_constant(c):
    raise ValueError(f"invalid JSON constant {c}")
