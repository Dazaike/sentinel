"""Safe outbound HTTP (the only sanctioned way for v1 code to reach the network).

* Gated by the ``network.outbound_enabled`` setting (default off) - every request, every time.
* ``policy="public"``: HTTPS only; every resolved address must be globally routable (no loopback, private,
  link-local, multicast, reserved, unspecified, CGNAT, IPv4-mapped/6to4/Teredo-embedded private addresses).
  The connection goes to the validated IP (pinned, anti-rebinding) with TLS SNI + hostname verification.
* ``policy="configured_local"``: plain HTTP or HTTPS to a loopback address, only for an endpoint explicitly
  registered with ``allow_local_endpoint`` (user-configured local AI provider).
* Redirects are handled manually (never followed by a library), each hop fully re-validated, capped.
* Response size and total time are capped; environment proxies are never consulted (no urllib).
* Each hop is audited: purpose, method, host, port, path (no query string), bytes, status. Never headers/bodies.
* Tests inject ``resolver`` and ``transport`` so nothing touches the network.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlsplit

from .errors import ApiError, FeatureUnavailable, OutboundBlocked

SETTING = "network.outbound_enabled"
REDIRECTS = {301, 302, 303, 307, 308}
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT_S = 30.0
MAX_REDIRECTS = 3
CGNAT = ipaddress.ip_network("100.64.0.0/10")
SAFE_CROSS_HOST_HEADERS = {"accept", "accept-language", "user-agent"}


@dataclass
class PinnedRequest:
    """What a transport must send: connect to ``ip:port``, speak to ``host`` (Host header + TLS SNI/verification)."""
    method: str
    scheme: str
    host: str
    port: int
    ip: str
    target: str  # path + query
    headers: dict
    body: Optional[bytes]
    timeout_s: float
    max_bytes: int


@dataclass
class OutboundResponse:
    status: int
    headers: dict  # lower-cased names
    body: bytes
    url: str
    redirects: list = field(default_factory=list)


class ResponseTooLarge(Exception):
    pass


def system_resolver(host, port):
    """Default resolver (only ever called during a user-initiated outbound request)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class SocketTransport:
    """Real transport: http.client to the pinned IP. TLS uses the system trust store with hostname checking."""

    def __init__(self):
        self._ctx = ssl.create_default_context()

    def send(self, req: PinnedRequest):
        if req.scheme == "https":
            conn = _PinnedHTTPSConnection(req.host, req.port, req.ip, req.timeout_s, self._ctx)
        else:
            conn = _PinnedHTTPConnection(req.host, req.port, req.ip, req.timeout_s)
        try:
            conn.request(req.method, req.target, body=req.body, headers=req.headers)
            resp = conn.getresponse()
            body = resp.read(req.max_bytes + 1)
            if len(body) > req.max_bytes:
                raise ResponseTooLarge()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()


def _embedded_v4(a):
    if isinstance(a, ipaddress.IPv6Address):
        for v4 in (a.ipv4_mapped, a.sixtofour, a.teredo[1] if a.teredo else None):
            if v4 is not None:
                return v4
        if a in ipaddress.ip_network("64:ff9b::/96"):  # NAT64
            return ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
    return None


def address_problem(ip):
    """None if ``ip`` is a public unicast address, else a reason string."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return "invalid_address"
    v4 = _embedded_v4(a)
    if v4 is not None:
        p = address_problem(str(v4))
        if p:
            return p
    if a.is_loopback:
        return "loopback_address"
    if a.is_link_local:
        return "link_local_address"
    if a.is_multicast:
        return "multicast_address"
    if a.is_unspecified:
        return "unspecified_address"
    if a.is_private or (isinstance(a, ipaddress.IPv4Address) and a in CGNAT):
        return "private_address"
    if isinstance(a, ipaddress.IPv6Address) and a.is_site_local:  # fec0::/10 (deprecated, still routed internally)
        return "private_address"
    if a.is_reserved or not a.is_global:
        return "reserved_address"
    return None


_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$")
_HEADER_VALUE_BAD = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _bad_header(headers):
    """Name of the first header http.client would refuse (CR/LF/control characters), else None. Never the value."""
    for k, v in headers.items():
        if not isinstance(k, str) or not _HEADER_NAME.match(k):
            return "<invalid header name>"
        if isinstance(v, int) and not isinstance(v, bool):
            continue
        if not isinstance(v, (str, bytes)) or _HEADER_VALUE_BAD.search(v if isinstance(v, str) else v.decode("latin-1")):
            return k
    return None


def _origin(url):
    """``(scheme, host, port)`` with default ports; None when the URL cannot be parsed."""
    try:
        u = urlsplit(url)
        scheme = (u.scheme or "").lower()
        return scheme, (u.hostname or "").lower(), u.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None


class OutboundClient:
    def __init__(self, settings, audit, *, resolver=None, transport=None, clock=None, reserved_local_ports=()):
        self.settings, self.audit = settings, audit
        self.resolver = resolver or system_resolver
        self.transport = transport or SocketTransport()
        self._local = set()  # {(scheme, host, port)}
        self._reserved = {int(p) for p in reserved_local_ports if p}  # Sentinel's own port: never a provider endpoint

    def allow_local_endpoint(self, url):
        """Register a user-configured local endpoint (loopback only) for ``policy="configured_local"``."""
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("local endpoint must be an http(s) URL")
        host = u.hostname.lower()
        if host != "localhost":
            if address_problem(host) != "loopback_address":
                raise ValueError("configured local endpoints must be loopback addresses")
        port = u.port or (443 if u.scheme == "https" else 80)
        if port in self._reserved:
            raise ValueError("a local endpoint cannot point at Sentinel itself")
        self._local.add((u.scheme, host, port))

    def forget_local_endpoint(self, url):
        u = urlsplit(url)
        self._local.discard((u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)))

    def enabled(self):
        return bool(self.settings.get(SETTING))

    def feature(self):
        on = self.enabled()
        return {"available": True, "enabled": on,
                "reason": "outbound requests allowed on user-initiated actions" if on else f"disabled by setting {SETTING}"}

    def request(self, method, url, *, purpose, policy="public", headers=None, body=None, timeout_s=DEFAULT_TIMEOUT_S,
                max_bytes=DEFAULT_MAX_BYTES, max_redirects=MAX_REDIRECTS, actor="user", request_id=None):
        """Perform one request (following validated redirects). Raises feature_unavailable when a public request is made
        while outbound is off, outbound_blocked for policy violations, upstream_timeout / upstream_error /
        payload_too_large otherwise. ``configured_local`` (loopback, user-registered endpoint) never leaves the machine,
        so it is not gated by ``network.outbound_enabled``; it still can never redirect off-host."""
        if policy == "public" and not self.enabled():
            raise FeatureUnavailable("network.outbound", f"outbound network access is disabled ({SETTING} = false)")
        if policy not in ("public", "configured_local"):
            raise ValueError("policy must be 'public' or 'configured_local'")
        if not purpose or not isinstance(purpose, str):
            raise ValueError("purpose is required")
        method = method.upper()
        deadline = time.monotonic() + timeout_s
        headers = dict(headers or {})
        hops = []
        current = url
        for hop in range(max_redirects + 1):
            target = self._validate_url(current, policy)
            left = deadline - time.monotonic()
            if left <= 0:
                self._audit(purpose, method, target, None, 0, "timeout", actor, request_id)
                raise ApiError("upstream_timeout", "outbound request timed out")
            ip = self._resolve_and_check(target, policy, purpose, method, actor, request_id)
            bad = _bad_header(headers)
            if bad is not None:  # never hand CR/LF/control characters to http.client; never echo the value
                self._audit(purpose, method, target, None, 0, "blocked:invalid_header", actor, request_id)
                raise ApiError("upstream_error", "outbound request has an invalid header", details={"error": "invalid_header",
                                                                                                     "header": bad})
            req = PinnedRequest(method, target["scheme"], target["host"], target["port"], ip, target["target"],
                                {**headers, "Host": target["netloc"]}, body, left, max_bytes)
            try:
                status, rh, data = self.transport.send(req)
            except ResponseTooLarge:
                self._audit(purpose, method, target, None, len(body or b""), "too_large", actor, request_id)
                raise ApiError("payload_too_large", "upstream response exceeded the size limit", details={"max_bytes": max_bytes}) from None
            except (socket.timeout, TimeoutError):
                self._audit(purpose, method, target, None, len(body or b""), "timeout", actor, request_id)
                raise ApiError("upstream_timeout", "outbound request timed out") from None
            except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
                # ValueError: http.client refused the request (e.g. an invalid header); its message can quote header
                # values (credentials), so only the exception type is reported.
                self._audit(purpose, method, target, None, len(body or b""), f"error:{type(e).__name__}", actor, request_id)
                raise ApiError("upstream_error", "outbound request failed", details={"error": type(e).__name__}) from None
            if len(data) > max_bytes:
                self._audit(purpose, method, target, status, len(body or b""), "too_large", actor, request_id)
                raise ApiError("payload_too_large", "upstream response exceeded the size limit", details={"max_bytes": max_bytes})
            if time.monotonic() > deadline:
                self._audit(purpose, method, target, status, len(body or b""), "timeout", actor, request_id)
                raise ApiError("upstream_timeout", "outbound request timed out")
            self._audit(purpose, method, target, status, len(body or b""), "ok", actor, request_id, len(data))
            if status in REDIRECTS and rh.get("location"):
                nxt = urljoin(current, rh["location"])
                hops.append({"status": status, "host": target["host"]})
                if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
                    method, body = "GET", None
                if _origin(nxt) != (target["scheme"], target["host"], target["port"]):
                    # An approval binds one destination (scheme, host and port): a body (AI payload, form data) never
                    # follows to another origin, and only non-identifying headers survive (provider auth headers vary:
                    # Key, Auth-Key, x-apikey...).
                    if body is not None:
                        self._audit(purpose, method, target, status, 0, "blocked:cross_host_redirect_with_body", actor, request_id)
                        raise OutboundBlocked("cross_host_redirect_with_body", "a request body is never re-sent to another origin")
                    headers = {k: v for k, v in headers.items() if k.lower() in SAFE_CROSS_HOST_HEADERS}
                current = nxt
                continue
            return OutboundResponse(status, rh, data, current, hops)
        raise OutboundBlocked("redirect_limit", f"more than {max_redirects} redirects")

    def _validate_url(self, url, policy):
        if not isinstance(url, str) or len(url) > 4096:
            raise OutboundBlocked("invalid_url")
        u = urlsplit(url)
        scheme = (u.scheme or "").lower()
        if u.username is not None or u.password is not None:
            raise OutboundBlocked("credentials_in_url", "credentials in URLs are not allowed")
        try:
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            raise OutboundBlocked("invalid_url") from None
        if not host:
            raise OutboundBlocked("invalid_url")
        if policy == "public":
            if scheme != "https":
                raise OutboundBlocked("non_https", "public destinations must use HTTPS")
        elif scheme not in ("http", "https"):
            raise OutboundBlocked("invalid_scheme")
        port = port or (443 if scheme == "https" else 80)
        if policy == "configured_local" and (scheme, host, port) not in self._local:
            raise OutboundBlocked("local_endpoint_not_configured", "local endpoint is not a configured provider")
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
        netloc = host if port == (443 if scheme == "https" else 80) else f"{host}:{port}"
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]" if port == (443 if scheme == "https" else 80) else f"[{host}]:{port}"
        return {"scheme": scheme, "host": host, "port": port, "target": target, "path": u.path or "/", "netloc": netloc}

    def _resolve_and_check(self, t, policy, purpose, method, actor, request_id):
        host = t["host"]
        try:
            ipaddress.ip_address(host)
            addrs = [host]
        except ValueError:
            if policy == "configured_local" and host == "localhost":
                addrs = ["127.0.0.1"]
            else:
                try:
                    addrs = list(self.resolver(host, t["port"]))
                except OSError:
                    self._audit(purpose, method, t, None, 0, "blocked:resolution_failed", actor, request_id)
                    raise OutboundBlocked("resolution_failed", "destination could not be resolved") from None
        if not addrs:
            self._audit(purpose, method, t, None, 0, "blocked:resolution_failed", actor, request_id)
            raise OutboundBlocked("resolution_failed", "destination could not be resolved")
        for a in addrs:
            problem = address_problem(a)
            ok = problem is None if policy == "public" else problem == "loopback_address"
            if not ok:
                reason = problem or "not_loopback"
                self._audit(purpose, method, t, None, 0, f"blocked:{reason}", actor, request_id)
                raise OutboundBlocked(reason, "destination resolves to a disallowed address")
        return addrs[0]

    def _audit(self, purpose, method, t, status, sent, outcome, actor, request_id, received=0):
        self.audit.record("outbound", "outbound.request", outcome=outcome, actor=actor, request_id=request_id,
                          target=t["host"], details={"purpose": purpose, "method": method, "host": t["host"], "port": t["port"],
                                                     "path": t["path"][:200], "status": status, "bytes_sent": sent,
                                                     "bytes_received": received})
