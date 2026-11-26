"""Strict indicator validation and normalization.

Only normalized values ever reach a provider request, and only in fixed request fields/paths. Every check here is
conservative: anything ambiguous is rejected rather than guessed. Non-public IPs and special-use names are rejected
because looking them up would leak internal topology and could never produce meaningful public reputation.
"""
import ipaddress
import re
from urllib.parse import unquote_plus, urlsplit

from sentinel.foundation.outbound import address_problem

TYPES = ("sha256", "domain", "ip", "url", "text")
URL_MODES = ("host", "full_url")
MAX_URL = 2048
MAX_TEXT = 200

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}\Z")
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f-\x9f\\\"<>^`{|}\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
_TEXT_BAD = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
_PATHLIKE = re.compile(r"(?i)\b[a-z]:[\\/]|\\\\|%[a-z_]+%|[\\/]users[\\/]")
# Special-use / private-namespace TLDs: never publicly resolvable, so a lookup could only leak internal names.
SPECIAL_TLDS = frozenset({"localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp", "private",
                          "arpa", "test", "invalid", "example", "onion", "alt"})
# full_url mode (QA-04): a query parameter is sent only if its name is on this allow-list and its value is short and plain;
# any other parameter is dropped. A name that looks secret-bearing rejects the whole URL (``sensitive_url``).
# ``;name=value`` path parameters (``;jsessionid=``) are always dropped (QA-47).
SAFE_QUERY_NAMES = frozenset({"id", "file", "filename", "name", "page", "type", "format", "ext", "v", "ver", "version",
                              "lang", "dl", "download"})
_SAFE_QUERY_VALUE = re.compile(r"[A-Za-z0-9._-]{1,40}")
# Secret-looking names are matched per name token (split on punctuation, camelCase and digits; QA-48), so ``keyword``,
# ``design`` or ``assessment`` pass while ``auth``, ``access_token``, ``X-Amz-Signature`` and ``sessionToken`` do not.
_NAME_TOKEN = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_SECRET_NAME_TOKENS = frozenset({
    "auth", "authn", "authz", "authorization", "authentication", "authkey", "authcode", "token", "tokens", "secret",
    "secrets", "pass", "passwd", "password", "passphrase", "pwd", "pw", "key", "keys", "sig", "sign", "signature",
    "session", "sess", "sessid", "sid", "code", "cred", "creds", "credential", "credentials", "jwt", "bearer", "cookie",
    "otp", "nonce", "ticket", "hmac", "saml", "oauth", "sso", "csrf", "xsrf", "access", "login", "user", "username",
    "userid", "mail", "email", "phone", "account", "private"})
# Unambiguous secret roots also inside a single token (``PHPSESSID``, ``jsessionid``, ``apikey``, ``accesstoken``).
_SECRET_NAME_PART = re.compile(r"token|secret|passw|pwd|sessid|sessionid|apikey|accesskey|privatekey|signature|credential|"
                               r"jwt|bearer|cookie|csrf|xsrf|oauth|saml")


class IndicatorError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


def normalize_sha256(value):
    v = value.strip()
    if not _HEX64.match(v):
        raise IndicatorError("invalid_sha256", "expected 64 hexadecimal characters")
    return v.lower()


def normalize_domain(value):
    v = value.strip()
    if not v or len(v) > 254 or _BAD_CHARS.search(v):
        raise IndicatorError("invalid_domain", "domain is empty, too long or contains forbidden characters")
    if v.endswith("."):
        v = v[:-1]
    try:
        a = v.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise IndicatorError("invalid_domain", "domain is not a valid (IDNA) host name") from None
    labels = a.split(".")
    if len(a) > 253 or len(labels) < 2 or not all(_LABEL.match(lb) for lb in labels):
        raise IndicatorError("invalid_domain", "domain must be a fully qualified host name of letters, digits and hyphens")
    if labels[-1].isdigit():
        raise IndicatorError("invalid_domain", "numeric top-level label (use type ip for addresses)")
    if labels[-1] in SPECIAL_TLDS:
        raise IndicatorError("non_public_domain", "special-use or private domain names are not sent to providers")
    return a


def normalize_ip(value):
    v = value.strip()
    if "%" in v or not v or len(v) > 45:
        raise IndicatorError("invalid_ip", "expected an IPv4 or IPv6 address without zone index")
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        raise IndicatorError("invalid_ip", "expected an IPv4 or IPv6 address") from None
    problem = address_problem(str(a))
    if problem:
        raise IndicatorError("non_public_ip", f"address is not public ({problem}); it is never sent to providers")
    return str(a)  # canonical (compressed) form


def _host(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "domain", normalize_domain(host)
    return "ip", normalize_ip(host)


def _secret_name(name):
    """True when a (decoded) parameter name has a secret-looking token."""
    for part in _NAME_TOKEN.findall(name):
        part = part.lower()
        if part in _SECRET_NAME_TOKENS or _SECRET_NAME_PART.search(part):
            return True
    return False


def _full_url_query(query):
    """Allow-listed ``name=value`` pairs of ``query`` (raw form kept), or IndicatorError for a secret-looking name."""
    kept = []
    for piece in query.split("&"):
        name, _, value = piece.partition("=")
        name = unquote_plus(name)
        if _secret_name(name):
            raise IndicatorError("sensitive_url", "URL has a query parameter that may carry a secret (token, key, signature, "
                                                  "session, credentials); look up the host instead")
        if name.lower() in SAFE_QUERY_NAMES and _SAFE_QUERY_VALUE.fullmatch(value):
            kept.append(piece)
    return "&".join(kept)


def _full_url_path(path):
    """``path`` without ``;params`` on any segment (``/a;jsessionid=X/b;v=1`` -> ``/a/b``); ``/`` when empty."""
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/")) or "/"


def normalize_url(value, mode="host"):
    """Returns ``(type, value)``. ``host`` mode reduces the URL to its host (domain/ip); ``full_url`` keeps
    scheme/host/port/path (without ``;params``) plus only allow-listed query parameters, with userinfo and fragment
    stripped."""
    if mode not in URL_MODES:
        raise IndicatorError("invalid_mode", "mode must be host or full_url")
    if len(value) > MAX_URL or _BAD_CHARS.search(value):
        raise IndicatorError("invalid_url", "URL is too long or contains whitespace/control/forbidden characters")
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError:
        raise IndicatorError("invalid_url", "URL could not be parsed") from None
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise IndicatorError("invalid_url", "only http and https URLs are accepted")
    if not u.hostname:
        raise IndicatorError("invalid_url", "URL has no host")
    kind, host = _host(u.hostname)
    if mode == "host":
        return kind, host
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if scheme == "https" else 80):
        netloc += f":{port}"
    query = _full_url_query(u.query)
    return "url", f"{scheme}://{netloc}{_full_url_path(u.path)}" + (f"?{query}" if query else "")


def normalize_text(value):
    v = " ".join(value.split())
    if not v or len(v) > MAX_TEXT or _TEXT_BAD.search(v):
        raise IndicatorError("invalid_text", f"research query must be 1-{MAX_TEXT} printable characters")
    return v


def normalize(item, redactor=None):
    """``{"type", "value", "mode"?}`` -> normalized ``{"type", "value"[, "derived_from": "url"]}``.

    Raises IndicatorError. A ``full_url`` that the redactor would alter (credentials, tokens, emails, user names,
    private addresses) is rejected: look the host up instead.
    """
    t, v = item.get("type"), item.get("value")
    if t not in TYPES:
        raise IndicatorError("invalid_type", f"type must be one of {', '.join(TYPES)}")
    if not isinstance(v, str):
        raise IndicatorError("invalid_value", "value must be a string")
    if t != "url" and item.get("mode") is not None:
        raise IndicatorError("invalid_mode", "mode applies to url indicators only")
    if t == "sha256":
        return {"type": t, "value": normalize_sha256(v)}
    if t == "domain":
        return {"type": t, "value": normalize_domain(v)}
    if t == "ip":
        return {"type": t, "value": normalize_ip(v)}
    if t == "text":
        val = normalize_text(v)
        if _PATHLIKE.search(val) or (redactor is not None and redactor.text(val)[1]):
            raise IndicatorError("sensitive_text", "research text looks private (file path, user or computer name, credentials, "
                                                   "email or private address); search for the file name or hash instead")
        return {"type": t, "value": val}
    kind, val = normalize_url(v, item.get("mode") or "host")
    if kind != "url":
        return {"type": kind, "value": val, "derived_from": "url"}
    if redactor is not None and redactor.text(val)[1]:
        raise IndicatorError("sensitive_url", "URL contains data that looks private (credentials, tokens, emails, user or "
                                              "computer names); look up the host instead")
    return {"type": "url", "value": val}


def key(ind):
    return (ind["type"], ind["value"])
