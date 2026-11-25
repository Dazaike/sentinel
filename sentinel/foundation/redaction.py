"""Deterministic redaction of private identifiers and secrets before data leaves the machine or reaches the audit log.

``Redactor.redact(obj)`` returns ``(redacted_copy, fields)`` where ``fields`` is the sorted list of JSON paths
(``$.a.b[0]``) whose value changed. Placeholders are fixed strings so identical input gives identical output.
"""
import os
import re

PH = {"user": "<user>", "computer": "<computer>", "email": "<email>", "sid": "<sid>", "ip": "<private-ip>", "secret": "<redacted>"}
# A dict key whose value is a secret: whole-word match so e.g. "input_tokens" or "author" are not caught.
SECRET_KEY = re.compile(r"(?i)(?:^|[_.-])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|authorization|cookie|"
                        r"credentials?|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|x-token)(?:$|[_.-])")

_SECRETS = [
    # --password=x  -password x  /token:x
    re.compile(r"(?i)((?:--?|/)(?:pass(?:word|wd)?|pwd|token|secret|api[-_]?key|apikey|access[-_]?token|client[-_]?secret|auth|key)(?:[=:]|\s+))(\"[^\"]*\"|'[^']*'|[^\s\"']+)"),
    # password=x  token: x  (key/value in text)
    re.compile(r"(?i)\b((?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|apikey|access[-_]?token|client[-_]?secret)\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&\"',;]+)"),
    re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"(?i)(\bbasic\s+)([A-Za-z0-9+/=]{8,})"),
    re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)"),  # scheme://user:pass@host
    re.compile(r"(?i)([?&](?:access_token|token|key|api_key|apikey|sig|signature|password|code)=)([^&#\s]+)"),
]
_BARE_SECRETS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
_PROFILE = re.compile(r"(?i)([a-z]:[\\/]+users[\\/]+)(?!public\b|default\b|all users\b)([^\\/\s\"']+)")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


class Redactor:
    def __init__(self, *, usernames=(), computer_names=(), redact_private_ips=True, redact_emails=True):
        self.usernames = sorted({u for u in usernames if u and len(u) >= 2}, key=len, reverse=True)
        self.computer_names = sorted({c for c in computer_names if c and len(c) >= 2}, key=len, reverse=True)
        self.redact_private_ips = redact_private_ips
        self.redact_emails = redact_emails
        self._names = [(re.compile(r"(?i)(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])"), PH["user"]) for n in self.usernames]
        self._names += [(re.compile(r"(?i)(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])"), PH["computer"]) for n in self.computer_names]

    @classmethod
    def from_environment(cls, **kw):
        """Identity values of the current Windows session (local env only, no I/O)."""
        users = [os.environ.get("USERNAME", "")]
        profile = os.environ.get("USERPROFILE", "")
        if profile:
            users.append(os.path.basename(profile.rstrip("\\/")))
        return cls(usernames=users, computer_names=[os.environ.get("COMPUTERNAME", "")], **kw)

    def text(self, s):
        """Redact one string. Returns ``(text, changed: bool)``."""
        if not isinstance(s, str) or not s:
            return s, False
        out = s
        for rx in _SECRETS:
            out = rx.sub(lambda m: m.group(1) + PH["secret"] + (m.group(3) if m.lastindex and m.lastindex >= 3 else ""), out)
        for rx in _BARE_SECRETS:
            out = rx.sub(PH["secret"], out)
        out = _PROFILE.sub(lambda m: m.group(1) + PH["user"], out)
        for rx, ph in self._names:
            out = rx.sub(ph, out)
        out = _SID.sub(PH["sid"], out)
        if self.redact_emails:
            out = _EMAIL.sub(PH["email"], out)
        if self.redact_private_ips:
            out = _IPV4.sub(self._ip, out)
        return out, out != s

    @staticmethod
    def _ip(m):
        import ipaddress
        try:
            a = ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)
        return PH["ip"] if (a.is_private or a.is_link_local or a.is_loopback) else m.group(0)

    def redact(self, obj, path="$"):
        """Redact a JSON-like value. Returns ``(copy, sorted list of changed field paths)``."""
        fields = []
        out = self._walk(obj, path, fields)
        return out, sorted(set(fields))

    def _walk(self, v, path, fields):
        if isinstance(v, dict):
            out = {}
            for k, item in v.items():
                p = f"{path}.{k}"
                if isinstance(k, str) and SECRET_KEY.search(k) and item not in (None, "", [], {}) and not isinstance(item, bool):
                    out[k] = PH["secret"]
                    fields.append(p)
                else:
                    out[k] = self._walk(item, p, fields)
            return out
        if isinstance(v, (list, tuple)):
            return [self._walk(item, f"{path}[{i}]", fields) for i, item in enumerate(v)]
        if isinstance(v, str):
            t, changed = self.text(v)
            if changed:
                fields.append(path)
            return t
        return v
