"""Deterministic redaction of private identifiers and secrets before data leaves the machine or reaches the audit log.

``Redactor.redact(obj)`` returns ``(redacted_copy, fields)`` where ``fields`` is the sorted list of JSON paths
(``$.a.b[0]``) whose value changed. Placeholders are fixed strings so identical input gives identical output.
"""
import functools
import ipaddress
import os
import re

PH = {"user": "<user>", "computer": "<computer>", "email": "<email>", "sid": "<sid>", "ip": "<private-ip>", "secret": "<redacted>"}
# A dict key whose value is a secret: whole-word match so e.g. "input_tokens" or "author" are not caught.
SECRET_KEY = re.compile(r"(?i)(?:^|[_.-])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|authorization|cookie|"
                        r"credentials?|private[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|x-token)(?:$|[_.-])")

_VALUE = r"(\"[^\"]*\"|'[^']*'|[^\s\"']+)"  # one (optionally quoted) argument value
_ARG = r"(\"[^\"]*\"|'[^']*'|[^\s\"'/*][^\s\"']*)"  # a positional Windows argument (not a /switch or a * prompt)
_DASH_ARG = r"(\"[^\"]*\"|'[^']*'|[^\s\"'-][^\s\"']*)"  # a value that is not the next -switch
# Words naming a secret, matched as a whole segment of a name: segments are separated by "_", "." or "-" (flags: "_"
# or "-"), and a lower->upper case change ("accessToken", "-ApiKey") starts a new segment.
_FLAG_WORD = r"(?:pass(?:word|wd|phrase)?|pwd|token|secret|api[-_]?key|apikey|key|auth|credentials?)"
_KV_WORD = (r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|apikey|api[-_]?key|credentials?|accountkey|"
            r"(?:access|private|account|signing|session|client|master|encryption|storage)[-_]?key)")
_QUERY_WORD = (r"(?:token|auth|key|apikey|sig|signature|pass(?:word|wd)?|pwd|secret|code|credentials?|session|"
               r"sessionid|sid|jwt|otp)")
_CMD_END = r"(?=[ \t]*(?:[/\r\n\"'|&;)]|$))"  # end of a command, its next /switch or a separator (not prose)


def _segment(word, seps):
    """``word`` (any case) as a whole segment of a name."""
    return r"(?:^|(?<=[" + seps + r"])|(?<=[a-z0-9])(?=[A-Z]))(?i:" + word + r")(?=[" + seps + r"]|$)"


def _fill(m):
    return m.group(1) + PH["secret"] + (m.group(3) if m.lastindex and m.lastindex >= 3 else "")


def _sub(pattern):
    """Group 1 kept, group 2 replaced by the placeholder, optional group 3 kept."""
    return functools.partial(re.compile(pattern).sub, _fill)


def _named(name, word, value):
    """``name`` matches a whole name (group 1) plus its separator; the ``value`` right after it is replaced when ``word``
    finds a secret segment in the name. Matching the name once and checking it separately keeps this linear: one regex
    with optional segments around the word backtracks quadratically (or worse) over long runs like ``a_a_a_...``."""
    name, word, value = re.compile(name), re.compile(word), re.compile(value)

    def redact(s):
        out, pos = [], 0
        while True:
            m = name.search(s, pos)
            if not m:
                break
            v = value.match(s, m.end()) if word.search(m.group(1)) else None
            out.append(s[pos:m.end()])
            if v:
                out.append(PH["secret"])
            pos = v.end() if v else m.end()
        out.append(s[pos:])
        return "".join(out)
    return redact


# Each entry: str -> str.
_SECRETS = [
    # ConvertTo-SecureString "pw" -AsPlainText   ConvertTo-SecureString -AsPlainText -Force -String pw
    _sub(r"(?i)(\bConvertTo-SecureString(?:\s+-(?:AsPlainText|Force)\b)*\s+(?:-String\s+)?)" + _DASH_ARG),
    # "pw" | ConvertTo-SecureString -AsPlainText
    _sub(r"(?i)()(\"[^\"]*\"|'[^']*')(\s*\|\s*ConvertTo-SecureString\b)"),
    # net user bob pw /add   net use Z: \\host\share pw /user:bob
    _sub(r"(?i)(\bnet1?(?:\.exe)?[ \t]+user[ \t]+(?:\"[^\"]*\"|[^\s\"/]\S*)[ \t]+)" + _ARG + _CMD_END),
    _sub(r"(?i)(\bnet1?(?:\.exe)?[ \t]+use[ \t]+(?:(?:[a-z]:|\*)[ \t]+)?\\\\[^\s\"]+[ \t]+)" + _ARG + _CMD_END),
    # --password=x  -password x  /token:x  --passphrase=x  --client-secret x  --api-key x  /auth:x  -AccessToken x
    # (a value-less switch keeps the next -switch, /switch or (expression); "://host:" is not a /flag)
    _named(r"(?<![\w:/-])(?:--?|/)([A-Za-z0-9_-]+)(?:[=:]|\s+(?![\s(/-]))", _segment(_FLAG_WORD, "_-"), _VALUE),
    # password=x  token: x  aws_secret_access_key=x  "refresh_token": "x"  accessToken=x  (key/value in text)
    _named(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]+)[\"']?\s*[=:]\s*", _segment(_KV_WORD, "_.-"),
           r"\"[^\"]*\"|'[^']*'|[^\s&\"',;]+"),
    _sub(r"(?i)(\bbearer\s+)([^\s\"',;]{8,})"),
    _sub(r"(?i)(\bbasic\s+)([A-Za-z0-9+/=]{8,})"),
    _sub(r"(://[^/\s:@]+:)([^@\s/]+)(@)"),  # scheme://user:pass@host
    # ?token=  &auth=  ?refresh_token=  ?session_token=  ?sessionToken=  ?X-Amz-Signature=  ?sig=  ?code= ...
    _named(r"[?&]([A-Za-z0-9_.-]+)=", _segment(_QUERY_WORD, "_.-"), r"[^&#\s]+"),
    # curl -u user:pass  --user user:pass  --proxy-user user:pass
    _sub(r"(?i)((?<![\w-])(?:-u|-U|--user|--proxy-user)(?:\s+|=))(\"[^\"]*:[^\"]*\"|'[^']*:[^']*'|[^\s\"':]*:[^\s\"']+)"),
]


def _command(programs):
    """``(program)(rest of the line)``: the scope of a program's own switches."""
    return re.compile(r"(?i)(\b(?:" + programs + r")(?:\.exe)?\b)([^\r\n]*)")


# (command line, switch pattern applied to every occurrence in the rest of that line)
_IN_COMMAND = [
    # sshpass -p pw  psexec ... -p pw
    (_command(r"sshpass|psexec(?:64)?|paexec"), re.compile(r"(?i)(\s-p\s*)" + _VALUE)),
    # 7z x -ppw  rar -ppw  mysql -ppw
    (_command(r"7z|7za|7zr|rar|unrar|winrar|mysql|mysqldump|mysqladmin"), re.compile(r"(?i)(\s-p)" + _DASH_ARG)),
    # curl -ubob:pw  curl -Uproxyuser:pw  (attached short option)
    (_command(r"curl"), re.compile(r"(\s-[uU])(\"[^\"]*:[^\"]*\"|'[^']*:[^']*'|[^\s\"':-][^\s\"':]*:[^\s\"']+)")),
    # schtasks ... /u bob /p pw /ru bob /rp pw
    (_command(r"schtasks"), re.compile(r"(?i)(\s/r?p[ \t]+)" + _ARG)),
    # sqlcmd -U sa -P pw  osql -Ppw  bcp ... -P pw  (lower-case -p is another switch)
    (_command(r"sqlcmd|osql|isql|bcp"), re.compile(r"(\s-P[ \t]*)" + _DASH_ARG)),
]


_BARE_SECRETS = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key ids
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),  # OpenAI/Anthropic style
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),  # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),  # GitLab
    re.compile(r"\bxox[a-z]-[A-Za-z0-9-]{10,}"),  # Slack
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),  # Google API keys
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}"),  # Stripe secret/restricted keys
    re.compile(r"\bwhsec_[0-9A-Za-z]{20,}"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),  # Hugging Face
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),  # SendGrid
    re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # (the body stops at the next BEGIN, so many unterminated headers stay linear)
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[^-]|-(?!----BEGIN ))*?-----END [A-Z ]*PRIVATE KEY-----"),
]
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
_PROFILE = re.compile(r"(?i)([a-z]:[\\/]+users[\\/]+)(?!public\b|default\b|all users\b)([^\\/\s\"']+)")
# Account names in arguments: /user:bob  /u:bob  --user=bob  --username bob  user=bob  login=bob
_USER_ARG = re.compile(r"(?i)((?<![\w-])(?:/|--?)(?:user(?:name)?|u)[:=]|(?<![\w-])--?user(?:name)?\s+|"
                       r"(?<![A-Za-z0-9])(?:user(?:name)?|login)=)(?!<)(\"[^\"]*\"|'[^']*'|[^\s\"',;&]+)")
# A trailing "." is allowed when it ends a sentence ("beacon to 10.0.0.5."), not when another label/octet follows.
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4})"
                   r"(?:%[\w-]+(?:\.[\w-]+)*)?(?![\w:]|\.[0-9A-Fa-f])")


def _private(a):
    if a.is_unspecified:
        return False
    return a.is_private or a.is_link_local or a.is_loopback or (a.version == 6 and a.is_site_local)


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
        for redact in _SECRETS:
            out = redact(out)
        for line, rx in _IN_COMMAND:
            out = line.sub(lambda m: m.group(1) + rx.sub(_fill, m.group(2)), out)
        for rx in _BARE_SECRETS:
            out = rx.sub(PH["secret"], out)
        out = _PROFILE.sub(lambda m: m.group(1) + PH["user"], out)
        out = _USER_ARG.sub(lambda m: m.group(1) + PH["user"], out)
        for rx, ph in self._names:
            out = rx.sub(ph, out)
        out = _SID.sub(PH["sid"], out)
        if self.redact_emails:
            out = _EMAIL.sub(PH["email"], out)
        if self.redact_private_ips:
            out = _IPV6.sub(self._ip6, out)
            out = _IPV4.sub(self._ip, out)
        return out, out != s

    @staticmethod
    def _ip(m):
        try:
            a = ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)
        return PH["ip"] if (a.is_private or a.is_link_local or a.is_loopback) else m.group(0)

    @staticmethod
    def _ip6(m):
        """Private/ULA/link-local/site-local/loopback IPv6 (and IPv4-mapped private) addresses."""
        s, tail = m.group(0), ""
        cand = s
        if cand.endswith(":") and not cand.endswith("::"):  # "fd00::1:" at the end of a phrase
            cand, tail = cand[:-1], ":"
        try:
            a = ipaddress.IPv6Address(cand.split("%")[0])
        except ValueError:
            return s
        v4 = a.ipv4_mapped
        return PH["ip"] + tail if _private(v4 if v4 is not None else a) else s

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
