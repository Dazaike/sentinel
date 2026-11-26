"""Sanitizing untrusted provider content: every string from a provider is data, never markup or a link to follow.

``SANITIZER_VERSION`` 2 (fix round 1, QA-05/QA-27): HTML tags are stripped, the remaining ``< > [ ]`` become their
fullwidth look-alikes and no ``]`` is ever followed by ``(`` or ``:``, so no HTML tag, Markdown link/image or reference
definition survives. Version 1 kept them verbatim.
"""
import re
from datetime import datetime, timezone

from sentinel.foundation.util import iso

SANITIZER_VERSION = 2
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
_SCHEME = re.compile(r"(?i)\b(h)tt(ps?)(://)")
_OTHER_SCHEME = re.compile(r"(?i)\b(ftp|file|javascript|data|vbscript)(:)")
# Tags, closing tags, comments, doctypes and processing instructions (``<a …>``, ``</a>``, ``<!-- -->``, ``<?x?>``).
# Like an HTML parser, a tag opens only when ``/``, ``!``, ``?`` or a letter follows ``<`` directly, so prose such as
# ``size < max and flag > 0`` is kept (its brackets become fullwidth below; QA-49).
_TAG = re.compile(r"<[/!?]?[A-Za-z!?][^<>]*>")
# The defang markers ``[.]``/``[:]`` are kept; every other angle/square bracket becomes its fullwidth form.
_MARKUP = re.compile(r"\[[.:]\]|[<>\[\]]")
_FULLWIDTH = {"<": "\uff1c", ">": "\uff1e", "[": "\uff3b", "]": "\uff3d", "(": "\uff08", ":": "\uff1a"}
# ``](`` opens an inline link/image and ``]:`` a reference definition: the character after a marker is made fullwidth.
_BRACKET_TAIL = re.compile(r"\]([(:])")
EXCERPT_MAX = 1000


def _no_link_tail(s):
    return _BRACKET_TAIL.sub(lambda m: "]" + _FULLWIDTH[m.group(1)], s)


def clean(value, cap=200):
    """Plain text: control/bidi characters removed, HTML tags stripped, remaining ``< > [ ]`` made fullwidth (no HTML tag
    or Markdown link/image can form), whitespace collapsed, URL schemes defanged (``hxxp://``), capped. Idempotent."""
    if value is None:
        return None
    s = _CTRL.sub("", str(value))
    s = _TAG.sub(" ", s)
    s = " ".join(s.split())
    s = _MARKUP.sub(lambda m: _FULLWIDTH.get(m.group(), m.group()), s)
    s = _SCHEME.sub(r"\1xx\2\3", s)
    s = _no_link_tail(_OTHER_SCHEME.sub(r"\1[:]", s))
    return s if len(s) <= cap else s[:cap - 1] + "\u2026"


def defang_url(url, cap=300):
    """Display-only form of a (malicious) URL: scheme defanged and dots bracketed so it is never auto-linked."""
    s = clean(url, cap)
    return _no_link_tail(s.replace(".", "[.]")) if s else s


def as_int(v, lo=0, hi=10 ** 12):
    if isinstance(v, bool):
        return None
    if isinstance(v, str) and re.fullmatch(r"\d{1,13}", v.strip()):
        v = int(v.strip())
    return v if isinstance(v, int) and lo <= v <= hi else None


def epoch_iso(v):
    n = as_int(v, 0, 32503680000)  # < year 3000
    return iso(datetime.fromtimestamp(n, timezone.utc)) if n else None


def text_iso(v):
    """Provider date strings (``2024-01-02 03:04:05``, ``... UTC``, ISO 8601 with offset) -> UTC ``...Z`` or None.
    Naive values are taken as UTC (abuse.ch documents UTC)."""
    if not isinstance(v, str) or len(v) > 40:
        return None
    s = v.strip().replace(" UTC", "").replace("T", " ")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return iso(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def str_list(v, cap_items=20, cap_len=60):
    if not isinstance(v, list):
        return []
    out = []
    for x in v:
        if isinstance(x, str) and x.strip():
            c = clean(x, cap_len)
            if c not in out:
                out.append(c)
        if len(out) >= cap_items:
            break
    return out
