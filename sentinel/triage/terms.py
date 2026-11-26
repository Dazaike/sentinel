"""Deterministic term extraction and matching for "Ask about anything".

Nothing here is a model: the question is split into *terms* by fixed rules, then local data is matched against them.

Extraction order (a span used by one rule is removed before the next rule runs):

1. quoted phrases ("..." or '...'); a phrase that is itself a path, hash, IP, domain or file name gets that kind instead
2. registry keys (HKLM\\..., HKCU\\..., HKEY_...)
3. Windows paths (C:\\folder\\file.exe)
4. hashes: 64 hex = sha256, 40 = sha1, 32 = md5
5. IP addresses (IPv4/IPv6) and IPv4 prefixes ("185.x.x.x", "185.220.*", "185.220.101")
6. file names (name.ext with a known file extension)
7. domains (a.b.tld)
8. numbers of 1-5 digits (PID or port)
9. plain words (3+ characters, stop words removed)

At most ``MAX_TERMS`` terms are kept; the rest are reported as dropped. A candidate matches when it contains at least
one term (case-insensitive). When the question has an *indicator* (any kind except ``word``/``number``), a candidate must
match an indicator: plain words alone would match almost everything. Candidates are ranked by the summed weights of the
distinct terms they match.
"""
import ipaddress
import re
from dataclasses import dataclass

MAX_TERMS = 12
WEIGHTS = {"phrase": 3, "path": 4, "sha256": 5, "sha1": 5, "md5": 5, "ip": 4, "ip_prefix": 2, "registry": 4, "domain": 3,
           "filename": 3, "number": 1, "word": 1}
WEAK_KINDS = ("word", "number")

FILE_EXT = frozenset("""exe dll sys scr cpl ocx drv msi msp bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk jar py pl sh
    zip rar 7z cab iso img dat bin tmp log txt cfg ini json xml doc docx xls xlsx ppt pptx pdf rtf jpg jpeg png gif bmp
    mp3 mp4 avi mov mkv db sqlite reg url pif crx xpi apk dmp bak old""".split())

STOP_WORDS = frozenset("""a about above after again all also am an and any are as at be because been before being below between
    both but by can could did do does doing down during each few for from further had has have having he her here hers him his
    how i if in into is it its just me more most my no nor not now of off on once only or other our out over own same she should
    so some such than that the their theirs them then there these they this those through to too under until up very was we were
    what when where which while who whom why will with would you your yours safe unsafe malware virus legit legitimate
    suspicious check checking tell find show look looking anything something thing please help running run runs file files
    program programs process processes app apps seems seem normal bad good connecting connect connected connection
    connections using use used uses port ports hash address ip""".split())

_QUOTED = re.compile(r"""(?<![\w])"([^"]{2,200})"|(?<![\w])'([^']{2,200})'(?![\w])|“([^”]{2,200})”""")
_REGISTRY = re.compile(r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s\"'<>|]+")
_PATH = re.compile(r"""(?i)(?<![\w])[A-Z]:\\[^\s"'<>|*?]*[^\s"'<>|*?.,;:!)\]]""")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d])")
_IPV6 = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])")
_PREFIX = re.compile(r"(?<![\w.])(\d{1,3})((?:\.(?:\d{1,3}|[xX*]))+)\.?(?![\w])")
_FILENAME = re.compile(r"(?i)(?<![\w\\/.\-])[\w\-+()@~$#]+(?:\.[\w\-+()@~$#]+)*\.("
                       + "|".join(sorted(FILE_EXT, key=len, reverse=True)) + r")(?![\w])")
_DOMAIN = re.compile(r"(?i)(?<![\w\\/.\-@])(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w\-])")
_NUMBER = re.compile(r"(?<![\w.\-])\d{1,5}(?![\w.\-])")
_WORD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*[A-Za-z0-9_]|[A-Za-z0-9_]")
_HASH_KIND = {64: "sha256", 40: "sha1", 32: "md5"}


@dataclass(frozen=True)
class Term:
    kind: str
    value: str  # as shown to the user
    norm: str   # lowercase form used for matching

    @property
    def weight(self):
        return WEIGHTS[self.kind]

    def as_dict(self):
        return {"kind": self.kind, "value": self.value}


@dataclass(frozen=True)
class Extraction:
    terms: tuple
    dropped: int


def _mask(text, span):
    return text[:span[0]] + " " * (span[1] - span[0]) + text[span[1]:]


def _valid_v4(v):
    try:
        ipaddress.IPv4Address(v)
        return True
    except ValueError:
        return False


def _classify_whole(value):
    """Kind of a quoted value that is itself an indicator, else None."""
    v = value.strip()
    if _PATH.fullmatch(v) or re.fullmatch(r"(?i)[A-Z]:\\.+", v):
        return "path"
    if _REGISTRY.fullmatch(v):
        return "registry"
    if _HEX.fullmatch(v):
        return _HASH_KIND[len(v)]
    if _IPV4.fullmatch(v) and _valid_v4(v):
        return "ip"
    if _FILENAME.fullmatch(v):
        return "filename"
    if _DOMAIN.fullmatch(v) and v.rsplit(".", 1)[-1].lower() not in FILE_EXT:
        return "domain"
    return None


def _norm(kind, value):
    if kind in ("path", "registry"):
        return value.replace("/", "\\").lower().rstrip("\\")
    return value.lower()


def extract(query):
    """Terms of ``query`` in the documented order; see the module docstring."""
    text = " ".join(str(query).split())
    found = []

    def add(kind, value):
        value = value.strip()
        if not value:
            return
        t = Term(kind, value, _norm(kind, value))
        if all((o.kind, o.norm) != (t.kind, t.norm) for o in found):
            found.append(t)

    for m in _QUOTED.finditer(text):
        inner = next(g for g in m.groups() if g is not None)
        add(_classify_whole(inner) or "phrase", inner)
    text = _QUOTED.sub(" ", text)
    for m in _REGISTRY.finditer(text):
        add("registry", m.group(0).rstrip(".,;:!)"))
    text = _REGISTRY.sub(" ", text)
    for m in _PATH.finditer(text):
        add("path", m.group(0))
    text = _PATH.sub(" ", text)
    for m in _HEX.finditer(text):
        add(_HASH_KIND[len(m.group(0))], m.group(0).lower())
    text = _HEX.sub(" ", text)
    for m in list(_IPV4.finditer(text)):
        if _valid_v4(m.group(0)):
            add("ip", m.group(0))
            text = _mask(text, m.span())
    for m in list(_IPV6.finditer(text)):
        if m.group(0).count(":") >= 2 and re.search(r"[0-9a-fA-F]", m.group(0)):
            try:
                add("ip", str(ipaddress.IPv6Address(m.group(0))))
                text = _mask(text, m.span())
            except ValueError:
                pass
    for m in list(_PREFIX.finditer(text)):
        parts = [m.group(1)] + [p for p in m.group(2).split(".") if p]
        nums = []
        for p in parts:
            if not p.isdigit():
                break
            nums.append(p)
        wildcard = len(nums) < len(parts)
        if nums and all(int(n) <= 255 for n in nums) and (wildcard or len(nums) == 3):
            add("ip_prefix", ".".join(nums) + ".")
            text = _mask(text, m.span())
    for m in _FILENAME.finditer(text):
        add("filename", m.group(0))
    text = _FILENAME.sub(" ", text)
    for m in list(_DOMAIN.finditer(text)):
        if m.group(0).rsplit(".", 1)[-1].lower() not in FILE_EXT:
            add("domain", m.group(0))
            text = _mask(text, m.span())
    for m in _NUMBER.finditer(text):
        add("number", m.group(0))
    text = _NUMBER.sub(" ", text)
    for m in _WORD.finditer(text):
        w = m.group(0).strip(".-_")
        if len(w) >= 3 and w.lower() not in STOP_WORDS and not w.isdigit():
            add("word", w)
    return Extraction(tuple(found[:MAX_TERMS]), max(0, len(found) - MAX_TERMS))


class Matcher:
    """Matches named text fields against the terms; ``match`` returns ``(score, matched terms, matched field names)``."""

    def __init__(self, terms):
        self.terms = tuple(terms)
        self.has_indicator = any(t.kind not in WEAK_KINDS for t in self.terms)
        self._res = []
        for t in self.terms:
            n = re.escape(t.norm)
            if t.kind == "ip":
                rx = re.compile(r"(?<![\d.])" + n + r"(?![\d])")
            elif t.kind == "ip_prefix":
                rx = re.compile(r"(?<![\d.])" + n)
            elif t.kind == "number":
                rx = re.compile(r"(?<!\d)" + n + r"(?!\d)")
            elif t.kind == "filename":
                rx = re.compile(r"(?<![a-z0-9])" + n + r"(?![a-z0-9_])")
            else:
                rx = re.compile(n)
            self._res.append(rx)

    def match(self, fields):
        """``fields``: ``{name: value}``; values are lower-cased here (paths also get forward slashes normalised)."""
        low = {}
        for k, v in fields.items():
            if v is None or v == "":
                continue
            s = str(v).lower()
            low[k] = s.replace("/", "\\") if k in ("path", "image_path") else s
        matched, where = [], []
        for t, rx in zip(self.terms, self._res):
            hit = [k for k, s in low.items() if rx.search(s)]
            if hit:
                matched.append(t)
                where.extend(h for h in hit if h not in where)
        if not matched:
            return 0, (), ()
        if self.has_indicator and all(t.kind in WEAK_KINDS for t in matched):
            return 0, (), ()
        return sum(t.weight for t in matched), tuple(matched), tuple(where)
