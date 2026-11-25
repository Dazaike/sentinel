"""String classification (url / ip / domain / path / registry / plain) and network-indicator extraction.

Pure functions over already-validated, bounded text. Extracted URLs, domains and IPs are recorded as data only:
nothing here (or anywhere in this package) resolves, fetches or contacts them. All patterns are linear (no nested
quantifiers) so hostile strings cannot cause catastrophic backtracking.
"""
import ipaddress
import re
from urllib.parse import urlsplit

KINDS = ("url", "ip", "domain", "path", "registry", "plain")
TLDS = frozenset("""
com net org edu gov mil int info biz io co me tv cc ru cn de uk fr jp br in nl pl it es ca au us su xyz top online
site club pw tk ml ga cf gq ws onion app dev cloud live link space shop store tech icu vip work cyou ir kr kp ua by
kz tr vn id th my sg hk tw eu ch at be se no fi dk cz sk hu ro bg gr pt il sa ae za ng ke mx ar cl pe ve nz ly to
""".split())

URL_RE = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>(){}\[\]\\^`|]{1,2000}")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
DOMAIN_RE = re.compile(r"(?i)(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}([a-z]{2,24}))(?![\w-])")
REG_RE = re.compile(r"(?i)(?:\bHKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)\b|\bHK(?:LM|CU|CR|U|CC)[\\:]"
                    r"|(?:^|\\)(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|Wow6432Node|Classes|Policies|ControlSet\d{3})\\)")
PATH_RE = re.compile(r"(?i)(?:\b[A-Z]:\\|\\\\[\w.$-]{1,64}\\|%[A-Z_][A-Z0-9_()]{0,40}%\\|\\(?:Device|SystemRoot|\?\?)\\)")
VERSION_HINT = re.compile(r"(?i)version|\bv\d")


def classify(value):
    """One kind per string, by precedence url > registry > path > ip > domain > plain."""
    if URL_RE.search(value):
        return "url"
    if REG_RE.search(value):
        return "registry"
    if PATH_RE.search(value):
        return "path"
    if IPV4_RE.search(value) and not VERSION_HINT.search(value):
        return "ip"
    if _domains(value):
        return "domain"
    return "plain"


def _domains(value):
    out = []
    for m in DOMAIN_RE.finditer(value):
        if m.group(2).lower() in TLDS and len(m.group(1)) <= 253:
            out.append(m.group(1).lower())
    return out


def ip_scope(ip):
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved or not ip.is_global:
        return "reserved"
    return "global"


def indicators_in(value):
    """``[(type, value, scope|None)]`` network indicators found in one string."""
    found = []
    for m in URL_RE.finditer(value):
        url = m.group().rstrip(".,;:!?'\")")
        found.append(("url", url, None))
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
        if host:
            try:
                ip = ipaddress.ip_address(host)
                found.append(("ip", str(ip), ip_scope(ip)))
            except ValueError:
                if "." in host and host.rsplit(".", 1)[-1] in TLDS:
                    found.append(("domain", host, None))
    if not VERSION_HINT.search(value):
        for m in IPV4_RE.finditer(value):
            ip = ipaddress.ip_address(m.group())
            found.append(("ip", str(ip), ip_scope(ip)))
    for d in _domains(URL_RE.sub(" ", value)):
        found.append(("domain", d, None))
    return found


def extract_indicators(strings, cap=500):
    """``strings``: iterable of ``(offset, value)``. Returns ``(indicators, truncated)`` deduplicated by type+value."""
    seen = {}
    truncated = False
    for offset, value in strings:
        for typ, val, scope in indicators_in(value):
            key = (typ, val)
            if key in seen:
                seen[key]["count"] += 1
                continue
            if len(seen) >= cap:
                truncated = True
                continue
            item = {"type": typ, "value": val, "count": 1, "first_offset": offset}
            if typ == "ip":
                item["scope"] = scope
            seen[key] = item
    return sorted(seen.values(), key=lambda i: (i["first_offset"], i["type"], i["value"])), truncated
