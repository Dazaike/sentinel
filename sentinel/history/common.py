"""Shared helpers: timestamp normalization, identities, flag normalization and small text utilities."""
import hashlib
import re
from datetime import datetime, timezone

from sentinel.foundation.util import iso

SEV = {"high": 3, "med": 2, "low": 1, "info": 0}
CORRELATION_NOTE = "Correlation only (shared identity, attribute or time window); it is not proof that one caused the other."
_FRACTION = re.compile(r"(\.\d{6})\d+")
_MS_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_SECTION = re.compile(r"^=+ (.+?) =+$")


def norm_ts(value):
    """Normalize a source timestamp to fixed-width UTC ``…Z``.

    Returns ``(iso_or_None, note)``; ``note`` is ``None``, ``"missing"``, ``"unparseable"`` or ``"assumed_local_time"``
    (legacy module timestamps are naive local time). Accepts epoch seconds, ``/Date(ms)/``, ISO-8601 with any number
    of fractional digits (WMI ``ToString("o")`` emits 7) and offsets.
    """
    if value is None or value == "":
        return None, "missing"
    if isinstance(value, bool):
        return None, "unparseable"
    if isinstance(value, (int, float)):
        try:
            return iso(datetime.fromtimestamp(float(value), timezone.utc)), None
        except (OverflowError, OSError, ValueError):
            return None, "unparseable"
    if not isinstance(value, str):
        return None, "unparseable"
    s = value.strip()
    m = _MS_DATE.match(s)
    if m:
        try:
            return iso(datetime.fromtimestamp(int(m.group(1)) / 1000, timezone.utc)), None
        except (OverflowError, OSError, ValueError):
            return None, "unparseable"
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    s = _FRACTION.sub(r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None, "unparseable"
    if dt.tzinfo is None:
        return iso(dt.astimezone()), "assumed_local_time"
    return iso(dt), None


def epoch_of(iso_s):
    if not iso_s:
        return None
    return datetime.fromisoformat(iso_s[:-1] + "+00:00").timestamp()


def path_norm(path):
    """Case-insensitive Windows path key (same as foundation ``artifacts.path_key`` on Windows)."""
    if not isinstance(path, str) or not path.strip():
        return None
    return path.strip().replace("/", "\\").lower()


def proc_key(pid, start, name=None, path=None):
    """Runtime identity. With a creation time: ``proc:<pid>:<start>`` (same string as foundation ``process_identity``),
    quality ``pid_created``. Without one the key also folds in name+path and the quality is ``pid_only``: such
    records are never treated as the same identity by the timeline."""
    if start:
        return f"proc:{int(pid)}:{start}", "pid_created"
    h = hashlib.sha256(f"{(name or '').lower()}|{path_norm(path) or ''}".encode("utf-8")).hexdigest()[:12]
    return f"procx:{int(pid)}:{h}", "pid_only"


def conn_key(proc_k, pid, proto, la, lp, ra, rp):
    raw = f"{proc_k or ('pid:%s' % pid)}|{proto}|{la}|{lp}|{ra}|{rp}"
    return "conn:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def norm_flags(flags):
    """``[(sev, why)]`` / ``[[sev, why]]`` / ``[{sev, why, ...}]`` -> sorted unique ``[[sev, why]]``."""
    out = set()
    for f in flags or []:
        if isinstance(f, dict):
            sev, why = f.get("sev"), f.get("why")
        elif isinstance(f, (list, tuple)) and len(f) >= 2:
            sev, why = f[0], f[1]
        else:
            continue
        if isinstance(sev, str) and isinstance(why, str):
            out.add((sev, why[:500]))
    return [list(x) for x in sorted(out)]


def level_of(flags):
    return max((SEV.get(f[0], -1) for f in flags), default=-1)


def clip(s, n=300):
    if s is None:
        return None
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def sections(text, cap):
    """Split legacy text-module output into ``(section, line)`` pairs, like ``server.flag_text`` does."""
    out, section = [], ""
    for line in (text or "").splitlines():
        st = line.strip()
        m = _SECTION.match(st)
        if m:
            section = m.group(1)
            continue
        if not st or st.startswith("---"):
            continue
        out.append((section, st[:300]))
        if len(out) >= cap:
            break
    return out


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def sha_or_none(v):
    return v.strip().lower() if isinstance(v, str) and SHA256_RE.match(v.strip()) else None
