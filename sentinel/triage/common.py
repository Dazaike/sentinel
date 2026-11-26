"""Small helpers shared by the triage search and folder jobs."""
import os
import re

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
SEVERITY = {3: "high", 2: "med", 1: "low", 0: "info"}


def clean_text(value, limit=300):
    """``(text, had_bidi)``: untrusted text with control and bidi characters removed and clipped to ``limit``."""
    s = "" if value is None else str(value)
    bidi = bool(BIDI_RE.search(s))
    s = BIDI_RE.sub("", CONTROL_RE.sub(" ", s))
    return (s if len(s) <= limit else s[:limit - 1] + "…"), bidi


def severity_of(level):
    return SEVERITY.get(level) if isinstance(level, int) else None


def default_locations(env=None):
    """Existing, bounded, user-writable places malware commonly stages itself, in search order. ``env`` is injectable."""
    env = os.environ if env is None else env
    home = env.get("USERPROFILE") or os.path.expanduser("~")
    candidates = [
        ("Temp folder", env.get("TEMP") or env.get("TMP")),
        ("Downloads", os.path.join(home, "Downloads") if home else None),
        ("Desktop", os.path.join(home, "Desktop") if home else None),
        ("Public", env.get("PUBLIC")),
        ("ProgramData", env.get("PROGRAMDATA")),
        ("AppData Roaming", env.get("APPDATA")),
        ("AppData Local", env.get("LOCALAPPDATA")),
    ]
    out, seen = [], set()
    for label, path in candidates:
        if not path or not os.path.isdir(path):
            continue
        key = os.path.normcase(os.path.abspath(path))
        if key in seen:
            continue
        seen.add(key)
        out.append({"label": label, "path": os.path.abspath(path)})
    return out
