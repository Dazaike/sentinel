"""Clock, IDs, canonical JSON and digests shared by every foundation module."""
import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta, timezone

SCHEMA_VERSION = 1


class Clock:
    """UTC clock. Tests substitute ``tests.support.clock.ManualClock`` (same interface)."""

    def now(self):
        return datetime.now(timezone.utc)

    def monotonic(self):
        return time.monotonic()


def iso(dt):
    """Fixed-width, lexicographically sortable UTC timestamp: ``2026-11-25T10:00:00.123Z``."""
    if dt is None:
        return None
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_iso(s):
    if s is None:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def plus(dt, seconds):
    return dt + timedelta(seconds=seconds)


def new_id(prefix):
    """Stable prefixed ID, time-ordered: ``<prefix>_<12 hex ms><16 hex random>``."""
    return f"{prefix}_{int(time.time() * 1000):012x}{secrets.token_hex(8)}"


def canonical_json(obj):
    """Canonical UTF-8 JSON bytes (sorted keys, no whitespace). Rejects NaN/Infinity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(obj):
    """sha256 hex of canonical JSON."""
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def dumps(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def loads(s, default=None):
    return default if s is None else json.loads(s)
