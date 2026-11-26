"""In-memory view of the active rule exceptions, plus item identities used for matching.

The engine is what the server.py hooks consult on the monitoring path, so it never touches the database: the rules
service loads the active set into it after every change. Expiry is also checked here against the clock, so an
exception stops applying at ``expires_at`` even before the service records the ``expired`` event.

Matching an exception to a flag requires, in order: the flag maps to the exception's rule ID; the optional exact
path / verified signer conditions hold; a scanner-recorded hash (table rows) equals the exception's hash; and the
item's file *currently* hashes to the exception's SHA-256. Anything that cannot be hashed now (or, on the live_loop
path, is still queued for background hashing) never matches, so a replaced or modified file automatically re-enables
the rule.
"""
import ntpath
import threading
from dataclasses import dataclass
from typing import Optional

from sentinel.foundation.util import iso

from .catalog import DEFAULT_COLUMNS
from .hashing import HashCache


@dataclass(frozen=True)
class ActiveException:
    id: str
    rule_id: str
    type: str  # rule_exception | severity_adjustment
    sha256: str
    path: Optional[str] = None
    signer: Optional[str] = None
    new_severity: Optional[str] = None
    baseline_severity: Optional[str] = None
    expires_at: Optional[str] = None

    @classmethod
    def from_row(cls, r):
        return cls(id=r["id"], rule_id=r["rule_id"], type=r["type"], sha256=r["sha256"], path=r.get("path"),
                   signer=r.get("signer"), new_severity=r.get("new_severity"),
                   baseline_severity=r.get("baseline_severity"), expires_at=r.get("expires_at"))


def same_path(a, b):
    if not a or not b:
        return False
    return ntpath.normcase(ntpath.normpath(a)) == ntpath.normcase(ntpath.normpath(b))


class Identity:
    """File identity of a flagged item. ``recorded_sha`` = hash written by the scanner (autoruns/sigcheck rows);
    ``signer`` = a *verified* signer name (Authenticode Valid / autoruns "(Verified)") or None."""

    __slots__ = ("hasher", "path", "recorded_sha", "signer", "_sha", "_reason", "_done")

    def __init__(self, hasher, path, recorded_sha=None, signer=None):
        self.hasher, self.path = hasher, path
        self.recorded_sha = (recorded_sha or "").strip().lower() or None
        self.signer = signer or None
        self._sha = self._reason = None
        self._done = False

    def current_sha(self):
        if not self._done:
            self._sha, self._reason = self.hasher.sha256(self.path) if self.path else (None, "no_path")
            self._done = True
        return self._sha, self._reason

    def check(self, exc):
        """``(matched: bool, reason)``; reason explains a non-match (``unverifiable:<why>`` when hashing failed)."""
        if exc.path and not same_path(exc.path, self.path):
            return False, "path_differs"
        if exc.signer and exc.signer != self.signer:
            return False, "signer_differs"
        if self.recorded_sha and self.recorded_sha != exc.sha256:
            return False, "recorded_hash_differs"
        sha, why = self.current_sha()
        if sha is None:
            return False, f"unverifiable:{why}"
        if sha != exc.sha256:
            return False, "hash_differs"
        return True, None


def process_identity(hasher, proc):
    if not isinstance(proc, dict) or not proc.get("path"):
        return None
    sig = proc.get("sig") or {}
    signer = sig.get("signer") if isinstance(sig, dict) and sig.get("status") == "Valid" else None
    return Identity(hasher, proc.get("path"), None, signer)


def _col(cols, *names):
    for n in names:
        if n in cols:
            return cols.index(n)
    return None


def row_identity(hasher, mid, row, columns=None):
    """Identity of a table row of autoruns / sigcheck / memory, or None if the row names no file."""
    cells = row.get("cells") if isinstance(row, dict) else None
    if not isinstance(cells, list):
        return None
    cols = list(columns or DEFAULT_COLUMNS.get(mid) or [])

    def cell(*names):
        i = _col(cols, *names)
        return cells[i] if i is not None and i < len(cells) and isinstance(cells[i], str) else ""

    if mid == "autoruns":
        path, sha = cell("Image Path"), cell("SHA-256", "SHA256")
        signer = cell("Signer")
        verified = signer[len("(Verified) "):].strip() if signer.startswith("(Verified) ") else None
        return Identity(hasher, path, sha, verified) if path else None
    if mid == "sigcheck":
        path, sha = cell("Path"), cell("SHA256", "SHA-256")
        return Identity(hasher, path, sha, None) if path else None
    if mid == "memory":
        path = cell("Path")
        return Identity(hasher, path, None, None) if path else None
    return None


class ExceptionEngine:
    def __init__(self, clock, hasher=None):
        self.clock = clock
        self.hasher = hasher or HashCache()
        self._by_rule = {}
        self._lock = threading.Lock()
        self.hooks_seen = {}  # hook name -> UTC ISO time of last call (proves server.py wiring)

    def load(self, exceptions):
        by_rule = {}
        for e in exceptions:
            by_rule.setdefault(e.rule_id, []).append(e)
        with self._lock:
            self._by_rule = {k: tuple(v) for k, v in by_rule.items()}

    def mark_hook(self, name):
        self.hooks_seen[name] = iso(self.clock.now())

    def _now(self):
        return iso(self.clock.now())

    def active(self):
        now = self._now()
        with self._lock:
            groups = list(self._by_rule.values())
        return [e for g in groups for e in g if not e.expires_at or e.expires_at > now]

    def has_active(self):
        return bool(self.active())

    def find(self, rule_id, identity):
        """The first active, unexpired exception for ``rule_id`` matching ``identity``, else None."""
        if not rule_id or identity is None:
            return None
        with self._lock:
            cands = self._by_rule.get(rule_id, ())
        if not cands:
            return None
        now = self._now()
        for e in cands:
            if e.expires_at and e.expires_at <= now:
                continue
            ok, _ = identity.check(e)
            if ok:
                return e
        return None
