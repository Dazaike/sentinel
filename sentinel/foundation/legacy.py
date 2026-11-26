"""Read-only adapter onto the legacy server.py state. v1 code never touches server.py globals directly.

Every method returns a deep copy taken under the legacy lock, so callers can never mutate live state.
"""
import copy
from typing import Protocol, runtime_checkable

from .errors import FeatureUnavailable


@runtime_checkable
class LegacyBridge(Protocol):
    def live_snapshot(self) -> dict:
        """``{"procs": [...], "conns": [...], "consent": [...], "ts": epoch_seconds, "error": str|None, "defender": {...}}``"""

    def module_ids(self) -> list:
        """Scan module ids in display order."""

    def module_detail(self, mid: str):
        """Legacy ``module_detail(mid)`` (finding exclusions applied) or None for an unknown module."""

    def module_raw(self, mid: str):
        """Stored scan result for ``mid`` with NO exclusions applied (excluded flags/rows included) or None."""

    def exclusions(self) -> list:
        """Copy of the exclusion list (``results/exclusions.json`` entries)."""

    def rules_source(self) -> dict:
        """``{"text_rules": [(section_re, line_re, sev, why), ...], "sev": {...}, "functions": {name: callable}}``"""

    def server_info(self) -> dict:
        """``{"port": int, "elevated": bool, "modules": [...]}``"""


class ServerLegacyBridge:
    """Bridge backed by the running server.py module (pass ``sys.modules[__name__]`` from server.py)."""

    FUNCTIONS = ("assess_proc", "assess_conn", "flag_text", "judge_vt", "staging_grade", "csv_table", "hollows_table",
                 "level", "excl_for_proc", "excl_for_conn", "excl_for_finding", "row_key")

    def __init__(self, server_module):
        self._s = server_module

    def live_snapshot(self):
        s = self._s
        with s.LOCK:
            return copy.deepcopy(s.LIVE)

    def module_ids(self):
        return [m["id"] for m in self._s.MODULES]

    def module_detail(self, mid):
        s = self._s
        if mid not in s.MOD_BY_ID:
            return None
        with s.EXCL_LOCK:
            return copy.deepcopy(s.module_detail(mid))

    def module_raw(self, mid):
        s = self._s
        if mid not in s.MOD_BY_ID:
            return None
        r = s.RES.get(mid)  # dict(r) is an atomic C-level copy; a running module may be adding keys meanwhile
        return copy.deepcopy(dict(r)) if r is not None else None

    def exclusions(self):
        s = self._s
        with s.EXCL_LOCK:
            return copy.deepcopy(s.EXCL)

    def rules_source(self):
        s = self._s
        return {"text_rules": list(s.RULES), "sev": dict(s.SEV),
                "functions": {name: getattr(s, name) for name in self.FUNCTIONS if hasattr(s, name)}}

    def mcp_selftest(self, tool, args):
        return self._s.mcp_selftest(tool, args)

    def server_info(self):
        s = self._s
        return {"port": s.PORT, "elevated": bool(s.ELEVATED), "modules": self.module_ids()}


class UnavailableLegacyBridge:
    """Used when no legacy server is attached: every call raises feature_unavailable."""

    def __init__(self, reason="legacy monitor is not attached"):
        self.reason = reason

    def _fail(self, *a, **kw):
        raise FeatureUnavailable("legacy", self.reason)

    live_snapshot = module_ids = module_detail = module_raw = exclusions = rules_source = server_info = _fail
