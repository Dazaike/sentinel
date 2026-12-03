"""Central action policy: which privileged actions exist, whether they need an approval, and who binds them.

Names are frozen in docs/integration/LEDGER.md §7. Owners attach binders with ``register_binder``; only the lead
adds names (``define``). Locked actions (``intel.binary_upload``) can never be enabled or approved.
"""
from dataclasses import dataclass, field
from typing import Callable, Optional

from .errors import FeatureUnavailable, NotFound
from .schema import check_schema

DEFAULT_TTL_S = 300
MAX_TTL_S = 900


@dataclass(frozen=True)
class Binding:
    """What an approval is bound to; returned by an action's binder.

    ``target_digest``: digest of the exact bytes/evidence/payload the action will use (e.g. artifact sha256,
    redacted payload digest, proposal revision digest). ``scope``: what the action may touch (e.g.
    ``"investigation:inv_…"``). ``destination``: provider/host for outbound actions. ``budget``: caps.
    ``config_revision``: None -> the current settings revision. ``preview``: shown to the user before confirming.
    """
    target_digest: str
    scope: str
    preview: dict = field(default_factory=dict)
    destination: Optional[str] = None
    budget: Optional[dict] = None
    config_revision: Optional[int] = None


@dataclass
class ActionSpec:
    name: str
    owner: str
    requires_approval: bool
    enabled: bool
    reason: str = ""
    locked: bool = False
    binder: Optional[Callable] = None  # binder(ctx, target: dict, params: dict) -> Binding
    params_schema: Optional[dict] = None
    ttl_s: int = DEFAULT_TTL_S

    def to_dict(self):
        return {"name": self.name, "owner": self.owner, "requires_approval": self.requires_approval,
                "enabled": self.enabled and not self.locked, "locked": self.locked, "reason": self.reason,
                "has_binder": self.binder is not None, "ttl_s": self.ttl_s}


# name: (owner, requires_approval, enabled, locked, reason)
DEFAULT_ACTIONS = {
    "ai.analyze_local": ("ai", False, True, False, ""),
    "ai.cloud_transfer": ("ai", True, True, False, ""),
    "ai.binary_transfer": ("ai", True, False, False, "Binary transfer to AI providers is disabled by default."),
    "intel.lookup": ("intel", True, True, False, ""),
    "intel.binary_upload": ("intel", True, False, True, "Uploading binaries to intelligence providers is not permitted."),
    "static.tool_run": ("staticanalysis", False, True, False, ""),
    "rules.accept": ("rules", True, True, False, ""),
    "rules.rollback": ("rules", True, True, False, ""),
    "deep.decompile": ("deep", False, True, False, ""),
    "deep.code_transfer": ("deep", True, False, False, "Decompiled code is never sent off this machine in this release."),
    "deep.reference_fetch": ("deep", True, False, False, "Official-source reference retrieval is not implemented in this release."),
    "sandbox.start": ("sandbox", True, True, False, ""),
    "sandbox.setup": ("sandbox", True, True, False, ""),
    "sandbox.cleanup": ("sandbox", True, True, False, ""),
    "history.baseline_approve": ("history", True, True, False, ""),
    "history.export_raw": ("history", True, True, False, ""),
    "history.storage_cleanup": ("history", True, True, False, ""),
    "lan.vendor_lookup": ("lan", True, True, False, ""),
}


class ActionPolicy:
    def __init__(self):
        self._actions = {name: ActionSpec(name, owner, req, en, reason, locked)
                         for name, (owner, req, en, locked, reason) in DEFAULT_ACTIONS.items()}

    def define(self, name, *, owner, requires_approval, enabled=True, reason="", locked=False):
        """Lead-only: add a new action name (record it in the ledger first)."""
        if name in self._actions:
            raise ValueError(f"action {name!r} already defined")
        self._actions[name] = ActionSpec(name, owner, requires_approval, enabled, reason, locked)

    def register_binder(self, name, binder, *, params_schema=None, ttl_s=None):
        """Owner hook: attach the function that computes an approval's binding for this action."""
        spec = self.get(name)
        if spec.locked:
            raise ValueError(f"action {name!r} is locked and cannot have a binder")
        if not spec.requires_approval:
            raise ValueError(f"action {name!r} does not require approval")
        if params_schema is not None:
            check_schema(params_schema)
        spec.binder, spec.params_schema = binder, params_schema
        if ttl_s is not None:
            spec.ttl_s = max(10, min(int(ttl_s), MAX_TTL_S))

    def set_enabled(self, name, enabled, reason=""):
        spec = self.get(name)
        if spec.locked and enabled:
            raise ValueError(f"action {name!r} is locked disabled")
        spec.enabled, spec.reason = bool(enabled), reason or spec.reason

    def get(self, name):
        spec = self._actions.get(name)
        if spec is None:
            raise NotFound(f"action {name}")
        return spec

    def ensure_enabled(self, name):
        """Raise feature_unavailable unless the action may run at all (approval is checked separately)."""
        spec = self.get(name)
        if spec.locked or not spec.enabled:
            raise FeatureUnavailable(name, spec.reason or "action is disabled")
        return spec

    def requires_approval(self, name):
        return self.get(name).requires_approval

    def list(self):
        return [s.to_dict() for s in sorted(self._actions.values(), key=lambda s: s.name)]
