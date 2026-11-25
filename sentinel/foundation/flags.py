"""Feature availability flags. Each flag is ``{"available": bool, "enabled": bool, "reason": str}``."""
import logging

log = logging.getLogger("sentinel.features")


class FeatureRegistry:
    def __init__(self):
        self._providers = []  # (owner, callable -> dict[name, flag])

    def add(self, owner, provider):
        """``provider()`` returns ``{flag_name: {"available", "enabled", "reason"}}``; evaluated on every snapshot."""
        self._providers.append((owner, provider))

    def snapshot(self):
        out = {}
        for owner, provider in self._providers:
            try:
                flags = provider() or {}
            except Exception as e:  # noqa: BLE001 - one broken package must not hide the others
                log.warning("feature provider %s failed: %s", owner, type(e).__name__)
                out[f"{owner}.features"] = {"available": False, "enabled": False, "reason": "feature check failed", "owner": owner}
                continue
            for name, flag in flags.items():
                out[name] = {"available": bool(flag.get("available")), "enabled": bool(flag.get("enabled")) and bool(flag.get("available")),
                             "reason": str(flag.get("reason") or ""), "owner": owner}
        return dict(sorted(out.items()))

    def is_enabled(self, name):
        f = self.snapshot().get(name)
        return bool(f and f["available"] and f["enabled"])
