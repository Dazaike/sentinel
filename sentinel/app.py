"""Composition root for /api/v1 (lead-owned after Wave 0; drafted by Agent 1).

``build_app(config, packages=[...])`` opens the database, applies every package's migrations in version order,
builds the foundation services into an ``AppContext``, reconciles interrupted jobs, then for each package calls
``init(ctx)``, ``register(router, ctx)`` and collects ``features(ctx)``. A package that fails to import, migrate,
init or register is disabled (its routes removed, its features reported unavailable); the rest keep working.
A foundation failure raises - server.py then answers /api/v1/* with 503 ``v1_unavailable`` and legacy endpoints
are unaffected either way.
"""
import hashlib
import importlib
import logging
import os

from sentinel import foundation
from sentinel.foundation.approvals import ApprovalService
from sentinel.foundation.artifacts import ArtifactService
from sentinel.foundation.audit import AuditLog
from sentinel.foundation.context import AppConfig, AppContext
from sentinel.foundation.credentials import CredentialStore, default_protector
from sentinel.foundation.db import Database
from sentinel.foundation.evidence import AnalysisRepo, EvidenceRepo, ObservationRepo
from sentinel.foundation.flags import FeatureRegistry
from sentinel.foundation.http import Api, Router
from sentinel.foundation.investigations import InvestigationService
from sentinel.foundation.jobs import JobManager
from sentinel.foundation.legacy import UnavailableLegacyBridge
from sentinel.foundation.outbound import SETTING as OUTBOUND_SETTING, OutboundClient
from sentinel.foundation.policy import ActionPolicy
from sentinel.foundation.redaction import Redactor
from sentinel.foundation.settings import SettingsStore
from sentinel.foundation.util import Clock, iso

log = logging.getLogger("sentinel.app")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# LEDGER §3: migration version ranges per package
PACKAGE_RANGES = {
    "sentinel.foundation": (1, 99), "sentinel.ai": (100, 199), "sentinel.intel": (200, 299),
    "sentinel.staticanalysis": (300, 399), "sentinel.rules": (400, 499), "sentinel.deep": (500, 599),
    "sentinel.sandbox": (600, 699), "sentinel.history": (700, 799), "sentinel.triage": (800, 899),
    "sentinel.mcpgate": (1000, 1099), "sentinel.lan": (1100, 1199),
}
# Feature packages composed in production, in merge order. The lead appends entries as packages are integrated.
DEFAULT_PACKAGES = ("sentinel.staticanalysis", "sentinel.deep", "sentinel.intel", "sentinel.ai", "sentinel.rules", "sentinel.sandbox",
                    "sentinel.history", "sentinel.triage", "sentinel.agent", "sentinel.lan", "sentinel.mcpgate")


def default_config(*, port, token, results_dir=None, **overrides):
    """Production config: data_dir = $SENTINEL_DATA_DIR or ``results_dir`` or ``<repo>/results``;
    dev origin from $SENTINEL_DEV_ORIGIN."""
    data_dir = os.environ.get("SENTINEL_DATA_DIR") or results_dir or os.path.join(ROOT, "results")
    overrides.setdefault("dev_origin", os.environ.get("SENTINEL_DEV_ORIGIN") or None)
    return AppConfig(data_dir=data_dir, port=port, token=token, **overrides)


class _ScopedRouter:
    """Router view handed to a package's ``register``: every route it adds is owned by that package."""

    def __init__(self, router, owner):
        self._r, self._owner = router, owner

    def add(self, method, path, handler, **kw):
        kw["owner"] = self._owner
        self._r.add(method, path, handler, **kw)

    def get(self, path, handler, **kw):
        self.add("GET", path, handler, **kw)

    def post(self, path, handler, **kw):
        self.add("POST", path, handler, **kw)


class App:
    def __init__(self, ctx, router, api):
        self.ctx, self.router, self.api = ctx, router, api

    def handle(self, handler):
        """Called by server.py for any /api/v1 path. True if handled (always, for /api/v1 paths)."""
        return self.api.handle(handler)

    def close(self, timeout=5.0):
        for name, svc in list(self.ctx.services.items()):  # package-owned threads (e.g. sandbox timeout watchdog)
            close = getattr(svc, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    log.warning("service %s failed to close", name)
        self.ctx.jobs.shutdown(timeout)
        self.ctx.db.close_all()


def _short(name):
    return name.rsplit(".", 1)[-1]


def _load_packages(packages, status):
    loaded = []
    for p in packages or ():
        name = p if isinstance(p, str) else getattr(p, "__name__", repr(p))
        try:
            mod = importlib.import_module(p) if isinstance(p, str) else p
        except Exception as e:  # noqa: BLE001
            log.warning("package %s failed to import: %s", name, type(e).__name__)
            status.append({"name": name, "ok": False, "error": f"import failed: {type(e).__name__}"})
            continue
        migs = list(getattr(mod, "MIGRATIONS", []) or [])
        lo, hi = PACKAGE_RANGES.get(name, (100, 10 ** 6))
        bad = [v for v, _, _ in migs if not lo <= v <= hi]
        if bad:
            status.append({"name": name, "ok": False, "error": f"migration versions {bad} outside {lo}-{hi}"})
            continue
        loaded.append((name, mod, migs))
    seen = {v for v, _, _ in foundation.MIGRATIONS}
    ok = []
    for name, mod, migs in sorted(loaded, key=lambda x: min([v for v, _, _ in x[2]] or [10 ** 6])):
        vs = {v for v, _, _ in migs}
        if vs & seen:
            status.append({"name": name, "ok": False, "error": f"duplicate migration versions {sorted(vs & seen)}"})
            continue
        seen |= vs
        ok.append((name, mod, migs))
    return ok


def build_app(config, packages=None, *, legacy=None, clock=None, resolver=None, transport=None, protector="default"):
    """Build the v1 app. ``packages``: module objects or dotted names (default ``DEFAULT_PACKAGES``).

    Test seams: ``legacy`` (LegacyBridge), ``clock``, ``resolver``/``transport`` (outbound), ``protector``
    (credential protector; ``"default"`` = DPAPI if available, ``None`` = credentials unavailable).
    """
    clock = clock or Clock()
    status = []
    pkgs = _load_packages(DEFAULT_PACKAGES if packages is None else packages, status)

    db = Database.in_dir(config.data_dir)
    # One consistent pre-upgrade copy per startup, only when an existing database has something pending (none on a
    # fresh install); old copies are pruned to the newest few.
    db.backup_before_upgrade([foundation.MIGRATIONS] + [migs for _, _, migs in pkgs])
    db.migrate(foundation.MIGRATIONS, backup=False)
    migrated = []
    for name, mod, migs in pkgs:
        try:
            db.migrate(migs, backup=False)
            migrated.append((name, mod))
        except Exception as e:  # noqa: BLE001
            log.warning("package %s migration failed: %s", name, e)
            status.append({"name": name, "ok": False, "error": f"migration failed: {type(e).__name__}"})

    redactor = Redactor.from_environment()
    audit = AuditLog(db, clock, redactor)
    settings = SettingsStore(db, clock, audit)
    settings.register(OUTBOUND_SETTING, schema={"type": "boolean"}, default=False,
                      description="Allow user-initiated outbound requests (AI cloud providers, intelligence lookups).")
    policy = ActionPolicy()
    session_digest = hashlib.sha256(config.token.encode("utf-8")).hexdigest()
    approvals = ApprovalService(db, clock, audit, policy, settings, session_digest)
    jobs = JobManager(db, clock, audit, light_workers=config.light_workers, heavy_workers=config.heavy_workers,
                      light_queue=config.light_queue, heavy_queue=config.heavy_queue, redactor=redactor)
    artifacts = ArtifactService(db, clock, audit, max_bytes=config.artifact_max_bytes, roots=config.artifact_roots)
    evidence = EvidenceRepo(db, clock)
    observations = ObservationRepo(db, clock)
    analyses = AnalysisRepo(db, clock)
    legacy = legacy or UnavailableLegacyBridge()
    investigations = InvestigationService(db, clock, audit, evidence, observations, artifacts, legacy)
    outbound = OutboundClient(settings, audit, resolver=resolver, transport=transport, reserved_local_ports=(config.port,))
    if protector == "default":
        prot, reason = default_protector()
    else:
        prot, reason = protector, (None if protector else "credential protection disabled")
    credentials = CredentialStore(db, clock, audit, prot, reason)
    features = FeatureRegistry()

    ctx = AppContext(config=config, clock=clock, db=db, redactor=redactor, audit=audit, settings=settings, policy=policy,
                     approvals=approvals, jobs=jobs, artifacts=artifacts, evidence=evidence, observations=observations,
                     investigations=investigations, analyses=analyses, outbound=outbound, credentials=credentials,
                     features=features, legacy=legacy, session_digest=session_digest, started_at=iso(clock.now()))
    approvals.ctx = ctx
    jobs.app = ctx
    ctx.packages = [{"name": "sentinel.foundation", "ok": True, "error": None}] + status

    jobs.reconcile()
    router = Router()
    foundation.register(router, ctx)
    features.add("foundation", lambda: foundation.features(ctx))

    for name, mod in migrated:
        short = _short(name)
        try:
            if hasattr(mod, "init"):
                mod.init(ctx)
            if hasattr(mod, "register"):
                mod.register(_ScopedRouter(router, name), ctx)
            if hasattr(mod, "features"):
                features.add(short, (lambda m: lambda: m.features(ctx))(mod))
            ctx.packages.append({"name": name, "ok": True, "error": None})
        except Exception as e:  # noqa: BLE001
            log.warning("package %s failed to initialize: %s", name, type(e).__name__)
            router.remove_owner(name)
            ctx.services.pop(short, None)
            ctx.packages.append({"name": name, "ok": False, "error": f"init/register failed: {type(e).__name__}"})
    for p in ctx.packages:
        if not p["ok"]:
            features.add(_short(p["name"]), (lambda p: lambda: {f"{_short(p['name'])}.package": {
                "available": False, "enabled": False, "reason": p["error"]}})(p))

    api = Api(ctx, router, token=config.token, port=config.port, dev_origin=config.dev_origin,
              sse_max_streams=config.sse_max_streams, sse_max_lifetime_s=config.sse_max_lifetime_s,
              sse_heartbeat_s=config.sse_heartbeat_s)
    if config.start_jobs:
        jobs.start()
    db.close_thread()
    return App(ctx, router, api)
