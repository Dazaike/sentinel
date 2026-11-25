"""AppConfig and AppContext: the dependency container handed to every package's ``init``/``register``/``features``."""
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class AppConfig:
    data_dir: str  # holds sentinel.db (+ backups/)
    port: int  # the legacy server's port (Host/Origin checks)
    token: str  # the per-run API token (same one server.py injects into the UI)
    dev_origin: Optional[str] = None  # e.g. "http://localhost:5173" (SENTINEL_DEV_ORIGIN)
    light_workers: int = 4  # AI and intel jobs are network-bound and can hold a worker for minutes
    heavy_workers: int = 1
    light_queue: int = 32
    heavy_queue: int = 4
    artifact_max_bytes: int = 512 * 1024 * 1024
    artifact_roots: Optional[list] = None  # None = any local drive path
    sse_max_streams: int = 4
    sse_max_lifetime_s: float = 600.0
    sse_heartbeat_s: float = 15.0
    start_jobs: bool = True  # start worker threads (tests may defer)


@dataclass
class AppContext:
    config: AppConfig
    clock: Any
    db: Any
    redactor: Any
    audit: Any
    settings: Any
    policy: Any
    approvals: Any
    jobs: Any
    artifacts: Any
    evidence: Any
    observations: Any
    investigations: Any
    analyses: Any
    outbound: Any
    credentials: Any
    features: Any
    legacy: Any
    session_digest: str
    started_at: str
    services: dict = field(default_factory=dict)  # "<pkg>" -> that package's service object(s)
    packages: list = field(default_factory=list)  # [{"name", "ok", "error"}] filled by build_app
