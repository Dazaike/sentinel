"""History package schema (ledger §3 range 700-799). Applied versions are never edited; add a new version instead.

Recorded observations (``hist_process``, ``hist_conn``, ``hist_event``, ``hist_coverage``, ``hist_scan``, ``hist_item``,
``hist_file_version``, ``hist_watch_hit``) are local history that retention cleanup may delete (approval
``history.storage_cleanup``). Baselines, the false-positive journal, replays and the export log are never deleted.
"""

HISTORY_CORE = """
CREATE TABLE hist_process (
    key TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    created TEXT,
    created_utc TEXT,
    identity_quality TEXT NOT NULL CHECK (identity_quality IN ('pid_created', 'pid_only')),
    name TEXT,
    path TEXT,
    path_norm TEXT,
    ppid INTEGER,
    parent_key TEXT,
    parent_certainty TEXT,
    sha256 TEXT,
    sha256_source TEXT,
    sig_status TEXT,
    signer TEXT,
    level INTEGER,
    flags TEXT NOT NULL DEFAULT '[]',
    excluded TEXT,
    suppressed TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    ended_at TEXT
);
CREATE INDEX hist_process_pid ON hist_process(pid, last_seen);
CREATE INDEX hist_process_path ON hist_process(path_norm, last_seen);
CREATE INDEX hist_process_sha ON hist_process(sha256);
CREATE INDEX hist_process_last ON hist_process(last_seen);
CREATE INDEX hist_process_parent ON hist_process(parent_key);

CREATE TABLE hist_conn (
    key TEXT PRIMARY KEY,
    proc_key TEXT,
    pid INTEGER,
    proto TEXT,
    la TEXT,
    lp INTEGER,
    ra TEXT,
    rp INTEGER,
    host TEXT,
    state TEXT,
    public INTEGER,
    level INTEGER,
    flags TEXT NOT NULL DEFAULT '[]',
    excluded TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX hist_conn_proc ON hist_conn(proc_key);
CREATE INDEX hist_conn_ra ON hist_conn(ra);
CREATE INDEX hist_conn_host ON hist_conn(host);
CREATE INDEX hist_conn_last ON hist_conn(last_seen);

CREATE TABLE hist_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    at TEXT,
    at_quality TEXT NOT NULL CHECK (at_quality IN ('observed', 'collected', 'estimated', 'missing')),
    recorded_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_key TEXT,
    pid INTEGER,
    proc_created TEXT,
    path_norm TEXT,
    sha256 TEXT,
    summary TEXT NOT NULL,
    data TEXT NOT NULL,
    digest TEXT NOT NULL
);
CREATE INDEX hist_event_subject ON hist_event(subject_key, seq);
CREATE INDEX hist_event_pid ON hist_event(pid);
CREATE INDEX hist_event_path ON hist_event(path_norm);
CREATE INDEX hist_event_sha ON hist_event(sha256);
CREATE INDEX hist_event_at ON hist_event(at);
CREATE INDEX hist_event_kind ON hist_event(kind, seq);
CREATE TRIGGER hist_event_no_update BEFORE UPDATE ON hist_event
BEGIN SELECT RAISE(ABORT, 'recorded events are immutable'); END;

CREATE TABLE hist_file_version (
    path_norm TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    signer TEXT,
    sig_status TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    seen_count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (path_norm, sha256)
);
CREATE INDEX hist_file_version_sha ON hist_file_version(sha256);
CREATE INDEX hist_file_version_last ON hist_file_version(path_norm, last_seen);

CREATE TABLE hist_scan (
    id TEXT PRIMARY KEY,
    module TEXT NOT NULL,
    status TEXT,
    started TEXT,
    finished TEXT,
    finished_raw TEXT,
    error TEXT,
    ran_elevated INTEGER,
    flag_counts TEXT NOT NULL,
    item_count INTEGER NOT NULL,
    items_truncated INTEGER NOT NULL DEFAULT 0,
    digest TEXT NOT NULL,
    source TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    UNIQUE (module, digest)
);
CREATE INDEX hist_scan_module ON hist_scan(module, finished);

CREATE TABLE hist_item (
    module TEXT NOT NULL,
    key TEXT NOT NULL,
    category TEXT NOT NULL,
    data TEXT NOT NULL,
    digest TEXT NOT NULL,
    path_norm TEXT,
    sha256 TEXT,
    signer TEXT,
    level INTEGER,
    flags TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    last_scan_id TEXT,
    PRIMARY KEY (module, key)
);
CREATE INDEX hist_item_category ON hist_item(category, last_seen);
CREATE INDEX hist_item_path ON hist_item(path_norm);
CREATE INDEX hist_item_sha ON hist_item(sha256);

CREATE TABLE hist_coverage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    start TEXT NOT NULL,
    end TEXT NOT NULL,
    ticks INTEGER NOT NULL,
    errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX hist_coverage_source ON hist_coverage(source, end);

CREATE TABLE hist_baseline (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('draft', 'approved', 'superseded')),
    scope TEXT NOT NULL,
    window_days INTEGER NOT NULL,
    items TEXT NOT NULL,
    item_count INTEGER NOT NULL,
    counts TEXT NOT NULL,
    digest TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    limitations TEXT NOT NULL,
    created_at TEXT NOT NULL,
    approved_at TEXT,
    approval_id TEXT,
    superseded_by TEXT,
    UNIQUE (name, version)
);
CREATE INDEX hist_baseline_status ON hist_baseline(status, created_at);
CREATE TRIGGER hist_baseline_content_immutable BEFORE UPDATE OF items, digest, scope, name, version ON hist_baseline
BEGIN SELECT RAISE(ABORT, 'baseline content is immutable; create a new version'); END;
CREATE TRIGGER hist_baseline_no_delete BEFORE DELETE ON hist_baseline
BEGIN SELECT RAISE(ABORT, 'baselines are never deleted'); END;

CREATE TABLE hist_baseline_compare (
    id TEXT PRIMARY KEY,
    baseline_id TEXT NOT NULL REFERENCES hist_baseline(id),
    investigation_id TEXT REFERENCES investigations(id),
    evidence_id TEXT,
    result TEXT NOT NULL,
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX hist_baseline_compare_baseline ON hist_baseline_compare(baseline_id, created_at);

CREATE TABLE hist_watchlist (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('sha256', 'path', 'name', 'ip', 'host', 'port', 'signer')),
    value TEXT NOT NULL,
    value_norm TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX hist_watchlist_active ON hist_watchlist(deleted_at, kind);

CREATE TABLE hist_watch_hit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    watchlist_id TEXT NOT NULL REFERENCES hist_watchlist(id),
    at TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_key TEXT NOT NULL,
    summary TEXT NOT NULL,
    data TEXT NOT NULL,
    retroactive INTEGER NOT NULL DEFAULT 0,
    UNIQUE (watchlist_id, subject_key)
);
CREATE INDEX hist_watch_hit_at ON hist_watch_hit(at);

CREATE TABLE hist_fp_review (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    investigation_id TEXT REFERENCES investigations(id),
    subject TEXT NOT NULL,
    rule_id TEXT,
    decision TEXT NOT NULL,
    note TEXT NOT NULL,
    evidence_refs TEXT NOT NULL,
    supersedes TEXT,
    actor TEXT NOT NULL,
    request_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX hist_fp_review_inv ON hist_fp_review(investigation_id, seq);
CREATE TRIGGER hist_fp_review_no_update BEFORE UPDATE ON hist_fp_review
BEGIN SELECT RAISE(ABORT, 'the false-positive journal is append-only'); END;
CREATE TRIGGER hist_fp_review_no_delete BEFORE DELETE ON hist_fp_review
BEGIN SELECT RAISE(ABORT, 'the false-positive journal is append-only'); END;

CREATE TABLE hist_replay (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    mode TEXT NOT NULL CHECK (mode IN ('rules', 'ai')),
    status TEXT NOT NULL,
    job_id TEXT,
    original TEXT NOT NULL,
    replayed TEXT,
    comparison TEXT,
    versions TEXT NOT NULL,
    limitations TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX hist_replay_inv ON hist_replay(investigation_id, created_at);
CREATE TRIGGER hist_replay_original_immutable BEFORE UPDATE OF original, investigation_id, mode ON hist_replay
BEGIN SELECT RAISE(ABORT, 'replay originals are immutable'); END;
CREATE TRIGGER hist_replay_final BEFORE UPDATE ON hist_replay WHEN OLD.completed_at IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'completed replays are immutable'); END;
CREATE TRIGGER hist_replay_no_delete BEFORE DELETE ON hist_replay
BEGIN SELECT RAISE(ABORT, 'replays are never deleted'); END;

CREATE TABLE hist_export (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    format TEXT NOT NULL,
    include_raw INTEGER NOT NULL,
    redacted INTEGER NOT NULL,
    approval_id TEXT,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""

MIGRATIONS = [
    (700, "history_core", HISTORY_CORE),
]
