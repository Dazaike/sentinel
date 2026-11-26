"""Sandbox package schema (ledger §3 range 600-699). Applied versions are never edited; add a new version instead."""

SANDBOX_CORE = """
CREATE TABLE sandbox_preflights (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    backend_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    artifact_sha256 TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    config TEXT NOT NULL,
    checks TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('blocked', 'ready')),
    blockers TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX sandbox_preflights_created ON sandbox_preflights(created_at);

CREATE TABLE sandbox_sessions (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    preflight_id TEXT NOT NULL UNIQUE REFERENCES sandbox_preflights(id),
    backend_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    artifact_sha256 TEXT NOT NULL,
    config_digest TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    duration_s INTEGER NOT NULL,
    timeout_behavior TEXT NOT NULL CHECK (timeout_behavior IN ('stop_session')),
    network TEXT NOT NULL CHECK (network IN ('off')),
    state TEXT NOT NULL CHECK (state IN ('prepared', 'awaiting_approval', 'starting', 'running', 'stopping', 'stopped',
        'timed_out', 'failed', 'interrupted', 'cleanup_pending', 'cleaned', 'blocked')),
    state_reason TEXT,
    blockers TEXT NOT NULL,
    sandbox_ref TEXT,
    collector_cursor TEXT,
    source_seq INTEGER,
    started_at TEXT,
    deadline_at TEXT,
    ended_at TEXT,
    reconciled_at TEXT,
    preserve_events INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX sandbox_sessions_state ON sandbox_sessions(state, created_at);

CREATE TABLE sandbox_transitions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sandbox_sessions(id),
    from_state TEXT,
    to_state TEXT NOT NULL,
    reason TEXT,
    actor TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE INDEX sandbox_transitions_session ON sandbox_transitions(session_id, seq);
CREATE TRIGGER sandbox_transitions_no_update BEFORE UPDATE ON sandbox_transitions
BEGIN SELECT RAISE(ABORT, 'sandbox_transitions is append-only'); END;
CREATE TRIGGER sandbox_transitions_no_delete BEFORE DELETE ON sandbox_transitions
BEGIN SELECT RAISE(ABORT, 'sandbox_transitions is append-only'); END;

CREATE TABLE sandbox_events (
    session_id TEXT NOT NULL REFERENCES sandbox_sessions(id),
    seq INTEGER NOT NULL,
    id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('successful', 'blocked', 'missing', 'inferred')),
    at TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE TRIGGER sandbox_events_no_update BEFORE UPDATE ON sandbox_events
BEGIN SELECT RAISE(ABORT, 'sandbox_events are immutable'); END;

CREATE TABLE sandbox_gaps (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sandbox_sessions(id),
    category TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL,
    lost_count INTEGER,
    from_at TEXT,
    to_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX sandbox_gaps_session ON sandbox_gaps(session_id, created_at);

CREATE TABLE sandbox_reports (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL UNIQUE REFERENCES sandbox_sessions(id),
    data TEXT NOT NULL,
    digest TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(id),
    created_at TEXT NOT NULL
);
CREATE TRIGGER sandbox_reports_no_update BEFORE UPDATE ON sandbox_reports
BEGIN SELECT RAISE(ABORT, 'sandbox_reports are immutable'); END;
"""

MIGRATIONS = [(600, "sandbox_core", SANDBOX_CORE)]
