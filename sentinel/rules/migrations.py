"""Rules package schema (ledger §3 range 400-499). Applied versions are never edited; add a new version instead."""

RULES_CORE = """
CREATE TABLE rule_proposals (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    revision TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'previewed', 'accepted', 'rejected', 'expired', 'rolled_back', 'unsupported')),
    type TEXT NOT NULL,
    rule_id TEXT,
    sha256 TEXT,
    proposal TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('user', 'model')),
    analysis_id TEXT,
    investigation_id TEXT REFERENCES investigations(id),
    evidence_refs TEXT NOT NULL,
    validation TEXT NOT NULL,
    verification TEXT NOT NULL,
    baseline_severity TEXT,
    rule_revision TEXT NOT NULL,
    exception_id TEXT,
    decision_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX rule_proposals_status ON rule_proposals(status, created_at);
CREATE INDEX rule_proposals_investigation ON rule_proposals(investigation_id);

CREATE TABLE rule_previews (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    proposal_id TEXT NOT NULL,
    proposal_revision TEXT NOT NULL,
    rule_revision TEXT NOT NULL,
    result TEXT NOT NULL,
    digest TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX rule_previews_proposal ON rule_previews(proposal_id, created_at);

CREATE TABLE rule_exceptions (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    proposal_id TEXT NOT NULL,
    proposal_revision TEXT NOT NULL,
    preview_id TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('rule_exception', 'severity_adjustment')),
    rule_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    path TEXT,
    signer TEXT,
    new_severity TEXT,
    baseline_severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'rolled_back')),
    investigation_id TEXT REFERENCES investigations(id),
    rule_revision_before TEXT NOT NULL,
    rule_revision_after TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ended_at TEXT,
    end_reason TEXT,
    rollback_approval_id TEXT
);
CREATE INDEX rule_exceptions_status ON rule_exceptions(status, expires_at);
CREATE INDEX rule_exceptions_rule ON rule_exceptions(rule_id, sha256);

CREATE TABLE rule_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    at TEXT NOT NULL,
    type TEXT NOT NULL,
    proposal_id TEXT,
    exception_id TEXT,
    rule_id TEXT,
    sha256 TEXT,
    rule_revision TEXT,
    actor TEXT NOT NULL,
    request_id TEXT,
    details TEXT NOT NULL
);
CREATE INDEX rule_events_type ON rule_events(type, seq);
CREATE TRIGGER rule_events_no_update BEFORE UPDATE ON rule_events
BEGIN SELECT RAISE(ABORT, 'rule events are append-only'); END;
CREATE TRIGGER rule_events_no_delete BEFORE DELETE ON rule_events
BEGIN SELECT RAISE(ABORT, 'rule events are append-only'); END;
"""

MIGRATIONS = [
    (400, "rules_core", RULES_CORE),
]
