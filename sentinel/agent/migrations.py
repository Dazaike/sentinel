"""Agent schema (versions 900-999, docs/integration/LEDGER.md §3)."""

AGENT_CORE = """
CREATE TABLE agent_runs (
    id TEXT PRIMARY KEY,
    investigation_id TEXT REFERENCES investigations(id),
    task TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'interrupted')),
    job_id TEXT,
    output TEXT NOT NULL DEFAULT '',
    exit_code INTEGER,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX agent_runs_inv ON agent_runs(investigation_id, created_at);
"""

MIGRATIONS = [(900, "agent_core", AGENT_CORE)]
