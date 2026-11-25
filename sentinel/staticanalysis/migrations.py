"""Static-analysis schema (LEDGER §3 range 300-399). Foreign keys reference foundation tables or this package's own."""

_V300 = """
CREATE TABLE static_results (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    level TEXT NOT NULL,
    cache_key TEXT UNIQUE,
    parser_version TEXT NOT NULL,
    format TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    capabilities TEXT NOT NULL,
    error TEXT,
    limitations TEXT NOT NULL,
    strings_count INTEGER NOT NULL,
    imports_count INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX static_results_sha256 ON static_results(sha256);

CREATE TABLE static_strings (
    result_id TEXT NOT NULL REFERENCES static_results(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    file_offset INTEGER,
    encoding TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    length INTEGER NOT NULL,
    PRIMARY KEY (result_id, seq)
) WITHOUT ROWID;
CREATE INDEX static_strings_kind ON static_strings(result_id, kind, seq);

CREATE TABLE static_imports (
    result_id TEXT NOT NULL REFERENCES static_results(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    dll TEXT NOT NULL,
    name TEXT,
    ordinal INTEGER,
    delay INTEGER NOT NULL,
    PRIMARY KEY (result_id, seq)
) WITHOUT ROWID;

CREATE TABLE static_runs (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    result_id TEXT REFERENCES static_results(id),
    sha256 TEXT NOT NULL,
    level TEXT NOT NULL,
    status TEXT NOT NULL,
    cached INTEGER NOT NULL,
    signature TEXT,
    file_times TEXT,
    tools TEXT NOT NULL,
    error TEXT,
    limitations TEXT NOT NULL,
    evidence_refs TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    job_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX static_runs_artifact ON static_runs(artifact_id, created_at);

CREATE TABLE static_tools (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    version TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    rules_dir TEXT,
    rules_digest TEXT,
    configured_at TEXT NOT NULL,
    checked_at TEXT,
    updated_at TEXT NOT NULL
);
"""

MIGRATIONS = [(300, "static_core", _V300)]
