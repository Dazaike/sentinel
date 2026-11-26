"""Deep-analysis schema (LEDGER §3 range 500-599). Foreign keys reference foundation tables or this package's own."""

_V500 = """
CREATE TABLE deep_tools (
    id TEXT PRIMARY KEY,
    install_dir TEXT NOT NULL,
    headless_path TEXT NOT NULL,
    pins TEXT NOT NULL,
    pin_digest TEXT NOT NULL,
    version TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    configured_at TEXT NOT NULL,
    checked_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE deep_decompilations (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    cached INTEGER NOT NULL,
    data_id TEXT,
    cache_key TEXT,
    tool TEXT NOT NULL,
    tool_version TEXT,
    tool_digest TEXT,
    script_sha256 TEXT,
    settings TEXT NOT NULL,
    program TEXT,
    function_count INTEGER NOT NULL,
    pseudocode_count INTEGER NOT NULL,
    truncated INTEGER NOT NULL,
    run TEXT,
    error TEXT,
    limitations TEXT NOT NULL,
    evidence_refs TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    job_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX deep_decompilations_artifact ON deep_decompilations(artifact_id, created_at);
CREATE INDEX deep_decompilations_cache ON deep_decompilations(cache_key);

CREATE TABLE deep_functions (
    decomp_id TEXT NOT NULL REFERENCES deep_decompilations(id),
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    address TEXT NOT NULL,
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    is_thunk INTEGER NOT NULL,
    xrefs_in INTEGER NOT NULL,
    xrefs_out INTEGER NOT NULL,
    signature TEXT,
    calls TEXT NOT NULL,
    called_by TEXT NOT NULL,
    imports TEXT NOT NULL,
    strings TEXT NOT NULL,
    capability_links TEXT NOT NULL,
    pseudocode TEXT,
    pseudocode_truncated INTEGER NOT NULL,
    PRIMARY KEY (decomp_id, id)
) WITHOUT ROWID;
CREATE INDEX deep_functions_seq ON deep_functions(decomp_id, seq);

CREATE TABLE deep_references (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    sha256 TEXT NOT NULL,
    provenance TEXT NOT NULL,
    provenance_digest TEXT NOT NULL,
    signature TEXT NOT NULL,
    registered_at TEXT NOT NULL
);
CREATE INDEX deep_references_artifact ON deep_references(artifact_id, provenance_digest);

CREATE TABLE deep_comparisons (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(id),
    reference_id TEXT NOT NULL REFERENCES deep_references(id),
    artifact_sha256 TEXT NOT NULL,
    reference_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    cached INTEGER NOT NULL,
    cache_key TEXT,
    comparability TEXT,
    reasons TEXT NOT NULL,
    metrics TEXT NOT NULL,
    changes TEXT NOT NULL,
    inputs TEXT NOT NULL,
    error TEXT,
    limitations TEXT NOT NULL,
    evidence_refs TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    job_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX deep_comparisons_artifact ON deep_comparisons(artifact_id, created_at);
CREATE INDEX deep_comparisons_cache ON deep_comparisons(cache_key);
"""

MIGRATIONS = [(500, "deep_core", _V500)]
