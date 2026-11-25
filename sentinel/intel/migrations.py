"""Intel schema (versions 200-299, docs/integration/LEDGER.md §3). Foreign keys reference foundation tables only."""

V200_INTEL_CORE = """
CREATE TABLE intel_sources (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    provider TEXT NOT NULL,
    url TEXT,
    title TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    published_at TEXT,
    excerpt TEXT NOT NULL,
    digest TEXT NOT NULL,
    trust_class TEXT NOT NULL CHECK (trust_class = 'external_claim'),
    dedupe_key TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE INDEX intel_sources_provider ON intel_sources(provider, retrieved_at);

CREATE TABLE intel_source_refs (
    source_id TEXT NOT NULL REFERENCES intel_sources(id),
    evidence_id TEXT NOT NULL REFERENCES evidence(id),
    PRIMARY KEY (source_id, evidence_id)
);

CREATE TABLE intel_cache (
    key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'not_found')),
    assessment TEXT NOT NULL,
    summary TEXT NOT NULL,
    source_ids TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX intel_cache_indicator ON intel_cache(indicator_type, indicator_value);
CREATE INDEX intel_cache_fetched ON intel_cache(fetched_at);

CREATE TABLE intel_research (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    status TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    job_id TEXT,
    approval_id TEXT UNIQUE,
    request TEXT NOT NULL,
    items TEXT NOT NULL,
    contradictions TEXT NOT NULL,
    limitations TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX intel_research_created ON intel_research(created_at);
"""

MIGRATIONS = [
    (200, "intel_core", V200_INTEL_CORE),
]
