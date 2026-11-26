"""AI package schema (versions 100-199, LEDGER §3). Foreign keys reference foundation tables only."""

V100_AI_CORE = """
CREATE TABLE ai_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'openai_compatible',
    endpoint TEXT NOT NULL,
    locality TEXT NOT NULL CHECK (locality IN ('local', 'cloud')),
    default_model TEXT,
    models TEXT,
    models_fetched_at TEXT,
    timeout_s REAL NOT NULL,
    max_output_tokens INTEGER NOT NULL,
    input_per_mtok REAL,
    output_per_mtok REAL,
    json_mode INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- AI-specific metadata for rows in the foundation `analyses` table (one row per AI analysis).
CREATE TABLE ai_analyses (
    analysis_id TEXT PRIMARY KEY REFERENCES analyses(id),
    kind TEXT NOT NULL,
    investigation_id TEXT REFERENCES investigations(id),
    provider_id TEXT,
    provider_name TEXT,
    locality TEXT,
    model TEXT,
    mode TEXT,
    prompt_version TEXT NOT NULL,
    output_schema_version INTEGER NOT NULL,
    context_digest TEXT,
    cache_key TEXT,
    cached INTEGER NOT NULL DEFAULT 0,
    cache_source_id TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL,
    price_known INTEGER NOT NULL DEFAULT 0,
    usage_estimated INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    failure TEXT,
    validation TEXT,
    transfer TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX ai_analyses_investigation ON ai_analyses(investigation_id, created_at);
CREATE INDEX ai_analyses_kind ON ai_analyses(kind, created_at);

-- Cache: key = context digest + provider + model + prompt/schema version + config digest + operation.
CREATE TABLE ai_cache (
    cache_key TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(id),
    created_at TEXT NOT NULL
);

-- One row per provider HTTP call (analyses, retries, connection tests, model discovery). Never prompts or keys.
CREATE TABLE ai_calls (
    id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    locality TEXT NOT NULL,
    model TEXT,
    purpose TEXT NOT NULL,
    analysis_id TEXT,
    job_id TEXT,
    status TEXT NOT NULL,
    http_status INTEGER,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL,
    price_known INTEGER NOT NULL DEFAULT 0,
    usage_estimated INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX ai_calls_created ON ai_calls(created_at);
CREATE INDEX ai_calls_provider ON ai_calls(provider_id, model, created_at);

CREATE TABLE ai_chat_messages (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'answered', 'failed')),
    in_reply_to TEXT,
    job_id TEXT,
    analysis_id TEXT,
    provider_id TEXT,
    model TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX ai_chat_investigation ON ai_chat_messages(investigation_id, created_at);

-- A consumed ai.cloud_transfer approval may back exactly one AI job.
CREATE TABLE ai_approval_uses (
    approval_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

V101_REASONING = """
-- Reasoning level used/returned for an analysis: JSON {requested, applied, effort, reason, text, text_truncated, tokens}.
-- NULL on rows created before reasoning levels existed.
ALTER TABLE ai_analyses ADD COLUMN reasoning TEXT;
"""

MIGRATIONS = [(100, "ai_core", V100_AI_CORE), (101, "ai_reasoning", V101_REASONING)]
