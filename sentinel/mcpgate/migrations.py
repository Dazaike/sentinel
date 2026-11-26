"""MCP gate schema (versions 1000-1099)."""

MCP_CORE = """
CREATE TABLE mcp_calls (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    client_name TEXT NOT NULL,
    client_version TEXT,
    transport TEXT NOT NULL,
    session_id TEXT,
    tool TEXT NOT NULL,
    tier TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'ok', 'error', 'denied', 'approval_required', 'cancelled', 'timeout', 'interrupted')),
    args TEXT NOT NULL DEFAULT '{}',
    result_preview TEXT,
    summary TEXT,
    error_code TEXT,
    duration_ms INTEGER,
    finished_at TEXT
);
CREATE INDEX mcp_calls_ts ON mcp_calls(ts);
CREATE INDEX mcp_calls_tool ON mcp_calls(tool, ts);

CREATE TABLE mcp_pending (
    id TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '{}',
    args_digest TEXT NOT NULL,
    approval_request TEXT,
    approval_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed', 'expired')),
    client_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    consumed_at TEXT
);
CREATE INDEX mcp_pending_status ON mcp_pending(status, created_at);

CREATE TABLE mcp_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('info', 'warn', 'error')),
    source TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE mcp_clients (
    key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT,
    transport TEXT NOT NULL,
    session_id TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    calls INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX mcp_clients_seen ON mcp_clients(last_seen);
"""

MIGRATIONS = [(1000, "mcp_core", MCP_CORE)]
