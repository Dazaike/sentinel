"""Home network inventory schema (versions 1100-1199, docs/integration/LEDGER.md §3)."""

LAN_CORE = """
CREATE TABLE lan_scans (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    job_id TEXT,
    subnet TEXT,
    interface TEXT NOT NULL DEFAULT '{}',
    device_count INTEGER NOT NULL DEFAULT 0,
    new_count INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX lan_scans_created ON lan_scans(created_at);
CREATE TABLE lan_devices (
    id TEXT PRIMARY KEY,
    mac TEXT NOT NULL,
    oui TEXT NOT NULL,
    randomized INTEGER NOT NULL,
    name TEXT,
    notes TEXT NOT NULL DEFAULT '',
    hostname TEXT,
    last_ip TEXT NOT NULL,
    open_ports TEXT NOT NULL DEFAULT '[]',
    is_self INTEGER NOT NULL DEFAULT 0,
    is_gateway INTEGER NOT NULL DEFAULT 0,
    online INTEGER NOT NULL DEFAULT 0,
    first_scan_id TEXT NOT NULL,
    last_scan_id TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE lan_oui_cache (
    oui TEXT PRIMARY KEY,
    vendor TEXT,
    looked_up_at TEXT NOT NULL
);
"""

MIGRATIONS = [(1100, "lan_core", LAN_CORE)]
