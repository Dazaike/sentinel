"""MCP resources (``sentinel://...``). Every read is authorized, audited and enveloped through the runtime as the
pseudo tool ``resources.read``, so it can be disabled in Settings like any tool.
"""
from sentinel.mcpgate.catalog import CATALOG, RESOURCES_READ

from . import envelope as E
from . import tools_analysis, tools_investigation, tools_live, tools_modules
from .runtime import ToolEntry, run_tool

EXPORT_CAP = 9 * 1024 * 1024  # Sentinel refuses reports over 8 MiB


def baseline(c, bid):
    b = c.v1("GET", f"/baselines/{tools_investigation.ident(bid, 'snapshot id')}")
    return E.ok(f"Baseline {bid}: {b.get('status')}", b)


def export_json(c, iid):
    r = c.v1("POST", f"/investigations/{tools_investigation.ident(iid, 'investigation id')}/export", {"format": "json", "include_raw": False}, timeout=60)
    return E.ok(f"Redacted JSON report of {iid}, {r.get('size')} bytes", {"export_content": r.get("content") or "", "sha256": r.get("sha256")})


def register(mcp, client):
    """Register the sentinel:// resources on ``mcp``."""
    T, I, A, M = tools_live, tools_investigation, tools_analysis, tools_modules

    async def read(uri, producer, raw_key=None):
        entry = ToolEntry(RESOURCES_READ, lambda c, **_: producer(c), CATALOG[RESOURCES_READ], [], False,
                          {"export_content": EXPORT_CAP} if raw_key else None)
        env = await run_tool(entry, client, mcp.get_context(), {"uri": uri})
        if not env.get("ok"):
            raise ValueError((env.get("error") or {}).get("message") or "resource read failed")
        return env["data"][raw_key] if raw_key else E.to_text(env)

    def add(uri, name, description, producer, raw_key=None):
        @mcp.resource(uri, name=name, description=description, mime_type="application/json")
        async def fixed():
            return await read(uri, producer, raw_key)
        return fixed

    add("sentinel://status", "status", "System status: Defender, elevation, process and connection counts by risk level.", T.get_system_status)
    add("sentinel://policy", "policy", "What this MCP client may call under the current profile.", I.get_mcp_policy)
    add("sentinel://investigations", "investigations", "Investigations (first page).", I.list_investigations)
    add("sentinel://findings", "findings", "Everything Sentinel currently flags, with severity and basis.", A.list_findings)
    add("sentinel://snapshots", "snapshots", "Saved baselines (first page).", I.list_snapshots)
    add("sentinel://scans", "scans", "Scan modules and their last run status.", M.list_scan_modules)
    add("sentinel://audit", "audit", "Most recent audit log entries.", I.list_audit_log)
    add("sentinel://agent/runs", "agent_runs", "Autonomous agent runs (first page).", I.list_agent_runs)

    @mcp.resource("sentinel://investigations/{id}", name="investigation", description="One investigation.", mime_type="application/json")
    async def investigation(id: str):
        return await read(f"sentinel://investigations/{id}", lambda c: I.get_investigation(c, id))

    @mcp.resource("sentinel://investigations/{id}/evidence", name="investigation_evidence", description="Evidence of an investigation (first page).",
                  mime_type="application/json")
    async def investigation_evidence(id: str):
        return await read(f"sentinel://investigations/{id}/evidence", lambda c: I.list_evidence(c, id))

    @mcp.resource("sentinel://investigations/{id}/export", name="investigation_export",
                  description="Complete redacted JSON report of an investigation (never includes raw sample content).", mime_type="application/json")
    async def investigation_export(id: str):
        return await read(f"sentinel://investigations/{id}/export", lambda c: export_json(c, id), raw_key="export_content")

    @mcp.resource("sentinel://snapshots/{id}", name="snapshot", description="One baseline.", mime_type="application/json")
    async def snapshot(id: str):
        return await read(f"sentinel://snapshots/{id}", lambda c: baseline(c, id))

    @mcp.resource("sentinel://scans/{module_id}", name="scan", description="Stored result of one scan module.", mime_type="application/json")
    async def scan(module_id: str):
        return await read(f"sentinel://scans/{module_id}", lambda c: M.get_scan_result(c, module_id))
