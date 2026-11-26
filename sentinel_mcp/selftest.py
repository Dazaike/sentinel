"""End-to-end self-test used by Settings -> MCP server -> Test: spawns a real stdio server and drives it with the SDK client
(initialize, tools/list, resources/list, prompts/list, one tools/call). Never raises; always returns a result dict."""
import json
import os
import sys
import time

try:
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
except ImportError:
    print("Install the MCP SDK: pip install -r requirements-mcp.txt", file=sys.stderr)
    raise SystemExit(2)

from .client import REPO, python_exe

TOTAL_TIMEOUT_S = 60
PREVIEW_CHARS = 1500


async def _steps(sentinel_port, token, tool, args, steps, summary):
    env = {"SENTINEL_PORT": str(sentinel_port), "SENTINEL_MCP_CLIENT": "sentinel-selftest"}
    if token:
        env["SENTINEL_TOKEN"] = token
    params = StdioServerParameters(command=python_exe(), args=[os.path.join(REPO, "mcp_server.py")], env=env, cwd=REPO)

    async def step(name, coro_fn):
        t0 = time.monotonic()
        try:
            detail = await coro_fn()
            steps.append({"name": name, "ok": True, "ms": int((time.monotonic() - t0) * 1000), "detail": detail})
            return True
        except Exception as e:  # noqa: BLE001 - a failed step is the result, not a crash
            steps.append({"name": name, "ok": False, "ms": int((time.monotonic() - t0) * 1000), "detail": f"{type(e).__name__}: {e}"})
            return False

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            async def init():
                r = await session.initialize()
                return f"protocol {r.protocolVersion}, server {r.serverInfo.name} {r.serverInfo.version}"

            async def tools_list():
                r = await session.list_tools()
                summary["tools_listed"] = len(r.tools)
                return f"{len(r.tools)} tools visible to this client"

            async def resources_list():
                r = await session.list_resources()
                t = await session.list_resource_templates()
                return f"{len(r.resources)} resources, {len(t.resourceTemplates)} templates"

            async def prompts_list():
                r = await session.list_prompts()
                return f"{len(r.prompts)} prompts"

            async def call():
                r = await session.call_tool(tool, args)
                text = json.dumps(r.structuredContent, ensure_ascii=False) if r.structuredContent is not None else "".join(
                    getattr(b, "text", "") for b in r.content)
                summary["tool_result_preview"] = text[:PREVIEW_CHARS]
                if r.isError:
                    raise RuntimeError(f"{tool} returned an error: {text[:300]}")
                return f"{tool} ok"

            if not await step("spawn+initialize", init):
                return
            await step("tools/list", tools_list)
            await step("resources/list", resources_list)
            await step("prompts/list", prompts_list)
            t0 = time.monotonic()
            await step(f"tools/call {tool}", call)
            steps[-1]["ms"] = int((time.monotonic() - t0) * 1000)


async def _run(sentinel_port, token, tool, args, steps, summary):
    with anyio.fail_after(TOTAL_TIMEOUT_S):
        await _steps(sentinel_port, token, tool, args, steps, summary)


def run(sentinel_port, token, tool, args):
    """-> ``{ok, steps:[{name, ok, ms, detail}], tools_listed, tool_result_preview}``"""
    steps, summary = [], {"tools_listed": 0, "tool_result_preview": None}
    try:
        anyio.run(_run, sentinel_port, token, tool, args or {}, steps, summary)
    except BaseException as e:  # noqa: BLE001 - includes timeouts and exception groups from the task group
        steps.append({"name": "self-test", "ok": False, "ms": 0, "detail": f"{type(e).__name__}: {e}"})
    return {"ok": bool(steps) and all(s["ok"] for s in steps), "steps": steps, **summary}
