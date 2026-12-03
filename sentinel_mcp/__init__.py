"""Sentinel MCP server: exposes the running Sentinel (loopback HTTP) as MCP tools, resources and prompts.

Lives outside the ``sentinel`` package on purpose: it needs sockets, threads and child processes that the in-process
packages are forbidden to import. Every tool call is authorized, audited and policy-checked by Sentinel itself
(``/api/v1/mcp/*``); this package contains no logic that bypasses approvals, outbound policy or redaction.
"""
VERSION = "1.0.1"
SERVER_NAME = "sentinel"
