"""Sentinel MCP server entry point: ``python mcp_server.py`` (stdio) or ``python mcp_server.py --http --port 8766``.

Needs a running Sentinel (Sentinel.cmd) and the MCP SDK (``pip install -r requirements-mcp.txt``).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentinel_mcp.server import main  # noqa: E402

if __name__ == "__main__":
    main()
