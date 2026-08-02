"""
kali-mcp: MCP server that exposes the Kali Linux ecosystem via Distrobox.

Architecture:

    Host Linux
    ├── MCP Server (server.py) ── FastMCP stdio
    ├── runner.py ── subprocess.run shell=False, no string concatenation
    ├── dispatcher.py ── generic kali_run + kali_tools
    ├── parser.py ── XML/JSONL/CSV → JSON
    ├── wordlists.py ── aliases → paths inside the container
    └── tools/*.py ── typed wrappers per category

Every command runs inside the Distrobox `kali` container. Never on the host.
"""

__version__ = "0.1.0"