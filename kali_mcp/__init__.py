"""
kali-mcp: Servidor MCP que expõe o ecossistema Kali Linux via Distrobox.

Arquitetura:

    Host Linux
    ├── MCP Server (server.py) ── FastMCP stdio
    ├── runner.py ── subprocess.run shell=False, sem concatenação
    ├── dispatcher.py ── kali_run genérico + kali_tools
    ├── parser.py ── XML/JSONL/CSV → JSON
    ├── wordlists.py ── aliases → paths no container
    └── tools/*.py ── wrappers tipados por categoria

Todo comando executa dentro do container Distrobox `kali`. Nunca no host.
"""

__version__ = "0.1.0"
