"""
Servidor MCP: expone ferramentas do Kali Linux via Distrobox.

Registra tools tipadas por categoria e duas tools genéricas:
- `kali_run`: executa qualquer binário dentro do Kali
- `kali_tools`: lista binários disponíveis

Roda via stdio, lançado pelo cliente MCP (Claude Code, OpenCode, etc.).
"""

from __future__ import annotations

import logging
import os

from mcp.server.fastmcp import FastMCP

from .dispatcher import kali_run, kali_tools
from .tools.scanning import (
    masscan_scan,
    naabu_scan,
    nmap_scan,
    sslscan_scan,
)
from .tools.web import (
    ffuf_scan,
    gobuster_scan,
    nikto_scan,
    sqlmap_scan,
)
from .tools.dns import (
    amass_scan,
    dnsx_resolve,
    subfinder_scan,
)
from .tools.recon import (
    httpx_scan,
    katana_crawl,
    nuclei_scan,
)
from .tools.passwords import (
    hashcat_crack,
    hydra_attack,
    john_crack,
)
from .tools.exploit import (
    msf_run_module,
    msf_search_modules,
    searchsploit_lookup,
)
from .tools.misc import (
    theharvester_scan,
    wpscan_run,
)

# Logging estruturado: INFO por default, audit-friendly.
logging.basicConfig(
    level=os.environ.get("KALI_MCP_LOG_LEVEL", "INFO"),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("kali_mcp.server")

mcp = FastMCP("kali-mcp")


# Categorias (mantemos ordem para apresentação organizada no cliente MCP).

# --- scanning ---
mcp.tool(name="nmap_scan")(nmap_scan)
mcp.tool(name="naabu_scan")(naabu_scan)
mcp.tool(name="sslscan_scan")(sslscan_scan)
mcp.tool(name="masscan_scan")(masscan_scan)

# --- web ---
mcp.tool(name="ffuf_scan")(ffuf_scan)
mcp.tool(name="gobuster_scan")(gobuster_scan)
mcp.tool(name="nikto_scan")(nikto_scan)
mcp.tool(name="sqlmap_scan")(sqlmap_scan)

# --- dns ---
mcp.tool(name="subfinder_scan")(subfinder_scan)
mcp.tool(name="amass_scan")(amass_scan)
mcp.tool(name="dnsx_resolve")(dnsx_resolve)

# --- recon ---
mcp.tool(name="httpx_scan")(httpx_scan)
mcp.tool(name="nuclei_scan")(nuclei_scan)
mcp.tool(name="katana_crawl")(katana_crawl)

# --- passwords ---
mcp.tool(name="hydra_attack")(hydra_attack)
mcp.tool(name="hashcat_crack")(hashcat_crack)
mcp.tool(name="john_crack")(john_crack)

# --- exploit ---
mcp.tool(name="searchsploit_lookup")(searchsploit_lookup)
mcp.tool(name="msf_run_module")(msf_run_module)
mcp.tool(name="msf_search_modules")(msf_search_modules)

# --- misc ---
mcp.tool(name="theharvester_scan")(theharvester_scan)
mcp.tool(name="wpscan_run")(wpscan_run)

# --- dispatcher genérico ---
mcp.tool(name="kali_run")(kali_run)
mcp.tool(name="kali_tools")(kali_tools)


def main() -> None:
    """Entry point para CLI."""
    logger.info("kali-mcp starting (container=%s)",
                os.environ.get("KALI_MCP_CONTAINER", "kali"))
    mcp.run()


if __name__ == "__main__":
    main()
