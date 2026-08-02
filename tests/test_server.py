"""Server sanity check: registers all tools."""

from __future__ import annotations

import asyncio

from kali_mcp.server import mcp


class TestServer:
    def test_all_tools_registered(self):
        tools = asyncio.run(mcp.list_tools())
        names = {t.name for t in tools}
        # Typed wrappers required by the prompt.
        expected = {
            "nmap_scan",
            "naabu_scan",
            "sslscan_scan",
            "ffuf_scan",
            "gobuster_scan",
            "sqlmap_scan",
            "subfinder_scan",
            "dnsx_resolve",
            "nuclei_scan",
            "httpx_scan",
            "hydra_attack",
            "searchsploit",
            "searchsploit_lookup",
            "kali_run",
            "kali_tools",
        }
        # We look for the same tools by close names; we require presence
        # by category (not by literal names).
        categories = {
            "scanning": {"nmap_scan", "naabu_scan", "sslscan_scan", "masscan_scan"},
            "web": {"ffuf_scan", "gobuster_scan", "nikto_scan", "sqlmap_scan"},
            "dns": {"subfinder_scan", "amass_scan", "dnsx_resolve"},
            "recon": {"httpx_scan", "nuclei_scan", "katana_crawl"},
            "passwords": {"hydra_attack", "hashcat_crack", "john_crack"},
            "exploit": {"searchsploit_lookup"},
            "misc": {"theharvester_scan", "wpscan_run"},
        }
        for cat, members in categories.items():
            missing = members - names
            assert not missing, f"category {cat} missing {missing}"

        # Always
        assert "kali_run" in names
        assert "kali_tools" in names

    def test_total_tool_count_reasonable(self):
        """The count must be between 18 and 26 (typed + dispatcher)."""
        tools = asyncio.run(mcp.list_tools())
        n = len(tools)
        assert 18 <= n <= 26, f"tool count out of the expected range: {n}"
