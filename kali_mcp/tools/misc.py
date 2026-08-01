"""
misc.py — wrappers diversos para ferramentas individuais particularmente úteis.

Wrappers:
- theHarvester: OSINT (emails, subdomínios, hosts)
- wpscan: scanner de WordPress
"""

from __future__ import annotations

from typing import Any

from ..parser import raw_payload
from ..runner import run


def theharvester_scan(
    domain: str,
    *,
    sources: list[str] | None = None,
    limit: int = 500,
    json_output: bool = True,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Coleta OSINT via `theHarvester`.

    Args:
        domain: domínio alvo.
        sources: lista de fontes (`["google", "bing", "linkedin"]`).
        limit: limite por fonte.
        json_output: ativa `--json`.
    """
    sources = sources or ["all"]
    args: list[str] = ["-d", domain, "-l", str(limit), "-b", ",".join(sources)]
    if json_output:
        args.append("-f")
        args.append("/tmp/kali_mcp_harvester.json")
    r = run("theHarvester", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def wpscan_run(
    url: str,
    *,
    enumerate: list[str] | None = None,
    plugins_detection: str = "passive",
    user_enum: bool = False,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Scanning WordPress via `wpscan`.

    Args:
        url: URL do site WordPress.
        enumerate: enumeração (`["ap", "at", "u"]`).
        plugins_detection: "passive", "aggressive" ou "mixed".
        user_enum: enumeração de usernames via `--enumerate u`.
    """
    args: list[str] = ["--url", url, "--no-banner", "--random-user-agent"]
    if enumerate:
        args += ["--enumerate", ",".join(enumerate)]
    if user_enum:
        args += ["--enumerate", "u"]
    args += ["--plugins-detection", plugins_detection]
    r = run("wpscan", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )
