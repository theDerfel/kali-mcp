"""
dns.py — DNS and subdomain enumeration.

Wrappers:
- subfinder: passive subdomain discovery (JSON output)
- amass: subdomain enumeration (JSON output when supported)
- dnsx: DNS resolution and probing (JSON output)
"""

from __future__ import annotations

from typing import Any

from ..parser import parse_json, parse_jsonl, raw_payload
from ..runner import run


def subfinder_scan(
    domain: str,
    *,
    recursive: bool = False,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Runs `subfinder` with JSONL output.

    Args:
        domain: target domain (`example.com`).
        recursive: enables recursive enumeration.
    """
    args = ["-d", domain, "-json", "-silent", "-nW"]
    if recursive:
        args.append("-recursive")

    r = run("subfinder", args, timeout_s=timeout_s)
    parsed = parse_jsonl(r.stdout) if r.exit_code == 0 else None
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=parsed,
    )


def amass_scan(
    domain: str,
    *,
    passive: bool = True,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Runs `amass` in passive or active mode.

    Raw output (amass has no stable JSON across versions, but emits a
    list of subdomains; we keep it in `stdout`).
    """
    args = ["enum"]
    if passive:
        args += ["-passive"]
    args += ["-d", domain, "-nocolor"]
    r = run("amass", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def dnsx_resolve(
    hosts: list[str] | str,
    *,
    json_output: bool = True,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Resolves hosts via `dnsx`.

    Args:
        hosts: list of hosts/domains OR a file path inside the container.
        json_output: enables `-json`.
    """
    if isinstance(hosts, list):
        # Use stdin via "-l <(echo)"? distrobox complicates it. We pre-create a file.
        # Practical alternative: passing hosts via stdin would be cleaner, but
        # distrobox enter makes piping hard. We keep a single comma-joined string,
        # which dnsx accepts.
        hosts_arg = ",".join(hosts)
    else:
        hosts_arg = hosts

    args = ["-silent"]
    if json_output:
        args.append("-json")
    # dnsx accepts multiple positional domains
    args += hosts_arg.split(",")

    r = run("dnsx", args, timeout_s=timeout_s)
    if not json_output:
        return raw_payload(
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.exit_code,
            timeout_hit=r.timeout_hit,
            duration_s=r.duration_s,
            result=None,
        )
    parsed = parse_jsonl(r.stdout) if r.exit_code == 0 else []
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=parsed,
    )
