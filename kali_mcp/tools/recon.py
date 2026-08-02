"""
recon.py — HTTP reconnaissance and vulnerability templates.

Wrappers:
- nuclei: template scanner (JSONL output)
- httpx: multiplexed HTTP probing (JSONL output)
- katana: web crawler (text output with URLs)
"""

from __future__ import annotations

from typing import Any

from ..parser import parse_jsonl, raw_payload
from ..runner import run


def nuclei_scan(
    target: str,
    *,
    severity: list[str] | None = None,
    tags: list[str] | None = None,
    templates: list[str] | None = None,
    jsonl_output: bool = True,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Runs `nuclei` (standardized JSONL output).

    Args:
        target: URL, host or targets file.
        severity: severity filter (`["critical", "high"]`).
        tags: tag filter (`["cve"]`).
        templates: specific templates.
        jsonl_output: enables `-jsonl`.
    """
    args = ["-u", target, "-silent", "-nc"]
    if severity:
        args += ["-severity", ",".join(severity)]
    if tags:
        args += ["-tags", ",".join(tags)]
    if templates:
        args += ["-t", ",".join(templates)]
    if jsonl_output:
        args.append("-jsonl")

    r = run("nuclei", args, timeout_s=timeout_s)
    if jsonl_output:
        parsed = parse_jsonl(r.stdout) if r.exit_code == 0 else []
        return raw_payload(
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.exit_code,
            timeout_hit=r.timeout_hit,
            duration_s=r.duration_s,
            result=parsed,
        )
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def httpx_scan(
    targets: list[str] | str,
    *,
    ports: list[int] | None = None,
    status_code: bool = False,
    tech_detect: bool = False,
    follow_redirects: bool = True,
    json_output: bool = True,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Multiplexed HTTP probing via `httpx`.

    Args:
        targets: list of URLs or a single URL.
        ports: specific ports.
        status_code: include status code in the result.
        tech_detect: enable technology detection.
        follow_redirects: enable `-follow-redirects`.
        json_output: enables JSON output.
    """
    if isinstance(targets, str):
        target_list = [targets]
    else:
        target_list = list(targets)

    args: list[str] = ["-silent"]
    if json_output:
        args.append("-json")
    if status_code:
        args.append("-status-code")
    if tech_detect:
        args.append("-tech-detect")
    if follow_redirects:
        args.append("-follow-redirects")
    if ports:
        args += ["-ports", ",".join(str(p) for p in ports)]
    for t in target_list:
        args += ["-u", t]

    r = run("httpx", args, timeout_s=timeout_s)
    if json_output:
        parsed = parse_jsonl(r.stdout) if r.exit_code == 0 else []
        return raw_payload(
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.exit_code,
            timeout_hit=r.timeout_hit,
            duration_s=r.duration_s,
            result=parsed,
        )
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def katana_crawl(
    target: str,
    *,
    depth: int | None = None,
    jsonl: bool = True,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    HTTP crawling via `katana`.

    Args:
        target: starting URL.
        depth: maximum crawl depth.
        jsonl: enables JSONL output (v2+).
    """
    args = ["-u", target, "-silent", "-nc"]
    if depth is not None:
        args += ["-depth", str(depth)]
    if jsonl:
        args += ["-jsonl"]

    r = run("katana", args, timeout_s=timeout_s)
    if jsonl:
        parsed = parse_jsonl(r.stdout) if r.exit_code == 0 else []
        return raw_payload(
            stdout=r.stdout,
            stderr=r.stderr,
            exit_code=r.exit_code,
            timeout_hit=r.timeout_hit,
            duration_s=r.duration_s,
            result=parsed,
        )
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )
