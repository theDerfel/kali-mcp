"""
scanning.py — port scanning and surface reconnaissance.

Wrappers:
- nmap: primary scanner (structured XML output)
- naabu: fast port scanner (JSON output)
- sslscan: TLS/SSL analysis
- masscan: very high throughput port scanner
"""

from __future__ import annotations

from typing import Any

from ..parser import parse_nmap_xml, parse_json, raw_payload
from ..runner import run


def nmap_scan(
    target: str,
    *,
    ports: str | None = None,
    scripts: list[str] | None = None,
    version_detection: bool = True,
    os_detection: bool = False,
    aggressive: bool = False,
    no_ping: bool = False,
    timing_template: int | None = None,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Runs `nmap` with structured XML output.

    Args:
        target: IP, hostname or CIDR.
        ports: list of ports (`"22,80,443"`) or range (`"1-1024"`).
        scripts: list of NSE scripts (`["vuln"]`, `["http-headers"]`).
        version_detection: enables `-sV`.
        os_detection: enables `-O` (requires root inside the container).
        aggressive: enables `-A` (equivalent to `-sV -sC -O --traceroute`).
        no_ping: enables `-Pn`.
        timing_template: 0..5 (e.g.: 4 for `-T4`).
        timeout_s: total timeout.
    """
    args: list[str] = []
    if version_detection:
        args.append("-sV")
    if os_detection:
        args.append("-O")
    if aggressive:
        args.append("-A")
    if no_ping:
        args.append("-Pn")
    if timing_template is not None:
        if not 0 <= timing_template <= 5:
            raise ValueError("timing_template must be between 0 and 5")
        args.append(f"-T{timing_template}")
    if ports:
        args += ["-p", ports]
    if scripts:
        args += ["--script", ",".join(scripts)]
    # XML on stdout via `-oX -`
    args += ["-oX", "-", target]

    r = run("nmap", args, timeout_s=timeout_s)
    if r.timeout_hit:
        return raw_payload(stdout=r.stdout, stderr=r.stderr,
                           exit_code=r.exit_code, timeout_hit=True,
                           duration_s=r.duration_s, result=None,
                           parse_error="timeout")
    parsed = parse_nmap_xml(r.stdout) if r.exit_code == 0 else None
    parse_error = parsed.get("parse_error") if isinstance(parsed, dict) else None
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=parsed,
        parse_error=parse_error,
    )


def naabu_scan(
    target: str,
    *,
    ports: str | None = None,
    rate: int | None = None,
    json_output: bool = True,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Runs `naabu` with JSON output.

    Args:
        target: host or hosts file.
        ports: port range (e.g.: "80,443" or "1-1024").
        rate: packets per second.
    """
    args: list[str] = []
    if ports:
        args += ["-p", ports]
    if rate is not None:
        args += ["-rate", str(rate)]
    if json_output:
        args += ["-json"]
    args += ["-host", target]

    r = run("naabu", args, timeout_s=timeout_s)
    parsed = parse_json(r.stdout) if json_output and r.exit_code == 0 else None
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=parsed if not isinstance(parsed, dict) or "parse_error" not in parsed else None,
        parse_error=parsed.get("parse_error") if isinstance(parsed, dict) else None,
    )


def sslscan_scan(
    target: str,
    *,
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    """
    Runs `sslscan` and returns raw text (the tool has no stable JSON output).
    """
    args = [target]
    r = run("sslscan", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def masscan_scan(
    target: str,
    *,
    ports: str = "1-65535",
    rate: int = 10000,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Runs `masscan` in silent mode with list-formatted output.

    Requires network privileges inside the container; distrobox forwards them.
    """
    args = [target, "-p", ports, "--rate", str(rate), "-oL", "-"]
    r = run("masscan", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )
