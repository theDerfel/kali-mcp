"""
scanning.py — port scanning e reconhecimento de superfície.

Wrappers:
- nmap: scanner principal (saída XML estruturada)
- naabu: port scanner rápido (saída JSON)
- sslscan: análise TLS/SSL
- masscan: port scanner de altíssimo throughput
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
    Executa `nmap` com saída XML estruturada.

    Args:
        target: IP, hostname ou CIDR.
        ports: lista de portas (`"22,80,443"`) ou range (`"1-1024"`).
        scripts: lista de NSE scripts (`["vuln"]`, `["http-headers"]`).
        version_detection: ativa `-sV`.
        os_detection: ativa `-O` (requer root no container).
        aggressive: ativa `-A` (igual a `-sV -sC -O --traceroute`).
        no_ping: ativa `-Pn`.
        timing_template: 0..5 (ex.: 4 para `-T4`).
        timeout_s: timeout total.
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
            raise ValueError("timing_template deve estar entre 0 e 5")
        args.append(f"-T{timing_template}")
    if ports:
        args += ["-p", ports]
    if scripts:
        args += ["--script", ",".join(scripts)]
    # XML no stdout via `-oX -`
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
    Executa `naabu` com saída JSON.

    Args:
        target: host ou arquivo de hosts.
        ports: range de portas (ex.: "80,443" ou "1-1024").
        rate: pacotes por segundo.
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
    Executa `sslscan` e devolve texto bruto (tool não suporta JSON estável).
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
    Executa `masscan` em modo silencioso com saída em formato de lista.

    Requer privilégios de rede dentro do container; distrobox encaminha.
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
