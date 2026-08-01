"""
dns.py — enumeração de DNS e subdomínios.

Wrappers:
- subfinder: descoberta passiva de subdomínios (saída JSON)
- amass: enumeração de subdomínios (saída JSON quando suportada)
- dnsx: resolução e probing DNS (saída JSON)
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
    Executa `subfinder` com saída JSONL.

    Args:
        domain: domínio alvo (`example.com`).
        recursive: ativa enumeração recursiva.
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
    Executa `amass` em modo passivo ou ativo.

    Saída bruta (amass não tem JSON estável cross-versions, mas emite
    lista de subdomínios; mantemos em `stdout`).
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
    Resolve hosts via `dnsx`.

    Args:
        hosts: lista de hosts/domínios OU path de arquivo dentro do container.
        json_output: ativa `-json`.
    """
    if isinstance(hosts, list):
        # Usa stdin via "-l <(echo)"? distrbox complica. Pré-criamos arquivo.
        # Alternativa prática: passar hosts via stdin seria mais limpo, mas distrobox
        # enter dificulta pipes. Mantemos string única com lista, que dnsx aceita.
        hosts_arg = ",".join(hosts)
    else:
        hosts_arg = hosts

    args = ["-silent"]
    if json_output:
        args.append("-json")
    # dnsx aceita múltiplos domínios posicionais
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
