"""
recon.py — reconhecimento HTTP e templates de vulnerabilidades.

Wrappers:
- nuclei: scanner de templates (saída JSONL)
- httpx: probing HTTP multiplexado (saída JSONL)
- katana: crawler web (saída texto com URLs)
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
    Executa `nuclei` (saída JSONL padronizada).

    Args:
        target: URL, host ou arquivo de alvos.
        severity: filtro de severidade (`["critical", "high"]`).
        tags: filtro por tags (`["cve"]`).
        templates: templates específicos.
        jsonl_output: ativa `-jsonl`.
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
    Probing HTTP multiplexado via `httpx`.

    Args:
        targets: lista de URLs OU URL única.
        ports: portas específicas.
        status_code: incluir código de status no resultado.
        tech_detect: ativar detecção de tecnologias.
        follow_redirects: ativar `-follow-redirects`.
        json_output: ativa saída JSON.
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
    Crawling HTTP via `katana`.

    Args:
        target: URL inicial.
        depth: profundidade máxima de crawling.
        jsonl: ativa saída JSONL (v2+).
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
