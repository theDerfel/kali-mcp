"""
web.py — fuzzing, directory bruteforce, scanning web e SQLi.

Wrappers:
- ffuf: fuzzer HTTP
- gobuster: directory/file bruteforce
- nikto: scanner de vulnerabilidades web
- sqlmap: detecção e exploração de SQL injection
"""

from __future__ import annotations

from typing import Any

from ..parser import raw_payload
from ..runner import run


def ffuf_scan(
    url: str,
    *,
    wordlist_alias: str | None = "raft-medium",
    wordlist_path: str | None = None,
    method: str = "GET",
    headers: list[str] | None = None,
    cookies: str | None = None,
    match_codes: list[int] | None = None,
    filter_size: int | None = None,
    recursion: bool = False,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Executa `ffuf` em uma URL.

    Args:
        url: URL alvo. Se não contiver `FUZZ`, modo padrão.
        wordlist_alias: alias de wordlist (resolvido por `wordlists.py`).
        wordlist_path: path direto no container (apenas se alias=None).
        method: método HTTP.
        headers: cabeçalhos extras (`["X-Api: 1"]`).
        match_codes: filtrar por status (`[200, 204]`).
        filter_size: filtrar por tamanho da resposta.
        recursion: ativar recursão.
    """
    from ..wordlists import resolve_wordlist

    args: list[str] = ["-X", method]
    # Wordlist
    if wordlist_alias:
        wpath = resolve_wordlist(wordlist_alias)
        args += ["-w", wpath]
    elif wordlist_path:
        args += ["-w", wordlist_path]
    else:
        raise ValueError("é obrigatório wordlist_alias ou wordlist_path")
    # Headers
    if headers:
        for h in headers:
            args += ["-H", h]
    if cookies:
        args += ["-b", cookies]
    if match_codes:
        args += ["-mc", ",".join(str(c) for c in match_codes)]
    if filter_size is not None:
        args += ["-fs", str(filter_size)]
    if recursion:
        args += ["-recursion"]
    args += ["-u", url]

    r = run("ffuf", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def gobuster_scan(
    url: str,
    *,
    mode: str = "dir",
    wordlist_alias: str = "directory-medium",
    extensions: list[str] | None = None,
    status_codes: list[int] | None = None,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Executa `gobuster` em modo dir/dns/vhost.

    Args:
        url: URL base OU domínio (depende do modo).
        mode: "dir", "dns" ou "vhost".
        wordlist_alias: alias de wordlist (default: directory-medium).
        extensions: extensões adicionais (`["php", "html"]`).
        status_codes: códigos a exibir (`[200, 204, 301, 302]`).
    """
    from ..wordlists import resolve_wordlist

    if mode not in ("dir", "dns", "vhost", "fuzz"):
        raise ValueError(f"mode inválido: {mode!r}")
    wpath = resolve_wordlist(wordlist_alias)

    args: list[str] = [mode, "-u", url, "-w", wpath]
    if extensions:
        args += ["-x", ",".join(extensions)]
    if status_codes:
        args += ["-s", ",".join(str(c) for c in status_codes)]
    args += ["-q", "--no-error"]

    r = run("gobuster", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def nikto_scan(
    target: str,
    *,
    port: int | None = None,
    ssl: bool = False,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Executa `nikto` (saída em texto, intenção de auditoria aprofundada).
    """
    args: list[str] = ["-h", target]
    if port is not None:
        args += ["-p", str(port)]
    if ssl:
        args += ["-ssl"]
    args += ["-Format", "txt"]
    r = run("nikto", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def sqlmap_scan(
    url: str,
    *,
    data: str | None = None,
    cookie: str | None = None,
    level: int = 1,
    risk: int = 1,
    dbms: str | None = None,
    batch: bool = True,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Executa `sqlmap` em uma URL.

    Args:
        url: URL alvo com parâmetro injetável.
        data: corpo de POST (ex.: "id=1").
        cookie: cookie header.
        level: 1..5 (cobertura de payloads).
        risk: 1..3 (risco de payloads perigosos).
        dbms: força DBMS (`"mysql"`, `"postgresql"`).
        batch: assume defaults não-interativos.
    """
    if not 1 <= level <= 5:
        raise ValueError("level deve estar entre 1 e 5")
    if not 1 <= risk <= 3:
        raise ValueError("risk deve estar entre 1 e 3")

    args: list[str] = ["-u", url]
    if data:
        args += ["--data", data]
    if cookie:
        args += ["--cookie", cookie]
    if dbms:
        args += ["--dbms", dbms]
    args += ["--level", str(level), "--risk", str(risk)]
    if batch:
        args.append("--batch")
    args += ["--output-dir=/tmp/sqlmap"]

    r = run("sqlmap", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )
