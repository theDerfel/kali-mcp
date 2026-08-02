"""
web.py — fuzzing, directory bruteforce, web scanning and SQLi.

Wrappers:
- ffuf: HTTP fuzzer
- gobuster: directory/file bruteforce
- nikto: web vulnerability scanner
- sqlmap: SQL injection detection and exploitation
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
    Runs `ffuf` against a URL.

    Args:
        url: target URL. If it does not contain `FUZZ`, default mode.
        wordlist_alias: wordlist alias (resolved by `wordlists.py`).
        wordlist_path: direct path inside the container (only when alias=None).
        method: HTTP method.
        headers: extra headers (`["X-Api: 1"]`).
        match_codes: filter by status (`[200, 204]`).
        filter_size: filter by response size.
        recursion: enable recursion.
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
        raise ValueError("either wordlist_alias or wordlist_path is required")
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
    Runs `gobuster` in dir/dns/vhost mode.

    Args:
        url: base URL or domain (depending on the mode).
        mode: "dir", "dns" or "vhost".
        wordlist_alias: wordlist alias (default: directory-medium).
        extensions: additional extensions (`["php", "html"]`).
        status_codes: codes to display (`[200, 204, 301, 302]`).
    """
    from ..wordlists import resolve_wordlist

    if mode not in ("dir", "dns", "vhost", "fuzz"):
        raise ValueError(f"invalid mode: {mode!r}")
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
    Runs `nikto` (text output, intended for in-depth auditing).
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
    Runs `sqlmap` against a URL.

    Args:
        url: target URL with an injectable parameter.
        data: POST body (e.g.: "id=1").
        cookie: cookie header.
        level: 1..5 (payload coverage).
        risk: 1..3 (risk of dangerous payloads).
        dbms: force DBMS (`"mysql"`, `"postgresql"`).
        batch: assume non-interactive defaults.
    """
    if not 1 <= level <= 5:
        raise ValueError("level must be between 1 and 5")
    if not 1 <= risk <= 3:
        raise ValueError("risk must be between 1 and 3")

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
