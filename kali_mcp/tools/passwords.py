"""
passwords.py — bruteforce e quebra de hashes.

Wrappers:
- hydra: bruteforce de protocolos de rede
- hashcat: quebra de hashes via GPU/CPU
- john: quebra de hashes via CPU
"""

from __future__ import annotations

from typing import Any

from ..parser import raw_payload
from ..runner import run


def hydra_attack(
    target: str,
    *,
    service: str,
    user: str | None = None,
    user_list_alias: str | None = None,
    password: str | None = None,
    password_list_alias: str | None = "rockyou",
    port: int | None = None,
    timeout_s: float = 900.0,
) -> dict[str, Any]:
    """
    Executa `hydra` contra um serviço.

    Args:
        target: host alvo.
        service: protocolo (`"ssh"`, `"ftp"`, `"http-post-form"`).
        user: usuário único.
        user_list_alias: alias de wordlist de usuários.
        password: senha única.
        password_list_alias: alias de wordlist de senhas (default: rockyou).
        port: porta específica.
    """
    from ..wordlists import resolve_wordlist

    args: list[str] = []
    if user_list_alias:
        args += ["-L", resolve_wordlist(user_list_alias)]
    elif user is not None:
        args += ["-l", user]
    if password is not None:
        args += ["-p", password]
    elif password_list_alias:
        args += ["-P", resolve_wordlist(password_list_alias)]
    if port is not None:
        args += ["-s", str(port)]
    args += ["-f", "-e", "ns", target, service]

    r = run("hydra", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def hashcat_crack(
    hash_or_file: str,
    *,
    mode: int,
    wordlist_alias: str = "rockyou",
    rules: str | None = None,
    attack_mode: int = 0,
    timeout_s: float = 1800.0,
) -> dict[str, Any]:
    """
    Executa `hashcat` em modo CPU (`-D 1`).

    Args:
        hash_or_file: hash único OU path de arquivo de hashes no container.
        mode: tipo de hash (`0` MD5, `100` SHA1, `1000` NTLM, etc.).
        wordlist_alias: alias de wordlist.
        rules: arquivo de regras (path no container).
        attack_mode: 0=straight, 1=combinator, 3=bruteforce, 6/7=hybrid.
    """
    from ..wordlists import resolve_wordlist

    if not 0 <= attack_mode <= 7:
        raise ValueError("attack_mode deve estar entre 0 e 7")
    args: list[str] = ["-m", str(mode), "-a", str(attack_mode), "-D", "1", "--force"]
    if rules:
        args += ["-r", rules]
    args += [hash_or_file, resolve_wordlist(wordlist_alias)]

    r = run("hashcat", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )


def john_crack(
    hash_file: str,
    *,
    wordlist_alias: str = "rockyou",
    format: str | None = None,
    timeout_s: float = 1800.0,
) -> dict[str, Any]:
    """
    Executa `john` (John the Ripper) contra arquivo de hashes.

    Args:
        hash_file: path de arquivo de hashes no container.
        wordlist_alias: alias de wordlist.
        format: força formato (`"raw-md5"`, `"nt"`, etc.).
    """
    from ..wordlists import resolve_wordlist

    args: list[str] = ["--wordlist=" + resolve_wordlist(wordlist_alias)]
    if format:
        args += ["--format=" + format]
    args += [hash_file]

    r = run("john", args, timeout_s=timeout_s)
    return raw_payload(
        stdout=r.stdout,
        stderr=r.stderr,
        exit_code=r.exit_code,
        timeout_hit=r.timeout_hit,
        duration_s=r.duration_s,
        result=None,
    )
