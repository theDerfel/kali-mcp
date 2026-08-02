"""
passwords.py — bruteforce and hash cracking.

Wrappers:
- hydra: network protocol bruteforce
- hashcat: hash cracking via GPU/CPU
- john: hash cracking via CPU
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
    Runs `hydra` against a service.

    Args:
        target: target host.
        service: protocol (`"ssh"`, `"ftp"`, `"http-post-form"`).
        user: single user.
        user_list_alias: user wordlist alias.
        password: single password.
        password_list_alias: password wordlist alias (default: rockyou).
        port: specific port.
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
    Runs `hashcat` in CPU mode (`-D 1`).

    Args:
        hash_or_file: single hash OR path to a hash file inside the container.
        mode: hash type (`0` MD5, `100` SHA1, `1000` NTLM, etc.).
        wordlist_alias: wordlist alias.
        rules: rules file (path inside the container).
        attack_mode: 0=straight, 1=combinator, 3=bruteforce, 6/7=hybrid.
    """
    from ..wordlists import resolve_wordlist

    if not 0 <= attack_mode <= 7:
        raise ValueError("attack_mode must be between 0 and 7")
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
    Runs `john` (John the Ripper) against a hash file.

    Args:
        hash_file: path to a hash file inside the container.
        wordlist_alias: wordlist alias.
        format: force format (`"raw-md5"`, `"nt"`, etc.).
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
