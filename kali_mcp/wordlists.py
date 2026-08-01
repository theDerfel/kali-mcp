"""
Aliases de wordlists.

Os paths apontam para dentro do container Kali (não do host) porque toda
execução passa por `runner.py` → `distrobox enter kali -- ...`.

Não aceitamos paths arbitrários. O usuário sempre passa um alias.
"""

from __future__ import annotations

from typing import Final

WORDLISTS: Final[dict[str, str]] = {
    # Wordlist clássica de senhas (presente por default em apt install kali-linux-large)
    "rockyou": "/usr/share/wordlists/rockyou.txt",
    "rockyou-small": "/usr/share/wordlists/rockyou.txt.gz",  # alguns setups comprimem
    # Discovery (SecLists)
    "directory-medium": "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "directory-small": "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
    "directory-big": "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-big.txt",
    "raft-large": "/usr/share/seclists/Discovery/Web-Content/raft-large-words.txt",
    "raft-medium": "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
    "raft-small": "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    "seclists-discovery": "/usr/share/seclists/Discovery/Web-Content/",
    "seclists-web": "/usr/share/seclists/Discovery/Web-Content/",
    # Fuzzing
    "fuzz-medium": "/usr/share/seclists/Discovery/Fuzzing/fuzz-Bo0oM.txt",
    # Passwords (SecLists)
    "passwords-common": "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt",
    "usernames": "/usr/share/seclists/Usernames/Honeypot-Captures/multiplesources-users-from-bigfile.txt",
}


def resolve_wordlist(alias: str) -> str:
    """
    Resolve um alias de wordlist para seu path no container.

    Lança `KeyError` para alias desconhecido. Nunca devolve path arbitrário.
    """
    if not isinstance(alias, str) or not alias:
        raise KeyError("alias deve ser string não vazia")
    try:
        return WORDLISTS[alias]
    except KeyError:
        raise KeyError(f"alias de wordlist desconhecido: {alias!r}") from None


def list_aliases() -> list[str]:
    """Retorna a lista de aliases conhecidos."""
    return sorted(WORDLISTS.keys())
