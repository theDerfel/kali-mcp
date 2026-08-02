"""
Wordlist aliases.

The paths point inside the Kali container (not the host) because every
execution goes through `runner.py` → `distrobox enter kali -- ...`.

We do not accept arbitrary paths. The user always passes an alias.
"""

from __future__ import annotations

from typing import Final

WORDLISTS: Final[dict[str, str]] = {
    # Classic password wordlist (present by default after apt install kali-linux-large)
    "rockyou": "/usr/share/wordlists/rockyou.txt",
    "rockyou-small": "/usr/share/wordlists/rockyou.txt.gz",  # some setups keep it compressed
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
    Resolves a wordlist alias to its path inside the container.

    Raises `KeyError` for an unknown alias. Never returns an arbitrary path.
    """
    if not isinstance(alias, str) or not alias:
        raise KeyError("alias must be a non-empty string")
    try:
        return WORDLISTS[alias]
    except KeyError:
        raise KeyError(f"unknown wordlist alias: {alias!r}") from None


def list_aliases() -> list[str]:
    """Returns the list of known aliases."""
    return sorted(WORDLISTS.keys())
