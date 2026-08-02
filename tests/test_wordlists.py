"""Tests wordlist aliases: they always resolve to a path inside the container."""

from __future__ import annotations

import pytest

from kali_mcp.wordlists import WORDLISTS, list_aliases, resolve_wordlist


class TestWordlistAliases:
    def test_known_aliases_resolve(self):
        assert resolve_wordlist("rockyou") == "/usr/share/wordlists/rockyou.txt"
        assert resolve_wordlist("directory-medium") == (
            "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt"
        )

    def test_paths_point_inside_container(self):
        """No path should point to a host /home/ directory."""
        for alias, path in WORDLISTS.items():
            assert path.startswith("/usr/share/"), (
                f"alias {alias!r} points to {path!r} — it must be /usr/share/..."
            )
            assert "/home/" not in path, (
                f"alias {alias!r} points to a host path: {path!r}"
            )

    def test_unknown_alias_raises_keyerror(self):
        with pytest.raises(KeyError):
            resolve_wordlist("../../../etc/passwd")

    def test_empty_alias_raises(self):
        with pytest.raises(KeyError):
            resolve_wordlist("")

    def test_list_aliases_sorted(self):
        aliases = list_aliases()
        assert aliases == sorted(aliases)
        assert "rockyou" in aliases
        assert "directory-medium" in aliases

    @pytest.mark.parametrize("alias", [
        "rockyou",
        "directory-medium",
        "raft-large",
        "fuzz-medium",
    ])
    def test_each_alias_resolves_to_string(self, alias):
        path = resolve_wordlist(alias)
        assert isinstance(path, str)
        assert len(path) > 0
