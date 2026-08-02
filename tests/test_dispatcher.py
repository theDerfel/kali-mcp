"""Tests the dispatcher: validation and genericity of kali_run."""

from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from kali_mcp.dispatcher import kali_run, kali_tools


class TestToolNameValidation:
    """Tool must match the strict regex (defense in depth)."""

    @patch("kali_mcp.dispatcher.run")
    def test_valid_tool_name(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="",
                                          duration_s=0.1, timeout_hit=False)
        kali_run("nmap", ["-sV"])
        mock_run.assert_called_once()

    @pytest.mark.parametrize("tool", [
        "", "nmap; rm -rf /", "n map", "nmap\nfoo",
        "$(id)", "`whoami`", "nmap|curl",
    ])
    def test_invalid_tool_names_rejected(self, tool):
        with pytest.raises(ValueError):
            kali_run(tool, [])


class TestArgsValidation:
    @patch("kali_mcp.dispatcher.run")
    def test_valid_args_pass(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="ok", stderr="",
                                          duration_s=0.1, timeout_hit=False)
        kali_run("cewl", ["https://example.com", "--depth", "2"])
        mock_run.assert_called_once()

    @pytest.mark.parametrize("arg", [
        "nmap\nfoo",
        "nmap\x00foo",
        "rm\r\n",
    ])
    def test_args_with_control_chars_rejected(self, arg):
        with pytest.raises(ValueError):
            kali_run("nmap", [arg])

    def test_args_must_be_list(self):
        with pytest.raises(ValueError):
            kali_run("nmap", "not-a-list")  # type: ignore

    def test_args_items_must_be_string(self):
        with pytest.raises(ValueError):
            kali_run("nmap", ["-sV", 123])  # type: ignore


class TestKaliRunStructuredOutput:
    @patch("kali_mcp.dispatcher.run")
    def test_returns_standard_payload(self, mock_run):
        mock_run.return_value = MagicMock(
            tool="cewl",
            args=("https://example.com",),
            exit_code=0,
            stdout="word1\nword2\n",
            stderr="",
            duration_s=2.5,
            timeout_hit=False,
            command=("distrobox", "enter", "kali", "--", "cewl", "https://example.com"),
        )
        payload = kali_run("cewl", ["https://example.com"])
        assert payload["exit_code"] == 0
        assert payload["stdout"] == "word1\nword2\n"
        assert payload["stderr"] == ""
        assert payload["duration_s"] == 2.5
        assert payload["timeout_hit"] is False
        assert payload["parse_error"] is None
        assert payload["result"] is None


class TestKaliToolsFallback:
    @patch("kali_mcp.dispatcher.run")
    def test_kali_tools_returns_sorted_unique(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0,
            stdout="nmap\nsqlmap\nhydra\nnmap\nsqlmap\n",
            stderr="",
            duration_s=0.1,
            timeout_hit=False,
        )
        tools = kali_tools()
        assert tools == ["hydra", "nmap", "sqlmap"]

    @patch("kali_mcp.dispatcher.run")
    def test_kali_tools_fallback_to_ls(self, mock_run):
        # compgen failure: falls back to ls /usr/bin
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="cat\nls\nnmap\n", stderr="",
            duration_s=0.1, timeout_hit=False,
        )
        tools = kali_tools()
        assert "nmap" in tools
