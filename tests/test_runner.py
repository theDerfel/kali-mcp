"""Testa o runner: montagem de argv sem shell, timeouts, retorno estruturado."""

from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from kali_mcp.runner import RunResult, run


class TestArgumentBuilding:
    """Verifica que argv é montado como lista (segurança: sem shell)."""

    @patch("kali_mcp.runner.subprocess.run")
    def test_run_mounts_argv_as_list(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0, stdout="ok", stderr=""
        )
        # Nunca string única
        run("nmap", ["-sV", "-oX", "-", "target.example.com"])
        cmd = mock_run.call_args[0][0]
        assert cmd == [
            "distrobox", "enter", "kali", "--",
            "nmap", "-sV", "-oX", "-", "target.example.com",
        ]
        assert mock_run.call_args.kwargs["shell"] is False
        assert mock_run.call_args.kwargs["capture_output"] is True
        assert mock_run.call_args.kwargs["text"] is True

    @patch("kali_mcp.runner.subprocess.run")
    def test_run_uses_custom_container(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run("nmap", ["-sV"], container="kalipentest")
        cmd = mock_run.call_args[0][0]
        assert cmd[2] == "kalipentest"

    @patch("kali_mcp.runner.os.environ", {"KALI_MCP_CONTAINER": "alt"})
    @patch("kali_mcp.runner.subprocess.run")
    def test_env_container_override(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        run("nmap", ["-sV"])
        cmd = mock_run.call_args[0][0]
        assert cmd[2] == "alt"


class TestTimeoutHandling:
    """Garante que TimeoutExpired vira RunResult.timeout_hit=True."""

    @patch("kali_mcp.runner.subprocess.run")
    def test_timeout_returns_structured_result(self, mock_run):
        import subprocess

        mock_run.side_effect = subprocess.TimeoutExpired(cmd=["nmap"], timeout=1)
        with patch("kali_mcp.runner.time.monotonic", side_effect=[0.0, 1.0]):
            r = run("nmap", ["-p", "1-65535"], timeout_s=1.0)
        assert r.timeout_hit is True
        assert r.exit_code == -1
        assert r.tool == "nmap"


class TestInputValidation:
    """Inputs inválidos falham rápido."""

    def test_empty_tool_raises(self):
        with pytest.raises(ValueError):
            run("", [])

    def test_non_string_tool_raises(self):
        with pytest.raises(ValueError):
            run(None, [])

    def test_non_list_args_raises(self):
        with pytest.raises(ValueError):
            run("nmap", "not-a-list")


class TestRunResultDataclass:
    def test_to_dict_serializable(self):
        r = RunResult(
            tool="nmap",
            args=("-sV",),
            exit_code=0,
            stdout="ok",
            stderr="",
            duration_s=1.234,
            timeout_hit=False,
            command=("distrobox", "enter", "kali", "--", "nmap", "-sV"),
        )
        d = r.to_dict()
        assert d["tool"] == "nmap"
        assert d["exit_code"] == 0
        assert d["duration_s"] == 1.234
        assert d["command"][0] == "distrobox"
        assert "result" not in d  # RunResult não carrega resultado parseado
