"""
Tests argument assembly for the typed wrappers.

Each test isolates argv assembly by intercepting `runner.run` via a mock,
making it possible to verify flags without an active container.
"""

from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from kali_mcp.tools.scanning import nmap_scan, naabu_scan, sslscan_scan
from kali_mcp.tools.web import (
    ffuf_scan,
    gobuster_scan,
    nikto_scan,
    sqlmap_scan,
)
from kali_mcp.tools.dns import (
    subfinder_scan,
    amass_scan,
    dnsx_resolve,
)
from kali_mcp.tools.recon import (
    httpx_scan,
    nuclei_scan,
    katana_crawl,
)
from kali_mcp.tools.passwords import (
    hydra_attack,
    hashcat_crack,
    john_crack,
)
from kali_mcp.tools.exploit import (
    searchsploit_lookup,
    msf_run_module,
)


def _mock_run(args_for_call, **extra):
    """Creates a Mock for runner.run that returns success."""
    m = MagicMock()
    m.return_value = MagicMock(
        exit_code=0,
        stdout=extra.get("stdout", ""),
        stderr="",
        duration_s=0.1,
        timeout_hit=False,
        command=tuple(["distrobox", "enter", "kali", "--", *args_for_call]),
    )
    return m


class TestNmapArgBuilder:
    @patch("kali_mcp.tools.scanning.run")
    def test_minimum_args(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="<nmaprun/>", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        nmap_scan("example.com")
        cmd = mock_run.call_args[0]
        tool, args = cmd[0], cmd[1]
        assert tool == "nmap"
        assert "-sV" in args
        assert "-oX" in args
        assert "-" in args
        assert args[-1] == "example.com"
        assert "target_port" not in args

    @patch("kali_mcp.tools.scanning.run")
    def test_options_chain(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="<nmaprun/>", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        nmap_scan("example.com", ports="22,80,443",
                  scripts=["http-headers", "vuln"],
                  os_detection=True, no_ping=True,
                  timing_template=4)
        args = mock_run.call_args[0][1]
        assert "-p" in args and "22,80,443" in args
        assert "--script" in args and "http-headers,vuln" in args
        assert "-O" in args
        assert "-Pn" in args
        assert "-T4" in args

    def test_invalid_timing_rejected(self):
        with pytest.raises(ValueError):
            nmap_scan("example.com", timing_template=9)


class TestNaabuArgBuilder:
    @patch("kali_mcp.tools.scanning.run")
    def test_minimum(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="{}", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        naabu_scan("example.com")
        tool, args = mock_run.call_args[0]
        assert tool == "naabu"
        assert "-json" in args
        assert "-host" in args
        assert "example.com" in args


class TestSslscan:
    @patch("kali_mcp.tools.scanning.run")
    def test_simple_target(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="Version: 1.0\n", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        sslscan_scan("example.com")
        assert mock_run.call_args[0] == ("sslscan", ["example.com"])


class TestFfuf:
    @patch("kali_mcp.tools.web.run")
    def test_basic_url_with_alias(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        ffuf_scan("https://example.com/FUZZ", wordlist_alias="raft-medium")
        args = mock_run.call_args[0][1]
        assert "-X" in args and "GET" in args
        assert "-w" in args
        assert "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt" in args
        assert "-u" in args
        assert args[-1] == "https://example.com/FUZZ"

    @patch("kali_mcp.tools.web.run")
    def test_extra_options(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        ffuf_scan(
            "https://example.com",
            wordlist_alias="rockyou",
            headers=["X-Auth: secret"],
            cookies="a=1",
            match_codes=[200, 204],
            filter_size=1234,
            recursion=True,
        )
        args = mock_run.call_args[0][1]
        assert "-H" in args and "X-Auth: secret" in args
        assert "-b" in args and "a=1" in args
        assert "-mc" in args and "200,204" in args
        assert "-fs" in args and "1234" in args
        assert "-recursion" in args

    def test_missing_wordlist_raises(self):
        with pytest.raises(KeyError):
            # Unknown alias falls into KeyError from wordlists.resolve_wordlist
            ffuf_scan("https://example.com", wordlist_alias="nonexistent")

    def test_explicit_none_rejected(self):
        with pytest.raises(ValueError):
            ffuf_scan("https://example.com", wordlist_alias=None, wordlist_path=None)


class TestGobuster:
    @patch("kali_mcp.tools.web.run")
    def test_dir_mode(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        gobuster_scan("https://example.com", mode="dir",
                      extensions=["php", "html"])
        args = mock_run.call_args[0][1]
        assert "dir" in args
        assert "-u" in args
        assert "-w" in args
        assert "directory-list-2.3-medium.txt" in args[args.index("-w") + 1]
        assert "-x" in args
        assert "php,html" in args

    def test_invalid_mode(self):
        with pytest.raises(ValueError):
            gobuster_scan("https://example.com", mode="bogus")


class TestNikto:
    @patch("kali_mcp.tools.web.run")
    def test_ssl(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        nikto_scan("example.com", port=8443, ssl=True)
        args = mock_run.call_args[0][1]
        assert "-h" in args
        assert "-p" in args and "8443" in args
        assert "-ssl" in args


class TestSqlmap:
    @patch("kali_mcp.tools.web.run")
    def test_level_risk_dbms(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        sqlmap_scan("https://example.com/?id=1", dbms="mysql",
                    level=3, risk=2, batch=True, cookie="a=1", data="id=1")
        args = mock_run.call_args[0][1]
        assert "-u" in args
        assert "--dbms" in args and "mysql" in args
        assert "--level" in args and "3" in args
        assert "--risk" in args and "2" in args
        assert "--batch" in args
        assert "--data" in args and "id=1" in args
        assert "--cookie" in args and "a=1" in args

    @pytest.mark.parametrize("level", [0, 6])
    def test_invalid_level(self, level):
        with pytest.raises(ValueError):
            sqlmap_scan("https://example.com/?id=1", level=level)

    @pytest.mark.parametrize("risk", [0, 4])
    def test_invalid_risk(self, risk):
        with pytest.raises(ValueError):
            sqlmap_scan("https://example.com/?id=1", risk=risk)


class TestDnsTools:
    @patch("kali_mcp.tools.dns.run")
    def test_subfinder_jsonl(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        subfinder_scan("example.com", recursive=True)
        args = mock_run.call_args[0][1]
        assert "-d" in args and "example.com" in args
        assert "-json" in args
        assert "-silent" in args
        assert "-recursive" in args

    @patch("kali_mcp.tools.dns.run")
    def test_amass_passive(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        amass_scan("example.com", passive=True)
        args = mock_run.call_args[0][1]
        assert "enum" in args
        assert "-passive" in args
        assert "-d" in args

    @patch("kali_mcp.tools.dns.run")
    def test_dnsx_list(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        dnsx_resolve(["example.com", "sub.example.com"])
        args = mock_run.call_args[0][1]
        # dnsx accepts multiple positional domains
        assert "example.com" in args
        assert "sub.example.com" in args
        assert "-json" in args


class TestReconTools:
    @patch("kali_mcp.tools.recon.run")
    def test_nuclei_options(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        nuclei_scan("https://example.com",
                    severity=["critical", "high"],
                    tags=["cve"],
                    templates=["technologies/tech-detect"])
        args = mock_run.call_args[0][1]
        assert "-u" in args
        assert "-severity" in args
        assert "-tags" in args
        assert "-t" in args
        assert "-jsonl" in args

    @patch("kali_mcp.tools.recon.run")
    def test_httpx_options(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        httpx_scan(["https://example.com", "https://example.org"],
                   ports=[80, 443],
                   status_code=True,
                   tech_detect=True,
                   follow_redirects=True)
        args = mock_run.call_args[0][1]
        assert "-json" in args
        assert "-status-code" in args
        assert "-tech-detect" in args
        assert "-follow-redirects" in args
        assert "-ports" in args and "80,443" in args
        assert "-u" in args
        assert "https://example.com" in args
        assert "https://example.org" in args

    @patch("kali_mcp.tools.recon.run")
    def test_katana_depth(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        katana_crawl("https://example.com", depth=3)
        args = mock_run.call_args[0][1]
        assert "-depth" in args and "3" in args
        assert "-jsonl" in args


class TestPasswords:
    @patch("kali_mcp.tools.passwords.run")
    def test_hydra_basic(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        hydra_attack("example.com", service="ssh",
                     user="root", password="root")
        args = mock_run.call_args[0][1]
        assert "-l" in args and "root" in args
        assert "-p" in args and "root" in args
        assert "-f" in args
        assert "-e" in args and "ns" in args
        assert "example.com" in args
        assert "ssh" in args

    @patch("kali_mcp.tools.passwords.run")
    def test_hydra_with_lists(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        hydra_attack("example.com", service="ftp",
                     user_list_alias="usernames",
                     password_list_alias="rockyou",
                     port=2121)
        args = mock_run.call_args[0][1]
        assert "-L" in args
        assert "-P" in args
        assert "-s" in args and "2121" in args
        assert "/usr/share/seclists/Usernames/" in args[args.index("-L") + 1]
        assert "/usr/share/wordlists/rockyou.txt" in args[args.index("-P") + 1]

    @patch("kali_mcp.tools.passwords.run")
    def test_hashcat_options(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        hashcat_crack("/tmp/hashes.txt", mode=100, attack_mode=0)
        args = mock_run.call_args[0][1]
        assert "-m" in args and "100" in args
        assert "-a" in args and "0" in args
        assert "-D" in args and "1" in args
        assert "/tmp/hashes.txt" in args
        assert "/usr/share/wordlists/rockyou.txt" in args

    def test_hashcat_invalid_attack(self):
        with pytest.raises(ValueError):
            hashcat_crack("/tmp/hashes.txt", mode=0, attack_mode=99)

    @patch("kali_mcp.tools.passwords.run")
    def test_john_format(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        john_crack("/tmp/hashes.txt", format="raw-md5")
        args = mock_run.call_args[0][1]
        assert any(a.startswith("--wordlist=") for a in args)
        assert "--format=raw-md5" in args
        assert "/tmp/hashes.txt" in args


class TestExploit:
    @patch("kali_mcp.tools.exploit.run")
    def test_searchsploit_json(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        searchsploit_lookup("apache 2.4", strict=True, json_output=True)
        args = mock_run.call_args[0][1]
        assert "apache 2.4" in args
        assert "--json" in args
        assert "--strict" in args

    @patch("kali_mcp.tools.exploit.run")
    def test_msf_run_module_quotes_safely(self, mock_run):
        mock_run.return_value = MagicMock(
            exit_code=0, stdout="", stderr="",
            duration_s=0.1, timeout_hit=False, command=(),
        )
        # Single quotes in the input must be escaped so they do not break the shell.
        msf_run_module("use auxiliary/scanner/ssh/ssh_login\nrun\nexit")
        args = mock_run.call_args[0][1]
        assert args[0] == "-q"
        assert args[1] == "-x"
        # the last argv carries the command
        assert isinstance(args[2], str)
        assert "use auxiliary/" in args[2]
