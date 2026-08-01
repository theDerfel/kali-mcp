"""Testa parsers de saídas estruturadas."""

from __future__ import annotations

from tests.conftest import read_fixture

from kali_mcp.parser import (
    parse_csv,
    parse_json,
    parse_jsonl,
    parse_nmap_xml,
    raw_payload,
)


class TestParseJson:
    def test_valid_json(self):
        assert parse_json('{"a": 1}') == {"a": 1}

    def test_invalid_json_returns_error_dict(self):
        result = parse_json("not-json")
        assert isinstance(result, dict)
        assert "parse_error" in result
        assert result["raw"] == "not-json"

    def test_empty_string(self):
        assert parse_json("") is None


class TestParseJsonl:
    def test_valid_jsonl(self):
        text = read_fixture("nuclei_sample.jsonl")
        out = parse_jsonl(text)
        assert isinstance(out, list)
        assert len(out) == 3
        assert out[0]["template-id"] == "cve-2021-44228"

    def test_skips_invalid_lines(self):
        text = (
            '{"a": 1}\n'
            'not-a-json\n'
            '{"b": 2}\n'
        )
        out = parse_jsonl(text)
        assert out == [{"a": 1}, {"b": 2}]

    def test_empty_returns_empty_list(self):
        assert parse_jsonl("") == []


class TestParseCsv:
    def test_basic_csv(self):
        result = parse_csv("a,b,c\n1,2,3\n4,5,6")
        assert result == [
            {"a": "1", "b": "2", "c": "3"},
            {"a": "4", "b": "5", "c": "6"},
        ]


class TestParseNmapXml:
    def test_full_nmap_fixture(self):
        text = read_fixture("nmap_sample.xml")
        out = parse_nmap_xml(text)
        assert out["scanner"] == "nmap"
        assert out["args"] == "nmap -sV -oX - example.com"
        assert len(out["hosts"]) == 1
        host = out["hosts"][0]
        assert host["address"] == "93.184.216.34"
        assert host["state"] == "up"
        assert "example.com" in host["hostnames"]
        ports_by_id = {p["port"]: p for p in host["ports"]}
        assert 80 in ports_by_id
        assert ports_by_id[80]["state"] == "open"
        assert ports_by_id[80]["service"]["product"] == "nginx"
        assert ports_by_id[80]["service"]["version"] == "1.25.3"

    def test_empty_input_returns_error(self):
        out = parse_nmap_xml("")
        assert "parse_error" in out

    def test_invalid_xml_returns_error(self):
        out = parse_nmap_xml("<not-xml")
        assert "parse_error" in out
        assert "raw_head" in out


class TestRawPayload:
    def test_default_payload_shape(self):
        p = raw_payload(stdout="o", stderr="e", exit_code=0, duration_s=1.234)
        assert p["result"] is None
        assert p["stdout"] == "o"
        assert p["stderr"] == "e"
        assert p["exit_code"] == 0
        assert p["duration_s"] == 1.234
        assert p["timeout_hit"] is False
        assert p["parse_error"] is None

    def test_payload_with_parse_error(self):
        p = raw_payload(stdout="x", stderr="", exit_code=1,
                        result=None, parse_error="bad")
        assert p["parse_error"] == "bad"

    def test_payload_with_structured_result(self):
        p = raw_payload(stdout="json", stderr="", exit_code=0,
                        result={"k": "v"})
        assert p["result"] == {"k": "v"}
