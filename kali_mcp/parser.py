"""
Parsers for structured tool outputs.

Key contract: no parser propagates an exception to the caller. On failure,
we return a neutral payload with `parse_error` so the MCP chain always
responds with JSON.
"""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from typing import Any


def parse_json(text: str) -> Any:
    """Tries to parse JSON; on failure returns a dict with the original text."""
    if not text or not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        return {
            "parse_error": str(exc),
            "raw": text[:2000],
        }


def parse_jsonl(text: str) -> list[dict[str, Any]]:
    """Parses JSONL (one object per line)."""
    if not text or not text.strip():
        return []
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def parse_csv(text: str) -> list[dict[str, str]]:
    """Parses a simple CSV (string IO)."""
    if not text or not text.strip():
        return []
    reader = csv.DictReader(io.StringIO(text))
    return [dict(row) for row in reader]


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """
    Converts nmap XML output (`-oX -`) into a structured dict.

    Structure:
        {
            "scanner": "nmap",
            "args": "...",
            "hosts": [
                {
                    "address": "1.2.3.4",
                    "state": "up",
                    "hostnames": ["example.com"],
                    "ports": [
                        {"port": 80, "protocol": "tcp", "state": "open",
                         "service": {"name": "http", "product": "...", "version": "..."}}
                    ]
                }
            ]
        }
    """
    if not xml_text or not xml_text.strip():
        return {"scanner": "nmap", "hosts": [], "parse_error": "empty input"}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return {"scanner": "nmap", "hosts": [], "parse_error": str(exc), "raw_head": xml_text[:500]}

    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        address = addr_el.get("addr") if addr_el is not None else None

        state_el = host_el.find("status")
        state = state_el.get("state") if state_el is not None else "unknown"

        hostnames: list[str] = []
        for hn in host_el.findall("hostnames/hostname"):
            name = hn.get("name")
            if name:
                hostnames.append(name)

        ports: list[dict[str, Any]] = []
        for port_el in host_el.findall("ports/port"):
            try:
                port_id = int(port_el.get("portid", "0"))
            except ValueError:
                port_id = 0
            protocol = port_el.get("protocol", "tcp")
            port_state_el = port_el.find("state")
            port_state = port_state_el.get("state") if port_state_el is not None else "unknown"
            service_el = port_el.find("service")
            service: dict[str, Any] = {}
            if service_el is not None:
                service = {
                    "name": service_el.get("name"),
                    "product": service_el.get("product"),
                    "version": service_el.get("version"),
                    "extrainfo": service_el.get("extrainfo"),
                }
            ports.append(
                {
                    "port": port_id,
                    "protocol": protocol,
                    "state": port_state,
                    "service": service,
                }
            )

        hosts.append(
            {
                "address": address,
                "state": state,
                "hostnames": hostnames,
                "ports": ports,
            }
        )

    args_el = root.get("args")
    return {
        "scanner": "nmap",
        "args": args_el,
        "hosts": hosts,
    }


def raw_payload(
    stdout: str,
    stderr: str,
    exit_code: int,
    timeout_hit: bool = False,
    duration_s: float = 0.0,
    result: Any = None,
    parse_error: str | None = None,
) -> dict[str, Any]:
    """
    Builds a standardized payload using the dispatcher's common schema.

    shape:
        {
            "result": ...,
            "stdout": "...",
            "stderr": "...",
            "exit_code": 0,
            "duration_s": 0.0,
            "timeout_hit": false,
            "parse_error": null
        }
    """
    return {
        "result": result,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
        "duration_s": round(duration_s, 3),
        "timeout_hit": timeout_hit,
        "parse_error": parse_error,
    }
