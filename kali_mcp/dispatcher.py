"""
Generic dispatcher.

Allows running any binary available inside Kali without requiring a
specific wrapper. It is the mechanism that covers the rest of the tool
pool (600+).

Defensive validation: even with shell=False, we validate the tool name
and arguments to prevent injection in upper layers and guarantee
predictable behavior.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .runner import run
from .parser import raw_payload

logger = logging.getLogger("kali_mcp.dispatcher")

# Binary name: letters, digits, + _ . - ; must start with alphanumeric.
_TOOL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+_.\-]*$")

# "Safe" argument: any visible ASCII character except NUL and newline.
# Allows URLs, paths, flags. Rejects control characters.
_ARG_RE = re.compile(r"^[^\x00-\x1f\x7f]*$")


def _validate_tool(tool: str) -> None:
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool must be a non-empty string")
    if not _TOOL_RE.match(tool):
        raise ValueError(f"invalid tool name: {tool!r}")


def _validate_args(args: list[str]) -> None:
    if not isinstance(args, (list, tuple)):
        raise ValueError("args must be a list")
    for a in args:
        if not isinstance(a, str):
            raise ValueError(f"non-string argument: {a!r}")
        if "\x00" in a:
            raise ValueError("argument contains NUL")
        if not _ARG_RE.match(a):
            raise ValueError(f"argument contains a control character: {a!r}")


def kali_run(
    tool: str,
    args: list[str],
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Runs any binary available inside Kali via Distrobox.

    Example:
        kali_run("cewl", ["https://site"])
        -> distrobox enter kali -- cewl https://site

    Returns a standardized payload:
        {"result": null, "stdout": ..., "stderr": ...,
         "exit_code": 0, "duration_s": ..., "timeout_hit": false,
         "parse_error": null}
    """
    _validate_tool(tool)
    _validate_args(args)

    logger.info("dispatcher.kali_run tool=%s args=%s", tool, args)
    result = run(tool, list(args), timeout_s=timeout_s)
    return raw_payload(
        stdout=result.stdout,
        stderr=result.stderr,
        exit_code=result.exit_code,
        timeout_hit=result.timeout_hit,
        duration_s=result.duration_s,
        result=None,
    )


def kali_tools() -> list[str]:
    """
    Lists binaries available inside the Kali container.

    Uses `compgen -c` (faster) with a fallback to `ls /usr/bin`.
    """
    # compgen -c lists every command available in the shell.
    result = run(
        "bash",
        ["-lc", "compgen -c 2>/dev/null | sort -u || ls /usr/bin"],
        timeout_s=60.0,
    )
    if result.exit_code != 0 or not result.stdout:
        # explicit fallback
        result = run("ls", ["/usr/bin"], timeout_s=60.0)

    tools = sorted({line.strip() for line in result.stdout.splitlines() if line.strip()})
    return tools
