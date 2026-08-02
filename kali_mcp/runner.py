"""
Single runner: entry point for every tool execution.

Mandatory characteristics:
- shell=False on every call
- argv always as a list
- configurable timeout
- stdout and stderr captured
- structured return value
- structured audit logging
"""

from __future__ import annotations

import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Sequence

logger = logging.getLogger("kali_mcp.runner")

# Defaults. These values are overridable at the module level via env vars.
_DEFAULT_CONTAINER = "kali"
_DEFAULT_TIMEOUT_S = 600.0


@dataclass(frozen=True)
class RunResult:
    """Standardized result of a tool execution."""

    tool: str
    args: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timeout_hit: bool
    command: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        """Converts to a JSON-serializable dictionary."""
        return {
            "tool": self.tool,
            "args": list(self.args),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_s": round(self.duration_s, 3),
            "timeout_hit": self.timeout_hit,
            "command": list(self.command),
        }


def _container_name() -> str:
    """Resolves the container name; allows override via env."""
    return os.environ.get("KALI_MCP_CONTAINER", _DEFAULT_CONTAINER)


def run(
    tool: str,
    args: Sequence[str],
    *,
    timeout_s: float = _DEFAULT_TIMEOUT_S,
    container: str | None = None,
    check: bool = False,
) -> RunResult:
    """
    Executes `tool` with the arguments `args` inside the Distrobox container.

    Args:
        tool: binary name inside Kali (e.g.: 'nmap').
        args: list of arguments; never treated as a single string.
        timeout_s: total timeout in seconds (default 600).
        container: distrobox container name; default `kali`.
        check: if True, raises `subprocess.CalledProcessError` on exit != 0.

    Returns:
        RunResult always populated, even on timeout.
    """
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool must be a non-empty string")
    if not isinstance(args, (list, tuple)):
        raise ValueError("args must be a list or tuple")

    container_name = container or _container_name()
    # CRITICAL: shell=False; argv as a list; we never build a single string.
    cmd: list[str] = ["distrobox", "enter", container_name, "--", tool, *args]

    logger.info(
        "runner.exec tool=%s args_len=%d timeout_s=%s container=%s",
        tool,
        len(args),
        timeout_s,
        container_name,
    )

    started = time.monotonic()
    try:
        completed = subprocess.run(
            cmd,
            shell=False,            # ALWAYS
            capture_output=True,    # capture stdout+stderr
            text=True,              # decode as text
            timeout=timeout_s,
            check=check,
        )
        duration = time.monotonic() - started
        return RunResult(
            tool=tool,
            args=tuple(args),
            exit_code=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            duration_s=duration,
            timeout_hit=False,
            command=tuple(cmd),
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - started
        logger.warning(
            "runner.timeout tool=%s timeout_s=%s after=%.1fs",
            tool,
            timeout_s,
            duration,
        )
        # On timeout, subprocess leaves partial attributes; we capture whatever is there.
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return RunResult(
            tool=tool,
            args=tuple(args),
            exit_code=-1,
            stdout=stdout,
            stderr=stderr,
            duration_s=duration,
            timeout_hit=True,
            command=tuple(cmd),
        )
    except FileNotFoundError as exc:
        # distrobox missing or tool not found inside the container.
        duration = time.monotonic() - started
        logger.error("runner.not_found err=%s", exc)
        return RunResult(
            tool=tool,
            args=tuple(args),
            exit_code=-1,
            stdout="",
            stderr=f"FileNotFoundError: {exc}",
            duration_s=duration,
            timeout_hit=False,
            command=tuple(cmd),
        )
