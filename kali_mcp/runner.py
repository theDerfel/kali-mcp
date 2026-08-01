"""
Runner único: ponto de entrada para toda execução de ferramenta.

Características obrigatórias:
- shell=False em todas as chamadas
- argv sempre como lista
- timeout configurável
- stdout e stderr capturados
- retorno estruturado
- logging estruturado de auditoria
"""

from __future__ import annotations

import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Sequence

logger = logging.getLogger("kali_mcp.runner")

# Defaults
_DEFAULT_CONTAINER = "kali"
_DEFAULT_TIMEOUT_S = 600.0


@dataclass(frozen=True)
class RunResult:
    """Resultado padronizado de uma execução de ferramenta."""

    tool: str
    args: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    timeout_hit: bool
    command: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        """Converte para dicionário JSON-serializável."""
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
    """Resolve o nome do container; permite override via env."""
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
    Executa `tool` com os argumentos `args` dentro do container Distrobox.

    Args:
        tool: nome do binário dentro do Kali (ex.: 'nmap').
        args: lista de argumentos; nunca é tratada como string única.
        timeout_s: timeout total em segundos (default 600).
        container: nome do container distrobox; default `kali`.
        check: se True, levanta `subprocess.CalledProcessError` em exit != 0.

    Returns:
        RunResult sempre preenchido, mesmo em caso de timeout.
    """
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool deve ser string não vazia")
    if not isinstance(args, (list, tuple)):
        raise ValueError("args deve ser lista ou tupla")

    container_name = container or _container_name()
    # CRÍTICO: shell=False; argv como lista; nunca montamos string única.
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
            shell=False,            # SEMPRE
            capture_output=True,    # captura stdout+stderr
            text=True,              # decodifica como texto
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
        # Em timeout, subprocess deixa atributos parciais; capturamos o que houver.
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
        # distrobox ausente ou tool não encontrado dentro do container.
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
