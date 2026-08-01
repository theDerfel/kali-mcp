"""
Dispatcher genérico.

Permite executar qualquer binário disponível dentro do Kali sem exigir
wrapper específico. É o mecanismo que cobre todo o restante do pool de
ferramentas (600+).

Validação defensiva: mesmo com shell=False, validamos nome de tool e
argumentos para evitar injeção em camadas superiores e garantir
comportamento previsível.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .runner import run
from .parser import raw_payload

logger = logging.getLogger("kali_mcp.dispatcher")

# Nome de binário: letras, dígitos, + _ . - ; começa com alfanumérico.
_TOOL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+_.\-]*$")

# Argumento "seguro": qualquer caractere ASCII visível exceto NUL e newline.
# Permite URLs, paths, flags. Rejeita controle.
_ARG_RE = re.compile(r"^[^\x00-\x1f\x7f]*$")


def _validate_tool(tool: str) -> None:
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool deve ser string não vazia")
    if not _TOOL_RE.match(tool):
        raise ValueError(f"nome de tool inválido: {tool!r}")


def _validate_args(args: list[str]) -> None:
    if not isinstance(args, (list, tuple)):
        raise ValueError("args deve ser lista")
    for a in args:
        if not isinstance(a, str):
            raise ValueError(f"argumento não-string: {a!r}")
        if "\x00" in a:
            raise ValueError("argumento contém NUL")
        if not _ARG_RE.match(a):
            raise ValueError(f"argumento contém caractere de controle: {a!r}")


def kali_run(
    tool: str,
    args: list[str],
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """
    Executa qualquer binário disponível dentro do Kali via Distrobox.

    Exemplo:
        kali_run("cewl", ["https://site"])
        -> distrobox enter kali -- cewl https://site

    Retorna payload padronizado:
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
    Lista binários disponíveis dentro do container Kali.

    Usa `compgen -c` (mais rápido) com fallback para `ls /usr/bin`.
    """
    # compgen -c lista todos os comandos disponíveis no shell.
    result = run(
        "bash",
        ["-lc", "compgen -c 2>/dev/null | sort -u || ls /usr/bin"],
        timeout_s=60.0,
    )
    if result.exit_code != 0 or not result.stdout:
        # fallback explícito
        result = run("ls", ["/usr/bin"], timeout_s=60.0)

    tools = sorted({line.strip() for line in result.stdout.splitlines() if line.strip()})
    return tools
