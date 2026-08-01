"""Configuração de testes: paths e fixtures compartilhadas."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Garante que kali_mcp seja importável sem instalação.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"


def read_fixture(name: str) -> str:
    return (FIXTURES_DIR / name).read_text(encoding="utf-8")
