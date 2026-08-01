#!/usr/bin/env bash
# bootstrap.sh — cria o venv do kali-mcp e instala dependências.
# Idempotente: re-rodar não corrompe.

set -euo pipefail

VENV="${HOME}/.local/kali-mcp/venv"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "[bootstrap] Python: $($PYTHON_BIN --version 2>&1)"
echo "[bootstrap] Venv:   $VENV"
echo "[bootstrap] Project: $PROJECT_DIR"

if [[ ! -d "$VENV" ]]; then
    echo "[bootstrap] criando venv..."
    "$PYTHON_BIN" -m venv "$VENV"
fi

# shellcheck disable=SC1091
source "$VENV/bin/activate"

echo "[bootstrap] upgrade pip..."
pip install --upgrade pip --quiet

echo "[bootstrap] instalando deps..."
pip install --quiet -e "$PROJECT_DIR[dev]"

echo "[bootstrap] validando import..."
"$VENV/bin/python" -c "from mcp.server.fastmcp import FastMCP; from kali_mcp import server; print('OK')"

echo "[bootstrap] concluído."
echo "[bootstrap] Próximos passos:"
echo "  1. scripts/setup_distrobox.sh   # cria o container (interativo)"
echo "  2. scripts/install_alias.sh     # cria alias e /usr/local/bin/kali"
echo "  3. scripts/register_mcp.sh      # registra em ~/.claude.json"
