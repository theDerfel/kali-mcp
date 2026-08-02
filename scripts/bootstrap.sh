#!/usr/bin/env bash
# bootstrap.sh — creates the kali-mcp venv and installs dependencies.
# Idempotent: re-running does not corrupt anything.

set -euo pipefail

VENV="${HOME}/.local/kali-mcp/venv"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"

echo "[bootstrap] Python: $($PYTHON_BIN --version 2>&1)"
echo "[bootstrap] Venv:   $VENV"
echo "[bootstrap] Project: $PROJECT_DIR"

if [[ ! -d "$VENV" ]]; then
    echo "[bootstrap] creating venv..."
    "$PYTHON_BIN" -m venv "$VENV"
fi

# shellcheck disable=SC1091
source "$VENV/bin/activate"

echo "[bootstrap] upgrade pip..."
pip install --upgrade pip --quiet

echo "[bootstrap] installing deps..."
pip install --quiet -e "$PROJECT_DIR[dev]"

echo "[bootstrap] validating import..."
"$VENV/bin/python" -c "from mcp.server.fastmcp import FastMCP; from kali_mcp import server; print('OK')"

echo "[bootstrap] done."
echo "[bootstrap] Next steps:"
echo "  1. scripts/setup_distrobox.sh   # creates the container (interactive)"
echo "  2. scripts/install_alias.sh     # creates alias and ~/.local/bin/kali"
echo "  3. scripts/register_mcp.sh      # registers in ~/.claude.json"
