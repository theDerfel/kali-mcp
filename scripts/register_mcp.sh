#!/usr/bin/env bash
# register_mcp.sh — registra o kali-mcp em ~/.claude.json (chave global mcpServers).
# Idempotente: detecta entrada existente e pergunta antes de sobrescrever.

set -euo pipefail

CLAUDE_JSON="${HOME}/.claude.json"
VENV_PY="${HOME}/.local/kali-mcp/venv/bin/python"

# Resolve o caminho do server.py relativo ao diretório do script,
# evitando hardcode de /home/<user>/projetos/kali-mcp.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVER_PY="${PROJECT_DIR}/kali_mcp/server.py"

if [[ ! -x "$VENV_PY" ]]; then
    echo "[register_mcp] ERRO: venv não encontrado em $VENV_PY" >&2
    echo "[register_mcp] rode primeiro: scripts/bootstrap.sh" >&2
    exit 1
fi
if [[ ! -f "$SERVER_PY" ]]; then
    echo "[register_mcp] ERRO: server.py não encontrado em $SERVER_PY" >&2
    exit 1
fi
if [[ ! -f "$CLAUDE_JSON" ]]; then
    echo "[register_mcp] ERRO: $CLAUDE_JSON ausente" >&2
    exit 1
fi

# Backup
BAK="${CLAUDE_JSON}.bak.kali-mcp"
if [[ ! -f "$BAK" ]]; then
    cp -p "$CLAUDE_JSON" "$BAK"
    echo "[register_mcp] backup criado em $BAK"
fi

# Edição via Python (preserva formatação onde possível e trata JSON minimamente).
"$VENV_PY" - "$CLAUDE_JSON" "$VENV_PY" "$SERVER_PY" <<'PYEOF'
import json
import sys
from pathlib import Path

claude_json = Path(sys.argv[1])
venv_py = sys.argv[2]
server_py = sys.argv[3]

data = json.loads(claude_json.read_text(encoding="utf-8"))
servers = data.setdefault("mcpServers", {})

new_entry = {
    "type": "stdio",
    "command": venv_py,
    "args": [server_py],
    "env": {
        "KALI_MCP_DEFAULT_TIMEOUT": "900",
        "KALI_MCP_CONTAINER": "kali",
    },
}

if "kali-mcp" in servers:
    print(f"AVISO: 'kali-mcp' já existe em mcpServers.")
    print(f"  atual: {json.dumps(servers['kali-mcp'])}")
    resp = input("sobrescrever? [y/N]: ").strip().lower()
    if resp != "y":
        print("nada alterado. saindo.")
        sys.exit(0)

servers["kali-mcp"] = new_entry
claude_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
print(f"registrado 'kali-mcp' em {claude_json}")
print(f"  command: {venv_py}")
print(f"  args:    {server_py}")
PYEOF

echo "[register_mcp] pronto. reinicie o Claude Code para carregar."
