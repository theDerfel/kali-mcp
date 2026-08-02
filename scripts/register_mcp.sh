#!/usr/bin/env bash
# register_mcp.sh — registers kali-mcp in ~/.claude.json (global mcpServers key).
# Idempotent: detects an existing entry and prompts before overwriting.

set -euo pipefail

CLAUDE_JSON="${HOME}/.claude.json"
VENV_PY="${HOME}/.local/kali-mcp/venv/bin/python"

# Resolve the server.py path relative to the script directory,
# avoiding hardcoding /home/<user>/projetos/kali-mcp.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVER_PY="${PROJECT_DIR}/kali_mcp/server.py"

if [[ ! -x "$VENV_PY" ]]; then
    echo "[register_mcp] ERROR: venv not found at $VENV_PY" >&2
    echo "[register_mcp] run first: scripts/bootstrap.sh" >&2
    exit 1
fi
if [[ ! -f "$SERVER_PY" ]]; then
    echo "[register_mcp] ERROR: server.py not found at $SERVER_PY" >&2
    exit 1
fi
if [[ ! -f "$CLAUDE_JSON" ]]; then
    echo "[register_mcp] ERROR: $CLAUDE_JSON missing" >&2
    exit 1
fi

# Backup
BAK="${CLAUDE_JSON}.bak.kali-mcp"
if [[ ! -f "$BAK" ]]; then
    cp -p "$CLAUDE_JSON" "$BAK"
    echo "[register_mcp] backup created at $BAK"
fi

# Edit via Python (preserves formatting where possible and handles JSON minimally).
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
    print(f"WARNING: 'kali-mcp' already exists in mcpServers.")
    print(f"  current: {json.dumps(servers['kali-mcp'])}")
    resp = input("overwrite? [y/N]: ").strip().lower()
    if resp != "y":
        print("nothing changed. exiting.")
        sys.exit(0)

servers["kali-mcp"] = new_entry
claude_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
print(f"registered 'kali-mcp' in {claude_json}")
print(f"  command: {venv_py}")
print(f"  args:    {server_py}")
PYEOF

echo "[register_mcp] done. restart Claude Code to load it."
