# kali-mcp

An MCP (Model Context Protocol) stdio server that exposes the Kali Linux
ecosystem running inside a Distrobox container. The whole of Kali becomes a
layer of tools accessible to pentest agents (Claude Code, OpenCode, etc.) via
MCP, with execution isolated from the host.

## Architecture

```
Host Linux
├── alias `kali` + ~/.local/bin/kali
├── MCP server (FastMCP stdio)
├── runner / dispatcher / parser / wordlists
└── Distrobox `kali`
        └── kalilinux/kali-rolling
                ├── nmap, nuclei, httpx, subfinder, sqlmap,
                ├── hydra, hashcat, john, ffuf, gobuster,
                └── the entire pool (~600 tools, via kali_run)
```

Every execution goes through `distrobox enter kali -- ...` with
`subprocess.run(..., shell=False)`. Nothing runs on the host.

## Prerequisites

- **Linux** with a working Docker without sudo for the current user.
- The current user in the `docker` group (without this, any `docker ps` fails
  and the setup aborts with a clear instruction).
- `python3 >= 3.11`.
- `curl` (only if Distrobox needs to be installed by the setup script).

## Setup

```bash
# 1. (once) ensure Docker access without sudo
sudo usermod -aG docker $USER && newgrp docker
# on some systems a logout/login is required for the group to take effect

# 2. at the project root:
scripts/bootstrap.sh          # creates venv + installs deps (editable)
scripts/setup_distrobox.sh    # creates the container; prompts for the metapackage (large/everything)
scripts/install_alias.sh      # creates the 'kali' alias + ~/.local/bin/kali
scripts/register_mcp.sh       # registers in ~/.claude.json
```

After re-logging in (or `source ~/.bashrc`), `kali nmap -sV example.com`
runs inside the container. Restart Claude Code to load the MCP.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `KALI_MCP_CONTAINER` | `kali` | Name of the target Distrobox container. |
| `KALI_MCP_LOG_LEVEL` | `INFO` | Server logging level. |
| `KALI_MCP_DEFAULT_TIMEOUT` | `900` | Default timeout (s) propagated to the wrappers. |

## Available tools

### Generic dispatcher

- `kali_run(tool, args, timeout_s=600)` — any Kali binary.
- `kali_tools()` — lists available binaries via `compgen -c`.

### Typed wrappers (22)

| Category | Tools |
|-----------|-------|
| `scanning` | nmap_scan, naabu_scan, sslscan_scan, masscan_scan |
| `web` | ffuf_scan, gobuster_scan, nikto_scan, sqlmap_scan |
| `dns` | subfinder_scan, amass_scan, dnsx_resolve |
| `recon` | nuclei_scan, httpx_scan, katana_crawl |
| `passwords` | hydra_attack, hashcat_crack, john_crack |
| `exploit` | searchsploit_lookup, msf_run_module, msf_search_modules |
| `misc` | theharvester_scan, wpscan_run |

Every typed tool returns a standardized payload:

```json
{
  "result": "<structured or null>",
  "stdout": "...",
  "stderr": "...",
  "exit_code": 0,
  "duration_s": 1.23,
  "timeout_hit": false,
  "parse_error": null
}
```

### Wordlists

Do not supply arbitrary paths. Use aliases — all resolve inside the
container (`/usr/share/wordlists/...`, `/usr/share/seclists/...`):

```
rockyou            /usr/share/wordlists/rockyou.txt
directory-medium   /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt
raft-large         /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt
fuzz-medium        /usr/share/seclists/Discovery/Fuzzing/fuzz-Bo0oM.txt
passwords-common   /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt
usernames          /usr/share/seclists/Usernames/Honeypot-Captures/multiplesources-users-from-bigfile.txt
```

Full list via `from kali_mcp.wordlists import list_aliases`.

## Security

- `subprocess.run(shell=False)` on every tool invocation.
- Strict regex in `dispatcher._validate_tool`: `^[a-zA-Z0-9][a-zA-Z0-9+_.\-]*$`.
- Rejection of NUL and control characters in arguments.
- Structured logging of every execution in `kali_mcp.runner`.
- Mandatory timeouts (default 600s; some wrappers use 900s or 1800s).
- Automatic backup of `~/.claude.json` before any edit.
- Setup requires a working Docker; aborts with a clear message on failure.

## Tests

```bash
~/.local/kali-mcp/venv/bin/python -m pytest
```

The tests do not require an active container — they use mocks for
`subprocess.run`. For integration tests mark them with
`pytest.mark.integration`.

## Structure

```
kali-mcp/
├── pyproject.toml
├── README.md
├── scripts/                      bootstrap.sh, setup_distrobox.sh, install_alias.sh, register_mcp.sh
├── kali_mcp/
│   ├── __init__.py
│   ├── server.py                 FastMCP, registers tools
│   ├── runner.py                 subprocess.run shell=False
│   ├── dispatcher.py             kali_run / kali_tools
│   ├── parser.py                 XML / JSONL / CSV
│   ├── wordlists.py              aliases → paths inside the container
│   └── tools/
│       ├── scanning.py
│       ├── web.py
│       ├── dns.py
│       ├── recon.py
│       ├── passwords.py
│       ├── exploit.py
│       └── misc.py
├── schema/
│   └── mcp_schema.json
└── tests/                        pytest + fixtures
```

## Adding new tools

Create a typed Python function in `kali_mcp/tools/<category>.py`,
document the arguments, build `args: list[str]`, call `runner.run(...)`,
and return the payload via `parser.raw_payload`. In `server.py` register it
with `mcp.tool(name="...")(...)`. No other change is needed.

For tools outside the current categories, prefer `kali_run` via
`dispatcher.py` — it is the simplest path and covers the entire pool.

## Troubleshooting

### `distrobox enter kali` hangs indefinitely / `no such container kali`

Distrobox auto-detects the container manager and **prioritizes Podman** when
present in the PATH. If the `kali` container was created with Docker, Podman
does not see it, and `distrobox list` returns empty while `distrobox enter`
stalls waiting for the container to be created. Typical symptom: the MCP server
exceeds the timeout (120s, 1800s) without responding.

Solution: force the Docker backend. Create `~/.distroboxrc`:

```bash
cat > ~/.distroboxrc <<'EOF'
DBX_CONTAINER_MANAGER=docker
EOF
```

This file is read at runtime on every `distrobox enter`, no MCP server restart
needed. Validate with:

```bash
distrobox list                       # should list the kali container
distrobox enter kali -- echo ok       # should respond in a few seconds
```

### `permission denied while trying to connect to the docker API`

The current user is not in the `docker` group. Run once:

```bash
sudo usermod -aG docker $USER && newgrp docker
```

On some systems a logout/login is required for the group to take effect.

### Tools not found inside the container

The `kalilinux/kali-rolling` image is minimal. The metapackage chosen in
`scripts/setup_distrobox.sh` (`kali-linux-large` or `kali-linux-everything`)
installs the tool pool. To install individual tools afterwards:

```bash
distrobox enter kali -- sudo apt install -y nmap nuclei sqlmap
```

### `httpx` returns `ModuleNotFoundError: No module named 'httpx'`

There is a Python `httpx` binary in the host PATH that is being captured
before the ProjectDiscovery prober inside the container. This indicates that
the host PATH is leaking into `distrobox enter`. Remove or rename the Python
shim in `~/.local/bin/httpx`, or install the ProjectDiscovery `httpx` via Go
inside the container.

### MCP client timeout on long scans

Offensive scans may last longer than the default MCP client timeout. For
Claude Code, configure a high `timeout` (ms) in the `kali-mcp` server block
in `~/.claude.json`, or adjust `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` globally
(in milliseconds; `0` disables it).

## License

MIT.
