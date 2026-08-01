# kali-mcp

Servidor MCP (Model Context Protocol) stdio que expõe o ecossistema Kali Linux
rodando dentro de um container Distrobox. O Kali inteiro vira uma camada de
ferramentas acessíveis a agentes de pentest (Claude Code, OpenCode, etc.) via
MCP, com execução isolada do host.

## Arquitetura

```
Host Linux
├── alias `kali` + ~/.local/bin/kali
├── MCP server (FastMCP stdio)
├── runner / dispatcher / parser / wordlists
└── Distrobox `kali`
        └── kalilinux/kali-rolling
                ├── nmap, nuclei, httpx, subfinder, sqlmap,
                ├── hydra, hashcat, john, ffuf, gobuster,
                └── todo o pool (~600 ferramentas, via kali_run)
```

Toda execução passa por `distrobox enter kali -- ...` com
`subprocess.run(..., shell=False)`. Nada roda no host.

## Pré-requisitos

- **Linux** com Docker funcional sem sudo para o usuário atual.
- O usuário atual no grupo `docker` (sem isso, qualquer `docker ps` falha e o
  setup aborta com instrução clara).
- `python3 >= 3.11`.
- `curl` (apenas se o Distrobox precisar ser instalado pelo script de setup).

## Setup

```bash
# 1. (uma vez) garantir acesso ao Docker sem sudo
sudo usermod -aG docker $USER && newgrp docker
# em alguns sistemas é necessário logout/login para o grupo surtir efeito

# 2. na raiz do projeto:
scripts/bootstrap.sh          # cria venv + instala deps (editable)
scripts/setup_distrobox.sh    # cria container; pergunta o metapacote (large/everything)
scripts/install_alias.sh      # cria alias 'kali' + ~/.local/bin/kali
scripts/register_mcp.sh       # registra em ~/.claude.json
```

Depois de re-logado (ou `source ~/.bashrc`), `kali nmap -sV exemplo.com`
executa dentro do container. Reinicie o Claude Code para carregar o MCP.

### Variáveis de ambiente

| Variável | Default | Descrição |
|----------|---------|-----------|
| `KALI_MCP_CONTAINER` | `kali` | Nome do container Distrobox alvo. |
| `KALI_MCP_LOG_LEVEL` | `INFO` | Nível de logging do servidor. |
| `KALI_MCP_DEFAULT_TIMEOUT` | `900` | Timeout default (s) propagado para os wrappers. |

## Tools disponíveis

### Dispatcher genérico

- `kali_run(tool, args, timeout_s=600)` — qualquer binário do Kali.
- `kali_tools()` — lista binários disponíveis via `compgen -c`.

### Wrappers tipados (22)

| Categoria | Tools |
|-----------|-------|
| `scanning` | nmap_scan, naabu_scan, sslscan_scan, masscan_scan |
| `web` | ffuf_scan, gobuster_scan, nikto_scan, sqlmap_scan |
| `dns` | subfinder_scan, amass_scan, dnsx_resolve |
| `recon` | nuclei_scan, httpx_scan, katana_crawl |
| `passwords` | hydra_attack, hashcat_crack, john_crack |
| `exploit` | searchsploit_lookup, msf_run_module, msf_search_modules |
| `misc` | theharvester_scan, wpscan_run |

Toda tool tipada devolve payload padronizado:

```json
{
  "result": "<estruturado ou null>",
  "stdout": "...",
  "stderr": "...",
  "exit_code": 0,
  "duration_s": 1.23,
  "timeout_hit": false,
  "parse_error": null
}
```

### Wordlists

Não forneça paths arbitrários. Use aliases — todos resolvem para dentro do
container (`/usr/share/wordlists/...`, `/usr/share/seclists/...`):

```
rockyou            /usr/share/wordlists/rockyou.txt
directory-medium   /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt
raft-large         /usr/share/seclists/Discovery/Web-Content/raft-large-words.txt
fuzz-medium        /usr/share/seclists/Discovery/Fuzzing/fuzz-Bo0oM.txt
passwords-common   /usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt
usernames          /usr/share/seclists/Usernames/Honeypot-Captures/multiplesources-users-from-bigfile.txt
```

Lista completa via `from kali_mcp.wordlists import list_aliases`.

## Segurança

- `subprocess.run(shell=False)` em toda invocação de tool.
- Regex estrita em `dispatcher._validate_tool`: `^[a-zA-Z0-9][a-zA-Z0-9+_.\-]*$`.
- Rejeição de NUL e caracteres de controle em argumentos.
- Logging estruturado de cada execução em `kali_mcp.runner`.
- Timeouts obrigatórios (default 600s; alguns wrappers usam 900s ou 1800s).
- Backup automático do `~/.claude.json` antes de qualquer edição.
- Setup exige Docker funcional; aborta com mensagem clara em falha.

## Testes

```bash
~/.local/kali-mcp/venv/bin/python -m pytest
```

Os testes não exigem container ativo — usam mocks para `subprocess.run`.
Para testes integrados marque com `pytest.mark.integration`.

## Estrutura

```
kali-mcp/
├── pyproject.toml
├── README.md
├── scripts/                      bootstrap.sh, setup_distrobox.sh, install_alias.sh, register_mcp.sh
├── kali_mcp/
│   ├── __init__.py
│   ├── server.py                 FastMCP, registra tools
│   ├── runner.py                 subprocess.run shell=False
│   ├── dispatcher.py             kali_run / kali_tools
│   ├── parser.py                 XML / JSONL / CSV
│   ├── wordlists.py              aliases → paths no container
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

## Adicionando novas tools

Crie uma função Python tipada em `kali_mcp/tools/<categoria>.py`,
documente argumentos, monte `args: list[str]`, chame `runner.run(...)`,
devolva o payload via `parser.raw_payload`. Em `server.py` registre com
`mcp.tool(name="...")(...)`. Nenhuma outra mudança necessária.

Para ferramentas fora das categorias atuais, prefira `kali_run` via
`dispatcher.py` — é o caminho mais simples e cobre todo o pool.

## Troubleshooting

### `distrobox enter kali` trava indefinidamente / `no such container kali`

O Distrobox autodetecta o container manager e **prioriza o Podman** quando
presente no PATH. Se o container `kali` foi criado com Docker, o Podman não o
enxerga, e `distrobox list` retorna vazio enquanto `distrobox enter` fica
parado aguardando criação do container. Sintoma típico: o servidor MCP
ultrapassa o timeout (120s, 1800s) sem responder.

Solução: forçar o backend Docker. Crie `~/.distroboxrc`:

```bash
cat > ~/.distroboxrc <<'EOF'
DBX_CONTAINER_MANAGER=docker
EOF
```

Esse arquivo é lido em runtime a cada `distrobox enter`, dispensando reinício
do servidor MCP. Valide com:

```bash
distrobox list                       # deve listar o container kali
distrobox enter kali -- echo ok       # deve responder em poucos segundos
```

### `permission denied while trying to connect to the docker API`

O usuário atual não está no grupo `docker`. Execute uma vez:

```bash
sudo usermod -aG docker $USER && newgrp docker
```

Em alguns sistemas é necessário logout/login para o grupo surtir efeito.

### Ferramentas não encontradas dentro do container

A imagem `kalilinux/kali-rolling` é mínima. O metapacote escolhido em
`scripts/setup_distrobox.sh` (`kali-linux-large` ou `kali-linux-everything`)
instala o pool de ferramentas. Para instalar ferramentas individuais depois:

```bash
distrobox enter kali -- sudo apt install -y nmap nuclei sqlmap
```

### `httpx` retorna `ModuleNotFoundError: No module named 'httpx'`

Existe um binário Python `httpx` no PATH do host que está sendo capturado
antes do prober do ProjectDiscovery dentro do container. Isso indica que o
PATH do host está vazando para dentro do `distrobox enter`. Remova ou renomeie
o shim Python em `~/.local/bin/httpx`, ou instale o `httpx` do ProjectDiscovery
via Go dentro do container.

### Timeout do cliente MCP em scans longos

Scans ofensivos podem durar mais que o timeout default do cliente MCP. Para o
Claude Code, configure um `timeout` (ms) elevado no bloco do servidor
`kali-mcp` em `~/.claude.json`, ou ajuste `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`
globalmente (em milissegundos; `0` desativa).

## Licença

MIT.
