#!/usr/bin/env bash
# install_alias.sh — cria alias 'kali' e script wrapper.
# Sem sudo: instala em ~/.local/bin (PATH) e amarra no ~/.bashrc.

set -euo pipefail

CONTAINER_NAME="${KALI_MCP_CONTAINER:-kali}"
INSTALL_DIR="${HOME}/.local/bin"
WRAPPER="${INSTALL_DIR}/kali"
BASHRC="${HOME}/.bashrc"

mkdir -p "${INSTALL_DIR}"

# 1. Script wrapper robusto (pode ser invocado de qualquer shell)
cat > "${WRAPPER}" <<EOF
#!/usr/bin/env bash
# Auto-gerado por kali-mcp/scripts/install_alias.sh
# Encaminha argumentos para o container '${CONTAINER_NAME}' via distrobox.
exec distrobox enter ${CONTAINER_NAME} -- "\$@"
EOF
chmod +x "${WRAPPER}"

echo "[install_alias] wrapper criado: ${WRAPPER}"

# 2. Alias no ~/.bashrc (idempotente)
ALIAS_LINE="alias kali='${WRAPPER}'"
touch "${BASHRC}"
if grep -qF "${ALIAS_LINE}" "${BASHRC}"; then
    echo "[install_alias] alias já presente em ${BASHRC}"
else
    {
        echo ""
        echo "# kali-mcp: alias para execucao de binarios dentro do container"
        echo "${ALIAS_LINE}"
    } >> "${BASHRC}"
    echo "[install_alias] alias adicionado em ${BASHRC}"
fi

echo "[install_alias] validando..."
"${WRAPPER}" bash -c 'echo "ola de dentro do container: $(whoami)@$(hostname)"'

echo "[install_alias] pronto."
echo "[install_alias] uso: kali nmap -sV exemplo.com"
echo "[install_alias] em shells novos abra um novo terminal, ou:"
echo "    source ${BASHRC}"
