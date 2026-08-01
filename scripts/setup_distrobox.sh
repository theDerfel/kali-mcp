#!/usr/bin/env bash
# setup_distrobox.sh — provisiona o container Kali via distrobox.
# Interativo: pergunta o metapacote no momento da instalação.

set -euo pipefail

CONTAINER_NAME="${KALI_MCP_CONTAINER:-kali}"

# 1. Pré-requisito: docker funcional sem sudo
echo "[setup] verificando docker..."
if ! docker ps >/dev/null 2>&1; then
    echo "[setup] ERRO: 'docker ps' falhou."
    echo "[setup] provável causa: você não está no grupo docker."
    echo "[setup] execute uma vez:"
    echo "    sudo usermod -aG docker $USER && newgrp docker"
    echo "[setup] (ou faça logout/login) e rode este script novamente."
    exit 1
fi

# 2. distrobox no PATH (instalação local se necessário)
if ! command -v distrobox >/dev/null 2>&1; then
    echo "[setup] distrobox ausente. instalando em ~/.local/bin..."
    mkdir -p "${HOME}/.local/bin"
    curl -sSL https://raw.githubusercontent.com/89luca89/distrobox/main/install | bash -s -- --prefix "${HOME}/.local"
    # shellcheck disable=SC1091
    export PATH="${HOME}/.local/bin:${PATH}"
fi
echo "[setup] distrobox: $(distrobox --version 2>&1 | head -1)"

# 3. Container já existe?
if distrobox list 2>/dev/null | grep -qE "^${CONTAINER_NAME}[[:space:]]"; then
    echo "[setup] container '${CONTAINER_NAME}' já existe. pulando criação."
else
    echo "[setup] criando container '${CONTAINER_NAME}' (kalilinux/kali-rolling)..."
    distrobox create --name "${CONTAINER_NAME}" --image kalilinux/kali-rolling --yes
fi

# 4. Pergunta o metapacote (interativo)
echo "[setup] Metapacotes disponíveis:"
echo "  1) kali-linux-large     (recomendado, ~10GB, cobre a maioria dos casos)"
echo "  2) kali-linux-everything (~20GB+, todas as ~600 ferramentas)"
echo

read -r -p "[setup] escolha [1/2] (default 1): " choice
choice="${choice:-1}"

case "$choice" in
    1)
        META="kali-linux-large"
        ;;
    2)
        META="kali-linux-everything"
        ;;
    *)
        echo "[setup] opção inválida: $choice" >&2
        exit 2
        ;;
esac

echo "[setup] metapacote escolhido: $META"

# 5. Atualização completa do Kali
echo "[setup] atualizando (apt update + apt full-upgrade) — pode demorar..."
distrobox enter "${CONTAINER_NAME}" -- bash -lc '
    set -e
    apt update
    apt full-upgrade -y
'

# 6. Instalação do metapacote
echo "[setup] instalando ${META} — pode demorar bastante..."
distrobox enter "${CONTAINER_NAME}" -- sudo apt install -y "${META}"

# 7. Pós-instalação útil (garante wordlists)
echo "[setup] baixando/atualizando wordlists (rockyou se necessário)..."
distrobox enter "${CONTAINER_NAME}" -- bash -lc '
    set -e
    if [ ! -e /usr/share/wordlists/rockyou.txt ]; then
        if [ -e /usr/share/wordlists/rockyou.txt.gz ]; then
            gunzip -k /usr/share/wordlists/rockyou.txt.gz || true
        fi
    fi
    ls -la /usr/share/wordlists/ | head -5
'

echo "[setup] container pronto."
echo "[setup] valide com:"
echo "    distrobox enter ${CONTAINER_NAME} -- nmap --version"
echo "    distrobox enter ${CONTAINER_NAME} -- nuclei --version"
