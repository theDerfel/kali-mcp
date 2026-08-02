#!/usr/bin/env bash
# setup_distrobox.sh — provisions the Kali container via distrobox.
# Interactive: prompts for the metapackage at install time.

set -euo pipefail

CONTAINER_NAME="${KALI_MCP_CONTAINER:-kali}"

# 1. Prerequisite: docker working without sudo
echo "[setup] checking docker..."
if ! docker ps >/dev/null 2>&1; then
    echo "[setup] ERROR: 'docker ps' failed."
    echo "[setup] likely cause: you are not in the docker group."
    echo "[setup] run once:"
    echo "    sudo usermod -aG docker $USER && newgrp docker"
    echo "[setup] (or log out and back in) and run this script again."
    exit 1
fi

# 2. distrobox in PATH (local install if needed)
if ! command -v distrobox >/dev/null 2>&1; then
    echo "[setup] distrobox missing. installing into ~/.local/bin..."
    mkdir -p "${HOME}/.local/bin"
    curl -sSL https://raw.githubusercontent.com/89luca89/distrobox/main/install | bash -s -- --prefix "${HOME}/.local"
    # shellcheck disable=SC1091
    export PATH="${HOME}/.local/bin:${PATH}"
fi
echo "[setup] distrobox: $(distrobox --version 2>&1 | head -1)"

# 3. Container already exists?
if distrobox list 2>/dev/null | grep -qE "^${CONTAINER_NAME}[[:space:]]"; then
    echo "[setup] container '${CONTAINER_NAME}' already exists. skipping creation."
else
    echo "[setup] creating container '${CONTAINER_NAME}' (kalilinux/kali-rolling)..."
    distrobox create --name "${CONTAINER_NAME}" --image kalilinux/kali-rolling --yes
fi

# 4. Prompt for the metapackage (interactive)
echo "[setup] Available metapackages:"
echo "  1) kali-linux-large     (recommended, ~10GB, covers most use cases)"
echo "  2) kali-linux-everything (~20GB+, all ~600 tools)"
echo

read -r -p "[setup] choose [1/2] (default 1): " choice
choice="${choice:-1}"

case "$choice" in
    1)
        META="kali-linux-large"
        ;;
    2)
        META="kali-linux-everything"
        ;;
    *)
        echo "[setup] invalid option: $choice" >&2
        exit 2
        ;;
esac

echo "[setup] selected metapackage: $META"

# 5. Full Kali update
echo "[setup] updating (apt update + apt full-upgrade) — may take a while..."
distrobox enter "${CONTAINER_NAME}" -- bash -lc '
    set -e
    apt update
    apt full-upgrade -y
'

# 6. Metapackage installation
echo "[setup] installing ${META} — may take quite a while..."
distrobox enter "${CONTAINER_NAME}" -- sudo apt install -y "${META}"

# 7. Useful post-install (ensures wordlists)
echo "[setup] downloading/updating wordlists (rockyou if needed)..."
distrobox enter "${CONTAINER_NAME}" -- bash -lc '
    set -e
    if [ ! -e /usr/share/wordlists/rockyou.txt ]; then
        if [ -e /usr/share/wordlists/rockyou.txt.gz ]; then
            gunzip -k /usr/share/wordlists/rockyou.txt.gz || true
        fi
    fi
    ls -la /usr/share/wordlists/ | head -5
'

echo "[setup] container ready."
echo "[setup] validate with:"
echo "    distrobox enter ${CONTAINER_NAME} -- nmap --version"
echo "    distrobox enter ${CONTAINER_NAME} -- nuclei --version"
