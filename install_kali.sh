#!/usr/bin/env bash
# ==============================================================================
# install_kali.sh - Dependency Installer for BionicRemote Suite on Kali/Debian
# ==============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    printf '[ERROR] Run with sudo: sudo ./install_kali.sh\n' >&2
    exit 1
fi

printf '[INFO] Updating APT package lists...\n'
apt-get update -qq

printf '[INFO] Installing Samba, LAN scanners, rdesktop, Tkinter, and cryptography...\n'
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    samba \
    samba-common-bin \
    nmap \
    arp-scan \
    fping \
    rdesktop \
    python3 \
    python3-tk \
    python3-cryptography \
    policykit-1

chmod +x "$(dirname "$0")/remote_access.sh" "$(dirname "$0")/app.py"

printf '\n[DONE] Dependencies installed.\n'
printf 'Next steps:\n'
printf '  1) Preview BionicShare setup : ./remote_access.sh --dry-run\n'
printf '  2) Configure BionicShare     : sudo ./remote_access.sh\n'
printf '  3) Launch GUI                : python3 app.py\n'
