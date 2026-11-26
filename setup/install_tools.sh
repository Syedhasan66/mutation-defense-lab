#!/usr/bin/env bash
# Installs all tools needed for the mutation-defense-lab on Ubuntu / WSL.
# Safe to re-run.
set -euo pipefail

echo "[*] Updating package lists..."
sudo apt-get update -y

echo "[*] Installing ClamAV, YARA, strace, Python tooling..."
sudo apt-get install -y \
    clamav clamav-daemon \
    yara \
    strace \
    python3 python3-pip python3-venv

echo "[*] Updating ClamAV signature database (freshclam)..."
# The clamav-freshclam service locks the DB; stop it, update, restart if present.
sudo systemctl stop clamav-freshclam 2>/dev/null || true
sudo freshclam || echo "[!] freshclam reported an issue (often harmless if DB already current)."
sudo systemctl start clamav-freshclam 2>/dev/null || true

echo "[*] Installing Python dependencies..."
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -m pip install --user --break-system-packages -r "${REPO_ROOT}/requirements.txt" \
    || python3 -m pip install --user -r "${REPO_ROOT}/requirements.txt"

echo
echo "[+] Done. Now run:  bash setup/verify_setup.sh"
