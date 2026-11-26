#!/usr/bin/env bash
# Clones and installs the external GitHub-community Linux defense tools:
#   1) Linux Malware Detect (maldet)  -- rfxn/linux-malware-detect
#   2) Community YARA rules           -- Yara-Rules/rules
#
# Run AFTER setup/install_tools.sh. Needs sudo + network on your WSL.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "==============================================="
echo " 1/2  Linux Malware Detect (maldet)  [GitHub]"
echo "==============================================="
TMP_LMD="/tmp/linux-malware-detect"
if [ -d "$TMP_LMD/.git" ]; then
    echo "[*] Updating existing clone..."; git -C "$TMP_LMD" pull --ff-only || true
else
    git clone --depth 1 https://github.com/rfxn/linux-malware-detect.git "$TMP_LMD"
fi
echo "[*] Installing maldet (sudo)..."
( cd "$TMP_LMD" && sudo ./install.sh )
echo "[*] Updating maldet signatures..."
sudo maldet -u  || echo "[!] signature update skipped (often fine)."
# Keep hits in place (no quarantine) so the corpus survives repeated scans.
sudo sed -i 's/^quarantine_hits=.*/quarantine_hits="0"/' /usr/local/maldetect/conf.maldet 2>/dev/null || true

echo
echo "==============================================="
echo " 2/2  Community YARA rules  [GitHub]"
echo "==============================================="
RULES_DIR="${ROOT}/detectors/community_rules"
if [ -d "$RULES_DIR/.git" ]; then
    echo "[*] Updating existing rules clone..."; git -C "$RULES_DIR" pull --ff-only || true
else
    git clone --depth 1 https://github.com/Yara-Rules/rules.git "$RULES_DIR"
fi
echo "[*] Cloned $(find "$RULES_DIR" -name '*.yar' -o -name '*.yara' 2>/dev/null | wc -l) rule files."

echo
echo "[+] GitHub tools ready."
echo "    maldet is wired into experiments/run_all.py automatically."
echo "    Community YARA rules are used by detectors/run_yara_community.py"
echo "    (point it at your instructor's real samples -- see README section 9)."
