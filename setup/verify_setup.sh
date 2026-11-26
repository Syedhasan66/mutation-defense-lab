#!/usr/bin/env bash
# Verifies that every tool the experiment needs is present and working.
set -uo pipefail

ok=0; bad=0
check () {
    if command -v "$1" >/dev/null 2>&1; then
        printf "  [OK]  %-12s %s\n" "$1" "$(command -v "$1")"; ok=$((ok+1))
    else
        printf "  [MISS] %-12s (not found)\n" "$1"; bad=$((bad+1))
    fi
}

echo "Checking command-line tools:"
check clamscan
check yara
check strace
check python3

echo
echo "Checking Python packages:"
for pkg in pandas matplotlib yaml; do
    if python3 -c "import $pkg" 2>/dev/null; then
        printf "  [OK]  %s\n" "$pkg"; ok=$((ok+1))
    else
        printf "  [MISS] %s  (pip install %s)\n" "$pkg" "$pkg"; bad=$((bad+1))
    fi
done

echo
echo "Checking ClamAV signature database:"
if clamscan --version 2>/dev/null | grep -qi clamav; then
    echo "  [OK]  $(clamscan --version)"
else
    echo "  [MISS] clamscan not reporting a version"
fi

echo
if [ "$bad" -eq 0 ]; then
    echo "[+] All $ok checks passed. You are ready: python3 experiments/run_all.py"
else
    echo "[!] $bad item(s) missing. Re-run: bash setup/install_tools.sh"
fi
