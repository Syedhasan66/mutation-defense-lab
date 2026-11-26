#!/usr/bin/env python3
"""
run_yara_community.py -- scan a folder with the GitHub-community YARA rule set
(Yara-Rules/rules, cloned by setup/get_github_tools.sh).

Community rules target REAL malware, not the benign EICAR corpus, so this tool is
meant for your instructor's real sample folder, scanned STATICALLY (YARA reads
bytes; it never executes the samples). Point it at that folder:

    python3 detectors/run_yara_community.py /path/to/instructor_samples

Many community rules reference external variables (filename, filepath, ...) or
modules the CLI lacks; those are skipped individually so one bad rule never aborts
the run. Writes results/community_yara_results.csv and prints a summary.

If the rules are not cloned, this GRACEFULLY SKIPS.
"""
import csv
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(HERE, "community_rules")
OUT = os.path.join(HERE, "..", "results", "community_yara_results.csv")

# External variables Loki-style rules commonly expect; defining them lets more
# rules compile under the bare YARA CLI.
EXTERNALS = ["filename=x", "filepath=x", "extension=x", "filetype=x",
             "md5=x", "owner=x"]
DFLAGS = []
for e in EXTERNALS:
    DFLAGS += ["-d", e]


def _rule_files():
    out = []
    for root, _, files in os.walk(RULES_DIR):
        if ".git" in root:
            continue
        for fn in files:
            if fn.endswith((".yar", ".yara")):
                out.append(os.path.join(root, fn))
    return out


def _compiles(rule_path: str) -> bool:
    """True if the rule file compiles cleanly on its own (scanned against /dev/null)."""
    p = subprocess.run(["yara", "-w", *DFLAGS, rule_path, "/dev/null"],
                       capture_output=True, text=True)
    # A compile error prints to stderr and returns non-zero; a clean no-match is rc 0.
    return p.returncode == 0 and "error" not in p.stderr.lower()


def _build_index(valid_rules):
    fd, path = tempfile.mkstemp(suffix=".yar")
    with os.fdopen(fd, "w") as f:
        for r in valid_rules:
            f.write(f'include "{r}"\n')
    return path


def run(target_dir: str):
    if not os.path.isdir(RULES_DIR):
        print("  [yara-community] rules not cloned -- skipping (setup/get_github_tools.sh).")
        return []
    if not os.path.isdir(target_dir):
        print(f"  [yara-community] target folder not found: {target_dir} -- skipping.")
        return []

    all_rules = _rule_files()
    print(f"  [yara-community] {len(all_rules)} rule files found; compile-checking...")
    valid = [r for r in all_rules if _compiles(r)]
    print(f"  [yara-community] {len(valid)} rule files compiled cleanly and will be used.")
    if not valid:
        return []

    index = _build_index(valid)
    rows = []
    try:
        for fn in sorted(os.listdir(target_dir)):
            fpath = os.path.join(target_dir, fn)
            if not os.path.isfile(fpath):
                continue
            p = subprocess.run(["yara", "-w", *DFLAGS, index, fpath],
                               capture_output=True, text=True)
            hits = [ln.split()[0] for ln in p.stdout.splitlines() if ln.strip()]
            detected = int(bool(hits))
            rows.append({
                "detector": "YARA-community",
                "sample": fn,
                "rules_loaded": len(valid),
                "detected": detected,
                "matched_rules": ";".join(hits[:5]),
            })
            print(f"  [yara-community] {fn:30s} detected={detected}  {hits[:3]}")
    finally:
        os.unlink(index)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    if rows:
        with open(OUT, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader(); w.writerows(rows)
        print(f"  [yara-community] wrote {OUT}")
    return rows


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "samples", "real_samples")
    run(os.path.abspath(target))
