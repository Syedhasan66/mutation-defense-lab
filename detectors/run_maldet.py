#!/usr/bin/env python3
"""
run_maldet.py -- scan the corpus with Linux Malware Detect (maldet), a
GitHub-community signature-based Linux malware scanner (rfxn/linux-malware-detect).

maldet scans a directory at once and writes a report. We scan the corpus folder,
read the report, and mark a sample "detected" if it appears in maldet's hit list.

If maldet is not installed, this detector GRACEFULLY SKIPS (returns no rows) so
the overall pipeline still runs. Install it with setup/get_github_tools.sh.
"""
import os
import re
import shutil
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "..", "samples", "corpus")


def available() -> bool:
    return shutil.which("maldet") is not None


def run():
    if not available():
        print("  [maldet] not installed -- skipping (run setup/get_github_tools.sh).")
        return []

    manifest = os.path.join(CORPUS, "MANIFEST.csv")
    if not os.path.exists(manifest):
        raise SystemExit("Corpus not found. Run samples/generate_test_corpus.py first.")

    corpus_abs = os.path.abspath(CORPUS)
    start = time.perf_counter()
    scan = subprocess.run(["maldet", "-a", corpus_abs], capture_output=True, text=True)
    total_time = time.perf_counter() - start
    report_text = scan.stdout + scan.stderr

    # Pull the scan id and append the detailed report, which lists hit paths.
    m = re.search(r"--report\s+(\S+)", report_text) or re.search(r"SCANID:?\s*(\S+)", report_text)
    if m:
        rep = subprocess.run(["maldet", "--report", m.group(1)], capture_output=True, text=True)
        report_text += "\n" + rep.stdout

    rows = []
    with open(manifest) as f:
        next(f)
        lines = [ln.strip().split(",") for ln in f if ln.strip()]

    per_file_time = round(total_time / max(len(lines), 1), 4)
    for fname, mutation, contains in lines:
        detected = fname in report_text          # hit list contains the file path
        rows.append({
            "detector": "maldet",
            "sample": fname,
            "mutation_type": mutation,
            "ground_truth": int(contains),
            "detected": int(detected),
            "scan_time_sec": per_file_time,
        })
        print(f"  [maldet] {fname:26s} detected={int(detected)}")
    return rows


if __name__ == "__main__":
    for r in run():
        print(r)
