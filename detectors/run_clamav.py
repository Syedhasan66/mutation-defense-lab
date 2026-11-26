#!/usr/bin/env python3
"""
run_clamav.py -- scan the corpus with ClamAV (signature-based detector).

For each file we run `clamscan` and record whether it was flagged, plus the
wall-clock scan time. Returns a list of result dicts.
"""
import os
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "..", "samples", "corpus")


def scan_file(path: str):
    """Return (detected: bool, scan_time: float)."""
    start = time.perf_counter()
    # --no-summary keeps output to one line per file; archives scanned by default.
    proc = subprocess.run(
        ["clamscan", "--no-summary", "--stdout", path],
        capture_output=True, text=True
    )
    elapsed = time.perf_counter() - start
    # clamscan prints "<file>: <SIG> FOUND" when detected, "<file>: OK" otherwise.
    detected = "FOUND" in proc.stdout
    return detected, elapsed


def run():
    manifest = os.path.join(CORPUS, "MANIFEST.csv")
    if not os.path.exists(manifest):
        raise SystemExit("Corpus not found. Run samples/generate_test_corpus.py first.")

    results = []
    with open(manifest) as f:
        next(f)  # header
        for line in f:
            fname, mutation, contains = line.strip().split(",")
            detected, t = scan_file(os.path.join(CORPUS, fname))
            results.append({
                "detector": "ClamAV",
                "sample": fname,
                "mutation_type": mutation,
                "ground_truth": int(contains),
                "detected": int(detected),
                "scan_time_sec": round(t, 4),
            })
            print(f"  [ClamAV] {fname:26s} detected={int(detected)}  ({t:.3f}s)")
    return results


if __name__ == "__main__":
    for r in run():
        print(r)
