#!/usr/bin/env python3
"""
run_yara.py -- scan the corpus with YARA (structural / substring detector).

The YARA rule is built at runtime from EICAR fragments and written to a temp
file (see detectors/yara_rules/README.md for why it is not committed literally).
YARA scans raw bytes only -- it does not decompress or decode -- so it detects
the substring in padded variants but misses encoded/compressed ones.
"""
import os
import subprocess
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "..", "samples", "corpus")

_FRAG_A = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR"
_FRAG_B = r"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _rule_source() -> str:
    # YARA needs the backslash escaped inside the double-quoted string literal.
    sig = (_FRAG_A + _FRAG_B).replace("\\", "\\\\")
    return (
        'rule EICAR_Test_Signature {\n'
        '    meta:\n'
        '        description = "Benign EICAR test string, substring match"\n'
        '    strings:\n'
        f'        $eicar = "{sig}"\n'
        '    condition:\n'
        '        $eicar\n'
        '}\n'
    )


def scan_file(rule_path: str, path: str):
    start = time.perf_counter()
    proc = subprocess.run(["yara", rule_path, path], capture_output=True, text=True)
    elapsed = time.perf_counter() - start
    # yara prints "<rulename> <file>" on a match, nothing on no match.
    detected = "EICAR_Test_Signature" in proc.stdout
    return detected, elapsed


def run():
    manifest = os.path.join(CORPUS, "MANIFEST.csv")
    if not os.path.exists(manifest):
        raise SystemExit("Corpus not found. Run samples/generate_test_corpus.py first.")

    with tempfile.NamedTemporaryFile("w", suffix=".yar", delete=False) as rf:
        rf.write(_rule_source())
        rule_path = rf.name

    results = []
    try:
        with open(manifest) as f:
            next(f)
            for line in f:
                fname, mutation, contains = line.strip().split(",")
                detected, t = scan_file(rule_path, os.path.join(CORPUS, fname))
                results.append({
                    "detector": "YARA",
                    "sample": fname,
                    "mutation_type": mutation,
                    "ground_truth": int(contains),
                    "detected": int(detected),
                    "scan_time_sec": round(t, 4),
                })
                print(f"  [YARA]   {fname:26s} detected={int(detected)}  ({t:.3f}s)")
    finally:
        os.unlink(rule_path)
    return results


if __name__ == "__main__":
    for r in run():
        print(r)
