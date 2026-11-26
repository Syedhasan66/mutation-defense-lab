#!/usr/bin/env python3
"""
run_all.py -- orchestrate the whole experiment and write results/detection_results.csv

Steps:
  1. (re)generate the benign corpus
  2. run ClamAV on the corpus
  3. run YARA on the corpus
  4. run the behavioral (strace) detector on the simulations
  5. write one tidy CSV for analysis
"""
import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)

from samples import generate_test_corpus
from detectors import run_clamav, run_yara, run_behavioral, run_maldet

OUT = os.path.join(ROOT, "results", "detection_results.csv")
FIELDS = ["detector", "sample", "mutation_type", "ground_truth", "detected", "scan_time_sec"]


def main():
    print("== 1/4  Generating benign corpus ==")
    generate_test_corpus.build()

    rows = []
    print("\n== 2/5  ClamAV (signature) ==")
    rows += run_clamav.run()

    print("\n== 3/5  maldet (GitHub community signature scanner) ==")
    rows += run_maldet.run()          # gracefully skips if maldet not installed

    print("\n== 4/5  YARA (structural) ==")
    rows += run_yara.run()

    print("\n== 5/5  Behavioral syscall monitor ==")
    rows += run_behavioral.run()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)

    print(f"\n[+] Wrote {len(rows)} rows to {OUT}")
    print("    Next:  python3 analysis/make_graphs.py")


if __name__ == "__main__":
    main()
