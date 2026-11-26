# Evaluating Linux Defense Mechanisms Against Signature-Mutating Threats

> **Formatting note:** Your final report must match the structure of the course's
> "Project – Part 4 (sample)" once it is released. This template is a complete,
> standard research-report skeleton; move sections to match the sample when you
> have it. Fill every *(…)* placeholder. Embed the figures from
> `results/figures/`.

**Course:** Applied OS, Cyber Defense and AI Agents
**Group members:** (name 1), (name 2), (name 3), (name 4)
**Repository:** (GitHub URL)
**Date:** (date)

---

## Abstract
*(150–200 words.)* State the problem (signature-based defenses degrade when a
threat's on-disk form mutates), what you built (a controlled, benign test harness
comparing signature, structural, and behavioral detection on Linux), your method
(EICAR-based mutation corpus + benign syscall-telemetry simulations under strace),
the headline result (per-tier detection rates), and the conclusion (signatureless
syscall telemetry is robust to the mutations that defeat the other tiers).

## 1. Introduction
- Motivation: polymorphic/metamorphic threats change their on-disk bytes to evade
  signature matching; how should Linux defenders respond?
- **Research question:** *At what point of on-disk mutation does each class of
  Linux defense mechanism stop detecting a threat, and why — in terms of how each
  mechanism inspects the OS?*
- Contributions: (1) a reproducible, fully benign test methodology; (2) a
  three-tier comparison grounded in detection mechanism; (3) empirical detection
  and performance results with analysis.
- Map to OS core elements: **Security** (signatureless telemetry extraction),
  **I/O** (system-call interception).

## 2. Background & Related Work
- Signature detection (ClamAV) — pattern databases, archive unpacking.
- Structural/rule detection (YARA) — byte-pattern rules, no decompression.
- Behavioral / signatureless detection — host telemetry, syscall interception
  (strace/ptrace, auditd, eBPF); reference the Atomic Red Team methodology for
  safe behavioral testing.
- What the EICAR test file is and why it enables safe signature testing.
*(2–4 short paragraphs, cite sources; paraphrase, don't quote at length.)*

## 3. Threat & Mutation Model
Explain that you model a mutating threat **without any malware**:
- File-tier mutations of a single benign signature (EICAR): padding, prepending,
  single-byte append, base64 encoding, byte reversal, zip / nested-zip /
  deep-nested-zip, gzip. Table 1 lists each variant and what it probes.
- Behavioral tier: benign simulations that emit the same syscall telemetry as
  real threat techniques (credential access, discovery, persistence, C2 beacon,
  process spawn, file churn) plus a benign baseline.

**Table 1 — Mutation corpus.** *(variant | transformation | what it tests)*

## 4. Experimental Setup
- Host: Windows + WSL2, Ubuntu (version); VS Code.
- Tools & versions: ClamAV *(ver)*, YARA *(ver)*, strace *(ver)*, Python *(ver)*.
- Detectors: `detectors/run_clamav.py`, `run_yara.py`, `run_behavioral.py`.
- Metrics: detection rate on true-positive samples, false-positive rate on clean
  samples, mean scan time per sample.
- Reproducibility: `python3 experiments/run_all.py` regenerates everything.
- **Safety & isolation:** no malware used; why WSL is acceptable *here*
  specifically because every sample is harmless.

## 5. Results
Insert and reference each figure:
- **Figure 1** (`fig1_detection_rate.png`) — detection rate by tier.
- **Figure 2** (`fig2_mutation_heatmap.png`) — detection per mutation type for the
  file detectors.
- **Figure 3** (`fig3_scan_time.png`) — mean scan time by tier.
- **Table 2** — summary metrics (paste `results/summary_metrics.csv`).

Report the numbers **from your own run**, then describe the pattern: which
variants each tier caught and missed.

## 6. Discussion
Explain *why* each result occurs, by mechanism:
- ClamAV tolerates padding (pattern match) and unpacks archives, but fails on
  byte-transforming mutations (encoding, reversal).
- YARA tolerates padding but fails on compression (no decompression) and
  transformation — strictly narrower than ClamAV.
- Behavioral detection is invariant to on-disk mutation because it inspects
  runtime syscalls, not file bytes.
- Performance trade-off: relate scan-time differences to detection gains.

## 7. Limitations & Threats to Validity
- EICAR models signature *presence/absence*, not real polymorphic engines.
- Behavioral rules are simple heuristics: false-positive risk, and evadable by
  living-off-the-land / slow-and-low techniques.
- Single-host, small corpus; strace adds overhead and can be detected/evaded.
- No kernel-level (eBPF/auditd) comparison — future work.

## 8. Conclusion & Future Work
Summarize the answer to the research question. Future work: eBPF/auditd telemetry,
a larger corpus, ML-based behavioral scoring, and evasion-resistance testing.

## 9. Individual Contributions
*(Required for the viva — be specific per member.)*

## References
*(Numbered. ClamAV docs, YARA docs, EICAR/AMTSO, Atomic Red Team, strace/ptrace,
any papers. Paraphrase; keep any direct quote under 15 words.)*

## Appendix A — How to reproduce
Paste the four commands from the README and the repository tree.
