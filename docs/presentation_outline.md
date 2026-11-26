# Presentation outline (20 min talk + 10 min Q&A)

Aim: ~12–14 slides. One idea per slide. Rehearse to 18 minutes so you have buffer.
Every group member should be able to answer for every slide (individual viva).

| # | Slide | Content | Who | Time |
|---|-------|---------|-----|------|
| 1 | Title | Project title, names, course | all | 0:30 |
| 2 | The problem | Threats mutate their on-disk form to evade signatures — can Linux defenses keep up? | A | 1:30 |
| 3 | Research question | The one-sentence RQ; why it's unique vs other groups | A | 1:00 |
| 4 | OS angle | Map to Security (signatureless telemetry) + I/O (syscall interception) | A | 1:00 |
| 5 | Safety & method | No malware: EICAR for files, benign syscall simulations for behavior; why this is valid | B | 2:00 |
| 6 | The three detectors | ClamAV (signature) / YARA (structural) / strace monitor (behavioral) — what each inspects | B | 2:00 |
| 7 | Mutation corpus | The variants and what each probes (Table 1) | B | 1:30 |
| 8 | Live demo or GIF | `python3 experiments/run_all.py` running; or a recorded clip | C | 2:30 |
| 9 | Results — detection | Figure 1 (rates) + heatmap Figure 2; read the pattern | C | 2:30 |
| 10 | Results — cost | Figure 3 (scan time); the detection-vs-cost trade-off | C | 1:00 |
| 11 | Why (mechanism) | *Why* each tier fails where it does — the core insight | D | 2:00 |
| 12 | Limitations | EICAR ≠ real polymorphism; behavioral FP risk & evasion | D | 1:00 |
| 13 | Conclusion + future | Answer the RQ; eBPF/auditd, bigger corpus, ML scoring | D | 1:00 |
| 14 | Thank you / repo QR | GitHub link | all | 0:30 |

## Likely Q&A — prepare answers
- *Why not use real malware?* Reproducibility + safety; WSL shares the host kernel,
  so live malware would risk the real machine and invalidate results. EICAR and
  benign telemetry isolate the *detection mechanism*, which is what we study.
- *Is EICAR a real test of polymorphism?* It tests signature presence/absence under
  transformation — a controlled proxy. Limitations slide addresses the gap.
- *Why does ClamAV beat YARA?* ClamAV unpacks archives and pattern-matches; YARA
  scans raw bytes only. Mechanism, not quality.
- *Could the behavioral monitor be evaded?* Yes — living-off-the-land, slow-and-low,
  or syscall obfuscation. It's robust to *file* mutation, not to behavioral evasion.
- *What would you add with more time?* Kernel-level telemetry (eBPF/auditd), a
  larger/real sample set in a proper isolated VM, ML-based scoring.
