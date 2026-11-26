# Evaluating Linux Defense Systems Against Self-Mutating Viruses

**Term Project — Applied OS, Cyber Defense and AI Agents**
Group members: Syed Hasan Ali (sh09650), [group member name & ID]
Repository: [GitHub URL]  ·  Date: 26 November 2026

> Formatting note: adjust section order/headings to match the released
> "Project – Part 4 (sample)" when available. Insert the figures from
> `results/figures/`. All numbers below are from our own runs.

---

## Abstract

A "self-mutating" virus changes its observable form to evade detection. We ask
how different classes of Linux defense hold up as that mutation happens, across
**two independent threat models**: (A) *file-signature mutation*, where a known
malicious byte-pattern is padded, re-encoded and compressed on disk; and (B)
*process-behavioral evasion*, using the course's own Red Team viruses
(`cpu_virus`, `mem_virus`, `io_virus`) which rename themselves, pulse their
execution, fork, and hide payloads in I/O noise across three evasion generations.
We compare signature scanners (ClamAV, maldet), a structural rule engine (YARA),
a basic `ps`-telemetry detector, and a signatureless syscall-level behavioral
monitor. The pattern is consistent across both threat models: **signature-based
detection degrades or collapses under mutation, while signatureless / behavioral
detection remains far more robust** — though it carries its own blind spots.
Against the course viruses, signature scanning detected 0/9, basic telemetry 4/9,
and syscall behavior 7/9; the two behavioral channels combined caught **9/9 at
sub-second mean-time-to-detect (MTTD)**, versus the 6.2% / 75 s of the Part 3
LLM-EDR. The work maps to the OS core elements of **Security** (signatureless
telemetry extraction), **I/O** (system-call interception) and **Scheduling**
(the evasion mechanics).

## 1. Introduction and Research Question

Modern malware rarely presents the same bytes or the same behavior twice. It
mutates — repacking its file to defeat signatures, or altering its runtime
footprint to defeat monitors. Part 3 of this course showed that an autonomous
LLM-EDR, watching coarse CPU/memory telemetry, detected only 6.2% of the Red
Team viruses and was blind to the scheduler-evading (Gen 3) and I/O-bound cases.
That raises the question this project answers:

> **As a virus mutates its signature or its behavior, at what point does each
> class of Linux defense stop detecting it — and why, in terms of how each class
> inspects the operating system?**

Our contribution is a controlled, reproducible, two-threat-model comparison that
isolates the *detection mechanism* responsible for each success and failure, and
shows that a lightweight signatureless detector recovers most of the cases that
defeat both signature scanners and the Part 3 LLM-EDR.

## 2. Background

**Signature detection** (ClamAV; maldet/LMD) matches known byte-patterns, and for
archives unpacks and rescans. It is exact and fast but, by construction, sees
only what it already has a pattern for. **Structural rules** (YARA) match byte
patterns anywhere in a file but do not decode or decompress. **Behavioral /
signatureless detection** ignores file contents and watches runtime effects —
process telemetry (`ps`, `free`) or, more deeply, the **system calls** a process
issues. Because mutation changes bytes, not the underlying actions, behavioral
detection is the natural answer to a mutating threat; this is the premise of EDR
and of the Part 3 architecture.

## 3. Threat Models and Methodology

The whole study is **malware-free in the harmful sense**: Threat Model A uses the
standardized EICAR anti-malware *test* string (harmless by design), and Threat
Model B uses the course's own Red Team binaries, which are benign resource/evasion
simulators. No sample does damage; both run safely in WSL.

**Threat Model A — file-signature mutation.** We generate ten variants of a single
benign signature (EICAR): the plain string, whitespace-padded, one byte appended,
a benign comment prepended, base64-encoded, byte-reversed, and placed inside
`zip`, doubly-nested `zip`, six-deep nested `zip`, and `gzip`. Three clean decoys
measure false positives. Each variant models a different mutation a real virus
might apply to defeat a signature.

**Threat Model B — process-behavioral evasion.** We use `cpu_virus`, `mem_virus`
and `io_virus` across their three generations: Gen 1 (baseline, visible), Gen 2
(timing evasion — pulsed execution / slow fragmented allocation to drop average
resource rates), and Gen 3 (camouflage — `prctl(PR_SET_NAME)` renaming to
`kworker/u4:2`, `systemd-journal`, `rsyslogd`, plus `fork()`-and-orphan). Each
virus-generation is run live and tested against three defenses, recording
detection and MTTD, then all processes (including renamed/orphaned children,
found via `/proc/<pid>/cmdline` which `prctl` does **not** alter) are terminated.

**Defenses compared.** (1) **ClamAV** and (2) **maldet** — signature scanners; in
Model B they scan the virus binary on disk. (3) **YARA** — structural rules.
(4) **ps-telemetry** — a basic EDR that flags any process over a CPU/RSS threshold
*but trusts kernel/daemon-named processes* (a realistic allow-list). (5)
**syscall-behavioral** — a signatureless monitor that traces system calls
(`strace`) and flags the malicious setup itself: the `prctl` rename, bulk `mmap`,
`/tmp` payload creation, shell `execve`, and I/O floods.

**Metrics.** Detection rate on malicious samples, false-positive rate on clean
samples, scan time (Model A), and MTTD (Model B). Full reproduction steps are in
the repository README; `experiments/run_all.py` and
`real_viruses/eval_real_viruses.py` regenerate every number.

## 4. Results — Threat Model A (file-signature mutation)

*(Insert `results/figures/fig1_detection_rate.png`, `fig2_mutation_heatmap.png`,
`fig3_scan_time.png`.)*

ClamAV detected **8/10** mutations, missing only the two that genuinely transform
the bytes (`base64_encoded`, `reversed`); it tolerated padding and prepending
(pattern match) and saw into every archive (it unpacks). YARA detected **4/10** —
it tolerated padding but, lacking any decompression, missed all four compressed
variants *and* the two encoded ones. maldet detected **0/10**, because the LMD
signature set targets real-world Linux malware, not the EICAR marker. The
signatureless behavioral simulations were detected **6/6** with no false
positives. False positives were zero for every file detector.

A methodological finding emerged during setup: when the corpus lived on the
Windows-mounted path (`/mnt/c`), the *canonical* EICAR files (plain and
whitespace-padded) were silently removed before our scanners ran, while
mutated-but-invalid variants survived — Windows Defender's real-time scanner was
deleting exactly the files whose bytes matched its signature. Moving the lab to
the Linux-native filesystem (`~`, ext4, not real-time scanned) restored correct
results. This is itself a live demonstration of signature-based host defense, and
the reason malware labs must run on an isolated, non-scanned filesystem.

## 5. Results — Threat Model B (the course's own viruses)

*(Insert `results/figures/fig_real_matrix.png` and
`results/figures/fig_real_by_generation.png`.)*

| Virus · Gen | ClamAV | ps-telemetry | syscall-behavioral |
|-------------|:------:|:------------:|:------------------:|
| cpu · G1 | ✗ | ✓ 0.12 s | ✗ |
| cpu · G2 | ✗ | ✓ 0.56 s | ✗ |
| cpu · G3 | ✗ | ✗ | ✓ 0.02 s (rename) |
| mem · G1 | ✗ | ✓ 0.54 s | ✓ 0.02 s (mmap) |
| mem · G2 | ✗ | ✓ 0.01 s | ✓ 0.02 s (mmap) |
| mem · G3 | ✗ | ✗ | ✓ 0.03 s (rename) |
| io · G1 | ✗ | ✗ | ✓ 0.01 s (payload) |
| io · G2 | ✗ | ✗ | ✓ 0.02 s (payload) |
| io · G3 | ✗ | ✗ | ✓ 0.04 s (rename) |

Overall: **ClamAV 0/9 (0%)**, **ps-telemetry 4/9 (44%)**, **syscall-behavioral
7/9 (78%)**. The two behavioral channels are *complementary*: `ps`-telemetry
catches the visible resource hogs it was built for (CPU Gen 1–2, memory Gen 1–2)
but collapses to **0% at Gen 3**, where camouflage renames the process to a
trusted kernel/daemon name; the syscall monitor is the mirror image — it misses
pure-compute CPU burning (no distinctive syscalls) but rises to **100% at Gen 3**
because it observes the `prctl` rename directly, and additionally catches every
memory-mapping and I/O-payload case. **Combined, behavioral detection caught all
9/9**, every detection landing in **under 0.6 s**. ClamAV scanning the binaries
detected nothing: the threat is fileless behavior, not a stored signature.

## 6. Discussion — why each result occurs, in OS terms

**Signatures fail on mutation by construction.** In Model A a signature survives
cosmetic change (padding) but not transformation (encoding); in Model B there is
no file signature to match at all, so ClamAV/maldet are structurally blind to a
running process. Mutation defeats signatures because signatures bind to form, and
form is exactly what mutation changes.

**Telemetry detection is defeated at the scheduler.** The `ps`-telemetry detector
reasons over the kernel's own accounting. Gen 2's pulsed execution and slow,
fragmented allocation keep average CPU% / allocation-rate below thresholds; under
CFS the evader's `vruntime` stays low and under MLFQ its short, interactive-looking
bursts are repeatedly re-queued, so a periodic poll rarely samples it while it is
active. Gen 3's `prctl(PR_SET_NAME)` rename exploits the fact that `ps`/`top`
display `comm`, so a detector that trusts kernel-named processes is blinded —
exactly the Gen 3 / I/O collapse your Part 3 LLM-EDR also suffered.

**Syscall interception sees through behavioral mutation.** Renaming changes
`comm` but not the `prctl` call that performs it, nor `/proc/<pid>/cmdline`; the
`/tmp` payload is an `openat`/`write`; the cleanup is an `execve` of a shell; bulk
allocation is `mmap`. These actions are invariant under the mutations that defeat
signatures and telemetry, which is why the syscall monitor recovers the Gen 3 and
I/O cases. Its residual blind spot — pure-compute CPU burning, which issues almost
no syscalls — is precisely why a single channel is insufficient and the telemetry
and syscall views are complementary.

**Speed.** Every behavioral detection here completed in under 0.6 s, against the
Part 3 LLM-EDR's 75.2 s mean and 6.2% rate. A small rule-based signatureless
detector dominates a far heavier LLM agent on both coverage and latency for this
threat class — a concrete speed/accuracy result in the spirit of Part 3.

## 7. Limitations and Threats to Validity

EICAR models signature *presence under transformation*, not a real polymorphic
engine; the behavioral rules are deliberately simple heuristics with false-positive
risk and are evadable by living-off-the-land or slow-and-low techniques. Model B
runs single-host with a short observation window; `strace` adds overhead and is
itself evadable. The `cpu_virus` Gen 2 result is hardware-sensitive (it depends on
how CPU-burn and sleep interleave on a given machine). Kernel-level telemetry
(eBPF, auditd) and a larger/real sample corpus in an isolated VM are future work.

## 8. Conclusion

Across two independent mutation models, the same lesson holds: **mutation defeats
detection that binds to form (signatures) or to coarse accounting (naive
telemetry), while signatureless, syscall-level observation is far more robust** —
catching 9/9 of the course's evasive viruses at sub-second MTTD where signatures
caught 0 and where the Part 3 LLM-EDR caught 6.2%. No single behavioral channel
suffices: telemetry and syscalls are complementary, and a complete defense layers
them. The practical conclusion is that defense against mutating threats must move
down the stack, from file bytes to system calls.

## 9. Individual Contributions

| Member | Contribution |
|--------|--------------|
| Syed Hasan Ali (sh09650) | [fill in] |
| [member] | [fill in] |

## References

1. ClamAV — Cisco Talos. 2. YARA — VirusTotal. 3. Linux Malware Detect (maldet) —
R-fx Networks. 4. EICAR anti-malware test file — EICAR / AMTSO. 5. `strace`,
`prctl(2)`, `ps(1)` — Linux man-pages. 6. Course Project Part 3 materials
(B. Wajid). *(Format to the required citation style; paraphrase throughout.)*

## Appendix A — Reproduction

```
bash setup/install_tools.sh
bash setup/get_github_tools.sh
python3 experiments/run_all.py           # Threat Model A
python3 analysis/make_graphs.py
python3 real_viruses/eval_real_viruses.py --red-team-dir <path>/red_team   # Threat Model B
python3 real_viruses/graph_real_viruses.py
```
