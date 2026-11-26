# Mutation-Defense-Lab

**Evaluating Linux defense systems against self-mutating viruses — across two threat models: file-signature mutation and process-behavioral evasion.**

Course: Applied OS, Cyber Defense and AI Agents — Final Project
Core OS elements addressed: **Security** (signatureless telemetry extraction), **I/O** (system-call interception), **Scheduling** (behavioral evasion mechanics).

---

## 1. Research question

> *As a virus mutates its signature or its behavior, at what point does each class of Linux defense stop detecting it — and why, in terms of how each class inspects the operating system?*

We study two independent threat models:

- **Threat Model A — file-signature mutation:** a benign signature (EICAR) padded, re-encoded and compressed on disk. Tests ClamAV, maldet, YARA, and a syscall behavioral monitor. (`experiments/run_all.py`)
- **Threat Model B — process-behavioral evasion:** the course's own Red Team viruses (`cpu_virus`, `mem_virus`, `io_virus`) across three evasion generations (baseline → timing evasion → `prctl` camouflage + fork). Tests ClamAV (binary scan), a basic `ps`-telemetry detector, and a syscall behavioral monitor, measuring detection + MTTD. (`real_viruses/eval_real_viruses.py`)

Across both, signature detection degrades or collapses under mutation while signatureless/behavioral detection is far more robust — each failing **for a different, OS-level reason**.

## 2. Safety statement (read this first)

This project contains **no malware**. We never write, obtain, or run self-replicating or harmful code.

- **File-based detection** is tested with the **EICAR test file** — a harmless, industry-standard string (defined by the Anti-Malware Testing Standards Organization) that every scanner *treats* as malware specifically so people can test scanners safely. We model "mutation" by transforming this benign string (padding, re-encoding, archiving).
- **Behavioral detection** is tested with **benign simulation scripts** that perform harmless actions (reading a readable file, connecting to `127.0.0.1`, spawning `echo`) which produce the *same system-call telemetry* a real threat would, without any harm. This is the published "Atomic Red Team" methodology.

Everything runs safely inside Ubuntu on WSL. No sample can harm the host because no sample is malicious.

## 3. The defense systems compared

Two come from the **GitHub Linux-community** (cloned, not apt): **maldet** and the
**community YARA rule set**. The others are ClamAV (apt, Cisco-Talos upstream) and
a behavioral syscall monitor we built.

| Tier | Tool | Source | Inspects | Why it's here |
|------|------|--------|----------|---------------|
| Signature | **ClamAV** | apt / `Cisco-Talos/clamav` | Signature patterns, unpacks archives | Baseline signature engine |
| Signature | **maldet** (Linux Malware Detect) | **GitHub** `rfxn/linux-malware-detect` | Signatures + ClamAV engine | A real community Linux AV |
| Structural | **YARA** | apt / `VirusTotal/yara` | Raw-byte patterns (no decompression) | Narrower robustness than ClamAV |
| Structural | **YARA-community** | **GitHub** `Yara-Rules/rules` | Real-world community rules | Used on your instructor's real samples (§9) |
| Behavioral | **strace syscall monitor** (`detectors/run_behavioral.py`) | built here | Live `execve`/`openat`/`connect` system calls | Signatureless; file-byte mutation does not affect it |

maldet is wired into the main experiment automatically (it gracefully skips if not
installed). The community YARA rules target *real* malware, not EICAR, so they are
run separately against your instructor's real samples — see §9.

## 4. Repository layout

```
mutation-defense-lab/
├── README.md                      <- this file
├── requirements.txt               <- Python deps
├── setup/
│   ├── install_tools.sh           <- installs ClamAV, YARA, strace, Python deps
│   ├── get_github_tools.sh        <- clones + installs maldet and community YARA rules
│   └── verify_setup.sh            <- checks the environment is ready
├── samples/
│   ├── generate_test_corpus.py    <- builds the benign EICAR-based mutation corpus
│   └── real_samples/              <- (you create) instructor's real samples, static-scanned
├── behavioral/
│   └── benign_simulations.py      <- harmless "attack" simulations (telemetry only)
├── detectors/
│   ├── run_clamav.py              <- scans corpus with ClamAV
│   ├── run_maldet.py              <- scans corpus with maldet (GitHub); skips if absent
│   ├── run_yara.py                <- scans corpus with YARA (EICAR rule)
│   ├── run_yara_community.py      <- scans a folder with community rules (GitHub)
│   ├── run_behavioral.py          <- runs simulations under strace, scores telemetry
│   ├── community_rules/           <- (cloned) Yara-Rules/rules
│   └── yara_rules/README.md       <- why the EICAR rule is generated at runtime
├── experiments/
│   └── run_all.py                 <- Threat Model A orchestrator -> results CSV
├── real_viruses/                  <- Threat Model B (the course's own viruses)
│   ├── eval_real_viruses.py       <- runs cpu/mem/io viruses vs 3 defenses, records MTTD
│   └── graph_real_viruses.py      <- detection matrix + by-generation figures
├── results/
│   ├── detection_results.csv      <- Model A (generated)
│   ├── real_virus_results.csv     <- Model B (generated)
│   └── figures/                   <- generated graphs (5 PNGs)
├── analysis/
│   └── make_graphs.py             <- turns the Model A CSV into graphs + summary tables
├── report/
│   ├── REPORT.md                  <- the full write-up (both threat models)
│   └── report_template.md         <- skeleton (match to "Part 4 sample")
└── docs/
    └── presentation_outline.md    <- 20-minute slide plan
```

## 5. How to run (Ubuntu / WSL)

```bash
# 1. Install the base tools (asks for sudo password)
bash setup/install_tools.sh

# 2. Install the GitHub-community tools (maldet + community YARA rules)
bash setup/get_github_tools.sh

# 3. Confirm the environment is ready
bash setup/verify_setup.sh

# 4. Threat Model A — file-signature mutation
python3 experiments/run_all.py
python3 analysis/make_graphs.py

# 5. Threat Model B — the course's own viruses (clone the Part 3 repo first)
git clone https://github.com/Bilal-Wajid/Evaluating-Agentic-LLMs-and-Cyber-Resilience-in-Local-EDR.git ~/edr-repo
python3 real_viruses/eval_real_viruses.py --red-team-dir ~/edr-repo/red_team
python3 real_viruses/graph_real_viruses.py
```

All five figures land in `results/figures/`. CSVs: `results/detection_results.csv`
(Model A) and `results/real_virus_results.csv` (Model B). The write-up is
`report/REPORT.md`.

## 6. Interpreting the results

Read the detection outcome per variant from your own `results/detection_results.csv`
after running — the exact behaviour is engine-dependent, and reporting what *your*
run produced is the point. The mechanisms to explain in the report are:

- **ClamAV** matches signature *patterns* (not exact file hashes) and **unpacks
  archives**, so it is expected to tolerate padding/prepending and to see into
  `.zip`/`.gz` up to its recursion/size limits. It is expected to fail on variants
  where the payload bytes are genuinely **transformed** (`base64_encoded`,
  `reversed`) because the pattern is no longer present. The `deep_nested_zip`
  case probes its archive-recursion limit.
- **YARA** scans **raw bytes only** and does **not** decompress or decode, so it
  is expected to tolerate padding/prepending but to fail on every **compressed**
  (`zip`, `nested_zip`, `gzip`) *and* **transformed** (`base64`, `reversed`)
  variant — a strictly narrower robustness than ClamAV.
- **The behavioral monitor** ignores file bytes entirely and flags the *actions*
  (via intercepted system calls), so on-disk mutation does not reduce its
  detection at all.

Take-away for the report: **the on-disk transformations that erode signature and
structural detection have no effect on signatureless, syscall-level telemetry** —
which is the argument for behavior-based defense against mutating threats. (Note
its own trade-offs in Limitations: behavioral rules carry false-positive risk and
can be evaded by living-off-the-land techniques.)

## 7. Testing your instructor's real samples (static, safe)

Your instructor's samples are **real**, so two rules are absolute:

1. **Never run them in WSL.** WSL shares the Windows kernel, filesystem and
   network; a live sample can escape and infect your real machine. Running the
   *scanners over* the files (static scanning) does **not** execute them and is the
   safe way to "test the defenses against the viruses."
2. **Keep the behavioral layer on the benign simulations.** That layer executes
   code; never point it at real malware.

Static-scan the real samples with all three file detectors:

```bash
# put the instructor's files here (this folder is git-ignored):
mkdir -p samples/real_samples
# ...copy the samples in...

# ClamAV (static scan, does NOT execute):
clamscan --no-summary -r samples/real_samples/

# maldet (static scan):
maldet -a "$(pwd)/samples/real_samples"

# community YARA rules (static scan):
python3 detectors/run_yara_community.py samples/real_samples
```

If part 3 requires actually *running* a sample to observe behavior, do it only in a
disposable, snapshotted VM with networking disabled — not WSL.

## 8. Team & contributions

| Member | Responsibility |
|--------|----------------|
| (name) | Environment + ClamAV/YARA detectors |
| (name) | Behavioral monitor + simulations |
| (name) | Analysis, graphs, report |
| (name) | Presentation, viva prep, repo docs |

## 9. License

MIT (see `LICENSE`). The EICAR test string is public and distributed for anti-malware testing.
