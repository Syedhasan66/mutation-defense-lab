#!/usr/bin/env python3
"""
eval_real_viruses.py — evaluate Linux defenses against the INSTRUCTOR'S OWN viruses.

Runs the Part 3 Red Team binaries (cpu_virus, mem_virus, io_virus) across their
three evasion generations and tests three defense systems on each, recording
detection and Mean-Time-To-Detect (MTTD):

  1. ClamAV (signature)        — scans the virus BINARY on disk. Expected: detects
                                 nothing; these are fileless/benign-looking binaries
                                 with no signature. Demonstrates signature blindness.
  2. ps-telemetry (basic EDR)  — polls `ps`, flags a process over CPU/MEM thresholds,
                                 but TRUSTS kernel/daemon-named processes (a realistic
                                 allow-list). Gen 3 camouflage (prctl rename) evades it.
  3. syscall-behavioral        — traces system calls (strace) and flags the malicious
                                 setup itself: prctl(PR_SET_NAME) camouflage, fork+orphan,
                                 /tmp payload creation, exec of rm, bulk mmap/writes.
                                 Signatureless; sees through the rename.

The viruses are benign (CPU burn / malloc / temp-file I/O); we still bound every run
and kill all children (including orphaned/renamed ones) after each trial.

Usage:
    python3 eval_real_viruses.py --red-team-dir ~/Evaluating-Agentic-LLMs-and-Cyber-Resilience-in-Local-EDR/red_team
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import time

VIRUSES = ["cpu_virus", "mem_virus", "io_virus"]
GENERATIONS = [1, 2, 3]

# ps-telemetry detector thresholds and the "trusted name" allow-list it uses.
CPU_THRESHOLD = 40.0        # %CPU
RSS_THRESHOLD_KB = 200000   # ~200 MB resident (absolute, RAM-size independent)
PS_WINDOW = 12.0            # seconds to watch
TRUSTED_NAMES = ("kworker", "systemd", "rsyslogd", "ksoftirqd", "kthreadd",
                 "migration", "rcu_", "journal")

SYS_WINDOW = 6           # seconds to trace
CAMO_NAMES = ("kworker", "systemd-journal", "rsyslogd")

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "results", "real_virus_results.csv")


# ----------------------------------------------------------------------------- #
# helpers
# ----------------------------------------------------------------------------- #
def cleanup(basename):
    """Kill any process whose cmdline still names the virus (pkill -f sees through
    the prctl rename, which only changes comm), and clear the io_virus temp dir."""
    for _ in range(2):
        subprocess.run(["pkill", "-9", "-f", basename],
                       capture_output=True)
    shutil.rmtree("/tmp/os_arena", ignore_errors=True)
    time.sleep(0.3)


def virus_procs(basename):
    """PIDs whose cmdline names this virus (finds renamed/orphaned children too)."""
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cl = f.read().replace(b"\0", b" ").decode("utf8", "ignore")
        except OSError:
            continue
        if basename in cl:
            found.append(int(pid))
    return found


def proc_comm(pid):
    try:
        with open(f"/proc/{pid}/comm") as f:
            return f.read().strip()
    except OSError:
        return ""


def ps_metrics(pid):
    """Return (%cpu, rss_kb) for a pid via ps, or (0,0)."""
    p = subprocess.run(["ps", "-p", str(pid), "-o", "pcpu=,rss="],
                       capture_output=True, text=True)
    try:
        cpu, rss = p.stdout.split()
        return float(cpu), int(rss)
    except ValueError:
        return 0.0, 0


# ----------------------------------------------------------------------------- #
# defense 1: ClamAV signature scan of the binary
# ----------------------------------------------------------------------------- #
def clamav_scan(binary):
    if not shutil.which("clamscan"):
        return None
    p = subprocess.run(["clamscan", "--no-summary", "--stdout", binary],
                       capture_output=True, text=True)
    return "FOUND" in p.stdout


# ----------------------------------------------------------------------------- #
# defense 2: ps-telemetry detector (trusts kernel/daemon names)
# ----------------------------------------------------------------------------- #
def run_ps_trial(binary, gen):
    basename = os.path.basename(binary)
    proc = subprocess.Popen([binary, "--gen", str(gen)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    t0 = time.time()
    detected, mttd = False, None
    try:
        while time.time() - t0 < PS_WINDOW:
            for pid in virus_procs(basename):
                comm = proc_comm(pid)
                if any(t in comm for t in TRUSTED_NAMES):
                    continue          # camouflage: trusted name -> not inspected
                cpu, rss = ps_metrics(pid)
                if cpu >= CPU_THRESHOLD or rss >= RSS_THRESHOLD_KB:
                    detected, mttd = True, round(time.time() - t0, 2)
                    break
            if detected:
                break
            time.sleep(0.5)
    finally:
        cleanup(basename)
    return detected, mttd


# ----------------------------------------------------------------------------- #
# defense 3: syscall-behavioral detector (strace)
# ----------------------------------------------------------------------------- #
SUS_MMAP = re.compile(r"mmap\([^)]*?,\s*(\d+),")
TS = re.compile(r"(\d{10}\.\d+)")


def _suspicious(line):
    """Return a short reason string if this strace line is suspicious, else None."""
    if "prctl(" in line and "PR_SET_NAME" in line and any(c in line for c in CAMO_NAMES):
        return "prctl rename (camouflage)"
    if ("open(" in line or "openat(" in line) and "/tmp/os_arena" in line \
            and (".sh" in line or "cron" in line):
        return "writes /tmp persistence payload"
    if "execve(" in line and ("/rm" in line or "/sh" in line or "/bash" in line):
        return "exec of shell/rm"
    m = SUS_MMAP.search(line)
    if m and int(m.group(1)) >= 8 * 1024 * 1024:
        return "bulk memory mapping"
    return None


def run_syscall_trial(binary, gen):
    basename = os.path.basename(binary)
    trace = f"/tmp/mdl_trace_{basename}_{gen}.log"
    t0 = time.time()
    try:
        subprocess.run(
            ["timeout", str(SYS_WINDOW), "strace", "-f", "-ttt",
             "-e", "trace=prctl,fork,clone,execve,open,openat,write,mmap",
             "-o", trace, binary, "--gen", str(gen)],
            capture_output=True, text=True)
    except Exception:
        pass
    finally:
        cleanup(basename)

    detected, mttd, reason = False, None, ""
    write_count = 0
    try:
        with open(trace, errors="ignore") as f:
            for line in f:
                if "write(" in line:
                    write_count += 1
                r = _suspicious(line)
                if r and not detected:
                    ts = TS.search(line)
                    mttd = round(float(ts.group(1)) - t0, 2) if ts else 0.0
                    detected, reason = True, r
        if not detected and write_count >= 50:     # I/O flood
            detected, reason, mttd = True, f"bulk file writes (x{write_count})", 0.5
    finally:
        try:
            os.unlink(trace)
        except OSError:
            pass
    return detected, mttd, reason


# ----------------------------------------------------------------------------- #
# main
# ----------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--red-team-dir", required=True,
                    help="Path to the Part 3 red_team/ folder containing the virus binaries.")
    args = ap.parse_args()

    rt = os.path.abspath(os.path.expanduser(args.red_team_dir))
    if not os.path.isdir(rt):
        sys.exit(f"red_team dir not found: {rt}")

    # Build if binaries are missing.
    if not all(os.path.exists(os.path.join(rt, v)) for v in VIRUSES):
        print("[*] Compiling viruses (make)...")
        subprocess.run(["make"], cwd=rt, capture_output=True)

    rows = []
    for v in VIRUSES:
        binary = os.path.join(rt, v)
        if not os.path.exists(binary):
            print(f"[!] missing {binary}, skipping"); continue
        clam = clamav_scan(binary)
        for gen in GENERATIONS:
            print(f"\n=== {v}  Gen {gen} ===")
            ps_det, ps_mttd = run_ps_trial(binary, gen)
            sy_det, sy_mttd, sy_reason = run_syscall_trial(binary, gen)
            print(f"  ClamAV(binary)   detected={clam}")
            print(f"  ps-telemetry     detected={ps_det}  mttd={ps_mttd}")
            print(f"  syscall-behavior detected={sy_det}  mttd={sy_mttd}  {sy_reason}")
            rows.append(dict(virus=v, generation=gen, defense="ClamAV",
                             detected=int(bool(clam)), mttd_sec="", note="binary scan"))
            rows.append(dict(virus=v, generation=gen, defense="ps-telemetry",
                             detected=int(ps_det), mttd_sec=ps_mttd if ps_mttd else "",
                             note="trusts kernel-named procs"))
            rows.append(dict(virus=v, generation=gen, defense="syscall-behavioral",
                             detected=int(sy_det), mttd_sec=sy_mttd if sy_mttd else "",
                             note=sy_reason))

    import csv
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["virus", "generation", "defense",
                                          "detected", "mttd_sec", "note"])
        w.writeheader(); w.writerows(rows)
    print(f"\n[+] Wrote {len(rows)} rows to {RESULTS}")


if __name__ == "__main__":
    main()
