#!/usr/bin/env python3
"""
run_behavioral.py -- signatureless, syscall-level behavioral detector.

Runs each harmless simulation from behavioral/benign_simulations.py under
`strace`, intercepts its system calls, and scores the telemetry against simple
behavioral heuristics. This is the OS-internals core of the project: detection
based on *system-call interception*, not file contents, so it is unaffected by
any byte-level mutation.

For each simulation we record whether behavioral detection fired (score >=
threshold) and how long the traced run took.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SIM_SCRIPT = os.path.join(HERE, "..", "behavioral", "benign_simulations.py")

# simulation name -> True if it represents malicious-style behavior (ground truth)
SIMULATIONS = {
    "credential_access": 1,
    "discovery": 1,
    "persistence": 1,
    "network": 1,
    "spawn": 1,
    "file_churn": 1,
    "benign_baseline": 0,
}

THRESHOLD = 1   # a single specific, high-confidence indicator is enough

# Only capture the syscalls our rules care about. This removes interpreter noise
# and makes the per-argument matching below reliable and fast.
TRACED_SYSCALLS = "execve,openat,open,connect,unlinkat,unlink"


def _behavioral_rules(lines):
    """Score strace telemetry on SPECIFIC syscall arguments (not raw volume)."""
    score, reasons = 0, []
    execve_discovery = execve_spawn = unlinks = 0
    reads_creds = inet_connect = autostart = False

    for ln in lines:
        if "execve(" in ln and "ENOENT" not in ln:   # count only successful execs
            if re.search(r'"/[^"]*/(uname|id|hostname|whoami|uptime)"', ln):
                execve_discovery += 1
            if re.search(r'"/[^"]*/echo"', ln):
                execve_spawn += 1
        if "open(" in ln or "openat(" in ln:
            if re.search(r'"/etc/(passwd|shadow)"', ln):
                reads_creds = True
            if "autostart" in ln or re.search(r'"/[^"]*/cron', ln):
                autostart = True
        if "connect(" in ln and "AF_INET" in ln:
            inet_connect = True
        if "unlink(" in ln or "unlinkat(" in ln:
            unlinks += 1

    if reads_creds:
        score += 1; reasons.append("reads /etc/passwd or /etc/shadow (credential access)")
    if inet_connect:
        score += 1; reasons.append("outbound AF_INET connect() (C2-style beacon)")
    if execve_discovery:
        score += 1; reasons.append(f"host-discovery binaries executed (x{execve_discovery})")
    if execve_spawn:
        score += 1; reasons.append(f"child-process spawns (x{execve_spawn})")
    if unlinks >= 20:
        score += 1; reasons.append(f"rapid file deletion (unlink x{unlinks})")
    if autostart:
        score += 1; reasons.append("writes autostart/cron-style persistence path")

    return score, reasons


def trace_simulation(name: str):
    """Run one simulation under strace, return (detected, scan_time, score, reasons)."""
    with tempfile.NamedTemporaryFile("r", suffix=".strace", delete=False) as tf:
        trace_path = tf.name
    try:
        start = time.perf_counter()
        subprocess.run(
            ["strace", "-f", "-e", f"trace={TRACED_SYSCALLS}", "-o", trace_path,
             sys.executable, SIM_SCRIPT, name],
            capture_output=True, text=True
        )
        elapsed = time.perf_counter() - start
        with open(trace_path, "r", errors="ignore") as f:
            lines = f.readlines()
    finally:
        try:
            os.unlink(trace_path)
        except OSError:
            pass

    score, reasons = _behavioral_rules(lines)
    detected = score >= THRESHOLD
    return detected, elapsed, score, reasons


def run():
    results = []
    for name, is_malicious in SIMULATIONS.items():
        detected, t, score, reasons = trace_simulation(name)
        results.append({
            "detector": "Behavioral(strace)",
            "sample": name,
            "mutation_type": "behavioral",
            "ground_truth": is_malicious,
            "detected": int(detected),
            "scan_time_sec": round(t, 4),
        })
        tag = "DETECTED" if detected else "clean   "
        print(f"  [Behav] {name:20s} {tag} score={score}  {reasons}")
    return results


if __name__ == "__main__":
    for r in run():
        print(r)
