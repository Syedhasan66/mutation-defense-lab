#!/usr/bin/env python3
"""
benign_simulations.py -- HARMLESS activity generators for behavioral testing.

Each simulation performs completely harmless actions that nevertheless produce
the SAME system-call telemetry (execve / openat / connect / unlink ...) that a
real threat of that category would produce. This is the standard, published way
to test behavioral / EDR detection WITHOUT any malware (cf. "Atomic Red Team").

Nothing here replicates, persists outside a temp dir, contacts any remote host,
modifies any system file, or causes any harm. Everything cleans up after itself.

Usage:
    python3 benign_simulations.py <name>
    names: credential_access | discovery | persistence | network | spawn | file_churn | benign_baseline
"""
import os
import socket
import subprocess
import sys
import tempfile

TMP_PREFIX = "mdl_"   # all temp artifacts use this prefix; see .gitignore


def credential_access():
    """Read a WORLD-READABLE file (/etc/passwd). Harmless; mimics cred-dump telemetry."""
    with open("/etc/passwd", "r") as f:
        _ = f.read()
    print("[sim] read /etc/passwd (harmless, world-readable)")


def discovery():
    """Run standard recon commands. Harmless; mimics host-discovery telemetry."""
    for cmd in (["uname", "-a"], ["id"], ["hostname"]):
        subprocess.run(cmd, capture_output=True)
    print("[sim] ran discovery commands")


def persistence():
    """Create & delete an 'autostart'-named file in a DEDICATED temp dir.

    The filename mimics an autostart persistence entry so the behavioral monitor
    can key on it, but it lives in a throwaway temp dir and is deleted immediately
    -- it is NOT a real autostart/cron entry and establishes no persistence.
    """
    d = tempfile.mkdtemp(prefix=TMP_PREFIX)
    marker = os.path.join(d, "autostart_entry.desktop")
    with open(marker, "w") as f:
        f.write("# harmless marker, not a real autostart entry\n")
    os.remove(marker)
    os.rmdir(d)
    print("[sim] created+removed an autostart-style marker in a temp dir")


def network():
    """Open a socket to 127.0.0.1 only. No remote host is ever contacted."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", 9))  # discard port; refusal is fine, call still traced
    except OSError:
        pass
    finally:
        s.close()
    print("[sim] attempted localhost socket connect (mimics C2 beacon telemetry)")


def spawn():
    """Spawn several short-lived child processes. Mimics process-injection telemetry."""
    for i in range(3):
        subprocess.run(["echo", f"child-{i}"], capture_output=True)
    print("[sim] spawned child processes")


def file_churn():
    """Rapidly create & delete many temp files. Mimics ransomware file-churn telemetry."""
    d = tempfile.mkdtemp(prefix=TMP_PREFIX)
    for i in range(50):
        p = os.path.join(d, f"f{i}.tmp")
        with open(p, "wb") as f:
            f.write(b"x" * 128)
        os.remove(p)
    os.rmdir(d)
    print("[sim] performed rapid file create/delete churn")


def benign_baseline():
    """A genuinely benign workload: arithmetic + a single harmless read of our own file."""
    total = sum(i * i for i in range(10000))
    with open(__file__, "r") as f:
        _ = f.readline()
    print(f"[sim] benign baseline computation done ({total})")


SIMS = {
    "credential_access": credential_access,
    "discovery": discovery,
    "persistence": persistence,
    "network": network,
    "spawn": spawn,
    "file_churn": file_churn,
    "benign_baseline": benign_baseline,
}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in SIMS:
        print("names:", " | ".join(SIMS))
        raise SystemExit(1)
    SIMS[sys.argv[1]]()
