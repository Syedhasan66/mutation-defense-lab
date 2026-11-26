#!/usr/bin/env python3
"""
make_graphs.py -- turn results/detection_results.csv into report-ready graphs.

Design notes (data-viz method):
  * Form follows job: detection RATE and scan TIME are magnitude-by-identity -> bars.
    WHERE each file detector fails across mutations is a matrix -> heatmap.
  * Colors are the Okabe-Ito palette, assigned to detectors in a FIXED order and
    never cycled. Okabe-Ito is a colorblind-safe categorical set.
  * Detected/missed in the heatmap is never color-alone: every cell is also
    annotated with a check / cross.
Outputs: results/figures/*.png  and  results/summary_metrics.csv
"""
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")                 # headless (WSL has no display by default)
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CSV = os.path.join(ROOT, "results", "detection_results.csv")
FIGDIR = os.path.join(ROOT, "results", "figures")

# Okabe-Ito (colorblind-safe) palette, assigned to detectors in a FIXED order.
OKABE_ITO = ["#0072B2", "#E69F00", "#009E73", "#CC79A7",
             "#56B4E9", "#D55E00", "#F0E442", "#000000"]
PREFERRED = ["ClamAV", "maldet", "YARA", "YARA-community", "Behavioral(strace)"]
INK = "#222222"
GRID = "#DDDDDD"


def detectors_in(df):
    """Detectors present, in preferred order; unknown ones appended."""
    present = list(df.detector.unique())
    ordered = [d for d in PREFERRED if d in present]
    ordered += [d for d in present if d not in ordered]
    return ordered


def color_map(detector_order):
    return {d: OKABE_ITO[i % len(OKABE_ITO)] for i, d in enumerate(detector_order)}

plt.rcParams.update({
    "font.size": 11, "axes.edgecolor": INK, "axes.labelcolor": INK,
    "text.color": INK, "xtick.color": INK, "ytick.color": INK,
    "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 130,
})


def load():
    if not os.path.exists(CSV):
        raise SystemExit("No results yet. Run: python3 experiments/run_all.py")
    return pd.read_csv(CSV)


def summary(df, detector_order):
    """Detection rate on true-positive samples + false-positive rate, per detector."""
    rows = []
    for det in detector_order:
        d = df[df.detector == det]
        pos = d[d.ground_truth == 1]
        neg = d[d.ground_truth == 0]
        det_rate = 100 * pos.detected.mean() if len(pos) else float("nan")
        fp_rate = 100 * neg.detected.mean() if len(neg) else 0.0
        rows.append({
            "detector": det,
            "detection_rate_%": round(det_rate, 1),
            "false_positive_rate_%": round(fp_rate, 1),
            "avg_scan_time_sec": round(d.scan_time_sec.mean(), 4),
        })
    s = pd.DataFrame(rows)
    s.to_csv(os.path.join(ROOT, "results", "summary_metrics.csv"), index=False)
    print("\n=== Summary metrics ===")
    print(s.to_string(index=False))
    return s


def fig_detection_rate(s, cmap):
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    colors = [cmap[d] for d in s.detector]
    bars = ax.bar(s.detector, s["detection_rate_%"], color=colors, width=0.6, zorder=3)
    ax.set_ylabel("Detection rate on mutated / novel threats (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Detection rate by defense tier", fontweight="bold")
    ax.yaxis.grid(True, color=GRID, zorder=0)
    for b, v in zip(bars, s["detection_rate_%"]):
        ax.text(b.get_x() + b.get_width()/2, v + 2, f"{v:.0f}%",
                ha="center", va="bottom", fontweight="bold")
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig1_detection_rate.png")
    fig.savefig(out); plt.close(fig); print("  saved", out)


def fig_heatmap(df, detector_order):
    """Where do the FILE detectors fail across mutation types?"""
    # File detectors = everything except the behavioral monitor.
    file_dets = [d for d in detector_order if d != "Behavioral(strace)"]
    # Only actual mutations here; clean-file behaviour (false positives) lives in
    # the summary table, where a non-detection is a CORRECT outcome.
    d = df[df.detector.isin(file_dets) & (df.mutation_type != "clean")].copy()
    if d.empty:
        print("  (no file-detector data for heatmap)"); return
    pivot = d.pivot_table(index="mutation_type", columns="detector",
                          values="detected", aggfunc="max")
    # keep a sensible mutation order
    order = ["plain", "whitespace_pad", "byte_appended", "prepended",
             "base64_encoded", "reversed", "zip", "nested_zip",
             "deep_nested_zip", "gzip"]
    pivot = pivot.reindex([m for m in order if m in pivot.index])
    pivot = pivot[[c for c in file_dets if c in pivot.columns]]

    cmap = ListedColormap(["#F2C4C4", "#9DD6B5"])  # missed (soft red) / detected (soft green)
    fig, ax = plt.subplots(figsize=(6.2, 5.6))
    ax.imshow(pivot.values, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(pivot.columns))); ax.set_xticklabels(pivot.columns)
    ax.set_yticks(range(len(pivot.index))); ax.set_yticklabels(pivot.index)
    ax.set_title("Detection by mutation type (file detectors)", fontweight="bold")
    for i in range(pivot.shape[0]):
        for j in range(pivot.shape[1]):
            val = pivot.values[i, j]
            mark = "✓" if val == 1 else "✗"   # check / cross, not color-alone
            ax.text(j, i, mark, ha="center", va="center", fontsize=13, color=INK)
    ax.set_xticks([x - 0.5 for x in range(1, len(pivot.columns))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(pivot.index))], minor=True)
    ax.grid(which="minor", color="white", linewidth=2)
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig2_mutation_heatmap.png")
    fig.savefig(out); plt.close(fig); print("  saved", out)


def fig_scan_time(s, cmap):
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    colors = [cmap[d] for d in s.detector]
    bars = ax.bar(s.detector, s["avg_scan_time_sec"], color=colors, width=0.6, zorder=3)
    ax.set_ylabel("Average time per sample (seconds)")
    ax.set_title("Performance cost by defense tier", fontweight="bold")
    ax.yaxis.grid(True, color=GRID, zorder=0)
    for b, v in zip(bars, s["avg_scan_time_sec"]):
        ax.text(b.get_x() + b.get_width()/2, v, f"{v:.2f}s",
                ha="center", va="bottom", fontweight="bold")
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig3_scan_time.png")
    fig.savefig(out); plt.close(fig); print("  saved", out)


def main():
    os.makedirs(FIGDIR, exist_ok=True)
    df = load()
    order = detectors_in(df)
    cmap = color_map(order)
    s = summary(df, order)
    print("\nRendering figures:")
    fig_detection_rate(s, cmap)
    fig_heatmap(df, order)
    fig_scan_time(s, cmap)
    print("\n[+] Figures in results/figures/ . Drop them straight into the report.")


if __name__ == "__main__":
    main()
