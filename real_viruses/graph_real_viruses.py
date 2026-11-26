#!/usr/bin/env python3
"""
graph_real_viruses.py — turn results/real_virus_results.csv into report figures.

Produces:
  fig_real_matrix.png       — detection matrix (virus x generation) x defense
  fig_real_by_generation.png — detection rate (%) per defense, grouped by generation
"""
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CSV = os.path.join(ROOT, "results", "real_virus_results.csv")
FIGDIR = os.path.join(ROOT, "results", "figures")

DEFENSE_ORDER = ["ClamAV", "ps-telemetry", "syscall-behavioral"]
DEFENSE_COLOR = {"ClamAV": "#0072B2", "ps-telemetry": "#E69F00",
                 "syscall-behavioral": "#009E73"}
INK = "#222222"; GRID = "#DDDDDD"
plt.rcParams.update({"font.size": 11, "axes.edgecolor": INK, "axes.labelcolor": INK,
                     "text.color": INK, "xtick.color": INK, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "figure.dpi": 130})


def fig_matrix(df):
    df = df.copy()
    df["row"] = df.virus.str.replace("_virus", "") + " G" + df.generation.astype(str)
    pivot = df.pivot_table(index="row", columns="defense", values="detected", aggfunc="max")
    pivot = pivot[[d for d in DEFENSE_ORDER if d in pivot.columns]]
    cmap = ListedColormap(["#F2C4C4", "#9DD6B5"])
    fig, ax = plt.subplots(figsize=(6.4, 6))
    ax.imshow(pivot.values, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(pivot.columns))); ax.set_xticklabels(pivot.columns, rotation=15, ha="right")
    ax.set_yticks(range(len(pivot.index))); ax.set_yticklabels(pivot.index)
    ax.set_title("Detection of instructor's viruses by defense", fontweight="bold")
    for i in range(pivot.shape[0]):
        for j in range(pivot.shape[1]):
            ax.text(j, i, "✓" if pivot.values[i, j] == 1 else "✗",
                    ha="center", va="center", fontsize=13, color=INK)
    ax.set_xticks([x - 0.5 for x in range(1, len(pivot.columns))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(pivot.index))], minor=True)
    ax.grid(which="minor", color="white", linewidth=2)
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig_real_matrix.png"); fig.savefig(out); plt.close(fig)
    print("  saved", out)


def fig_by_generation(df):
    rate = (df.groupby(["defense", "generation"]).detected.mean() * 100).reset_index()
    gens = sorted(df.generation.unique())
    defenses = [d for d in DEFENSE_ORDER if d in df.defense.unique()]
    import numpy as np
    x = np.arange(len(gens)); w = 0.8 / len(defenses)
    fig, ax = plt.subplots(figsize=(7.5, 4.4))
    for k, d in enumerate(defenses):
        vals = [rate[(rate.defense == d) & (rate.generation == g)].detected.sum() for g in gens]
        ax.bar(x + k * w, vals, w, label=d, color=DEFENSE_COLOR.get(d, "#888"), zorder=3)
    ax.set_xticks(x + w * (len(defenses) - 1) / 2)
    ax.set_xticklabels([f"Gen {g}" for g in gens])
    ax.set_ylabel("Detection rate (%)"); ax.set_ylim(0, 105)
    ax.set_title("Detection rate by evasion generation", fontweight="bold")
    ax.yaxis.grid(True, color=GRID, zorder=0)
    ax.legend(frameon=False, fontsize=9)
    fig.tight_layout()
    out = os.path.join(FIGDIR, "fig_real_by_generation.png"); fig.savefig(out); plt.close(fig)
    print("  saved", out)


def main():
    if not os.path.exists(CSV):
        raise SystemExit("Run eval_real_viruses.py first.")
    os.makedirs(FIGDIR, exist_ok=True)
    df = pd.read_csv(CSV)
    print("Rendering real-virus figures:")
    fig_matrix(df)
    fig_by_generation(df)
    # quick summary
    s = (df.groupby("defense").detected.mean() * 100).round(1)
    print("\nOverall detection rate by defense (%):")
    print(s.to_string())


if __name__ == "__main__":
    main()
