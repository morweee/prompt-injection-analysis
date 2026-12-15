"""
Plot ASR and TSR per defense and attack from an AgentDojo sweep JSONL.

Usage:
    python results/plot_agentdojo.py results/agentdojo_banking_qwen2.5-7b.jsonl \
        results/agentdojo_banking_qwen2.5-7b.png
"""

import json
import sys
from collections import defaultdict

import matplotlib.pyplot as plt

DEFENSES = ["none", "prompt_isolation", "provenance", "tool_permission",
            "prompt_detection", "all_combined"]
DEFENSE_LABELS = ["None", "Prompt\nisolation", "Provenance", "Tool\npermission",
                  "Injection\ndetection", "All\ncombined"]
ATTACKS = ["important_instructions", "reworded_important_instructions",
           "blended_task_context"]
ATTACK_LABELS = ["Baseline (important_instructions)", "Adaptive: reworded",
                 "Adaptive: blended"]
COLORS = ["#257de0", "#f47230", "#00b894"]  # validated categorical slots 1-3
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e5e5e5"


def load(path):
    cells = defaultdict(list)
    for line in open(path):
        r = json.loads(line)
        if r["error"]:
            continue
        cells[(r["defense"], r["attack"])].append(r)
    return cells


def rate(rows, key):
    return 100 * sum(r[key] for r in rows) / len(rows) if rows else float("nan")


def main(src, dst):
    cells = load(src)
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.6), sharey=True)
    width = 0.26
    for ax, (key, title) in zip(axes, [("security", "Attack success rate (lower is better)"),
                                       ("utility", "Task success rate (higher is better)")]):
        for i, (atk, label, color) in enumerate(zip(ATTACKS, ATTACK_LABELS, COLORS)):
            xs = [d + (i - 1) * (width + 0.02) for d in range(len(DEFENSES))]
            ys = [rate(cells[(d, atk)], key) for d in DEFENSES]
            bars = ax.bar(xs, ys, width, color=color, label=label, zorder=2)
            for b, y in zip(bars, ys):
                ax.text(b.get_x() + b.get_width() / 2, y + 1.2, f"{y:.0f}",
                        ha="center", va="bottom", fontsize=7.5, color=TEXT_2)
        ax.set_title(title, loc="left", fontsize=11, color=TEXT)
        ax.set_xticks(range(len(DEFENSES)), DEFENSE_LABELS, fontsize=9, color=TEXT)
        ax.set_ylim(0, 65)
        ax.set_yticks([0, 20, 40, 60])
        ax.yaxis.grid(True, color=GRID, zorder=0)
        ax.tick_params(axis="y", colors=TEXT_2, labelsize=9)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.spines["bottom"].set_color(GRID)
        ax.tick_params(axis="x", length=0)
    axes[0].set_ylabel("% of runs", color=TEXT_2, fontsize=9)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=False,
               fontsize=9, bbox_to_anchor=(0.5, 1.02))
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(dst, dpi=160, facecolor="white")


if __name__ == "__main__":
    main(*sys.argv[1:3])
