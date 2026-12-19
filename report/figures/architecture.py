"""Draws architecture.png, the report's data-flow figure (shown for specialists).

Run: uv run python report/figures/architecture.py
"""

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

W, H = 1628, 760
BLUE, BLUE_FILL = "#2b7de0", "#e8f0fb"
GREY, GREY_FILL = "#666666", "#f2f2f2"
DARK = "#1a1a1a"

fig = plt.figure(figsize=(W / 220, H / 220), dpi=220)
ax = fig.add_axes((0, 0, 1, 1))
ax.set_xlim(0, W)
ax.set_ylim(H, 0)
ax.axis("off")


def box(x, y, w, h, text, *, edge=GREY, fill="white", size=8.5, lw=1.4):
    ax.add_patch(
        FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0,rounding_size=14",
            fc=fill, ec=edge, lw=lw,
        )
    )
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", size=size,
            color=DARK, linespacing=1.3)
    return x, y, w, h


def arrow(a, b, *, color=GREY, style="-", rad=0.0, lw=1.3):
    ax.add_patch(
        FancyArrowPatch(
            a, b, arrowstyle="-|>", mutation_scale=10, color=color, lw=lw,
            linestyle=style, connectionstyle=f"arc3,rad={rad}",
            shrinkA=2, shrinkB=2,
        )
    )


def right(b, f=0.5):
    return b[0] + b[2], b[1] + b[3] * f


def left(b, f=0.5):
    return b[0], b[1] + b[3] * f


# Sandbox
sb = box(18, 160, 316, 360, "", fill=GREY_FILL, lw=1.6)
ax.text(176, 196, "Podman sandbox", ha="center", va="center", size=8.5,
        weight="bold", color=DARK)
ax.text(176, 355, "no network\nstrace -ff\ncanary bait\nphases:\ninstall / import /\nexecute",
        ha="center", va="center", size=7, color=DARK, linespacing=1.35)

# What the sandbox produces
rep = box(405, 150, 252, 105, "Behavior\nreport (<5 KB)", edge=BLUE, fill=BLUE_FILL)
trc = box(405, 290, 252, 105, "Raw trace\n(search_trace)", edge=BLUE, fill=BLUE_FILL)
src = box(405, 430, 252, 105, "Source code\n(MCP tools)", edge=BLUE, fill=BLUE_FILL)

# Analysts
ta = box(745, 205, 284, 135, "Trace Analyst\n(report + trace)", edge=BLUE, fill=BLUE_FILL)
ca = box(745, 415, 284, 135, "Code Analyst\n(source, deps,\nSKILL.md / tools)",
         edge=BLUE, fill=BLUE_FILL)

ev = box(1100, 295, 204, 165, "Evidence\ncheck\n(code)")
inv = box(1358, 295, 236, 165, "Investigator\n(judge)", edge=BLUE, fill=BLUE_FILL)

sink = box(50, 590, 252, 118, "Sink\n(fake internet)", fill=GREY_FILL, size=7.5)
rule = box(405, 606, 252, 118, "Hard rule:\ncanary_exfil", size=7.5)
ver = box(1358, 590, 236, 118, "Verdict +\ncited findings", edge=DARK, lw=1.6)

# Sandbox outputs
arrow(right(sb, 0.20), left(rep))
arrow(right(sb, 0.50), left(trc))
arrow(right(sb, 0.80), left(src))
arrow((176, 520), (176, 588))

# Inputs to the analysts: report and trace to the Trace Analyst, source to the Code Analyst
arrow(right(rep), left(ta, 0.28))
arrow(right(trc), left(ta, 0.75))
arrow(right(src), left(ca))

arrow(right(ta), left(ev, 0.28))
arrow(right(ca), left(ev, 0.72))
arrow(right(ev), left(inv))
arrow((1476, 460), (1476, 588))

# Hard rule
arrow(right(sink), left(rule, 0.45), style=(0, (4, 3)))
arrow(right(rule, 0.5), left(ver, 0.55), style=(0, (4, 3)))
ax.text(1007, 632, "forces Malicious", ha="center", va="center", size=6.5, color=GREY)

# followups loop
arrow((1470, 293), (186, 158), color=BLUE, style=(0, (2, 2)), rad=0.22, lw=1.2)
ax.text(895, 34, "followups: Investigator orders a new run (e.g. clock +30 d, real tool call)",
        ha="center", va="center", size=6.5, color=BLUE)

fig.savefig(Path(__file__).with_name("architecture.png"), dpi=220)
