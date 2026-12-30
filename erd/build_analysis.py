#!/usr/bin/env python3
"""ERD structural analysis visuals, computed from the finalized schema."""
import pathlib
from collections import Counter, defaultdict
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

BASE = pathlib.Path(__file__).resolve().parent
src = (BASE / "build_erd.py").read_text()
exec(src.split("# module banners")[0].split("fig, ax")[0])  # tables, fk_edges, MODULES...

NAVY = "#0f2b46"
in_deg = Counter(p for _, _, p in fk_edges)
out_deg = Counter(c for c, _, _ in fk_edges)

fig = plt.figure(figsize=(19, 13.5))
fig.patch.set_facecolor("white")
fig.suptitle("SIEM Database — ERD Structural Analysis", fontsize=24,
             fontweight="bold", color=NAVY, y=0.98)
fig.text(0.5, 0.945, "40 tables · 312 columns · 65 foreign keys · computed directly from 01-schema.sql",
         ha="center", fontsize=13, color="#5a7186")

# ---- 1. module relationship map
ax = fig.add_axes([0.02, 0.52, 0.47, 0.40]); ax.axis("off")
ax.set_title("Module relationship map (arrow = FK references, number = count)",
             fontsize=14, fontweight="bold", color=NAVY)
pos = {"Reference & Policy": (1, 8.6), "Identity & Access (RBAC)": (5, 9.2),
       "Assets & Exposure": (9, 8.6), "Ingestion & Events": (1.2, 4.6),
       "Detection": (5, 5.2), "Alerts & Incidents": (9, 4.6),
       "IOC · Response · Evidence": (6.8, 1.2), "Notification & Audit": (2.6, 1.2)}
mod_color = {name: color for name, color, _ in MODULES}
mod_tables = {name: len(ts) for name, _, ts in MODULES}
mod_edges = Counter()
for c, _, p in fk_edges:
    a, b = module_of[c][0], module_of[p][0]
    if a != b:
        mod_edges[(a, b)] += 1
for (a, b), n in mod_edges.items():
    x1, y1 = pos[a]; x2, y2 = pos[b]
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                 mutation_scale=13, shrinkA=26, shrinkB=26,
                 connectionstyle="arc3,rad=0.18", linewidth=0.7 + n * 0.45,
                 color="#7d93a8", alpha=0.75))
    ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.22, str(n), fontsize=11,
            fontweight="bold", color=NAVY, ha="center",
            bbox=dict(facecolor="white", edgecolor="none", alpha=0.8, pad=1))
for name, (x, y) in pos.items():
    ax.add_patch(FancyBboxPatch((x - 1.55, y - 0.62), 3.1, 1.24,
                 boxstyle="round,pad=0.02,rounding_size=0.18",
                 facecolor=mod_color[name], edgecolor="none", zorder=3))
    short = name.replace(" (RBAC)", "").replace("IOC · Response · Evidence", "IOC · Response · Evidence")
    ax.text(x, y + 0.18, short, ha="center", va="center", fontsize=10.5,
            fontweight="bold", color="white", zorder=4)
    ax.text(x, y - 0.32, f"{mod_tables[name]} tables", ha="center", va="center",
            fontsize=9.5, color="white", alpha=0.92, zorder=4)
ax.set_xlim(-1, 11); ax.set_ylim(0, 10.6)

# ---- 2. hub tables
ax = fig.add_axes([0.55, 0.54, 0.43, 0.38])
hubs = sorted(tables, key=lambda t: -(in_deg[t] + out_deg[t]))[:10][::-1]
y = range(len(hubs))
ax.barh(list(y), [in_deg[t] for t in hubs], color="#2e7fa8", label="Referenced by (in)")
ax.barh(list(y), [out_deg[t] for t in hubs], left=[in_deg[t] for t in hubs],
        color="#c08a2d", label="References (out)")
for i, t in enumerate(hubs):
    ax.text(in_deg[t] + out_deg[t] + 0.3, i, str(in_deg[t] + out_deg[t]),
            va="center", fontsize=11, fontweight="bold", color=NAVY)
ax.set_yticks(list(y)); ax.set_yticklabels(hubs, fontsize=11)
ax.set_xlabel("Foreign-key relationships", fontsize=11)
ax.set_title("Hub tables — total FK degree (top 10)", fontsize=14,
             fontweight="bold", color=NAVY)
ax.legend(fontsize=10, frameon=False); ax.spines[["top", "right"]].set_visible(False)
ax.grid(axis="x", alpha=0.25)

# ---- 3. dependency layers
memo = {}
def depth(t):
    if t not in memo:
        parents = [p for c, _, p in fk_edges if c == t and p != t]
        memo[t] = 0 if not parents else 1 + max(depth(p) for p in parents)
    return memo[t]
layers = defaultdict(list)
for t in tables:
    layers[depth(t)].append(t)
ax = fig.add_axes([0.04, 0.07, 0.45, 0.38]); ax.axis("off")
ax.set_title("Dependency layers (creation / insert order)", fontsize=14,
             fontweight="bold", color=NAVY)
layer_colors = ["#5b7fa6", "#7a6ba5", "#4e937a", "#2e7fa8", "#c08a2d", "#b0503c"]
for d in sorted(layers):
    yy = 9.4 - d * 1.55
    ax.add_patch(FancyBboxPatch((0, yy - 0.62), 10, 1.3,
                 boxstyle="round,pad=0.02,rounding_size=0.15",
                 facecolor=layer_colors[d], edgecolor="none", alpha=0.15))
    ax.text(0.25, yy + 0.28, f"Layer {d} — {len(layers[d])} tables", fontsize=11.5,
            fontweight="bold", color=layer_colors[d], va="center")
    names = ", ".join(layers[d])
    ax.text(0.25, yy - 0.3, names if len(names) < 108 else names[:105] + "…",
            fontsize=9.3, color="#24384c", va="center")
ax.set_xlim(0, 10); ax.set_ylim(0, 10.4)

# ---- 4. module composition
ax = fig.add_axes([0.56, 0.09, 0.42, 0.36])
names = [m[0].replace(" (RBAC)", "") for m in MODULES][::-1]
cols = [sum(len(tables[t]) for t in m[2]) for m in MODULES][::-1]
colors = [m[1] for m in MODULES][::-1]
ax.barh(names, cols, color=colors)
for i, v in enumerate(cols):
    ax.text(v + 1, i, str(v), va="center", fontsize=11, fontweight="bold", color=NAVY)
ax.tick_params(labelsize=10.5)
ax.set_xlabel("Columns", fontsize=11)
ax.set_title("Module size by columns (312 total)", fontsize=14,
             fontweight="bold", color=NAVY)
ax.spines[["top", "right"]].set_visible(False); ax.grid(axis="x", alpha=0.25)

for ext in ("png", "pdf"):
    out = BASE / f"SIEM-ERD-Analysis.{ext}"
    fig.savefig(out, dpi=200, bbox_inches="tight", facecolor="white")
    print("saved", out)
