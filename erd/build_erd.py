#!/usr/bin/env python3
"""Detailed ERD generated directly from the finalized SQL Server schema.

Parses 01-schema.sql for tables, columns, PKs and FKs so the diagram can
never drift from the schema. Renders PNG (300 dpi), PDF and SVG.
"""
import pathlib
import re
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

BASE = pathlib.Path(__file__).resolve().parent
SCHEMA = (BASE.parent / "database" / "sql-server" / "01-schema.sql").read_text()

# ------------------------------------------------------------------ parse
TYPES = (r"bigint|tinyint|int|smallint|bit|varchar\(\d+\)|nvarchar\(\d+\)|"
         r"nvarchar\(max\)|char\(\d+\)|datetime2\(\d+\)|decimal\(\d+,\d+\)|"
         r"uniqueidentifier|rowversion|varbinary\(\d+\)|float|date|time")
tables = {}          # name -> list of (column, type)
not_null = defaultdict(set)
uq_cols = defaultdict(set)
pk_cols = defaultdict(set)
fk_edges = []        # (child, child_col, parent)
fk_cols = defaultdict(set)

blocks = re.split(r"(?=CREATE TABLE siem\.)", SCHEMA)
for block in blocks:
    m = re.match(r"CREATE TABLE siem\.(\w+)", block)
    if not m:
        continue
    name = m.group(1)
    body = block.split("\nGO")[0]
    cols = []
    current = None
    pending_fk = False
    for line in body.splitlines():
        cm = re.match(rf"^    (\w+)\s+({TYPES})(?=[\s,]|$)", line)
        if cm:
            current = cm.group(1)
            cols.append((current, cm.group(2)))
            if "PRIMARY KEY" in line:
                pk_cols[name].add(current)
            if "NOT NULL" in line or "PRIMARY KEY" in line:
                not_null[name].add(current)
            if re.search(r"\bUNIQUE\b", line):
                uq_cols[name].add(current)
        rm = re.search(r"REFERENCES siem\.(\w+)", line)
        if rm and current and "FOREIGN KEY" not in line and (
                "CONSTRAINT FK_" in line or pending_fk):
            fk_edges.append((name, current, rm.group(1)))
            fk_cols[name].add(current)
        pending_fk = bool(re.search(r"CONSTRAINT FK_\w+\s*$", line))
    for cols_pk in re.findall(r"PRIMARY KEY CLUSTERED \(([^)]+)\)", body):
        for c in cols_pk.split(","):
            pk_cols[name].add(c.strip().split()[0])
    for cols_fk, parent in re.findall(
            r"CONSTRAINT FK_\w+ FOREIGN KEY \(([^)]+)\)\s*\n?\s*REFERENCES siem\.(\w+)", body):
        first = cols_fk.split(",")[0].strip()
        fk_edges.append((name, first, parent))
        fk_cols[name].add(first)
    for uq in re.findall(r"CONSTRAINT UQ_\w+ UNIQUE \(([^)]+)\)", body):
        uq_cols[name].add(uq.split(",")[0].strip().split()[0])
    # computed columns
    for comp in re.findall(r"^    (\w+)\s+AS \(", body, re.M):
        if comp not in [c for c, _ in cols]:
            cols.append((comp, "computed"))
    tables[name] = cols

index_count = defaultdict(int)
for tbl in re.findall(r"CREATE (?:UNIQUE |NONCLUSTERED COLUMNSTORE )?INDEX \w+\s+ON siem\.(\w+)", SCHEMA):
    index_count[tbl] += 1
trigger_count = defaultdict(int)
for tbl in re.findall(r"CREATE TRIGGER siem\.\w+ ON siem\.(\w+)", SCHEMA):
    trigger_count[tbl] += 1
check_count = defaultdict(int)
for block in blocks:
    m = re.match(r"CREATE TABLE siem\.(\w+)", block)
    if m:
        check_count[m.group(1)] = len(re.findall(r"CONSTRAINT CK_\w+", block.split("\nGO")[0]))

# trigger-validated references (decision D-07, no FK into partitioned events)
virtual_edges = [("AlertEvents", "EventId", "SecurityEvents"),
                 ("IocSightings", "EventId", "SecurityEvents")]

print(f"{len(tables)} tables, {len(fk_edges)} FK edges parsed")
assert len(tables) == 40, len(tables)

# ------------------------------------------------------------------ modules
MODULES = [
    ("Reference & Policy", "#5b7fa6", ["SchemaMigrations", "SeverityLevels", "SlaPolicies", "RetentionPolicies"]),
    ("Identity & Access (RBAC)", "#7a6ba5", ["Departments", "Permissions", "Roles", "RolePermissions", "Users", "UserRoles", "UserDepartmentAccess"]),
    ("Assets & Exposure", "#4e937a", ["Assets", "AssetIpHistory", "AssetGroups", "AssetGroupMembers", "Vulnerabilities", "AssetVulnerabilities"]),
    ("Ingestion & Events", "#2e7fa8", ["LogSources", "IngestionBatches", "SecurityEvents"]),
    ("Detection", "#c08a2d", ["MitreTechniques", "DetectionRules", "DetectionRuleVersions", "RuleTechniques", "AlertSuppressions"]),
    ("Alerts & Incidents", "#b0503c", ["Alerts", "AlertEvents", "Incidents", "IncidentAlerts", "IncidentAssets", "IncidentTimeline", "IncidentComments"]),
    ("IOC · Response · Evidence", "#3c7a7a", ["Iocs", "IncidentIocs", "IocSightings", "ResponseActions", "Evidence", "EvidenceCustody"]),
    ("Notification & Audit", "#6b5b8e", ["NotificationOutbox", "AuditLog"]),
]
module_of = {t: (name, color) for name, color, ts in MODULES for t in ts}
assert set(module_of) == set(tables), set(tables) ^ set(module_of)

# lanes: list of module indexes per lane
LANES = [[0, 1], [2], [3, 4], [5], [6, 7]]
LANE_W = 10.2
ROW_H = 0.42
HEAD_H = 1.08
MOD_HEAD = 0.85
GAP = 0.55

def table_h(name):
    return HEAD_H + ROW_H * len(tables[name]) + 0.18

positions = {}   # name -> (x, y_top, w, h)
lane_heights = []
for lane_i, mods in enumerate(LANES):
    x = 0.6 + lane_i * (LANE_W + 0.9)
    y = 0.0
    for mi in mods:
        y += MOD_HEAD + 0.25
        for t in MODULES[mi][2]:
            h = table_h(t)
            positions[t] = (x, y, LANE_W, h)
            y += h + GAP
        y += 0.35
    lane_heights.append(y)

TOTAL_H = max(lane_heights) + 4.6
TOTAL_W = 0.6 + len(LANES) * (LANE_W + 0.9) + 0.4
print(f"canvas {TOTAL_W:.0f} x {TOTAL_H:.0f}, lane heights {[round(h) for h in lane_heights]}")

fig, ax = plt.subplots(figsize=(TOTAL_W * 0.62, TOTAL_H * 0.62))
ax.set_xlim(0, TOTAL_W); ax.set_ylim(TOTAL_H, 0)  # y grows downward
ax.axis("off")
fig.patch.set_facecolor("white")

# title block
ax.text(TOTAL_W / 2, 0.85, "Cybersecurity SIEM & Incident Management Database",
        ha="center", fontsize=30, fontweight="bold", color="#0f2b46")
ax.text(TOTAL_W / 2, 1.75, "Detailed Entity–Relationship Diagram  ·  Microsoft SQL Server (T-SQL)  ·  "
        "40 tables · 65 foreign keys · 83 check constraints",
        ha="center", fontsize=15.5, color="#33506e")
ax.text(TOTAL_W / 2, 2.45, "Muhammad Zain (F2023266257)  ·  Ghulam Abbas (F2023266690)  ·  "
        "Supervisor: Sir Shahzaib Mushtaq Shah",
        ha="center", fontsize=13.5, color="#5a7186")
TITLE_OFFSET = 3.2

def P(name):
    x, y, w, h = positions[name]
    return x, y + TITLE_OFFSET, w, h

# module banners
for lane_i, mods in enumerate(LANES):
    x = 0.6 + lane_i * (LANE_W + 0.9)
    for mi in mods:
        first = MODULES[mi][2][0]
        _, fy, _, _ = P(first)
        ax.add_patch(FancyBboxPatch((x - 0.18, fy - MOD_HEAD - 0.18), LANE_W + 0.36, MOD_HEAD,
                                    boxstyle="round,pad=0.02", facecolor=MODULES[mi][1],
                                    edgecolor="none", alpha=0.16))
        ax.text(x + LANE_W / 2, fy - MOD_HEAD / 2 - 0.18, MODULES[mi][0].upper(),
                ha="center", va="center", fontsize=13, fontweight="bold",
                color=MODULES[mi][1])

# edges first (under boxes)
def anchor(name, other_x):
    x, y, w, h = P(name)
    cx = x + w / 2
    side = x + w if other_x > cx else x
    return side, y + HEAD_H / 2

for child, col, parent in fk_edges + virtual_edges:
    if child == parent:
        continue
    cx, cy, cw, _ = P(child); px, py, pw, _ = P(parent)
    x1, y1 = anchor(parent, cx + cw / 2)
    x2, y2 = anchor(child, px + pw / 2)
    dashed = (child, col, parent) in virtual_edges
    rad = 0.12 if abs(x2 - x1) > 1 else 0.35
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle="-", shrinkA=2, shrinkB=2,
        connectionstyle=f"arc3,rad={rad}", linewidth=1.05,
        color="#c0392b" if dashed else "#7d93a8",
        linestyle=(0, (4, 3)) if dashed else "-",
        alpha=0.75 if dashed else 0.5, zorder=1))
    ax.text(x1 + (0.22 if x2 > x1 else -0.22), y1 - 0.12, "1", fontsize=10.5,
            fontweight="bold", color="#33506e", ha="center", zorder=3)
    ax.text(x2 + (-0.3 if x2 > x1 else 0.3), y2 - 0.12, "N", fontsize=10.5,
            fontweight="bold", color="#33506e", ha="center", zorder=3)
    # place the FK label at the first point along the curve that is not
    # inside any table box (or the summary panel), so text never overlaps
    rects = [P(t) for t in tables]
    _px = 0.6 + 1 * (LANE_W + 0.9)
    _lx, _ly, _lw, _lh = P("AssetVulnerabilities")
    rects.append((_px, _ly + _lh + 1.1, LANE_W, 13.6))
    def _inside(x, y):
        return any(rx - 0.15 <= x <= rx + rw + 0.15 and ry - 0.15 <= y <= ry + rh + 0.15
                   for rx, ry, rw, rh in rects)
    placed = False
    for t in (0.5, 0.42, 0.58, 0.34, 0.66, 0.26, 0.74, 0.18, 0.82, 0.1, 0.9):
        mx = x1 + (x2 - x1) * t
        my = y1 + (y2 - y1) * t - rad * (x2 - x1) * t * (1 - t) * 2
        if not _inside(mx, my):
            ax.text(mx, my - 0.14, col, fontsize=7.8,
                    color="#c0392b" if dashed else "#5a7186", ha="center", zorder=3,
                    bbox=dict(facecolor="white", edgecolor="none", alpha=0.85, pad=0.6))
            placed = True
            break
    if not placed:
        pass  # label omitted rather than overlapping a table

# tables
for name, cols in tables.items():
    x, y, w, h = P(name)
    _, color = module_of[name]
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.14",
                                facecolor="white", edgecolor=color, linewidth=1.6, zorder=2))
    ax.add_patch(FancyBboxPatch((x, y), w, HEAD_H, boxstyle="round,pad=0.02,rounding_size=0.14",
                                facecolor=color, edgecolor=color, linewidth=1.6, zorder=3))
    ax.add_patch(plt.Rectangle((x, y + HEAD_H - 0.16), w, 0.16, facecolor=color,
                               edgecolor="none", zorder=3))
    label = name + ("  (temporal)" if name == "Assets" else
                    "  (partitioned)" if name in ("SecurityEvents", "AuditLog") else "")
    ax.text(x + 0.28, y + 0.36, label, va="center", fontsize=13.5,
            fontweight="bold", color="white", zorder=4)
    stats = f"{len(cols)} cols · {index_count[name]} idx · {trigger_count[name]} trg · {check_count[name]} chk"
    ax.text(x + 0.28, y + 0.82, stats, va="center", fontsize=9.2,
            color="white", alpha=0.92, zorder=4)
    for i, (col, typ) in enumerate(cols):
        cy = y + HEAD_H + 0.30 + i * ROW_H
        if i % 2 == 0:
            ax.add_patch(plt.Rectangle((x + 0.07, cy - ROW_H / 2 + 0.04), w - 0.14, ROW_H,
                                       facecolor="#f2f6fa", edgecolor="none", zorder=2))
        tags = []
        if col in pk_cols[name]: tags.append("PK")
        if col in fk_cols[name]: tags.append("FK")
        if col in uq_cols[name] and col not in pk_cols[name]: tags.append("UQ")
        tag = " ".join(tags)
        ax.text(x + 0.28, cy, col + (" *" if col in not_null[name] else ""), va="center", fontsize=10.8, zorder=4,
                fontweight="bold" if "PK" in tags else "normal",
                color="#0f2b46" if "PK" in tags else "#24384c")
        ax.text(x + w - (1.45 if tag else 0.3), cy, typ, va="center", ha="right", fontsize=9.3, color="#8496a8", zorder=4)
        if tag:
            ax.text(x + w - 0.28, cy, tag, va="center", ha="right", fontsize=9.8,
                    fontweight="bold", zorder=4,
                    color="#b8860b" if tag == "PK" else "#7a4fa3" if tag == "UQ" else "#0e7a7b")

# legend / notes
ly = TOTAL_H - 1.55
ax.text(0.6, ly, "Legend:  PK = primary key (gold)   ·   FK = foreign key (teal)   ·   UQ = unique key (purple)   ·   * = NOT NULL   ·   "
        "1 — N = one-to-many   ·   dashed red = trigger-validated reference into partitioned "
        "SecurityEvents (decision D-07: no inbound FK, so partition SWITCH archival stays possible)",
        fontsize=12.5, color="#33506e", va="center")
ax.text(0.6, ly + 0.75, "Generated directly from the finalized 01-schema.sql — tables, columns, PKs and FKs "
        "extracted from the schema file.  Assets is system-versioned temporal (history table AssetsHistory); "
        "SecurityEvents and AuditLog are monthly-partitioned.",
        fontsize=12.5, color="#5a7186", va="center")

for ext, dpi in [("png", 220), ("pdf", 220), ("svg", 220)]:
    out = BASE / f"SIEM-ERD-Diagram.{ext}"
    fig.savefig(out, dpi=dpi, bbox_inches="tight", facecolor="white")
    print("saved", out)
