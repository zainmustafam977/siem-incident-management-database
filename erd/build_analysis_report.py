#!/usr/bin/env python3
"""Detailed ERD analysis report (DOCX), numbers computed from the schema."""
import pathlib
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

BASE = pathlib.Path(__file__).resolve().parent
NAVY = RGBColor(0x0F, 0x2B, 0x46); TEAL = RGBColor(0x0E, 0x7A, 0x7B)
GREY = RGBColor(0x5A, 0x71, 0x86)

doc = Document()
for s in doc.sections:
    s.top_margin = Inches(0.6); s.bottom_margin = Inches(0.6)
    s.left_margin = Inches(0.7); s.right_margin = Inches(0.7)
st = doc.styles["Normal"]; st.font.name = "Calibri"; st.font.size = Pt(10.5)
st.paragraph_format.space_after = Pt(5); st.paragraph_format.line_spacing = 1.06

def para(text, size=10.5, bold=False, italic=False, align=None, color=None, after=5):
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(after)
    if align: p.alignment = align
    r = p.add_run(text); r.font.size = Pt(size); r.bold = bold; r.italic = italic
    if color: r.font.color.rgb = color
    return p

def heading(text, level=1):
    p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(12 if level == 1 else 8)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run(text); r.bold = True; r.font.color.rgb = NAVY
    r.font.size = Pt(14 if level == 1 else 12)
    return p

def bullets(items):
    for it in items:
        p = doc.add_paragraph(style="List Bullet"); p.paragraph_format.space_after = Pt(2)
        r = p.add_run(it); r.font.size = Pt(10.5)

def shade(cell, hexcolor):
    el = OxmlElement("w:shd"); el.set(qn("w:fill"), hexcolor)
    cell._tc.get_or_add_tcPr().append(el)

def table(headers, rows, widths=None, font=9.5):
    t = doc.add_table(rows=1, cols=len(headers)); t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]; c.text = ""
        r = c.paragraphs[0].add_run(h); r.bold = True; r.font.size = Pt(font)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF); shade(c, "0F2B46")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(str(v)); r.font.size = Pt(font)
            cells[i].paragraphs[0].paragraph_format.space_after = Pt(1)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return t

para("Cybersecurity SIEM & Incident Management Database", 12, bold=True,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=0)
para("Detailed ERD Analysis", 22, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, color=NAVY, after=2)
para("Structural analysis of the finalized Microsoft SQL Server schema — every number below "
     "is computed directly from 01-schema.sql", 10.5, italic=True,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=4)
para("Muhammad Zain (F2023266257) · Ghulam Abbas (F2023266690) · Supervisor: Sir Shahzaib Mushtaq Shah",
     10, align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=8)

heading("1. Overview Metrics")
table(["Metric", "Value", "Reading"], [
    ["Tables / columns", "40 / 312", "Average 7.8 columns per table — lean, normalised tables"],
    ["Foreign keys", "65", "1.6 FKs per table; dense but not tangled"],
    ["CHECK constraints", "83", "Domain rules enforced in the database, not only in code"],
    ["Triggers / procedures / views", "25 / 7 / 5", "Behaviour lives with the data"],
    ["Indexes", "77", "Every FK column has a leading index (65/65 verified)"],
    ["NOT NULL columns", "223 / 312 (71%)", "Strong typing; nullability is deliberate"],
    ["Unique keys", "9", "Public GUIDs, incident number, CVE, fingerprint etc."],
    ["Dependency depth", "6 layers (0–5)", "Clean acyclic graph; no self-referencing tables"],
    ["Cross-module FKs", "36 of 65", "Modules cooperate; identity is the shared spine"],
], widths=[2.1, 1.5, 3.6])

p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run().add_picture(str(BASE / "SIEM-ERD-Analysis.png"), width=Inches(6.9))
para("Figure 1 — Module relationship map, hub tables, dependency layers and module sizes.",
     9.5, italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY)

heading("2. Module Analysis")
para("The eight modules are balanced by responsibility, not by size. Alerts & Incidents is the "
     "largest module (7 tables, 72 columns) because it is the operational heart of the SOC; "
     "Reference & Policy is the smallest (4 tables, 17 columns) because it holds only stable "
     "lookup and policy data. Ingestion & Events has just 3 tables but 41 columns — few, wide "
     "tables, exactly right for high-volume event data. The strongest coupling is "
     "Alerts & Incidents → Identity & Access (9 FKs): almost every alert and incident action "
     "is attributed to a user, which is what makes accountability and audit possible. "
     "29 FKs stay inside their own module (cohesion) and 36 cross modules (integration), "
     "a healthy ratio for a system whose modules must cooperate around shared identity, "
     "assets and severity.")
table(["Module", "Tables", "Columns", "Role in the flow"], [
    ["Reference & Policy", 4, 17, "Severity, SLA and retention rules as data"],
    ["Identity & Access (RBAC)", 7, 39, "Who may see and do what"],
    ["Assets & Exposure", 6, 42, "What is being protected, and its weaknesses"],
    ["Ingestion & Events", 3, 41, "Raw security telemetry, partitioned"],
    ["Detection", 5, 31, "Rules and MITRE ATT&CK mapping"],
    ["Alerts & Incidents", 7, 72, "Triage, lifecycle, SLA, timeline"],
    ["IOC · Response · Evidence", 6, 50, "Indicators, actions, chain of custody"],
    ["Notification & Audit", 2, 20, "Outbox delivery, tamper-evident history"],
], widths=[2.2, 0.8, 0.9, 3.3])

heading("3. Hub Tables — Where the Graph Concentrates")
para("Users is the dominant hub: 19 tables reference it and it references one more, for a "
     "total degree of 20 — nearly a third of all relationships touch Users. This is correct "
     "for a SIEM (every assignment, closure, custody transfer and audit entry needs an actor), "
     "but it also means Users must never be hard-deleted; the schema answers this with "
     "soft delete (DeletedAtUtc), NO ACTION delete rules on actor references, and no stored "
     "passwords. Assets and Incidents follow at degree 12 each: Assets is referenced by 9 "
     "tables (events, alerts, sightings, suppressions, groups, vulnerabilities), confirming "
     "it as the protected-object hub; Incidents references 5 and is referenced by 7, sitting "
     "at the centre of response. Alerts has the highest out-degree (6) — it joins rule, "
     "asset, department, severity, assignee and closer — which is why its fingerprint "
     "deduplication and filtered queue index matter. SeverityLevels (referenced by 6) and "
     "Departments (5) are small lookup hubs; both are natural candidates for the row-level "
     "security and reporting dimensions they already serve.")
table(["Table", "Referenced by", "References", "Total", "Interpretation"], [
    ["Users", 19, 1, 20, "Actor/accountability hub"],
    ["Assets", 9, 3, 12, "Protected-object hub"],
    ["Incidents", 7, 5, 12, "Response centre"],
    ["Alerts", 2, 6, 8, "Join point of detection context"],
    ["SeverityLevels", 6, 0, 6, "Shared lookup dimension"],
    ["Departments", 5, 0, 5, "Access-scope dimension"],
    ["DetectionRules", 3, 2, 5, "Versioned detection logic"],
    ["SecurityEvents", 0, 4, 4, "High-volume leaf (by design, D-07)"],
], widths=[1.6, 1.1, 1.0, 0.7, 2.8])

heading("4. Dependency Layers and Data Flow")
para("Topologically, the schema resolves into six layers with no cycles and no "
     "self-referencing tables, so creation order, seeding order and archival order are all "
     "unambiguous. Layer 0 holds 11 independent roots (SeverityLevels, Departments, Roles, "
     "MitreTechniques, Iocs and policy tables). Layer 3 is the widest (14 tables) — the "
     "working detail of the system. The deepest tables are SecurityEvents, AlertEvents and "
     "IncidentAlerts at Layer 5: an event can only exist after its log source, batch, asset "
     "and severity exist, and an alert-event link only after both sides exist. This mirrors "
     "the operational flow exactly: reference data and identity first, then assets and rules, "
     "then events, alerts, incidents, and finally response and evidence. Three tables have no "
     "FKs in either direction — SchemaMigrations, RetentionPolicies and NotificationOutbox — "
     "and all three are intentionally standalone infrastructure (migration bookkeeping, "
     "policy data, and a transactional outbox that must not block business transactions).")

heading("5. Cardinality, Junctions and Keys")
bullets([
    "All 65 FKs are one-to-many; every many-to-many relationship is resolved through a junction table with a composite primary key: RolePermissions, UserRoles, UserDepartmentAccess, AssetGroupMembers, AssetVulnerabilities, RuleTechniques, AlertEvents, IncidentAlerts, IncidentAssets and IncidentIocs.",
    "33 of 40 primary keys are bigint IDENTITY (narrow, clustered, insert-friendly); the exceptions are natural keys where they are genuinely stable — SeverityId (tinyint), PriorityCode and DataClass (varchar), TechniqueId, and the migration Version.",
    "8 tables carry a uniqueidentifier PublicId for external exposure, so internal bigint keys never leak into APIs or URLs; 10 tables carry rowversion for optimistic concurrency.",
    "Composite PKs on SecurityEvents (EventId, EventTimeUtc) and AuditLog include the partition key, which is what makes monthly partition SWITCH archival possible.",
    "DetectionRuleVersions uses (RuleId, RuleVersion) as its key, and Alerts references that pair — an alert permanently records the exact rule version that fired it.",
])

heading("6. Integrity and Security Reading of the Diagram")
bullets([
    "71% NOT NULL plus 83 CHECK constraints means invalid states (bad status, negative risk score, malformed CVE or MITRE id, non-JSON payload) are refused by the database itself — 13 such refusals were proven in live tests.",
    "Actor attribution is structural: 19 FKs into Users, with NO ACTION deletes, so history can never lose its actor. Soft delete exists only where business history must survive (Users, Assets, DetectionRules).",
    "Row-level security sits on the three tables a department must not see across (Incidents, Alerts, Assets), matching the Departments hub position in the graph.",
    "Evidence and AuditLog are append-only by permission (DENY update/delete) and AuditLog is hash-chained; in graph terms they are leaves — nothing depends on them, so they can be archived and verified independently.",
    "The two dashed relationships in the ERD (AlertEvents → SecurityEvents, IocSightings → SecurityEvents) are trigger-validated instead of FK-enforced, deliberately, because an inbound FK would block partition SWITCH (decision D-07).",
])

heading("7. Strengths")
bullets([
    "Clear module boundaries with a shared identity/asset/severity spine — new features attach to hubs instead of creating parallel structures.",
    "Acyclic, six-layer dependency graph: deterministic build, seed, test and archive order.",
    "Normalised to BCNF with junction tables for every M:N; no repeating groups, no multi-valued columns (JSON is used only for genuinely variable payloads, with typed core columns beside it).",
    "Scale is designed in, not bolted on: partitioning, columnstore, filtered/covering indexes and PAGE compression sit exactly on the high-volume leaf tables.",
    "Security is structural — RBAC, RLS, masking, least-privilege roles and hash-chained audit are properties of the schema, not of application code.",
])

heading("8. Watchpoints and Risks")
bullets([
    "Users coupling (degree 20): any future identity change (external IdP migration, user merge) touches a third of the graph. Mitigation already present: ExternalIdpSubject claim column, soft delete, no passwords stored.",
    "Alerts out-degree (6) makes alert creation the most join-heavy write; the usp_CreateAlert procedure centralises it, and the filtered open-queue index keeps triage reads cheap.",
    "22 leaf tables are never referenced — normal for detail/history tables, but retention must be enforced per leaf (RetentionPolicies plus partition archival covers the two big ones).",
    "Trigger-validated references (D-07) trade declarative FK safety for partition manageability; the validation triggers and their tests must never be dropped casually.",
    "Incidents (26 columns) and Alerts (22) are the widest operational tables; future fields should prefer child tables (as Timeline/Comments already do) over widening them further.",
])

heading("9. Conclusion")
para("Read as a graph, the ERD is a disciplined SOC data model: stable reference and identity "
     "roots, asset and detection context in the middle, high-volume events as partitioned "
     "leaves, and alerts/incidents as the attributed, SLA-bound centre of response — with "
     "evidence and audit as append-only leaves that nothing can rewrite. The structure "
     "supports the claimed advanced features without forcing them, and its few deliberate "
     "exceptions (standalone outbox/policy tables, trigger-validated event references) are "
     "documented decisions rather than oversights. The full-size diagram is supplied as "
     "SIEM-ERD-Diagram.pdf / .png / .svg.")

out = BASE / "SIEM-ERD-Analysis-Report.docx"
doc.save(out)
print("saved", out)
