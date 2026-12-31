#!/usr/bin/env python3
"""Concise 2-page proposal, same finalized schema facts as the full proposal."""
import pathlib
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

BASE = pathlib.Path(__file__).resolve().parent
NAVY = RGBColor(0x0F, 0x2B, 0x46)
TEAL = RGBColor(0x0E, 0x7A, 0x7B)
GREY = RGBColor(0x5A, 0x71, 0x86)

doc = Document()
for section in doc.sections:
    section.top_margin = Inches(0.55); section.bottom_margin = Inches(0.5)
    section.left_margin = Inches(0.65); section.right_margin = Inches(0.65)
style = doc.styles["Normal"]
style.font.name = "Calibri"; style.font.size = Pt(10.5)
style.paragraph_format.space_after = Pt(4)
style.paragraph_format.line_spacing = 1.04

def para(text, size=10.5, bold=False, italic=False, align=None, color=None, after=4):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(after)
    if align: p.alignment = align
    r = p.add_run(text); r.font.size = Pt(size); r.bold = bold; r.italic = italic
    if color: r.font.color.rgb = color
    return p

def heading(text):
    p = doc.add_paragraph(); p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(3)
    r = p.add_run(text); r.font.size = Pt(12); r.bold = True; r.font.color.rgb = NAVY
    return p

def shade(cell, hexcolor):
    el = OxmlElement("w:shd"); el.set(qn("w:fill"), hexcolor)
    cell._tc.get_or_add_tcPr().append(el)

def table(headers, rows, widths=None, font=9.5):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]; c.text = ""
        r = c.paragraphs[0].add_run(h); r.bold = True; r.font.size = Pt(font)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF); shade(c, "0F2B46")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(v); r.font.size = Pt(font)
            cells[i].paragraphs[0].paragraph_format.space_after = Pt(1)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return t

# header
para("University of Management and Technology, Lahore", 11, bold=True,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=0)
para("Bachelor of Computer Science — 7th Semester", 10,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=6)
para("Project Proposal", 13, bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, color=TEAL, after=0)
para("Cybersecurity SIEM & Incident Management Database", 19, bold=True,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=NAVY, after=2)
para("A professional-grade Microsoft SQL Server database for security log collection, "
     "detection, alerting and incident response", 10.5, italic=True,
     align=WD_ALIGN_PARAGRAPH.CENTER, color=GREY, after=8)

table(["Field", "Detail"], [
    ["Group Member 1", "Muhammad Zain — F2023266257"],
    ["Group Member 2", "Ghulam Abbas — F2023266690"],
    ["Supervisor", "Sir Shahzaib Mushtaq Shah"],
    ["Platform", "Microsoft SQL Server 2019+ (2022+ recommended) · T-SQL"],
    ["Date", "30 December 2026"],
], widths=[1.9, 5.3], font=10)

heading("1. Problem Statement")
para("Organisations generate security logs from firewalls, servers, endpoints and applications, "
     "but without a structured database these logs cannot be correlated into alerts, incidents "
     "cannot be tracked against response deadlines, and evidence and audit history cannot be "
     "trusted. Spreadsheet- or file-based tracking provides no integrity, no access control, "
     "no concurrency safety and no tamper evidence. This project designs and implements the "
     "complete database layer of a Security Information and Event Management (SIEM) system that "
     "solves these problems at the data layer itself.")

heading("2. Objectives")
for item in [
    "Collect and normalise security events from many log sources with idempotent, duplicate-safe ingestion.",
    "Detect threats through versioned detection rules mapped to MITRE ATT&CK, producing deduplicated, risk-scored alerts.",
    "Manage the full incident lifecycle (detection to closure) with SLA deadlines, timeline, comments and linked assets/IOCs.",
    "Protect evidence with chain of custody and legal hold, and record every sensitive action in a tamper-evident audit log.",
    "Enforce security inside the database: role-based access, row-level security, data masking and least-privilege roles.",
    "Apply advanced database principles — normalisation to BCNF, partitioning, temporal tables, columnstore analytics and indexing — and prove them with live tests.",
]:
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_after = Pt(1)
    r = p.add_run(item); r.font.size = Pt(10.5)

heading("3. Scope and Design")
para("The finalized schema contains 40 tables (312 columns) in eight modules, 65 foreign keys, "
     "83 check constraints, 25 triggers, 7 stored procedures, 5 views and 77 indexes. "
     "Data flows: Log Collection → Security Event → Alert → Investigation → Incident → "
     "Response → Closure, following NIST SP 800-61 Rev. 3 incident handling, NIST SP 800-92 "
     "log management and OWASP logging guidance.")
table(["Module", "Tables", "Purpose"], [
    ["Reference & Policy", "4", "Severity levels, SLA and retention policies as data"],
    ["Identity & Access", "7", "Departments, users, RBAC roles/permissions, access scope"],
    ["Assets & Exposure", "6", "Temporal assets, IP history, groups, vulnerabilities"],
    ["Ingestion & Events", "3", "Log sources, ingestion batches, partitioned events"],
    ["Detection", "5", "MITRE techniques, versioned rules, suppressions"],
    ["Alerts & Incidents", "7", "Risk-scored alerts, lifecycle, timeline, comments"],
    ["IOC · Response · Evidence", "6", "Indicators, sightings, response actions, custody"],
    ["Notification & Audit", "2", "Transactional outbox, hash-chained audit log"],
], widths=[2.0, 0.8, 4.4], font=9.5)

heading("4. Advanced Database Features")
para("Monthly range partitioning of events and audit with partition-aligned, filtered and "
     "covering indexes, PAGE compression and a columnstore analytics index; system-versioned "
     "temporal Assets with history retention; SCD Type-2 IP history with an overlap guard; "
     "typed event columns plus validated JSON with an indexed computed extraction; persisted "
     "computed alert RiskBand; alert fingerprint deduplication; an incident state machine with "
     "derived SLA deadlines; row-level security (3 policies) using SESSION_CONTEXT; dynamic "
     "data masking; rowversion optimistic concurrency; SHA2-256 hash-chained append-only "
     "audit; and least-privilege database roles with DENY rules. Partitioned SecurityEvents "
     "deliberately has no inbound foreign keys (so partition SWITCH archival remains possible); "
     "validation triggers enforce those references instead.")

heading("5. Implementation and Verification")
para("Deliverables are six ordered T-SQL scripts (database creation, schema, seed data through "
     "the real procedures, 14 SOC queries, a test suite, and optional advanced features) plus "
     "design documentation and a detailed ERD generated directly from the schema. The complete "
     "package was executed live on Microsoft SQL Server 2025: every script exited successfully "
     "and the test suite reported ALL TESTS PASSED (23 checks), including 13 invalid operations "
     "the database itself refused, row-level-security visibility, temporal history, idempotent "
     "ingestion, alert deduplication, SLA derivation and audit-chain verification "
     "(33 entries, 0 broken). Depth testing found and fixed 17 defects before finalisation.")

heading("6. Expected Outcome")
para("A submission-ready, demonstrable database that behaves like the data layer of a real SOC "
     "platform: secure by design, performant at log scale, auditable end to end, and verified "
     "by executable tests rather than claims. Future work includes a web dashboard, streaming "
     "ingestion and automated response playbooks on top of this foundation.")

out = BASE / "SIEM-Proposal-Concise-2-Page.docx"
doc.save(out)
print("saved", out)
