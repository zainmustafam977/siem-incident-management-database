#!/usr/bin/env python3
"""Build the project proposal DOCX, faithful to the finalized SQL Server schema."""
import pathlib

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.shared import Pt, Inches, RGBColor

BASE = pathlib.Path(__file__).resolve().parent
NAVY = RGBColor(0x0F, 0x2B, 0x46)
TEAL = RGBColor(0x0E, 0x7A, 0x7B)

# ---------------------------------------------------------------- diagram
def architecture_diagram(path):
    fig, ax = plt.subplots(figsize=(10, 4.6))
    ax.set_xlim(0, 10); ax.set_ylim(0, 4.6); ax.axis("off")
    boxes = [
        (0.2, 2.9, 1.9, 1.2, "Log Sources\nFirewall · EDR\nAD · Email · Web", "#e8f1f8"),
        (2.5, 2.9, 1.9, 1.2, "Ingestion\nusp_IngestEvent\nidempotent · batches", "#e6f4f4"),
        (4.8, 2.9, 1.9, 1.2, "Security Events\npartitioned ·\ncolumnstore · JSON", "#e8f1f8"),
        (7.1, 2.9, 1.2, 1.2, "Detection\nRules\nMITRE", "#fff3e0"),
        (8.6, 2.9, 1.25, 1.2, "Alerts\ntriage ·\ndedupe", "#fdecea"),
        (8.6, 0.7, 1.25, 1.2, "Incidents\nSLA · state\nmachine", "#fdecea"),
        (6.6, 0.7, 1.7, 1.2, "Response · IOCs\nEvidence · Custody", "#e6f4f4"),
        (4.3, 0.7, 1.9, 1.2, "Audit Trail\nhash-chained\nappend-only", "#efe8f8"),
        (2.0, 0.7, 1.9, 1.2, "SOC Views\nqueue · SLA · MTTR\nasset risk", "#e8f1f8"),
        (0.2, 0.7, 1.45, 1.2, "Outbox\nnotifications", "#fff3e0"),
    ]
    for x, y, w, h, label, color in boxes:
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04",
                                    facecolor=color, edgecolor="#0f2b46", linewidth=1.1))
        ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=8.2)
    def arrow(x1, y1, x2, y2):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="->",
                                     mutation_scale=13, color="#0f2b46", linewidth=1.2))
    arrow(2.1, 3.5, 2.5, 3.5); arrow(4.4, 3.5, 4.8, 3.5)
    arrow(6.7, 3.5, 7.1, 3.5); arrow(8.3, 3.5, 8.6, 3.5)
    arrow(9.2, 2.9, 9.2, 1.9); arrow(8.6, 1.3, 8.3, 1.3)
    arrow(6.6, 1.3, 6.2, 1.3); arrow(4.3, 1.3, 3.9, 1.3)
    arrow(2.0, 1.3, 1.65, 1.3)
    ax.text(5, 4.42, "SIEM & Incident Management Database — Data Flow",
            ha="center", fontsize=12, fontweight="bold", color="#0f2b46")
    fig.tight_layout()
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)

# ---------------------------------------------------------------- helpers
doc = Document()
for section in doc.sections:
    section.top_margin = Inches(0.85); section.bottom_margin = Inches(0.85)
    section.left_margin = Inches(0.95); section.right_margin = Inches(0.95)
style = doc.styles["Normal"]
style.font.name = "Calibri"; style.font.size = Pt(11)
style.paragraph_format.space_after = Pt(6); style.paragraph_format.line_spacing = 1.12
for i, (size, color) in enumerate([(16, NAVY), (13.5, NAVY), (12, TEAL)], start=1):
    h = doc.styles[f"Heading {i}"]
    h.font.name = "Calibri"; h.font.size = Pt(size); h.font.color.rgb = color
    h.paragraph_format.space_before = Pt(14 if i == 1 else 10)
    h.paragraph_format.space_after = Pt(5)

def para(text, bold_prefix=None, italic=False, align=None, size=None):
    p = doc.add_paragraph()
    if align: p.alignment = align
    if bold_prefix:
        r = p.add_run(bold_prefix); r.bold = True
    r = p.add_run(text); r.italic = italic
    if size: 
        for run in p.runs: run.font.size = Pt(size)
    return p

def bullets(items):
    for item in items:
        doc.add_paragraph(item, style="List Bullet")

def numbered(items):
    for item in items:
        doc.add_paragraph(item, style="List Number")

def table(headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = h
        for run in cell.paragraphs[0].runs:
            run.bold = True; run.font.size = Pt(10)
    for row in rows:
        cells = t.add_row().cells
        for i, value in enumerate(row):
            cells[i].text = str(value)
            for run in cells[i].paragraphs[0].runs:
                run.font.size = Pt(10)
    doc.add_paragraph()
    return t

# ---------------------------------------------------------------- cover
for _ in range(3): doc.add_paragraph()
p = para("PROJECT PROPOSAL", align=WD_ALIGN_PARAGRAPH.CENTER, size=14)
p.runs[0].bold = True; p.runs[0].font.color.rgb = TEAL
p = para("Cybersecurity SIEM & Incident\nManagement Database", align=WD_ALIGN_PARAGRAPH.CENTER, size=27)
p.runs[0].bold = True; p.runs[0].font.color.rgb = NAVY
para("A Professional-Grade Microsoft SQL Server Database for Security Event "
     "Management, Alert Triage and Incident Response",
     align=WD_ALIGN_PARAGRAPH.CENTER, italic=True, size=12.5)
for _ in range(2): doc.add_paragraph()
table(["Field", "Detail"], [
    ["Group Member 1", "Muhammad Zain — F2023266257"],
    ["Group Member 2", "Ghulam Abbas — F2023266690"],
    ["Programme", "Bachelor of Computer Science (7th Semester)"],
    ["Department / University", "University of Management and Technology, Lahore"],
    ["Supervisor", "Sir Shahzaib Mushtaq Shah"],
    ["Platform", "Microsoft SQL Server (T-SQL), 2019+ / recommended 2022+"],
    ["Date", "30 December 2026"],
])
para("",
     italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, size=9.5)
doc.add_page_break()

# ---------------------------------------------------------------- abstract
doc.add_heading("Abstract", level=1)
para("Modern organisations generate security logs from firewalls, endpoints, "
     "identity systems, email gateways and applications, yet these logs are "
     "often scattered, inconsistently structured and difficult to correlate "
     "when an incident occurs. This project proposes and implements a "
     "professional-grade Security Information and Event Management (SIEM) and "
     "Incident Management Database on Microsoft SQL Server. The database "
     "centralises asset inventory, log-source health, idempotent event "
     "ingestion, versioned detection rules mapped to MITRE ATT&CK, alert "
     "triage with deduplication, incident lifecycle management with SLA "
     "tracking, indicators of compromise (IOCs), response actions, digital "
     "evidence with chain of custody, and a tamper-evident audit trail. "
     "The finalized schema comprises 40 tables (41 including temporal "
     "history), 25 triggers, 7 stored procedures, 5 views, 77 indexes, "
     "65 foreign keys and 83 check constraints. It applies advanced database "
     "concepts including normalisation to third normal form, table "
     "partitioning, columnstore analytics, system-versioned temporal tables, "
     "row-level security, optimistic concurrency, state-machine enforcement, "
     "hash-chained append-only auditing and transactional notifications. "
     "The complete package was live-executed and verified on Microsoft SQL "
     "Server 2025, where the full test suite passed (ALL TESTS PASSED), "
     "including 13 negative cases that the database itself refused.")
para("Keywords: ", bold_prefix="")
doc.paragraphs[-1].runs[0].bold = True
doc.paragraphs[-1].add_run("SIEM, incident management, SQL Server, database design, "
                            "row-level security, temporal tables, partitioning, MITRE ATT&CK, audit trail.")

doc.add_heading("Contents", level=1)
numbered([
    "Introduction", "Problem Statement", "Project Objectives", "Scope of the Project",
    "Background and Related Standards", "Proposed System Architecture",
    "Database Design", "Advanced Database Concepts Applied",
    "Security Design", "Implementation Plan and Tools",
    "Testing and Verification", "Expected Outcomes",
    "Limitations and Risks", "Future Work", "Conclusion", "References",
    "Appendix A — Deliverables and Run Order",
    "Appendix B — Principal Relationships",
    "Appendix C — Detailed ERD Diagram",
])

# ---------------------------------------------------------------- body
doc.add_heading("1. Introduction", level=1)
para("A Security Operations Centre (SOC) depends on timely, trustworthy data. "
     "Analysts must know which assets exist, which log sources are healthy, "
     "which events occurred, which detection rule fired, who is handling an "
     "alert, whether an incident is meeting its service-level agreement (SLA), "
     "what evidence was collected, and whether the historical record can be "
     "trusted. When this information lives in spreadsheets, disconnected "
     "tools or unstructured log files, investigation slows down and "
     "accountability weakens.")
para("This project designs the database layer of a SIEM and incident "
     "management system as a first-class engineering artefact rather than a "
     "passive storage container. Integrity rules, lifecycle state machines, "
     "security scoping and auditability are enforced inside Microsoft SQL "
     "Server itself, so every client application inherits the same "
     "guarantees. The design follows the incident-response lifecycle of "
     "NIST SP 800-61 Rev. 3, the log-management discipline of NIST SP 800-92, "
     "the logging guidance of OWASP, and the adversary-technique taxonomy of "
     "MITRE ATT&CK.")

doc.add_heading("2. Problem Statement", level=1)
para("Organisations without a governed SIEM database face the following problems:")
bullets([
    "Security events from different sources have no common structure, making correlation slow and error-prone.",
    "Collector retries create duplicate events, while missing health data hides silent log-source failures.",
    "Alerts repeat without deduplication, flooding analysts and masking genuinely new activity.",
    "Incidents are tracked without enforced lifecycle transitions, SLA deadlines or a reliable timeline.",
    "Assets, vulnerabilities and IP assignments have no trustworthy history, so 'what was true at the time of the incident?' cannot be answered.",
    "Evidence lacks chain-of-custody records, weakening legal and disciplinary use.",
    "Audit records can be altered silently, so the history of who did what cannot be proven.",
    "Analysts may see incidents outside their department or assignment because access control is left to application code.",
])
para("The project addresses these problems through a single, normalised, "
     "constraint-enforced SQL Server schema in which the database engine "
     "itself refuses invalid states.")

doc.add_heading("3. Project Objectives", level=1)
numbered([
    "Design a normalised (1NF–3NF/BCNF) relational schema covering assets, log sources, events, detection rules, alerts, incidents, IOCs, response actions, evidence and audit.",
    "Implement idempotent event ingestion so duplicate deliveries never create duplicate events.",
    "Implement alert deduplication by fingerprint and transactional escalation of alerts into incidents.",
    "Enforce the incident lifecycle (open → investigating → contained → eradicated → recovered → closed, with reopening) and automatic SLA deadlines inside the database.",
    "Map detection rules to MITRE ATT&CK techniques with full rule versioning, so historical alerts remain explainable.",
    "Provide row-level security so analysts see only assigned or department-scoped incidents, alerts and assets.",
    "Provide a tamper-evident, hash-chained, append-only audit trail with a verification procedure.",
    "Apply advanced SQL Server features — partitioning, columnstore, temporal tables, filtered and covering indexes, rowversion concurrency, JSON extraction and dynamic data masking — where each demonstrably serves the workload.",
    "Verify the implementation by live execution on a real SQL Server engine with positive and negative test cases.",
])

doc.add_heading("4. Scope of the Project", level=1)
doc.add_heading("4.1 In Scope", level=2)
bullets([
    "Complete SQL Server database: schema, seed/demo data, stored procedures, triggers, views, security policies and roles.",
    "SOC query set for alert queue, open incidents and SLA breaches, asset risk, analyst workload, MTTR, temporal history, JSON extraction and partition health.",
    "Automated test suite runnable in SQL Server Management Studio (SSMS).",
    "Design documentation: research-to-implementation mapping, in-depth schema analysis and verification report.",
])
doc.add_heading("4.2 Out of Scope", level=2)
bullets([
    "Log collectors/agents for specific products and a graphical web front-end (the schema is designed to serve them).",
    "SOAR playbook execution, UEBA behaviour baselines and threat-intelligence feed management (identified as future work).",
    "Multi-tenancy, which would require a tenant key and a redesigned row-level-security model.",
    "Storage of passwords: authentication is delegated to an identity provider; the database stores authorisation and the IdP subject claim only.",
])

doc.add_heading("5. Background and Related Standards", level=1)
table(["Source", "Contribution to this project"], [
    ["NIST SP 800-61 Rev. 3 (2025)",
     "Incident-response lifecycle and preparation/detection/response discipline; the incident status model and closure requirements follow it."],
    ["NIST SP 800-92 (log management)",
     "Generate → transmit → store → access → dispose lifecycle; reflected in log-source health, ingestion batches, partitioned storage and retention policies."],
    ["OWASP Logging Cheat Sheet",
     "Every event records when, where, who and what; secrets must never be ingested. Reflected in SecurityEvents columns and schema rules."],
    ["MITRE ATT&CK",
     "Detection rules map to tactics/techniques (MitreTechniques, RuleTechniques) so coverage can be reported by technique."],
    ["Microsoft SQL Server documentation",
     "Temporal tables, partitioning, columnstore, row-level security, ledger tables, Query Store and index design guidance."],
])

doc.add_heading("6. Proposed System Architecture", level=1)
para("Data flows from log sources through idempotent ingestion into a "
     "partitioned event store. Versioned detection rules raise deduplicated "
     "alerts; analysts escalate alerts into SLA-tracked incidents; response "
     "actions, IOCs and evidence attach to the incident; every significant "
     "change is written to the hash-chained audit trail and, where relevant, "
     "to a transactional notification outbox. SOC views present the working "
     "queues and metrics.")
diagram = BASE / "architecture.png"
architecture_diagram(diagram)
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run().add_picture(str(diagram), width=Inches(6.4))
para("Figure 1 — Data flow of the proposed SIEM and incident management database.",
     italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, size=9.5)

doc.add_heading("7. Database Design", level=1)
para("The finalized schema (schema name: siem, plus rls for security "
     "predicates) contains 40 tables. They are grouped into eight modules "
     "below; every table has a primary key, every foreign-key column leads "
     "an index, and all 285 constraints are explicitly named.")
table(["Module", "Tables", "Purpose"], [
    ["Reference & policy",
     "SchemaMigrations, SeverityLevels, SlaPolicies, RetentionPolicies",
     "Migration bookkeeping; severity scale; SLA targets per priority; data-retention rules as data."],
    ["Identity & access (RBAC)",
     "Departments, Permissions, Roles, RolePermissions, Users, UserRoles, UserDepartmentAccess",
     "Many-to-many roles/permissions; department scoping that drives row-level security. No passwords stored."],
    ["Assets & exposure",
     "Assets (+ temporal AssetsHistory), AssetIpHistory, AssetGroups, AssetGroupMembers, Vulnerabilities, AssetVulnerabilities",
     "Asset inventory with automatic history, SCD Type-2 IP assignments, grouping and CVE exposure."],
    ["Ingestion & events",
     "LogSources, IngestionBatches, SecurityEvents",
     "Source health, batch lineage and the monthly-partitioned, columnstore-indexed event store with typed core columns plus JSON extras."],
    ["Detection",
     "MitreTechniques, DetectionRules, DetectionRuleVersions, RuleTechniques, AlertSuppressions",
     "Versioned rules mapped to ATT&CK; time-boxed suppressions with expiry."],
    ["Alerts & incidents",
     "Alerts, AlertEvents, Incidents, IncidentAlerts, IncidentAssets, IncidentTimeline, IncidentComments",
     "Deduplicated alert queue; SLA-tracked incidents with enforced lifecycle, timeline and discussion."],
    ["Threat intel, response & evidence",
     "Iocs, IncidentIocs, IocSightings, ResponseActions, Evidence, EvidenceCustody",
     "Normalised IOCs and sightings; response actions with rollback plans; evidence with hash, legal hold and chain of custody."],
    ["Notification & audit",
     "NotificationOutbox, AuditLog",
     "Transactional outbox for reliable notifications; partitioned, hash-chained, append-only audit trail."],
])
doc.add_heading("7.1 Key Design Decisions", level=2)
bullets([
    "Narrow bigint IDENTITY clustered keys; GUIDs are non-clustered public identifiers only, avoiding clustered-index fragmentation while never exposing sequential IDs externally.",
    "Severity and SLA are lookup tables (configurable data); lifecycles are CHECK-constrained codes with trigger-enforced transitions (closed state machines are logic, not data).",
    "All timestamps are UTC datetime2(3); display-time conversion belongs to the user interface.",
    "JSON holds only source-specific extras. Core correlation facts are typed columns; the one queried JSON path ($.action) is extracted to a persisted, indexed computed column.",
    "No foreign key points into the partitioned SecurityEvents table, because an inbound FK makes partition SWITCH archival impossible in SQL Server; validation triggers enforce those references instead (documented decision D-07).",
    "Stored procedures form the transactional API: usp_IngestEvent, usp_CreateAlert, usp_CreateIncidentFromAlerts, usp_TransitionIncident, usp_AssignIncident, usp_WriteAudit and usp_VerifyAuditChain.",
    "Five schemabinding views serve the SOC: v_OpenAlertQueue, v_OpenIncidents, v_AssetRisk, v_AnalystWorkload and v_IncidentMttr.",
])

doc.add_heading("8. Advanced Database Concepts Applied", level=1)
table(["Concept / feature", "Where it is applied"], [
    ["Normalisation (1NF–3NF/BCNF)",
     "No repeating groups; junction tables for every many-to-many relationship; each fact stored once. Derived values are persisted computed columns (RiskBand, NormalizedAction)."],
    ["Entity, referential & domain integrity",
     "65 named foreign keys with deliberate CASCADE / SET NULL / NO ACTION behaviour; 83 CHECK constraints; candidate keys enforced (email, live hostname, live fingerprint, IOC type+value, CVE ID)."],
    ["ACID transactions",
     "Incident creation from alerts and event ingestion are atomic (XACT_ABORT + TRY/CATCH); notifications commit with the change that caused them (transactional outbox)."],
    ["Indexing strategy",
     "77 indexes: filtered indexes for live queues and live-only uniqueness, covering INCLUDE indexes, partition-aligned indexes, every FK column indexed."],
    ["Table partitioning",
     "SecurityEvents and AuditLog partitioned monthly (RANGE RIGHT); retention becomes partition SWITCH archival instead of mass DELETE."],
    ["Columnstore & compression",
     "Nonclustered columnstore for event analytics; PAGE compression on the large append-mostly tables."],
    ["Temporal tables & SCD Type-2",
     "System-versioned Assets with 2-year history retention; AssetIpHistory with overlap-guard trigger."],
    ["Row-level security",
     "Three security policies (incidents, alerts, assets) with FILTER and BLOCK predicates driven by SESSION_CONTEXT."],
    ["Optimistic concurrency",
     "rowversion on mutable tables; transition/assignment procedures verify the rowversion so concurrent edits fail loudly instead of overwriting."],
    ["State machines in triggers",
     "Illegal incident/alert transitions are refused by the engine; SLA deadlines and lifecycle timestamps are derived automatically."],
    ["Tamper-evident audit",
     "SHA2-256 hash-chained append-only AuditLog; full-value chunked hashing; usp_VerifyAuditChain; DENY UPDATE/DELETE for application roles. Optional SQL Server 2022+ ledger table documented."],
    ["Idempotency & deduplication",
     "Unique ingestion key (log source + external ID + event time); live alert fingerprint uniqueness with occurrence counting."],
    ["Least privilege & masking",
     "Roles siem_app, siem_ingestor, siem_readonly, siem_auditor; dynamic data masking on the IdP subject claim."],
    ["Operational features",
     "Query Store and Read Committed Snapshot guidance; partition-maintenance procedure; retention policies; migration bookkeeping."],
])

doc.add_heading("9. Security Design", level=1)
bullets([
    "The application must connect as a non-owner user in siem_app; sysadmin/db_owner bypass row-level security, so ownership is never given to the application.",
    "SESSION_CONTEXT carries the authenticated user ID and admin flag per session; RLS predicates scope incidents, alerts and assets by assignment or department access.",
    "Direct INSERT/UPDATE/DELETE on AuditLog is denied; the only write path is the audit procedure, and append-only triggers refuse mutation even if permissions change.",
    "Evidence and timeline are immutable by trigger and by DENY; evidence carries a SHA-256 hash and legal-hold flag.",
    "Secrets (passwords, tokens, session IDs) must never be ingested as events, following OWASP guidance; enforcement sits in the collector/parser contract.",
    "Dynamic data masking reduces casual exposure of the IdP subject; it is documented as exposure reduction, not a security boundary.",
])

doc.add_heading("10. Implementation Plan and Tools", level=1)
table(["Item", "Detail"], [
    ["Database platform", "Microsoft SQL Server 2019+ (2022+ recommended); verified live on SQL Server 2025 Developer Edition."],
    ["Development tools", "SQL Server Management Studio (SSMS); T-SQL scripts under version control."],
    ["Deliverable scripts",
     "00-create-database.sql (optional), 01-schema.sql, 02-seed.sql, 03-queries.sql, 04-tests.sql, 05-advanced-optional.sql (ledger, full-text, CDC, partition maintenance, backup checklist)."],
    ["Demo data", "Fictional seed data only, using documentation IP ranges: a P1 malware incident and a P2 SSH brute-force incident."],
    ["Methodology",
     "Research basic principles → implement; research advanced principles/features → implement; in-depth schema analysis; depth testing with defect fixing and re-verification."],
])
para("Indicative schedule: requirements and research (week 1), schema design "
     "and implementation (weeks 2–3), procedures/triggers/security (week 4), "
     "testing and verification (week 5), documentation and presentation "
     "(week 6). The database core described in this proposal is already "
     "implemented and live-verified, so the remaining effort is presentation, "
     "possible front-end integration and final reporting.")

doc.add_heading("11. Testing and Verification", level=1)
para("Verification was performed at two levels. First, a static depth-audit "
     "script checks the delivered T-SQL itself: inventory counts, primary "
     "keys on all tables, leading-index coverage for all 65 foreign-key "
     "columns, presence of all 40 claimed advanced concepts, and hygiene "
     "rules (no SELECT *, no password columns, all constraints named). "
     "Second, the complete package was executed end to end on a real "
     "Microsoft SQL Server 2025 engine: database creation, schema, seed, "
     "test suite, SOC queries and the optional advanced file, every step "
     "with exit code 0.")
table(["Verification result", "Evidence"], [
    ["Test suite", "ALL TESTS PASSED — 23 checks, including 13 negative cases refused by the database itself."],
    ["Row-level security", "Analyst test user saw 1 of 2 incidents (assigned/department scope only)."],
    ["Audit chain", "33 audit entries verified, 0 broken."],
    ["Catalog check",
     "41 tables incl. temporal history, 25 triggers, 65 FKs, 83 CHECK constraints, 3 enabled RLS policies, 7 monthly partitions, 1 columnstore index, 1 temporal table, 1 masked column."],
    ["Defects found & fixed",
     "17 defects found by depth/live testing and fixed, then re-verified (FK index gaps, index key-length limits, multiple cascade paths, trigger recursion, stale-variable ingestion bug, and others)."],
])

doc.add_heading("12. Expected Outcomes", level=1)
bullets([
    "A deployable, professional-grade SIEM and incident management database for SQL Server, runnable from SSMS in a documented order.",
    "Faster, more reliable investigations through correlated events, deduplicated alerts and SLA-visible incident queues.",
    "Provable accountability through hash-chained auditing, evidence custody and enforced lifecycles.",
    "A demonstrable application of advanced database concepts, each traceable to a concrete schema object and a passing test.",
    "A foundation on which a SOC web application, collectors and reporting can be built without redesigning the data layer.",
])

doc.add_heading("13. Limitations and Risks", level=1)
bullets([
    "Event-table index count trades ingestion write amplification for query speed; at production events-per-second this must be profiled with Query Store and unused indexes dropped on evidence.",
    "Partition maintenance (adding future boundaries, SWITCH archival) must be scheduled; without it, archival granularity degrades.",
    "Row-level security depends on the application connecting as a non-owner and setting SESSION_CONTEXT per session, including correct behaviour under connection pooling.",
    "Audit capture triggers hash-chain each affected row; bulk updates to audited tables are intentionally slower.",
    "IP address format validation belongs to ingestion (SQL Server has no inet type); the schema sizes and indexes both IPv4 and IPv6 text forms.",
    "The live proof ran on SQL Server 2025; the core schema targets 2019+ and uses no 2025-only syntax, but deployment should still run the supplied test suite on the target instance.",
])

doc.add_heading("14. Future Work", level=1)
bullets([
    "SOC web application (alert queue, incident workspace, asset risk dashboard) over the stored-procedure API.",
    "Product-specific log collectors and parsers feeding usp_IngestEvent.",
    "SOAR playbook execution records and automated response tracking.",
    "Threat-intelligence feed management and IOC enrichment; UEBA baselines.",
    "Scheduled partition archival with generated archive-table DDL; external audit-digest export if ledger tables are adopted.",
    "Load testing at production event rates and index tuning from Query Store evidence.",
])

doc.add_heading("15. Conclusion", level=1)
para("This proposal presents a SIEM and incident management database that "
     "treats data integrity, security scoping and auditability as engine-"
     "enforced properties rather than application conventions. The finalized "
     "schema satisfies the stated objectives module by module, applies "
     "advanced database concepts where each one serves a measurable purpose, "
     "and has been proven by live execution on Microsoft SQL Server with a "
     "passing test suite. It is ready to deploy, to demonstrate, and to build "
     "upon.")

doc.add_heading("References", level=1)
numbered([
    "National Institute of Standards and Technology, SP 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management, 2025.",
    "National Institute of Standards and Technology, SP 800-92: Guide to Computer Security Log Management.",
    "OWASP Foundation, Logging Cheat Sheet, OWASP Cheat Sheet Series.",
    "MITRE Corporation, MITRE ATT&CK Framework.",
    "Microsoft, SQL Server Documentation: CREATE TABLE, Temporal Tables, Partitioned Tables and Indexes, Row-Level Security, Ledger Tables, Query Store.",
    "Elmasri, R. and Navathe, S. B., Fundamentals of Database Systems (normalisation, integrity constraints, transaction concepts).",
])

doc.add_heading("Appendix A — Deliverables and Run Order", level=1)
table(["Step", "File", "Purpose"], [
    ["0 (optional)", "00-create-database.sql", "Create SIEM_DB with FULL recovery, Read Committed Snapshot and Query Store. Skip if the database already exists."],
    ["1", "01-schema.sql", "Professional schema: tables, indexes, partitioning, temporal, triggers, procedures, views, RLS, roles."],
    ["2", "02-seed.sql", "Fictional demo data through the real procedures (P1 malware + P2 brute-force incidents)."],
    ["3", "04-tests.sql", "Test suite; expected final line: ALL TESTS PASSED."],
    ["4", "03-queries.sql", "Fourteen SOC queries including temporal, JSON and partition-map queries."],
    ["5 (optional)", "05-advanced-optional.sql", "Ledger, full-text, CDC/change tracking, partition maintenance, encryption/backup checklist."],
])

doc.add_heading("Appendix B — Principal Relationships", level=1)
bullets([
    "Departments 1—N Users; Users M—N Roles M—N Permissions; Users M—N Departments (access scope).",
    "Assets 1—N AssetIpHistory; Assets M—N AssetGroups; Assets M—N Vulnerabilities.",
    "LogSources 1—N IngestionBatches and SecurityEvents; Assets 1—N SecurityEvents.",
    "DetectionRules 1—N DetectionRuleVersions; DetectionRules M—N MitreTechniques.",
    "Alerts M—N SecurityEvents (AlertEvents, trigger-validated); Alerts N—1 DetectionRuleVersions.",
    "Incidents M—N Alerts (one live incident per alert), M—N Assets, M—N Iocs; Incidents 1—N Timeline, Comments, ResponseActions, Evidence.",
    "Iocs 1—N IocSightings; Evidence 1—N EvidenceCustody.",
    "Every audited change 1—N AuditLog (hash-chained); incident milestones 1—N NotificationOutbox.",
])

doc.add_heading("Appendix C — Detailed ERD Diagram", level=1)
para("The detailed entity-relationship diagram below is generated directly "
     "from the finalized 01-schema.sql: all 40 tables, 312 columns, primary "
     "keys, foreign keys, unique keys and NOT NULL markers, grouped into the "
     "eight modules of Section 7. A full-size print-ready version is supplied "
     "separately as SIEM-ERD-Diagram.pdf (PNG and SVG also available).")
erd = BASE.parent / "erd" / "SIEM-ERD-Diagram.png"
p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.add_run().add_picture(str(erd), width=Inches(6.4))
para("Figure 2 — Detailed ERD of the finalized schema (see separate PDF for full resolution).",
     italic=True, align=WD_ALIGN_PARAGRAPH.CENTER, size=9.5)

out = BASE / "SIEM-Incident-Management-Database-Proposal.docx"
doc.save(out)
print("saved", out)
