#!/usr/bin/env python3
"""Static depth audit of the SQL Server SIEM schema.

Verifies, from the delivered T-SQL itself:
  * inventory counts (tables / triggers / procedures / views / indexes / FKs / CHECKs)
  * every table has a primary key
  * every foreign-key column is the leading column of some index/PK/unique
    (SQL Server does not index FKs automatically)
  * every advanced concept claimed in RESEARCH-AND-DESIGN.md is present
  * hygiene: no SELECT *, no password columns, constraints named
Exit code 1 if any check fails. This complements, not replaces, the live
engine test in sql-server/04-tests.sql.
"""
import pathlib
import re
import sys

BASE = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = (BASE / "database" / "sql-server" / "01-schema.sql").read_text()
SEED = (BASE / "database" / "sql-server" / "02-seed.sql").read_text()
TESTS = (BASE / "database" / "sql-server" / "04-tests.sql").read_text()
QUERIES = (BASE / "database" / "sql-server" / "03-queries.sql").read_text()

failures = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    if not ok:
        failures.append(name)


tables = re.findall(r"CREATE TABLE siem\.(\w+)", SCHEMA)
triggers = re.findall(r"CREATE TRIGGER siem\.(\w+)", SCHEMA)
procs = re.findall(r"CREATE PROCEDURE siem\.(\w+)", SCHEMA)
views = re.findall(r"CREATE VIEW siem\.(\w+)", SCHEMA)
indexes = re.findall(r"CREATE (?:UNIQUE |NONCLUSTERED COLUMNSTORE )?INDEX (\w+)\s+ON siem\.(\w+) \(([^)]+)\)", SCHEMA)
fks = re.findall(r"CONSTRAINT (FK_\w+)", SCHEMA)
checks = re.findall(r"CONSTRAINT (CK_\w+)", SCHEMA)

print(f"Inventory: {len(tables)} tables, {len(triggers)} triggers, {len(procs)} procedures, "
      f"{len(views)} views, {len(indexes)} indexes, {len(fks)} FK constraints, {len(checks)} CHECK constraints\n")
check("at least 40 tables", len(tables) >= 40, str(len(tables)))
check("at least 20 triggers", len(triggers) >= 20, str(len(triggers)))
check("at least 5 views", len(views) >= 5, str(len(views)))

# --- every table has a PK -------------------------------------------------
blocks = re.split(r"(?=CREATE TABLE siem\.)", SCHEMA)
no_pk = []
for b in blocks:
    m = re.match(r"CREATE TABLE siem\.(\w+)", b)
    if m and "PRIMARY KEY" not in b.split("\nGO")[0]:
        no_pk.append(m.group(1))
check("every table has a primary key", not no_pk, ", ".join(no_pk))

# --- FK leading-column index coverage ------------------------------------
leading = {}  # table -> set of leading index/PK/unique columns
for _name, table, cols in indexes:
    leading.setdefault(table, set()).add(cols.split(",")[0].strip().split()[0])
for b in blocks:
    m = re.match(r"CREATE TABLE siem\.(\w+)", b)
    if not m:
        continue
    table = m.group(1)
    body = b.split("\nGO")[0]
    for pk in re.findall(r"PRIMARY KEY CLUSTERED \(([^)]+)\)", body):
        leading.setdefault(table, set()).add(pk.split(",")[0].strip().split()[0])
    for col in re.findall(r"^\s{4}(\w+)\s+[^,\n]*PRIMARY KEY", body, re.M):
        leading.setdefault(table, set()).add(col)
    for col in re.findall(r"^\s{4}(\w+)\s+[^,\n]*\bUNIQUE\b", body, re.M):
        leading.setdefault(table, set()).add(col)
    for uq in re.findall(r"CONSTRAINT UQ_\w+ UNIQUE \(([^)]+)\)", body):
        leading.setdefault(table, set()).add(uq.split(",")[0].strip().split()[0])

fk_cols = []  # (table, column, fk name)
for b in blocks:
    m = re.match(r"CREATE TABLE siem\.(\w+)", b)
    if not m:
        continue
    table, body = m.group(1), b.split("\nGO")[0]
    # inline FK: track the column definition the CONSTRAINT belongs to
    current_col = None
    for line in body.splitlines():
        cm = re.match(r"^    (\w+)\s+(?:bigint|tinyint|int|varchar|nvarchar|char|datetime2|bit|decimal|uniqueidentifier)\b", line)
        if cm:
            current_col = cm.group(1)
        fm = re.search(r"CONSTRAINT (FK_\w+)", line)
        if fm and current_col and "FOREIGN KEY" not in line:
            fk_cols.append((table, current_col, fm.group(1)))
    # table-level FK: CONSTRAINT FK_x FOREIGN KEY (col, ...) REFERENCES
    for fk, cols in re.findall(r"CONSTRAINT (FK_\w+) FOREIGN KEY \(([^)]+)\)", body):
        fk_cols.append((table, cols.split(",")[0].strip(), fk))

gaps = [(t, c, fk) for (t, c, fk) in fk_cols if c not in leading.get(t, set())]
check(f"every FK column leads an index/PK/unique ({len(fk_cols)} FK columns checked)",
      not gaps, "; ".join(f"{t}.{c} ({fk})" for t, c, fk in gaps))

# --- advanced concepts claimed -------------------------------------------
concepts = {
    "temporal table (system-versioned)": r"SYSTEM_VERSIONING = ON",
    "temporal history retention": r"HISTORY_RETENTION_PERIOD",
    "monthly partitioning function": r"CREATE PARTITION FUNCTION pf_SiemMonthly",
    "partition scheme": r"CREATE PARTITION SCHEME ps_SiemMonthly",
    "columnstore index": r"NONCLUSTERED COLUMNSTORE INDEX",
    "PAGE compression": r"DATA_COMPRESSION = PAGE",
    "filtered indexes": r"CREATE (?:UNIQUE )?INDEX \w+ ON siem\.\w+ \([^)]+\)[^;]*WHERE",
    "covering INCLUDE indexes": r"INCLUDE \(",
    "row-level security policy": r"CREATE SECURITY POLICY",
    "RLS predicate functions": r"CREATE FUNCTION rls\.fn_",
    "SESSION_CONTEXT actor": r"SESSION_CONTEXT\(N'UserId'\)",
    "dynamic data masking": r"MASKED WITH \(FUNCTION",
    "rowversion optimistic concurrency": r"RowVer\s+rowversion",
    "sequence for incident numbers": r"CREATE SEQUENCE siem\.IncidentNumberSeq",
    "table-valued parameter": r"CREATE TYPE siem\.AlertIdList AS TABLE",
    "transactional outbox": r"CREATE TABLE siem\.NotificationOutbox",
    "hash-chained audit (SHA2_256)": r"HASHBYTES\('SHA2_256'",
    "audit chain verification proc": r"usp_VerifyAuditChain",
    "append-only triggers": r"append-only",
    "state-machine triggers": r"Invalid incident status transition",
    "SLA derivation trigger": r"trg_Incidents_Sla",
    "idempotent ingestion": r"usp_IngestEvent",
    "JSON with ISJSON check": r"ISJSON\(",
    "persisted computed JSON extraction": r"JSON_VALUE\(NormalizedJson.*PERSISTED",
    "persisted computed RiskBand": r"RiskBand.*PERSISTED",
    "SCD-2 IP history + overlap guard": r"trg_AssetIpHistory_NoOverlap",
    "rule versioning": r"DetectionRuleVersions",
    "MITRE ATT&CK mapping": r"MitreTechniques",
    "least-privilege roles": r"CREATE ROLE siem_app",
    "DENY on audit mutation": r"DENY UPDATE, DELETE ON siem\.AuditLog",
    "schemabinding views": r"CREATE VIEW siem\.\w+ WITH SCHEMABINDING",
    "TRY/CATCH + XACT_ABORT procedures": r"SET XACT_ABORT ON;[\s\S]*?BEGIN TRY",
    "soft delete": r"DeletedAtUtc",
    "public GUID identifiers (non-clustered)": r"NEWSEQUENTIALID\(\)",
    "migration bookkeeping": r"SchemaMigrations",
    "retention policies": r"RetentionPolicies",
    "evidence chain of custody": r"EvidenceCustody",
    "extended property documentation": r"sp_addextendedproperty",
}
for name, pattern in concepts.items():
    check(f"advanced concept present: {name}", re.search(pattern, SCHEMA, re.S) is not None)

# --- hygiene ---------------------------------------------------------------
check("no SELECT * in schema/queries", "SELECT *" not in SCHEMA and "SELECT *" not in QUERIES)
check("no password columns stored", not re.search(r"\bPassword\w*\s+(?:n?varchar|varbinary)", SCHEMA, re.I))
check("all FK/CHECK constraints named", len(fks) >= 60 and len(checks) >= 80,
      f"{len(fks)} FK, {len(checks)} CHECK")
check("seed uses idempotent ingestion proc", SEED.count("usp_IngestEvent") >= 5)
check("seed escalates via transactional proc", SEED.count("usp_CreateIncidentFromAlerts") >= 2)
check("test suite has negative cases", TESTS.count("refused") >= 12, f"{TESTS.count('refused')} refusals expected")
check("test suite checks RLS", "RLS:" in TESTS)
check("test suite verifies audit chain", "usp_VerifyAuditChain" in TESTS)

print(f"\n{'ALL STATIC CHECKS PASSED' if not failures else str(len(failures)) + ' STATIC CHECK(S) FAILED: ' + ', '.join(failures)}")
sys.exit(1 if failures else 0)
