# Verification Report — Depth Testing & Finalisation

Date: 2026-12-30. Scope: every advanced-database concept, feature, property and
principle claimed for this package, verified one by one. Defects found during
verification were fixed and re-verified; they are listed, not hidden.

## A. Static depth audit (`tests/static_audit.py`) — ALL PASS

Inventory from the delivered T-SQL: **40 tables, 25 triggers, 7 procedures,
5 views, 77 indexes, 65 FK constraints, 83 CHECK constraints** (285 named
constraints total, zero duplicate object names).

Verified by script:
- Every table has a primary key.
- **Every one of the 65 FK columns is the leading column of an index/PK/unique**
  (SQL Server does not index FKs automatically).
- All 40 claimed advanced concepts are present in the schema: temporal table +
  retention, partitioning function/scheme, columnstore, PAGE compression,
  filtered indexes, covering INCLUDE indexes, RLS policies + predicate
  functions, SESSION_CONTEXT actor, dynamic data masking, rowversion,
  sequence, table-valued parameter, transactional outbox, SHA2_256 hash-chained
  audit + verification procedure, append-only triggers, state-machine triggers,
  SLA trigger, idempotent ingestion, ISJSON checks, persisted computed JSON
  extraction + RiskBand, SCD-2 IP history with overlap guard, rule versioning,
  MITRE mapping, least-privilege roles, DENY on audit mutation, schemabinding
  views, TRY/CATCH + XACT_ABORT procedures, soft delete, non-clustered GUID
  public IDs, migration bookkeeping, retention policies, evidence custody,
  extended-property documentation.
- Hygiene: no `SELECT *`, no password columns, all constraints named,
  seed uses the real procedures, test suite contains 13 expected refusals
  plus RLS and audit-chain checks.

## B. Defects found by depth testing and fixed

1. **19 FK columns had no leading index** (parent deletes / child lookups would
   scan). Fixed: 19 indexes added (`FK index completion` block); audit now
   proves 65/65 coverage.
2. **`SELECT *` in 5 SOC queries.** Fixed: explicit column lists.
3. **`Evidence.StoragePath nvarchar(1000)` unique index** — 2000 bytes exceeds
   SQL Server's 1700-byte index-key limit; creation would have failed live.
   Fixed: `nvarchar(850)`.
4. **`Iocs.IocValue nvarchar(1000)` unique index** — same limit. Fixed:
   `nvarchar(800)` so `(IocType, IocValue)` fits the key limit.
5. **Indexed `JSON_VALUE` computed column** returns `nvarchar(4000)` — index
   creation would have failed. Fixed: `CAST(... AS nvarchar(100)) PERSISTED`.
6. **Audit hash truncation caveat** — old/new JSON was hashed only up to 3000
   characters. Fixed: `fn_AuditEntryHash` hashes the full value in chunks.
7. **Alert department backfill / fingerprint upsert** were backlog items.
   Implemented: `usp_CreateAlert` (repeat firing increments `OccurrenceCount`,
   department backfilled from asset for RLS) + test case.
8. **Test script re-run safety** — role-member add now guarded.
9. **Format checks tightened** — CVE ID and MITRE technique ID patterns.

## C. Live engine test — ALL TESTS PASSED

A real **Microsoft SQL Server 2025 (17.0.5075.4) Enterprise Developer Edition**
was installed in this workspace and the full package was executed end to end:
`00-create-database` → `01-schema` → `02-seed` → `04-tests` → `03-queries` →
`05-advanced-optional`, every step exit code 0. Raw outputs are preserved in
`tests/live-output/`.

Test suite result: **24 checks PASS, final line `ALL TESTS PASSED`**, including
12 negative cases the database itself refused (invalid state transition,
closure without root cause, duplicate live fingerprint/hostname, overlapping
SCD-2 IP, audit UPDATE, evidence DELETE, invalid email/CVE/risk score, FK
violation, completed action without performer), RLS visibility (analyst sees
1 of 2 incidents), temporal history, idempotent ingestion, alert fingerprint
upsert, and audit hash-chain verification (33 entries, 0 broken).

Catalog verification on the live database: 41 tables (incl. temporal history),
25 triggers, 8 procedures (incl. partition maintenance), 65 foreign keys,
83 CHECK constraints, 3 enabled RLS policies, 7 monthly partitions on the
event store (5 seed events landed in the Dec-2026 partition), 1 columnstore
index, 1 temporal table, 1 masked column.

### Live-run defects found and fixed (this is why live testing matters)

10. Column CHECK referencing another column (RetentionPolicies) → table constraint.
11. `MASKED WITH` clause order in the Users table.
12. Scripts now set `QUOTED_IDENTIFIER`/`ANSI_NULLS` explicitly (filtered
    indexes fail without them under sqlcmd defaults).
13. Multiple cascade paths (UserRoles.GrantedBy, Alerts.ClosedBy/Department,
    Incidents.ReportedBy) → `ON DELETE NO ACTION` with documented reason.
14. Filtered index on a computed column is forbidden → filter removed.
15. Computed column declared with a data type (`RiskBand varchar(10) AS ...`)
    → type removed (engine infers it).
16. Trigger self-update recursion (nesting limit 32) → `TRIGGER_NESTLEVEL`
    guards on all 12 self-updating triggers.
17. **Stale-variable bug:** `SELECT @EventId = ...` leaves the previous value
    when no row matches, so only the first seed event was ingested. Fixed in
    `usp_IngestEvent` and `usp_CreateAlert` by initialising to NULL first.

## D. Final verdict

Every claimed advanced-database concept, feature, property and principle is
present in the schema (Section A), and the whole package builds, seeds, and
passes its test suite on a real SQL Server engine (Section C). Remaining
honest limits are operational, not correctness: schedule partition
maintenance, profile event-index write amplification at production EPS, and
connect the application as a non-owner user so RLS cannot be bypassed
(all documented in `SCHEMA-ANALYSIS.md`).
