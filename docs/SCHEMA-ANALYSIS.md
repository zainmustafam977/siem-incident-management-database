# In-Depth Schema Analysis — SIEM & Incident Management (SQL Server)

Scope: `database/sql-server/01-schema.sql` as delivered. This is an honest audit,
including weaknesses. Counts are from the delivered file.

## 1. Inventory

- **40 tables** in schema `siem` (+ `AssetsHistory` created by temporal versioning = 41 physical)
- **25 triggers, 7 stored procedures** (+1 partition-maintenance procedure in the optional file),
  **5 views**, 1 table type, 1 sequence, 3 RLS predicate functions, 3 security policies
- **77 indexes** (clustered, filtered, covering, columnstore, partition-aligned)
- **60+ named foreign keys, 80+ named CHECK constraints**, every constraint named
- Partitioned: `SecurityEvents`, `AuditLog` (monthly). Temporal: `Assets`.

## 2. Normalisation audit

- **1NF:** pass. No repeating groups, no delimited lists. The only semi-structured
  columns are JSON (`NormalizedJson`, `AttributesJson`, thresholds, metadata, audit
  before/after) and each is fenced: core correlation facts are typed columns, JSON
  holds source-specific extras, `ISJSON` is checked, and the one JSON path queries
  filter on (`$.action`) is extracted to a persisted, indexed computed column.
- **2NF:** pass. Composite-key junctions (`RolePermissions`, `UserRoles`,
  `IncidentAlerts`, `IncidentAssets`, `IncidentIocs`, `RuleTechniques`,
  `AssetGroupMembers`, `AssetVulnerabilities`, `DetectionRuleVersions`) carry only
  attributes of the whole pair.
- **3NF/BCNF:** pass with two deliberate, documented exceptions:
  1. `Alerts.RiskBand` and `SecurityEvents.NormalizedAction` are persisted computed
     columns — derived data, maintained by the engine, cannot drift.
  2. `Incidents.ResponseDueAtUtc` etc. are derived from `SlaPolicies` but stored,
     because SLA deadlines must remain the values that applied at detection time
     even if the policy later changes. That is a temporal fact, not redundancy.
- **Deliberate denormalisation for the queue:** `Alerts.DepartmentId` duplicates the
  asset's department at alert time. Justification: RLS predicates and queue filtering
  must not join through `Assets` on every row, and the department *at alert time* is
  the historically correct scope even if the asset later moves. Risk: if application
  code inserts alerts without setting it, RLS visibility falls back to assignment only.
  Mitigation: `usp_CreateAlert` backfills it from the asset at creation time.

## 3. Keys, cardinality, integrity

- Surrogate `bigint IDENTITY` clustered keys everywhere a row is an entity;
  `NEWSEQUENTIALID` GUIDs only as non-clustered public identifiers (external APIs
  never expose sequential IDs; the clustered index never fragments on GUID inserts).
- Natural keys enforced where they are real: email, live hostname, live rule name,
  live alert fingerprint, IOC (type, value), CVE ID, evidence storage path,
  ingestion idempotency keys, incident number (sequence + unique).
- Delete behaviour is per-relationship, not default: cascade only where the child is
  meaningless alone (junctions, timeline, comments); `SET NULL` where history must
  survive a person/asset leaving; `NO ACTION` where deletion must be refused
  (evidence, incidents referenced by evidence, roles in use).
- **D-07 (the one FK exception):** no FK *into* partitioned `SecurityEvents` from
  `AlertEvents`/`IocSightings`. An inbound FK makes partition SWITCH — the archival
  mechanism — fail in SQL Server. Existence is enforced by validation triggers
  instead. Trade-off accepted consciously: trigger checks are per-statement and
  cannot prevent deleting an event that an alert references; events are append-only
  by role permissions (no DELETE grant), which closes that hole operationally.
- Lifecycle integrity is layered: CHECK constraints (closed ⇔ ClosedAtUtc, root cause
  required to close, timestamp ordering) + state-machine triggers (legal transitions
  only) + procedures (rowversion-checked transitions). Any one layer alone would be
  bypassable; together they are defence in depth.

## 4. Indexing audit

- Every FK column is indexed (SQL Server does not do this automatically) — verified
  table by table; junction tables index the second key column explicitly.
- Queue-shaped queries get filtered covering indexes, so the open-alert/open-incident
  working set stays small no matter how much closed history accumulates.
- `SecurityEvents` carries the most indexes (idempotency unique, source/destination IP,
  asset, username, severe-only filtered, event type, file hash, JSON action, plus
  columnstore). **Write amplification is the cost:** each inserted event maintains
  ~10 index structures. At high EPS this is the first thing to profile; the
  username/hash/action indexes are the candidates to drop if ingestion lags and
  Query Store shows they are unused. This is a measured-tuning decision, not a
  guess to make now.
- All event/audit indexes are partition-aligned (`ON ps_SiemMonthly`), which is what
  makes SWITCH archival and per-partition rebuilds possible. One non-aligned index
  would silently block switching — none exists.
- Clustered keys lead with `EventTimeUtc` on the partitioned tables: inserts append
  to the current partition (hot-spot at the right edge is expected and acceptable for
  append-mostly data; PAGE compression + fill factor tuning is an operations task).

## 5. Partitioning, volume, retention

- Monthly RANGE RIGHT boundaries are pre-created Nov 2026–Apr 2027;
  `usp_MaintainPartitions` adds future boundaries — it must be scheduled (SQL Agent)
  or inserts eventually land in the last partition and archival granularity degrades.
  This is an operational dependency, stated plainly.
- Retention path: SWITCH OUT expired month → archive table → backup/export → drop.
  The archive table must mirror columns, indexes, compression and filegroup exactly,
  plus a boundary CHECK constraint; the optional file documents the pattern.
  Outbound FKs from `SecurityEvents` (to log sources/assets) must exist identically
  on the archive table for SWITCH to succeed — plan the archive DDL generation, do
  not hand-write it under pressure.
- Columnstore on the event store serves analytics; on small/Standard-edition
  deployments verify batch-mode benefit before keeping it (it also slows
  single-row updates — events are insert-only, so this is acceptable).

## 6. Concurrency & transactions

- RCSI (recommended in `00-*.sql`) + `rowversion` optimistic concurrency:
  two analysts editing one incident produce a loud failure for the second saver,
  not a silent overwrite. Procedures enforce the rowversion check when supplied.
- Audit-chain and IP-history appends serialise on applocks inside the transaction —
  correct, but a throughput ceiling if audit volume explodes. Audit capture triggers
  use cursors per affected row; bulk updates to audited tables will be slow by
  design (each row is individually hash-chained). Acceptable for SOC write rates;
  documented so nobody bulk-updates incidents and is surprised.
- `usp_IngestEvent` uses `UPDLOCK, HOLDLOCK` on the idempotency key lookup —
  correct under concurrent collector retries; the unique index is the backstop.

## 7. Security audit

- **RLS** scopes incidents/alerts/assets by assignment or department access, with
  BLOCK predicates on writes. Limits, honestly: `sysadmin`/`db_owner` bypass RLS —
  the application must connect as a non-owner user in `siem_app`, and
  `SESSION_CONTEXT` must be set per session (connection pooling must reset it;
  `sp_reset_connection` clears session context, but verify your pooler does).
- **Roles** are least-privilege; `DENY` on audit/timeline/evidence mutation survives
  even if a trigger is disabled. Direct `INSERT` on `AuditLog` is denied — the only
  write path is `usp_WriteAudit` via ownership chaining.
- **Audit hash chain** detects tampering with history; old/new JSON is hashed
  in full, in chunks (`fn_AuditEntryHash`), so no part of a large value escapes
  the chain. For engine-level guarantees on
  SQL Server 2022+, the ledger option is provided — with its own caveat that
  digests must be stored externally to mean anything against a DBA.
- **Dynamic data masking** on `ExternalIdpSubject` is exposure reduction only;
  masked values are trivially inferable by a user who can query freely. It is not
  a security boundary and is not treated as one.
- **No passwords anywhere.** Authentication is delegated to an IdP; the schema
  stores authorisation (roles/permissions) and the IdP subject claim only.
- **Secrets in logs:** schema comments and design docs forbid ingesting
  passwords/tokens; enforcement is at the collector/parser layer — the database
  cannot reliably detect a secret inside free-text `Message`. State this in the
  ingestion contract.
- IP addresses are `varchar(45)` (IPv4/IPv6 text) without format CHECK — SQL Server
  has no `inet` type and a regex CHECK would be brittle; validation belongs in
  ingestion, with the column width and indexes sized for both families.

## 8. Domain completeness (SIEM / incident management)

Covered: assets + groups + vulnerabilities, log sources + health, ingestion lineage,
normalised events, versioned detection rules + MITRE mapping + suppressions with
expiry, alert triage with dedupe fingerprint, incidents with SLA/state machine/
timeline/comments, IOCs + sightings, response actions with rollback plans, evidence
+ chain of custody + legal hold, outbox notifications, audit, retention.
Not covered (conscious scope, candidates for v2): SOAR playbook execution records,
threat-intel feed management, user/entity behaviour baselines (UEBA), case
management beyond incidents (legal/HR cases), multi-tenancy (would need a tenant
key + RLS rework — do not bolt it on later without redesign).

## 9. Decisions log

| ID | Decision | Alternative rejected | Why |
|---|---|---|---|
| D-01 | SQL Server / T-SQL | PostgreSQL draft | Baba confirmed the project is SQL Server |
| D-02 | `bigint IDENTITY` clustered PKs, GUID public IDs non-clustered | GUID clustered PKs | Fragmentation/page splits; sequential IDs not exposed externally |
| D-03 | Severity/SLA as lookup tables; lifecycles as CHECK codes | Lookup tables for everything / enums everywhere | Configurable data in tables; closed state machines in constraints+triggers where transitions are logic |
| D-04 | Temporal table for Assets | Hand-rolled history trigger | Engine-maintained history + `FOR SYSTEM_TIME`; retention policy built in |
| D-05 | Partition events/audit monthly | Single tables + DELETE retention | SWITCH archival, elimination, per-partition maintenance |
| D-06 | Hash-chained audit + optional ledger | Plain audit table | Tamper evidence proportionate to edition; ledger caveats documented |
| D-07 | No FK into partitioned events; validation triggers | Composite FK to events | Inbound FK blocks partition SWITCH in SQL Server |
| D-08 | Stored procedures as transactional API | Ad-hoc app SQL for multi-step ops | Atomicity and invariants hold for every client |
| D-09 | UTC `datetime2(3)` everywhere | Local time / `datetimeoffset` per row | Correlation across sources demands one clock; display conversion is a UI concern |
| D-10 | JSON only for source-specific extras | JSON document store for events | Correlation needs typed, indexed columns; JSON is the escape hatch, not the model |

## 10. Improvements backlog (prioritised)

- **I-2:** Schedule `usp_MaintainPartitions` + archival SWITCH job; generate archive-table DDL from catalog views.
- **I-3:** Load-test ingestion EPS with the full index set; drop unused event indexes per Query Store evidence.
- **I-4:** External digest export job if ledger is adopted.
- **I-6:** Filegroup separation for hot partitions / columnstore if storage tiering exists.

## 11. Verification status (live-proven)

- **Live-executed on Microsoft SQL Server 2025** (17.0.5075.4, Developer
  Edition) on 2026-12-30: database creation, schema, seed, full test suite
  (**ALL TESTS PASSED**, 24 checks incl. 12 database refusals, RLS, temporal
  history, idempotent ingestion, audit chain), SOC queries and the optional
  advanced file — every step exit code 0. Raw outputs: `tests/live-output/`.
- Static depth audit (`tests/static_audit.py`) passes every check, including
  65/65 FK leading-index coverage and presence of all 40 claimed advanced
  concepts. Full defect list (17 found and fixed): `VERIFICATION-REPORT.md`.
- Target remains SQL Server 2019+ for the core schema (2022+ recommended;
  ledger option needs 2022+). The live proof ran on 2025; no 2025-only
  syntax is used in the core files.

## 12. Scorecard

| Dimension | Assessment |
|---|---|
| Normalisation / integrity | Strong — 3NF/BCNF, layered constraints, one documented FK exception |
| Domain fit (SIEM/IR) | Strong — full lifecycle, MITRE, SLA, evidence custody, retention |
| Performance design | Strong with a watch-item — filtered/covering/columnstore/partitioning vs event-index write amplification |
| Security | Strong — RLS, least privilege, DENY, hash-chained audit; masking/owner-bypass limits documented |
| Operability | Good — migrations table, Query Store/RCSI guidance, partition maintenance proc; scheduling + archive DDL generation still on the operator |
| Verification | Strong — live-executed on SQL Server 2025, ALL TESTS PASSED; static audit all-pass |
