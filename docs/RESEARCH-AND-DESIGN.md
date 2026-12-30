# Research → Implementation Mapping

**Project:** Cybersecurity SIEM & Incident Management Database
**Platform (confirmed by Baba, 2026-12-30): Microsoft SQL Server (T-SQL)**, target 2019+, recommended 2022.
The earlier SQLite starter and PostgreSQL draft in this folder are superseded references only.

Method, as instructed: (1) research basic database principles → implement;
(2) research advanced database principles/features → implement;
(3) in-depth analysis of the whole schema (`SCHEMA-ANALYSIS.md`).

---

## 1. Basic database principles → implementation

| Principle | What it means | Where it is implemented |
|---|---|---|
| Relational model / entities | One table per entity type; rows are instances | 40 tables in schema `siem`, each one entity or one relationship |
| 1NF | Atomic values, no repeating groups, unique rows | No comma-lists anywhere; multi-valued facts are junction tables (`UserRoles`, `RolePermissions`, `IncidentAssets`, `IncidentIocs`, `RuleTechniques`, `AlertEvents`) |
| 2NF | Non-key attributes depend on the whole key | Composite-key junctions carry only attributes of the pair (e.g. `IncidentAlerts.LinkedAtUtc`, `AssetVulnerabilities.Status`) |
| 3NF / BCNF | No transitive dependencies; every fact stored once | Department name lives only in `Departments`; severity label only in `SeverityLevels`; SLA minutes only in `SlaPolicies`; rule logic only in `DetectionRuleVersions` |
| Entity integrity | Every row uniquely identifiable | Narrow `bigint IDENTITY` clustered PKs; junction composite PKs; `SeverityLevels`/`SlaPolicies` natural-code PKs where the code *is* the identity |
| Candidate / alternate keys | Other unique identifiers enforced, not assumed | `Users.Email`, live `Assets.Hostname`, live `DetectionRules.Name`, `Alerts.Fingerprint` (live only), `Iocs (Type, Value)`, `Vulnerabilities.CveId`, `Evidence.StoragePath`, public GUIDs |
| Referential integrity | FKs must point at real rows; delete behaviour is a decision | 60+ named FKs, each with deliberate `ON DELETE CASCADE / SET NULL / NO ACTION` (history-bearing parents use NO ACTION so evidence/incidents cannot vanish silently). One documented exception: no FK *into* partitioned `SecurityEvents` (decision D-07 in the analysis), enforced by validation triggers instead |
| Domain integrity | Values must belong to their domain | Narrowest correct types (`tinyint` severity/risk, `datetime2(3)`, `varchar` codes vs `nvarchar` names), `NOT NULL` wherever NULL has no meaning, 80+ named `CHECK` constraints (risk 0–100, ports, hash/CVE/email formats, lifecycle timestamp ordering, closure consistency) |
| ACID transactions | Multi-step work is all-or-nothing | `usp_CreateIncidentFromAlerts`, `usp_IngestEvent`: `SET XACT_ABORT ON` + `TRY/CATCH` + explicit transaction; incident + links + assets + alert updates commit or roll back together |
| Isolation / concurrency | Concurrent analysts must not corrupt each other | Read Committed Snapshot recommended in `00-create-database.sql`; `rowversion` optimistic concurrency on mutable tables + rowversion-checked procedures; applocks serialise audit-chain and IP-history appends |
| Durability / recovery | Committed data survives failure; restore to a point in time | FULL recovery model + log backups + Query Store in `00-*.sql`; backup/restore checklist in `05-advanced-optional.sql` (a backup that has never been restore-tested is a hope, not a control) |
| Single source of truth | One authoritative home per fact; derived data is labelled derived | Computed columns (`RiskBand`, `NormalizedAction`) are `PERSISTED` derivations of stored facts; views are read models, never second copies of truth; JSON holds only source-specific extras, never core facts |
| Naming & documentation | A schema other engineers can navigate | PascalCase tables/columns, `PK_/FK_/UQ_/IX_/CK_/DF_` constraint prefixes, `siem`/`rls` schemas, extended-property descriptions, migration bookkeeping table |

## 2. Advanced principles & SQL Server features → implementation

| Advanced feature | Why | Where |
|---|---|---|
| Clustered-index key discipline | The clustered key is copied into every nonclustered index; random GUID keys fragment the table | `bigint IDENTITY` clustered keys; GUIDs (`NEWSEQUENTIALID`) only as non-clustered public IDs |
| Filtered indexes | Index only the rows queries actually touch | Open alert queue, live fingerprint/hostname/rule-name uniqueness, unhealthy log sources, open vulnerabilities, pending outbox |
| Covering indexes (`INCLUDE`) | Answer queue/list queries without key lookups | `IX_Alerts_Queue`, `IX_Incidents_Open`, `IX_Assets_DepartmentId`, timeline index |
| Table partitioning (RANGE RIGHT, monthly) | Retention/archival by partition SWITCH, partition elimination, per-partition maintenance | `SecurityEvents`, `AuditLog` on `pf_SiemMonthly`/`ps_SiemMonthly`, partition-aligned indexes, `usp_MaintainPartitions` |
| Columnstore | Batch-mode analytics + heavy compression over the event store without hurting ingestion | `NCCI_SecurityEvents_Analytics` |
| PAGE compression | Less I/O on large append-mostly tables | Clustered indexes of `SecurityEvents`, `AuditLog` |
| System-versioned temporal table | Automatic row history + `FOR SYSTEM_TIME AS OF` point-in-time queries | `Assets` + `AssetsHistory`, 2-year history retention |
| SCD Type-2 history | Business validity periods the engine does not manage for you | `AssetIpHistory` with overlap-guard trigger (SQL Server has no exclusion constraints) |
| Row-Level Security | Engine-enforced row visibility for every query path | Security policies on `Incidents`/`Alerts`/`Assets`; inline predicate TVFs reading `SESSION_CONTEXT`; FILTER + BLOCK predicates |
| Least-privilege roles + DENY | App must never connect as owner; append-only must survive trigger tampering | `siem_app`, `siem_ingestor`, `siem_readonly`, `siem_auditor`; `DENY UPDATE/DELETE` on audit/timeline/evidence; no direct `INSERT` on `AuditLog` |
| Dynamic data masking | Reduce casual exposure of sensitive columns (not a security boundary — documented as such) | `Users.ExternalIdpSubject` |
| State machines in triggers | Illegal lifecycle jumps refused by the engine, not by convention | Incident + alert transition triggers; SLA deadlines and lifecycle timestamps derived automatically |
| Hash-chained append-only audit | Silent tampering with history becomes detectable | `usp_WriteAudit` (SHA2_256 chain, applock-serialised), `usp_VerifyAuditChain`, audit capture triggers with before/after JSON |
| Ledger tables (2022+, optional) | Engine-level tamper evidence beyond triggers | `05-advanced-optional.sql` with honest caveats (irreversible, needs external digests) |
| Transactional outbox | Notifications commit atomically with the change that caused them | `NotificationOutbox` + incident trigger (P1/P2 created, incident closed) |
| Idempotent ingestion | Collector retries must never duplicate events | Unique `(LogSourceId, ExternalEventId, EventTimeUtc)` + `usp_IngestEvent`; `IngestionBatches` lineage |
| JSON hybrid modelling | Typed core for correlation; JSON for source-specific shape | `NormalizedJson` with `ISJSON` check + persisted indexed `JSON_VALUE` extraction; `AttributesJson`, threshold/metadata JSON |
| Rule versioning | Yesterday's alert must stay explainable after today's rule edit | `DetectionRules` + `DetectionRuleVersions`; alerts FK to the exact version |
| Soft delete + temporal + audit | History survives; "deleted" is a state, not an erasure | `DeletedAtUtc` on users/assets/rules with live-only unique indexes |
| Query Store + RCSI | Plan-regression flight recorder; readers don't block writers | `00-create-database.sql` |
| Full-text / CDC / Change Tracking (optional) | Text search and change streaming when the environment supports them | `05-advanced-optional.sql`, each block independent and caveated |
| Retention as data | Disposal policy is explicit, reviewable, automatable | `RetentionPolicies`, per-source `RetentionDays`, temporal retention, partition archival pattern |

## 3. Domain research → implementation

- **NIST SP 800-61 Rev. 3** (incident response, CSF 2.0 profile, final April 2025):
  incident lifecycle `open → investigating → contained → eradicated → recovered → closed`
  (+ `reopened`), lessons learned required by closure discipline, detection/analysis
  feeding response. Source: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- **NIST SP 800-92** (log management; Rev. 1 draft): generate → transmit → store →
  access → dispose. Implemented as log-source health, ingestion batches/idempotency,
  partitioned storage, retention policies and partition archival.
- **OWASP Logging Cheat Sheet**: every event records *when, where, who, what*;
  sanitise against log injection; never record passwords/tokens/session IDs.
  Implemented in `SecurityEvents` columns and stated in schema comments.
  Source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- **MITRE ATT&CK**: detection rules map to techniques (`MitreTechniques`,
  `RuleTechniques`) so coverage can be reported by tactic/technique.
- **Microsoft Learn** (engine syntax/limits): CREATE TABLE / temporal / ledger.
  Sources: https://learn.microsoft.com/en-us/sql/t-sql/statements/create-table-transact-sql?view=sql-server-ver16 ·
  https://learn.microsoft.com/ro-ro/sql/relational-databases/tables/temporal/manage-retention?view=sql-server-linux-ver15 ·
  https://learn.microsoft.com/ka-ge/sql/relational-databases/security/ledger/ledger-updatable-ledger-tables?view=sql-server-ver16

## 4. Files

| File | Purpose |
|---|---|
| `database/sql-server/00-create-database.sql` | Optional: create `SIEM_DB` with FULL recovery, RCSI, Query Store |
| `database/sql-server/01-schema.sql` | The professional schema (40 tables + history, 25 triggers, 7 procedures, 5 views, RLS, roles) |
| `database/sql-server/02-seed.sql` | Fictional demo data through the real procedures |
| `database/sql-server/03-queries.sql` | 14 SOC queries incl. temporal, JSON, partition map |
| `database/sql-server/04-tests.sql` | SSMS test suite: positive + negative + RLS + audit chain |
| `database/sql-server/05-advanced-optional.sql` | Ledger, full-text, partition maintenance, CDC, encryption/backup checklist |
| `SCHEMA-ANALYSIS.md` | In-depth audit of the whole schema, decisions, risks, scorecard |
