# Cybersecurity SIEM & Incident Management Database

A professional-grade **Microsoft SQL Server (T-SQL)** database for the data layer of a
Security Operations Centre: log collection, security-event normalisation, MITRE ATT&CK-mapped
detection, risk-scored alerting, SLA-bound incident response, IOC tracking, evidence chain of
custody, and a tamper-evident, hash-chained audit log.

> **Status:** Finalized and live-verified on Microsoft SQL Server 2025 — full test suite
> `ALL TESTS PASSED` (24 checks, including 12 invalid operations the database itself refused).

## Project team

| Role | Name |
|---|---|
| Group Member 1 | Muhammad Zain — F2023266257 |
| Group Member 2 | Ghulam Abbas — F2023266690 |
| Supervisor | Sir Shahzaib Mushtaq Shah |
| Institution | University of Management and Technology, Lahore — BCS, 7th semester |

## Schema at a glance

| Metric | Value |
|---|---|
| Tables | 40 (+ temporal history table) |
| Columns | 312 |
| Foreign keys | 65 |
| CHECK constraints | 83 |
| Triggers | 25 |
| Stored procedures | 7 |
| Views | 5 |
| Indexes | 77 (filtered, covering, columnstore) |
| Row-level security policies | 3 |

Data flow: **Log Collection → Security Event → Alert → Investigation → Incident → Response → Closure**,
following NIST SP 800-61 Rev. 3 incident handling, NIST SP 800-92 log management and OWASP logging guidance.

## Modules

| Module | Tables | Purpose |
|---|---:|---|
| Reference & Policy | 4 | Severity levels, SLA and retention policies as data |
| Identity & Access (RBAC) | 7 | Departments, users, roles/permissions, access scope |
| Assets & Exposure | 6 | Temporal assets, IP history, groups, vulnerabilities |
| Ingestion & Events | 3 | Log sources, ingestion batches, partitioned events |
| Detection | 5 | MITRE techniques, versioned rules, suppressions |
| Alerts & Incidents | 7 | Risk-scored alerts, lifecycle, timeline, comments |
| IOC · Response · Evidence | 6 | Indicators, sightings, response actions, custody |
| Notification & Audit | 2 | Transactional outbox, hash-chained audit log |

## Advanced database features

- Normalisation to BCNF; junction tables for every many-to-many relationship
- Monthly range partitioning of `SecurityEvents` and `AuditLog`, partition-aligned indexes,
  PAGE compression, nonclustered columnstore analytics index
- System-versioned temporal `Assets` with history retention; SCD Type-2 `AssetIpHistory`
  with an overlap guard
- Typed event core plus validated JSON with an indexed computed extraction
- Versioned detection rules mapped to MITRE ATT&CK; alert fingerprint deduplication
- Incident lifecycle state machine with derived SLA deadlines
- Row-level security via `SESSION_CONTEXT`, dynamic data masking, least-privilege roles
  with `DENY` rules on audit/timeline/evidence mutation
- SHA2-256 hash-chained append-only audit; transactional notification outbox
- `rowversion` optimistic concurrency; idempotent event ingestion

One deliberate tradeoff (decision **D-07**): partitioned `SecurityEvents` has no inbound
foreign keys, because they would block partition `SWITCH` archival; validation triggers
enforce those references instead. See [docs/SCHEMA-ANALYSIS.md](docs/SCHEMA-ANALYSIS.md).

## Quick start

> **Full step-by-step instructions for every setup path (Docker, Windows
> SSMS, demo-only), configuration reference and troubleshooting:**
> **[COMPLETE-SETUP-GUIDE.md](COMPLETE-SETUP-GUIDE.md)**

**Fastest: complete local setup (one command).** With Docker Desktop running:

```bash
git clone https://github.com/zainmustafam977/siem-incident-management-database.git
cd siem-incident-management-database/local
docker compose up --build   # console at http://localhost:3000
```

**Database only:** requires Microsoft SQL Server 2022+ Developer/Enterprise
(temporal history retention is an Enterprise/Developer feature). In SSMS or
`sqlcmd`, run in order:

```text
database/sql-server/00-create-database.sql   -- optional: creates SIEM_DB
database/sql-server/01-schema.sql            -- tables, constraints, triggers, procedures, RLS
database/sql-server/02-seed.sql              -- fictional demo data via the real procedures
database/sql-server/04-tests.sql             -- test suite, ends with ALL TESTS PASSED
database/sql-server/03-queries.sql           -- 14 SOC reporting queries
database/sql-server/05-advanced-optional.sql -- ledger, full-text, CDC, maintenance examples
```

Seed data is fictional and uses documentation IP ranges only.

## Repository structure

```text
database/sql-server/   Ordered T-SQL scripts (the deliverable)
docs/                  Research & design, schema analysis, verification report
erd/                   Detailed ERD (SVG) and the generators that produce it
proposal/              Proposal document generators (full + concise 2-page)
tests/                 Static audit, live SQL Server runner, captured live output
backend/ frontend/     Local console API + UI (demo data only while no DB is connected)
local/                 Docker Compose complete local setup (one command)
```

Demo rule: whenever the database is connected, all console data comes from the
database; in-memory demo data appears only while no database is available, and
the console reads the seeded `SIEM_DB` schema.

## Web console

| Where | Link |
|---|---|
| Repository | https://github.com/zainmustafam977/siem-incident-management-database |
| Local console (complete setup) | http://localhost:3000 after `docker compose up` in `local/` |
| Local SQL Server | `localhost,1433` — full schema + console data in `SIEM_DB` |
| Muse Space (live console) | https://muse.ai/s/siem-incident-management-console-xhh6xlullb7gp/3ZsZY9eL76xlWxw18Xl73CLeTRvUqL24PUmMytXPiKE |

There are no cloud deployments. Data rule: whenever the database is connected,
all console data comes from the database; demo data appears only while no
database is available, and the console reads the seeded `SIEM_DB` schema.

## Documentation

- [Complete setup guide](COMPLETE-SETUP-GUIDE.md) — all setup paths, prerequisites, configuration, verification and troubleshooting
- [Getting started](docs/GETTING-STARTED.md)
- [Deployment guide](docs/DEPLOYMENT.md) — complete local setup, no cloud deployment
- [Complete local setup](local/README-LOCAL.md) — SQL Server + app on your own machine, one command
- [Research and design](docs/RESEARCH-AND-DESIGN.md) — principles mapped to schema objects
- [Schema analysis](docs/SCHEMA-ANALYSIS.md) — module-by-module analysis and decisions
- [Verification report](docs/VERIFICATION-REPORT.md) — live SQL Server 2025 evidence
- [ERD diagram](erd/SIEM-ERD-Diagram.svg) — generated directly from `01-schema.sql`

## Verification

```bash
python3 tests/static_audit.py   # inventory, FK index coverage, concept checks
```

Live evidence from the SQL Server 2025 run is preserved in `tests/live-output/`.

## Security

See [SECURITY.md](SECURITY.md). Never commit credentials; the seed data is fictional.

## Licence

Academic project, public for review — all rights reserved by the project team. See [LICENSE](LICENSE).
