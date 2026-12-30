# Cybersecurity SIEM & Incident Management Database — Professional Grade (SQL Server)

Microsoft SQL Server (T-SQL), target 2019+, recommended 2022.
Platform confirmed by Baba on 2026-12-30. The SQLite starter and PostgreSQL
draft elsewhere in this project folder are superseded references.

## Run order (SSMS)

1. `sql-server/00-create-database.sql` — optional; skip if your database already
   exists (e.g. university lab), then select that database in SSMS.
2. `sql-server/01-schema.sql` — the professional schema.
3. `sql-server/02-seed.sql` — fictional demo data (P1 malware + P2 brute-force incidents).
4. `sql-server/04-tests.sql` — test suite; expected final line: `ALL TESTS PASSED`.
5. `sql-server/03-queries.sql` — SOC queries to explore.
6. `sql-server/05-advanced-optional.sql` — ledger / full-text / CDC / partition
   maintenance / backup checklist. Read each block before enabling.

## What's inside

- 40 tables (+ temporal history), 25 triggers, 7 stored procedures, 5 views
- RBAC (users/roles/permissions), assets (temporal) + IP history + vulnerabilities
- Log sources, idempotent ingestion, monthly-partitioned security events + columnstore
- Versioned detection rules with MITRE ATT&CK mapping, expiring suppressions
- Alerts with dedupe fingerprint, incidents with SLA + state machine + timeline
- IOCs + sightings, response actions, evidence + chain of custody
- Hash-chained append-only audit, transactional outbox, row-level security,
  least-privilege roles

## Verification

Live-proven on Microsoft SQL Server 2025 (2026-12-30): full run order above
executed end to end, test suite **ALL TESTS PASSED**. See
`VERIFICATION-REPORT.md` and `tests/live-output/`.

## Documents

- `RESEARCH-AND-DESIGN.md` — basic + advanced principles researched and where each is implemented
- `SCHEMA-ANALYSIS.md` — in-depth audit: normalisation, indexing, partitioning,
  security, decisions log, risks, scorecard
- `VERIFICATION-REPORT.md` — depth-testing evidence: static audit + live engine run
