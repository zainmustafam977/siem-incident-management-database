# Changelog

## 1.2.0 — 2026-12-31

- Local console at complete Space parity on the real `SIEM_DB` schema
  (57 API routes, 10 tabs): alerts, incidents dossier, ingestion simulator
  with suppression enforcement, assets, rules/MITRE, IOCs, RBAC, audit
  chain, system catalog. Supervisor shown as Sir Shahzaib Mushtaq Shah.
- Depth audit fixes: alert/incident close-reopen, localhost-only bind,
  reserved-word alias (`rule`), OUTPUT-with-triggers mutation queries,
  TVP (`AlertIdList`) grant, RLS catalog visibility (`VIEW DEFINITION`),
  evidence-custody immutability, frontend tab race/XSS, real audit-chain
  verification state, overview first-load race.
- `database/sql-server/06-upgrade-2026-12-31.sql`: idempotent patch for
  existing installs. Scripts guard against running in the wrong database.
- COMPLETE-SETUP-GUIDE.md: all setup paths (Docker, Windows SSMS, demo),
  prerequisites, configuration reference, verification checklist,
  screenshots/diagrams, step-by-step troubleshooting, references.
- Verified live on the owner's SQL Server 2025: 41 tables, RLS policies 3,
  audit chain intact, all console tabs loading from `SIEM_DB`.

## 1.1.0 — 2026-12-31

- Complete local setup (`local/`): Docker Compose runs SQL Server 2022, installs
  the full 40-table schema into `SIEM_DB`, and serves the console at
  http://localhost:3000. All online deployments removed; local-only.
- Demo rule: console data always comes from the database when connected;
  in-memory demo data only while no database is available; app tables start empty.
- Audit fixes: async error handling, XSS escaping, DB reconnect/fallback,
  idempotent db-init, localhost-only ports, corrected verification counts
  (24 checks, 12 refusals), docs/licence consistency.

## 1.0.0 — 2026-12-30

- Finalized Microsoft SQL Server (T-SQL) schema: 40 tables, 312 columns, 65 foreign keys,
  83 CHECK constraints, 25 triggers, 7 stored procedures, 5 views, 77 indexes.
- Live-verified end to end on Microsoft SQL Server 2025: database creation, schema, seed,
  tests, queries and optional advanced file all exited successfully; test suite reported
  ALL TESTS PASSED (24 checks, 12 negative cases refused by the database).
- Depth testing found and fixed 17 defects before finalisation, including 19 foreign-key
  columns without leading indexes (now 65/65 coverage), index key-length limits, multiple
  cascade paths, trigger self-update recursion and a stale-variable ingestion bug.
- Detailed ERD generated directly from the schema (40 tables, 312 columns, PK/FK/UQ),
  with structural analysis (hub tables, dependency layers, module coupling).
- Project proposal (full) and concise 2-page proposal, matching the finalized schema exactly.
- Working SIEM web console built on the schema (dashboard, events, alerts, incidents,
  assets, detection, IOCs, evidence, RBAC, audit chain verification, outbox, policies).
