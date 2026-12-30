# Changelog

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
  ALL TESTS PASSED (23 checks, 12 negative cases refused by the database).
- Depth testing found and fixed 17 defects before finalisation, including 19 foreign-key
  columns without leading indexes (now 65/65 coverage), index key-length limits, multiple
  cascade paths, trigger self-update recursion and a stale-variable ingestion bug.
- Detailed ERD generated directly from the schema (40 tables, 312 columns, PK/FK/UQ),
  with structural analysis (hub tables, dependency layers, module coupling).
- Project proposal (full) and concise 2-page proposal, matching the finalized schema exactly.
- Working SIEM web console built on the schema (dashboard, events, alerts, incidents,
  assets, detection, IOCs, evidence, RBAC, audit chain verification, outbox, policies).
