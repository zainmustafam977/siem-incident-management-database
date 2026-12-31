# Complete Local Setup

Everything runs on your own machine — no cloud account, no hosting bill.

> **Full step-by-step guide for all users** (prerequisites, Docker, Windows
> SSMS path, demo mode, configuration reference, verification checklist and
> troubleshooting for every common issue):
> **[../COMPLETE-SETUP-GUIDE.md](../COMPLETE-SETUP-GUIDE.md)**

## What you get

| Piece | Local address |
|---|---|
| SIEM console (frontend + API) | http://localhost:3000 |
| API health | http://localhost:3000/api/health |
| SQL Server (Developer) | `localhost,1433` |
| Full 40-table schema database | `SIEM_DB` (schema + seed) |

The local console is at parity with the Muse Space — Overview, Alerts,
Incidents, Ingestion, Assets, Rules & MITRE, IOCs, Access/RBAC, Audit Chain
and System tabs — and every tab reads the **real `SIEM_DB` schema** (views
`v_OpenAlertQueue`, `v_OpenIncidents`, `v_AssetRisk`, `v_AnalystWorkload`,
`v_IncidentMttr`). Mutations go through the schema's stored procedures
(`usp_IngestEvent`, `usp_CreateAlert`, `usp_CreateIncidentFromAlerts`,
`usp_TransitionIncident`, `usp_AssignIncident`, `usp_VerifyAuditChain`), so
state machines, SLA triggers, timeline/outbox writes and the hash-chained
audit all behave exactly as designed.

> **Migration note:** earlier versions of the console used a separate
> 5-core-table `SIEM_APP` database. That is retired. `DB_NAME` now defaults
> to `SIEM_DB`; a legacy `DB_NAME=SIEM_APP` is automatically migrated to
> `SIEM_DB` at startup (logged). The old API paths (`/api/alerts`,
> `/api/incidents`, `/api/events`, `/api/assets`, `/api/dashboard`,
> `/api/simulate`, status/transition posts) keep working with expanded
> fields. The console story comes from
> `database/sql-server/02-seed.sql` in `SIEM_DB`.

Demo rule (unchanged): demo data is shown **only** while no database is
available. Whenever the database is connected, all data comes from `SIEM_DB`
and nothing demo is ever written into it.

## Option A — Docker (one command)

Prerequisite: Docker Desktop (free): https://www.docker.com/products/docker-desktop/

Windows PowerShell, from this `local/` folder:

```powershell
.\start-local.ps1
```

Or anywhere with Docker:

```bash
cd local
docker compose up --build
```

First run downloads the SQL Server and Node images (a few minutes). The
`db-init` service installs the full schema + seed into `SIEM_DB`, then the
app connects to it. Open http://localhost:3000.

SSMS / Azure Data Studio login: server `localhost,1433`, user `sa`,
password `SiemLocal!2026` (local-only default — change it in
`docker-compose.yml` via the `MSSQL_SA_PASSWORD` environment variable).

Stop / reset:

```bash
docker compose down          # stop, keep data
docker compose down -v       # stop and delete the database volume
```

## Option B — Existing local SQL Server + SSMS (no Docker)

1. In SSMS, run against your local instance, in order:
   `database/sql-server/00-create-database.sql`, `01-schema.sql`,
   `02-seed.sql` (creates and populates `SIEM_DB`). Optionally verify with
   `04-tests.sql` — it must end with `ALL TESTS PASSED`.
2. Create the console login and give it access to `SIEM_DB` — **run this
   once in SSMS** (choose your own strong password; the schema already
   created the least-privilege `siem_app` role with exactly the grants the
   console needs, including procedure EXECUTE and the append-only DENYs):

   ```sql
   USE master;
   GO
   IF SUSER_ID(N'siem_console') IS NULL
       CREATE LOGIN siem_console WITH PASSWORD = N'<your-strong-password>';
   GO
   USE SIEM_DB;
   GO
   IF DATABASE_PRINCIPAL_ID(N'siem_console') IS NULL
       CREATE USER siem_console FOR LOGIN siem_console;
   ALTER ROLE siem_app ADD MEMBER siem_console;
   GO
   ```

   Existing installs from before 2026-12-31 should also run
   `database/sql-server/06-upgrade-2026-12-31.sql` once (idempotent).
   Note: scripts `01`–`05` refuse to run outside `SIEM_DB` by design.

   Do **not** make the console login `db_owner`: owners bypass row-level
   security. The backend sets `SESSION_CONTEXT` (`UserId`, `IsAdmin=1`) on
   every batch so RLS predicates, audit actor and timeline actor work.
3. Make sure SQL Server accepts TCP + SQL logins (the two usual blockers):
   - SQL Server Configuration Manager → Protocols for MSSQLSERVER →
     **TCP/IP: Enable**, then restart the SQL Server service.
   - SSMS → server Properties → Security → **SQL Server and Windows
     Authentication mode**, then restart the service.
4. Run the backend (Node 18+):

   ```powershell
   cd backend
   npm install
   $env:DB_SERVER="localhost"; $env:DB_NAME="SIEM_DB"
   $env:DB_USER="siem_console"; $env:DB_PASSWORD="<your-password>"
   $env:DB_ENCRYPT="false"
   npm start
   ```

   Bash equivalent:

   ```bash
   cd backend && npm install
   DB_SERVER=localhost DB_NAME=SIEM_DB DB_USER=siem_console \
   DB_PASSWORD=<your-password> DB_ENCRYPT=false npm start
   ```

5. Open http://localhost:3000 — the badge must read
   **"SQL Server connected · SIEM_DB"** and the tabs must show the seeded
   P1 malware / P2 brute-force story. If the badge says demo, the backend
   log line says why (connection, login, permission or missing schema) and
   it retries every 15 seconds.

Environment variables are unchanged: `DB_SERVER`, `DB_NAME` (default
`SIEM_DB`), `DB_USER`, `DB_PASSWORD`, `DB_ENCRYPT`, optional `DB_PORT`,
`PORT`, `HOST` (default `127.0.0.1`; set `0.0.0.0` only if you
understand the console has no auth), and `SIEM_USER_ID` (audit/timeline actor, default `1`).

## Verify the full schema

```sql
USE SIEM_DB;
SELECT COUNT(*) AS tables_count FROM sys.tables;   -- 41 incl. temporal history
SELECT * FROM siem.v_OpenIncidents;
EXEC siem.usp_VerifyAuditChain;                    -- BrokenEntries = 0
```

## No database at all? Demo mode

```bash
cd backend && npm install && npm start   # http://localhost:3000
```

Without `DB_SERVER` the console serves the in-memory demo story only, and
switches to real data automatically once a database becomes available.

## Console parity (complete local = Space, on SIEM_DB)

The local console now matches the Muse Space feature-for-feature, backed by
the real `SIEM_DB` schema instead of hosted demo storage:

- **Tabs:** Overview, Alerts, Incidents, Ingestion, Assets, Rules & MITRE,
  IOCs, Access / RBAC, Audit Chain, System — with search, status/severity
  filters and pagination on every list.
- **Alerts:** acknowledge / assign / escalate / close with disposition,
  multi-select create-incident-from-alerts, alert detail with linked events
  and matching suppressions.
- **Incident dossier:** timeline (append notes), comments, linked
  alerts/assets/IOCs (link more), response actions (add + status), evidence
  collection (metadata + SHA-256), legal-hold toggle, chain-of-custody
  transfers. Manual incident creation included.
- **Ingestion:** simulator (malware / brute force / exfiltration / phishing)
  with active-suppression enforcement, manual ingestion via
  `usp_IngestEvent`, log-source health toggle, ingestion batches.
- **Assets / Rules / IOCs:** asset dossier (IP history, groups,
  vulnerabilities), rule detail (version history + publish new version,
  suppressions add/remove), IOC sightings + activate/deactivate.
- **RBAC:** users with department (RLS) access, roles × permissions matrix,
  departments. Identity changes stay admin work — the schema DENYs them to
  `siem_app`, so the console shows them read-only with that note.
- **System:** live schema counts, partitions, migrations, SLA / retention /
  severity policies (policy edits are admin work in the DB; the console
  attempts them and surfaces the permission error honestly), MTTR, evidence,
  suppressions, vulnerability and asset-group catalogues.
- **Demo rule unchanged:** demo data only while the database is unavailable;
  every tab works in demo with the same shapes. When connected, all data
  comes from `SIEM_DB` and mutations use stored procedures where they exist
  (`usp_IngestEvent`, `usp_CreateAlert`, `usp_CreateIncidentFromAlerts`,
  `usp_TransitionIncident`, `usp_AssignIncident`, `usp_VerifyAuditChain`).
