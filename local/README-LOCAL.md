# Complete Local Setup

Everything runs on your own machine — no cloud account, no hosting bill.

## What you get

| Piece | Local address |
|---|---|
| SIEM console (frontend + API) | http://localhost:3000 |
| API health | http://localhost:3000/api/health |
| SQL Server 2022 (Developer) | `localhost,1433` |
| Full 40-table schema database | `SIEM_DB` (schema + seed auto-installed) |
| App core-tables database | `SIEM_APP` (auto-created by the backend) |

## Prerequisite

Docker Desktop (free): https://www.docker.com/products/docker-desktop/

## Start (one command)

Windows PowerShell, from this `local/` folder:

```powershell
.\start-local.ps1
```

Or anywhere with Docker:

```bash
cd local
docker compose up --build
```

First run downloads the SQL Server and Node images (a few minutes).
Then open http://localhost:3000.

## Login for SSMS / Azure Data Studio

- Server: `localhost,1433`
- User: `sa`
- Password: `SiemLocal!2026` (local-only default — change it in
  `docker-compose.yml` via the `MSSQL_SA_PASSWORD` environment variable)

## Verify the full schema

```sql
USE SIEM_DB;
SELECT COUNT(*) AS tables_count FROM sys.tables;   -- 41 incl. temporal history
```

Run `database/sql-server/04-tests.sql` against `SIEM_DB` — it must end with
`ALL TESTS PASSED`.

## Stop / reset

```bash
docker compose down          # stop, keep data
docker compose down -v       # stop and delete the database volume
```

## No Docker? Run the app alone (demo data)

```bash
cd backend && npm install && npm start   # http://localhost:3000
```

Point it at an existing local SQL Server instead:

```bash
DB_SERVER=localhost DB_NAME=SIEM_APP DB_USER=sa DB_PASSWORD=<your-password> npm start
```
