# Deployment — Complete Local Setup

This project runs **completely locally**. There is no cloud deployment.

## One command

Prerequisite: Docker Desktop (free).

```powershell
cd local
.\start-local.ps1
```

Or:

```bash
cd local
docker compose up --build
```

## What runs locally

| Piece | Local address |
|---|---|
| SIEM console (frontend + API) | http://localhost:3000 |
| SQL Server 2022 (Developer) | `localhost,1433` |
| Full 40-table advanced schema | database `SIEM_DB` (auto-installed) |
| Console data | database `SIEM_DB` (real 40-table schema, seeded) |

Full guide: [local/README-LOCAL.md](../local/README-LOCAL.md)

## Verify

```sql
USE SIEM_DB;
SELECT COUNT(*) AS tables_count FROM sys.tables;  -- 41 incl. temporal history
```

Run `database/sql-server/04-tests.sql` against `SIEM_DB` — it must end with
`ALL TESTS PASSED`.
