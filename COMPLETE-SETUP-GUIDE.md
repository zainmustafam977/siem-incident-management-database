# Complete Setup Guide — Cybersecurity SIEM & Incident Management Database

Everything needed to install, configure, verify, update and troubleshoot this
project on your own machine, step by step. No cloud account is required: the
database, the API and the console all run locally.

> **New here?** Pick one path and follow it top to bottom:
> **Option A (Docker)** is the fastest. **Option B (SQL Server + SSMS)** is the
> path used to develop and verify this project on Windows. **Option C
> (demo only)** needs nothing but Node.js.

## Table of contents

1. [What this project is](#1-what-this-project-is)
2. [Prerequisites](#2-prerequisites)
3. [Option A — Docker (one command)](#3-option-a--docker-one-command)
4. [Option B — Windows: SQL Server + SSMS + Node](#4-option-b--windows-sql-server--ssms--node)
5. [Option C — Demo only (no database)](#5-option-c--demo-only-no-database)
6. [Configuration reference (environment variables)](#6-configuration-reference-environment-variables)
7. [Verification checklist](#7-verification-checklist)
8. [Troubleshooting](#8-troubleshooting)
9. [Updating to the latest version](#9-updating-to-the-latest-version)
10. [Security notes](#10-security-notes)
11. [FAQ](#11-faq)

---

## 1. What this project is

A professional-grade **Microsoft SQL Server (T-SQL)** database for the data
layer of a Security Operations Centre (SOC), plus a local web console that
runs against the real schema:

- Log collection and security-event normalisation (partitioned event store)
- MITRE ATT&CK-mapped, versioned detection rules
- Risk-scored alerts with fingerprint deduplication and suppressions
- SLA-bound incident response: lifecycle state machine, timeline, comments
- IOC tracking with sightings, response actions, evidence chain of custody
- Tamper-evident, SHA2-256 hash-chained audit log
- Row-level security, dynamic data masking, least-privilege roles

**Project team**

| Role | Name |
|---|---|
| Group Member 1 | Muhammad Zain — F2023266257 |
| Group Member 2 | Ghulam Abbas — F2023266690 |
| Supervisor | Sir Shahzaib Mushtaq Shah |
| Institution | University of Management and Technology, Lahore — BCS, 7th semester |

**Architecture**

```text
  Log sources / simulator
          |
          v
  +------------------+      usp_IngestEvent       +----------------------+
  |  Browser console | -------------------------> |  Node.js / Express   |
  | localhost:3000   | <------------------------- |  backend/server.js   |
  +------------------+      JSON API (/api/*)     +----------+-----------+
                                                             |
                                              mssql driver,  |  SESSION_CONTEXT
                                              siem_console   |  (UserId, IsAdmin)
                                              login          v
                                                  +----------------------+
                                                  |  SQL Server          |
                                                  |  SIEM_DB, schema     |
                                                  |  siem.* (40 tables)  |
                                                  |  procedures, views,  |
                                                  |  triggers, RLS,      |
                                                  |  hash-chained audit  |
                                                  +----------------------+
```

Data flow inside the database:
**Log Collection → Security Event → Alert → Investigation → Incident → Response → Closure.**

**The demo rule (important):** whenever the database is connected, *all*
console data comes from `SIEM_DB`. In-memory demo data is shown **only**
while no database is available, and nothing demo is ever written into the
database. The badge in the console header always tells you which mode you
are in:

- Green badge **"SQL Server connected · SIEM_DB"** — real database.
- Demo badge — no database reachable; the backend retries every 15 seconds
  and switches automatically when the database appears.

All seed data is fictional and uses documentation IP ranges only
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---

## 2. Prerequisites

| Requirement | Option A (Docker) | Option B (SSMS) | Option C (demo) |
|---|---|---|---|
| Operating system | Windows 10/11, macOS, or Linux | Windows (SSMS is Windows-only) | Any |
| Git | Yes | Yes | Yes |
| Docker Desktop | Yes | No | No |
| SQL Server 2022+ **Developer or Enterprise** | No (runs in Docker) | Yes | No |
| SSMS (SQL Server Management Studio) | Optional | Yes | No |
| Node.js 18+ (20 LTS recommended) | No (runs in Docker) | Yes | Yes |
| RAM | 8 GB recommended (SQL Server container) | 8 GB recommended | 2 GB |
| Free disk | ~6 GB (images + database volume) | ~4 GB | ~200 MB |
| Ports free | 3000 and 1433 | 3000 and 1433 | 3000 |
| Browser | Any modern browser | Any modern browser | Any modern browser |

> **Why Developer/Enterprise edition?** The schema uses temporal history
> retention (`HISTORY_RETENTION_PERIOD`) and compatibility level 160, which
> Express and Standard editions do not support. SQL Server Developer edition
> is free for development and has the full Enterprise feature set. The
> project was live-verified on SQL Server 2025; 2022+ Developer/Enterprise
> works.

**Downloads**

- Git: https://git-scm.com/downloads
- Node.js (LTS): https://nodejs.org
- Docker Desktop: https://www.docker.com/products/docker-desktop/
- SQL Server Developer (free): https://www.microsoft.com/sql-server/sql-server-downloads
- SSMS: https://learn.microsoft.com/sql/ssms/download-sql-server-management-studio-ssms

**Check what you already have** (PowerShell or bash):

```powershell
git --version
node --version        # expect v18.x or higher, v20 LTS recommended
npm --version
docker --version      # Option A only
docker compose version
```

Check SQL Server version inside SSMS (Option B):

```sql
SELECT @@VERSION;     -- expect Microsoft SQL Server 2022 or 2025, Developer/Enterprise
```

Check that ports 3000 and 1433 are free:

```powershell
# PowerShell
Get-NetTCPConnection -LocalPort 3000,1433 -State Listen -ErrorAction SilentlyContinue
```

```bash
# macOS / Linux
lsof -i :3000 -i :1433
```

No output = both ports are free. If something is listening, see
[Troubleshooting: port in use](#port-3000-or-1433-already-in-use).

Clone the repository (all options):

```powershell
git clone https://github.com/zainmustafam977/siem-incident-management-database.git
cd siem-incident-management-database
```

> Clone into a folder you control (for example your Desktop or home folder),
> and clone **once**. Cloning inside an already-cloned folder creates a
> nested `siem-incident-management-database\siem-incident-management-database`
> path, which causes "path not found" confusion later
> (see [Troubleshooting](#path-not-found-or-nested-clone-folder)).

---

## 3. Option A — Docker (one command)

Docker runs SQL Server, installs the full schema + seed, creates the
least-privilege console login, and starts the console. Nothing else to
install.

### Step 1 — Start Docker Desktop

Open Docker Desktop and wait until it reports **"Engine running"**. On
Windows this uses WSL 2; first start can take a minute.

### Step 2 — (Optional) set your own passwords

Local-only defaults exist so the first run works immediately, but you can
override them before the first start:

```powershell
# PowerShell
$env:MSSQL_SA_PASSWORD = "Your-Strong-Sa-Password-1"
$env:SIEM_CONSOLE_PASSWORD = "Your-Strong-Console-Password-1"
```

```bash
# bash
export MSSQL_SA_PASSWORD="Your-Strong-Sa-Password-1"
export SIEM_CONSOLE_PASSWORD="Your-Strong-Console-Password-1"
```

Passwords must satisfy SQL Server's policy: at least 8 characters with
uppercase, lowercase, digits and a symbol. If you skip this step the
defaults are `SiemLocal!2026` (sa) and `SiemConsole!2026` (console) —
**local-only defaults; change them before any non-local use.**

> Note: the SA password is baked into the database volume on first start.
> Changing `MSSQL_SA_PASSWORD` afterwards has no effect until you reset the
> volume (`docker compose down -v`, which deletes the data).

### Step 3 — Start everything

```powershell
cd local
.\start-local.ps1        # Windows helper: starts compose, waits for health, opens the browser
```

Or, on any OS:

```bash
cd local
docker compose up --build
```

First run downloads the SQL Server and Node images (a few minutes,
internet required). What happens automatically:

1. `db` — SQL Server 2022 Developer starts; healthcheck waits for it.
2. `db-init` — runs `00-create-database.sql`, then `01-schema.sql` and
   `02-seed.sql` into `SIEM_DB` (skipped on later starts if schema + seed
   are already installed), then creates login `siem_console` in the
   least-privilege `siem_app` role.
3. `app` — the console API starts, connected as `siem_console`
   (never as `sa`, so row-level security and DENY rules really apply).

### Step 4 — Verify

- Console: http://localhost:3000 — badge must read
  **"SQL Server connected · SIEM_DB"**.
- Health: http://localhost:3000/api/health — expect
  `"ok":true` and `"database":"sqlserver"`.
- SSMS / Azure Data Studio (optional): server `localhost,1433`, login
  `sa`, password from Step 2 (or the default). Database `SIEM_DB` should
  contain schema `siem` with 40 tables (+1 temporal history table).

Then run the [Verification checklist](#7-verification-checklist).

### Step 5 — Stop / reset

```bash
cd local
docker compose down       # stop containers, KEEP the database volume
docker compose down -v    # stop AND DELETE the database volume (fresh start next time)
```

> **Warning:** `down -v` permanently deletes the local `SIEM_DB` data.
> Use it only when you want a clean reinstall.

Ports are published on `127.0.0.1` only, so the console and database are
not reachable from other machines on your network.

---

## 4. Option B — Windows: SQL Server + SSMS + Node

This is the exact path used to install and verify the project live on
Windows 11 with SQL Server 2025 and SSMS. Follow the steps in order; the
two Windows configuration steps (4.2 and 4.3) are the ones that block most
first-time setups.

### 4.1 Prerequisites for this option

- SQL Server 2022+ **Developer or Enterprise** installed (default instance
  `MSSQLSERVER` is fine; other databases already on the instance, e.g. a
  `UniversityDB`, are not touched — everything goes into a new `SIEM_DB`).
- SSMS installed and able to connect to your local instance.
- Node.js 18+ and Git (check with the commands in
  [Prerequisites](#2-prerequisites)).
- Repository cloned, and you are in the repository root folder.

### 4.2 Enable TCP/IP (so Node can reach SQL Server)

By default a local SQL Server may only accept Shared Memory / Named Pipes.
The Node driver connects over TCP, so:

1. Open **SQL Server Configuration Manager**
   (Start menu → "SQL Server Configuration Manager").
2. **SQL Server Network Configuration → Protocols for MSSQLSERVER**.
3. Right-click **TCP/IP → Enable**.
4. **SQL Server Services** → right-click **SQL Server (MSSQLSERVER) →
   Restart**.

Skip this and the backend log shows:
`Failed to connect to localhost:1433 - Could not connect (sequence)`.

### 4.3 Enable mixed-mode authentication (so SQL logins work)

The console uses a SQL login (`siem_console`), not Windows authentication:

1. In SSMS, connect to your instance, right-click the server name in
   Object Explorer → **Properties**.
2. **Security** page → select **SQL Server and Windows Authentication
   mode** → **OK**.
3. Restart the SQL Server service (Configuration Manager, as above, or
   right-click the server in SSMS → **Restart**).

Skip this and the backend log shows:
`Login failed for user 'siem_console'`.

### 4.4 Run the database scripts in SSMS (in order)

Open each file in SSMS (**File → Open → File**), confirm the database
dropdown / context as noted, and press **F5**. Run them **in this order**:

| # | File | Database context | What it does |
|---|---|---|---|
| 1 | `database/sql-server/00-create-database.sql` | `master` | Creates `SIEM_DB` with FULL recovery, Read Committed Snapshot, Query Store, compatibility 160. Safe if `SIEM_DB` already exists (existing databases are not reconfigured). |
| 2 | `database/sql-server/01-schema.sql` | `SIEM_DB` | The full schema: 40 tables, constraints, triggers, procedures, views, RLS, roles. |
| 3 | `database/sql-server/02-seed.sql` | `SIEM_DB` | Fictional demo story created through the real procedures (P1 malware incident, P2 brute-force incident, alerts, assets, IOCs…). |
| 4 | `database/sql-server/04-tests.sql` | `SIEM_DB` | Test suite. Must end with **`ALL TESTS PASSED`** (24 checks, including 12 invalid operations the database itself refuses). |
| 5 | `database/sql-server/03-queries.sql` | `SIEM_DB` | 14 SOC reporting queries — run and read the results. |
| 6 | `database/sql-server/05-advanced-optional.sql` | `SIEM_DB` | Optional: ledger, full-text, CDC/change-tracking and partition-maintenance examples. Safe to run; not required for the console. |

Important details:

- Scripts `01`–`06` **refuse to run outside `SIEM_DB`** by design: they
  `THROW 50030, 'Wrong database: run this script in SIEM_DB.'` if the
  query window targets `master` or another database. If you see that
  error, set the database dropdown (top-left of the query window) to
  `SIEM_DB` and press F5 again. This guard exists so the schema can never
  be installed into the wrong database by accident.
- The schema script is **install-once**: re-running `01-schema.sql` on an
  installed database fails with "already exists" errors. That is expected;
  use the upgrade scripts (Step 4.6) for existing installs instead.
- Every script should finish with **no red errors** in the Messages pane.

### 4.5 Verify the database

In a new SSMS query window against `SIEM_DB`:

```sql
USE SIEM_DB;
SELECT COUNT(*) AS tables_count FROM sys.tables;   -- expect 41 (40 + temporal history)

SELECT IncidentNumber, Title, PriorityCode, Severity, Status
FROM siem.v_OpenIncidents;                          -- expect the seeded P1 and P2 incidents

EXEC siem.usp_VerifyAuditChain;                     -- expect BrokenEntries = 0
```

> The view column is **`PriorityCode`**, not `Priority`. Using `Priority`
> gives `Msg 207, Invalid column name 'Priority'`.

### 4.6 Create the console login and grant access

Run this **once** in SSMS. Choose your own strong password (SQL Server
policy: 8+ characters, upper + lower + digit + symbol — a password like
`00000` is rejected):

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

Why this exact grant:

- The schema already created the least-privilege **`siem_app`** role with
  exactly the grants the console needs (table DML, procedure EXECUTE, and
  `DENY` rules that keep audit/timeline/evidence append-only).
- **Do not** make the console login `db_owner` and do not connect as `sa`:
  owners and sysadmins bypass row-level security, so RLS would become
  decorative. `siem_app` is the correct, honest posture.
- The backend sets `SESSION_CONTEXT` (`UserId`, `IsAdmin=1`) on every
  batch so RLS predicates and the audit actor work.

**Existing installs from before 2026-12-31:** also run the idempotent
upgrade script once (safe to run more than once; fresh installs already
include it):

```text
database/sql-server/06-upgrade-2026-12-31.sql   -- run in SIEM_DB
```

It grants `VIEW DEFINITION` (so catalog counts such as RLS policies report
correctly in the System tab), denies UPDATE/DELETE on `EvidenceCustody`,
and fixes incident closing. See
[Updating](#9-updating-to-the-latest-version).

### 4.7 Configure and start the backend

Open PowerShell in the repository root. If you cloned into a nested folder
by accident, first `cd` into the folder that actually contains `backend\`
(see [Troubleshooting](#path-not-found-or-nested-clone-folder)).

```powershell
cd backend
npm install
$env:DB_SERVER="localhost"
$env:DB_NAME="SIEM_DB"
$env:DB_USER="siem_console"
$env:DB_PASSWORD="<your-strong-password>"
$env:DB_ENCRYPT="false"
npm start
```

Bash equivalent (macOS/Linux with a reachable SQL Server):

```bash
cd backend
npm install
DB_SERVER=localhost DB_NAME=SIEM_DB DB_USER=siem_console \
DB_PASSWORD='<your-strong-password>' DB_ENCRYPT=false npm start
```

Expected log lines:

```text
Connected to SQL Server localhost/SIEM_DB — all data now from database
SIEM API running on port 3000
```

If instead you see `Database not available yet, demo data only until it
connects: ...`, the message after the colon says why (connection, login,
permission, or missing schema). The backend retries every 15 seconds, so
after fixing the cause it connects on its own — no restart needed, though
restarting is fine too. Environment variables live only in that PowerShell
window; a new window needs them set again.

### 4.8 Open the console

Open http://localhost:3000 in your browser. Expected:

- Masthead with team and **Supervisor Sir Shahzaib Mushtaq Shah**.
- Green badge: **"SQL Server connected · SIEM_DB"**.
- 10 tabs: Overview, Alerts, Incidents, Ingestion, Assets, Rules & MITRE,
  IOCs, Access / RBAC, Audit Chain, System.
- Seeded story visible: open alerts, P1 + P2 incidents, audit chain
  **VERIFIED**, log sources healthy.

Then run the [Verification checklist](#7-verification-checklist).

To stop the backend: **Ctrl+C** in its PowerShell window.

---

## 5. Option C — Demo only (no database)

No SQL Server, no Docker — just Node.js:

```powershell
cd backend
npm install
npm start
```

Open http://localhost:3000. Without `DB_SERVER` set, the console serves
the in-memory demo story (same tabs, same shapes) and the badge shows demo
mode. This is for looking around only:

- Demo data is **not** saved anywhere; restarting the backend resets it.
- Nothing demo is ever written into a database.
- If you later start SQL Server and set the `DB_*` variables (Option B,
  Step 4.7), the same console switches to real `SIEM_DB` data
  automatically.

---

## 6. Configuration reference (environment variables)

All configuration is via environment variables; there is no config file to
edit. Backend variables are read by `backend/server.js` and `backend/db.js`;
Docker variables by `local/docker-compose.yml`.

| Variable | Used by | Default | When to change |
|---|---|---|---|
| `PORT` | backend | `3000` | Port 3000 is taken; then open `http://localhost:<PORT>`. |
| `HOST` | backend | `127.0.0.1` | Leave as-is for local use (console has no auth). `0.0.0.0` exposes it to your network — only if you understand that. Docker sets `0.0.0.0` inside the container but publishes on `127.0.0.1` only. |
| `DB_SERVER` | backend | *(unset = demo mode)* | Set to `localhost` (Option B) to use the real database. Docker sets `db`. |
| `DB_NAME` | backend | `SIEM_DB` | Rarely. Legacy `SIEM_APP` is auto-migrated to `SIEM_DB` at startup (logged once) so old setups keep working. |
| `DB_USER` | backend | `sa` | Always set to `siem_console` for real use — never run the console as `sa`/`db_owner` (bypasses RLS). |
| `DB_PASSWORD` | backend | *(unset)* | Password of `DB_USER`, from Step 4.6. |
| `DB_PORT` | backend | `1433` | Your SQL Server listens on a non-default port. |
| `DB_ENCRYPT` | backend | `false` (only `"true"` enables) | Set `"true"` if `DB_SERVER` is a remote server with a valid TLS certificate. Localhost setups use `"false"`. |
| `SIEM_USER_ID` | backend | `1` | Audit/timeline actor recorded for console actions (a `siem.Users` id). |
| `MSSQL_SA_PASSWORD` | Docker | `SiemLocal!2026` | Set before first `docker compose up` to choose the container `sa` password. |
| `SIEM_CONSOLE_PASSWORD` | Docker | `SiemConsole!2026` | Set before first `docker compose up` to choose the container `siem_console` password. |

Setting variables:

```powershell
# PowerShell (current window only)
$env:DB_SERVER="localhost"; $env:DB_NAME="SIEM_DB"
$env:DB_USER="siem_console"; $env:DB_PASSWORD="<your-strong-password>"
$env:DB_ENCRYPT="false"
npm start
```

```bash
# bash (one command)
DB_SERVER=localhost DB_NAME=SIEM_DB DB_USER=siem_console \
DB_PASSWORD='<your-strong-password>' DB_ENCRYPT=false npm start
```

Never commit real passwords to Git. The two Docker defaults above are
documented local-only defaults, not secrets.

---

## 7. Verification checklist

Work through this after any option. Every item should pass.

**Backend / API**

- [ ] Backend log shows `Connected to SQL Server .../SIEM_DB` (Options A/B)
      or the demo line (Option C).
- [ ] http://localhost:3000/api/health returns `"ok":true` and
      `"database":"sqlserver"` (or `"demo"` in Option C).

**Console (http://localhost:3000)**

- [ ] Badge reads **"SQL Server connected · SIEM_DB"** (Options A/B).
- [ ] Overview: KPI tiles show open alerts, open incidents (P1 + P2),
      ingestion EPS, audit chain **VERIFIED** with an entry count.
- [ ] Every tab loads with data and no error card: Alerts, Incidents,
      Ingestion, Assets, Rules & MITRE, IOCs, Access / RBAC,
      Audit Chain, System.
- [ ] System tab shows schema counts (41 tables, 25 triggers, 65 foreign
      keys, RLS policies = 3). If RLS shows 0, run the upgrade script
      (Step 4.6).
- [ ] **Simulator deduplication:** Ingestion tab → run the same scenario
      (e.g. EDR malware) twice. The second run must deduplicate onto the
      existing alert (occurrence count increases) instead of creating a
      duplicate alert.
- [ ] **Audit chain:** Audit Chain tab → **Verify chain** → result is
      intact/verified with 0 broken entries.

**Database (SSMS, Options A/B)**

```sql
USE SIEM_DB;
SELECT COUNT(*) AS tables_count FROM sys.tables;    -- 41
SELECT IncidentNumber, Title, PriorityCode, Severity, Status
FROM siem.v_OpenIncidents;                           -- seeded P1 + P2
SELECT COUNT(*) AS alerts FROM siem.Alerts;
SELECT COUNT(*) AS events FROM siem.SecurityEvents;
EXEC siem.usp_VerifyAuditChain;                      -- BrokenEntries = 0
```

- [ ] `04-tests.sql` ends with **`ALL TESTS PASSED`**.
- [ ] `03-queries.sql` runs without errors and returns SOC report rows.
- [ ] After using the simulator, new rows appear in `siem.SecurityEvents`
      / `siem.Alerts` in SSMS — proving console → database writes are real.

---

## 8. Troubleshooting

Find your symptom. Each entry: what you see, why, and the step-by-step fix.
The first entries are issues actually encountered while setting this project
up live.

### Path not found / nested clone folder

**Symptom:** `cd siem-incident-management-database\backend` →
"Cannot find path ... because it does not exist", or your prompt shows
`...\siem-incident-management-database\siem-incident-management-database>`.

**Cause:** the repo was cloned inside an already-cloned copy, or you are
already in the repo root and tried to `cd` into it again.

**Fix:**

1. Look at your current folder: `Get-Location` (PowerShell) or `pwd`.
2. List what is here: `dir` / `ls`. The repo root contains `backend`,
   `frontend`, `database`, `local`, `README.md`.
3. If you see `backend` in the listing, you are in the root: just
   `cd backend`.
4. If you see another `siem-incident-management-database` folder, `cd`
   into it once and check again.
5. Long term: keep one clone in a short path, e.g.
   `C:\Users\<you>\Desktop\siem-incident-management-database`.

### npm ENOENT: package.json not found

**Symptom:** `npm install` → `ENOENT: no such file or directory, open
'...\package.json'`.

**Cause:** you ran npm in the repo root (or wrong folder). `package.json`
lives in `backend\`.

**Fix:** `cd backend` first (confirm with `dir package.json`), then
`npm install`, then `npm start`.

### Weak password rejected when creating the login

**Symptom:** `CREATE LOGIN` fails with a password-policy error
(e.g. password too short / does not meet complexity), and follow-on
statements then fail because the login was never created.

**Cause:** SQL Server enforces the Windows password policy: 8+ characters
with uppercase, lowercase, digit and symbol. Passwords like `00000` are
rejected.

**Fix:** pick a strong password (for example a passphrase with digits and
a symbol) and re-run the whole Step 4.6 block — it is guarded with
`IF ... IS NULL`, so re-running is safe. Use the same password in
`DB_PASSWORD`.

### Msg 911: Database 'SIEM_APP' does not exist

**Symptom:** `Msg 911, Level 16 ... Database 'SIEM_APP' does not exist.`

**Cause:** an old instruction or script targeted the retired `SIEM_APP`
database. The console now uses **`SIEM_DB`** only.

**Fix:** do not create `SIEM_APP`. Run scripts `00`–`02` to create and
populate `SIEM_DB` (Step 4.4), set `DB_NAME="SIEM_DB"`, and re-run the
grant block in Step 4.6. (A legacy `DB_NAME=SIEM_APP` environment variable
is auto-migrated to `SIEM_DB` by the backend, but SSMS scripts must target
`SIEM_DB` directly.)

### Backend: "Could not connect (sequence)" to localhost:1433

**Symptom:** repeating log line
`Failed to connect to localhost:1433 - Could not connect (sequence)`.

**Cause:** TCP/IP protocol is disabled for the SQL Server instance
(SSMS works via Shared Memory, so the database looks fine).

**Fix:** Step 4.2 — Configuration Manager → Protocols for MSSQLSERVER →
enable **TCP/IP** → restart the SQL Server service. The backend retries
every 15 seconds and connects by itself once TCP is up.

### Backend: "Login failed for user 'siem_console'"

**Symptom:** connection reaches the server but login is rejected.

**Causes, in order:** mixed-mode authentication is off; wrong password in
`DB_PASSWORD`; login/user/grant block (Step 4.6) was not run, or was run
against the wrong database.

**Fix:**

1. Step 4.3 — enable **SQL Server and Windows Authentication mode** and
   restart the service.
2. Confirm `DB_PASSWORD` matches the password from Step 4.6 exactly
   (re-type it; check for stray quotes/spaces).
3. Re-run the Step 4.6 grant block (idempotent) and confirm no errors.
4. Test the login in SSMS: Connect → SQL Server Authentication →
   `siem_console` + password. If SSMS accepts it, the backend will too.

### Console badge says demo although SQL Server is running

**Symptom:** console loads but badge shows demo; data does not match SSMS.

**Cause:** the backend could not connect or could not prove the schema.
It stays in demo and retries every 15 seconds.

**Fix:** read the backend log line after
`Database not available yet, demo data only until it connects:` — it names
the cause:

- *Could not connect (sequence)* → TCP/IP disabled (above).
- *Login failed* → mixed mode / password / grant (above).
- *siem schema not found in SIEM_DB* → scripts `01`/`02` were not run
  (or ran in the wrong database — check for the THROW 50030 guard).
- No log line at all and demo immediately → `DB_SERVER` is not set in
  this terminal window. Set the variables (Step 4.7) and restart.

### Console connected but empty (no alerts/incidents)

**Symptom:** badge says SQL Server connected, KPIs are 0, panels say
"No alerts" / "No incidents".

**Cause:** schema installed but seed not run — tables exist and are empty.
This is the demo rule working correctly: connected = database data only,
and the database is empty.

**Fix:** run `database/sql-server/02-seed.sql` in `SIEM_DB` (Step 4.4),
then refresh the console. Verify in SSMS:
`SELECT COUNT(*) FROM siem.Alerts;` should be greater than 0.

### Ingestion / System tab: "internal error"

**Symptom:** most tabs load, but Ingestion and/or System show
"Could not load ...: internal error"; backend log may show
`Incorrect syntax near the keyword 'rule'`.

**Cause:** an older backend version used the reserved T-SQL keyword `rule`
as a column alias. Fixed in current code.

**Fix:** update (Section 9): `git pull`, restart the backend
(Ctrl+C → `npm start`), hard-refresh the browser (Ctrl+Shift+R).

### System tab shows RLS policies = 0

**Symptom:** System tab schema counts look right except RLS = 0.

**Cause:** the console login cannot see `sys.security_policies` metadata
without `VIEW DEFINITION`. The 3 RLS policies are actually enabled and
filtering; only the count display is wrong on old installs.

**Fix:** run `database/sql-server/06-upgrade-2026-12-31.sql` once in
`SIEM_DB` (Step 4.6), refresh the console. Fresh installs already include
the grant.

### Msg 207: Invalid column name 'Priority'

**Symptom:** a verification query fails with
`Msg 207, Level 16 ... Invalid column name 'Priority'`.

**Cause:** `siem.v_OpenIncidents` exposes the column as `PriorityCode`.

**Fix:** use the exact query from Step 4.5 / Section 7
(`IncidentNumber, Title, PriorityCode, Severity, Status`).

### Script refuses to run: "Wrong database: run this script in SIEM_DB"

**Symptom:** `Msg 50030 ... Wrong database: run this script in SIEM_DB.`

**Cause:** by design — scripts `01`–`06` guard against installing into
`master` or another database (for example an existing `UniversityDB`).

**Fix:** in SSMS, set the query window's database dropdown to `SIEM_DB`
(or add `USE SIEM_DB;` at the top) and press F5 again. Run
`00-create-database.sql` first if `SIEM_DB` does not exist yet.

### Re-running the schema gives "already exists" errors

**Symptom:** second run of `01-schema.sql` (or `02-seed.sql`) fails with
object-already-exists / duplicate-key errors.

**Cause:** the scripts are install-once, not migrations.

**Fix:** do not re-run them on an installed database. For fixes on an
existing install, run the numbered upgrade scripts
(`06-upgrade-2026-12-31.sql`, and any later ones) — they are idempotent.
For a completely fresh start, see
[Reset everything safely](#reset-everything-safely).

### Port 3000 or 1433 already in use

**Symptom:** backend exits with `EADDRINUSE: address already in use
127.0.0.1:3000`, or Docker fails to bind `1433`.

**Fix:**

1. Find the owner:
   `Get-NetTCPConnection -LocalPort 3000 -State Listen` (PowerShell) or
   `lsof -i :3000` (bash). A previous backend window is the usual culprit —
   Ctrl+C it.
2. Or run the console elsewhere: `$env:PORT="3001"; npm start`, then open
   http://localhost:3001.
3. For 1433: a local SQL Server already owns it. Either use Option B
   (that instance), or stop the local SQL Server service before Option A,
   or change the published port in `local/docker-compose.yml`
   (e.g. `"127.0.0.1:1434:1433"`) and connect SSMS to `localhost,1434`.

### git pull conflicts / "your local changes would be overwritten"

**Symptom:** `git pull` refuses because local files differ.

**Fix:** if you did not intentionally edit project files, discard local
changes and pull cleanly:

```powershell
git status                 # see what changed
git stash                  # park local changes safely (recoverable)
git pull
```

If you did edit files you want to keep, commit them on your own branch
first, then pull. Never force-push to `main`.

### Docker Desktop will not start / WSL errors (Windows)

**Symptom:** Docker Desktop stuck on "Starting", WSL 2 errors, or
`docker compose` cannot connect to the daemon.

**Fix:**

1. Update WSL: open PowerShell as Administrator → `wsl --update`, restart.
2. Ensure virtualisation is enabled in BIOS/UEFI and Windows features
   **Virtual Machine Platform** + **Windows Subsystem for Linux** are on.
3. Restart Docker Desktop; wait for "Engine running" before
   `docker compose up`.
4. Still stuck: use Option B (SSMS) or Option C (demo) — neither needs
   Docker.

### start-local.ps1 blocked by execution policy

**Symptom:** `.\start-local.ps1` → "running scripts is disabled on this
system".

**Fix:** allow scripts for your user (one time), or bypass for this run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
# or, single run only:
powershell -ExecutionPolicy Bypass -File .\start-local.ps1
```

Or skip the helper entirely: `docker compose up --build` from `local\`.

### SQL Server service not running

**Symptom:** SSMS cannot connect at all; backend connection refused.

**Fix:** Configuration Manager → SQL Server Services → **SQL Server
(MSSQLSERVER)** → Start (set Start Mode to Automatic). Then re-check
TCP/IP (Step 4.2). The backend reconnects automatically within
15 seconds.

### Windows Firewall prompts / blocked connection

**Symptom:** firewall prompt on first `npm start`, or console unreachable
from another device.

**Fix:** for local use, allow Node.js on **Private** networks when
prompted, or simply use http://localhost:3000 on the same machine —
loopback traffic is not blocked. The backend binds `127.0.0.1` by
default, so other devices cannot reach it unless you set `HOST=0.0.0.0`
(not recommended: the console has no authentication).

### Forgot the sa / siem_console password

**Docker:** the passwords are whatever `MSSQL_SA_PASSWORD` /
`SIEM_CONSOLE_PASSWORD` were on first start (defaults in Section 6).
If changed and forgotten, reset the volume (`docker compose down -v`) and
start fresh — this deletes local data.

**Option B:** connect in SSMS with Windows authentication as an admin and
reset the login:

```sql
ALTER LOGIN siem_console WITH PASSWORD = N'<new-strong-password>';
```

Then update `DB_PASSWORD` and restart the backend. (`sa` can be reset the
same way by a sysadmin; keep it disabled/strong if unused.)

### Reset everything safely

**Docker:** `cd local` → `docker compose down -v` → `docker compose up
--build`. Fresh schema + seed, default (or newly set) passwords.

**Option B:** back up first if the data matters, then in SSMS:

```sql
USE master;
ALTER DATABASE SIEM_DB SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
DROP DATABASE SIEM_DB;
```

Then redo Steps 4.4–4.8. This deletes only `SIEM_DB`; other databases on
the instance are untouched.

**Backend only:** Ctrl+C, delete `backend\node_modules`, `npm install`,
`npm start` — fixes corrupted dependencies.

---

## 9. Updating to the latest version

1. Stop the backend (Ctrl+C). For Docker: `docker compose down`
   (without `-v`, to keep your data).
2. Pull the latest code:

   ```powershell
   cd siem-incident-management-database   # repository root
   git pull
   ```

3. If `database/sql-server/` gained a new numbered upgrade script
   (e.g. `06-upgrade-2026-12-31.sql`), run it once in SSMS against
   `SIEM_DB`. Upgrade scripts are idempotent — running one twice is safe.
   Fresh Docker installs apply everything automatically.
4. Reinstall backend dependencies if `backend/package.json` changed:
   `cd backend; npm install`.
5. Restart: `npm start` (Option B/C) or `docker compose up --build`
   (Option A).
6. Hard-refresh the browser (**Ctrl+Shift+R**) so the new frontend loads.
7. Re-run the [Verification checklist](#7-verification-checklist).

---

## 10. Security notes

- **Local only by design.** The backend binds `127.0.0.1` and Docker
  publishes ports on `127.0.0.1`. There are no cloud deployments.
- **The console has no login screen.** Anyone who can reach the port can
  use it as the console identity. Keep `HOST=127.0.0.1` unless you fully
  understand the exposure of `HOST=0.0.0.0`.
- **Least privilege is real, keep it that way.** The console connects as
  `siem_console` in the `siem_app` role. Connecting as `sa` or making it
  `db_owner` bypasses row-level security and the append-only DENYs.
- **Change default passwords.** The Docker defaults
  (`SiemLocal!2026` / `SiemConsole!2026`) are documented local-only
  defaults. Set `MSSQL_SA_PASSWORD` / `SIEM_CONSOLE_PASSWORD` before
  first start, and choose your own strong `siem_console` password in
  Option B. Never commit real passwords to Git.
- **Fictional data only.** Seed data uses documentation IP ranges and
  invented names. Do not load real production logs into this academic
  setup without a proper security review.
- See [SECURITY.md](SECURITY.md) for reporting issues.

---

## 11. FAQ

**Do I need a cloud account or hosting?**
No. Everything runs on your machine (Docker, local SQL Server, or demo
mode). There are no cloud deployments to configure or pay for.

**Which option should I choose?**
Docker (Option A) for the fastest complete setup. Option B if you already
have SQL Server + SSMS, or want to inspect/run every script yourself —
it is also the best option for a viva/demo on your own laptop. Option C to
just look at the console.

**Why SQL Server Developer/Enterprise only?**
Temporal history retention and compatibility level 160 are
Developer/Enterprise features. Developer edition is free and fully
featured; Express/Standard will fail on those parts of the schema.

**The console shows demo data. Is my database broken?**
Probably just unreachable or unconfigured — see
[Console badge says demo](#console-badge-says-demo-although-sql-server-is-running).
The backend log names the exact cause and retries every 15 seconds.

**Can I run the scripts in my existing database (e.g. UniversityDB)?**
No — by design. Scripts `01`–`06` refuse to run outside `SIEM_DB` so the
schema can never land in the wrong database. `00` creates a dedicated
`SIEM_DB`; your other databases are untouched.

**I already installed an older version. What do I run?**
`git pull`, run any new `database/sql-server/0X-upgrade-*.sql` once in
`SIEM_DB`, restart the backend, hard-refresh. See
[Updating](#9-updating-to-the-latest-version).

**What happened to SIEM_APP?**
Retired. Earlier console versions used a small 5-table `SIEM_APP`
database; the console now runs on the full `SIEM_DB` schema. A legacy
`DB_NAME=SIEM_APP` is auto-migrated to `SIEM_DB` at startup. You may drop
`SIEM_APP` if it still exists.

**Does the console write demo data into my database?**
Never. Demo data lives only in backend memory while no database is
available. When connected, all reads and writes go to `SIEM_DB` through
the schema's procedures and constraints.

**How do I prove the database itself enforces the rules?**
Run `04-tests.sql` — 24 checks including 12 invalid operations the
database refuses (state-machine violations, audit tampering, RLS
filtering, and more), ending in `ALL TESTS PASSED`. Then read
`03-queries.sql` and [docs/SCHEMA-ANALYSIS.md](docs/SCHEMA-ANALYSIS.md).

**Where is the ERD / proposal / design rationale?**
[erd/SIEM-ERD-Diagram.svg](erd/SIEM-ERD-Diagram.svg),
[docs/RESEARCH-AND-DESIGN.md](docs/RESEARCH-AND-DESIGN.md),
[docs/SCHEMA-ANALYSIS.md](docs/SCHEMA-ANALYSIS.md),
[docs/VERIFICATION-REPORT.md](docs/VERIFICATION-REPORT.md), and the
`proposal/` generators.

**Something else is wrong. What do I check first?**
Backend log line (it names the cause), badge state (demo vs SQL Server),
then the matching entry in [Troubleshooting](#8-troubleshooting). For
database questions, `SELECT @@VERSION;` and
`SELECT COUNT(*) FROM sys.tables;` in `SIEM_DB` (expect 41) settle most
of them.
