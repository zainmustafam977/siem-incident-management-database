# Deployment Guide

How to deploy this project reliably, from a university demo to a production SOC platform.

## What is being deployed

| Piece | What it is | Where it runs today |
|---|---|---|
| Database | Microsoft SQL Server schema (`database/sql-server/`) | Scripts in this repo; live-verified on SQL Server 2025 |
| Web console | SIEM dashboard/app on the schema | Hosted Muse Space `siem-incident-management-console` |
| Documentation | Proposal, ERD, analysis | This repository |

> Honest boundary: the current web console runs on its hosted app backend with demo data
> modelled on the schema. A production deployment connects a real API layer to a real
> SQL Server instance (Option B below).

## Option A — Demo / university submission (recommended now, lowest cost)

1. **Code:** this public GitHub repository.
2. **Web console:** share the hosted Space link (Share link in the Space) — no server to maintain.
3. **Database demo:** SQL Server Express/Developer on a laptop, or Docker:
   `docker run -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='<strong-password>' -p 1433:1433 mcr.microsoft.com/mssql/server:2022-latest`
   then run `00 → 01 → 02 → 04` in order; `04-tests.sql` must end with `ALL TESTS PASSED`.

Reliable because: nothing to patch, nothing to pay for, and the exact scripts that were
live-verified are what runs.

## Option B — Production (real users, real logs)

```text
Users ──HTTPS──> Web app (Azure Container Apps / App Service)
                      │
                      │  managed identity, TLS
                      ▼
                 API layer (auth, RBAC, SESSION_CONTEXT for RLS)
                      │
                      ▼
                 Azure SQL Database (serverless → provisioned as load grows)
                      │
        Key Vault (secrets) · automated backups + PITR · firewall/private endpoint
        GitHub Actions CI (static audit + tests) → staged deploys
```

1. **Database:** Azure SQL Database. It is the same T-SQL engine family the schema targets;
   partitioning, columnstore, temporal tables, RLS and masking are supported. Start
   serverless (auto-pause saves cost), move to provisioned/vCore when ingestion is continuous.
   Enable automated backups with point-in-time restore and geo-redundant backup storage.
2. **Schema deploy:** run `01-schema.sql` then `02-seed.sql` (seed only for demo tenants)
   through CI with a migration identity; never hand-edit production.
3. **API layer:** a small backend (Node/.NET) that authenticates users, sets
   `SESSION_CONTEXT('DepartmentId', …)` so row-level security applies, and calls the
   stored procedures (`usp_IngestEvent`, `usp_CreateAlert`, `usp_TransitionIncident`, …)
   instead of ad-hoc writes.
4. **Web app:** containerised frontend on Azure Container Apps (scale to zero for demo,
   min replicas for production), custom domain + managed TLS certificate.
5. **Secrets:** Azure Key Vault + managed identities. No connection-string passwords in code,
   repo or environment files.
6. **Network:** database firewall default-deny; allow only the app's outbound IPs or use a
   private endpoint. Never expose SQL Server to the public internet.
7. **CI/CD:** GitHub Actions runs `tests/static_audit.py` and the SQL test suite against a
   throwaway SQL Server container on every pull request; deploy to staging, smoke-test,
   then production.
8. **Operations:** Azure Monitor alerts (DTU/vCore, storage, failed logins), audit-chain
   verification job (`usp_VerifyAuditChain`) on a schedule, partition maintenance monthly,
   restore drill quarterly.

## Option C — Self-hosted on your own cloud VM

SQL Server in Docker on an ARM/AMD VM with at least 4 GB RAM (the 1 GB micro instances are
too small for SQL Server), Caddy/Nginx reverse proxy with automatic HTTPS, WireGuard-only
admin access, nightly encrypted backups off-box, and fail2ban. Cheapest cash cost, highest
maintenance responsibility — patching, backups and uptime are yours.

## Recommendation

- **Now:** Option A — public repo + shared web console + local/Docker SQL Server demo.
- **When real users/logs arrive:** Option B — Azure SQL + Container Apps + Key Vault + CI/CD.
  It is the reliable path because backups, patching, TLS and scaling are managed, and the
  schema was designed for exactly this engine.
- Avoid Option C unless cost is the overriding constraint and someone owns operations.
