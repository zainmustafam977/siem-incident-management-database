/* ============================================================================
   Cybersecurity SIEM & Incident Management Database — Microsoft SQL Server
   00-create-database.sql  (OPTIONAL: skip if your database already exists,
   e.g. a university lab database — then just run 01-schema.sql in it.)

   Target: SQL Server 2019+ for the core schema; 2022+ recommended
   (ledger option in 05-advanced-optional.sql needs 2022+).
   ============================================================================ */
SET NOCOUNT ON;
GO

IF DB_ID(N'SIEM_DB') IS NULL
BEGIN
    CREATE DATABASE SIEM_DB;
END
GO

-- Full recovery = point-in-time restore from transaction-log backups.
ALTER DATABASE SIEM_DB SET RECOVERY FULL;
GO
-- Read Committed Snapshot: readers use row versions instead of blocking
-- writers (and vice versa) — the right default for a busy SOC workload.
ALTER DATABASE SIEM_DB SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
GO
ALTER DATABASE SIEM_DB SET ALLOW_SNAPSHOT_ISOLATION ON;
GO
-- Query Store: flight recorder for plans/regressions. Enable in production.
ALTER DATABASE SIEM_DB SET QUERY_STORE = ON
    (OPERATION_MODE = READ_WRITE, QUERY_CAPTURE_MODE = AUTO,
     MAX_STORAGE_SIZE_MB = 1024, INTERVAL_LENGTH_MINUTES = 15);
GO
ALTER DATABASE SIEM_DB SET COMPATIBILITY_LEVEL = 160;  -- SQL Server 2022
GO
USE SIEM_DB;
GO
PRINT 'SIEM_DB ready. Now run 01-schema.sql, then 02-seed.sql.';
GO
