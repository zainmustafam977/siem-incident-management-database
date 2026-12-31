/* ============================================================================
   Cybersecurity SIEM & Incident Management Database — Microsoft SQL Server
   00-create-database.sql  (creates SIEM_DB; scripts 01-05 refuse to run
   in any other database)

   Target: SQL Server 2022+ Developer or Enterprise edition (temporal
   history retention and compatibility level 160 require it; Express/
   Standard will fail on those features).
   Safety: database settings below are applied ONLY when this script
   creates SIEM_DB, or when @ApplySettings is set to 1 explicitly.
   An existing SIEM_DB is never silently reconfigured.
   ============================================================================ */
SET NOCOUNT ON;
GO

DECLARE @ApplySettings bit = 0;  -- set to 1 to (re)apply settings to an existing SIEM_DB
DECLARE @Created bit = 0;
IF DB_ID(N'SIEM_DB') IS NULL
BEGIN
    CREATE DATABASE SIEM_DB;
    SET @Created = 1;
END
IF @Created = 1 OR @ApplySettings = 1
BEGIN
    -- Full recovery = point-in-time restore from transaction-log backups.
    ALTER DATABASE SIEM_DB SET RECOVERY FULL;
    -- Read Committed Snapshot: readers use row versions instead of blocking
    -- writers (and vice versa) — the right default for a busy SOC workload.
    ALTER DATABASE SIEM_DB SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;
    ALTER DATABASE SIEM_DB SET ALLOW_SNAPSHOT_ISOLATION ON;
    -- Query Store: flight recorder for plans/regressions. Enable in production.
    ALTER DATABASE SIEM_DB SET QUERY_STORE = ON
        (OPERATION_MODE = READ_WRITE, QUERY_CAPTURE_MODE = AUTO,
         MAX_STORAGE_SIZE_MB = 1024, INTERVAL_LENGTH_MINUTES = 15);
    ALTER DATABASE SIEM_DB SET COMPATIBILITY_LEVEL = 160;  -- SQL Server 2022
    PRINT 'SIEM_DB created/configured.';
END
ELSE
    PRINT 'SIEM_DB already exists — settings left untouched (set @ApplySettings = 1 to apply).';
GO
USE SIEM_DB;
GO
PRINT 'SIEM_DB ready. Now run 01-schema.sql, then 02-seed.sql.';
GO
