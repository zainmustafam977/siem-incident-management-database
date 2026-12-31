/* ============================================================================
   OPTIONAL advanced SQL Server features. Each block is independent — read the
   notes, enable only what your edition / environment supports.
   ============================================================================ */
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

-- Safety guard: these scripts target SIEM_DB only. Running them in the
-- wrong database (e.g. master or a lab DB) must fail loudly, not half-install.
IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run 00-create-database.sql first, then run this script in SIEM_DB.', 1;
GO

/* ----------------------------------------------------------------------------
   1. LEDGER (SQL Server 2022+): engine-level tamper evidence.
   An append-only ledger table cannot be updated/deleted even by a DBA, and
   its hashes can be verified against database digests stored externally.
   WARNING: a table becomes a ledger table permanently at creation.
   Use this INSTEAD of (or alongside) siem.AuditLog if your edition supports
   it and you can store digests in trusted external storage — without external
   digests, ledger proves much less.
   ---------------------------------------------------------------------------- */
/*
IF SCHEMA_ID(N'audit') IS NULL EXEC (N'CREATE SCHEMA audit');
GO
CREATE TABLE audit.LedgerAuditLog
(
    AuditId      bigint IDENTITY(1,1) NOT NULL,
    ActorUserId  bigint NULL,
    EntityType   varchar(50) NOT NULL,
    EntityId     bigint NOT NULL,
    Action       varchar(20) NOT NULL,
    DetailsJson  nvarchar(max) NULL,
    CreatedAtUtc datetime2(3) NOT NULL CONSTRAINT DF_LedgerAudit_Created DEFAULT SYSUTCDATETIME()
)
WITH (LEDGER = ON (APPEND_ONLY = ON));
GO
-- Verification (needs a previously saved digest file):
-- EXEC sys.sp_verify_database_ledger @digest_locations = N'...';
*/

/* ----------------------------------------------------------------------------
   2. FULL-TEXT SEARCH over incident/alert text (needs Full-Text component).
   ---------------------------------------------------------------------------- */
/*
IF NOT EXISTS (SELECT 1 FROM sys.fulltext_catalogs WHERE name = 'ft_Siem')
    CREATE FULLTEXT CATALOG ft_Siem AS DEFAULT;
CREATE FULLTEXT INDEX ON siem.Incidents (Title, Description, RootCause)
    KEY INDEX PK_Incidents ON ft_Siem;
CREATE FULLTEXT INDEX ON siem.Alerts (Title, ClosureReason)
    KEY INDEX PK_Alerts ON ft_Siem;
-- Example: SELECT * FROM siem.Incidents WHERE CONTAINS((Title, Description), 'ransomware');
*/

/* ----------------------------------------------------------------------------
   3. PARTITION MAINTENANCE — run monthly (SQL Agent job):
   add next month's boundary before it is needed; archive by SWITCH OUT.
   ---------------------------------------------------------------------------- */
CREATE OR ALTER PROCEDURE siem.usp_MaintainPartitions
    @MonthsAhead int = 3
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Target datetime2(3) =
        DATEADD(month, @MonthsAhead, DATEFROMPARTS(YEAR(SYSUTCDATETIME()), MONTH(SYSUTCDATETIME()), 1));
    DECLARE @MaxBoundary datetime2(3) =
        (SELECT MAX(CONVERT(datetime2(3), value))
         FROM sys.partition_range_values prv
         JOIN sys.partition_functions pf ON pf.function_id = prv.function_id
         WHERE pf.name = 'pf_SiemMonthly');
    WHILE @MaxBoundary < @Target
    BEGIN
        SET @MaxBoundary = DATEADD(month, 1, @MaxBoundary);
        ALTER PARTITION SCHEME ps_SiemMonthly NEXT USED [PRIMARY];
        DECLARE @Sql nvarchar(max) =
            N'ALTER PARTITION FUNCTION pf_SiemMonthly() SPLIT RANGE ('''
            + CONVERT(varchar(30), @MaxBoundary, 126) + N''');';
        EXEC sys.sp_executesql @Sql;
        PRINT 'Added partition boundary ' + CONVERT(varchar(30), @MaxBoundary, 126);
    END
    /* Archival pattern for an expired month (do in a maintenance window):
       1. CREATE TABLE siem.SecurityEvents_Archive_YYYYMM (same shape/indexes)
          ON [PRIMARY];
       2. ALTER TABLE siem.SecurityEvents SWITCH PARTITION n
          TO siem.SecurityEvents_Archive_YYYYMM;
       3. Back up / export the archive table, then DROP it.
       Never DELETE millions of event rows row-by-row. */
END;
GO

/* ----------------------------------------------------------------------------
   4. CHANGE DATA CAPTURE / CHANGE TRACKING (needs SQL Server Agent for CDC).
   Use CDC if a downstream warehouse/SIEM must stream incident changes.
   ---------------------------------------------------------------------------- */
/*
EXEC sys.sp_cdc_enable_db;
EXEC sys.sp_cdc_enable_table @source_schema = 'siem', @source_name = 'Incidents',
     @role_name = NULL, @supports_net_changes = 1;
-- Lighter alternative:
-- ALTER DATABASE CURRENT SET CHANGE_TRACKING = ON (CHANGE_RETENTION = 7 DAYS, AUTO_CLEANUP = ON);
-- ALTER TABLE siem.Incidents ENABLE CHANGE_TRACKING WITH (TRACK_COLUMNS_UPDATED = ON);
*/

/* ----------------------------------------------------------------------------
   5. ENCRYPTION & BACKUP — operational checklist (run by the DBA, not here):
   - Transparent Data Encryption (TDE): encrypts data files at rest.
   - Always Encrypted: protects selected columns even from DBAs (client-side
     keys) — candidate: Users.Email if policy requires it; note it restricts
     querying on encrypted columns.
   - Backups under FULL recovery: full + differential + frequent log backups;
     TEST restores and point-in-time recovery — an untested backup is a hope.
   - Example shape (paths/retention are environment decisions):
     BACKUP DATABASE SIEM_DB TO DISK = N'D:\Backups\SIEM_DB_full.bak'
       WITH COMPRESSION, CHECKSUM, INIT;
     BACKUP LOG SIEM_DB TO DISK = N'D:\Backups\SIEM_DB_log.trn'
       WITH COMPRESSION, CHECKSUM, INIT;
   - Index/statistics maintenance: reorganise/rebuild by fragmentation,
     UPDATE STATISTICS with appropriate sample; watch Query Store for
     regressions after every schema deployment.
   ---------------------------------------------------------------------------- */
PRINT 'Optional features file: review each block before enabling.';
GO
