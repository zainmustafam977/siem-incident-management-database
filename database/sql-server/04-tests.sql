/* ============================================================================
   Test suite — run in SSMS after 01-schema.sql + 02-seed.sql.
   Positive checks print PASS/FAIL; negative checks MUST be refused by the
   database. Mutating tests run inside transactions that roll back, so the
   seed data is left untouched. Expected final line: ALL TESTS PASSED.
   ============================================================================ */
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
EXEC sys.sp_set_session_context @key = N'UserId', @value = 1;
EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 1;
DECLARE @Failures int = 0;

/* ---- Positive behaviour ---- */
IF (SELECT COUNT(*) FROM siem.v_OpenAlertQueue) = 4
    PRINT 'PASS  open alert queue has 4 alerts';
ELSE BEGIN PRINT 'FAIL  open alert queue'; SET @Failures += 1; END;

IF (SELECT COUNT(*) FROM siem.v_OpenIncidents) = 2
    PRINT 'PASS  two open incidents';
ELSE BEGIN PRINT 'FAIL  open incidents'; SET @Failures += 1; END;

IF EXISTS (SELECT 1 FROM siem.Incidents
           WHERE IncidentNumber LIKE 'INC-%' AND ResponseDueAtUtc IS NOT NULL
             AND ResolutionDueAtUtc > ResponseDueAtUtc)
    PRINT 'PASS  incident number auto-generated, SLA deadlines set by trigger';
ELSE BEGIN PRINT 'FAIL  incident number / SLA'; SET @Failures += 1; END;

IF (SELECT COUNT(*) FROM siem.IncidentTimeline) >= 3
    PRINT 'PASS  timeline auto-written by trigger';
ELSE BEGIN PRINT 'FAIL  timeline'; SET @Failures += 1; END;

IF (SELECT COUNT(*) FROM siem.NotificationOutbox WHERE Topic LIKE 'incident.p%.created') = 2
    PRINT 'PASS  P1/P2 outbox notifications queued transactionally';
ELSE BEGIN PRINT 'FAIL  outbox'; SET @Failures += 1; END;

IF EXISTS (SELECT 1 FROM siem.Iocs WHERE IocType = 'domain' AND IocValue = N'example-malicious.test')
    PRINT 'PASS  IOC domain normalised to lowercase';
ELSE BEGIN PRINT 'FAIL  IOC normalisation'; SET @Failures += 1; END;

IF EXISTS (SELECT 1 FROM siem.Alerts WHERE RiskScore = 96 AND RiskBand = 'critical')
    PRINT 'PASS  persisted computed RiskBand';
ELSE BEGIN PRINT 'FAIL  RiskBand'; SET @Failures += 1; END;

/* Idempotent ingestion: same delivery twice = one event. */
DECLARE @EventId bigint, @WasInserted bit;
EXEC siem.usp_IngestEvent 2, N'ssh-1001', '2026-12-30T00:10:00', 'failed_login', 3,
     N'duplicate delivery', 2, '198.51.100.44', NULL, N'admin', 'failure', NULL,
     @EventId OUTPUT, @WasInserted OUTPUT;
IF @WasInserted = 0 AND (SELECT COUNT(*) FROM siem.SecurityEvents) = 5
    PRINT 'PASS  duplicate event ingestion is idempotent';
ELSE BEGIN PRINT 'FAIL  idempotent ingestion'; SET @Failures += 1; END;

/* Temporal history: update an asset, old version must be preserved. */
BEGIN TRANSACTION;
UPDATE siem.Assets SET OperatingSystem = N'Ubuntu 24.04 LTS' WHERE AssetId = 2;
IF EXISTS (SELECT 1 FROM siem.AssetsHistory WHERE AssetId = 2)
    PRINT 'PASS  temporal history preserves previous asset version';
ELSE BEGIN PRINT 'FAIL  temporal history'; SET @Failures += 1; END;
ROLLBACK TRANSACTION;


/* Alert fingerprint upsert: repeat firing increments, never duplicates. */
DECLARE @AlertId bigint, @WasNew bit;
EXEC siem.usp_CreateAlert 1, 1, 2, N'Brute-force attempt against SRV-WEB-01', 4, 85,
     'bf-srv-web-01', 2, @AlertId OUTPUT, @WasNew OUTPUT;
IF @WasNew = 0 AND EXISTS (SELECT 1 FROM siem.Alerts
                           WHERE AlertId = @AlertId AND OccurrenceCount = 2 AND RiskScore = 85)
    PRINT 'PASS  alert fingerprint upsert increments occurrence count';
ELSE BEGIN PRINT 'FAIL  alert fingerprint upsert'; SET @Failures += 1; END;
-- restore seed state for re-runs
UPDATE siem.Alerts SET OccurrenceCount = 1, RiskScore = 82 WHERE AlertId = @AlertId;

/* ---- Negative cases: the database must REFUSE these ---- */
BEGIN TRY
    BEGIN TRANSACTION;
    UPDATE siem.Incidents SET Status = 'recovered' WHERE PriorityCode = 'p2'; -- open -> recovered
    ROLLBACK TRANSACTION;
    PRINT 'FAIL  invalid incident transition was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT 'PASS  invalid incident transition open->recovered refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    BEGIN TRANSACTION;
    UPDATE siem.Incidents SET Status = 'closed' WHERE PriorityCode = 'p1'; -- no root cause
    ROLLBACK TRANSACTION;
    PRINT 'FAIL  closing without root cause was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT 'PASS  closing without root cause refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Alerts (Title, SeverityId, RiskScore, Fingerprint)
    VALUES (N'dup', 4, 50, 'bf-srv-web-01');
    PRINT 'FAIL  duplicate live fingerprint was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  duplicate live alert fingerprint refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    BEGIN TRANSACTION;
    INSERT siem.AssetIpHistory (AssetId, IpAddress, ValidFromUtc)
    VALUES (2, '10.10.9.9', '2026-06-01');  -- overlaps existing primary IP
    ROLLBACK TRANSACTION;
    PRINT 'FAIL  overlapping primary IP was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT 'PASS  overlapping primary IP assignment refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    UPDATE siem.AuditLog SET Action = 'delete' WHERE AuditId = 1;
    PRINT 'FAIL  audit UPDATE was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  audit_log UPDATE refused (append-only): ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    DELETE FROM siem.Evidence WHERE EvidenceId = 1;
    PRINT 'FAIL  evidence DELETE was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  evidence DELETE refused (immutable): ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Users (FullName, Email) VALUES (N'Bad User', N'not-an-email');
    PRINT 'FAIL  invalid email was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  invalid email refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Alerts (Title, SeverityId, RiskScore, Fingerprint)
    VALUES (N'x', 4, 101, 'fp-x');
    PRINT 'FAIL  risk score 101 was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  risk score above 100 refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Vulnerabilities (CveId, Title, SeverityId) VALUES ('CVE-BAD', N'x', 4);
    PRINT 'FAIL  malformed CVE was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  malformed CVE id refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Alerts (AssetId, Title, SeverityId, RiskScore, Fingerprint)
    VALUES (99999, N'x', 2, 1, 'fp-y');
    PRINT 'FAIL  FK violation was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  alert referencing non-existent asset refused (FK): ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.Assets (Hostname, AssetType) VALUES (N'srv-web-01', 'server');
    PRINT 'FAIL  duplicate hostname was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  duplicate hostname (live asset, case-insensitive) refused: ' + ERROR_MESSAGE();
END CATCH;

BEGIN TRY
    INSERT siem.ResponseActions (IncidentId, ActionType, Target, Status)
    VALUES (1, 'block_ip', N'203.0.113.9', 'completed');
    PRINT 'FAIL  completed action without performer was allowed'; SET @Failures += 1;
END TRY BEGIN CATCH
    PRINT 'PASS  completed response action without performer refused: ' + ERROR_MESSAGE();
END CATCH;

/* ---- Row-level security (as a non-owner application user) ---- */
IF DATABASE_PRINCIPAL_ID(N'siem_test_user') IS NULL
    CREATE USER siem_test_user WITHOUT LOGIN;
IF NOT EXISTS (SELECT 1 FROM sys.database_role_members rm
               JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
               JOIN sys.database_principals m ON m.principal_id = rm.member_principal_id
               WHERE r.name = 'siem_app' AND m.name = 'siem_test_user')
    ALTER ROLE siem_app ADD MEMBER siem_test_user;

EXECUTE AS USER = 'siem_test_user';
EXEC sys.sp_set_session_context @key = N'UserId', @value = 2;   -- Ali: departments 1+2
EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 0;
DECLARE @Visible int = (SELECT COUNT(*) FROM siem.Incidents);
REVERT;
EXEC sys.sp_set_session_context @key = N'UserId', @value = 1;
EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 1;
IF @Visible = 1
    PRINT 'PASS  RLS: analyst sees only assigned/department incidents (1 of 2)';
ELSE BEGIN PRINT 'FAIL  RLS visibility, saw ' + CONVERT(varchar(10), @Visible); SET @Failures += 1; END;

/* ---- Audit chain ---- */
CREATE TABLE #Chain (CheckedEntries bigint, BrokenEntries bigint);
INSERT #Chain EXEC siem.usp_VerifyAuditChain;
IF EXISTS (SELECT 1 FROM #Chain WHERE BrokenEntries = 0 AND CheckedEntries > 0)
    PRINT 'PASS  audit hash chain verifies (0 broken)';
ELSE BEGIN PRINT 'FAIL  audit chain'; SET @Failures += 1; END;
DROP TABLE #Chain;

IF @Failures = 0 PRINT 'ALL TESTS PASSED';
ELSE PRINT CONVERT(varchar(10), @Failures) + ' TEST(S) FAILED';
GO

-- Safety guard: these scripts target SIEM_DB only. Running them in the
-- wrong database (e.g. master or a lab DB) must fail loudly, not half-install.
IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run 00-create-database.sql first, then run this script in SIEM_DB.', 1;
GO
