/* ============================================================================
   06-upgrade-2026-12-31.sql — idempotent patch for EXISTING SIEM_DB installs
   (depth-audit fixes). Safe to run more than once. Fresh installs get all
   of this from 01-schema.sql and do not need this script.

   Fixes:
     1. GRANT VIEW DEFINITION so sys.* catalog counts (RLS policies,
        indexes, triggers) report correctly for the app login.
     2. DENY UPDATE/DELETE on EvidenceCustody (chain of custody append-only).
     3. usp_TransitionIncident sets ClosedAtUtc so closing an incident no
        longer trips CK_Incidents_ClosedConsistency.
   ============================================================================ */
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run this script in SIEM_DB.', 1;
GO

GRANT VIEW DEFINITION ON SCHEMA::siem TO siem_app, siem_readonly, siem_auditor;
DENY UPDATE, DELETE ON siem.EvidenceCustody TO siem_app;
GRANT EXECUTE ON TYPE::siem.AlertIdList TO siem_app;
GO

CREATE OR ALTER PROCEDURE siem.usp_TransitionIncident
    @IncidentId bigint,
    @NewStatus varchar(15),
    @RootCause nvarchar(max) = NULL,
    @ExpectedRowVer binary(8) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    UPDATE siem.Incidents
    SET Status = @NewStatus,
        RootCause = ISNULL(@RootCause, RootCause),
        -- CK_Incidents_ClosedConsistency: closed requires ClosedAtUtc,
        -- every other status (incl. reopened) requires it NULL.
        ClosedAtUtc = CASE WHEN @NewStatus = 'closed'
                           THEN ISNULL(ClosedAtUtc, SYSUTCDATETIME()) ELSE NULL END
    WHERE IncidentId = @IncidentId
      AND (@ExpectedRowVer IS NULL OR RowVer = @ExpectedRowVer);
    IF @@ROWCOUNT = 0
        THROW 50022, 'Incident not found or was modified concurrently (rowversion mismatch).', 1;
END;
GO

PRINT 'Upgrade 2026-12-31 applied (VIEW DEFINITION, custody DENY, transition ClosedAtUtc).';
GO
