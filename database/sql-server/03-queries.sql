SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
/* SOC operational queries — SQL Server. Run after 01 + 02.
   Set session context first so RLS and audit actor work as the app would. */
EXEC sys.sp_set_session_context @key = N'UserId', @value = 1;
EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 1;
GO

-- Safety guard: these scripts target SIEM_DB only. Running them in the
-- wrong database (e.g. master or a lab DB) must fail loudly, not half-install.
IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run 00-create-database.sql first, then run this script in SIEM_DB.', 1;
GO

-- 1. Open alert queue, highest risk first (filtered covering index)
SELECT AlertId, Title, Severity, RiskScore, RiskBand, Status, OccurrenceCount,
       Hostname, AssignedAnalyst, FirstSeenAtUtc, LastSeenAtUtc
FROM siem.v_OpenAlertQueue ORDER BY RiskScore DESC;

-- 2. Open incidents with SLA breach flags
SELECT IncidentNumber, Title, Category, PriorityCode, Severity, Status,
       AssignedAnalyst, DetectedAtUtc, ResponseDueAtUtc, ResolutionDueAtUtc,
       IsResponseSlaBreached, IsResolutionSlaBreached
FROM siem.v_OpenIncidents ORDER BY PriorityCode, DetectedAtUtc;

-- 3. Assets with the highest current risk
SELECT AssetId, Hostname, Criticality, IsInternetFacing, OpenAlerts,
       OpenIncidents, OpenVulnerabilities, HighestAlertRisk
FROM siem.v_AssetRisk ORDER BY OpenIncidents DESC, HighestAlertRisk DESC;

-- 4. Top external source IPs (columnstore-friendly aggregation)
SELECT TOP (10) SourceIp, COUNT_BIG(*) AS EventCount,
       SUM(CASE WHEN SeverityId >= 4 THEN 1 ELSE 0 END) AS SeriousEvents
FROM siem.SecurityEvents
WHERE SourceIp IS NOT NULL
GROUP BY SourceIp
ORDER BY SeriousEvents DESC, EventCount DESC;

-- 5. Alert volume by detection rule and status
SELECT r.Name AS RuleName, a.Status, COUNT_BIG(*) AS Alerts
FROM siem.Alerts a
LEFT JOIN siem.DetectionRules r ON r.RuleId = a.RuleId
GROUP BY r.Name, a.Status
ORDER BY Alerts DESC;

-- 6. Analyst workload
SELECT UserId, FullName, OpenAlerts, OpenIncidents FROM siem.v_AnalystWorkload ORDER BY OpenIncidents DESC, OpenAlerts DESC;

-- 7. Full incident timeline
SELECT i.IncidentNumber, t.CreatedAtUtc, u.FullName AS Actor, t.ActionType, t.Details
FROM siem.IncidentTimeline t
JOIN siem.Incidents i ON i.IncidentId = t.IncidentId
LEFT JOIN siem.Users u ON u.UserId = t.ActorUserId
WHERE i.IncidentId = 1
ORDER BY t.CreatedAtUtc, t.TimelineId;

-- 8. IOCs linked to incidents
SELECT i.IncidentNumber, x.IocType, x.IocValue, x.ThreatType, x.Confidence
FROM siem.IncidentIocs ii
JOIN siem.Incidents i ON i.IncidentId = ii.IncidentId
JOIN siem.Iocs x ON x.IocId = ii.IocId
ORDER BY i.IncidentNumber, x.Confidence DESC;

-- 9. Log sources that need attention (a silent source is a blind spot)
SELECT ls.SourceType, ls.VendorProduct, a.Hostname, ls.Status, ls.LastEventAtUtc
FROM siem.LogSources ls
LEFT JOIN siem.Assets a ON a.AssetId = ls.AssetId
WHERE ls.Status <> 'healthy'
ORDER BY ls.LastEventAtUtc;

-- 10. MTTR / response time by priority
SELECT PriorityCode, ClosedIncidents, AvgResolutionHours, AvgResponseMinutes
FROM siem.v_IncidentMttr ORDER BY PriorityCode;

-- 11. Temporal: what did this asset look like yesterday?
-- (relative date: FOR SYSTEM_TIME AS OF needs a literal, so build it dynamically)
DECLARE @AsOf datetime2(3) = DATEADD(day, -1, SYSUTCDATETIME());
DECLARE @TemporalSql nvarchar(max) = N'
SELECT AssetId, Hostname, Status, SeverityId, ValidFromUtc, ValidToUtc
FROM siem.Assets FOR SYSTEM_TIME AS OF ''' + CONVERT(varchar(30), @AsOf, 126) + N'''
WHERE AssetId = 2;';
EXEC sys.sp_executesql @TemporalSql;

-- 12. JSON extraction through the persisted computed column + its index
SELECT EventTimeUtc, EventType, NormalizedAction, Message
FROM siem.SecurityEvents
WHERE NormalizedAction = 'login'
ORDER BY EventTimeUtc DESC;

-- 13. Audit chain verification (0 broken = history untampered)
EXEC siem.usp_VerifyAuditChain;

-- 14. Partition map: which monthly partitions hold how many event rows?
SELECT p.partition_number, p.rows,
       prv_left.value AS RangeFrom, prv_right.value AS RangeTo
FROM sys.partitions p
JOIN sys.indexes ix ON ix.object_id = p.object_id AND ix.index_id = p.index_id
LEFT JOIN sys.partition_range_values prv_left
       ON prv_left.function_id = (SELECT function_id FROM sys.partition_functions WHERE name = 'pf_SiemMonthly')
      AND prv_left.boundary_id = p.partition_number - 1
LEFT JOIN sys.partition_range_values prv_right
       ON prv_right.function_id = (SELECT function_id FROM sys.partition_functions WHERE name = 'pf_SiemMonthly')
      AND prv_right.boundary_id = p.partition_number
WHERE p.object_id = OBJECT_ID('siem.SecurityEvents') AND ix.index_id <= 1
ORDER BY p.partition_number;
GO
