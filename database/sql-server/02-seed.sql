/* Fictional demo data only (documentation IP ranges). Run after 01-schema.sql.
   Times are UTC: 00:10 UTC = 05:10 Pakistan Time. */
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
SET XACT_ABORT ON;
EXEC sys.sp_set_session_context @key = N'UserId', @value = 4;  -- Bilal Hussain, seeded Admin (UserRoles below)
EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 1;
GO

-- Safety guard: these scripts target SIEM_DB only. Running them in the
-- wrong database (e.g. master or a lab DB) must fail loudly, not half-install.
IF DB_NAME() <> N'SIEM_DB'
    THROW 50030, 'Wrong database: run 00-create-database.sql first, then run this script in SIEM_DB.', 1;
GO

BEGIN TRANSACTION;

SET IDENTITY_INSERT siem.Departments ON;
INSERT siem.Departments (DepartmentId, Name, Location) VALUES
 (1, N'Information Security', N'Head Office'),
 (2, N'IT Operations', N'Head Office'),
 (3, N'Finance', N'Head Office');
SET IDENTITY_INSERT siem.Departments OFF;

SET IDENTITY_INSERT siem.Permissions ON;
INSERT siem.Permissions (PermissionId, Code, Description) VALUES
 (1,'alert:view',N'View alerts'), (2,'alert:triage',N'Triage alerts'),
 (3,'incident:create',N'Create incidents'), (4,'incident:assign',N'Assign incidents'),
 (5,'incident:close',N'Close incidents'), (6,'rule:manage',N'Manage detection rules'),
 (7,'evidence:collect',N'Collect evidence'), (8,'audit:view',N'View audit log'),
 (9,'asset:manage',N'Manage assets'), (10,'user:manage',N'Manage users and roles');
SET IDENTITY_INSERT siem.Permissions OFF;

SET IDENTITY_INSERT siem.Roles ON;
INSERT siem.Roles (RoleId, Name, Description, IsSystem) VALUES
 (1,N'Admin',N'Full administration',1),
 (2,N'SOC Analyst',N'Alert triage and investigation',1),
 (3,N'Incident Manager',N'Incident ownership and escalation',1),
 (4,N'Auditor',N'Read-only audit access',1),
 (5,N'Viewer',N'Read-only dashboards',1);
SET IDENTITY_INSERT siem.Roles OFF;

INSERT siem.RolePermissions (RoleId, PermissionId)
SELECT 1, PermissionId FROM siem.Permissions;
INSERT siem.RolePermissions (RoleId, PermissionId)
SELECT 2, PermissionId FROM siem.Permissions
WHERE Code IN ('alert:view','alert:triage','incident:create','evidence:collect');
INSERT siem.RolePermissions (RoleId, PermissionId)
SELECT 3, PermissionId FROM siem.Permissions
WHERE Code IN ('alert:view','alert:triage','incident:create','incident:assign','incident:close','evidence:collect');
INSERT siem.RolePermissions (RoleId, PermissionId)
SELECT 4, PermissionId FROM siem.Permissions WHERE Code IN ('alert:view','audit:view');
INSERT siem.RolePermissions (RoleId, PermissionId)
SELECT 5, PermissionId FROM siem.Permissions WHERE Code IN ('alert:view');  -- Viewer: minimal read-only

SET IDENTITY_INSERT siem.Users ON;
INSERT siem.Users (UserId, FullName, Email, PrimaryDepartmentId) VALUES
 (1,N'Ayesha Khan',N'ayesha.khan@example.local',1),
 (2,N'Ali Raza',N'ali.raza@example.local',1),
 (3,N'Sara Ahmed',N'sara.ahmed@example.local',1),
 (4,N'Bilal Hussain',N'bilal.hussain@example.local',2);
SET IDENTITY_INSERT siem.Users OFF;

INSERT siem.UserRoles (UserId, RoleId) VALUES (1,3),(2,2),(3,2),(4,1);
INSERT siem.UserDepartmentAccess (UserId, DepartmentId) VALUES
 (1,1),(1,2),(1,3),(2,1),(2,2),(3,1),(3,3),(4,1),(4,2),(4,3);

SET IDENTITY_INSERT siem.Assets ON;
INSERT siem.Assets (AssetId, Hostname, AssetType, OperatingSystem, DepartmentId, OwnerUserId, SeverityId, IsInternetFacing) VALUES
 (1,N'FW-EDGE-01','network_device',N'Vendor OS',2,4,5,1),
 (2,N'SRV-WEB-01','server',N'Ubuntu 24.04',2,4,4,1),
 (3,N'SRV-DB-01','database',N'Ubuntu 24.04',3,4,5,0),
 (4,N'WS-FIN-014','workstation',N'Windows 11',3,NULL,3,0),
 (5,N'WS-HR-008','workstation',N'Windows 11',1,NULL,3,0);
SET IDENTITY_INSERT siem.Assets OFF;

INSERT siem.AssetIpHistory (AssetId, IpAddress, ValidFromUtc) VALUES
 (1,'203.0.113.1','2026-01-01'), (2,'10.10.1.10','2026-01-01'),
 (3,'10.10.2.10','2026-01-01'), (4,'10.10.3.14','2026-01-01'), (5,'10.10.3.28','2026-01-01');

SET IDENTITY_INSERT siem.Vulnerabilities ON;
INSERT siem.Vulnerabilities (VulnerabilityId, CveId, Title, CvssScore, SeverityId) VALUES
 (1,'CVE-2026-10001',N'Demo remote code execution in web framework',9.8,5);
SET IDENTITY_INSERT siem.Vulnerabilities OFF;
INSERT siem.AssetVulnerabilities (AssetId, VulnerabilityId) VALUES (2,1);

SET IDENTITY_INSERT siem.LogSources ON;
INSERT siem.LogSources (LogSourceId, AssetId, SourceType, VendorProduct, CollectionMethod, EventsPerSecond) VALUES
 (1,1,'firewall',N'Edge Firewall','syslog',420),
 (2,2,'linux',N'auth.log / journald','agent',35),
 (3,4,'edr',N'Endpoint Agent','agent',8),
 (4,5,'windows',N'Windows Event Log','agent',12),
 (5,NULL,'email_gateway',N'Mail Security','api',55);
SET IDENTITY_INSERT siem.LogSources OFF;

INSERT siem.SlaPolicies (PriorityCode, ResponseMinutes, ContainmentMinutes, ResolutionMinutes) VALUES
 ('p1',15,120,240), ('p2',60,480,1440), ('p3',240,1440,4320), ('p4',1440,4320,10080);

INSERT siem.RetentionPolicies (DataClass, HotDays, ArchiveDays, LegalBasis) VALUES
 ('security_events',180,365,N'Internal policy - review against applicable regulation'),
 ('audit_log',365,2555,N'Internal policy - review against applicable regulation'),
 ('evidence',365,2555,N'Legal hold overrides disposal');

INSERT siem.MitreTechniques (TechniqueId, Name, Tactic) VALUES
 ('T1110',N'Brute Force',N'Credential Access'),
 ('T1204',N'User Execution',N'Execution'),
 ('T1048',N'Exfiltration Over Alternative Protocol',N'Exfiltration'),
 ('T1566',N'Phishing',N'Initial Access');

SET IDENTITY_INSERT siem.DetectionRules ON;
INSERT siem.DetectionRules (RuleId, Name, Description, SeverityId, CreatedByUserId) VALUES
 (1,N'Multiple Failed Logins',N'10+ failed logins for one account in 5 minutes',4,1),
 (2,N'Malware Detected by EDR',N'EDR detected a malicious file',5,1),
 (3,N'Suspicious Outbound Transfer',N'Large upload to a rare external destination',4,1),
 (4,N'Phishing Email Reported',N'User reported a credential-harvesting email',3,1);
SET IDENTITY_INSERT siem.DetectionRules OFF;

INSERT siem.DetectionRuleVersions (RuleId, RuleVersion, QueryLogic, ChangeReason, CreatedByUserId) VALUES
 (1,1,N'count(failed_login) >= 10 in 5m by username, source_ip',N'Initial version',1),
 (2,1,N'event_type = malware_detected',N'Initial version',1),
 (3,1,N'bytes_out > threshold AND destination reputation = unknown',N'Initial version',1),
 (4,1,N'email verdict = phishing',N'Initial version',1);
INSERT siem.RuleTechniques (RuleId, TechniqueId) VALUES (1,'T1110'),(2,'T1204'),(3,'T1048'),(4,'T1566');

COMMIT TRANSACTION;
GO

/* Events through the idempotent ingestion procedure (also proves it works). */
DECLARE @EventId bigint, @WasInserted bit;
EXEC siem.usp_IngestEvent 2, N'ssh-1001', '2026-12-30T00:10:00', 'failed_login', 3,
     N'Failed SSH login for admin', 2, '198.51.100.44', '10.10.1.10', N'admin', 'failure',
     N'{"action":"login","method":"password"}', @EventId OUTPUT, @WasInserted OUTPUT;
EXEC siem.usp_IngestEvent 2, N'ssh-1002', '2026-12-30T00:12:00', 'failed_login', 4,
     N'Repeated failed SSH login for admin', 2, '198.51.100.44', '10.10.1.10', N'admin', 'failure',
     N'{"action":"login","method":"password"}', @EventId OUTPUT, @WasInserted OUTPUT;
EXEC siem.usp_IngestEvent 3, N'edr-2001', '2026-12-30T00:20:00', 'malware_detected', 5,
     N'EDR detected suspicious executable', 4, '10.10.3.14', NULL, N'finance.user', 'failure',
     N'{"action":"execute","verdict":"malicious"}', @EventId OUTPUT, @WasInserted OUTPUT;
EXEC siem.usp_IngestEvent 1, N'fw-3001', '2026-12-30T00:25:00', 'large_outbound_transfer', 4,
     N'Large HTTPS upload to rare destination', 4, '10.10.3.14', '198.51.100.99', N'finance.user', 'success',
     N'{"action":"upload","bytes":52428800}', @EventId OUTPUT, @WasInserted OUTPUT;
EXEC siem.usp_IngestEvent 5, N'mail-4001', '2026-12-30T00:30:00', 'phishing_reported', 3,
     N'User reported phishing email', 5, '198.51.100.77', '10.10.3.28', N'hr.user', 'failure',
     N'{"action":"report","verdict":"phishing"}', @EventId OUTPUT, @WasInserted OUTPUT;
GO

BEGIN TRANSACTION;
SET IDENTITY_INSERT siem.Alerts ON;
INSERT siem.Alerts (AlertId, RuleId, RuleVersion, AssetId, DepartmentId, Title, SeverityId,
                    RiskScore, Status, AssignedToUserId, Fingerprint, FirstSeenAtUtc, LastSeenAtUtc) VALUES
 (1,1,1,2,2,N'Brute-force attempt against SRV-WEB-01',4,82,'triaged',2,'bf-srv-web-01','2026-12-30T00:13:00','2026-12-30T00:13:00'),
 (2,2,1,4,3,N'Malware detected on WS-FIN-014',5,96,'triaged',3,'mal-ws-fin-014','2026-12-30T00:21:00','2026-12-30T00:21:00'),
 (3,3,1,4,3,N'Suspicious outbound transfer from WS-FIN-014',4,88,'triaged',3,'exfil-ws-fin-014','2026-12-30T00:26:00','2026-12-30T00:26:00'),
 (4,4,1,5,1,N'Phishing email reported by HR user',3,55,'new',2,'phish-ws-hr-008','2026-12-30T00:31:00','2026-12-30T00:31:00');
SET IDENTITY_INSERT siem.Alerts OFF;

INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId)
SELECT 1, EventTimeUtc, EventId FROM siem.SecurityEvents WHERE ExternalEventId IN (N'ssh-1001', N'ssh-1002');
INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId)
SELECT 2, EventTimeUtc, EventId FROM siem.SecurityEvents WHERE ExternalEventId = N'edr-2001';
INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId)
SELECT 3, EventTimeUtc, EventId FROM siem.SecurityEvents WHERE ExternalEventId = N'fw-3001';
INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId)
SELECT 4, EventTimeUtc, EventId FROM siem.SecurityEvents WHERE ExternalEventId = N'mail-4001';
COMMIT TRANSACTION;
GO

/* Escalate through the transactional procedure: P1 malware + P2 brute force. */
DECLARE @IncidentId bigint;
DECLARE @Alerts siem.AlertIdList;
INSERT @Alerts VALUES (2), (3);
EXEC siem.usp_CreateIncidentFromAlerts @Alerts,
     N'Malware and suspicious upload on finance workstation', 'malware', 'p1', 5, 3,
     N'EDR malware alert followed by a large outbound HTTPS transfer.', @IncidentId OUTPUT;
PRINT 'Created P1 incident id ' + CONVERT(varchar(20), @IncidentId);
EXEC siem.usp_TransitionIncident @IncidentId, 'investigating';

DECLARE @Alerts2 siem.AlertIdList;
INSERT @Alerts2 VALUES (1);
EXEC siem.usp_CreateIncidentFromAlerts @Alerts2,
     N'SSH brute-force attempt against web server', 'unauthorized_access', 'p2', 4, 2,
     N'Repeated failed SSH logins from one external address.', @IncidentId OUTPUT;
PRINT 'Created P2 incident id ' + CONVERT(varchar(20), @IncidentId);
GO

BEGIN TRANSACTION;
SET IDENTITY_INSERT siem.Iocs ON;
INSERT siem.Iocs (IocId, IocType, IocValue, ThreatType, Confidence, Source) VALUES
 (1,'ip_address',N'198.51.100.99',N'Command and control / exfiltration',85,N'Internal investigation'),
 (2,'file_hash',REPLICATE(N'a',64),N'Malware sample (demo hash)',90,N'EDR'),
 (3,'ip_address',N'198.51.100.44',N'Brute force',80,N'SSH logs'),
 (4,'domain',N'EXAMPLE-MALICIOUS.TEST',N'Phishing (normalised to lowercase by trigger)',70,N'Email gateway');
SET IDENTITY_INSERT siem.Iocs OFF;
INSERT siem.IncidentIocs (IncidentId, IocId) VALUES (1,1),(1,2),(2,3);

INSERT siem.ResponseActions (IncidentId, ActionType, Target, Status, PerformedByUserId, PerformedAtUtc, Result, RollbackPlan) VALUES
 (1,'isolate_host',N'WS-FIN-014','in_progress',NULL,NULL,NULL,N'Reconnect after eradication sign-off'),
 (1,'block_ip',N'198.51.100.99','completed',4,'2026-12-30T00:32:00',N'Blocked at edge firewall',N'Remove firewall rule'),
 (2,'block_ip',N'198.51.100.44','planned',NULL,NULL,NULL,N'Remove firewall rule');

SET IDENTITY_INSERT siem.Evidence ON;
INSERT siem.Evidence (EvidenceId, IncidentId, EvidenceType, FileName, StoragePath, Sha256Hash, SizeBytes, CollectedByUserId)
VALUES (1,1,'log_file',N'edr-ws-fin-014.log',N'evidence/INC-1/edr-ws-fin-014.log',REPLICATE('b',64),2048,3);
SET IDENTITY_INSERT siem.Evidence OFF;
INSERT siem.EvidenceCustody (EvidenceId, FromUserId, ToUserId, Purpose)
VALUES (1,3,1,N'Handed to incident manager for review');
COMMIT TRANSACTION;
GO

/* Stamp log-source freshness from the seeded events. */
UPDATE ls SET LastEventAtUtc = e.LastEvent
FROM siem.LogSources ls
JOIN (SELECT LogSourceId, MAX(EventTimeUtc) AS LastEvent
      FROM siem.SecurityEvents GROUP BY LogSourceId) e
  ON e.LogSourceId = ls.LogSourceId;
GO

PRINT 'Seed complete. Try: SELECT * FROM siem.v_OpenAlertQueue ORDER BY RiskScore DESC;';
PRINT '                SELECT * FROM siem.v_OpenIncidents;';
PRINT '                EXEC siem.usp_VerifyAuditChain;';
GO
