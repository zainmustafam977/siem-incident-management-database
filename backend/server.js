// server.js — SIEM & Incident Management API (complete local setup).
// Full console parity with the Muse Space, backed by the real 40-table
// SIEM_DB schema (views + stored procedures). Demo data ONLY when the
// database is unavailable; whenever connected, every response comes from
// the database and mutations go through the schema's procedures/triggers.
const express = require("express");
const path = require("path");
const { initDb, query, isReady, dbType, dbName, actorUserId } = require("./db");

const app = express();
// Same-origin only: the backend serves the frontend, so no CORS is needed.
app.use(express.json({ limit: "100kb" }));
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const validId = (req, res) => { const id = parseInt(req.params.id, 10); if (!Number.isInteger(id) || id <= 0) { res.status(400).json({ error: "invalid id" }); return null; } return id; };
app.use(express.static(path.join(__dirname, "..", "frontend")));

/* ------------------------------------------------------------------ demo */
// In-memory demo data — mirrors the 02-seed.sql story, used ONLY while no
// database is connected. Shapes match the SQL responses exactly.
const demo = {
  alerts: [
    { id: 2, title: "Malware detected on WS-FIN-014", rule_name: "Malware Detected by EDR", mitre: "T1204", asset: "WS-FIN-014", severity: "critical", risk_score: 96, risk_band: "critical", status: "escalated", occurrences: 1, assignee: "Sara Ahmed", assignedToUserId: 3 },
    { id: 3, title: "Suspicious outbound transfer from WS-FIN-014", rule_name: "Suspicious Outbound Transfer", mitre: "T1048", asset: "WS-FIN-014", severity: "high", risk_score: 88, risk_band: "high", status: "escalated", occurrences: 1, assignee: "Sara Ahmed", assignedToUserId: 3 },
    { id: 1, title: "Brute-force attempt against SRV-WEB-01", rule_name: "Multiple Failed Logins", mitre: "T1110", asset: "SRV-WEB-01", severity: "high", risk_score: 82, risk_band: "high", status: "escalated", occurrences: 1, assignee: "Ali Raza", assignedToUserId: 2 },
    { id: 4, title: "Phishing email reported by HR user", rule_name: "Phishing Email Reported", mitre: "T1566", asset: "WS-HR-008", severity: "medium", risk_score: 55, risk_band: "medium", status: "new", occurrences: 1, assignee: "Ali Raza", assignedToUserId: 2 },
  ],
  incidents: [
    { id: 1, number: "INC-2026-00001", title: "Malware and suspicious upload on finance workstation", category: "malware", priority: "P1", severity: "critical", status: "investigating", asset: "WS-FIN-014", assignee: "Sara Ahmed", assignedToUserId: 3, slaBreached: false },
    { id: 2, number: "INC-2026-00002", title: "SSH brute-force attempt against web server", category: "unauthorized_access", priority: "P2", severity: "high", status: "open", asset: "SRV-WEB-01", assignee: "Ali Raza", assignedToUserId: 2, slaBreached: false },
  ],
  events: [
    { id: 5, source: "email_gateway", event_type: "phishing_reported", outcome: "failure", severity: "medium", asset: "WS-HR-008", username: "hr.user", source_ip: "198.51.100.77", message: "User reported phishing email" },
    { id: 4, source: "firewall", event_type: "large_outbound_transfer", outcome: "success", severity: "high", asset: "WS-FIN-014", username: "finance.user", source_ip: "10.10.3.14", message: "Large HTTPS upload to rare destination" },
    { id: 3, source: "edr", event_type: "malware_detected", outcome: "failure", severity: "critical", asset: "WS-FIN-014", username: "finance.user", source_ip: "10.10.3.14", message: "EDR detected suspicious executable" },
    { id: 2, source: "linux", event_type: "failed_login", outcome: "failure", severity: "high", asset: "SRV-WEB-01", username: "admin", source_ip: "198.51.100.44", message: "Repeated failed SSH login for admin" },
    { id: 1, source: "linux", event_type: "failed_login", outcome: "failure", severity: "medium", asset: "SRV-WEB-01", username: "admin", source_ip: "198.51.100.44", message: "Failed SSH login for admin" },
  ],
  assets: [
    { id: 1, hostname: "FW-EDGE-01", type: "network_device", os: "Vendor OS", department: "IT Operations", severity: "critical", status: "active", internet_facing: true, ip: "203.0.113.1", openAlerts: 0, openIncidents: 0, openVulnerabilities: 0, highestRisk: 0 },
    { id: 2, hostname: "SRV-WEB-01", type: "server", os: "Ubuntu 24.04", department: "IT Operations", severity: "high", status: "active", internet_facing: true, ip: "10.10.1.10", openAlerts: 1, openIncidents: 1, openVulnerabilities: 1, highestRisk: 82 },
    { id: 3, hostname: "SRV-DB-01", type: "database", os: "Ubuntu 24.04", department: "Finance", severity: "critical", status: "active", internet_facing: false, ip: "10.10.2.10", openAlerts: 0, openIncidents: 0, openVulnerabilities: 0, highestRisk: 0 },
    { id: 4, hostname: "WS-FIN-014", type: "workstation", os: "Windows 11", department: "Finance", severity: "medium", status: "active", internet_facing: false, ip: "10.10.3.14", openAlerts: 2, openIncidents: 1, openVulnerabilities: 0, highestRisk: 96 },
    { id: 5, hostname: "WS-HR-008", type: "workstation", os: "Windows 11", department: "Information Security", severity: "medium", status: "active", internet_facing: false, ip: "10.10.3.28", openAlerts: 1, openIncidents: 0, openVulnerabilities: 0, highestRisk: 55 },
  ],
  rules: [
    { id: 1, name: "Multiple Failed Logins", description: "10+ failed logins for one account in 5 minutes", severity: "high", enabled: true, version: 1, versions: 1, mitre: "T1110 Brute Force", tactic: "Credential Access", queryLogic: "count(failed_login) >= 10 in 5m by username, source_ip", suppressions: 0 },
    { id: 2, name: "Malware Detected by EDR", description: "EDR detected a malicious file", severity: "critical", enabled: true, version: 1, versions: 1, mitre: "T1204 User Execution", tactic: "Execution", queryLogic: "event_type = malware_detected", suppressions: 0 },
    { id: 3, name: "Suspicious Outbound Transfer", description: "Large upload to a rare external destination", severity: "high", enabled: true, version: 1, versions: 1, mitre: "T1048 Exfiltration Over Alternative Protocol", tactic: "Exfiltration", queryLogic: "bytes_out > threshold AND destination reputation = unknown", suppressions: 0 },
    { id: 4, name: "Phishing Email Reported", description: "User reported a credential-harvesting email", severity: "medium", enabled: true, version: 1, versions: 1, mitre: "T1566 Phishing", tactic: "Initial Access", queryLogic: "email verdict = phishing", suppressions: 0 },
  ],
  iocs: [
    { id: 1, type: "ip_address", value: "198.51.100.99", threat: "Command and control / exfiltration", confidence: 85, source: "Internal investigation", active: true, sightings: 0, incidents: 1 },
    { id: 2, type: "file_hash", value: "a".repeat(64), threat: "Malware sample (demo hash)", confidence: 90, source: "EDR", active: true, sightings: 0, incidents: 1 },
    { id: 3, type: "ip_address", value: "198.51.100.44", threat: "Brute force", confidence: 80, source: "SSH logs", active: true, sightings: 0, incidents: 1 },
    { id: 4, type: "domain", value: "example-malicious.test", threat: "Phishing", confidence: 70, source: "Email gateway", active: true, sightings: 0, incidents: 0 },
  ],
  users: [
    { id: 1, name: "Ayesha Khan", email: "ayesha.khan@example.local", department: "Information Security", active: true, roles: "Incident Manager", openAlerts: 0, openIncidents: 0 },
    { id: 2, name: "Ali Raza", email: "ali.raza@example.local", department: "Information Security", active: true, roles: "SOC Analyst", openAlerts: 2, openIncidents: 1 },
    { id: 3, name: "Sara Ahmed", email: "sara.ahmed@example.local", department: "Information Security", active: true, roles: "SOC Analyst", openAlerts: 2, openIncidents: 1 },
    { id: 4, name: "Bilal Hussain", email: "bilal.hussain@example.local", department: "IT Operations", active: true, roles: "Admin", openAlerts: 0, openIncidents: 0 },
  ],
  roles: [
    { id: 1, name: "Admin", description: "Full administration", permissions: "alert:view, alert:triage, incident:create, incident:assign, incident:close, rule:manage, evidence:collect, audit:view, asset:manage, user:manage" },
    { id: 2, name: "SOC Analyst", description: "Alert triage and investigation", permissions: "alert:view, alert:triage, incident:create, evidence:collect" },
    { id: 3, name: "Incident Manager", description: "Incident ownership and escalation", permissions: "alert:view, alert:triage, incident:create, incident:assign, incident:close, evidence:collect" },
    { id: 4, name: "Auditor", description: "Read-only audit access", permissions: "alert:view, audit:view" },
    { id: 5, name: "Viewer", description: "Read-only dashboards", permissions: "" },
  ],
  audit: [
    { id: 3, actor: "Ayesha Khan", entity: "Incident", entityId: 1, action: "UPDATE", hash: "23f4a52459fadd0065", createdAt: "2026-12-30T00:32:00Z" },
    { id: 2, actor: "Ayesha Khan", entity: "Alert", entityId: 2, action: "UPDATE", hash: "9c1b77aa04e2d31f88", createdAt: "2026-12-30T00:21:00Z" },
    { id: 1, actor: "Ayesha Khan", entity: "Incident", entityId: 1, action: "INSERT", hash: "51de09c3b7a44f10aa", createdAt: "2026-12-30T00:21:00Z" },
  ],
  outbox: [
    { id: 1, topic: "incident.p1.created", status: "pending", attempts: 0, payload: "{\"incident_id\":1,\"priority\":\"p1\"}" },
    { id: 2, topic: "incident.p2.created", status: "pending", attempts: 0, payload: "{\"incident_id\":2,\"priority\":\"p2\"}" },
  ],
  logSources: [
    { id: 1, type: "firewall", vendor: "Edge Firewall", method: "syslog", asset: "FW-EDGE-01", status: "healthy", eps: 420 },
    { id: 2, type: "linux", vendor: "auth.log / journald", method: "agent", asset: "SRV-WEB-01", status: "healthy", eps: 35 },
    { id: 3, type: "edr", vendor: "Endpoint Agent", method: "agent", asset: "WS-FIN-014", status: "healthy", eps: 8 },
    { id: 4, type: "windows", vendor: "Windows Event Log", method: "agent", asset: "WS-HR-008", status: "healthy", eps: 12 },
    { id: 5, type: "email_gateway", vendor: "Mail Security", method: "api", asset: null, status: "healthy", eps: 55 },
  ],
};

const openAlert = (a) => ["new", "triaged", "escalated"].includes(a.status);
function demoDashboard() {
  const sev = {};
  demo.alerts.filter(openAlert).forEach((a) => { sev[a.severity] = (sev[a.severity] || 0) + 1; });
  return {
    source: "demo",
    openAlerts: demo.alerts.filter(openAlert).length,
    criticalAlerts: demo.alerts.filter((a) => a.severity === "critical" && openAlert(a)).length,
    openIncidents: demo.incidents.filter((i) => i.status !== "closed").length,
    p1Incidents: demo.incidents.filter((i) => i.priority === "P1" && i.status !== "closed").length,
    p2Incidents: demo.incidents.filter((i) => i.priority === "P2" && i.status !== "closed").length,
    assets: demo.assets.length, events: demo.events.length,
    eps: demo.logSources.reduce((s, x) => s + x.eps, 0),
    sourcesHealthy: demo.logSources.filter((x) => x.status === "healthy").length,
    sourcesTotal: demo.logSources.length,
    outboxPending: demo.outbox.filter((x) => x.status === "pending").length,
    auditEntries: demo.audit.length,
    auditHead: demo.audit[0] ? demo.audit[0].hash : null,
    severityBreakdown: Object.entries(sev).map(([severity, count]) => ({ severity, count })),
    mitreCoverage: [
      { tactic: "Credential Access", rules: 1, alerts: 1 },
      { tactic: "Execution", rules: 1, alerts: 1 },
      { tactic: "Exfiltration", rules: 1, alerts: 1 },
      { tactic: "Initial Access", rules: 1, alerts: 1 },
    ],
    alerts: demo.alerts, incidents: demo.incidents,
  };
}

/* ------------------------------------------------------------------ reads */
app.get("/api/health", (req, res) =>
  res.json({ ok: true, database: dbType(), dbName: dbName(), time: new Date().toISOString() })
);

app.get("/api/dashboard", wrap(async (req, res) => {
  if (!isReady()) return res.json(demoDashboard());
  const [counts] = await query(`
    SELECT
      (SELECT COUNT(*) FROM siem.v_OpenAlertQueue) AS openAlerts,
      (SELECT COUNT(*) FROM siem.v_OpenAlertQueue WHERE Severity='critical') AS criticalAlerts,
      (SELECT COUNT(*) FROM siem.v_OpenIncidents) AS openIncidents,
      (SELECT COUNT(*) FROM siem.v_OpenIncidents WHERE PriorityCode='p1') AS p1Incidents,
      (SELECT COUNT(*) FROM siem.v_OpenIncidents WHERE PriorityCode='p2') AS p2Incidents,
      (SELECT COUNT(*) FROM siem.Assets WHERE DeletedAtUtc IS NULL) AS assets,
      (SELECT COUNT_BIG(*) FROM siem.SecurityEvents) AS events,
      (SELECT ISNULL(SUM(EventsPerSecond),0) FROM siem.LogSources WHERE Status='healthy') AS eps,
      (SELECT COUNT(*) FROM siem.LogSources WHERE Status='healthy') AS sourcesHealthy,
      (SELECT COUNT(*) FROM siem.LogSources) AS sourcesTotal,
      (SELECT COUNT(*) FROM siem.NotificationOutbox WHERE Status='pending') AS outboxPending,
      (SELECT COUNT_BIG(*) FROM siem.AuditLog) AS auditEntries,
      (SELECT TOP 1 EntryHash FROM siem.AuditLog ORDER BY AuditId DESC) AS auditHead`);
  const severityBreakdown = await query(
    "SELECT Severity AS severity, COUNT(*) AS count FROM siem.v_OpenAlertQueue GROUP BY Severity");
  const mitreCoverage = await query(`
    SELECT t.Tactic AS tactic, COUNT(DISTINCT r.RuleId) AS rules, COUNT(DISTINCT a.AlertId) AS alerts
    FROM siem.MitreTechniques t
    LEFT JOIN siem.RuleTechniques rt ON rt.TechniqueId = t.TechniqueId
    LEFT JOIN siem.DetectionRules r ON r.RuleId = rt.RuleId AND r.DeletedAtUtc IS NULL
    LEFT JOIN siem.Alerts a ON a.RuleId = r.RuleId AND a.Status IN ('new','triaged','escalated')
    GROUP BY t.Tactic ORDER BY alerts DESC, tactic`);
  const alerts = await query(alertsSql("TOP 10"));
  const incidents = await query(incidentsSql("TOP 10"));
  res.json({ source: dbType(), ...counts, severityBreakdown, mitreCoverage, alerts, incidents });
}));

function alertsSql(top = "TOP 100") {
  return `
  SELECT ${top} a.AlertId AS id, a.Title AS title, r.Name AS rule_name,
    (SELECT STRING_AGG(rt.TechniqueId, ', ') FROM siem.RuleTechniques rt WHERE rt.RuleId = a.RuleId) AS mitre,
    ast.Hostname AS asset, s.Code AS severity, a.RiskScore AS risk_score, a.RiskBand AS risk_band,
    a.Status AS status, a.OccurrenceCount AS occurrences,
    u.FullName AS assignee, a.AssignedToUserId AS assignedToUserId,
    a.FirstSeenAtUtc AS firstSeenAt, a.LastSeenAtUtc AS lastSeenAt
  FROM siem.Alerts a
  JOIN siem.SeverityLevels s ON s.SeverityId = a.SeverityId
  LEFT JOIN siem.DetectionRules r ON r.RuleId = a.RuleId
  LEFT JOIN siem.Assets ast ON ast.AssetId = a.AssetId
  LEFT JOIN siem.Users u ON u.UserId = a.AssignedToUserId
  ORDER BY CASE WHEN a.Status IN ('new','triaged','escalated') THEN 0 ELSE 1 END, a.RiskScore DESC, a.AlertId DESC`;
}
function incidentsSql(top = "TOP 100") {
  return `
  SELECT ${top} i.IncidentId AS id, i.IncidentNumber AS number, i.Title AS title,
    i.Category AS category, UPPER(i.PriorityCode) AS priority, s.Code AS severity,
    i.Status AS status,
    (SELECT STRING_AGG(ast.Hostname, ', ') FROM siem.IncidentAssets ia
       JOIN siem.Assets ast ON ast.AssetId = ia.AssetId WHERE ia.IncidentId = i.IncidentId) AS asset,
    u.FullName AS assignee, i.AssignedToUserId AS assignedToUserId,
    i.Description AS description, i.RootCause AS rootCause,
    i.DetectedAtUtc AS detectedAt, i.ResponseDueAtUtc AS responseDueAt,
    i.ResolutionDueAtUtc AS resolutionDueAt,
    CAST(CASE WHEN i.Status <> 'closed' AND SYSUTCDATETIME() > i.ResolutionDueAtUtc THEN 1 ELSE 0 END AS bit) AS slaBreached
  FROM siem.Incidents i
  JOIN siem.SeverityLevels s ON s.SeverityId = i.SeverityId
  LEFT JOIN siem.Users u ON u.UserId = i.AssignedToUserId
  ORDER BY CASE WHEN i.Status = 'closed' THEN 1 ELSE 0 END, i.PriorityCode, i.IncidentId DESC`;
}

const read = (demoRows, sqlText) => wrap(async (req, res) => {
  if (!isReady()) return res.json(typeof demoRows === "function" ? demoRows() : demoRows);
  res.json(await query(sqlText));
});

app.get("/api/alerts", read(demo.alerts, alertsSql()));
app.get("/api/incidents", read(demo.incidents, incidentsSql()));
app.get("/api/events", read(demo.events, `
  SELECT TOP 100 e.EventId AS id, ls.SourceType AS source, e.EventType AS event_type,
    e.Outcome AS outcome, s.Code AS severity, ast.Hostname AS asset,
    e.Username AS username, e.SourceIp AS source_ip, e.Message AS message,
    e.EventTimeUtc AS eventTimeAt
  FROM siem.SecurityEvents e
  JOIN siem.LogSources ls ON ls.LogSourceId = e.LogSourceId
  JOIN siem.SeverityLevels s ON s.SeverityId = e.SeverityId
  LEFT JOIN siem.Assets ast ON ast.AssetId = e.AssetId
  ORDER BY e.EventTimeUtc DESC, e.EventId DESC`));
app.get("/api/assets", read(demo.assets, `
  SELECT a.AssetId AS id, a.Hostname AS hostname, a.AssetType AS type,
    a.OperatingSystem AS os, d.Name AS department, ar.Criticality AS severity,
    a.Status AS status, a.IsInternetFacing AS internet_facing,
    (SELECT TOP 1 IpAddress FROM siem.AssetIpHistory h
      WHERE h.AssetId = a.AssetId AND h.ValidToUtc IS NULL ORDER BY h.IsPrimary DESC) AS ip,
    ar.OpenAlerts AS openAlerts, ar.OpenIncidents AS openIncidents,
    ar.OpenVulnerabilities AS openVulnerabilities, ar.HighestAlertRisk AS highestRisk
  FROM siem.Assets a
  JOIN siem.v_AssetRisk ar ON ar.AssetId = a.AssetId
  LEFT JOIN siem.Departments d ON d.DepartmentId = a.DepartmentId
  WHERE a.DeletedAtUtc IS NULL ORDER BY ar.HighestAlertRisk DESC, a.Hostname`));
app.get("/api/rules", read(demo.rules, `
  SELECT r.RuleId AS id, r.Name AS name, r.Description AS description, s.Code AS severity,
    r.IsEnabled AS enabled, r.CurrentVersion AS version,
    (SELECT COUNT(*) FROM siem.DetectionRuleVersions v WHERE v.RuleId = r.RuleId) AS versions,
    (SELECT STRING_AGG(t.TechniqueId + ' ' + t.Name, ', ') FROM siem.RuleTechniques rt
       JOIN siem.MitreTechniques t ON t.TechniqueId = rt.TechniqueId WHERE rt.RuleId = r.RuleId) AS mitre,
    (SELECT TOP 1 t.Tactic FROM siem.RuleTechniques rt
       JOIN siem.MitreTechniques t ON t.TechniqueId = rt.TechniqueId WHERE rt.RuleId = r.RuleId) AS tactic,
    (SELECT TOP 1 v.QueryLogic FROM siem.DetectionRuleVersions v
      WHERE v.RuleId = r.RuleId ORDER BY v.RuleVersion DESC) AS queryLogic,
    (SELECT COUNT(*) FROM siem.AlertSuppressions sup
      WHERE sup.RuleId = r.RuleId AND sup.ExpiresAtUtc > SYSUTCDATETIME()) AS suppressions
  FROM siem.DetectionRules r
  JOIN siem.SeverityLevels s ON s.SeverityId = r.SeverityId
  WHERE r.DeletedAtUtc IS NULL ORDER BY r.RuleId`));
app.get("/api/iocs", read(demo.iocs, `
  SELECT i.IocId AS id, i.IocType AS type, i.IocValue AS value, i.ThreatType AS threat,
    i.Confidence AS confidence, i.Source AS source, i.IsActive AS active,
    (SELECT COUNT(*) FROM siem.IocSightings sg WHERE sg.IocId = i.IocId) AS sightings,
    (SELECT COUNT(*) FROM siem.IncidentIocs ii WHERE ii.IocId = i.IocId) AS incidents,
    i.FirstSeenAtUtc AS firstSeenAt, i.LastSeenAtUtc AS lastSeenAt
  FROM siem.Iocs i ORDER BY i.Confidence DESC, i.IocId`));
app.get("/api/rbac", wrap(async (req, res) => {
  if (!isReady()) return res.json({ users: demo.users, roles: demo.roles });
  const users = await query(`
    SELECT u.UserId AS id, u.FullName AS name, u.Email AS email, d.Name AS department,
      u.IsActive AS active,
      (SELECT STRING_AGG(r.Name, ', ') FROM siem.UserRoles ur
         JOIN siem.Roles r ON r.RoleId = ur.RoleId WHERE ur.UserId = u.UserId) AS roles,
      ISNULL(w.OpenAlerts,0) AS openAlerts, ISNULL(w.OpenIncidents,0) AS openIncidents
    FROM siem.Users u
    LEFT JOIN siem.Departments d ON d.DepartmentId = u.PrimaryDepartmentId
    LEFT JOIN siem.v_AnalystWorkload w ON w.UserId = u.UserId
    WHERE u.DeletedAtUtc IS NULL ORDER BY u.UserId`);
  const roles = await query(`
    SELECT r.RoleId AS id, r.Name AS name, r.Description AS description,
      (SELECT STRING_AGG(p.Code, ', ') FROM siem.RolePermissions rp
         JOIN siem.Permissions p ON p.PermissionId = rp.PermissionId WHERE rp.RoleId = r.RoleId) AS permissions
    FROM siem.Roles r ORDER BY r.RoleId`);
  res.json({ users, roles });
}));
app.get("/api/audit", read(demo.audit, `
  SELECT TOP 100 a.AuditId AS id, u.FullName AS actor, a.EntityType AS entity,
    a.EntityId AS entityId, a.Action AS action, a.EntryHash AS hash,
    a.PrevHash AS prevHash, a.CreatedAtUtc AS createdAt
  FROM siem.AuditLog a LEFT JOIN siem.Users u ON u.UserId = a.ActorUserId
  ORDER BY a.AuditId DESC`));
app.get("/api/outbox", read(demo.outbox, `
  SELECT TOP 100 OutboxId AS id, Topic AS topic, Status AS status, Attempts AS attempts,
    PayloadJson AS payload, NextAttemptAtUtc AS nextAttemptAt, LastError AS lastError,
    CreatedAtUtc AS createdAt, SentAtUtc AS sentAt
  FROM siem.NotificationOutbox ORDER BY OutboxId DESC`));
app.get("/api/log-sources", read(demo.logSources, `
  SELECT ls.LogSourceId AS id, ls.SourceType AS type, ls.VendorProduct AS vendor,
    ls.CollectionMethod AS method, ast.Hostname AS asset, ls.Status AS status,
    ls.EventsPerSecond AS eps, ls.LastEventAtUtc AS lastEventAt
  FROM siem.LogSources ls LEFT JOIN siem.Assets ast ON ast.AssetId = ls.AssetId
  ORDER BY ls.LogSourceId`));
app.get("/api/system", wrap(async (req, res) => {
  if (!isReady()) return res.json({
    source: "demo", tables: 40, views: 5, procedures: 7, triggers: 25,
    sla: [{ priority: "P1", responseMinutes: 15, containmentMinutes: 120, resolutionMinutes: 240 },
          { priority: "P2", responseMinutes: 60, containmentMinutes: 480, resolutionMinutes: 1440 },
          { priority: "P3", responseMinutes: 240, containmentMinutes: 1440, resolutionMinutes: 4320 },
          { priority: "P4", responseMinutes: 1440, containmentMinutes: 4320, resolutionMinutes: 10080 }],
    retention: [{ dataClass: "security_events", hotDays: 180, archiveDays: 365 },
                { dataClass: "audit_log", hotDays: 365, archiveDays: 2555 },
                { dataClass: "evidence", hotDays: 365, archiveDays: 2555 }],
    mttr: [], evidence: [{ id: 1, incidentId: 1, type: "log_file", fileName: "edr-ws-fin-014.log", sizeBytes: 2048, legalHold: false }],
    responseActions: [
      { id: 1, incidentId: 1, type: "isolate_host", target: "WS-FIN-014", status: "in_progress" },
      { id: 2, incidentId: 1, type: "block_ip", target: "198.51.100.99", status: "completed" },
      { id: 3, incidentId: 2, type: "block_ip", target: "198.51.100.44", status: "planned" }],
    suppressions: [],
  });
  const [counts] = await query(`
    SELECT (SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID('siem')) AS tables,
      (SELECT COUNT(*) FROM sys.views WHERE schema_id = SCHEMA_ID('siem')) AS views,
      (SELECT COUNT(*) FROM sys.procedures WHERE schema_id = SCHEMA_ID('siem')) AS procedures,
      (SELECT COUNT(*) FROM sys.triggers WHERE parent_id IN
        (SELECT object_id FROM sys.tables WHERE schema_id = SCHEMA_ID('siem'))) AS triggers`);
  const sla = await query(`SELECT UPPER(PriorityCode) AS priority, ResponseMinutes AS responseMinutes,
    ContainmentMinutes AS containmentMinutes, ResolutionMinutes AS resolutionMinutes
    FROM siem.SlaPolicies ORDER BY PriorityCode`);
  const retention = await query(`SELECT DataClass AS dataClass, HotDays AS hotDays,
    ArchiveDays AS archiveDays, LegalBasis AS legalBasis FROM siem.RetentionPolicies`);
  const mttr = await query(`SELECT UPPER(PriorityCode) AS priority, ClosedIncidents AS closedIncidents,
    AvgResolutionHours AS avgResolutionHours, AvgResponseMinutes AS avgResponseMinutes
    FROM siem.v_IncidentMttr ORDER BY PriorityCode`);
  const evidence = await query(`SELECT TOP 50 EvidenceId AS id, IncidentId AS incidentId,
    EvidenceType AS type, FileName AS fileName, SizeBytes AS sizeBytes,
    IsLegalHold AS legalHold, CollectedAtUtc AS collectedAt FROM siem.Evidence ORDER BY EvidenceId DESC`);
  const responseActions = await query(`SELECT TOP 50 ActionId AS id, IncidentId AS incidentId,
    ActionType AS type, Target AS target, Status AS status, Result AS result
    FROM siem.ResponseActions ORDER BY ActionId DESC`);
  const suppressions = await query(`SELECT TOP 50 s.SuppressionId AS id, r.Name AS rule,
    ast.Hostname AS asset, s.Reason AS reason, s.ExpiresAtUtc AS expiresAt
    FROM siem.AlertSuppressions s
    LEFT JOIN siem.DetectionRules r ON r.RuleId = s.RuleId
    LEFT JOIN siem.Assets ast ON ast.AssetId = s.AssetId ORDER BY s.SuppressionId DESC`);
  res.json({ source: dbType(), ...counts, sla, retention, mttr, evidence, responseActions, suppressions });
}));
app.get("/api/incidents/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const incident = demo.incidents.find((i) => i.id === id);
    if (!incident) return res.status(404).json({ error: "incident not found" });
    return res.json({ incident, timeline: [{ action: "created", details: "Incident created: " + incident.title, actor: "Ayesha Khan" }],
      comments: [], alerts: demo.alerts.filter((a) => a.asset === incident.asset),
      iocs: demo.iocs, actions: [], evidence: [] });
  }
  const [incident] = await query(incidentsSql("TOP 1").replace("ORDER BY", `WHERE i.IncidentId = @id ORDER BY`), { id });
  if (!incident) return res.status(404).json({ error: "incident not found" });
  const timeline = await query(`SELECT t.ActionType AS action, t.Details AS details,
    u.FullName AS actor, t.CreatedAtUtc AS createdAt FROM siem.IncidentTimeline t
    LEFT JOIN siem.Users u ON u.UserId = t.ActorUserId
    WHERE t.IncidentId = @id ORDER BY t.TimelineId`, { id });
  const comments = await query(`SELECT c.Body AS body, u.FullName AS author,
    c.CreatedAtUtc AS createdAt FROM siem.IncidentComments c
    JOIN siem.Users u ON u.UserId = c.AuthorUserId
    WHERE c.IncidentId = @id ORDER BY c.CommentId`, { id });
  const alerts = await query(`SELECT a.AlertId AS id, a.Title AS title, s.Code AS severity,
    a.RiskScore AS risk_score, a.Status AS status FROM siem.IncidentAlerts ia
    JOIN siem.Alerts a ON a.AlertId = ia.AlertId
    JOIN siem.SeverityLevels s ON s.SeverityId = a.SeverityId WHERE ia.IncidentId = @id`, { id });
  const iocs = await query(`SELECT i.IocId AS id, i.IocType AS type, i.IocValue AS value,
    i.Confidence AS confidence FROM siem.IncidentIocs ii
    JOIN siem.Iocs i ON i.IocId = ii.IocId WHERE ii.IncidentId = @id`, { id });
  const actions = await query(`SELECT ActionId AS id, ActionType AS type, Target AS target,
    Status AS status, Result AS result FROM siem.ResponseActions WHERE IncidentId = @id`, { id });
  const evidence = await query(`SELECT EvidenceId AS id, EvidenceType AS type, FileName AS fileName,
    SizeBytes AS sizeBytes, IsLegalHold AS legalHold FROM siem.Evidence WHERE IncidentId = @id`, { id });
  res.json({ incident, timeline, comments, alerts, iocs, actions, evidence });
}));

/* -------------------------------------------------------------- mutations */
const ALERT_STATUSES = ["new", "triaged", "escalated", "closed_true_positive", "closed_false_positive", "closed_benign"];
const ALERT_ALIAS = { acknowledged: "triaged", investigating: "triaged", closed: "closed_true_positive" };
app.post("/api/alerts/:id/status", wrap(async (req, res) => {
  const status = ALERT_ALIAS[(req.body || {}).status] || (req.body || {}).status;
  if (!ALERT_STATUSES.includes(status)) return res.status(400).json({ error: "invalid status" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const a = demo.alerts.find((x) => x.id === id);
    if (!a) return res.status(404).json({ error: "alert not found" });
    a.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query(
    "UPDATE siem.Alerts SET Status=@s OUTPUT INSERTED.AlertId AS id WHERE AlertId=@id",
    { s: status, id });
  if (!rows.length) return res.status(404).json({ error: "alert not found" });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/alerts/:id/assign", wrap(async (req, res) => {
  const userId = parseInt((req.body || {}).userId, 10);
  if (!Number.isInteger(userId) || userId <= 0) return res.status(400).json({ error: "invalid userId" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const a = demo.alerts.find((x) => x.id === id);
    const u = demo.users.find((x) => x.id === userId);
    if (!a || !u) return res.status(404).json({ error: "alert or user not found" });
    a.assignedToUserId = userId; a.assignee = u.name;
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query(
    "UPDATE siem.Alerts SET AssignedToUserId=@u OUTPUT INSERTED.AlertId AS id WHERE AlertId=@id",
    { u: userId, id });
  if (!rows.length) return res.status(404).json({ error: "alert not found" });
  res.json({ ok: true, source: dbType() });
}));

const INCIDENT_STATUSES = ["open", "investigating", "contained", "eradicated", "recovered", "closed", "reopened"];
const INCIDENT_ALIAS = { new: "open", triaged: "investigating" };
app.post("/api/incidents/:id/transition", wrap(async (req, res) => {
  const status = INCIDENT_ALIAS[(req.body || {}).status] || (req.body || {}).status;
  const rootCause = ((req.body || {}).rootCause || "").trim() || null;
  if (!INCIDENT_STATUSES.includes(status)) return res.status(400).json({ error: "invalid status" });
  if (status === "closed" && !rootCause)
    return res.status(400).json({ error: "rootCause is required to close an incident (CK_Incidents_RootCause)" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const i = demo.incidents.find((x) => x.id === id);
    if (!i) return res.status(404).json({ error: "incident not found" });
    i.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  await query("EXEC siem.usp_TransitionIncident @IncidentId=@id, @NewStatus=@s, @RootCause=@rc",
    { id, s: status, rc: rootCause });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/incidents/:id/assign", wrap(async (req, res) => {
  const userId = parseInt((req.body || {}).userId, 10);
  if (!Number.isInteger(userId) || userId <= 0) return res.status(400).json({ error: "invalid userId" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const i = demo.incidents.find((x) => x.id === id);
    const u = demo.users.find((x) => x.id === userId);
    if (!i || !u) return res.status(404).json({ error: "incident or user not found" });
    i.assignedToUserId = userId; i.assignee = u.name;
    return res.json({ ok: true, source: "demo" });
  }
  await query("EXEC siem.usp_AssignIncident @IncidentId=@id, @AssignedToUserId=@u", { id, u: userId });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/incidents/:id/comment", wrap(async (req, res) => {
  const body = ((req.body || {}).body || "").trim();
  if (!body) return res.status(400).json({ error: "comment body required" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) return res.json({ ok: true, source: "demo" });
  const rows = await query(
    `INSERT siem.IncidentComments (IncidentId, AuthorUserId, Body)
     OUTPUT INSERTED.CommentId AS id VALUES (@id, @author, @body)`,
    { id, author: actorUserId, body });
  res.json({ ok: true, source: dbType(), commentId: rows[0].id });
}));
app.post("/api/incidents/from-alerts", wrap(async (req, res) => {
  const b = req.body || {};
  const alertIds = (Array.isArray(b.alertIds) ? b.alertIds : []).map((x) => parseInt(x, 10)).filter((x) => x > 0);
  if (!alertIds.length) return res.status(400).json({ error: "alertIds required" });
  const title = (b.title || "Incident escalated from console").slice(0, 300);
  const category = ["malware", "phishing", "unauthorized_access", "data_exfiltration",
    "denial_of_service", "insider_threat", "vulnerability_exploitation", "policy_violation", "other"]
    .includes(b.category) ? b.category : "other";
  const priority = ["p1", "p2", "p3", "p4"].includes(String(b.priority || "").toLowerCase())
    ? String(b.priority).toLowerCase() : "p2";
  const severityId = Math.min(5, Math.max(1, parseInt(b.severityId, 10) || 4));
  const assigned = parseInt(b.assignedToUserId, 10) || null;
  if (!isReady()) {
    const id = Math.max(0, ...demo.incidents.map((i) => i.id)) + 1;
    demo.incidents.unshift({ id, number: "INC-2026-" + String(id).padStart(5, "0"), title,
      category, priority: priority.toUpperCase(), severity: "high", status: "open",
      asset: null, assignee: null, assignedToUserId: assigned, slaBreached: false });
    demo.alerts.forEach((a) => { if (alertIds.includes(a.id)) a.status = "escalated"; });
    return res.json({ ok: true, source: "demo", incidentId: id });
  }
  const inputs = { title, category, priority, severityId, assigned, description: b.description || null };
  const values = alertIds.map((aid, i) => { inputs["a" + i] = aid; return `(@a${i})`; }).join(",");
  const rows = await query(`
    DECLARE @ids siem.AlertIdList; INSERT @ids VALUES ${values};
    DECLARE @incidentId bigint;
    EXEC siem.usp_CreateIncidentFromAlerts @AlertIds=@ids, @Title=@title, @Category=@category,
      @PriorityCode=@priority, @SeverityId=@severityId, @AssignedToUserId=@assigned,
      @Description=@description, @IncidentId=@incidentId OUTPUT;
    SELECT @incidentId AS incidentId;`, inputs);
  res.json({ ok: true, source: dbType(), incidentId: rows[0].incidentId });
}));

app.post("/api/rules/:id/toggle", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const r = demo.rules.find((x) => x.id === id);
    if (!r) return res.status(404).json({ error: "rule not found" });
    r.enabled = !r.enabled;
    return res.json({ ok: true, source: "demo", enabled: r.enabled });
  }
  const rows = await query(
    `UPDATE siem.DetectionRules SET IsEnabled = 1 - IsEnabled
     OUTPUT INSERTED.IsEnabled AS enabled WHERE RuleId=@id AND DeletedAtUtc IS NULL`, { id });
  if (!rows.length) return res.status(404).json({ error: "rule not found" });
  res.json({ ok: true, source: dbType(), enabled: !!rows[0].enabled });
}));
app.post("/api/iocs", wrap(async (req, res) => {
  const b = req.body || {};
  const types = ["ip_address", "domain", "url", "file_hash", "email_address", "file_name", "registry_key"];
  if (!types.includes(b.type) || !(b.value || "").trim())
    return res.status(400).json({ error: "valid type and value required" });
  const confidence = Math.min(100, Math.max(0, parseInt(b.confidence, 10) || 50));
  if (!isReady()) {
    const id = Math.max(0, ...demo.iocs.map((i) => i.id)) + 1;
    demo.iocs.unshift({ id, type: b.type, value: b.value.trim().toLowerCase(), threat: b.threat || null,
      confidence, source: b.source || "Local console", active: true, sightings: 0, incidents: 0 });
    return res.json({ ok: true, source: "demo", iocId: id });
  }
  const rows = await query(
    `INSERT siem.Iocs (IocType, IocValue, ThreatType, Confidence, Source)
     OUTPUT INSERTED.IocId AS id VALUES (@type, @value, @threat, @confidence, @source)`,
    { type: b.type, value: b.value.trim(), threat: b.threat || null, confidence, source: b.source || "Local console" });
  res.json({ ok: true, source: dbType(), iocId: rows[0].id });
}));
app.post("/api/outbox/:id/retry", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const o = demo.outbox.find((x) => x.id === id);
    if (!o) return res.status(404).json({ error: "outbox row not found" });
    o.status = "pending"; o.attempts += 1;
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query(
    `UPDATE siem.NotificationOutbox
     SET Status='pending', Attempts=Attempts+1, NextAttemptAtUtc=SYSUTCDATETIME(), LastError=NULL
     OUTPUT INSERTED.OutboxId AS id WHERE OutboxId=@id AND Status IN ('pending','failed','dead')`, { id });
  if (!rows.length) return res.status(404).json({ error: "outbox row not found or already sent" });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/audit/verify", wrap(async (req, res) => {
  if (!isReady())
    return res.json({ source: "demo", checkedEntries: demo.audit.length, brokenEntries: 0, intact: true });
  const [row] = await query("EXEC siem.usp_VerifyAuditChain");
  res.json({ source: dbType(), checkedEntries: row.CheckedEntries,
    brokenEntries: row.BrokenEntries, intact: row.BrokenEntries === 0 });
}));

/* -------------------------------------------------------------- simulator */
// Scenarios resolve seed rows by name; ingestion + alert creation go through
// usp_IngestEvent / usp_CreateAlert so idempotency + fingerprint dedup are
// the database's, not the client's.
const SCENARIOS = {
  malware: { rule: "Malware Detected by EDR", asset: "WS-FIN-014", sourceType: "edr",
    eventType: "malware_detected", severityId: 5, risk: 96, fingerprint: "mal-ws-fin-014",
    title: "Malware detected on WS-FIN-014", message: "EDR detected suspicious executable (console simulator)",
    username: "finance.user", sourceIp: "10.10.3.14" },
  brute_force: { rule: "Multiple Failed Logins", asset: "SRV-WEB-01", sourceType: "linux",
    eventType: "failed_login", severityId: 4, risk: 82, fingerprint: "bf-srv-web-01",
    title: "Brute-force attempt against SRV-WEB-01", message: "Repeated failed SSH login for admin (console simulator)",
    username: "admin", sourceIp: "198.51.100.44" },
  exfiltration: { rule: "Suspicious Outbound Transfer", asset: "WS-FIN-014", sourceType: "firewall",
    eventType: "large_outbound_transfer", severityId: 4, risk: 88, fingerprint: "exfil-ws-fin-014",
    title: "Suspicious outbound transfer from WS-FIN-014", message: "Large HTTPS upload to rare destination (console simulator)",
    username: "finance.user", sourceIp: "10.10.3.14" },
  phishing: { rule: "Phishing Email Reported", asset: "WS-HR-008", sourceType: "email_gateway",
    eventType: "phishing_reported", severityId: 3, risk: 55, fingerprint: "phish-ws-hr-008",
    title: "Phishing email reported by HR user", message: "User reported phishing email (console simulator)",
    username: "hr.user", sourceIp: "198.51.100.77" },
};
app.post("/api/simulate", wrap(async (req, res) => {
  const key = (req.body || {}).scenario;
  const s = SCENARIOS[key] || SCENARIOS.malware;
  if (!isReady()) {
    demo.events.unshift({ id: Date.now(), source: s.sourceType, event_type: s.eventType,
      outcome: "failure", severity: ["info", "low", "medium", "high", "critical"][s.severityId - 1],
      asset: s.asset, username: s.username, source_ip: s.sourceIp, message: s.message });
    const existing = demo.alerts.find((a) => a.title === s.title && openAlert(a));
    if (existing) { existing.occurrences += 1; return res.json({ ok: true, source: "demo", deduplicated: true, alertId: existing.id }); }
    const id = Math.max(0, ...demo.alerts.map((a) => a.id)) + 1;
    demo.alerts.unshift({ id, title: s.title, rule_name: s.rule, mitre: "", asset: s.asset,
      severity: ["info", "low", "medium", "high", "critical"][s.severityId - 1],
      risk_score: s.risk, risk_band: "high", status: "new", occurrences: 1, assignee: null, assignedToUserId: null });
    return res.json({ ok: true, source: "demo", deduplicated: false, alertId: id });
  }
  const [ids] = await query(`
    SELECT (SELECT TOP 1 RuleId FROM siem.DetectionRules WHERE Name=@rule AND DeletedAtUtc IS NULL) AS ruleId,
           (SELECT TOP 1 CurrentVersion FROM siem.DetectionRules WHERE Name=@rule AND DeletedAtUtc IS NULL) AS ruleVersion,
           (SELECT TOP 1 AssetId FROM siem.Assets WHERE Hostname=@asset AND DeletedAtUtc IS NULL) AS assetId,
           (SELECT TOP 1 LogSourceId FROM siem.LogSources WHERE SourceType=@sourceType ORDER BY LogSourceId) AS logSourceId`,
    { rule: s.rule, asset: s.asset, sourceType: s.sourceType });
  if (!ids || !ids.assetId || !ids.logSourceId)
    return res.status(409).json({ error: "seed data not found — run database/sql-server/02-seed.sql against SIEM_DB first" });
  const now = new Date();
  const rows = await query(`
    DECLARE @eventId bigint, @wasInserted bit, @alertId bigint, @wasNew bit;
    EXEC siem.usp_IngestEvent @LogSourceId=@logSourceId, @ExternalEventId=@externalId,
      @EventTimeUtc=@eventTime, @EventType=@eventType, @SeverityId=@severityId,
      @Message=@message, @AssetId=@assetId, @SourceIp=@sourceIp, @Username=@username,
      @Outcome='failure', @NormalizedJson=N'{"action":"simulate","origin":"local-console"}',
      @EventId=@eventId OUTPUT, @WasInserted=@wasInserted OUTPUT;
    EXEC siem.usp_CreateAlert @RuleId=@ruleId, @RuleVersion=@ruleVersion, @AssetId=@assetId,
      @Title=@title, @SeverityId=@severityId, @RiskScore=@risk, @Fingerprint=@fingerprint,
      @AlertId=@alertId OUTPUT, @WasNew=@wasNew OUTPUT;
    INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId) VALUES (@alertId, @eventTime, @eventId);
    SELECT @eventId AS eventId, @alertId AS alertId, @wasNew AS wasNew;`,
    { logSourceId: ids.logSourceId, externalId: `console-${key || "malware"}-${now.getTime()}`,
      eventTime: now, eventType: s.eventType, severityId: s.severityId, message: s.message,
      assetId: ids.assetId, sourceIp: s.sourceIp, username: s.username,
      ruleId: ids.ruleId, ruleVersion: ids.ruleVersion, title: s.title,
      risk: s.risk, fingerprint: s.fingerprint });
  res.json({ ok: true, source: dbType(), deduplicated: !rows[0].wasNew,
    alertId: rows[0].alertId, eventId: rows[0].eventId });
}));

app.use("/api", (req, res) => res.status(404).json({ error: "not found" }));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "..", "frontend", "index.html")));
// Central error handler: JSON errors, never an HTML stack page. SQL Server
// state-machine / concurrency THROWs become 409 with the database's message;
// permission errors point at the one-time grant.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err.message);
  if ([50011, 50012, 50020, 50021, 50022, 50023].includes(err.number))
    return res.status(409).json({ error: err.message });
  if (err.number === 229 || err.number === 230)
    return res.status(403).json({ error: "database permission denied — run the SIEM_DB grant in local/README-LOCAL.md" });
  if (err.number === 547 || err.number === 2627 || err.number === 2601)
    return res.status(409).json({ error: "database constraint refused the change (duplicate or invalid reference)" });
  res.status(err.status || 500).json({ error: err.type === "entity.parse.failed" ? "invalid JSON" : "internal error" });
});

const PORT = process.env.PORT || 3000;
initDb().finally(() =>
  app.listen(PORT, "0.0.0.0", () => console.log(`SIEM API running on port ${PORT}`))
);
