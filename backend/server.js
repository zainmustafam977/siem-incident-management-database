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
const validId = (req, res) => {
  if (!/^\d+$/.test(String(req.params.id))) { res.status(400).json({ error: "invalid id" }); return null; }
  const id = parseInt(req.params.id, 10);
  if (!Number.isSafeInteger(id) || id <= 0) { res.status(400).json({ error: "invalid id" }); return null; }
  return id;
};
// Body ids: strict positive integer or null (never parseInt("3abc") === 3).
const bodyId = (v) => (/^\d+$/.test(String(v ?? "").trim()) && parseInt(v, 10) > 0 ? parseInt(v, 10) : null);
// Clip free text to the column width so over-long input cannot 500/truncate silently in SQL.
const clip = (v, n) => (v === null || v === undefined ? null : String(v).slice(0, n));
const clipTrim = (v, n) => clip(String(v ?? "").trim(), n);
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
  departments: [
    { id:1, name:"Information Security", location:"Head Office", users:3, assets:1 },
    { id:2, name:"IT Operations", location:"Head Office", users:1, assets:2 },
    { id:3, name:"Finance", location:"Head Office", users:0, assets:2 },
  ],
  permissions: ["alert:view","alert:triage","incident:create","incident:assign","incident:close","rule:manage","evidence:collect","audit:view","asset:manage","user:manage"]
    .map((code,i)=>({ id:i+1, code, description:code.replace(":"," ").replace("_"," ") })),
  userDepartmentAccess: [
    { userId:1, departmentId:1 },{ userId:1, departmentId:2 },{ userId:1, departmentId:3 },
    { userId:2, departmentId:1 },{ userId:2, departmentId:2 },
    { userId:3, departmentId:1 },{ userId:3, departmentId:3 },
    { userId:4, departmentId:1 },{ userId:4, departmentId:2 },{ userId:4, departmentId:3 },
  ],
  assetGroups: [{ id:1, name:"Internet-facing", description:"Assets reachable from the internet", members:[1,2] },
                { id:2, name:"Finance systems", description:"Finance-owned assets", members:[3,4] }],
  vulnerabilities: [{ id:1, cve:"CVE-2026-10001", title:"Demo remote code execution in web framework", cvss:9.8, severity:"critical", publishedDate:null, assets:[2], status:"open" }],
  ipHistory: [
    { assetId:1, ip:"203.0.113.1", primary:true, validFrom:"2026-01-01T00:00:00Z", validTo:null, source:"manual" },
    { assetId:2, ip:"10.10.1.10", primary:true, validFrom:"2026-01-01T00:00:00Z", validTo:null, source:"manual" },
    { assetId:3, ip:"10.10.2.10", primary:true, validFrom:"2026-01-01T00:00:00Z", validTo:null, source:"manual" },
    { assetId:4, ip:"10.10.3.14", primary:true, validFrom:"2026-01-01T00:00:00Z", validTo:null, source:"manual" },
    { assetId:5, ip:"10.10.3.28", primary:true, validFrom:"2026-01-01T00:00:00Z", validTo:null, source:"manual" },
  ],
  ruleVersions: [
    { ruleId:1, version:1, queryLogic:"count(failed_login) >= 10 in 5m by username, source_ip", changeReason:"Initial version", createdBy:"Ayesha Khan" },
    { ruleId:2, version:1, queryLogic:"event_type = malware_detected", changeReason:"Initial version", createdBy:"Ayesha Khan" },
    { ruleId:3, version:1, queryLogic:"bytes_out > threshold AND destination reputation = unknown", changeReason:"Initial version", createdBy:"Ayesha Khan" },
    { ruleId:4, version:1, queryLogic:"email verdict = phishing", changeReason:"Initial version", createdBy:"Ayesha Khan" },
  ],
  suppressions: [],
  sightings: [],
  batches: [
    { id:1, logSourceId:2, source:"linux", idempotencyKey:"seed-ssh", status:"completed", eventCount:2, rejectedCount:0, receivedAt:"2026-12-30T00:12:00Z" },
    { id:2, logSourceId:3, source:"edr", idempotencyKey:"seed-edr", status:"completed", eventCount:1, rejectedCount:0, receivedAt:"2026-12-30T00:20:00Z" },
  ],
  mitre: [
    { techniqueId:"T1110", name:"Brute Force", tactic:"Credential Access" },
    { techniqueId:"T1204", name:"User Execution", tactic:"Execution" },
    { techniqueId:"T1048", name:"Exfiltration Over Alternative Protocol", tactic:"Exfiltration" },
    { techniqueId:"T1566", name:"Phishing", tactic:"Initial Access" },
  ],
  timeline: [
    { id:1, incidentId:1, action:"created", details:"Incident created: Malware and suspicious upload on finance workstation", actor:"Ayesha Khan", createdAt:"2026-12-30T00:27:00Z" },
    { id:2, incidentId:1, action:"status_change", details:"Status: open -> investigating", actor:"Ayesha Khan", createdAt:"2026-12-30T00:28:00Z" },
    { id:3, incidentId:2, action:"created", details:"Incident created: SSH brute-force attempt against web server", actor:"Ayesha Khan", createdAt:"2026-12-30T00:29:00Z" },
  ],
  comments: [],
  incidentAssets: [{ incidentId:1, assetId:4, hostname:"WS-FIN-014", impact:"compromised" },
                   { incidentId:2, assetId:2, hostname:"SRV-WEB-01", impact:"affected" }],
  incidentAlerts: [{ incidentId:1, alertId:2 },{ incidentId:1, alertId:3 },{ incidentId:2, alertId:1 }],
  incidentIocs: [{ incidentId:1, iocId:1 },{ incidentId:1, iocId:2 },{ incidentId:2, iocId:3 }],
  responseActions: [
    { id:1, incidentId:1, type:"isolate_host", target:"WS-FIN-014", status:"in_progress", performedBy:null, performedAt:null, result:null, rollbackPlan:"Reconnect after eradication sign-off" },
    { id:2, incidentId:1, type:"block_ip", target:"198.51.100.99", status:"completed", performedBy:"Bilal Hussain", performedAt:"2026-12-30T00:32:00Z", result:"Blocked at edge firewall", rollbackPlan:"Remove firewall rule" },
    { id:3, incidentId:2, type:"block_ip", target:"198.51.100.44", status:"planned", performedBy:null, performedAt:null, result:null, rollbackPlan:"Remove firewall rule" },
  ],
  evidence: [{ id:1, incidentId:1, type:"log_file", fileName:"edr-ws-fin-014.log",
    storagePath:"evidence/INC-1/edr-ws-fin-014.log", sha256:"b".repeat(64), sizeBytes:2048,
    collectedBy:"Sara Ahmed", collectedAt:"2026-12-30T00:31:00Z", legalHold:false }],
  custody: [{ id:1, evidenceId:1, fromUser:"Sara Ahmed", toUser:"Ayesha Khan",
    purpose:"Handed to incident manager for review", transferredAt:"2026-12-30T00:33:00Z" }],
  sla: [{ priority:"P1", responseMinutes:15, containmentMinutes:120, resolutionMinutes:240 },
        { priority:"P2", responseMinutes:60, containmentMinutes:480, resolutionMinutes:1440 },
        { priority:"P3", responseMinutes:240, containmentMinutes:1440, resolutionMinutes:4320 },
        { priority:"P4", responseMinutes:1440, containmentMinutes:4320, resolutionMinutes:10080 }],
  retention: [{ dataClass:"security_events", hotDays:180, archiveDays:365, legalBasis:"Internal policy" },
              { dataClass:"audit_log", hotDays:365, archiveDays:2555, legalBasis:"Internal policy" },
              { dataClass:"evidence", hotDays:365, archiveDays:2555, legalBasis:"Legal hold overrides disposal" }],
  severityLevels: [{ id:1, code:"info", displayName:"Info", rank:1 },{ id:2, code:"low", displayName:"Low", rank:2 },
    { id:3, code:"medium", displayName:"Medium", rank:3 },{ id:4, code:"high", displayName:"High", rank:4 },
    { id:5, code:"critical", displayName:"Critical", rank:5 }],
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
      (SELECT COUNT(*) FROM siem.Assets WHERE DeletedAtUtc IS NULL) AS [assets],
      (SELECT COUNT_BIG(*) FROM siem.SecurityEvents) AS [events],
      (SELECT ISNULL(SUM(EventsPerSecond),0) FROM siem.LogSources WHERE Status='healthy') AS eps,
      (SELECT COUNT(*) FROM siem.LogSources WHERE Status='healthy') AS sourcesHealthy,
      (SELECT COUNT(*) FROM siem.LogSources) AS sourcesTotal,
      (SELECT COUNT(*) FROM siem.NotificationOutbox WHERE Status='pending') AS outboxPending,
      (SELECT COUNT_BIG(*) FROM siem.AuditLog) AS auditEntries,
      (SELECT TOP 1 EntryHash FROM siem.AuditLog ORDER BY AuditId DESC) AS auditHead`);
  const severityBreakdown = await query(
    "SELECT Severity AS severity, COUNT(*) AS [count] FROM siem.v_OpenAlertQueue GROUP BY Severity");
  const mitreCoverage = await query(`
    SELECT t.Tactic AS tactic, COUNT(DISTINCT r.RuleId) AS [rules], COUNT(DISTINCT a.AlertId) AS alerts
    FROM siem.MitreTechniques t
    LEFT JOIN siem.RuleTechniques rt ON rt.TechniqueId = t.TechniqueId
    LEFT JOIN siem.DetectionRules r ON r.RuleId = rt.RuleId AND r.DeletedAtUtc IS NULL
    LEFT JOIN siem.Alerts a ON a.RuleId = r.RuleId AND a.Status IN ('new','triaged','escalated')
    GROUP BY t.Tactic ORDER BY alerts DESC, tactic`);
  const alerts = await query(alertsSql("TOP 10"));
  const incidents = await query(incidentsSql("TOP 10"));
  res.json({ source: dbType(), ...counts, severityBreakdown, mitreCoverage, alerts, incidents });
}));

function alertsSql(top = "TOP 500") {
  return `
  SELECT ${top} a.AlertId AS id, a.Title AS title, r.Name AS rule_name,
    (SELECT STRING_AGG(rt.TechniqueId, ', ') FROM siem.RuleTechniques rt WHERE rt.RuleId = a.RuleId) AS mitre,
    ast.Hostname AS asset, s.Code AS severity, a.RiskScore AS risk_score, a.RiskBand AS risk_band,
    a.Status AS [status], a.OccurrenceCount AS occurrences,
    u.FullName AS assignee, a.AssignedToUserId AS assignedToUserId,
    a.FirstSeenAtUtc AS firstSeenAt, a.LastSeenAtUtc AS lastSeenAt
  FROM siem.Alerts a
  JOIN siem.SeverityLevels s ON s.SeverityId = a.SeverityId
  LEFT JOIN siem.DetectionRules r ON r.RuleId = a.RuleId
  LEFT JOIN siem.Assets ast ON ast.AssetId = a.AssetId
  LEFT JOIN siem.Users u ON u.UserId = a.AssignedToUserId
  ORDER BY CASE WHEN a.Status IN ('new','triaged','escalated') THEN 0 ELSE 1 END, a.RiskScore DESC, a.AlertId DESC`;
}
function incidentsSql(top = "TOP 500") {
  return `
  SELECT ${top} i.IncidentId AS id, i.IncidentNumber AS number, i.Title AS title,
    i.Category AS [category], UPPER(i.PriorityCode) AS priority, s.Code AS severity,
    i.Status AS [status],
    (SELECT STRING_AGG(ast.Hostname, ', ') FROM siem.IncidentAssets ia
       JOIN siem.Assets ast ON ast.AssetId = ia.AssetId WHERE ia.IncidentId = i.IncidentId) AS asset,
    u.FullName AS assignee, i.AssignedToUserId AS assignedToUserId,
    i.Description AS [description], i.RootCause AS rootCause,
    i.DetectedAtUtc AS detectedAt, i.ResponseDueAtUtc AS responseDueAt,
    i.ResolutionDueAtUtc AS resolutionDueAt,
    CAST(CASE WHEN i.Status <> 'closed' AND SYSUTCDATETIME() > i.ResolutionDueAtUtc THEN 1 ELSE 0 END AS bit) AS slaBreached
  FROM siem.Incidents i
  JOIN siem.SeverityLevels s ON s.SeverityId = i.SeverityId
  LEFT JOIN siem.Users u ON u.UserId = i.AssignedToUserId
  ORDER BY CASE WHEN i.Status = 'closed' THEN 1 ELSE 0 END, i.PriorityCode, i.IncidentId DESC`;
}

function filterPage(req, rows) {
  const q = String(req.query.q || "").toLowerCase();
  const status = String(req.query.status || "").toLowerCase();
  const severity = String(req.query.severity || "").toLowerCase();
  let out = rows.filter((r) =>
    (!q || JSON.stringify(r).toLowerCase().includes(q)) &&
    (!status || String(r.status || "").toLowerCase() === status) &&
    (!severity || String(r.severity || "").toLowerCase() === severity));
  const total = out.length;
  const pageSize = Math.min(200, Math.max(1, parseInt(req.query.pageSize, 10) || total || 1));
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  if (req.query.page || req.query.pageSize) out = out.slice((page - 1) * pageSize, page * pageSize);
  return { rows: out, total, page, pageSize };
}
const read = (demoRows, sqlText) => wrap(async (req, res) => {
  const rows = !isReady() ? (typeof demoRows === "function" ? demoRows() : demoRows)
    : await query(sqlText);
  const fp = filterPage(req, rows);
  res.set("X-Total-Count", String(fp.total));
  if (req.query.envelope) return res.json({ ...fp, source: dbType() });
  res.json(fp.rows);
});

app.get("/api/alerts", read(demo.alerts, alertsSql()));
app.get("/api/incidents", read(demo.incidents, incidentsSql()));
app.get("/api/events", read(demo.events, `
  SELECT TOP 500 e.EventId AS id, ls.SourceType AS [source], e.EventType AS event_type,
    e.Outcome AS outcome, s.Code AS severity, ast.Hostname AS asset,
    e.Username AS username, e.SourceIp AS source_ip, e.Message AS [message],
    e.EventTimeUtc AS eventTimeAt
  FROM siem.SecurityEvents e
  JOIN siem.LogSources ls ON ls.LogSourceId = e.LogSourceId
  JOIN siem.SeverityLevels s ON s.SeverityId = e.SeverityId
  LEFT JOIN siem.Assets ast ON ast.AssetId = e.AssetId
  ORDER BY e.EventTimeUtc DESC, e.EventId DESC`));
app.get("/api/assets", read(demo.assets, `
  SELECT a.AssetId AS id, a.Hostname AS hostname, a.AssetType AS [type],
    a.OperatingSystem AS os, d.Name AS department, ar.Criticality AS severity,
    a.Status AS [status], a.IsInternetFacing AS internet_facing,
    (SELECT TOP 1 IpAddress FROM siem.AssetIpHistory h
      WHERE h.AssetId = a.AssetId AND h.ValidToUtc IS NULL ORDER BY h.IsPrimary DESC) AS ip,
    ar.OpenAlerts AS openAlerts, ar.OpenIncidents AS openIncidents,
    ar.OpenVulnerabilities AS openVulnerabilities, ar.HighestAlertRisk AS highestRisk
  FROM siem.Assets a
  JOIN siem.v_AssetRisk ar ON ar.AssetId = a.AssetId
  LEFT JOIN siem.Departments d ON d.DepartmentId = a.DepartmentId
  WHERE a.DeletedAtUtc IS NULL ORDER BY ar.HighestAlertRisk DESC, a.Hostname`));
app.get("/api/rules", read(demo.rules, `
  SELECT r.RuleId AS id, r.Name AS [name], r.Description AS [description], s.Code AS severity,
    r.IsEnabled AS enabled, r.CurrentVersion AS [version],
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
  SELECT i.IocId AS id, i.IocType AS [type], i.IocValue AS [value], i.ThreatType AS threat,
    i.Confidence AS confidence, i.Source AS [source], i.IsActive AS active,
    (SELECT COUNT(*) FROM siem.IocSightings sg WHERE sg.IocId = i.IocId) AS sightings,
    (SELECT COUNT(*) FROM siem.IncidentIocs ii WHERE ii.IocId = i.IocId) AS [incidents],
    i.FirstSeenAtUtc AS firstSeenAt, i.LastSeenAtUtc AS lastSeenAt
  FROM siem.Iocs i ORDER BY i.Confidence DESC, i.IocId`));
app.get("/api/rbac", wrap(async (req, res) => {
  if (!isReady()) return res.json({ users: demo.users, roles: demo.roles,
    permissions: demo.permissions, departments: demo.departments,
    userDepartmentAccess: demo.userDepartmentAccess,
    matrix: demo.roles.map(r => ({ role: r.name, permissions: r.permissions ? r.permissions.split(", ") : [] })),
    editable: false, note: "Identity/RBAC changes are admin work: DENY on Users/Roles/Permissions/RolePermissions/UserRoles/UserDepartmentAccess for siem_app." });
  const users = await query(`
    SELECT u.UserId AS id, u.FullName AS [name], u.Email AS email, d.Name AS department,
      u.IsActive AS active,
      (SELECT STRING_AGG(r.Name, ', ') FROM siem.UserRoles ur
         JOIN siem.Roles r ON r.RoleId = ur.RoleId WHERE ur.UserId = u.UserId) AS [roles],
      ISNULL(w.OpenAlerts,0) AS openAlerts, ISNULL(w.OpenIncidents,0) AS openIncidents
    FROM siem.Users u
    LEFT JOIN siem.Departments d ON d.DepartmentId = u.PrimaryDepartmentId
    LEFT JOIN siem.v_AnalystWorkload w ON w.UserId = u.UserId
    WHERE u.DeletedAtUtc IS NULL ORDER BY u.UserId`);
  const roles = await query(`
    SELECT r.RoleId AS id, r.Name AS [name], r.Description AS [description],
      (SELECT STRING_AGG(p.Code, ', ') FROM siem.RolePermissions rp
         JOIN siem.Permissions p ON p.PermissionId = rp.PermissionId WHERE rp.RoleId = r.RoleId) AS permissions
    FROM siem.Roles r ORDER BY r.RoleId`);
  const permissions = await query(
    "SELECT PermissionId AS id, Code AS [code], Description AS [description] FROM siem.Permissions ORDER BY PermissionId");
  const departments = await query(`
    SELECT d.DepartmentId AS id, d.Name AS [name], d.Location AS location,
      (SELECT COUNT(*) FROM siem.Users u WHERE u.PrimaryDepartmentId=d.DepartmentId AND u.DeletedAtUtc IS NULL) AS [users],
      (SELECT COUNT(*) FROM siem.Assets a WHERE a.DepartmentId=d.DepartmentId AND a.DeletedAtUtc IS NULL) AS assets
    FROM siem.Departments d ORDER BY d.DepartmentId`);
  const userDepartmentAccess = await query(
    "SELECT UserId AS userId, DepartmentId AS departmentId FROM siem.UserDepartmentAccess ORDER BY UserId, DepartmentId");
  const matrix = roles.map(r => ({ role: r.name, permissions: r.permissions ? r.permissions.split(", ") : [] }));
  res.json({ users, roles, permissions, departments, userDepartmentAccess, matrix,
    editable: false, note: "Identity/RBAC changes are admin work: DENY on Users/Roles/Permissions/RolePermissions/UserRoles/UserDepartmentAccess for siem_app." });
}));
app.get("/api/audit", read(demo.audit, `
  SELECT TOP 500 a.AuditId AS id, u.FullName AS actor, a.EntityType AS entity,
    a.EntityId AS entityId, a.Action AS [action], a.EntryHash AS [hash],
    a.PrevHash AS prevHash, a.CreatedAtUtc AS createdAt
  FROM siem.AuditLog a LEFT JOIN siem.Users u ON u.UserId = a.ActorUserId
  ORDER BY a.AuditId DESC`));
app.get("/api/outbox", read(demo.outbox, `
  SELECT TOP 500 OutboxId AS id, Topic AS topic, Status AS [status], Attempts AS attempts,
    PayloadJson AS payload, NextAttemptAtUtc AS nextAttemptAt, LastError AS lastError,
    CreatedAtUtc AS createdAt, SentAtUtc AS sentAt
  FROM siem.NotificationOutbox ORDER BY OutboxId DESC`));
app.get("/api/log-sources", read(demo.logSources, `
  SELECT ls.LogSourceId AS id, ls.SourceType AS [type], ls.VendorProduct AS vendor,
    ls.CollectionMethod AS [method], ast.Hostname AS asset, ls.Status AS [status],
    ls.EventsPerSecond AS eps, ls.LastEventAtUtc AS lastEventAt
  FROM siem.LogSources ls LEFT JOIN siem.Assets ast ON ast.AssetId = ls.AssetId
  ORDER BY ls.LogSourceId`));
app.get("/api/system", wrap(async (req, res) => {
  if (!isReady()) return res.json({
    source: "demo", tables: 40, views: 5, procedures: 7, triggers: 25,
    sla: demo.sla,
    retention: demo.retention,
    mttr: [], evidence: demo.evidence, responseActions: demo.responseActions,
    suppressions: demo.suppressions,
    partitions: [{ table:"SecurityEvents", partition:1, rows:0 },{ table:"SecurityEvents", partition:2, rows:5 },
      { table:"AuditLog", partition:2, rows:demo.audit.length }],
    indexes: 77, foreignKeys: 65, checkConstraints: 84, rlsPolicies: 3,
    migrations: [{ version:1, name:"professional_siem_schema_sqlserver" }],
    severityLevels: demo.severityLevels, departments: demo.departments,
    vulnerabilities: demo.vulnerabilities, assetGroups: demo.assetGroups,
    batches: demo.batches, editablePolicies: false,
    note: "SLA/retention policy edits are admin work (DENY for siem_app); values shown live from policy tables.",
  });
  const [counts] = await query(`
    SELECT (SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID('siem')) AS [tables],
      (SELECT COUNT(*) FROM sys.views WHERE schema_id = SCHEMA_ID('siem')) AS [views],
      (SELECT COUNT(*) FROM sys.procedures WHERE schema_id = SCHEMA_ID('siem')) AS [procedures],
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
    EvidenceType AS [type], FileName AS fileName, SizeBytes AS sizeBytes,
    IsLegalHold AS legalHold, CollectedAtUtc AS collectedAt FROM siem.Evidence ORDER BY EvidenceId DESC`);
  const responseActions = await query(`SELECT TOP 50 ActionId AS id, IncidentId AS incidentId,
    ActionType AS [type], Target AS target, Status AS [status], Result AS result
    FROM siem.ResponseActions ORDER BY ActionId DESC`);
  const suppressions = await query(`SELECT TOP 50 s.SuppressionId AS id, r.Name AS [rule],
    ast.Hostname AS asset, s.Reason AS [reason], s.ExpiresAtUtc AS expiresAt
    FROM siem.AlertSuppressions s
    LEFT JOIN siem.DetectionRules r ON r.RuleId = s.RuleId
    LEFT JOIN siem.Assets ast ON ast.AssetId = s.AssetId ORDER BY s.SuppressionId DESC`);
  const partitions = await query(`
    SELECT OBJECT_NAME(p.object_id) AS [table], p.partition_number AS [partition],
      SUM(p.rows) AS [rows] FROM sys.partitions p
    WHERE p.object_id IN (OBJECT_ID('siem.SecurityEvents'), OBJECT_ID('siem.AuditLog'))
      AND p.index_id IN (0,1)
    GROUP BY p.object_id, p.partition_number ORDER BY [table], partition`);
  const [meta] = await query(`
    SELECT (SELECT COUNT(*) FROM sys.indexes i JOIN sys.tables t ON t.object_id=i.object_id
              WHERE t.schema_id=SCHEMA_ID('siem') AND i.index_id>0) AS [indexes],
      (SELECT COUNT(*) FROM sys.foreign_keys WHERE schema_id=SCHEMA_ID('siem')) AS foreignKeys,
      (SELECT COUNT(*) FROM sys.check_constraints WHERE schema_id=SCHEMA_ID('siem')) AS checkConstraints,
      (SELECT COUNT(*) FROM sys.security_policies WHERE schema_id=SCHEMA_ID('siem') AND is_enabled=1) AS rlsPolicies`);
  const migrations = await query(
    "SELECT Version AS [version], Name AS [name], AppliedAtUtc AS appliedAt FROM siem.SchemaMigrations ORDER BY Version");
  const severityLevels = await query(
    "SELECT SeverityId AS id, Code AS [code], DisplayName AS displayName, RankOrder AS [rank] FROM siem.SeverityLevels ORDER BY RankOrder");
  const departments = await query(
    "SELECT DepartmentId AS id, Name AS [name], Location AS location FROM siem.Departments ORDER BY DepartmentId");
  const vulnerabilities = await query(`
    SELECT v.VulnerabilityId AS id, v.CveId AS cve, v.Title AS title, v.CvssScore AS cvss,
      s.Code AS severity, v.PublishedDate AS publishedDate,
      (SELECT COUNT(*) FROM siem.AssetVulnerabilities av WHERE av.VulnerabilityId=v.VulnerabilityId AND av.Status='open') AS openAssets
    FROM siem.Vulnerabilities v JOIN siem.SeverityLevels s ON s.SeverityId=v.SeverityId`);
  const assetGroups = await query(`
    SELECT g.AssetGroupId AS id, g.Name AS [name], g.Description AS [description],
      (SELECT STRING_AGG(ast.Hostname, ', ') FROM siem.AssetGroupMembers m
         JOIN siem.Assets ast ON ast.AssetId=m.AssetId WHERE m.AssetGroupId=g.AssetGroupId) AS members
    FROM siem.AssetGroups g ORDER BY g.AssetGroupId`);
  const batches = await query(`
    SELECT TOP 50 b.BatchId AS id, b.LogSourceId AS logSourceId, ls.SourceType AS [source],
      b.IdempotencyKey AS idempotencyKey, b.Status AS [status], b.EventCount AS eventCount,
      b.RejectedCount AS rejectedCount, b.ReceivedAtUtc AS receivedAt
    FROM siem.IngestionBatches b JOIN siem.LogSources ls ON ls.LogSourceId=b.LogSourceId
    ORDER BY b.BatchId DESC`);
  res.json({ source: dbType(), ...counts, ...meta, sla, retention, mttr, evidence,
    responseActions, suppressions, partitions, migrations, severityLevels, departments,
    vulnerabilities, assetGroups, batches, editablePolicies: false,
    note: "SLA/retention policy edits are admin work (DENY for siem_app); values shown live from policy tables." });
}));
app.get("/api/incidents/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const incident = demo.incidents.find((i) => i.id === id);
    if (!incident) return res.status(404).json({ error: "incident not found" });
    return res.json({ incident,
      timeline: demo.timeline.filter(t => t.incidentId === id),
      comments: demo.comments.filter(c => c.incidentId === id),
      alerts: demo.alerts.filter(a => demo.incidentAlerts.some(x => x.incidentId===id && x.alertId===a.id)),
      assets: demo.incidentAssets.filter(x => x.incidentId === id),
      iocs: demo.iocs.filter(i => demo.incidentIocs.some(x => x.incidentId===id && x.iocId===i.id)),
      actions: demo.responseActions.filter(a => a.incidentId === id),
      evidence: demo.evidence.filter(e => e.incidentId === id)
        .map(e => ({ ...e, custody: demo.custody.filter(c => c.evidenceId === e.id) })) });
  }
  const [incident] = await query(incidentsSql("TOP 1").replace("ORDER BY", `WHERE i.IncidentId = @id ORDER BY`), { id });
  if (!incident) return res.status(404).json({ error: "incident not found" });
  const timeline = await query(`SELECT t.TimelineId AS id, t.ActionType AS [action], t.Details AS details, t.MetadataJson AS metadata,
    u.FullName AS actor, t.CreatedAtUtc AS createdAt FROM siem.IncidentTimeline t
    LEFT JOIN siem.Users u ON u.UserId = t.ActorUserId
    WHERE t.IncidentId = @id ORDER BY t.TimelineId`, { id });
  const comments = await query(`SELECT c.CommentId AS id, c.Body AS body, c.IsInternal AS internal, u.FullName AS author,
    c.CreatedAtUtc AS createdAt FROM siem.IncidentComments c
    JOIN siem.Users u ON u.UserId = c.AuthorUserId
    WHERE c.IncidentId = @id ORDER BY c.CommentId`, { id });
  const alerts = await query(`SELECT a.AlertId AS id, a.Title AS title, s.Code AS severity,
    a.RiskScore AS risk_score, a.Status AS [status] FROM siem.IncidentAlerts ia
    JOIN siem.Alerts a ON a.AlertId = ia.AlertId
    JOIN siem.SeverityLevels s ON s.SeverityId = a.SeverityId WHERE ia.IncidentId = @id`, { id });
  const iocs = await query(`SELECT i.IocId AS id, i.IocType AS [type], i.IocValue AS [value],
    i.ThreatType AS threat, i.Confidence AS confidence, i.IsActive AS active FROM siem.IncidentIocs ii
    JOIN siem.Iocs i ON i.IocId = ii.IocId WHERE ii.IncidentId = @id`, { id });
  const actions = await query(`SELECT a.ActionId AS id, a.ActionType AS [type], a.Target AS target,
    a.Status AS [status], a.Result AS [result], a.RollbackPlan AS rollbackPlan,
    u.FullName AS performedBy, a.PerformedAtUtc AS performedAt
    FROM siem.ResponseActions a LEFT JOIN siem.Users u ON u.UserId = a.PerformedByUserId
    WHERE a.IncidentId = @id ORDER BY a.ActionId`, { id });
  const assets = await query(`SELECT ia.AssetId AS assetId, ast.Hostname AS hostname, ia.Impact AS impact,
    ast.AssetType AS [type], ast.Status AS [status] FROM siem.IncidentAssets ia
    JOIN siem.Assets ast ON ast.AssetId = ia.AssetId WHERE ia.IncidentId = @id`, { id });
  const evidence = await query(`SELECT e.EvidenceId AS id, e.EvidenceType AS [type], e.FileName AS fileName,
    e.StoragePath AS storagePath, e.Sha256Hash AS sha256, e.SizeBytes AS sizeBytes,
    e.IsLegalHold AS legalHold, u.FullName AS collectedBy, e.CollectedAtUtc AS collectedAt
    FROM siem.Evidence e JOIN siem.Users u ON u.UserId = e.CollectedByUserId
    WHERE e.IncidentId = @id`, { id });
  for (const e of evidence) e.custody = await query(
    `SELECT c.CustodyId AS id, fu.FullName AS fromUser, tu.FullName AS toUser,
       c.Purpose AS purpose, c.TransferredAtUtc AS transferredAt
     FROM siem.EvidenceCustody c
     LEFT JOIN siem.Users fu ON fu.UserId = c.FromUserId
     JOIN siem.Users tu ON tu.UserId = c.ToUserId
     WHERE c.EvidenceId = @eid ORDER BY c.CustodyId`, { eid: e.id });
  res.json({ incident, timeline, comments, alerts, assets, iocs, actions, evidence });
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
    a.status = status; a.closureReason = status.startsWith('closed') ? clipTrim((req.body||{}).closureReason, 1000) || null : null;
    a.closedAt = status.startsWith('closed') ? new Date().toISOString() : null;
    a.closedByUserId = status.startsWith('closed') ? actorUserId : null;
    return res.json({ ok: true, source: "demo" });
  }
  // CK_Alerts_ClosedConsistency: closed_* requires ClosedAtUtc, open requires NULL.
  const rows = await query(
    `DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.Alerts SET Status=@s,
       ClosureReason = CASE WHEN @s LIKE 'closed%' THEN @reason ELSE NULL END,
       ClosedAtUtc = CASE WHEN @s LIKE 'closed%' THEN SYSUTCDATETIME() ELSE NULL END,
       ClosedByUserId = CASE WHEN @s LIKE 'closed%' THEN @actor ELSE NULL END
     OUTPUT INSERTED.AlertId INTO @out WHERE AlertId=@id; SELECT v AS id FROM @out`,
    { s: status, id, actor: actorUserId, reason: clipTrim((req.body || {}).closureReason, 1000) || null });
  if (!rows.length) return res.status(404).json({ error: "alert not found" });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/alerts/:id/assign", wrap(async (req, res) => {
  const userId = bodyId((req.body || {}).userId);
  if (!userId) return res.status(400).json({ error: "invalid userId" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const a = demo.alerts.find((x) => x.id === id);
    const u = demo.users.find((x) => x.id === userId);
    if (!a || !u) return res.status(404).json({ error: "alert or user not found" });
    a.assignedToUserId = userId; a.assignee = u.name;
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query(
    "DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.Alerts SET AssignedToUserId=@u OUTPUT INSERTED.AlertId INTO @out WHERE AlertId=@id; SELECT v AS id FROM @out",
    { u: userId, id });
  if (!rows.length) return res.status(404).json({ error: "alert not found" });
  res.json({ ok: true, source: dbType() });
}));

const INCIDENT_STATUSES = ["open", "investigating", "contained", "eradicated", "recovered", "closed", "reopened"];
const INCIDENT_ALIAS = { new: "open", triaged: "investigating" };
app.post("/api/incidents/:id/transition", wrap(async (req, res) => {
  const status = INCIDENT_ALIAS[(req.body || {}).status] || (req.body || {}).status;
  const rootCause = clipTrim((req.body || {}).rootCause, 4000) || null;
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
  try {
    await query("EXEC siem.usp_TransitionIncident @IncidentId=@id, @NewStatus=@s, @RootCause=@rc",
      { id, s: status, rc: rootCause });
  } catch (err) {
    // Older installs: proc did not set ClosedAtUtc, so closing tripped
    // CK_Incidents_ClosedConsistency (547). Fall back to a direct update
    // that sets status + ClosedAtUtc atomically (state-machine trigger
    // still validates the transition). Run 06-upgrade-2026-12-31.sql to fix the proc.
    if (err.number !== 547) throw err;
    const rows = await query(
      `DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.Incidents SET Status=@s, RootCause=ISNULL(@rc, RootCause),
         ClosedAtUtc = CASE WHEN @s='closed' THEN SYSUTCDATETIME() ELSE NULL END
       OUTPUT INSERTED.IncidentId INTO @out WHERE IncidentId=@id; SELECT v AS id FROM @out`,
      { id, s: status, rc: rootCause });
    if (!rows.length) return res.status(404).json({ error: "incident not found" });
    return res.json({ ok: true, source: dbType() });
  }
  // Belt-and-braces for any proc version: keep ClosedAtUtc consistent.
  await query(
    `UPDATE siem.Incidents
     SET ClosedAtUtc = CASE WHEN Status='closed' THEN ISNULL(ClosedAtUtc, SYSUTCDATETIME()) ELSE NULL END
     WHERE IncidentId=@id
       AND ((Status='closed' AND ClosedAtUtc IS NULL) OR (Status<>'closed' AND ClosedAtUtc IS NOT NULL))`,
    { id });
  res.json({ ok: true, source: dbType() });
}));
app.post("/api/incidents/:id/assign", wrap(async (req, res) => {
  const userId = bodyId((req.body || {}).userId);
  if (!userId) return res.status(400).json({ error: "invalid userId" });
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
  const body = clipTrim((req.body || {}).body, 4000);
  if (!body) return res.status(400).json({ error: "comment body required" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    demo.comments.push({ id:demo.comments.length+1, incidentId:id, body, internal:true,
      author:"Ayesha Khan", createdAt:new Date().toISOString() });
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query(
    `INSERT siem.IncidentComments (IncidentId, AuthorUserId, Body)
     OUTPUT INSERTED.CommentId AS id VALUES (@id, @author, @body)`,
    { id, author: actorUserId, body });
  res.json({ ok: true, source: dbType(), commentId: rows[0].id });
}));
app.post("/api/incidents/from-alerts", wrap(async (req, res) => {
  const b = req.body || {};
  const alertIds = [...new Set((Array.isArray(b.alertIds) ? b.alertIds : [])
    .map(bodyId).filter(Boolean))].slice(0, 100);
  if (!alertIds.length) return res.status(400).json({ error: "alertIds required" });
  const title = clip(b.title || "Incident escalated from console", 300);
  const category = ["malware", "phishing", "unauthorized_access", "data_exfiltration",
    "denial_of_service", "insider_threat", "vulnerability_exploitation", "policy_violation", "other"]
    .includes(b.category) ? b.category : "other";
  const priority = ["p1", "p2", "p3", "p4"].includes(String(b.priority || "").toLowerCase())
    ? String(b.priority).toLowerCase() : "p2";
  const severityId = Math.min(5, Math.max(1, parseInt(b.severityId, 10) || 4));
  const assigned = bodyId(b.assignedToUserId);
  if (!isReady()) {
    const id = Math.max(0, ...demo.incidents.map((i) => i.id)) + 1;
    demo.incidents.unshift({ id, number: "INC-2026-" + String(id).padStart(5, "0"), title,
      category, priority: priority.toUpperCase(), severity: "high", status: "open",
      asset: null, assignee: null, assignedToUserId: assigned, slaBreached: false });
    demo.alerts.forEach((a) => { if (alertIds.includes(a.id)) a.status = "escalated"; });
    return res.json({ ok: true, source: "demo", incidentId: id });
  }
  const inputs = { title, category, priority, severityId, assigned, description: clip(b.description, 4000) || null };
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
    `DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.DetectionRules SET IsEnabled = 1 - IsEnabled
     OUTPUT INSERTED.IsEnabled INTO @out WHERE RuleId=@id AND DeletedAtUtc IS NULL; SELECT v AS enabled FROM @out`, { id });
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
    demo.iocs.unshift({ id, type: b.type, value: clipTrim(b.value, 800).toLowerCase(), threat: clip(b.threat, 150) || null,
      confidence, source: clip(b.source, 200) || "Local console", active: true, sightings: 0, incidents: 0 });
    return res.json({ ok: true, source: "demo", iocId: id });
  }
  const rows = await query(
    `DECLARE @out TABLE(v nvarchar(400)); INSERT siem.Iocs (IocType, IocValue, ThreatType, Confidence, Source)
     OUTPUT INSERTED.IocId INTO @out VALUES (@type, @value, @threat, @confidence, @source); SELECT v AS id FROM @out`,
    { type: b.type, value: clipTrim(b.value, 800), threat: clip(b.threat, 150) || null, confidence, source: clip(b.source, 200) || "Local console" });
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
  res.json({ source: dbType(), checkedEntries: Number(row.CheckedEntries),
    brokenEntries: Number(row.BrokenEntries), intact: Number(row.BrokenEntries) === 0 });
}));


/* ------------------------------------------------- detail + parity APIs */
app.get("/api/alerts/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const alert = demo.alerts.find(a => a.id === id);
    if (!alert) return res.status(404).json({ error: "alert not found" });
    return res.json({ alert, events: demo.events.filter(e => e.asset === alert.asset),
      incidentId: (demo.incidentAlerts.find(x => x.alertId === id) || {}).incidentId || null,
      suppressions: demo.suppressions.filter(x => x.asset === alert.asset) });
  }
  const [alert] = await query(alertsSql("TOP 1").replace("ORDER BY", "WHERE a.AlertId=@id ORDER BY"), { id });
  if (!alert) return res.status(404).json({ error: "alert not found" });
  const [extra] = await query(`SELECT a.Fingerprint AS fingerprint, a.DepartmentId AS departmentId,
      d.Name AS department, a.ClosedAtUtc AS closedAt, a.ClosureReason AS closureReason,
      cu.FullName AS closedBy, a.RuleId AS ruleId, a.RuleVersion AS ruleVersion, a.AssetId AS assetId
    FROM siem.Alerts a LEFT JOIN siem.Departments d ON d.DepartmentId=a.DepartmentId
    LEFT JOIN siem.Users cu ON cu.UserId=a.ClosedByUserId WHERE a.AlertId=@id`, { id });
  const events = await query(`SELECT e.EventId AS id, ls.SourceType AS [source], e.EventType AS event_type,
      e.Outcome AS outcome, s.Code AS severity, ast.Hostname AS asset, e.Username AS username,
      e.SourceIp AS source_ip, e.Message AS [message], e.EventTimeUtc AS eventTimeAt
    FROM siem.AlertEvents ae
    JOIN siem.SecurityEvents e ON e.EventTimeUtc=ae.EventTimeUtc AND e.EventId=ae.EventId
    JOIN siem.LogSources ls ON ls.LogSourceId=e.LogSourceId
    JOIN siem.SeverityLevels s ON s.SeverityId=e.SeverityId
    LEFT JOIN siem.Assets ast ON ast.AssetId=e.AssetId
    WHERE ae.AlertId=@id ORDER BY e.EventTimeUtc`, { id });
  const [link] = await query("SELECT IncidentId AS incidentId FROM siem.IncidentAlerts WHERE AlertId=@id", { id });
  const suppressions = await query(`SELECT sup.SuppressionId AS id, r.Name AS [rule], ast.Hostname AS asset,
      sup.Reason AS [reason], sup.ExpiresAtUtc AS expiresAt
    FROM siem.AlertSuppressions sup
    LEFT JOIN siem.DetectionRules r ON r.RuleId=sup.RuleId
    LEFT JOIN siem.Assets ast ON ast.AssetId=sup.AssetId
    WHERE sup.ExpiresAtUtc > SYSUTCDATETIME()
      AND (sup.RuleId=@ruleId OR sup.AssetId=@assetId)`,
    { ruleId: extra.ruleId, assetId: extra.assetId });
  res.json({ alert: { ...alert, ...extra }, events,
    incidentId: link ? link.incidentId : null, suppressions });
}));
app.get("/api/assets/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const asset = demo.assets.find(a => a.id === id);
    if (!asset) return res.status(404).json({ error: "asset not found" });
    return res.json({ asset, ipHistory: demo.ipHistory.filter(x => x.assetId === id),
      groups: demo.assetGroups.filter(g => g.members.includes(id)),
      vulnerabilities: demo.vulnerabilities.filter(v => v.assets.includes(id)),
      alerts: demo.alerts.filter(a => a.asset === asset.hostname),
      incidents: demo.incidents.filter(i => i.asset === asset.hostname),
      events: demo.events.filter(e => e.asset === asset.hostname) });
  }
  const [asset] = await query(`SELECT a.AssetId AS id, a.Hostname AS hostname, a.AssetType AS [type],
      a.OperatingSystem AS os, d.Name AS department, u.FullName AS [owner],
      ar.Criticality AS severity, a.Status AS [status], a.IsInternetFacing AS internet_facing,
      a.DataClassification AS classification, a.AttributesJson AS attributes,
      ar.OpenAlerts AS openAlerts, ar.OpenIncidents AS openIncidents,
      ar.OpenVulnerabilities AS openVulnerabilities, ar.HighestAlertRisk AS highestRisk
    FROM siem.Assets a JOIN siem.v_AssetRisk ar ON ar.AssetId=a.AssetId
    LEFT JOIN siem.Departments d ON d.DepartmentId=a.DepartmentId
    LEFT JOIN siem.Users u ON u.UserId=a.OwnerUserId
    WHERE a.AssetId=@id AND a.DeletedAtUtc IS NULL`, { id });
  if (!asset) return res.status(404).json({ error: "asset not found" });
  const ipHistory = await query(`SELECT AssetIpId AS id, IpAddress AS ip, IsPrimary AS [primary],
      ValidFromUtc AS validFrom, ValidToUtc AS validTo, Source AS source
    FROM siem.AssetIpHistory WHERE AssetId=@id ORDER BY ValidFromUtc DESC`, { id });
  const groups = await query(`SELECT g.AssetGroupId AS id, g.Name AS [name], g.Description AS description
    FROM siem.AssetGroupMembers m JOIN siem.AssetGroups g ON g.AssetGroupId=m.AssetGroupId
    WHERE m.AssetId=@id`, { id });
  const vulnerabilities = await query(`SELECT v.VulnerabilityId AS id, v.CveId AS cve, v.Title AS title,
      v.CvssScore AS cvss, s.Code AS severity, av.Status AS [status], av.DetectedAtUtc AS detectedAt,
      av.PatchedAtUtc AS patchedAt
    FROM siem.AssetVulnerabilities av
    JOIN siem.Vulnerabilities v ON v.VulnerabilityId=av.VulnerabilityId
    JOIN siem.SeverityLevels s ON s.SeverityId=v.SeverityId WHERE av.AssetId=@id`, { id });
  const alerts = await query(alertsSql("TOP 20").replace("ORDER BY", "WHERE a.AssetId=@id ORDER BY"), { id });
  const incidents = await query(`SELECT i.IncidentId AS id, i.IncidentNumber AS number, i.Title AS title,
      UPPER(i.PriorityCode) AS priority, i.Status AS [status], ia.Impact AS impact
    FROM siem.IncidentAssets ia JOIN siem.Incidents i ON i.IncidentId=ia.IncidentId
    WHERE ia.AssetId=@id ORDER BY i.IncidentId DESC`, { id });
  const events = await query(`SELECT TOP 20 e.EventId AS id, ls.SourceType AS [source],
      e.EventType AS event_type, e.Outcome AS outcome, s.Code AS severity,
      e.Username AS username, e.SourceIp AS source_ip, e.Message AS [message], e.EventTimeUtc AS eventTimeAt
    FROM siem.SecurityEvents e JOIN siem.LogSources ls ON ls.LogSourceId=e.LogSourceId
    JOIN siem.SeverityLevels s ON s.SeverityId=e.SeverityId
    WHERE e.AssetId=@id ORDER BY e.EventTimeUtc DESC`, { id });
  res.json({ asset, ipHistory, groups, vulnerabilities, alerts, incidents, events });
}));
app.get("/api/rules/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const rule = demo.rules.find(r => r.id === id);
    if (!rule) return res.status(404).json({ error: "rule not found" });
    return res.json({ rule, versions: demo.ruleVersions.filter(v => v.ruleId === id),
      mitre: demo.mitre.filter(m => rule.mitre.startsWith(m.techniqueId)),
      suppressions: demo.suppressions.filter(x => x.ruleId === id),
      alerts: demo.alerts.filter(a => a.rule_name === rule.name) });
  }
  const [rule] = await query(`SELECT r.RuleId AS id, r.Name AS [name], r.Description AS [description],
      s.Code AS severity, r.IsEnabled AS enabled, r.CurrentVersion AS [version],
      u.FullName AS createdBy, r.CreatedAtUtc AS createdAt, r.UpdatedAtUtc AS updatedAt
    FROM siem.DetectionRules r JOIN siem.SeverityLevels s ON s.SeverityId=r.SeverityId
    LEFT JOIN siem.Users u ON u.UserId=r.CreatedByUserId
    WHERE r.RuleId=@id AND r.DeletedAtUtc IS NULL`, { id });
  if (!rule) return res.status(404).json({ error: "rule not found" });
  const versions = await query(`SELECT v.RuleVersion AS [version], v.QueryLogic AS queryLogic,
      v.ThresholdJson AS threshold, v.ChangeReason AS changeReason,
      u.FullName AS createdBy, v.CreatedAtUtc AS createdAt
    FROM siem.DetectionRuleVersions v LEFT JOIN siem.Users u ON u.UserId=v.CreatedByUserId
    WHERE v.RuleId=@id ORDER BY v.RuleVersion DESC`, { id });
  const mitre = await query(`SELECT t.TechniqueId AS techniqueId, t.Name AS [name], t.Tactic AS tactic
    FROM siem.RuleTechniques rt JOIN siem.MitreTechniques t ON t.TechniqueId=rt.TechniqueId
    WHERE rt.RuleId=@id`, { id });
  const suppressions = await query(`SELECT sup.SuppressionId AS id, r.Name AS [rule], ast.Hostname AS asset,
      sup.AssetId AS assetId, sup.Reason AS [reason], sup.ExpiresAtUtc AS expiresAt,
      u.FullName AS createdBy
    FROM siem.AlertSuppressions sup
    LEFT JOIN siem.DetectionRules r ON r.RuleId=sup.RuleId
    LEFT JOIN siem.Assets ast ON ast.AssetId=sup.AssetId
    JOIN siem.Users u ON u.UserId=sup.CreatedByUserId
    WHERE sup.RuleId=@id ORDER BY sup.SuppressionId DESC`, { id });
  const alerts = await query(alertsSql("TOP 20").replace("ORDER BY", "WHERE a.RuleId=@id ORDER BY"), { id });
  res.json({ rule, versions, mitre, suppressions, alerts });
}));
app.get("/api/iocs/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const ioc = demo.iocs.find(i => i.id === id);
    if (!ioc) return res.status(404).json({ error: "ioc not found" });
    return res.json({ ioc, sightings: demo.sightings.filter(x => x.iocId === id),
      incidents: demo.incidents.filter(i => demo.incidentIocs.some(x => x.iocId===id && x.incidentId===i.id)) });
  }
  const [ioc] = await query(`SELECT IocId AS id, IocType AS [type], IocValue AS [value],
      ThreatType AS threat, Confidence AS confidence, Source AS [source], IsActive AS active,
      FirstSeenAtUtc AS firstSeenAt, LastSeenAtUtc AS lastSeenAt, ExpiresAtUtc AS expiresAt
    FROM siem.Iocs WHERE IocId=@id`, { id });
  if (!ioc) return res.status(404).json({ error: "ioc not found" });
  const sightings = await query(`SELECT sg.SightingId AS id, ast.Hostname AS asset,
      sg.EventId AS eventId, sg.EventTimeUtc AS eventTimeAt, sg.SeenAtUtc AS seenAt
    FROM siem.IocSightings sg LEFT JOIN siem.Assets ast ON ast.AssetId=sg.AssetId
    WHERE sg.IocId=@id ORDER BY sg.SeenAtUtc DESC`, { id });
  const incidents = await query(`SELECT i.IncidentId AS id, i.IncidentNumber AS number,
      i.Title AS title, UPPER(i.PriorityCode) AS priority, i.Status AS status
    FROM siem.IncidentIocs ii JOIN siem.Incidents i ON i.IncidentId=ii.IncidentId
    WHERE ii.IocId=@id`, { id });
  res.json({ ioc, sightings, incidents });
}));
app.get("/api/departments", read(demo.departments, `
  SELECT d.DepartmentId AS id, d.Name AS [name], d.Location AS location,
    (SELECT COUNT(*) FROM siem.Users u WHERE u.PrimaryDepartmentId=d.DepartmentId AND u.DeletedAtUtc IS NULL) AS [users],
    (SELECT COUNT(*) FROM siem.Assets a WHERE a.DepartmentId=d.DepartmentId AND a.DeletedAtUtc IS NULL) AS assets
  FROM siem.Departments d ORDER BY d.DepartmentId`));
app.get("/api/mitre", read(demo.mitre, `
  SELECT t.TechniqueId AS techniqueId, t.Name AS [name], t.Tactic AS tactic,
    (SELECT COUNT(*) FROM siem.RuleTechniques rt WHERE rt.TechniqueId=t.TechniqueId) AS rules
  FROM siem.MitreTechniques t ORDER BY t.Tactic, t.TechniqueId`));
app.get("/api/vulnerabilities", read(demo.vulnerabilities, `
  SELECT v.VulnerabilityId AS id, v.CveId AS cve, v.Title AS title, v.CvssScore AS cvss,
    s.Code AS severity, v.PublishedDate AS publishedDate,
    (SELECT COUNT(*) FROM siem.AssetVulnerabilities av WHERE av.VulnerabilityId=v.VulnerabilityId AND av.Status='open') AS openAssets
  FROM siem.Vulnerabilities v JOIN siem.SeverityLevels s ON s.SeverityId=v.SeverityId
  ORDER BY v.CvssScore DESC`));
app.get("/api/asset-groups", read(demo.assetGroups, `
  SELECT g.AssetGroupId AS id, g.Name AS [name], g.Description AS [description],
    (SELECT STRING_AGG(ast.Hostname, ', ') FROM siem.AssetGroupMembers m
       JOIN siem.Assets ast ON ast.AssetId=m.AssetId WHERE m.AssetGroupId=g.AssetGroupId) AS members
  FROM siem.AssetGroups g ORDER BY g.AssetGroupId`));
app.get("/api/suppressions", read(demo.suppressions, `
  SELECT sup.SuppressionId AS id, sup.RuleId AS ruleId, r.Name AS [rule],
    sup.AssetId AS assetId, ast.Hostname AS asset, sup.Reason AS [reason],
    sup.ExpiresAtUtc AS expiresAt, u.FullName AS createdBy,
    CAST(CASE WHEN sup.ExpiresAtUtc > SYSUTCDATETIME() THEN 1 ELSE 0 END AS bit) AS active
  FROM siem.AlertSuppressions sup
  LEFT JOIN siem.DetectionRules r ON r.RuleId=sup.RuleId
  LEFT JOIN siem.Assets ast ON ast.AssetId=sup.AssetId
  JOIN siem.Users u ON u.UserId=sup.CreatedByUserId ORDER BY sup.SuppressionId DESC`));
app.get("/api/ingestion-batches", read(demo.batches, `
  SELECT TOP 100 b.BatchId AS id, b.LogSourceId AS logSourceId, ls.SourceType AS [source],
    b.IdempotencyKey AS idempotencyKey, b.Status AS [status], b.EventCount AS eventCount,
    b.RejectedCount AS rejectedCount, b.ReceivedAtUtc AS receivedAt
  FROM siem.IngestionBatches b JOIN siem.LogSources ls ON ls.LogSourceId=b.LogSourceId
  ORDER BY b.BatchId DESC`));
app.get("/api/policies", wrap(async (req, res) => {
  if (!isReady()) return res.json({ sla: demo.sla, retention: demo.retention,
    severityLevels: demo.severityLevels, editable: false,
    note: "SLA/retention edits are admin work (DENY for siem_app) — demo edits are in-memory only." });
  const sla = await query(`SELECT UPPER(PriorityCode) AS priority, ResponseMinutes AS responseMinutes,
    ContainmentMinutes AS containmentMinutes, ResolutionMinutes AS resolutionMinutes
    FROM siem.SlaPolicies ORDER BY PriorityCode`);
  const retention = await query(`SELECT DataClass AS dataClass, HotDays AS hotDays,
    ArchiveDays AS archiveDays, LegalBasis AS legalBasis FROM siem.RetentionPolicies`);
  const severityLevels = await query(
    "SELECT SeverityId AS id, Code AS [code], DisplayName AS displayName, RankOrder AS [rank] FROM siem.SeverityLevels ORDER BY RankOrder");
  res.json({ sla, retention, severityLevels, editable: false,
    note: "SLA/retention edits are admin work (DENY for siem_app) — change them in SSMS as admin." });
}));
app.get("/api/evidence", read(demo.evidence, `
  SELECT e.EvidenceId AS id, e.IncidentId AS incidentId, e.EvidenceType AS [type],
    e.FileName AS fileName, e.StoragePath AS storagePath, e.Sha256Hash AS sha256,
    e.SizeBytes AS sizeBytes, e.IsLegalHold AS legalHold,
    u.FullName AS collectedBy, e.CollectedAtUtc AS collectedAt
  FROM siem.Evidence e JOIN siem.Users u ON u.UserId=e.CollectedByUserId
  ORDER BY e.EvidenceId DESC`));
app.get("/api/response-actions", read(demo.responseActions, `
  SELECT a.ActionId AS id, a.IncidentId AS incidentId, a.ActionType AS [type], a.Target AS target,
    a.Status AS [status], a.Result AS [result], a.RollbackPlan AS rollbackPlan,
    u.FullName AS performedBy, a.PerformedAtUtc AS performedAt
  FROM siem.ResponseActions a LEFT JOIN siem.Users u ON u.UserId=a.PerformedByUserId
  ORDER BY a.ActionId DESC`));

/* ------------------------------------------- dossier / parity mutations */
const ACTION_TYPES = ["block_ip","isolate_host","disable_account","reset_password","quarantine_file","patch_system","restore_backup","notify_stakeholders","revoke_sessions","other"];
const ACTION_STATUSES = ["planned","in_progress","completed","failed","rolled_back"];
app.post("/api/incidents", wrap(async (req, res) => {
  const b = req.body || {};
  const title = clipTrim(b.title, 300);
  if (title.length < 5) return res.status(400).json({ error: "title (min 5 chars) required" });
  const category = ["malware","phishing","unauthorized_access","data_exfiltration","denial_of_service","insider_threat","vulnerability_exploitation","policy_violation","other"].includes(b.category) ? b.category : "other";
  const priority = ["p1","p2","p3","p4"].includes(String(b.priority || "").toLowerCase()) ? String(b.priority).toLowerCase() : "p3";
  const severityId = Math.min(5, Math.max(1, parseInt(b.severityId, 10) || 3));
  const assigned = bodyId(b.assignedToUserId);
  if (!isReady()) {
    const id = Math.max(0, ...demo.incidents.map(i => i.id)) + 1;
    demo.incidents.unshift({ id, number:"INC-2026-" + String(id).padStart(5,"0"), title, category,
      priority:priority.toUpperCase(), severity:["info","low","medium","high","critical"][severityId-1],
      status:"open", asset:null, assignee:null, assignedToUserId:assigned, slaBreached:false });
    demo.timeline.push({ id:Math.max(0,...demo.timeline.map(t=>t.id))+1, incidentId:id, action:"created",
      details:"Incident created: " + title, actor:"Ayesha Khan", createdAt:new Date().toISOString() });
    return res.json({ ok:true, source:"demo", incidentId:id });
  }
  const rows = await query(`DECLARE @out TABLE(id bigint, number nvarchar(50)); INSERT siem.Incidents (Title, Description, Category, PriorityCode,
      SeverityId, AssignedToUserId, ReportedByUserId)
    OUTPUT INSERTED.IncidentId, INSERTED.IncidentNumber INTO @out
    VALUES (@title, @description, @category, @priority, @severityId, @assigned, @actor); SELECT id, number FROM @out`,
    { title, description: clip(b.description, 4000) || null, category, priority, severityId, assigned, actor: actorUserId });
  res.json({ ok:true, source:dbType(), incidentId:rows[0].id, number:rows[0].number });
}));
app.post("/api/incidents/:id/actions", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const b = req.body || {};
  if (!ACTION_TYPES.includes(b.type) || !String(b.target || "").trim())
    return res.status(400).json({ error: "valid action type and target required" });
  const status = ACTION_STATUSES.includes(b.status) ? b.status : "planned";
  if (!isReady()) {
    const aid = Math.max(0, ...demo.responseActions.map(a => a.id)) + 1;
    demo.responseActions.push({ id:aid, incidentId:id, type:b.type, target:clipTrim(b.target, 500), status,
      performedBy: status==="completed" ? "Ayesha Khan" : null,
      performedAt: status==="completed" ? new Date().toISOString() : null,
      result:clip(b.result, 2000) || null, rollbackPlan:clip(b.rollbackPlan, 1000) || null });
    return res.json({ ok:true, source:"demo", actionId:aid });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); INSERT siem.ResponseActions
      (IncidentId, ActionType, Target, Status, PerformedByUserId, PerformedAtUtc, Result, RollbackPlan)
    OUTPUT INSERTED.ActionId INTO @out
    VALUES (@id, @type, @target, @status,
      CASE WHEN @status='completed' THEN @actor ELSE NULL END,
      CASE WHEN @status='completed' THEN SYSUTCDATETIME() ELSE NULL END, @result, @rollback); SELECT v AS id FROM @out`,
    { id, type:b.type, target:clipTrim(b.target, 500), status, actor:actorUserId,
      result:b.result || null, rollback:b.rollbackPlan || null });
  res.json({ ok:true, source:dbType(), actionId:rows[0].id });
}));
app.post("/api/response-actions/:id/status", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const status = (req.body || {}).status;
  if (!ACTION_STATUSES.includes(status)) return res.status(400).json({ error: "invalid status" });
  if (!isReady()) {
    const a = demo.responseActions.find(x => x.id === id);
    if (!a) return res.status(404).json({ error: "action not found" });
    a.status = status;
    if (status === "completed") { a.performedBy = "Ayesha Khan"; a.performedAt = new Date().toISOString(); }
    if ((req.body || {}).result) a.result = clip(req.body.result, 2000);
    return res.json({ ok:true, source:"demo" });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.ResponseActions SET Status=@status,
      Result=ISNULL(@result, Result),
      PerformedByUserId=CASE WHEN @status='completed' THEN ISNULL(PerformedByUserId,@actor) ELSE PerformedByUserId END,
      PerformedAtUtc=CASE WHEN @status='completed' THEN ISNULL(PerformedAtUtc,SYSUTCDATETIME()) ELSE PerformedAtUtc END
    OUTPUT INSERTED.ActionId INTO @out WHERE ActionId=@id; SELECT v AS id FROM @out`,
    { id, status, result:clip((req.body || {}).result, 2000) || null, actor:actorUserId });
  if (!rows.length) return res.status(404).json({ error: "action not found" });
  res.json({ ok:true, source:dbType() });
}));
app.post("/api/incidents/:id/evidence", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const b = req.body || {};
  const types = ["log_file","screenshot","memory_image","disk_image","packet_capture","email","report","other"];
  const sha = String(b.sha256 || "").trim().toLowerCase();
  if (!types.includes(b.type) || !String(b.fileName || "").trim() || !/^[0-9a-f]{64}$/.test(sha))
    return res.status(400).json({ error: "valid type, fileName and 64-char hex sha256 required" });
  const storagePath = String(b.storagePath || `evidence/INC-${id}/${b.fileName.trim()}`).slice(0, 850);
  const sizeBytes = Math.max(0, parseInt(b.sizeBytes, 10) || 0);
  if (!isReady()) {
    const eid = Math.max(0, ...demo.evidence.map(e => e.id)) + 1;
    demo.evidence.push({ id:eid, incidentId:id, type:b.type, fileName:clipTrim(b.fileName, 500),
      storagePath, sha256:sha, sizeBytes, collectedBy:"Ayesha Khan",
      collectedAt:new Date().toISOString(), legalHold:!!b.legalHold });
    return res.json({ ok:true, source:"demo", evidenceId:eid });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); INSERT siem.Evidence
      (IncidentId, EvidenceType, FileName, StoragePath, Sha256Hash, SizeBytes, CollectedByUserId, IsLegalHold)
    OUTPUT INSERTED.EvidenceId INTO @out
    VALUES (@id, @type, @fileName, @storagePath, @sha, @sizeBytes, @actor, @hold); SELECT v AS id FROM @out`,
    { id, type:b.type, fileName:clipTrim(b.fileName, 500), storagePath, sha, sizeBytes,
      actor:actorUserId, hold:b.legalHold ? 1 : 0 });
  res.json({ ok:true, source:dbType(), evidenceId:rows[0].id });
}));
app.post("/api/evidence/:id/legal-hold", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const hold = (req.body || {}).legalHold;
  if (!isReady()) {
    const e = demo.evidence.find(x => x.id === id);
    if (!e) return res.status(404).json({ error: "evidence not found" });
    e.legalHold = hold === undefined ? !e.legalHold : !!hold;
    return res.json({ ok:true, source:"demo", legalHold:e.legalHold });
  }
  // Trigger allows IsLegalHold change only; every other column immutable.
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.Evidence
      SET IsLegalHold = CASE WHEN @hold IS NULL THEN 1-IsLegalHold ELSE CAST(@hold AS bit) END
    OUTPUT INSERTED.IsLegalHold INTO @out WHERE EvidenceId=@id; SELECT v AS legalHold FROM @out`,
    { id, hold: hold === undefined ? null : (hold ? 1 : 0) });
  if (!rows.length) return res.status(404).json({ error: "evidence not found" });
  res.json({ ok:true, source:dbType(), legalHold:!!rows[0].legalHold });
}));
app.post("/api/evidence/:id/custody", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const toUserId = bodyId((req.body || {}).toUserId);
  const purpose = clipTrim((req.body || {}).purpose, 500);
  if (!toUserId || !purpose) return res.status(400).json({ error: "toUserId and purpose required" });
  if (toUserId === actorUserId) return res.status(400).json({ error: "custody transfer must be to a different user (CK_Custody_DifferentUsers)" });
  if (!isReady()) {
    const cid = Math.max(0, ...demo.custody.map(c => c.id)) + 1;
    const to = demo.users.find(u => u.id === toUserId);
    demo.custody.push({ id:cid, evidenceId:id, fromUser:"Ayesha Khan",
      toUser: to ? to.name : "user " + toUserId, purpose, transferredAt:new Date().toISOString() });
    return res.json({ ok:true, source:"demo", custodyId:cid });
  }
  const rows = await query(`INSERT siem.EvidenceCustody (EvidenceId, FromUserId, ToUserId, Purpose)
    OUTPUT INSERTED.CustodyId AS id VALUES (@id, @actor, @toUserId, @purpose)`,
    { id, actor:actorUserId, toUserId, purpose });
  res.json({ ok:true, source:dbType(), custodyId:rows[0].id });
}));
app.post("/api/incidents/:id/timeline", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const details = clipTrim((req.body || {}).details, 2000);
  const action = ["note","investigation","containment","eradication","recovery","escalation"].includes((req.body || {}).action)
    ? req.body.action : "note";
  if (!details) return res.status(400).json({ error: "details required" });
  if (!isReady()) {
    demo.timeline.push({ id:Math.max(0,...demo.timeline.map(t=>t.id))+1, incidentId:id, action,
      details, actor:"Ayesha Khan", createdAt:new Date().toISOString() });
    return res.json({ ok:true, source:"demo" });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); INSERT siem.IncidentTimeline (IncidentId, ActorUserId, ActionType, Details)
    OUTPUT INSERTED.TimelineId INTO @out VALUES (@id, @actor, @action, @details); SELECT v AS id FROM @out`,
    { id, actor:actorUserId, action, details });
  res.json({ ok:true, source:dbType(), timelineId:rows[0].id });
}));
app.post("/api/incidents/:id/assets", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const assetId = bodyId((req.body || {}).assetId);
  const impact = ["affected","compromised","contained","cleared"].includes((req.body || {}).impact) ? req.body.impact : "affected";
  if (!assetId) return res.status(400).json({ error: "assetId required" });
  if (!isReady()) {
    const a = demo.assets.find(x => x.id === assetId);
    if (!a) return res.status(404).json({ error: "asset not found" });
    if (!demo.incidentAssets.some(x => x.incidentId===id && x.assetId===assetId))
      demo.incidentAssets.push({ incidentId:id, assetId, hostname:a.hostname, impact });
    return res.json({ ok:true, source:"demo" });
  }
  await query(`MERGE siem.IncidentAssets WITH (HOLDLOCK) AS t USING (SELECT @id AS IncidentId, @assetId AS AssetId) AS s
      ON t.IncidentId=s.IncidentId AND t.AssetId=s.AssetId
    WHEN MATCHED THEN UPDATE SET Impact=@impact
    WHEN NOT MATCHED THEN INSERT (IncidentId, AssetId, Impact) VALUES (@id, @assetId, @impact);`,
    { id, assetId, impact });
  res.json({ ok:true, source:dbType() });
}));
app.post("/api/incidents/:id/iocs", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const iocId = bodyId((req.body || {}).iocId);
  if (!iocId) return res.status(400).json({ error: "iocId required" });
  if (!isReady()) {
    if (!demo.incidentIocs.some(x => x.incidentId===id && x.iocId===iocId))
      demo.incidentIocs.push({ incidentId:id, iocId });
    return res.json({ ok:true, source:"demo" });
  }
  await query(`IF NOT EXISTS (SELECT 1 FROM siem.IncidentIocs WITH (UPDLOCK, HOLDLOCK) WHERE IncidentId=@id AND IocId=@iocId)
    INSERT siem.IncidentIocs (IncidentId, IocId) VALUES (@id, @iocId);`, { id, iocId });
  res.json({ ok:true, source:dbType() });
}));
app.post("/api/suppressions", wrap(async (req, res) => {
  const b = req.body || {};
  const ruleId = bodyId(b.ruleId);
  const assetId = bodyId(b.assetId);
  const reason = clipTrim(b.reason, 500);
  const hours = Math.min(24*90, Math.max(1, parseInt(b.hours, 10) || 24));
  if ((!ruleId && !assetId) || !reason)
    return res.status(400).json({ error: "ruleId or assetId, and reason, required (CK_Suppressions_Scope)" });
  if (!isReady()) {
    const id = Math.max(0, ...demo.suppressions.map(x => x.id)) + 1;
    const rule = demo.rules.find(r => r.id === ruleId);
    const asset = demo.assets.find(a => a.id === assetId);
    demo.suppressions.unshift({ id, ruleId, rule: rule ? rule.name : null, assetId,
      asset: asset ? asset.hostname : null, reason, createdBy:"Ayesha Khan", active:true,
      expiresAt:new Date(Date.now() + hours*3600e3).toISOString() });
    if (rule) rule.suppressions += 1;
    return res.json({ ok:true, source:"demo", suppressionId:id });
  }
  const rows = await query(`INSERT siem.AlertSuppressions
      (RuleId, AssetId, Reason, CreatedByUserId, ExpiresAtUtc)
    OUTPUT INSERTED.SuppressionId AS id
    VALUES (@ruleId, @assetId, @reason, @actor, DATEADD(hour, @hours, SYSUTCDATETIME()))`,
    { ruleId, assetId, reason, actor:actorUserId, hours });
  res.json({ ok:true, source:dbType(), suppressionId:rows[0].id });
}));
app.delete("/api/suppressions/:id", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const i = demo.suppressions.findIndex(x => x.id === id);
    if (i < 0) return res.status(404).json({ error: "suppression not found" });
    demo.suppressions.splice(i, 1);
    return res.json({ ok:true, source:"demo" });
  }
  const rows = await query(
    "DELETE siem.AlertSuppressions OUTPUT DELETED.SuppressionId AS id WHERE SuppressionId=@id", { id });
  if (!rows.length) return res.status(404).json({ error: "suppression not found" });
  res.json({ ok:true, source:dbType() });
}));
app.post("/api/rules/:id/versions", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const queryLogic = clipTrim((req.body || {}).queryLogic, 4000);
  const changeReason = clipTrim((req.body || {}).changeReason, 500);
  if (!queryLogic || !changeReason) return res.status(400).json({ error: "queryLogic and changeReason required" });
  if (!isReady()) {
    const r = demo.rules.find(x => x.id === id);
    if (!r) return res.status(404).json({ error: "rule not found" });
    r.version += 1; r.versions += 1; r.queryLogic = queryLogic;
    demo.ruleVersions.push({ ruleId:id, version:r.version, queryLogic, changeReason, createdBy:"Ayesha Khan" });
    return res.json({ ok:true, source:"demo", version:r.version });
  }
  const rows = await query(`
    SET XACT_ABORT ON;
    BEGIN TRANSACTION;
    IF NOT EXISTS (SELECT 1 FROM siem.DetectionRules WITH (UPDLOCK, HOLDLOCK)
                   WHERE RuleId=@id AND DeletedAtUtc IS NULL)
    BEGIN ROLLBACK TRANSACTION; SELECT CAST(NULL AS int) AS version; RETURN; END;
    DECLARE @next int = (SELECT ISNULL(MAX(RuleVersion),0)+1
                         FROM siem.DetectionRuleVersions WITH (UPDLOCK, HOLDLOCK) WHERE RuleId=@id);
    INSERT siem.DetectionRuleVersions (RuleId, RuleVersion, QueryLogic, ChangeReason, CreatedByUserId)
    VALUES (@id, @next, @queryLogic, @changeReason, @actor);
    UPDATE siem.DetectionRules SET CurrentVersion=@next WHERE RuleId=@id AND DeletedAtUtc IS NULL;
    COMMIT TRANSACTION;
    SELECT @next AS version;`, { id, queryLogic, changeReason, actor:actorUserId });
  if (!rows.length || rows[0].version === null)
    return res.status(404).json({ error: "rule not found" });
  res.json({ ok:true, source:dbType(), version:rows[0].version });
}));
app.post("/api/iocs/:id/toggle", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const i = demo.iocs.find(x => x.id === id);
    if (!i) return res.status(404).json({ error: "ioc not found" });
    i.active = !i.active;
    return res.json({ ok:true, source:"demo", active:i.active });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.Iocs SET IsActive=1-IsActive
    OUTPUT INSERTED.IsActive INTO @out WHERE IocId=@id; SELECT v AS active FROM @out`, { id });
  if (!rows.length) return res.status(404).json({ error: "ioc not found" });
  res.json({ ok:true, source:dbType(), active:!!rows[0].active });
}));
app.post("/api/iocs/:id/sightings", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const assetId = bodyId((req.body || {}).assetId);
  if (!isReady()) {
    const ioc = demo.iocs.find(x => x.id === id);
    if (!ioc) return res.status(404).json({ error: "ioc not found" });
    ioc.sightings += 1;
    const asset = demo.assets.find(a => a.id === assetId);
    demo.sightings.push({ id:demo.sightings.length+1, iocId:id,
      asset: asset ? asset.hostname : null, seenAt:new Date().toISOString() });
    return res.json({ ok:true, source:"demo" });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); INSERT siem.IocSightings (IocId, AssetId)
    OUTPUT INSERTED.SightingId INTO @out VALUES (@id, @assetId);
    UPDATE siem.Iocs SET LastSeenAtUtc=SYSUTCDATETIME() WHERE IocId=@id; SELECT v AS id FROM @out;`, { id, assetId });
  res.json({ ok:true, source:dbType(), sightingId:rows[0].id });
}));
app.post("/api/log-sources/:id/status", wrap(async (req, res) => {
  const id = validId(req, res); if (id === null) return;
  const status = (req.body || {}).status;
  if (!["healthy","delayed","down","disabled"].includes(status))
    return res.status(400).json({ error: "invalid status" });
  if (!isReady()) {
    const src = demo.logSources.find(x => x.id === id);
    if (!src) return res.status(404).json({ error: "log source not found" });
    src.status = status;
    return res.json({ ok:true, source:"demo" });
  }
  const rows = await query(`DECLARE @out TABLE(v nvarchar(400)); UPDATE siem.LogSources SET Status=@status
    OUTPUT INSERTED.LogSourceId INTO @out WHERE LogSourceId=@id; SELECT v AS id FROM @out`, { id, status });
  if (!rows.length) return res.status(404).json({ error: "log source not found" });
  res.json({ ok:true, source:dbType() });
}));
app.post("/api/events", wrap(async (req, res) => {
  const b = req.body || {};
  const logSourceId = bodyId(b.logSourceId);
  const eventType = clipTrim(b.eventType, 80);
  const message = clipTrim(b.message, 4000);
  if (!logSourceId || !eventType || !message)
    return res.status(400).json({ error: "logSourceId, eventType and message required" });
  const severityId = Math.min(5, Math.max(1, parseInt(b.severityId, 10) || 3));
  const externalId = String(b.externalEventId || `console-manual-${Date.now()}`).slice(0, 200);
  if (!isReady()) {
    const src = demo.logSources.find(x => x.id === logSourceId);
    const asset = demo.assets.find(a => a.id === bodyId(b.assetId));
    const id = Math.max(0, ...demo.events.map(e => e.id)) + 1;
    demo.events.unshift({ id, source: src ? src.type : "manual", event_type:eventType,
      outcome:["success","failure","unknown"].includes(b.outcome) ? b.outcome : "unknown",
      severity:["info","low","medium","high","critical"][severityId-1],
      asset: asset ? asset.hostname : null, username:clip(b.username, 150) || null,
      source_ip:clip(b.sourceIp, 45) || null, message });
    return res.json({ ok:true, source:"demo", eventId:id, wasInserted:true });
  }
  const rows = await query(`
    DECLARE @eventId bigint, @wasInserted bit;
    EXEC siem.usp_IngestEvent @LogSourceId=@logSourceId, @ExternalEventId=@externalId,
      @EventTimeUtc=@eventTime, @EventType=@eventType, @SeverityId=@severityId,
      @Message=@message, @AssetId=@assetId, @SourceIp=@sourceIp,
      @DestinationIp=@destinationIp, @Username=@username, @Outcome=@outcome,
      @NormalizedJson=N'{"action":"manual","origin":"local-console"}',
      @EventId=@eventId OUTPUT, @WasInserted=@wasInserted OUTPUT;
    SELECT @eventId AS eventId, @wasInserted AS wasInserted;`,
    { logSourceId, externalId, eventTime:new Date(), eventType, severityId, message,
      assetId:bodyId(b.assetId), sourceIp:clip(b.sourceIp, 45) || null,
      destinationIp:clip(b.destinationIp, 45) || null, username:clip(b.username, 150) || null,
      outcome:["success","failure","unknown"].includes(b.outcome) ? b.outcome : "unknown" });
  res.json({ ok:true, source:dbType(), eventId:rows[0].eventId, wasInserted:!!rows[0].wasInserted });
}));
app.put("/api/policies/sla/:priority", wrap(async (req, res) => {
  const priority = String(req.params.priority || "").toUpperCase();
  const b = req.body || {};
  const vals = [b.responseMinutes, b.containmentMinutes, b.resolutionMinutes].map(x => parseInt(x, 10));
  if (!["P1","P2","P3","P4"].includes(priority) || vals.some(v => !v || v <= 0) ||
      !(vals[0] <= vals[1] && vals[1] <= vals[2]))
    return res.status(400).json({ error: "valid priority and ordered positive minutes required (CK_SlaPolicies_Order)" });
  if (!isReady()) {
    const row = demo.sla.find(x => x.priority === priority);
    if (!row) return res.status(404).json({ error: "SLA policy not found" });
    Object.assign(row, { responseMinutes:vals[0], containmentMinutes:vals[1], resolutionMinutes:vals[2] });
    return res.json({ ok:true, source:"demo", note:"demo edit only — DB policy edits are admin work" });
  }
  const rows = await query(`UPDATE siem.SlaPolicies SET ResponseMinutes=@r, ContainmentMinutes=@c,
      ResolutionMinutes=@res OUTPUT INSERTED.PriorityCode AS priority WHERE PriorityCode=@p`,
    { r:vals[0], c:vals[1], res:vals[2], p:priority.toLowerCase() });
  if (!rows.length) return res.status(404).json({ error: "SLA policy not found" });
  res.json({ ok:true, source:dbType() });
}));
app.put("/api/policies/retention/:dataClass", wrap(async (req, res) => {
  const dataClass = String(req.params.dataClass || "");
  const hotDays = parseInt((req.body || {}).hotDays, 10);
  const archiveDays = parseInt((req.body || {}).archiveDays, 10);
  if (!dataClass || !hotDays || !archiveDays || archiveDays < hotDays)
    return res.status(400).json({ error: "archiveDays must be >= hotDays (CK_Retention_Archive)" });
  if (!isReady()) {
    const row = demo.retention.find(x => x.dataClass === dataClass);
    if (!row) return res.status(404).json({ error: "retention policy not found" });
    Object.assign(row, { hotDays, archiveDays });
    return res.json({ ok:true, source:"demo", note:"demo edit only — DB policy edits are admin work" });
  }
  const rows = await query(`UPDATE siem.RetentionPolicies SET HotDays=@hotDays,
      ArchiveDays=@archiveDays, UpdatedAtUtc=SYSUTCDATETIME()
    OUTPUT INSERTED.DataClass AS dataClass WHERE DataClass=@dataClass`,
    { hotDays, archiveDays, dataClass });
  if (!rows.length) return res.status(404).json({ error: "retention policy not found" });
  res.json({ ok:true, source:dbType() });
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
    const rule = demo.rules.find(r => r.name === s.rule);
    const suppressed = demo.suppressions.some(x => x.active &&
      new Date(x.expiresAt) > new Date() &&
      ((rule && x.ruleId === rule.id) || x.asset === s.asset));
    demo.events.unshift({ id: Date.now(), source: s.sourceType, event_type: s.eventType,
      outcome: "failure", severity: ["info", "low", "medium", "high", "critical"][s.severityId - 1],
      asset: s.asset, username: s.username, source_ip: s.sourceIp, message: s.message });
    if (suppressed) return res.json({ ok:true, source:"demo", suppressed:true,
      message:"Event ingested; alert suppressed by an active suppression" });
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
  if (!ids || !ids.ruleId || !ids.ruleVersion || !ids.assetId || !ids.logSourceId)
    return res.status(409).json({ error: "seed data not found — run database/sql-server/02-seed.sql against SIEM_DB first" });
  const [sup] = await query(`SELECT TOP 1 SuppressionId AS id, Reason AS [reason],
      ExpiresAtUtc AS expiresAt FROM siem.AlertSuppressions
    WHERE ExpiresAtUtc > SYSUTCDATETIME() AND (RuleId=@ruleId OR AssetId=@assetId)`,
    { ruleId: ids.ruleId, assetId: ids.assetId });
  const now = new Date();
  const rows = await query(`
    DECLARE @eventId bigint, @wasInserted bit, @alertId bigint, @wasNew bit;
    EXEC siem.usp_IngestEvent @LogSourceId=@logSourceId, @ExternalEventId=@externalId,
      @EventTimeUtc=@eventTime, @EventType=@eventType, @SeverityId=@severityId,
      @Message=@message, @AssetId=@assetId, @SourceIp=@sourceIp, @Username=@username,
      @Outcome='failure', @NormalizedJson=N'{"action":"simulate","origin":"local-console"}',
      @EventId=@eventId OUTPUT, @WasInserted=@wasInserted OUTPUT;
    IF @suppressed = 0
    EXEC siem.usp_CreateAlert @RuleId=@ruleId, @RuleVersion=@ruleVersion, @AssetId=@assetId,
      @Title=@title, @SeverityId=@severityId, @RiskScore=@risk, @Fingerprint=@fingerprint,
      @AlertId=@alertId OUTPUT, @WasNew=@wasNew OUTPUT;
    DECLARE @storedEventTime datetime2(3) =
      (SELECT TOP 1 EventTimeUtc FROM siem.SecurityEvents WHERE EventId=@eventId ORDER BY EventTimeUtc DESC);
    IF @suppressed = 0 AND @storedEventTime IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM siem.AlertEvents WITH (UPDLOCK, HOLDLOCK)
                       WHERE AlertId=@alertId AND EventId=@eventId AND EventTimeUtc=@storedEventTime)
    INSERT siem.AlertEvents (AlertId, EventTimeUtc, EventId) VALUES (@alertId, @storedEventTime, @eventId);
    SELECT @eventId AS eventId, @alertId AS alertId, @wasNew AS wasNew;`,
    { logSourceId: ids.logSourceId, externalId: `console-${key || "malware"}-${now.getTime()}`,
      eventTime: now, eventType: s.eventType, severityId: s.severityId, message: s.message,
      assetId: ids.assetId, sourceIp: s.sourceIp, username: s.username,
      ruleId: ids.ruleId, ruleVersion: ids.ruleVersion, title: s.title, suppressed: sup ? 1 : 0,
      risk: s.risk, fingerprint: s.fingerprint });
  if (sup) return res.json({ ok:true, source:dbType(), suppressed:true,
    suppressionId:sup.id, eventId:rows[0].eventId,
    message:"Event ingested; alert suppressed: " + sup.reason });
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
  if ([50011, 50012, 50013, 50014, 50015, 50016, 50017, 50020, 50021, 50022, 50023].includes(err.number))
    return res.status(409).json({ error: err.message });
  if (err.number === 229 || err.number === 230)
    return res.status(403).json({ error: "database permission denied — run the SIEM_DB grant in local/README-LOCAL.md" });
  if (err.number === 547 || err.number === 2627 || err.number === 2601)
    return res.status(409).json({ error: "database constraint refused the change (duplicate or invalid reference)" });
  res.status(err.status || 500).json({ error: err.type === "entity.parse.failed" ? "invalid JSON" : "internal error" });
});

const PORT = process.env.PORT || 3000;
// Local-only by default: never expose the console (no auth) on the LAN
// unless the operator explicitly sets HOST=0.0.0.0.
const HOST = process.env.HOST || "127.0.0.1";
initDb().finally(() =>
  app.listen(PORT, HOST, () => console.log(`SIEM API running on http://${HOST}:${PORT}`))
);
