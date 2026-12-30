// server.js — SIEM & Incident Management API (complete local setup).
// Database: local SQL Server. Demo data ONLY when the database is unavailable;
// whenever the database is connected, every response comes from the database.
const express = require("express");
const path = require("path");
const { initDb, query, isReady, dbType } = require("./db");

const app = express();
// Same-origin only: the backend serves the frontend, so no CORS is needed.
app.use(express.json({ limit: "100kb" }));
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const validId = (req, res) => { const id = parseInt(req.params.id, 10); if (!Number.isInteger(id) || id <= 0) { res.status(400).json({ error: "invalid id" }); return null; } return id; };
app.use(express.static(path.join(__dirname, "..", "frontend")));

// In-memory demo data — used ONLY while no database is connected
const demo = {
  assets: [
    { id: 1, hostname: "WS-FIN-014", type: "workstation", department: "Finance", severity: "high", status: "active", internet_facing: 0 },
    { id: 2, hostname: "SRV-DC-01", type: "server", department: "IT", severity: "critical", status: "active", internet_facing: 0 },
    { id: 3, hostname: "FW-EDGE-01", type: "network_device", department: "IT", severity: "critical", status: "active", internet_facing: 1 },
    { id: 4, hostname: "WEB-PORTAL-02", type: "server", department: "IT", severity: "high", status: "active", internet_facing: 1 },
    { id: 5, hostname: "LAP-HR-221", type: "workstation", department: "HR", severity: "medium", status: "active", internet_facing: 0 },
  ],
  alerts: [
    { id: 1, title: "Malware detected on WS-FIN-014", rule_name: "EDR malware detection", mitre: "T1204", asset: "WS-FIN-014", severity: "critical", risk_score: 96, status: "investigating", occurrences: 3 },
    { id: 2, title: "SSH brute force", rule_name: "SSH brute force threshold", mitre: "T1110", asset: "WEB-PORTAL-02", severity: "high", risk_score: 82, status: "new", occurrences: 14 },
    { id: 3, title: "Impossible travel login", rule_name: "Impossible travel", mitre: "T1078", asset: "LAP-HR-221", severity: "medium", risk_score: 61, status: "new", occurrences: 1 },
  ],
  incidents: [
    { id: 1, number: "INC-2026-0001", title: "Malware detected on WS-FIN-014", category: "malware", priority: "P1", severity: "critical", status: "investigating", asset: "WS-FIN-014", assignee: "Muhammad Zain" },
    { id: 2, number: "INC-2026-0002", title: "SSH brute force against WEB-PORTAL-02", category: "brute_force", priority: "P2", severity: "high", status: "triaged", asset: "WEB-PORTAL-02", assignee: "Ghulam Abbas" },
  ],
  events: [
    { id: 1, source: "EDR", event_type: "malware_detected", outcome: "blocked", severity: "critical", asset: "WS-FIN-014", username: "finance.user", source_ip: "192.0.2.44", message: "Malware quarantined by EDR" },
    { id: 2, source: "Firewall", event_type: "port_scan", outcome: "blocked", severity: "medium", asset: "FW-EDGE-01", username: null, source_ip: "198.51.100.23", message: "Port scan blocked at edge" },
    { id: 3, source: "Auth", event_type: "login_failure", outcome: "failure", severity: "high", asset: "WEB-PORTAL-02", username: "admin", source_ip: "203.0.113.9", message: "Repeated SSH login failures" },
  ],
};

async function audit(action, entity, detail) {
  if (!isReady()) return;
  try {
    await query(
      "INSERT INTO dbo.audit_log (actor, action, entity, detail) VALUES ('console', @a, @e, @d)",
      { a: action, e: entity, d: detail }
    );
  } catch (_) { /* audit must never break the request */ }
}

app.get("/api/health", (req, res) =>
  res.json({ ok: true, database: dbType(), time: new Date().toISOString() })
);

app.get("/api/dashboard", wrap(async (req, res) => {
  if (!isReady()) {
    return res.json({
      source: "demo",
      openAlerts: demo.alerts.filter((a) => a.status !== "closed").length,
      criticalAlerts: demo.alerts.filter((a) => a.severity === "critical").length,
      openIncidents: demo.incidents.filter((i) => i.status !== "closed").length,
      p1Incidents: demo.incidents.filter((i) => i.priority === "P1").length,
      assets: demo.assets.length,
      events: demo.events.length,
      alerts: demo.alerts, incidents: demo.incidents,
    });
  }
  const [counts] = await query(`
    SELECT
      (SELECT COUNT(*) FROM dbo.alerts WHERE status <> 'closed') AS openAlerts,
      (SELECT COUNT(*) FROM dbo.alerts WHERE severity = 'critical' AND status <> 'closed') AS criticalAlerts,
      (SELECT COUNT(*) FROM dbo.incidents WHERE status <> 'closed') AS openIncidents,
      (SELECT COUNT(*) FROM dbo.incidents WHERE priority = 'P1' AND status <> 'closed') AS p1Incidents,
      (SELECT COUNT(*) FROM dbo.assets) AS assets,
      (SELECT COUNT(*) FROM dbo.security_events) AS events`);
  const alerts = await query("SELECT TOP 10 * FROM dbo.alerts ORDER BY risk_score DESC");
  const incidents = await query("SELECT TOP 10 * FROM dbo.incidents ORDER BY id DESC");
  res.json({ source: dbType(), ...counts, alerts, incidents });
}));

const list = (table, demoRows, order = "id DESC") => wrap(async (req, res) => {
  if (!isReady()) return res.json(demoRows);
  res.json(await query(`SELECT TOP 100 * FROM dbo.${table} ORDER BY ${order}`));
});
app.get("/api/alerts", list("alerts", demo.alerts, "risk_score DESC"));
app.get("/api/incidents", list("incidents", demo.incidents));
app.get("/api/events", list("security_events", demo.events));
app.get("/api/assets", list("assets", demo.assets, "hostname"));

app.post("/api/alerts/:id/status", wrap(async (req, res) => {
  const { status } = req.body || {};
  if (!["new", "acknowledged", "investigating", "closed"].includes(status))
    return res.status(400).json({ error: "invalid status" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const a = demo.alerts.find((x) => x.id === id);
    if (!a) return res.status(404).json({ error: "alert not found" });
    a.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  const rows = await query("UPDATE dbo.alerts SET status=@s, updated_at=SYSUTCDATETIME() OUTPUT INSERTED.id WHERE id=@id",
    { s: status, id });
  if (!rows.length) return res.status(404).json({ error: "alert not found" });
  await audit("alert.status", "alerts", `#${req.params.id} -> ${status}`);
  res.json({ ok: true, source: dbType() });
}));

const FLOW = ["new", "triaged", "investigating", "contained", "eradicated", "recovered", "closed"];
app.post("/api/incidents/:id/transition", wrap(async (req, res) => {
  const { status } = req.body || {};
  if (!FLOW.includes(status)) return res.status(400).json({ error: "invalid status" });
  const id = validId(req, res); if (id === null) return;
  if (!isReady()) {
    const i = demo.incidents.find((x) => x.id === id);
    if (!i) return res.status(404).json({ error: "incident not found" });
    if (FLOW.indexOf(status) < FLOW.indexOf(i.status))
      return res.status(409).json({ error: `cannot move incident backward from ${i.status} to ${status}` });
    i.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  const current = await query("SELECT status FROM dbo.incidents WHERE id=@id", { id });
  if (!current.length) return res.status(404).json({ error: "incident not found" });
  if (FLOW.indexOf(status) < FLOW.indexOf(current[0].status))
    return res.status(409).json({ error: `cannot move incident backward from ${current[0].status} to ${status}` });
  await query("UPDATE dbo.incidents SET status=@s, updated_at=SYSUTCDATETIME() WHERE id=@id",
    { s: status, id });
  await audit("incident.transition", "incidents", `#${req.params.id} -> ${status}`);
  res.json({ ok: true, source: dbType() });
}));

// Ingestion simulator with fingerprint deduplication (mirrors usp_CreateAlert)
app.post("/api/simulate", wrap(async (req, res) => {
  const scenarios = {
    malware: { source: "EDR", event_type: "malware_detected", severity: "critical", asset: "WS-FIN-014", title: "Malware detected on WS-FIN-014", rule: "EDR malware detection", mitre: "T1204", risk: 94, fp: "edr-malware-ws-fin-014" },
    brute_force: { source: "Auth", event_type: "login_failure", severity: "high", asset: "WEB-PORTAL-02", title: "SSH brute force", rule: "SSH brute force threshold", mitre: "T1110", risk: 82, fp: "ssh-brute-web-portal-02" },
    port_scan: { source: "Firewall", event_type: "port_scan", severity: "medium", asset: "FW-EDGE-01", title: "External port scan", rule: "Port scan detection", mitre: "T1046", risk: 55, fp: "port-scan-fw-edge-01" },
  };
  const s = scenarios[(req.body || {}).scenario] || scenarios.malware;
  if (!isReady()) {
    demo.events.unshift({ id: Date.now(), source: s.source, event_type: s.event_type, outcome: "blocked", severity: s.severity, asset: s.asset, message: "Simulated event" });
    const existing = demo.alerts.find((a) => a.title === s.title && a.status !== "closed");
    if (existing) { existing.occurrences += 1; return res.json({ ok: true, deduplicated: true, alert: existing }); }
    const alert = { id: Math.max(0, ...demo.alerts.map(x => x.id)) + 1, title: s.title, rule_name: s.rule, mitre: s.mitre, asset: s.asset, severity: s.severity, risk_score: s.risk, status: "new", occurrences: 1 };
    demo.alerts.unshift(alert);
    return res.json({ ok: true, deduplicated: false, alert });
  }
  await query(
    "INSERT INTO dbo.security_events (source,event_type,outcome,severity,asset,message) VALUES (@src,@et,'blocked',@sev,@asset,'Simulated event')",
    { src: s.source, et: s.event_type, sev: s.severity, asset: s.asset });
  const existing = await query(
    "SELECT TOP 1 * FROM dbo.alerts WHERE fingerprint=@fp AND status<>'closed'", { fp: s.fp });
  if (existing.length) {
    await query("UPDATE dbo.alerts SET occurrences=occurrences+1, updated_at=SYSUTCDATETIME() WHERE id=@id",
      { id: existing[0].id });
    await audit("alert.deduplicated", "alerts", s.fp);
    return res.json({ ok: true, deduplicated: true, alertId: existing[0].id });
  }
  const inserted = await query(
    `INSERT INTO dbo.alerts (title,rule_name,mitre,asset,severity,risk_score,status,fingerprint)
     OUTPUT INSERTED.id VALUES (@t,@r,@m,@a,@sev,@risk,'new',@fp)`,
    { t: s.title, r: s.rule, m: s.mitre, a: s.asset, sev: s.severity, risk: s.risk, fp: s.fp });
  await audit("alert.created", "alerts", s.title);
  res.json({ ok: true, deduplicated: false, alertId: inserted[0].id });
}));

app.use("/api", (req, res) => res.status(404).json({ error: "not found" }));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "..", "frontend", "index.html")));
// Central error handler: JSON errors, never an HTML stack page.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(err.status || 500).json({ error: err.type === "entity.parse.failed" ? "invalid JSON" : "internal error" });
});

const PORT = process.env.PORT || 3000;
initDb().finally(() =>
  app.listen(PORT, "0.0.0.0", () => console.log(`SIEM API running on port ${PORT}`))
);
