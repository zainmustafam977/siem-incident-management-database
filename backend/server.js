// server.js — SIEM & Incident Management API (testing deployment).
// Frontend: Vercel (static). Backend: Render free web service.
// Database: GearHost free MS SQL Server. Demo fallback if DB is unreachable.
const express = require("express");
const cors = require("cors");
const path = require("path");
const { sql, getPool, initDb, isReady } = require("./db");

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "frontend")));

// In-memory demo fallback (mirrors the seed data)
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

async function query(text, inputs = {}) {
  const pool = await getPool();
  const req = pool.request();
  for (const [k, v] of Object.entries(inputs)) req.input(k, v);
  const result = await req.query(text);
  return result.recordset;
}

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
  res.json({ ok: true, database: isReady() ? "sqlserver" : "demo-fallback", time: new Date().toISOString() })
);

app.get("/api/dashboard", async (req, res) => {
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
  res.json({ source: "sqlserver", ...counts, alerts, incidents });
});

const list = (table, demoRows, order = "id DESC") => async (req, res) => {
  if (!isReady()) return res.json(demoRows);
  res.json(await query(`SELECT TOP 100 * FROM dbo.${table} ORDER BY ${order}`));
};
app.get("/api/alerts", list("alerts", demo.alerts, "risk_score DESC"));
app.get("/api/incidents", list("incidents", demo.incidents));
app.get("/api/events", list("security_events", demo.events));
app.get("/api/assets", list("assets", demo.assets, "hostname"));

app.post("/api/alerts/:id/status", async (req, res) => {
  const { status } = req.body || {};
  if (!["new", "acknowledged", "investigating", "closed"].includes(status))
    return res.status(400).json({ error: "invalid status" });
  if (!isReady()) {
    const a = demo.alerts.find((x) => x.id == req.params.id);
    if (a) a.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  await query("UPDATE dbo.alerts SET status=@s, updated_at=SYSUTCDATETIME() WHERE id=@id",
    { s: status, id: parseInt(req.params.id, 10) });
  await audit("alert.status", "alerts", `#${req.params.id} -> ${status}`);
  res.json({ ok: true, source: "sqlserver" });
});

const FLOW = ["new", "triaged", "investigating", "contained", "eradicated", "recovered", "closed"];
app.post("/api/incidents/:id/transition", async (req, res) => {
  const { status } = req.body || {};
  if (!FLOW.includes(status)) return res.status(400).json({ error: "invalid status" });
  if (!isReady()) {
    const i = demo.incidents.find((x) => x.id == req.params.id);
    if (i) i.status = status;
    return res.json({ ok: true, source: "demo" });
  }
  await query("UPDATE dbo.incidents SET status=@s, updated_at=SYSUTCDATETIME() WHERE id=@id",
    { s: status, id: parseInt(req.params.id, 10) });
  await audit("incident.transition", "incidents", `#${req.params.id} -> ${status}`);
  res.json({ ok: true, source: "sqlserver" });
});

// Ingestion simulator with fingerprint deduplication (mirrors usp_CreateAlert)
app.post("/api/simulate", async (req, res) => {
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
    const alert = { id: demo.alerts.length + 1, title: s.title, rule_name: s.rule, mitre: s.mitre, asset: s.asset, severity: s.severity, risk_score: s.risk, status: "new", occurrences: 1 };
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
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "..", "frontend", "index.html")));

const PORT = process.env.PORT || 3000;
initDb().finally(() =>
  app.listen(PORT, "0.0.0.0", () => console.log(`SIEM API running on port ${PORT}`))
);
