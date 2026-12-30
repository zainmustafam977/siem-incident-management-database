// db.js — local SQL Server connection.
// Rule: whenever the database is connected, ALL data comes from the database.
// Demo data exists only in server.js memory and is used ONLY while no
// database is available. Nothing demo is ever written into the database:
// the core tables are created empty and fill only through real use
// (simulator, status changes) or the full schema seed in SIEM_DB.
const sql = require("mssql");

let pool = null;
let ready = false;
let retryTimer = null;

const DDL = `
IF OBJECT_ID('dbo.assets','U') IS NULL CREATE TABLE dbo.assets (
  id INT IDENTITY(1,1) PRIMARY KEY, hostname NVARCHAR(120) NOT NULL, type NVARCHAR(40) NOT NULL,
  department NVARCHAR(80) NULL, severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  status NVARCHAR(30) NOT NULL DEFAULT 'active', internet_facing BIT NOT NULL DEFAULT 0,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
IF OBJECT_ID('dbo.security_events','U') IS NULL CREATE TABLE dbo.security_events (
  id BIGINT IDENTITY(1,1) PRIMARY KEY, source NVARCHAR(80) NOT NULL, event_type NVARCHAR(80) NOT NULL,
  outcome NVARCHAR(20) NOT NULL DEFAULT 'unknown', severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  asset NVARCHAR(120) NULL, username NVARCHAR(120) NULL, source_ip NVARCHAR(45) NULL,
  message NVARCHAR(500) NULL, created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
IF OBJECT_ID('dbo.alerts','U') IS NULL CREATE TABLE dbo.alerts (
  id INT IDENTITY(1,1) PRIMARY KEY, title NVARCHAR(200) NOT NULL, rule_name NVARCHAR(160) NULL,
  mitre NVARCHAR(40) NULL, asset NVARCHAR(120) NULL, severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  risk_score INT NOT NULL DEFAULT 50, status NVARCHAR(30) NOT NULL DEFAULT 'new',
  fingerprint NVARCHAR(200) NULL, occurrences INT NOT NULL DEFAULT 1,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(), updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
IF OBJECT_ID('dbo.incidents','U') IS NULL CREATE TABLE dbo.incidents (
  id INT IDENTITY(1,1) PRIMARY KEY, number NVARCHAR(30) NOT NULL, title NVARCHAR(200) NOT NULL,
  category NVARCHAR(60) NULL, priority NVARCHAR(10) NOT NULL DEFAULT 'P3',
  severity NVARCHAR(20) NOT NULL DEFAULT 'medium', status NVARCHAR(30) NOT NULL DEFAULT 'new',
  asset NVARCHAR(120) NULL, assignee NVARCHAR(120) NULL,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(), updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='UQ_alerts_open_fingerprint')
  CREATE UNIQUE INDEX UQ_alerts_open_fingerprint ON dbo.alerts(fingerprint)
    WHERE fingerprint IS NOT NULL AND status <> 'closed';
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name='CK_alerts_risk')
  ALTER TABLE dbo.alerts ADD CONSTRAINT CK_alerts_risk CHECK (risk_score BETWEEN 0 AND 100);
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name='CK_alerts_status')
  ALTER TABLE dbo.alerts ADD CONSTRAINT CK_alerts_status
    CHECK (status IN ('new','acknowledged','investigating','closed'));
IF NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE name='CK_incidents_status')
  ALTER TABLE dbo.incidents ADD CONSTRAINT CK_incidents_status
    CHECK (status IN ('new','triaged','investigating','contained','eradicated','recovered','closed'));
IF OBJECT_ID('dbo.audit_log','U') IS NULL CREATE TABLE dbo.audit_log (
  id BIGINT IDENTITY(1,1) PRIMARY KEY, actor NVARCHAR(120) NOT NULL DEFAULT 'system',
  action NVARCHAR(120) NOT NULL, entity NVARCHAR(80) NULL, detail NVARCHAR(500) NULL,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME());`;

async function initDb() {
  if (!process.env.DB_SERVER) {
    console.log("No DB configured — demo data only (set DB_SERVER to use the database)");
    ready = false;
    return false;
  }
  try {
    pool = await sql.connect({
      server: process.env.DB_SERVER,
      database: process.env.DB_NAME || "SIEM_APP",
      user: process.env.DB_USER || "sa",
      password: process.env.DB_PASSWORD,
      port: parseInt(process.env.DB_PORT || "1433", 10),
      options: {
        encrypt: process.env.DB_ENCRYPT === "true",
        trustServerCertificate: true,
      },
      pool: { min: 0, max: 5 },
      connectionTimeout: 10000,
      requestTimeout: 30000,
    });
    await pool.request().batch(DDL);
    ready = true;
    console.log(`Connected to SQL Server ${process.env.DB_SERVER}/${process.env.DB_NAME || "SIEM_APP"} — all data now from database`);
    return true;
  } catch (err) {
    console.error("Database not available yet, demo data only until it connects:", err.message);
    ready = false;
    if (!retryTimer) {
      retryTimer = setTimeout(async function retry() {
        if (await initDb()) { retryTimer = null; }
        else retryTimer = setTimeout(retry, 15000);
      }, 15000);
    }
    return false;
  }
}

async function query(text, inputs = {}) {
  try {
    const request = pool.request();
    for (const [key, value] of Object.entries(inputs)) request.input(key, value);
    const result = await request.query(text);
    return result.recordset;
  } catch (err) {
    // Database lost mid-run: fall back to demo and reconnect in background.
    if (ready) {
      ready = false;
      console.error("Database connection lost, demo data only until it reconnects:", err.message);
      const old = pool; pool = null;
      if (old) old.close().catch(() => {});
      if (!retryTimer) {
        retryTimer = setTimeout(async function retry() {
          if (await initDb()) { retryTimer = null; }
          else retryTimer = setTimeout(retry, 15000);
        }, 5000);
      }
    }
    throw err;
  }
}

module.exports = {
  initDb,
  query,
  isReady: () => ready,
  dbType: () => (ready ? "sqlserver" : "demo"),
};
