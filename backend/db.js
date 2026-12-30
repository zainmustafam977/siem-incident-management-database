// db.js — SQL Server connection (GearHost free MSSQL for testing).
// Credentials come ONLY from environment variables. Never hard-code them.
const sql = require("mssql");

const config = {
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  server: process.env.DB_SERVER,
  database: process.env.DB_NAME,
  port: parseInt(process.env.DB_PORT || "1433", 10),
  options: {
    encrypt: process.env.DB_ENCRYPT === "true",
    trustServerCertificate: true,
    enableArithAbort: true,
  },
  pool: { max: 5, min: 0, idleTimeoutMillis: 30000 },
  connectionTimeout: 15000,
  requestTimeout: 30000,
};

let pool = null;
let dbReady = false;

async function getPool() {
  if (!config.server || !config.database || !config.user) return null;
  if (pool && pool.connected) return pool;
  pool = await sql.connect(config);
  return pool;
}

// Core testing tables (subset of the full 40-table schema, sized for the
// GearHost free tier). The full schema lives in database/sql-server/.
const DDL = `
IF OBJECT_ID('dbo.assets','U') IS NULL
CREATE TABLE dbo.assets (
  id INT IDENTITY(1,1) PRIMARY KEY,
  hostname NVARCHAR(120) NOT NULL,
  type NVARCHAR(40) NOT NULL,
  department NVARCHAR(80) NULL,
  severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  status NVARCHAR(30) NOT NULL DEFAULT 'active',
  internet_facing BIT NOT NULL DEFAULT 0,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.security_events','U') IS NULL
CREATE TABLE dbo.security_events (
  id BIGINT IDENTITY(1,1) PRIMARY KEY,
  source NVARCHAR(80) NOT NULL,
  event_type NVARCHAR(80) NOT NULL,
  outcome NVARCHAR(20) NOT NULL DEFAULT 'unknown',
  severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  asset NVARCHAR(120) NULL,
  username NVARCHAR(120) NULL,
  source_ip NVARCHAR(45) NULL,
  message NVARCHAR(500) NULL,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.alerts','U') IS NULL
CREATE TABLE dbo.alerts (
  id INT IDENTITY(1,1) PRIMARY KEY,
  title NVARCHAR(200) NOT NULL,
  rule_name NVARCHAR(160) NULL,
  mitre NVARCHAR(40) NULL,
  asset NVARCHAR(120) NULL,
  severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  risk_score INT NOT NULL DEFAULT 50,
  status NVARCHAR(30) NOT NULL DEFAULT 'new',
  fingerprint NVARCHAR(200) NULL,
  occurrences INT NOT NULL DEFAULT 1,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
  updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.incidents','U') IS NULL
CREATE TABLE dbo.incidents (
  id INT IDENTITY(1,1) PRIMARY KEY,
  number NVARCHAR(30) NOT NULL,
  title NVARCHAR(200) NOT NULL,
  category NVARCHAR(60) NULL,
  priority NVARCHAR(10) NOT NULL DEFAULT 'P3',
  severity NVARCHAR(20) NOT NULL DEFAULT 'medium',
  status NVARCHAR(30) NOT NULL DEFAULT 'new',
  asset NVARCHAR(120) NULL,
  assignee NVARCHAR(120) NULL,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
  updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
IF OBJECT_ID('dbo.audit_log','U') IS NULL
CREATE TABLE dbo.audit_log (
  id BIGINT IDENTITY(1,1) PRIMARY KEY,
  actor NVARCHAR(120) NOT NULL DEFAULT 'system',
  action NVARCHAR(120) NOT NULL,
  entity NVARCHAR(80) NULL,
  detail NVARCHAR(500) NULL,
  created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);`;

const SEED = `
IF NOT EXISTS (SELECT 1 FROM dbo.assets)
BEGIN
  INSERT INTO dbo.assets (hostname,type,department,severity,status,internet_facing) VALUES
  ('WS-FIN-014','workstation','Finance','high','active',0),
  ('SRV-DC-01','server','IT','critical','active',0),
  ('FW-EDGE-01','network_device','IT','critical','active',1),
  ('WEB-PORTAL-02','server','IT','high','active',1),
  ('LAP-HR-221','workstation','HR','medium','active',0);
END
IF NOT EXISTS (SELECT 1 FROM dbo.incidents)
BEGIN
  INSERT INTO dbo.incidents (number,title,category,priority,severity,status,asset,assignee) VALUES
  ('INC-2026-0001','Malware detected on WS-FIN-014','malware','P1','critical','investigating','WS-FIN-014','Muhammad Zain'),
  ('INC-2026-0002','SSH brute force against WEB-PORTAL-02','brute_force','P2','high','triaged','WEB-PORTAL-02','Ghulam Abbas');
END
IF NOT EXISTS (SELECT 1 FROM dbo.alerts)
BEGIN
  INSERT INTO dbo.alerts (title,rule_name,mitre,asset,severity,risk_score,status,fingerprint,occurrences) VALUES
  ('Malware detected on WS-FIN-014','EDR malware detection','T1204','WS-FIN-014','critical',96,'investigating','edr-malware-ws-fin-014',3),
  ('SSH brute force','SSH brute force threshold','T1110','WEB-PORTAL-02','high',82,'new','ssh-brute-web-portal-02',14),
  ('Impossible travel login','Impossible travel','T1078','LAP-HR-221','medium',61,'new','impossible-travel-lap-hr-221',1);
END
IF NOT EXISTS (SELECT 1 FROM dbo.security_events)
BEGIN
  INSERT INTO dbo.security_events (source,event_type,outcome,severity,asset,username,source_ip,message) VALUES
  ('EDR','malware_detected','blocked','critical','WS-FIN-014','finance.user','192.0.2.44','Malware quarantined by EDR'),
  ('Firewall','port_scan','blocked','medium','FW-EDGE-01',NULL,'198.51.100.23','Port scan blocked at edge'),
  ('Auth','login_failure','failure','high','WEB-PORTAL-02','admin','203.0.113.9','Repeated SSH login failures');
END`;

async function initDb() {
  try {
    const p = await getPool();
    if (!p) {
      console.log("DB env not set — running with in-memory demo data");
      return false;
    }
    await p.request().batch(DDL);
    await p.request().batch(SEED);
    dbReady = true;
    console.log(`Connected to SQL Server ${config.server}/${config.database}`);
    return true;
  } catch (err) {
    console.error("DB init failed, falling back to demo data:", err.message);
    dbReady = false;
    return false;
  }
}

module.exports = { sql, getPool, initDb, isReady: () => dbReady };
