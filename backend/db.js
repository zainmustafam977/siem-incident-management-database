// db.js — local SQL Server connection for the full SIEM console.
//
// The console now runs against the real 40-table schema in SIEM_DB
// (database/sql-server/01-schema.sql + 02-seed.sql), not the old 5-core-table
// SIEM_APP database. DB_NAME defaults to SIEM_DB; a legacy DB_NAME=SIEM_APP
// is migrated automatically to SIEM_DB (logged) so existing local setups keep
// working after the one-time grant in local/README-LOCAL.md.
//
// Rule: whenever the database is connected, ALL data comes from the database.
// Demo data exists only in server.js memory and is used ONLY while no
// database is available. Nothing demo is ever written into the database.
//
// RLS: siem.Alerts / Incidents / Assets have FILTER+BLOCK predicates keyed on
// SESSION_CONTEXT('UserId'/'IsAdmin'). Every batch therefore sets the console
// session context first (same connection, same batch). The local console acts
// as an admin session (IsAdmin=1, actor UserId from SIEM_USER_ID, default 1 =
// the seeded Incident Manager); a production deployment would map the
// authenticated IdP user instead.
const sql = require("mssql");

let pool = null;
let ready = false;
let retryTimer = null;
let initPromise = null;      // single-flight: concurrent initDb() share one attempt
let legacyLogged = false;    // log the SIEM_APP -> SIEM_DB migration once, not per query

const ACTOR_USER_ID = parseInt(process.env.SIEM_USER_ID || "1", 10) || 1;

function effectiveDbName() {
  const name = process.env.DB_NAME || "SIEM_DB";
  if (/^SIEM_APP$/i.test(name)) {
    if (!legacyLogged) {
      legacyLogged = true;
      console.log("DB_NAME=SIEM_APP is the legacy core-tables database; " +
        "the full console uses SIEM_DB — connecting to SIEM_DB instead.");
    }
    return "SIEM_DB";
  }
  return name;
}

const SESSION_PREFIX =
  `EXEC sys.sp_set_session_context @key = N'UserId', @value = ${ACTOR_USER_ID};` +
  `EXEC sys.sp_set_session_context @key = N'IsAdmin', @value = 1;`;

function initDb() {
  if (initPromise) return initPromise;
  initPromise = initDbOnce().finally(() => { initPromise = null; });
  return initPromise;
}

async function initDbOnce() {
  if (!process.env.DB_SERVER) {
    console.log("No DB configured — demo data only (set DB_SERVER to use the database)");
    ready = false;
    return false;
  }
  try {
    pool = await sql.connect({
      server: process.env.DB_SERVER,
      database: effectiveDbName(),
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
    // Prove the real schema is installed and readable by this login before
    // claiming "connected" — otherwise stay in demo and say why.
    const probe = await pool.request().batch(
      SESSION_PREFIX +
      "SELECT CASE WHEN OBJECT_ID('siem.Alerts','U') IS NULL THEN 0 ELSE 1 END AS ok;");
    if (!probe.recordset[0] || !probe.recordset[0].ok)
      throw new Error("siem schema not found in " + effectiveDbName() +
        " — run database/sql-server/01-schema.sql and 02-seed.sql first");
    ready = true;
    console.log(`Connected to SQL Server ${process.env.DB_SERVER}/${effectiveDbName()} — all data now from database`);
    return true;
  } catch (err) {
    console.error("Database not available yet, demo data only until it connects:", err.message);
    ready = false;
    if (pool) { const old = pool; pool = null; old.close().catch(() => {}); }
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
  if (!pool) {
    const err = new Error("database not connected");
    err.code = "ENOTCONNECTED";
    throw err;
  }
  try {
    const request = pool.request();
    for (const [key, value] of Object.entries(inputs)) request.input(key, value);
    const result = await request.batch(SESSION_PREFIX + text);
    return result.recordset;
  } catch (err) {
    // Database lost mid-run: fall back to demo and reconnect in background.
    // Permission/state-machine errors (err.number set by SQL Server) are NOT
    // connection loss — surface them to the caller and stay connected.
    // Classify by driver error code only: a SQL error without err.number
    // (e.g. a client-side type error) must not flip the app to demo.
    const isConnLoss = ["ESOCKET", "ECONNCLOSED", "ENOTCONNECTED", "ETIMEOUT",
      "ELOGIN", "ECONNRESET", "ECONNREFUSED", "ENOTFOUND"].includes(err.code);
    if (ready && isConnLoss) {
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
  dbName: effectiveDbName,
  actorUserId: ACTOR_USER_ID,
};
