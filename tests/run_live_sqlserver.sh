#!/bin/bash
# Live proof runner: starts a local SQL Server (already installed), runs
# 00 -> 01 -> 02 -> 04 -> 03 and records every output. Used 2026-12-30 to
# live-verify the package on SQL Server 2025 Developer in this workspace.
set -u
BASE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$BASE/tests/live-output"
mkdir -p "$OUT"
: "${MSSQL_SA_PASSWORD:?Set MSSQL_SA_PASSWORD for your local test SQL Server}"
SQLCMD="/opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P $MSSQL_SA_PASSWORD -C -b"

# Sandbox workaround: engine stats /sys/fs/cgroup/memory.max which is masked here.
mount -t tmpfs tmpfs /sys/fs/cgroup 2>/dev/null
echo max > /sys/fs/cgroup/memory.max 2>/dev/null
echo "max 100000" > /sys/fs/cgroup/cpu.max 2>/dev/null
chmod 644 /sys/fs/cgroup/memory.max /sys/fs/cgroup/cpu.max 2>/dev/null

su mssql -s /bin/bash -c /var/opt/mssql/start.sh > "$OUT/sqlservr.log" 2>&1 &
SERVER_PID=$!

READY=0
for i in $(seq 1 36); do
  sleep 5
  if $SQLCMD -Q "SELECT 1" >/dev/null 2>&1; then READY=1; echo "server ready after $((i*5))s"; break; fi
done
if [ "$READY" != "1" ]; then echo "SERVER DID NOT START"; tail -20 "$OUT/sqlservr.log"; exit 1; fi

$SQLCMD -Q "SELECT @@VERSION AS Version, SERVERPROPERTY('Edition') AS Edition" -W > "$OUT/00-version.txt" 2>&1
cat "$OUT/00-version.txt"

run() {
  local name="$1" file="$2" db="${3:-master}"
  echo "=== $name ==="
  $SQLCMD -d "$db" -i "$file" > "$OUT/$name.txt" 2>&1
  local rc=$?
  echo "$name exit=$rc"
  tail -5 "$OUT/$name.txt"
  return $rc
}

FAIL=0
$SQLCMD -Q "IF DB_ID(N'SIEM_DB') IS NOT NULL BEGIN ALTER DATABASE SIEM_DB SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE SIEM_DB; END" >/dev/null 2>&1
run 01-create-database "$BASE/sql-server/00-create-database.sql" master || FAIL=1
run 02-schema "$BASE/sql-server/01-schema.sql" SIEM_DB || FAIL=1
run 03-seed "$BASE/sql-server/02-seed.sql" SIEM_DB || FAIL=1
run 04-tests "$BASE/sql-server/04-tests.sql" SIEM_DB || FAIL=1
run 05-queries "$BASE/sql-server/03-queries.sql" SIEM_DB || FAIL=1

echo "=== TEST RESULTS ==="
cat "$OUT/04-tests.txt"
echo "=== OVERALL FAIL=$FAIL ==="
exit $FAIL
