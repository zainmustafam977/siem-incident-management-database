# Complete local setup (Windows PowerShell)
# Prerequisite: Docker Desktop installed and running.
# Usage:  .\start-local.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  Write-Host "Docker Desktop is required: https://www.docker.com/products/docker-desktop/" -ForegroundColor Yellow
  exit 1
}

Write-Host "Starting SQL Server + SIEM app (first run downloads images)..." -ForegroundColor Cyan
docker compose up --build -d
if ($LASTEXITCODE -ne 0) { Write-Host "docker compose failed - is Docker Desktop running?" -ForegroundColor Red; exit 1 }

Write-Host "Waiting for the app..." -ForegroundColor Cyan
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
  try {
    $health = Invoke-RestMethod "http://localhost:3000/api/health" -TimeoutSec 3
    if ($health.ok -and $health.database -eq "sqlserver") { $ready = $true; break }
  } catch { }
  Start-Sleep -Seconds 3
}
if (-not $ready) {
  Write-Host "App did not reach SQL Server in time - check: docker compose logs app db-init" -ForegroundColor Red
  exit 1
}

Write-Host ""
Write-Host "SIEM console:  http://localhost:3000" -ForegroundColor Green
Write-Host "API health:    http://localhost:3000/api/health"
Write-Host "SQL Server:    localhost,1433  (sa / password from docker-compose.yml)"
Write-Host "Full schema DB: SIEM_DB (40 tables) - connect with SSMS/Azure Data Studio"
Write-Host "Stop:          docker compose down        (data volume is kept)"
Start-Process "http://localhost:3000"
