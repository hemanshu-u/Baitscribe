<#
.SYNOPSIS
    One-command Windows setup script for BaitScribe (local loopback lab).
.DESCRIPTION
    Verifies Python & Node, creates .venv, installs pinned Python dependencies,
    installs pinned dashboard npm dependencies with npm ci, and builds dashboard/dist/.
#>

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "=== BaitScribe Windows Setup ===" -ForegroundColor Cyan
python --version
if ($LASTEXITCODE -ne 0) { throw "Python is required on PATH." }

node --version
if ($LASTEXITCODE -ne 0) { throw "Node.js is required on PATH." }

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python virtual environment in .venv..." -ForegroundColor Yellow
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Failed to create .venv." }
}

Write-Host "Installing pinned Python requirements..." -ForegroundColor Yellow
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "pip install -r requirements.txt failed." }

Write-Host "Installing and building React SOC Dashboard..." -ForegroundColor Yellow
Push-Location dashboard
try {
    npm ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed." }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "npm run build failed." }
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host "Setup complete! Start BaitScribe with: .\start_windows.ps1" -ForegroundColor Green
