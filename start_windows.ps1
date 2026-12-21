<#
.SYNOPSIS
    Start all BaitScribe services on 127.0.0.1 only (honeypots + collector + API + dashboard).
.PARAMETER Dev
    Also launch the Vite dev server on http://127.0.0.1:5173 for frontend hot-reload.
.PARAMETER CollectInterval
    Collector poll interval in seconds (default: 2.0).
#>

param(
    [switch]$Dev,
    [double]$CollectInterval = 2.0
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPython)) {
    Write-Error "Virtual environment not found. Run .\setup_windows.ps1 first."
    exit 1
}

$ArgsList = @("start_sentinelcloud.py", "--collect-interval", "$CollectInterval")
if ($Dev) {
    $ArgsList += "--dev"
}

Write-Host "Starting BaitScribe on 127.0.0.1 (SOC Dashboard: http://127.0.0.1:8000/)..." -ForegroundColor Cyan
& $VenvPython @ArgsList
