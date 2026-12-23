<#
.SYNOPSIS
    Starts the Runflect local API and Next.js web dashboard together for live demos.

.DESCRIPTION
    Uses .venv Python when available and prepends src/ to PYTHONPATH so local source
    code is always used (preventing stale editable installs from shadowing src/runflect).
    Seeds missing .runflect/ demo data and reports without overwriting existing files.
#>
[CmdletBinding()]
param(
    [int]$ApiPort = 8765,
    [int]$WebPort = 3000
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (Test-Path $VenvPython) {
    $Python = $VenvPython
} else {
    $Python = "python"
}

$SrcDir = Join-Path $RepoRoot "src"
if ($env:PYTHONPATH) {
    $env:PYTHONPATH = "$SrcDir$([System.IO.Path]::PathSeparator)$($env:PYTHONPATH)"
} else {
    $env:PYTHONPATH = $SrcDir
}

$DataDir = Join-Path $RepoRoot ".runflect"
New-Item -ItemType Directory -Force $DataDir | Out-Null

$env:RUNFLECT_DB = Join-Path $DataDir "traces.sqlite3"
$env:RUNFLECT_BENCH_REPORT = Join-Path $DataDir "bench-report.json"
$env:RUNFLECT_BENCH_COMPARISON = Join-Path $DataDir "bench-comparison.json"
$env:RUNFLECT_SUPPLY_CHAIN_REPORT = Join-Path $DataDir "supply-chain-report.json"
$env:RUNFLECT_SECURITY_REPORT = Join-Path $DataDir "security-report.json"
$env:RUNFLECT_WEB_API_PORT = "$ApiPort"
$env:NEXT_PUBLIC_RUNFLECT_API_URL = "http://127.0.0.1:$ApiPort"

Write-Host "Using Python: $Python"
Write-Host "PYTHONPATH:   $env:PYTHONPATH"

if (-not (Test-Path $env:RUNFLECT_DB)) {
    Write-Host "Seeding local trace and policy database..."
    & $Python (Join-Path $RepoRoot "examples\quickstart.py")
    if ($LASTEXITCODE -ne 0) { throw "quickstart.py failed with exit code $LASTEXITCODE" }
    & $Python (Join-Path $RepoRoot "examples\policy_quickstart.py")
    if ($LASTEXITCODE -ne 0) { throw "policy_quickstart.py failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $env:RUNFLECT_BENCH_REPORT)) {
    Write-Host "Generating Bench report..."
    & $Python -m runflect bench run --output $env:RUNFLECT_BENCH_REPORT --repetitions 5 --warmup 1
    if ($LASTEXITCODE -ne 0) { throw "bench run failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $env:RUNFLECT_SUPPLY_CHAIN_REPORT)) {
    Write-Host "Generating Supply Chain scan report..."
    & $Python -m runflect supply-chain scan $RepoRoot --output $env:RUNFLECT_SUPPLY_CHAIN_REPORT
    if ($LASTEXITCODE -ne 0) { throw "supply-chain scan failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $env:RUNFLECT_SECURITY_REPORT)) {
    Write-Host "Generating Security simulation report..."
    & $Python -m runflect security run `
        --suite (Join-Path $RepoRoot "examples\security\core-v1.json") `
        --db $env:RUNFLECT_DB `
        --output $env:RUNFLECT_SECURITY_REPORT
    if ($LASTEXITCODE -ne 0) { throw "security run failed with exit code $LASTEXITCODE" }
}

$WebDir = Join-Path $RepoRoot "web"
if (-not (Test-Path (Join-Path $WebDir "node_modules"))) {
    throw "web/node_modules not found. Run 'cd web; npm ci' first."
}

$ApiProc = $null
$WebProc = $null

function Stop-ProcessTree([System.Diagnostics.Process]$Proc) {
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            & taskkill /PID $Proc.Id /T /F 2>$null | Out-Null
        }
    } catch {
        # Best-effort cleanup
    }
}

try {
    Write-Host "Starting Runflect API on http://127.0.0.1:$ApiPort ..."
    $ApiProc = Start-Process `
        -FilePath $Python `
        -ArgumentList "-m", "runflect.web_cli" `
        -WorkingDirectory $RepoRoot `
        -NoNewWindow `
        -PassThru

    Write-Host "Starting Runflect Web on http://127.0.0.1:$WebPort ..."
    $WebProc = Start-Process `
        -FilePath "npm.cmd" `
        -ArgumentList "run", "dev", "--", "--hostname", "127.0.0.1", "--port", "$WebPort" `
        -WorkingDirectory $WebDir `
        -NoNewWindow `
        -PassThru

    Write-Host ""
    Write-Host "Runflect demo is starting:"
    Write-Host "  Landing:   http://127.0.0.1:$WebPort"
    Write-Host "  Dashboard: http://127.0.0.1:$WebPort/dashboard"
    Write-Host "  API:       http://127.0.0.1:$ApiPort/api/health"
    Write-Host "Press Ctrl+C to stop both services."
    Write-Host ""

    while ($true) {
        if ($ApiProc.HasExited) {
            throw "Runflect API exited unexpectedly with code $($ApiProc.ExitCode)."
        }
        if ($WebProc.HasExited) {
            throw "Runflect Web exited unexpectedly with code $($WebProc.ExitCode)."
        }
        Start-Sleep -Milliseconds 500
    }
} finally {
    Write-Host ""
    Write-Host "Stopping Runflect demo services..."
    Stop-ProcessTree $WebProc
    Stop-ProcessTree $ApiProc
}
