$ErrorActionPreference = 'Stop'
$project = $PSScriptRoot
$frontendPath = Join-Path $project 'frontend'
$python = Join-Path $project '.venv/Scripts/python.exe'

# A deployed demo already owns these endpoints when Compose is running.
$demoReady = $false
try {
    $health = Invoke-RestMethod 'http://127.0.0.1:8000/api/health' -TimeoutSec 2
    if ($health.status -eq 'ok' -and $health.transport -eq 'stdio') {
        $dashboard = Invoke-WebRequest 'http://127.0.0.1:5173' -UseBasicParsing -TimeoutSec 2
        $demoReady = $dashboard.Content -match '<title>Live Security Guard'
    }
}
catch {
    # A cold start normally has no listeners yet.
}
if ($demoReady) {
    Write-Host 'Dashboard already running at http://localhost:5173'
    return
}

if (-not (Test-Path -LiteralPath $python)) {
    throw 'Create .venv and install the backend dependencies as shown in README.md.'
}
if (-not (Test-Path -LiteralPath (Join-Path $frontendPath 'node_modules/.bin/vite.cmd'))) {
    throw 'Run npm ci in frontend before starting the dashboard.'
}
Get-Command npm.cmd -ErrorAction Stop | Out-Null

Push-Location -LiteralPath $project
try {
    & $python -c "from backend.app.config import DATABASE_URL; import sys; sys.exit(0 if DATABASE_URL else 1)"
    if ($LASTEXITCODE -ne 0) {
        throw 'Check the backend configuration. Local startup requires DATABASE_URL in the project .env file or environment.'
    }
}
finally {
    Pop-Location
}

$logPath = Join-Path $project 'backend/data/local-logs'
[System.IO.Directory]::CreateDirectory($logPath) | Out-Null
$apiLog = Join-Path $logPath 'backend.err.log'
$webLog = Join-Path $logPath 'frontend.err.log'
$previousTransport = $env:MCP_TRANSPORT
$backend = $null
$frontend = $null

try {
    $env:MCP_TRANSPORT = 'stdio'
    $backend = Start-Process -FilePath $python -WorkingDirectory $project -ArgumentList @(
        '-m', 'uvicorn', 'app.main:app', '--app-dir', 'backend',
        '--host', '127.0.0.1', '--port', '8000', '--timeout-graceful-shutdown', '5'
    ) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logPath 'backend.out.log') -RedirectStandardError $apiLog

    $frontend = Start-Process -FilePath $env:ComSpec -WorkingDirectory $frontendPath -ArgumentList @(
        '/d', '/c', 'npm.cmd run dev'
    ) -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logPath 'frontend.out.log') -RedirectStandardError $webLog

    Write-Host 'Dashboard  http://localhost:5173'
    Write-Host "Logs       $logPath"
    Write-Host 'Press Ctrl+C to stop both services.'

    while (-not $backend.HasExited -and -not $frontend.HasExited) {
        Start-Sleep -Milliseconds 250
    }
    if ($backend.HasExited) {
        throw "FastAPI stopped with exit code $($backend.ExitCode). See $apiLog."
    }
    throw "Vite stopped with exit code $($frontend.ExitCode). See $webLog."
}
finally {
    foreach ($service in @($frontend, $backend)) {
        if ($null -ne $service -and -not $service.HasExited) {
            & taskkill.exe /PID $service.Id /T /F | Out-Null
        }
    }
    $env:MCP_TRANSPORT = $previousTransport
}
