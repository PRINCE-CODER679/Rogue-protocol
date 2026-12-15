# AgentShield Local Startup Helper (Windows PowerShell)
# Starts FastAPI (127.0.0.1:8000) and Vite (127.0.0.1:5173) without duplicate processes.

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RepoRoot "frontend"

if (-not (Test-Path $VenvPython)) {
    throw "Backend virtualenv not found at $VenvPython. Run uv/venv setup first."
}
if (-not (Test-Path (Join-Path $FrontendDir "node_modules"))) {
    throw "Frontend dependencies missing. Run: npm.cmd --prefix frontend install"
}

function Test-PortListening([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return $null -ne $conn
}

if (Test-PortListening -Port 8000) {
    Write-Host "[OK] Backend API already listening on http://127.0.0.1:8000"
} else {
    Write-Host "[START] Launching FastAPI server on http://127.0.0.1:8000 ..."
    Start-Process -FilePath $VenvPython `
        -ArgumentList "-m", "uvicorn", "backend.api.app:app", "--host", "127.0.0.1", "--port", "8000" `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Minimized | Out-Null
}

if (Test-PortListening -Port 5173) {
    Write-Host "[OK] Frontend console already listening on http://127.0.0.1:5173/"
} else {
    Write-Host "[START] Launching Vite console on http://127.0.0.1:5173/ ..."
    Start-Process -FilePath "npm.cmd" `
        -ArgumentList "--prefix", "frontend", "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173" `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Minimized | Out-Null
}

for ($i = 0; $i -lt 15; $i++) {
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
        if ($h.status -eq "ok") {
            Write-Host "[READY] FastAPI Backend : http://127.0.0.1:8000  (docs: http://127.0.0.1:8000/docs)"
            break
        }
    } catch {
        Start-Sleep -Milliseconds 700
    }
}

for ($i = 0; $i -lt 15; $i++) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:5173/" -UseBasicParsing -TimeoutSec 2
        if ($r.StatusCode -eq 200) {
            Write-Host "[READY] AgentShield UI  : http://127.0.0.1:5173/"
            break
        }
    } catch {
        Start-Sleep -Milliseconds 700
    }
}
