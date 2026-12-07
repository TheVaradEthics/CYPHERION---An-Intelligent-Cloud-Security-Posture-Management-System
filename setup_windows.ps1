# Cypherion — Docker-free local setup (Windows PowerShell)
# Run from the repo root:  powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1
# What it does:
#   1. Checks Python 3.12+ and Node.js 20+
#   2. Creates backend/.venv, installs backend requirements
#   3. Creates .env from .env.example if missing (edit SECRET_KEY afterwards)
#   4. Runs Alembic migrations (SQLite by default if no Postgres is configured)
#   5. Starts the backend (uvicorn) in one window and the frontend (npm run dev) in another
# You need two terminal windows open at the end: one for the backend, one for the frontend.
# Press Ctrl+C in each window to stop the servers.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot
Write-Host "Cypherion setup — repo root: $RepoRoot" -ForegroundColor Cyan

# ---------- 1. Check Python ----------
Write-Host "`n[1/6] Checking Python..." -ForegroundColor Yellow
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host "ERROR: 'python' was not found. Install Python 3.12+ from https://www.python.org/downloads/ and tick 'Add python.exe to PATH', then re-run this script." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
$pythonVersion = & python --version
Write-Host "Found $pythonVersion" -ForegroundColor Green
$pythonMajorMinor = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ([version]$pythonMajorMinor -lt [version]"3.12") {
    Write-Host "WARNING: Python $pythonMajorMinor detected; Cypherion targets Python 3.12+. Continuing anyway." -ForegroundColor Yellow
}

# ---------- 2. Check Node.js ----------
Write-Host "`n[2/6] Checking Node.js..." -ForegroundColor Yellow
$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
    Write-Host "ERROR: 'node' was not found. Install Node.js 20 LTS from https://nodejs.org/ and re-run this script." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
$nodeVersion = & node --version
Write-Host "Found Node.js $nodeVersion" -ForegroundColor Green

# ---------- 3. Backend virtual environment + dependencies ----------
Write-Host "`n[3/6] Setting up backend virtual environment..." -ForegroundColor Yellow
$BackendDir = Join-Path $RepoRoot "backend"
$VenvDir = Join-Path $BackendDir ".venv"
if (-not (Test-Path $VenvDir)) {
    & python -m venv $VenvDir
    Write-Host "Created virtual environment at $VenvDir" -ForegroundColor Green
} else {
    Write-Host "Virtual environment already exists — reusing it." -ForegroundColor Green
}
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"
& $VenvPython -m pip install --upgrade pip
& $VenvPip install -r (Join-Path $BackendDir "requirements.txt")
Write-Host "Backend dependencies installed." -ForegroundColor Green

# ---------- 4. Environment file ----------
Write-Host "`n[4/6] Checking .env..." -ForegroundColor Yellow
$EnvFile = Join-Path $RepoRoot ".env"
$EnvExample = Join-Path $RepoRoot ".env.example"
if (-not (Test-Path $EnvFile)) {
    Copy-Item $EnvExample $EnvFile
    Write-Host "Created .env from .env.example." -ForegroundColor Green
    Write-Host "IMPORTANT: open .env and set a fresh SECRET_KEY before sharing or deploying this machine." -ForegroundColor Yellow
    Write-Host "Generate one with:  python -c `"import secrets; print(secrets.token_urlsafe(32))`"" -ForegroundColor Yellow
    $secret = & python -c "import secrets; print(secrets.token_urlsafe(32))"
    $envContent = Get-Content $EnvFile -Raw
    $envContent = $envContent -replace 'SECRET_KEY=generate-a-fresh-secret-key-here', "SECRET_KEY=$secret"
    # Default the Docker-free run to SQLite unless the user already points at Postgres.
    $envContent = $envContent -replace 'DATABASE_URL=postgresql\+psycopg://cypherion:change-me-to-a-strong-password@db:5432/cypherion', 'DATABASE_URL=sqlite:///./cypherion.db'
    $envContent = $envContent -replace 'REDIS_URL=redis://redis:6379/0', 'REDIS_URL=redis://localhost:6379/0'
    $envContent = $envContent -replace 'CELERY_BROKER_URL=redis://redis:6379/0', 'CELERY_BROKER_URL=redis://localhost:6379/0'
    $envContent = $envContent -replace 'CELERY_RESULT_BACKEND=redis://redis:6379/0', 'CELERY_RESULT_BACKEND=redis://localhost:6379/0'
    Set-Content -Path $EnvFile -Value $envContent -NoNewline
    Write-Host "A fresh SECRET_KEY was generated and SQLite was set as the default local database in .env." -ForegroundColor Green
    Write-Host "If you have local PostgreSQL, edit DATABASE_URL in .env to point at it instead (see docs/installation-guide.md)." -ForegroundColor Yellow
} else {
    Write-Host ".env already exists — leaving it untouched." -ForegroundColor Green
}

# Load .env values into this session so alembic/uvicorn pick them up.
Get-Content $EnvFile | ForEach-Object {
    if ($_ -match '^\s*([^#\s=]+)\s*=\s*(.*)\s*$') {
        $name = $Matches[1]
        $value = $Matches[2].Trim('"').Trim("'")
        [System.Environment]::SetEnvironmentVariable($name, $value, "Process")
    }
}

# ---------- 5. Database migrations ----------
Write-Host "`n[5/6] Running database migrations (alembic upgrade head)..." -ForegroundColor Yellow
Set-Location $BackendDir
& $VenvPython -m alembic upgrade head
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: Alembic migrations failed. Check DATABASE_URL in .env (SQLite default is sqlite:///./cypherion.db) and re-run this script." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host "Migrations applied." -ForegroundColor Green
Set-Location $RepoRoot

# ---------- 6. Frontend dependencies ----------
Write-Host "`n[6/6] Installing frontend dependencies..." -ForegroundColor Yellow
$FrontendDir = Join-Path $RepoRoot "frontend"
Set-Location $FrontendDir
if (Test-Path "package-lock.json") {
    & npm ci
} else {
    & npm install
}
if ($LASTEXITCODE -ne 0) {
    Write-Host "ERROR: npm install failed. Check the output above and re-run this script." -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host "Frontend dependencies installed." -ForegroundColor Green
Set-Location $RepoRoot

# ---------- Start servers ----------
Write-Host "`nSetup complete. Starting servers in separate windows..." -ForegroundColor Cyan
Write-Host "  Backend:  http://localhost:8000  (API docs at /docs)" -ForegroundColor Cyan
Write-Host "  Frontend: http://localhost:5173" -ForegroundColor Cyan
Write-Host "  Demo login: demo@cypherion.local / Demo@1234" -ForegroundColor Cyan
Write-Host "Close each window (or press Ctrl+C in it) to stop that server." -ForegroundColor Cyan

$BackendCmd = "Set-Location '$BackendDir'; `$env:DATABASE_URL='$env:DATABASE_URL'; `$env:SECRET_KEY='$env:SECRET_KEY'; & '$VenvPython' -m uvicorn app.main:app --reload --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $BackendCmd

$FrontendCmd = "Set-Location '$FrontendDir'; npm run dev"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $FrontendCmd

Write-Host "`nBoth servers are starting. Wait a few seconds, then open http://localhost:5173 in your browser." -ForegroundColor Green
Read-Host "Press Enter to close this window (the servers keep running in their own windows)"
