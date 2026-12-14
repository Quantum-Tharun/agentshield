$ErrorActionPreference = "Stop"

Set-Location $PSScriptRoot

if (-not (Test-Path ".env")) {
    Write-Host "[ERROR] Missing .env file in repository root." -ForegroundColor Red
    Write-Host "Copy .env.example to .env and set your GEMINI_API_KEY:" -ForegroundColor Yellow
    Write-Host "  Copy-Item .env.example .env" -ForegroundColor Cyan
    exit 1
}

if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Host "[ERROR] Virtual environment not found at .\.venv\Scripts\python.exe" -ForegroundColor Red
    Write-Host "Create it and install backend dependencies first." -ForegroundColor Yellow
    exit 1
}

Write-Host "Starting AgentShield Firewall Proxy on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$PSScriptRoot'; .\.venv\Scripts\python.exe -m uvicorn proxy:app --app-dir backend --port 8000"
)

Write-Host "Starting AgentShield Command Center on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit",
    "-Command",
    "Set-Location '$PSScriptRoot\frontend'; npm run dev -- --port 5173"
)

Start-Sleep -Seconds 2
Write-Host "Opening http://localhost:5173 in your default browser..." -ForegroundColor Green
Start-Process "http://localhost:5173"
