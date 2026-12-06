# SHINRA DroidX — Windows 10/11 Setup Script
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Root

try {
    Write-Host "`n[+] Setting up SHINRA DroidX on Windows..." -ForegroundColor Cyan
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Python 3.10+ not found. Install from https://www.python.org/downloads/ (check 'Add Python to PATH')." -ForegroundColor Red
        exit 1
    }

    if (-not (Test-Path ".venv")) {
        Write-Host "[*] Creating virtual environment (.venv)..." -ForegroundColor Yellow
        python -m venv .venv
    }

    & ".\.venv\Scripts\python.exe" -m pip install --upgrade pip -q
    Write-Host "[*] Installing dependencies from requirements.txt..." -ForegroundColor Yellow
    & ".\.venv\Scripts\pip.exe" install -r requirements.txt

    if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
        Write-Host "[!] 'adb' not found in PATH. Install Android Platform-Tools or set ADB path in GUI Settings." -ForegroundColor Yellow
    } else {
        Write-Host "[+] ADB detected: $((Get-Command adb).Source)" -ForegroundColor Green
    }

    Write-Host "`n[OK] Setup complete!" -ForegroundColor Green
    Write-Host "  Launch Desktop GUI : .\.venv\Scripts\python.exe shinra_gui.py"
    Write-Host "  Launch CLI / TUI   : .\.venv\Scripts\python.exe shinra_droidx.py"
} finally {
    Pop-Location
}
