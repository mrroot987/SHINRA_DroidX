# SHINRA DroidX — Direct Windows Installer (No venv required)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Root

try {
    Write-Host "`n[+] Setting up SHINRA DroidX on Windows..." -ForegroundColor Red
    if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Python 3.10+ not found. Install from https://www.python.org/downloads/ (check 'Add Python to PATH')." -ForegroundColor Red
        exit 1
    }

    Write-Host "[*] Installing Python dependencies directly into your Python environment..." -ForegroundColor Yellow
    python -m pip install --upgrade pip -q
    python -m pip install -r requirements.txt

    if (-not (Get-Command adb -ErrorAction SilentlyContinue)) {
        Write-Host "[!] 'adb' not found in PATH (only needed for USB phone scans; local APK scans work without adb)." -ForegroundColor Yellow
    } else {
        Write-Host "[+] ADB detected: $((Get-Command adb).Source)" -ForegroundColor Green
    }

    Write-Host "`n[OK] Setup complete!" -ForegroundColor Green
    Write-Host "  Desktop GUI : python shinra_gui.py"
    Write-Host "  Terminal CLI: python shinra_droidx.py"
} finally {
    Pop-Location
}
