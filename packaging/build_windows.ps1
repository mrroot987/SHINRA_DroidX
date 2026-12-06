$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Push-Location $Root
try {
    python -m pip install -r requirements.txt pyinstaller
    pyinstaller --clean --noconfirm packaging\shinra_gui.spec
    Write-Host "Built executable: $Root\dist\SHINRA_DroidX.exe" -ForegroundColor Green
} finally {
    Pop-Location
}
