# SHINRA DroidX — Windows Easy Uninstaller
param(
    [switch]$All,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Root

try {
    Write-Host "`n[+] SHINRA DroidX Uninstaller (Windows)" -ForegroundColor Red

    if (-not $Yes) {
        $ans = Read-Host "Remove SHINRA DroidX virtual environment (.venv) and build caches? [y/N]"
        if ($ans.Trim().ToLower() -ne "y") {
            Write-Host "[*] Uninstallation cancelled." -ForegroundColor Yellow
            exit 0
        }
    }

    $targets = @(".venv", "build", "dist", "__pycache__", "shinra_modules\__pycache__", "tests\__pycache__")
    if ($All) {
        $targets += @("shinra_output", "shinra_cache", "output", "cache", "config\local.json")
    } elseif (-not $Yes) {
        $purge = Read-Host "Also delete local reports, cache, and config\local.json? [y/N]"
        if ($purge.Trim().ToLower() -eq "y") {
            $targets += @("shinra_output", "shinra_cache", "output", "cache", "config\local.json")
        }
    }

    foreach ($rel in $targets) {
        $full = Join-Path $Root $rel
        if (Test-Path $full) {
            Remove-Item -Path $full -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  [-] Removed $rel" -ForegroundColor DarkGray
        }
    }

    Get-ChildItem -Path $Root -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host "`n[OK] SHINRA DroidX environment cleanly uninstalled." -ForegroundColor Green
    Write-Host "     To delete the repository folder itself, run: cd .. ; Remove-Item -Recurse -Force SHINRA_DroidX"
} finally {
    Pop-Location
}
