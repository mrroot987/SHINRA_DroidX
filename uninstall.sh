#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

PURGE_ALL=0
AUTO_YES=0
for arg in "$@"; do
  case "$arg" in
    --all|-a) PURGE_ALL=1 ;;
    --yes|-y) AUTO_YES=1 ;;
  esac
done

echo ""
echo "[+] SHINRA DroidX Uninstaller ($(uname -s))"

if [[ "$AUTO_YES" -eq 0 ]]; then
  read -r -p "Remove SHINRA DroidX virtual environment (.venv) and build caches? [y/N]: " ans
  if [[ ! "$ans" =~ ^[Yy]$ ]]; then
    echo "[*] Uninstallation cancelled."
    exit 0
  fi
  if [[ "$PURGE_ALL" -eq 0 ]]; then
    read -r -p "Also delete local reports, cache, and config/local.json? [y/N]: " purge_ans
    if [[ "$purge_ans" =~ ^[Yy]$ ]]; then
      PURGE_ALL=1
    fi
  fi
fi

TARGETS=(".venv" "build" "dist" "__pycache__" "shinra_modules/__pycache__" "tests/__pycache__")
if [[ "$PURGE_ALL" -eq 1 ]]; then
  TARGETS+=("shinra_output" "shinra_cache" "output" "cache" "config/local.json")
fi

for item in "${TARGETS[@]}"; do
  if [[ -e "$item" ]]; then
    rm -rf "$item"
    echo "  [-] Removed $item"
  fi
done

find "$ROOT" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

echo ""
echo "[OK] SHINRA DroidX environment cleanly uninstalled."
echo "     To remove the project folder itself, run: cd .. && rm -rf SHINRA_DroidX"
