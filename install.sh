#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

OS="$(uname -s)"
echo "[+] Setting up SHINRA DroidX on $OS..."

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 is required (3.10+). Please install Python 3 first."
  exit 1
fi

if [[ "$OS" == "Linux" ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "[*] Checking Linux system packages (adb + WebKitGTK for pywebview)..."
    echo "    If GUI fails to open, run: sudo apt update && sudo apt install -y adb python3-venv python3-gi gir1.2-webkit2-4.1"
  fi
elif [[ "$OS" == "Darwin" ]]; then
  if ! command -v adb >/dev/null 2>&1; then
    echo "[!] 'adb' not found. Install with: brew install android-platform-tools"
  fi
fi

if [[ ! -d ".venv" ]]; then
  echo "[*] Creating virtual environment (.venv)..."
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip -q
echo "[*] Installing Python packages..."
.venv/bin/pip install -r requirements.txt

chmod +x shinra_droidx.py shinra_gui.py uninstall.sh packaging/build_unix.sh

echo ""
echo "[OK] Setup complete!"
echo "  Launch Desktop GUI : .venv/bin/python shinra_gui.py"
echo "  Launch CLI / TUI   : .venv/bin/python shinra_droidx.py"
