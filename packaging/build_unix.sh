#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

python3 -m pip install -r requirements.txt pyinstaller
pyinstaller --clean --noconfirm packaging/shinra_gui.spec

if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "Built macOS app bundle: $ROOT/dist/SHINRA_DroidX.app"
else
  echo "Built Linux binary: $ROOT/dist/SHINRA_DroidX"
  echo "Optional AppImage: package dist/SHINRA_DroidX inside an AppDir with appimagetool."
fi
