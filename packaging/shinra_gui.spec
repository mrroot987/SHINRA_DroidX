# -*- mode: python ; coding: utf-8 -*-
import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parent

hidden = (
    collect_submodules("uvicorn")
    + collect_submodules("webview")
    + ["multipart", "python_multipart", "websockets", "shinra_modules"]
)

a = Analysis(
    [str(ROOT / "shinra_gui.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(ROOT / "shinra_modules" / "web"), "shinra_modules/web")],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

if sys.platform == "darwin":
    exe = EXE(
        pyz, a.scripts, [], exclude_binaries=True,
        name="SHINRA_DroidX", debug=False, bootloader_ignore_signals=False,
        strip=False, upx=True, console=False,
    )
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=True, name="SHINRA_DroidX")
    app = BUNDLE(
        coll,
        name="SHINRA_DroidX.app",
        bundle_identifier="io.shinra.droidx",
    )
else:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        name="SHINRA_DroidX",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=True,
        console=False,
    )
