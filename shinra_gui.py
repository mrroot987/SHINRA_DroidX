#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Native desktop GUI launcher for SHINRA DroidX (FastAPI on 127.0.0.1 + pywebview)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path


def _ensure_gui_deps() -> bool:
    """Auto-install missing GUI dependencies on direct Python runs (Windows/macOS/Linux)."""
    required = [
        ("rich>=13.0.0", "rich"),
        ("requests[socks]>=2.31.0", "requests"),
        ("fastapi>=0.115.0", "fastapi"),
        ("uvicorn>=0.30.0", "uvicorn"),
        ("websockets>=13.0", "websockets"),
        ("python-multipart>=0.0.9", "multipart"),
        ("pywebview>=5.0", "webview"),
    ]
    missing = []
    for pip_spec, mod_name in required:
        try:
            __import__(mod_name)
        except ImportError:
            missing.append(pip_spec)

    if not missing:
        return True

    print(f"[setup] Installing missing GUI dependencies: {', '.join(missing)} ...")
    cmds = [
        [sys.executable, "-m", "pip", "install", "-q", *missing],
        [sys.executable, "-m", "pip", "install", "-q", "--user", *missing],
        [sys.executable, "-m", "pip", "install", "-q", "--break-system-packages", *missing],
    ]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, check=False)
            if r.returncode == 0:
                return True
        except Exception:
            pass

    req_file = Path(__file__).resolve().parent / "requirements.txt"
    print(
        "[!] Could not auto-install GUI dependencies.\n"
        f"    Run: \"{sys.executable}\" -m pip install -r \"{req_file}\""
        + ("\n    Or on Kali/Debian/Ubuntu: ./install.sh" if sys.platform.startswith("linux") else "")
    )
    return False


if not _ensure_gui_deps():
    sys.exit(1)

import uvicorn

from shinra_modules.__init__ import TOOL_NAME, VERSION
from shinra_modules.server import app, cleanup_temp_uploads


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_server(url: str, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


class _DesktopAPI:
    """JS bridge exposed on window.pywebview.api for native OS file picking."""

    def __init__(self):
        self.window = None

    def pick_local_file(self) -> dict[str, str] | None:
        if self.window is None:
            return None
        import webview

        dialog_type = getattr(getattr(webview, "FileDialog", None), "OPEN", getattr(webview, "OPEN_DIALOG", 10))
        file_types = (
            "Android APK Files (*.apk;*.xapk;*.apkm;*.apks;*.zip;*.dex;*.so;*.bin)",
            "All Files (*.*)",
        )
        chosen = self.window.create_file_dialog(
            dialog_type,
            directory=str(Path.home()),
            allow_multiple=False,
            file_types=file_types,
        )
        if not chosen:
            return None
        path = chosen[0] if isinstance(chosen, (list, tuple)) else str(chosen)
        return {"path": str(path)} if path and os.path.isfile(path) else None


def _attach_native_dnd(window) -> None:
    """Attach cross-platform OS file drag-and-drop listeners via pywebview DOM events."""
    try:
        from webview.dom import DOMEventHandler

        window.events.loaded.wait(15.0)
        doc = window.dom.document

        def on_drop(e):
            files = ((e or {}).get("dataTransfer") or {}).get("files") or []
            for item in files:
                if isinstance(item, dict):
                    fpath = item.get("pywebviewFullPath") or item.get("path")
                    if fpath and os.path.isfile(fpath):
                        window.evaluate_js(
                            f"if (window.handleNativeFileDrop) window.handleNativeFileDrop({json.dumps(fpath)});"
                        )
                        break

        doc.on("drop", DOMEventHandler(on_drop, prevent_default=True, stop_propagation=True))
    except Exception:
        pass


def launch_gui() -> int:
    try:
        import webview
    except ImportError:
        print(
            "[!] pywebview is required for the desktop GUI.\n"
            "    Install with: pip install -r requirements.txt"
        )
        return 1

    port = _find_free_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_config=None,
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    if not _wait_for_server(f"{base_url}/api/health", timeout=15.0):
        server.should_exit = True
        print("[!] Local backend failed to start in time.")
        return 1

    bridge = _DesktopAPI()
    try:
        window = webview.create_window(
            f"{TOOL_NAME} v{VERSION}",
            f"{base_url}/",
            width=1280,
            height=820,
            min_size=(1020, 680),
            background_color="#0A0608",
            js_api=bridge,
        )
        bridge.window = window
        webview.start(_attach_native_dnd, window)
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        cleanup_temp_uploads()
    return 0


if __name__ == "__main__":
    sys.exit(launch_gui())
