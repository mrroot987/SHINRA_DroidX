#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Native desktop GUI launcher for SHINRA DroidX (FastAPI on 127.0.0.1 + pywebview)."""
from __future__ import annotations

import socket
import sys
import threading
import time
import urllib.request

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

    try:
        webview.create_window(
            f"{TOOL_NAME} v{VERSION}",
            f"{base_url}/",
            width=1280,
            height=820,
            min_size=(1020, 680),
            background_color="#060b16",
        )
        webview.start()
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        cleanup_temp_uploads()
    return 0


if __name__ == "__main__":
    sys.exit(launch_gui())
