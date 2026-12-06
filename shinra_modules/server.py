"""FastAPI local backend (127.0.0.1 only) exposing REST + WebSocket streaming endpoints for SHINRA DroidX."""
from __future__ import annotations

import asyncio
import atexit
import json
import shutil
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import service
from .__init__ import TOOL_NAME, VERSION
from .config import BUNDLE_ROOT, compute_hashes, data_dir, load_config
from .device import AdbError
from .virustotal import VTError

WEB_DIR = BUNDLE_ROOT / "shinra_modules" / "web"
_TEMP_UPLOAD_ROOT = Path(tempfile.mkdtemp(prefix="shinra_gui_uploads_"))
_TEMP_FILES: dict[str, dict[str, Any]] = {}
_TEMP_LOCK = threading.Lock()


def cleanup_temp_uploads():
    shutil.rmtree(_TEMP_UPLOAD_ROOT, ignore_errors=True)


atexit.register(cleanup_temp_uploads)


class SettingsUpdate(BaseModel):
    adb_path: str | None = None
    device_serial: str | None = None
    mode: str | None = None
    output_dir: str | None = None
    workers: int | None = None
    upload_enabled: bool | None = None
    api_keys: list[str] | None = None
    add_api_key: str | None = None
    proxies: list[str] | None = None


def _safe_report_file(name: str) -> Path:
    cfg = load_config()
    rdir = (data_dir(cfg, "output_dir") / "reports").resolve()
    cand = (rdir / Path(name).name).resolve()
    if cand.parent != rdir or not cand.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")
    return cand


async def _run_streamed_ws(websocket: WebSocket, runner):
    """Accept WS payload, run blocking service function in a worker thread, stream JSON events."""
    await websocket.accept()
    try:
        raw = await websocket.receive_text()
        payload = json.loads(raw) if raw.strip() else {}
    except WebSocketDisconnect:
        return
    except Exception as e:
        await websocket.send_json({"type": "error", "message": f"Invalid request payload: {e}"})
        await websocket.close()
        return

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    def emit(ev: dict[str, Any]):
        loop.call_soon_threadsafe(queue.put_nowait, ev)

    def worker():
        try:
            res = runner(payload, emit)
            # Strip massive raw_report before sending over WebSocket
            if isinstance(res, dict) and "raw_report" in res:
                res = {k: v for k, v in res.items() if k != "raw_report"}
            if isinstance(res, dict) and "scan" in res:
                # Send lightweight summary + paths + apks/apps preview
                scan = res["scan"]
                all_apks = scan.get("apks", [])
                unknown_apks = [r for r in all_apks if r.get("verdict") == "unknown"]
                res = {
                    "stats": res.get("stats"),
                    "paths": res.get("paths"),
                    "device": scan.get("device"),
                    "root": scan.get("root"),
                    "apks": all_apks[:250],
                    "unknown_apks": unknown_apks[:250],
                    "unknown_count": len(unknown_apks),
                    "apps_count": len(scan.get("apps", [])),
                }
            loop.call_soon_threadsafe(queue.put_nowait, {"type": "result", "data": res})
        except (AdbError, VTError, FileNotFoundError, ValueError) as e:
            loop.call_soon_threadsafe(queue.put_nowait, {"type": "error", "message": str(e)})
        except Exception as e:
            loop.call_soon_threadsafe(queue.put_nowait, {"type": "error", "message": f"{type(e).__name__}: {e}"})
        finally:
            loop.call_soon_threadsafe(queue.put_nowait, None)

    t = threading.Thread(target=worker, daemon=True)
    t.start()

    try:
        while True:
            item = await queue.get()
            if item is None:
                break
            await websocket.send_json(item)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


def create_app() -> FastAPI:
    app = FastAPI(title=TOOL_NAME, version=VERSION, docs_url=None, redoc_url=None)

    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def index():
        idx = WEB_DIR / "index.html"
        if not idx.is_file():
            return HTMLResponse("<h1>SHINRA DroidX UI assets missing</h1>", status_code=500)
        return HTMLResponse(idx.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health():
        return {"status": "ok", "tool": TOOL_NAME, "version": VERSION}

    @app.get("/api/dashboard")
    def dashboard():
        return service.get_dashboard_summary()

    @app.get("/api/devices")
    def devices(adb: str | None = Query(default=None)):
        try:
            return service.list_connected_devices(adb_path=adb)
        except AdbError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/apps")
    def apps(
        only: str = Query(default="all"),
        serial: str | None = Query(default=None),
        adb: str | None = Query(default=None),
    ):
        try:
            return service.list_installed_apps(adb_path=adb, serial=serial, only=only)
        except AdbError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/api/history")
    def history():
        return {"items": service.get_history()}

    @app.get("/api/features")
    def features():
        return service.get_features()

    @app.get("/api/settings")
    def get_settings():
        return service.get_settings_public()

    @app.put("/api/settings")
    def put_settings(body: SettingsUpdate):
        payload = body.model_dump(exclude_unset=True)
        return service.update_settings(payload)

    @app.get("/api/reports")
    def reports():
        return {"items": service.list_reports()}

    @app.get("/api/unknown-apks")
    def unknown_apks():
        return service.get_unknown_apks()

    @app.get("/api/reports/view")
    def view_report(name: str = Query(...)):
        fp = _safe_report_file(name)
        if fp.suffix.lower() not in (".html", ".htm"):
            raise HTTPException(status_code=400, detail="Only HTML reports can be viewed inline")
        return FileResponse(str(fp), media_type="text/html")

    @app.get("/api/reports/json")
    def view_report_json(name: str = Query(...)):
        fp = _safe_report_file(name)
        if fp.suffix.lower() != ".json":
            raise HTTPException(status_code=400, detail="Not a JSON report")
        return JSONResponse(json.loads(fp.read_text(encoding="utf-8")))

    @app.post("/api/upload-temp")
    async def upload_temp(file: UploadFile = File(...)):
        token = uuid.uuid4().hex
        safe_name = Path(file.filename or "sample.apk").name
        dest = _TEMP_UPLOAD_ROOT / f"{token}_{safe_name}"
        with open(dest, "wb") as out_f:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk:
                    break
                out_f.write(chunk)
        sha256, md5 = compute_hashes(dest)
        size = dest.stat().st_size
        with _TEMP_LOCK:
            _TEMP_FILES[token] = {"path": str(dest), "filename": safe_name, "size": size, "sha256": sha256, "md5": md5}
        return {"token": token, "filename": safe_name, "size": size, "sha256": sha256, "md5": md5}

    @app.websocket("/ws/scan")
    async def ws_scan(websocket: WebSocket):
        def run(p, emit):
            return service.collect_and_scan(
                adb_path=p.get("adb") or None,
                serial=p.get("serial") or None,
                mode=p.get("mode") or None,
                only=p.get("only") or "all",
                packages=p.get("packages") or None,
                selected_packages=p.get("selected_packages"),
                workers=p.get("workers"),
                limit=p.get("limit"),
                skip=int(p.get("skip") or 0),
                no_extract=bool(p.get("no_extract", False)),
                categorize=not bool(p.get("flat", False)),
                run_vt=True,
                upload_authorised=bool(p.get("upload_authorised", False)),
                scan_mode=p.get("scan_mode") or "hash",
                no_cache=bool(p.get("no_cache", False)),
                emit=emit,
            )

        await _run_streamed_ws(websocket, run)

    @app.websocket("/ws/pull")
    async def ws_pull(websocket: WebSocket):
        def run(p, emit):
            return service.collect_and_scan(
                adb_path=p.get("adb") or None,
                serial=p.get("serial") or None,
                mode=p.get("mode") or None,
                only=p.get("only") or "all",
                packages=p.get("packages") or None,
                selected_packages=p.get("selected_packages"),
                workers=p.get("workers"),
                limit=p.get("limit"),
                skip=int(p.get("skip") or 0),
                no_extract=bool(p.get("no_extract", False)),
                categorize=not bool(p.get("flat", False)),
                run_vt=False,
                emit=emit,
            )

        await _run_streamed_ws(websocket, run)

    @app.websocket("/ws/scan-file")
    async def ws_scan_file(websocket: WebSocket):
        def run(p, emit):
            token = p.get("token")
            display_name = None
            if token:
                with _TEMP_LOCK:
                    entry = _TEMP_FILES.get(token)
                if not entry:
                    raise FileNotFoundError("Uploaded temporary file expired or not found")
                fp = entry["path"]
                display_name = entry["filename"]
            elif p.get("path"):
                fp = p["path"]
            else:
                raise ValueError("Provide a file upload token or local path")

            return service.scan_local_file(
                fp,
                upload_authorised=bool(p.get("upload_authorised", False)),
                scan_mode=p.get("scan_mode") or "hash",
                no_cache=bool(p.get("no_cache", False)),
                display_name=display_name,
                emit=emit,
            )

        await _run_streamed_ws(websocket, run)

    @app.websocket("/ws/analyze")
    async def ws_analyze(websocket: WebSocket):
        def run(p, emit):
            return service.analyze_last_scan(
                upload_authorised=bool(p.get("upload_authorised", False)),
                scan_mode=p.get("scan_mode") or "hash",
                adb_path=p.get("adb") or None,
                serial=p.get("serial") or None,
                no_cache=bool(p.get("no_cache", False)),
                emit=emit,
            )

        await _run_streamed_ws(websocket, run)

    @app.websocket("/ws/upload-unknown")
    async def ws_upload_unknown(websocket: WebSocket):
        def run(p, emit):
            return service.scan_unknown_apks(
                packages=p.get("packages") or None,
                sha256s=p.get("sha256s") or None,
                adb_path=p.get("adb") or None,
                serial=p.get("serial") or None,
                no_cache=bool(p.get("no_cache", True)),
                emit=emit,
            )

        await _run_streamed_ws(websocket, run)

    @app.websocket("/ws/report")
    async def ws_report(websocket: WebSocket):
        def run(_p, emit):
            return service.regenerate_last_report(emit=emit)

        await _run_streamed_ws(websocket, run)

    return app


app = create_app()
