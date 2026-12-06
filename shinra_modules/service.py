"""UI-agnostic forensic & VirusTotal service layer for SHINRA DroidX (shared by CLI and FastAPI)."""
from __future__ import annotations

import contextlib
import re
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import analyzer, discovery, extractor, reporter
from .__init__ import FEATURE_CATALOG, TOOL_NAME, VERSION
from .config import (
    compute_hashes,
    data_dir,
    has_builtin_keys,
    load_config,
    local_settings_path,
    mask_key,
    now_iso,
    read_json,
    resolve_execution_vt_keys,
    resolve_vt_keys,
    resolve_vt_proxies,
    save_local_settings,
    write_json,
)
from .device import Adb, AdbError, find_adb, list_devices, pick_device
from .virustotal import VTClient

Emitter = Callable[[dict[str, Any]], None]
_RICH_TAG_RE = re.compile(r"\[/?[a-zA-Z0-9_ ]+\]")


def _noop_emit(_event: dict[str, Any]) -> None:
    return None


def _strip_rich(text: str) -> str:
    return _RICH_TAG_RE.sub("", str(text)).strip()


class _CallbackBar:
    def __init__(self, emit: Emitter, stage: str, total: int):
        self.emit = emit
        self.stage = stage
        self.total = max(1, int(total or 1))
        self.done = 0
        self.start_ts = time.time()

    def advance(self, n: int = 1, note: str | None = None):
        self.done += n
        elapsed = round(max(0.0, time.time() - self.start_ts), 1)
        self.emit(
            {
                "type": "progress",
                "stage": self.stage,
                "done": self.done,
                "total": self.total,
                "percent": min(100, round(100 * self.done / self.total)),
                "elapsed_seconds": elapsed,
                "note": str(note or ""),
            }
        )


class _CallbackStatus:
    def __init__(self, emit: Emitter, stage: str):
        self.emit = emit
        self.stage = stage

    def update(self, msg: str):
        self.emit({"type": "stage", "stage": self.stage, "message": _strip_rich(msg)})


class CallbackUI:
    """Adapter implementing the UI methods expected by analyzer.run_vt() via structured events."""

    def __init__(self, emit: Emitter):
        self.emit = emit

    def info(self, msg: str):
        self.emit({"type": "log", "level": "info", "message": str(msg)})

    def ok(self, msg: str):
        self.emit({"type": "log", "level": "ok", "message": str(msg)})

    def warn(self, msg: str):
        self.emit({"type": "log", "level": "warn", "message": str(msg)})

    def err(self, msg: str):
        self.emit({"type": "log", "level": "error", "message": str(msg)})

    @contextlib.contextmanager
    def spinner(self, msg: str):
        self.emit({"type": "stage", "stage": "spinner", "message": str(msg)})
        yield _CallbackStatus(self.emit, "spinner")

    @contextlib.contextmanager
    def progress(self, desc: str, total: int):
        self.emit(
            {
                "type": "progress",
                "stage": desc,
                "done": 0,
                "total": max(1, int(total or 1)),
                "percent": 0,
                "note": "",
            }
        )
        yield _CallbackBar(self.emit, desc, total)

    def rate_limit_countdown(self, wait_seconds: float, done: int, total: int, start_ts: float, hits: int):
        wait = max(1, int(round(wait_seconds)))
        elapsed = max(0.1, time.time() - start_ts)
        rate = done / elapsed if done > 0 else 0
        eta = (total - done) / rate if rate > 0 else 0
        eta_str = f"{eta:.0f}s" if eta < 60 else f"{eta // 60:.0f}m {eta % 60:.0f}s"
        for rem in range(wait, 0, -1):
            self.emit(
                {
                    "type": "rate_limit",
                    "remaining": rem,
                    "wait": wait,
                    "done": done,
                    "total": total,
                    "elapsed_seconds": round(elapsed),
                    "eta_seconds": round(eta),
                    "hits": hits,
                    "message": f"Rest / Cooldown: resuming in {rem}s (ETA {eta_str} · {done}/{total} · hits: {hits})",
                }
            )
            time.sleep(1)

    def tree_app_start(self, serial: int, category: str, pkg: str):
        self.emit({"type": "tree_app_start", "serial": serial, "category": category, "package": pkg})

    def tree_apk_result(
        self,
        filename: str,
        verdict: str,
        mal: int,
        sus: int,
        total: int,
        is_last: bool,
        cached: bool = False,
        err_code: str = "",
    ):
        self.emit(
            {
                "type": "tree_apk",
                "file": filename,
                "verdict": verdict,
                "malicious": mal,
                "suspicious": sus,
                "total": total,
                "is_last": is_last,
                "cached": cached,
                "err_code": err_code,
            }
        )

    def tree_app_end(self, overall_verdict: str):
        self.emit({"type": "tree_app_end", "verdict": overall_verdict})


def last_scan_path(cfg: dict) -> Path:
    return data_dir(cfg, "cache_dir") / "last_scan.json"


def _connect(cfg: dict, adb_path: str | None = None, serial: str | None = None) -> Adb:
    path = find_adb(adb_path or cfg["adb_path"])
    dev = pick_device(list_devices(path), serial or cfg["device_serial"])
    return Adb(path, dev.serial)


def _make_stage(adb: Adb | None, cfg: dict):
    @contextlib.contextmanager
    def stage(rec):
        lp = rec.get("local_path")
        if lp and Path(lp).is_file():
            yield lp
            return
        if adb is None or rec.get("status") != "device_only":
            raise FileNotFoundError("APK is not available locally (re-run scan with device connected)")
        with tempfile.TemporaryDirectory(prefix="shinra_") as td:
            yield str(extractor.stage_to_temp(adb, rec, td, cfg))

    return stage


def _connect_for_stage(
    records: list[dict],
    scan: dict,
    cfg: dict,
    adb_path: str | None = None,
    serial: str | None = None,
    emit: Emitter | None = None,
) -> Adb | None:
    """Connect to ADB only if at least one target APK must be re-extracted from the device."""
    needs_device = any(
        not (r.get("local_path") and Path(r["local_path"]).is_file())
        and r.get("status") == "device_only"
        and r.get("device_path")
        for r in records
    )
    if not needs_device:
        return None
    target_serial = serial or (scan.get("device") or {}).get("serial")
    try:
        adb = _connect(cfg, adb_path, target_serial)
        if emit:
            emit({"type": "log", "level": "info", "message": f"Connected ADB ({adb.serial}) to stage device-only APKs."})
        return adb
    except AdbError as e:
        if emit:
            emit({"type": "log", "level": "warn", "message": f"ADB unavailable to stage device-only APKs: {e}"})
        return None


def _run_vt_phase(
    scan: dict,
    cfg: dict,
    emit: Emitter,
    *,
    adb: Adb | None = None,
    upload_authorised: bool = False,
    scan_mode: str = "hash",
    no_cache: bool = False,
    proxies: list[str] | None = None,
    keys_override: list[str] | None = None,
):
    if scan_mode not in ("hash", "direct_upload"):
        raise ValueError(f"invalid scan_mode: {scan_mode!r}")
    direct_upload = scan_mode == "direct_upload"
    effective_upload = bool(upload_authorised or direct_upload)

    cache = data_dir(cfg, "cache_dir")
    scan["vt"] = {"enabled": False, "results": {}, "notes": [], "scan_mode": scan_mode}
    keys = keys_override if keys_override is not None else resolve_execution_vt_keys(cfg)
    if not keys:
        note = (
            "VirusTotal skipped: no API keys configured (add key(s) in Settings or set VT_API_KEY). "
            "Hashes were collected via Hash Converter; APKs remain Unscanned."
        )
        scan["vt"]["notes"].append(note)
        emit({"type": "log", "level": "warn", "message": note})
        analyzer.apply_verdicts(scan["apks"], {})
        return

    resolved_proxies = resolve_vt_proxies(cfg, cli_proxies=proxies)
    client = VTClient(cfg, cache, keys, proxies=resolved_proxies)
    client.use_cache = not (no_cache or direct_upload)
    v = cfg["virustotal"]
    cb_ui = CallbackUI(emit)
    results, notes = analyzer.run_vt(
        client,
        scan["apks"],
        cb_ui,
        upload=effective_upload,
        stage=_make_stage(adb, cfg) if effective_upload else None,
        poll_interval=v["poll_interval_seconds"],
        poll_max_minutes=v["poll_max_minutes"],
        direct_upload=direct_upload,
    )
    scan["vt"].update(
        enabled=True,
        results=results,
        notes=notes,
        upload_authorised=effective_upload,
        scan_mode=scan_mode,
        keys_used=len(keys),
    )
    analyzer.apply_verdicts(scan["apks"], results)


def _finalize_scan(
    scan: dict,
    cfg: dict,
    emit: Emitter,
    *,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
) -> dict[str, Any]:
    scan["finished"] = now_iso()
    out = Path(output_dir) if output_dir else data_dir(cfg, "output_dir")
    rdir = out / "reports"
    rdir.mkdir(parents=True, exist_ok=True)
    custom_p = Path(custom_html_path) if custom_html_path else None
    paths = reporter.write_reports(scan, rdir, cfg, custom_html_path=custom_p)
    write_json(last_scan_path(cfg), scan)
    for k, p in paths.items():
        emit({"type": "log", "level": "ok", "message": f"{k.upper()} report: {p}"})
    return {"scan": scan, "stats": scan["stats"], "paths": paths}


# ------------------------------------------------------------------------------ Public Service API
def list_connected_devices(cfg: dict | None = None, adb_path: str | None = None) -> dict[str, Any]:
    cfg = cfg or load_config()
    path = find_adb(adb_path or cfg["adb_path"])
    devs = list_devices(path)
    items = []
    for d in devs:
        info = Adb(path, d.serial).device_info() if d.state == "device" else {}
        items.append(
            {
                "serial": d.serial,
                "state": d.state,
                "model": d.extras.get("model") or info.get("model", ""),
                "manufacturer": info.get("manufacturer", ""),
                "android_version": info.get("android_version", ""),
                "sdk": info.get("sdk", ""),
                "extras": d.extras,
            }
        )
    return {"adb_path": path, "devices": items}


def list_installed_apps(
    cfg: dict | None = None,
    *,
    adb_path: str | None = None,
    serial: str | None = None,
    only: str = "all",
    emit: Emitter | None = None,
) -> dict[str, Any]:
    emit = emit or _noop_emit
    cfg = cfg or load_config()
    adb = _connect(cfg, adb_path, serial)
    emit({"type": "stage", "stage": "discover", "message": "Discovering & classifying installed applications..."})
    dev_info = adb.device_info()
    apps, users, warns = discovery.discover(adb, only=only)
    sel = sorted((a for a in apps if only == "all" or a["category"] == only), key=lambda a: a["package"])
    counts = {c: 0 for c in discovery.CATEGORIES}
    for a in sel:
        counts[a.get("forensic_category", "default")] += 1
    for w in warns:
        emit({"type": "log", "level": "warn", "message": w})
    return {
        "adb_path": adb.path,
        "device": dev_info,
        "users": users,
        "apps": sel,
        "all_apps_count": len(apps),
        "counts": counts,
        "warnings": warns,
    }


def collect_and_scan(
    cfg: dict | None = None,
    *,
    adb_path: str | None = None,
    serial: str | None = None,
    mode: str | None = None,
    only: str = "all",
    packages: list[str] | None = None,
    selected_packages: list[str] | None = None,
    workers: int | None = None,
    limit: int | None = None,
    skip: int = 0,
    no_extract: bool = False,
    categorize: bool = True,
    run_vt: bool = True,
    upload_authorised: bool = False,
    scan_mode: str = "hash",
    no_cache: bool = False,
    proxies: list[str] | None = None,
    keys_override: list[str] | None = None,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
    emit: Emitter | None = None,
) -> dict[str, Any]:
    emit = emit or _noop_emit
    cfg = load_config() if cfg is None else dict(cfg)
    if workers:
        cfg["download"] = dict(cfg["download"], workers=max(1, int(workers)))
    if (limit is not None and limit < 1) or skip < 0:
        raise AdbError("--limit must be >= 1 and --skip >= 0.")

    adb = _connect(cfg, adb_path, serial)
    emit({"type": "log", "level": "info", "message": f"adb: {adb.path} | device: {adb.serial}"})
    info = adb.device_info()

    req = mode or cfg["mode"]
    if req not in ("auto", "root", "nonroot"):
        raise AdbError(f"invalid mode: {req!r}")
    if req == "nonroot":
        root = {"available": False, "method": None, "detail": "skipped (non-root mode)"}
    else:
        emit({"type": "stage", "stage": "root", "message": "Detecting root access (adbd / su -c / su 0)..."})
        root = adb.detect_root()
    if req == "root" and not root["available"]:
        raise AdbError(f"root mode requested but root unavailable: {root['detail']}")
    emit(
        {
            "type": "log",
            "level": "info",
            "message": (
                f"Root: available via {root['method']}"
                if root["available"]
                else "Root not available — using normal ADB shell permissions."
            ),
        }
    )

    started = now_iso()
    emit({"type": "stage", "stage": "discover", "message": "Discovering installed applications & metadata..."})
    apps, users, warns = discovery.discover(adb, only, packages)
    for w in warns:
        emit({"type": "log", "level": "warn", "message": w})
    if not apps:
        raise AdbError("no packages could be listed. " + " ".join(warns))

    sel = [
        a
        for a in apps
        if (only == "all" or a["category"] == only) and (not packages or a["package"] in packages)
    ]
    if selected_packages is not None:
        wanted = set(selected_packages)
        sel = [a for a in sel if a["package"] in wanted]
    else:
        sel = sorted(sel, key=lambda a: a["package"])[skip:]
        if limit:
            sel = sel[:limit]

    if not sel:
        raise AdbError("no application matches the given filters/selection.")
    emit({"type": "log", "level": "info", "message": f"{len(apps)} discovered, {len(sel)} selected for Hash Converter & collection."})

    path_bar = _CallbackBar(emit, "Resolving APK paths", len(sel))
    paths = discovery.collect_paths(adb, sel, progress=lambda n: path_bar.advance(n))

    sel_set = {a["package"] for a in sel}
    records, items = [], []
    for a in apps:
        is_sel = a["package"] in sel_set
        a["apk_paths"] = paths.get(a["package"], {}).get("paths", []) if is_sel else []
        a["selected"] = is_sel
    for a in sel:
        p = paths[a["package"]]
        if p["paths"]:
            items.append((a["package"], p["paths"], a.get("forensic_category", "default")))
        else:
            records.append(
                {
                    "package": a["package"],
                    "file": "-",
                    "device_path": None,
                    "component": "none",
                    "forensic_category": a.get("forensic_category", "default"),
                    "size": None,
                    "sha256": None,
                    "md5": None,
                    "status": "failed",
                    "method": None,
                    "local_path": None,
                    "verified": None,
                    "attempts": 0,
                    "error": "pm path reported no APK" + (f": {p['error']}" if p["error"] else ""),
                }
            )

    total = sum(len(x[1]) for x in items)
    out = Path(output_dir) if output_dir else data_dir(cfg, "output_dir")
    out_apks = out / "apks"
    verb = "On-Device Hash Converter (no-extract)" if no_extract else "Extracting & Hash Converting APKs"
    ext_bar = _CallbackBar(emit, verb, total)
    records += extractor.run_extraction(
        adb,
        items,
        out_apks,
        req,
        root["available"],
        cfg,
        no_extract=no_extract,
        categorize=categorize,
        progress=lambda rec: ext_bar.advance(note=rec["package"]),
    )
    records.sort(key=lambda r: (r["package"], r["file"]))
    use_root = root["available"] and req != "nonroot"
    emit({"type": "stage", "stage": "processes", "message": "Correlating running device processes..."})
    procs, pnote = discovery.list_processes(adb, [a["package"] for a in apps], root=use_root)
    if not no_extract:
        analyzer.label_apps(apps, records)

    scan = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "started": started,
        "finished": None,
        "device": info,
        "root": root,
        "mode": req,
        "no_extract": no_extract,
        "users": users,
        "warnings": warns,
        "apps": apps,
        "processes": {"items": procs, "note": pnote},
        "apks": records,
        "vt": {"enabled": False, "results": {}, "notes": []},
    }
    write_json(last_scan_path(cfg), scan)

    if run_vt:
        _run_vt_phase(
            scan,
            cfg,
            emit,
            adb=adb,
            upload_authorised=upload_authorised,
            scan_mode=scan_mode,
            no_cache=no_cache,
            proxies=proxies,
            keys_override=keys_override,
        )
    else:
        analyzer.apply_verdicts(scan["apks"], {})

    result = _finalize_scan(scan, cfg, emit, output_dir=out, custom_html_path=custom_html_path)
    emit({"type": "complete", "stats": result["stats"], "paths": result["paths"]})
    return result


def scan_local_file(
    filepath: str | Path,
    cfg: dict | None = None,
    *,
    upload_authorised: bool = False,
    scan_mode: str = "hash",
    no_cache: bool = False,
    proxies: list[str] | None = None,
    keys_override: list[str] | None = None,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
    display_name: str | None = None,
    emit: Emitter | None = None,
) -> dict[str, Any]:
    emit = emit or _noop_emit
    cfg = cfg or load_config()
    if scan_mode not in ("hash", "direct_upload"):
        raise ValueError(f"invalid scan_mode: {scan_mode!r}")
    direct_upload = scan_mode == "direct_upload"
    fp = Path(filepath).resolve()
    if not fp.is_file():
        raise FileNotFoundError(f"File not found: {fp}")

    keys = keys_override if keys_override is not None else resolve_execution_vt_keys(cfg)
    if not keys:
        raise ValueError("No VirusTotal API keys configured. Add key(s) in Settings or set VT_API_KEY.")

    emit({"type": "stage", "stage": "hash", "message": "Running Hash Converter (SHA-256 + MD5)..."})
    sha256, md5 = compute_hashes(fp)
    emit({"type": "log", "level": "info", "message": f"SHA-256: {sha256}"})
    emit({"type": "log", "level": "info", "message": f"MD5    : {md5}"})

    cache = data_dir(cfg, "cache_dir")
    resolved_proxies = resolve_vt_proxies(cfg, cli_proxies=proxies)
    client = VTClient(cfg, cache, keys, proxies=resolved_proxies)
    client.use_cache = not (no_cache or direct_upload)

    report = None
    if not direct_upload:
        emit({"type": "stage", "stage": "lookup", "message": "Querying VirusTotal across configured key pool..."})
        report = client.lookup_raw(sha256)

    if report is None:
        if not upload_authorised and not direct_upload:
            emit(
                {
                    "type": "upload_confirmation_required",
                    "file": display_name or fp.name,
                    "size": fp.stat().st_size,
                    "sha256": sha256,
                    "md5": md5,
                    "message": "Hash not found on VirusTotal. Explicit confirmation required to upload file.",
                }
            )
            return {
                "status": "needs_upload_confirmation",
                "file": display_name or fp.name,
                "size": fp.stat().st_size,
                "sha256": sha256,
                "md5": md5,
            }

        emit({"type": "stage", "stage": "upload", "message": "Uploading file to VirusTotal..."})
        aid = client.upload(fp)
        emit({"type": "stage", "stage": "polling", "message": "Waiting for VirusTotal engines..."})

        def cb(status: str):
            emit({"type": "stage", "stage": "polling", "message": f"VirusTotal analysis status: {status}"})

        analysis_data = client.wait_for_analysis(
            aid,
            progress_cb=cb,
            timeout=cfg["virustotal"]["poll_max_minutes"] * 60,
            interval=cfg["virustotal"]["poll_interval_seconds"],
        )
        emit({"type": "stage", "stage": "fetch", "message": "Fetching final VirusTotal report..."})
        report = client.lookup_raw(sha256)
        if report is None and analysis_data:
            aa = analysis_data.get("attributes") or {}
            report = {
                "data": {
                    "attributes": {
                        "last_analysis_stats": aa.get("stats") or {},
                        "last_analysis_results": aa.get("results") or {},
                        "last_analysis_date": aa.get("date"),
                        "type_description": "Uploaded Sample",
                    }
                }
            }

    attrs = (report or {}).get("data", {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    total = sum(stats.values()) or 1
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    clean = int(stats.get("harmless", 0)) + int(stats.get("undetected", 0))
    risk = "CRITICAL" if malicious >= 5 else "MALICIOUS" if malicious > 0 else "SUSPICIOUS" if suspicious > 0 else "CLEAN"

    raw_results = attrs.get("last_analysis_results") or {}
    flagged = [
        {"engine": eng, "category": info.get("category"), "signature": info.get("result") or "-"}
        for eng, info in raw_results.items()
        if info.get("category") in ("malicious", "suspicious")
    ]
    flagged.sort(key=lambda x: (x["category"] != "malicious", x["engine"].lower()))
    threat_label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
    last_seen = attrs.get("last_analysis_date")
    last_str = datetime.fromtimestamp(last_seen).strftime("%Y-%m-%d %H:%M:%S") if last_seen else "Just now"

    fname = display_name or fp.name
    analyzer.save_history_entry(cache, fname, sha256, md5, risk, malicious, total)

    out = Path(output_dir) if output_dir else data_dir(cfg, "output_dir")
    custom_p = Path(custom_html_path) if custom_html_path else None
    html_path = reporter.write_file_html_report(report, fp, sha256, md5, out / "reports", custom_html_path=custom_p)
    emit({"type": "log", "level": "ok", "message": f"HTML report saved: {html_path}"})

    result = {
        "status": "completed",
        "scan_mode": scan_mode,
        "file": fname,
        "source_path": str(fp),
        "size": fp.stat().st_size,
        "type_description": attrs.get("type_description", "Unknown"),
        "sha256": sha256,
        "md5": md5,
        "risk": risk,
        "malicious": malicious,
        "suspicious": suspicious,
        "clean": clean,
        "total_engines": total,
        "threat_label": threat_label,
        "last_scanned": last_str,
        "flagged_engines": flagged,
        "vt_url": f"https://www.virustotal.com/gui/file/{sha256}",
        "html_path": str(html_path),
        "raw_report": report,
    }
    emit({"type": "complete", "result": {k: v for k, v in result.items() if k != "raw_report"}})
    return result


def analyze_last_scan(
    cfg: dict | None = None,
    *,
    upload_authorised: bool = False,
    scan_mode: str = "hash",
    adb_path: str | None = None,
    serial: str | None = None,
    no_cache: bool = False,
    proxies: list[str] | None = None,
    keys_override: list[str] | None = None,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
    emit: Emitter | None = None,
) -> dict[str, Any]:
    emit = emit or _noop_emit
    cfg = cfg or load_config()
    scan = read_json(last_scan_path(cfg))
    if not scan:
        raise AdbError("no previous scan found. Run scan or pull first.")
    emit({"type": "log", "level": "info", "message": f"Analyzing {len(scan['apks'])} APK record(s) from {scan.get('started')}."})
    adb = _connect_for_stage(scan["apks"], scan, cfg, adb_path, serial, emit) if (upload_authorised or scan_mode == "direct_upload") else None
    _run_vt_phase(
        scan,
        cfg,
        emit,
        adb=adb,
        upload_authorised=upload_authorised,
        scan_mode=scan_mode,
        no_cache=no_cache,
        proxies=proxies,
        keys_override=keys_override,
    )
    result = _finalize_scan(scan, cfg, emit, output_dir=output_dir, custom_html_path=custom_html_path)
    emit({"type": "complete", "stats": result["stats"], "paths": result["paths"]})
    return result


def get_unknown_apks(cfg: dict | None = None) -> dict[str, Any]:
    """Return APK records from the last scan whose VirusTotal verdict is 'unknown'."""
    cfg = cfg or load_config()
    scan = read_json(last_scan_path(cfg))
    if not isinstance(scan, dict):
        return {"scan_available": False, "device": None, "finished": None, "unknown_count": 0, "items": []}
    items = []
    for r in scan.get("apks", []):
        if r.get("verdict") != "unknown":
            continue
        lp = r.get("local_path")
        items.append(
            {
                "package": r.get("package"),
                "file": r.get("file"),
                "component": r.get("component"),
                "forensic_category": r.get("forensic_category"),
                "sha256": r.get("sha256"),
                "md5": r.get("md5"),
                "size": r.get("size"),
                "status": r.get("status"),
                "local_path": lp,
                "device_path": r.get("device_path"),
                "local_available": bool(lp and Path(lp).is_file()),
                "device_reextractable": r.get("status") == "device_only" and bool(r.get("device_path")),
            }
        )
    return {
        "scan_available": True,
        "device": scan.get("device"),
        "finished": scan.get("finished") or scan.get("started"),
        "unknown_count": len(items),
        "items": items,
    }


def scan_unknown_apks(
    cfg: dict | None = None,
    *,
    packages: list[str] | None = None,
    sha256s: list[str] | None = None,
    adb_path: str | None = None,
    serial: str | None = None,
    no_cache: bool = True,
    proxies: list[str] | None = None,
    keys_override: list[str] | None = None,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
    emit: Emitter | None = None,
) -> dict[str, Any]:
    """Directly upload & rescan APK files that returned 'unknown' in the last device scan."""
    emit = emit or _noop_emit
    cfg = cfg or load_config()
    scan = read_json(last_scan_path(cfg))
    if not isinstance(scan, dict):
        raise AdbError("no previous scan found. Run scan first.")

    pkg_filter = set(packages) if packages else None
    sha_filter = {s.lower() for s in sha256s} if sha256s else None
    targets = [
        r
        for r in scan.get("apks", [])
        if r.get("verdict") == "unknown"
        and r.get("sha256")
        and (pkg_filter is None or r.get("package") in pkg_filter)
        and (sha_filter is None or r["sha256"].lower() in sha_filter)
    ]
    if not targets:
        raise ValueError("No unknown APKs match the selection in the last scan.")

    keys = keys_override if keys_override is not None else resolve_execution_vt_keys(cfg)
    if not keys:
        raise ValueError("No VirusTotal API keys configured. Add key(s) in Settings or set VT_API_KEY.")

    emit({"type": "stage", "stage": "upload_unknown", "message": f"Uploading & rescanning {len(targets)} unknown APK(s) on VirusTotal..."})
    adb = _connect_for_stage(targets, scan, cfg, adb_path, serial, emit)
    cache = data_dir(cfg, "cache_dir")
    resolved_proxies = resolve_vt_proxies(cfg, cli_proxies=proxies)
    client = VTClient(cfg, cache, keys, proxies=resolved_proxies)
    client.use_cache = not no_cache
    v = cfg["virustotal"]

    new_results, new_notes = analyzer.run_vt(
        client,
        targets,
        CallbackUI(emit),
        upload=True,
        stage=_make_stage(adb, cfg),
        poll_interval=v["poll_interval_seconds"],
        poll_max_minutes=v["poll_max_minutes"],
        direct_upload=True,
    )
    vt_block = scan.setdefault("vt", {"enabled": True, "results": {}, "notes": []})
    existing_results = vt_block.setdefault("results", {})
    existing_results.update(new_results)
    vt_block["enabled"] = True
    vt_block["upload_authorised"] = True
    vt_block.setdefault("notes", []).extend(new_notes)
    analyzer.apply_verdicts(scan["apks"], existing_results)

    result = _finalize_scan(scan, cfg, emit, output_dir=output_dir, custom_html_path=custom_html_path)
    emit({"type": "complete", "stats": result["stats"], "paths": result["paths"]})
    return result


def regenerate_last_report(
    cfg: dict | None = None,
    *,
    output_dir: str | Path | None = None,
    custom_html_path: str | Path | None = None,
    emit: Emitter | None = None,
) -> dict[str, Any]:
    emit = emit or _noop_emit
    cfg = cfg or load_config()
    scan = read_json(last_scan_path(cfg))
    if not scan:
        raise AdbError("no previous scan found. Run scan first.")
    analyzer.apply_verdicts(scan["apks"], scan.get("vt", {}).get("results", {}))
    result = _finalize_scan(scan, cfg, emit, output_dir=output_dir, custom_html_path=custom_html_path)
    emit({"type": "complete", "stats": result["stats"], "paths": result["paths"]})
    return result


def get_history(cfg: dict | None = None) -> list[dict]:
    cfg = cfg or load_config()
    return analyzer.load_history(data_dir(cfg, "cache_dir"))


def get_features(cfg: dict | None = None) -> dict[str, Any]:
    cfg = cfg or load_config()
    keys = resolve_vt_keys(cfg)
    proxies = resolve_vt_proxies(cfg)
    return {
        "features": FEATURE_CATALOG,
        "keys_count": len(keys),
        "builtin_pool": has_builtin_keys(),
        "proxies_count": len(proxies),
    }


def list_reports(cfg: dict | None = None, output_dir: str | Path | None = None) -> list[dict[str, Any]]:
    cfg = cfg or load_config()
    out = Path(output_dir) if output_dir else data_dir(cfg, "output_dir")
    rdir = out / "reports"
    if not rdir.is_dir():
        return []
    items = []
    for p in sorted(rdir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_file() and p.suffix.lower() in (".html", ".htm", ".json"):
            st = p.stat()
            items.append(
                {
                    "name": p.name,
                    "path": str(p.resolve()),
                    "kind": p.suffix.lstrip(".").lower(),
                    "size": st.st_size,
                    "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                }
            )
    return items


def get_settings_public(cfg: dict | None = None) -> dict[str, Any]:
    cfg = cfg or load_config()
    keys = resolve_vt_keys(cfg)
    proxies = resolve_vt_proxies(cfg)
    return {
        "settings_file": str(local_settings_path()),
        "adb_path": cfg.get("adb_path", "auto"),
        "device_serial": cfg.get("device_serial"),
        "mode": cfg.get("mode", "auto"),
        "output_dir": str(data_dir(cfg, "output_dir")),
        "workers": cfg.get("download", {}).get("workers", 3),
        "upload_enabled": bool(cfg.get("virustotal", {}).get("upload_enabled", False)),
        "keys_count": len(keys),
        "keys_masked": [mask_key(k) for k in keys],
        "builtin_pool": has_builtin_keys(),
        "proxies": proxies,
    }


def update_settings(payload: dict[str, Any]) -> dict[str, Any]:
    """Update local settings store without exposing or logging raw keys."""
    updates: dict[str, Any] = {}
    if "adb_path" in payload and payload["adb_path"] is not None:
        updates["adb_path"] = str(payload["adb_path"]).strip() or "auto"
    if "device_serial" in payload:
        val = (payload["device_serial"] or "").strip()
        updates["device_serial"] = val or None
    if "mode" in payload and payload["mode"] in ("auto", "root", "nonroot"):
        updates["mode"] = payload["mode"]
    if "output_dir" in payload and payload["output_dir"]:
        updates["output_dir"] = str(payload["output_dir"]).strip()
    if "workers" in payload and payload["workers"] is not None:
        updates.setdefault("download", {})["workers"] = max(1, min(16, int(payload["workers"])))
    if "upload_enabled" in payload:
        updates.setdefault("virustotal", {})["upload_enabled"] = bool(payload["upload_enabled"])
    if "proxies" in payload and payload["proxies"] is not None:
        proxies = [str(p).strip() for p in payload["proxies"] if str(p).strip()]
        updates.setdefault("virustotal", {})["proxies"] = proxies
    if "api_keys" in payload and payload["api_keys"] is not None:
        keys = []
        for raw in payload["api_keys"]:
            k = str(raw).strip()
            if k and k not in keys:
                keys.append(k)
        updates.setdefault("virustotal", {})["api_keys"] = keys
        updates["virustotal"]["api_key"] = None
    elif "add_api_key" in payload and payload["add_api_key"]:
        new_k = str(payload["add_api_key"]).strip()
        cur_cfg = load_config()
        existing = resolve_vt_keys(cur_cfg)
        if new_k and new_k not in existing:
            existing.append(new_k)
        updates.setdefault("virustotal", {})["api_keys"] = existing

    cfg = save_local_settings(updates)
    return get_settings_public(cfg)


def get_dashboard_summary(cfg: dict | None = None) -> dict[str, Any]:
    cfg = cfg or load_config()
    keys = resolve_vt_keys(cfg)
    proxies = resolve_vt_proxies(cfg)
    try:
        dev_res = list_connected_devices(cfg)
        devices = dev_res["devices"]
        adb_ok = True
        adb_err = None
    except AdbError as e:
        devices = []
        adb_ok = False
        adb_err = str(e)

    last_scan = read_json(last_scan_path(cfg))
    last_summary = None
    if isinstance(last_scan, dict):
        stats = last_scan.get("stats") or reporter.build_stats(last_scan)
        unknown_count = sum(1 for r in last_scan.get("apks", []) if r.get("verdict") == "unknown")
        last_summary = {
            "started": last_scan.get("started"),
            "finished": last_scan.get("finished"),
            "device": last_scan.get("device"),
            "stats": stats,
            "unknown_count": unknown_count,
        }

    history = get_history(cfg)
    reports = list_reports(cfg)
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "keys_count": len(keys),
        "keys_masked": [mask_key(k) for k in keys],
        "builtin_pool": has_builtin_keys(),
        "proxies_count": len(proxies),
        "adb_available": adb_ok,
        "adb_error": adb_err,
        "devices": devices,
        "last_scan": last_summary,
        "history_count": len(history),
        "reports_count": len(reports),
    }
