#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
  $ SHINRA DroidX  v1.0.0
  DISCOVER · HASH · ANALYZE · NEUTRALIZE
  Unified Cross-Platform Android Forensics & Malware Analysis Suite
  Supported OS: Windows 10/11 · Kali Linux / Debian / Ubuntu · macOS
================================================================================

MERGED ARCHITECTURE — COMMON & UNIQUE FEATURES INCLUDED IN THIS TOOL
--------------------------------------------------------------------
[COMMON]
  * Android ADB Device Discovery, Package Enumeration, APK Extraction,
    SHA-256 Hashing, VirusTotal v3 Lookup/Upload/Polling, Terminal + JSON + HTML Reports.

[UNIQUE FEATURES INTEGRATED FROM ALL 3 VARIANTS]
  1. Hash Converter (Local & On-Device) [MR.R00t + Apkoryn]
  2. Multi-Key Auto-Rotation & Failover [apk-forensic]
  3. Hybrid Root / Non-Root ADB Acquisition [Apkoryn]
  4. Smart APK, Category & Process Intelligence [Apkoryn + apk-forensic]
  5. Local File / APK Scanner & Scan History [MR.R00t]
  6. Animated Terminal UI, Live Tree Stream & Auto-HTML Saver [All 3]
  7. Interactive Dark-Neon HTML & JSON Forensics Reports [apk-forensic + Apkoryn]
================================================================================
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path


def _ensure_dep(pip_name: str, import_name: str | None = None, required: bool = False):
    """Cross-platform dependency check safe for Windows, Kali Linux (PEP 668), and macOS."""
    import_name = import_name or pip_name
    try:
        __import__(import_name)
        return True
    except ImportError:
        pass
    print(f"[setup] Installing missing dependency: {pip_name} ...")
    cmds = [
        [sys.executable, "-m", "pip", "install", "-q", pip_name],
        [sys.executable, "-m", "pip", "install", "-q", "--break-system-packages", pip_name],
        [sys.executable, "-m", "pip", "install", "-q", "--user", pip_name],
    ]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if r.returncode == 0:
                __import__(import_name)
                return True
        except Exception:
            pass
    if required:
        print(
            f"[!] Could not auto-install '{pip_name}'. Install manually:\n"
            f"    pip install -r requirements.txt   (or on Kali/Debian: sudo apt install python3-{pip_name})"
        )
        sys.exit(1)
    return False


_ensure_dep("rich", required=False)
_ensure_dep("requests", required=True)

from shinra_modules import discovery, reporter, service  # noqa: E402
from shinra_modules.__init__ import TOOL_NAME, VERSION  # noqa: E402
from shinra_modules.config import (  # noqa: E402
    load_config,
    resolve_execution_vt_keys,
    resolve_vt_keys,
    resolve_vt_proxies,
    save_local_settings,
)
from shinra_modules.device import AdbError  # noqa: E402
from shinra_modules.ui import ShinraUI, Tee, init_windows_console  # noqa: E402
from shinra_modules.virustotal import VTError  # noqa: E402

try:
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich.table import Table
except ImportError:
    Panel = Prompt = Table = None

EPILOG = """examples:
  python3 shinra_droidx.py                                   launch interactive animated TUI menu
  python3 shinra_droidx.py gui                               launch native desktop GUI window
  python3 shinra_droidx.py devices                           list connected Android devices
  python3 shinra_droidx.py apps --only user                  numbered list & category breakdown
  python3 shinra_droidx.py scan                              auto-root, extract, Hash Convert & VT + HTML
  python3 shinra_droidx.py scan --no-extract                 Hash Convert on device (no APKs saved locally)
  python3 shinra_droidx.py scan --only user --pick           interactive package/range picker
  python3 shinra_droidx.py scan --scan-mode direct_upload    upload APKs directly to VT instead of hash-only
  python3 shinra_droidx.py scan-file suspicious.apk          scan local APK/file + auto HTML report
  python3 shinra_droidx.py pull                              pull & categorize APKs only (no VirusTotal)
  python3 shinra_droidx.py analyze                           scan last collected APKs on VirusTotal
  python3 shinra_droidx.py upload-unknown --yes              upload & rescan unknown APKs from last scan
  python3 shinra_droidx.py history                           view local file scan history
  python3 shinra_droidx.py features                          show merged Common & Unique features + key status
  python3 shinra_droidx.py scan --only user -o my_scan.html  save full interactive HTML report directly
"""


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", help="path to a JSON settings file")
    common.add_argument("--adb", help="path to adb executable (default: auto-detect)")
    common.add_argument("-s", "--serial", help="Android device serial")
    common.add_argument("--plain", action="store_true", help="plain-text output (no Rich/animations)")
    common.add_argument("--no-anim", action="store_true", help="disable startup/pulse animations")
    common.add_argument("--output-dir", help="report & APK output directory (default: ./shinra_output)")
    common.add_argument(
        "-o", "--output", dest="log_file",
        help="save report (auto-generates interactive .html; if .txt given, saves both .txt and .html)",
    )

    coll = argparse.ArgumentParser(add_help=False)
    g = coll.add_mutually_exclusive_group()
    g.add_argument("--root", action="store_true", help="require root (su) access")
    g.add_argument("--non-root", action="store_true", help="never use su; normal ADB shell permissions only")
    coll.add_argument("--package", action="append", metavar="PKG", help="only this package (repeatable)")
    coll.add_argument("--only", choices=("all", "user", "system"), default="all", help="filter user/system apps")
    coll.add_argument("--workers", type=int, help="parallel package workers")
    coll.add_argument("--limit", type=int, metavar="N", help="only first N matching apps")
    coll.add_argument("--skip", type=int, default=0, metavar="N", help="skip first N matching apps")
    coll.add_argument("--pick", action="store_true", help="interactively choose apps (e.g. first 5, 9, 12-14, all)")
    coll.add_argument("--flat", action="store_true", help="save APKs as apks/<pkg>/ instead of categorized buckets")

    vt = argparse.ArgumentParser(add_help=False)
    vt.add_argument(
        "--scan-mode",
        choices=("hash", "direct_upload"),
        default=None,
        help="hash: SHA-256/MD5 lookup; direct_upload: upload APK(s) directly to VirusTotal (prompts interactively if omitted)",
    )
    vt.add_argument("--upload", action="store_true", help="allow uploading unknown APKs to VirusTotal (asks confirmation)")
    vt.add_argument("--yes", action="store_true", help="confirm upload warning non-interactively")
    vt.add_argument("--no-cache", action="store_true", help="ignore cached VirusTotal results")
    vt.add_argument("--proxy", action="append", metavar="URL", help="proxy URL for IP rotation (repeatable)")

    p = argparse.ArgumentParser(
        prog="shinra_droidx.py",
        description=f"{TOOL_NAME} v{VERSION} — Unified Cross-Platform Android Malware & Forensics Suite",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    sub.add_parser("gui", help="launch local desktop GUI window")
    sub.add_parser("devices", parents=[common], help="list connected Android devices")
    ap = sub.add_parser("apps", parents=[common], help="list & classify installed Android apps")
    ap.add_argument("--only", choices=("all", "user", "system"), default="all")

    sc = sub.add_parser("scan", parents=[common, coll, vt], help="discover, Hash Convert, and scan via VirusTotal")
    sc.add_argument("--no-extract", action="store_true", help="hash APKs directly on device without saving locally")

    sub.add_parser("pull", parents=[common, coll], help="extract & categorize APKs only (no VirusTotal)")
    sub.add_parser("extract", parents=[common, coll], help="alias for pull")

    sf = sub.add_parser("scan-file", parents=[common, vt], help="Hash Convert & scan a local file or APK")
    sf.add_argument("path", help="path to local APK or file")

    sub.add_parser("analyze", parents=[common, vt], help="run VirusTotal scan on the last collected APKs")
    uu = sub.add_parser("upload-unknown", parents=[common, vt], help="upload & rescan unknown APKs from the last scan")
    uu.add_argument("--package", action="append", metavar="PKG", help="limit to unknown APK(s) of this package (repeatable)")
    uu.add_argument("--sha256", action="append", metavar="HASH", help="limit to specific unknown SHA-256 hash(es)")
    sub.add_parser("report", parents=[common], help="regenerate HTML/JSON reports from last scan")
    sub.add_parser("history", parents=[common], help="show local file scan history")
    sub.add_parser("features", parents=[common], help="show merged features & VirusTotal API key status")
    hp = sub.add_parser("help", parents=[common], help="show complete CLI command guide & flag details")
    hp.add_argument("topic", nargs="?", help="optional command name for deep-dive (e.g. scan, scan-file, upload-unknown)")
    return p


# ------------------------------------------------------------------------------ CLI Helpers & Event Adapter
def _resolve_custom_html(args) -> Path | None:
    log_file = getattr(args, "log_file", None)
    if not log_file:
        return None
    p = Path(log_file)
    return p if p.suffix.lower() in (".html", ".htm") else p.with_suffix(".html")


def parse_numbers(text: str, n: int):
    chosen = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if part.lower() == "all":
            return list(range(1, n + 1))
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m:
            raise ValueError(f"'{part}' is not a number or range")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if a < 1 or b > n or a > b:
            raise ValueError(f"'{part}' is outside 1-{n}")
        chosen.update(range(a, b + 1))
    if not chosen:
        raise ValueError("nothing selected")
    return sorted(chosen)


def parse_selection(text: str, packages: list[str]):
    n, chosen = len(packages), set()
    for tok in (t.strip() for t in text.split(",")):
        if not tok:
            continue
        m = re.fullmatch(r"first\s*(\d+)", tok, re.I)
        if m:
            k = int(m.group(1))
            if not 1 <= k <= n:
                raise ValueError(f"'{tok}': N must be 1-{n}")
            chosen.update(range(1, k + 1))
        elif re.fullmatch(r"[\d\s-]+", tok) or tok.lower() == "all":
            chosen.update(parse_numbers(tok, n))
        else:
            exact = [i for i, p in enumerate(packages, 1) if p == tok]
            part = exact or [i for i, p in enumerate(packages, 1) if tok.lower() in p.lower()]
            if not part:
                raise ValueError(f"'{tok}' matches no package")
            if len(part) > 1:
                raise ValueError(f"'{tok}' matches {len(part)} packages; be more specific or use its number")
            chosen.add(part[0])
    if not chosen:
        raise ValueError("nothing selected")
    return sorted(chosen)


def app_rows(sel):
    rows = []
    for i, a in enumerate(sel, 1):
        notes = [a.get("forensic_category", a["category"])]
        if a.get("updated_system"):
            notes.append("updated")
        if not a.get("enabled", True):
            notes.append("disabled")
        if a.get("hidden_from_launcher") is True:
            notes.append("no launcher")
        rows.append((i, a["package"], a.get("version_name", "unknown"), ", ".join(notes)))
    return rows


APP_COLS = ["#", "Package", "Version", "Notes"]
APP_TABLE = {"nowrap": ("#", "Package", "Version"), "maxw": {"Version": 14}}


def choose_apps_interactive(sel, ui) -> list[str]:
    sel = sorted(sel, key=lambda a: a["package"])
    if not sel:
        return []
    ui.table(f"Installed Apps ({len(sel)})", APP_COLS, app_rows(sel), **APP_TABLE)
    while True:
        try:
            text = input("Select (numbers/ranges, package names, 'first N', or 'all'): ")
        except EOFError:
            raise AdbError("--pick needs interactive terminal input.")
        try:
            nums = parse_selection(text, [a["package"] for a in sel])
            break
        except ValueError as e:
            ui.warn(f"{e}. Try again.")
    return [sel[i - 1]["package"] for i in nums]


def confirm_upload(args, cfg, ui) -> bool:
    v = cfg["virustotal"]
    if not (getattr(args, "upload", False) or v["upload_enabled"]):
        return False
    ui.warn(
        "UPLOAD WARNING: Unknown files/APKs will be SUBMITTED to VirusTotal and may be shared "
        "with security vendors. Upload only non-confidential samples you are authorised to share."
    )
    if getattr(args, "yes", False) or not v["upload_requires_confirmation"]:
        return True
    if not sys.stdin.isatty():
        ui.warn("Non-interactive session: upload skipped (pass --yes to authorise).")
        return False
    return input("Type 'yes' to authorise uploading unknown samples: ").strip().lower() == "yes"


def _ensure_keys_interactive(cfg: dict, ui: ShinraUI) -> list[str]:
    keys = resolve_execution_vt_keys(cfg)
    if keys:
        return keys
    if not sys.stdin.isatty():
        return []
    ui.warn("No VirusTotal API key configured yet.")
    entered = input("Paste your VirusTotal API key (or press Enter to cancel): ").strip()
    if not entered:
        return []
    if input("Save this key to config/local.json for future runs? [Y/n]: ").strip().lower() != "n":
        save_local_settings({"virustotal": {"api_keys": [entered]}})
        ui.ok("Saved key to local settings store.")
    return [entered]


class _CLIEmitter:
    """Translates service layer events into ShinraUI terminal output."""

    def __init__(self, ui: ShinraUI):
        self.ui = ui
        self._last_stage = None
        self._last_pct = -1

    def __call__(self, ev: dict):
        t = ev.get("type")
        if t == "log":
            lvl = ev.get("level", "info")
            msg = ev.get("message", "")
            if lvl == "ok":
                self.ui.ok(msg)
            elif lvl == "warn":
                self.ui.warn(msg)
            elif lvl == "error":
                self.ui.err(msg)
            else:
                self.ui.info(msg)
        elif t == "stage":
            msg = ev.get("message", "")
            if msg and msg != self._last_stage:
                self._last_stage = msg
                self.ui.info(msg)
        elif t == "progress":
            done, total = ev.get("done", 0), ev.get("total", 1)
            pct = ev.get("percent", 0)
            if done in (0, total) or pct // 10 != self._last_pct // 10:
                self._last_pct = pct
                note = f" ({ev['note']})" if ev.get("note") else ""
                self.ui.info(f"[{done}/{total}] {ev.get('stage', '')}{note}")
        elif t == "rate_limit":
            if ev.get("remaining") == ev.get("wait"):
                self.ui.warn(ev.get("message", "Rate limit cooldown..."))
        elif t == "tree_app_start":
            self.ui.tree_app_start(ev["serial"], ev["category"], ev["package"])
        elif t == "tree_apk":
            self.ui.tree_apk_result(
                ev["file"], ev["verdict"], ev["malicious"], ev["suspicious"],
                ev["total"], ev["is_last"], ev.get("cached", False), ev.get("err_code", "")
            )
        elif t == "tree_app_end":
            self.ui.tree_app_end(ev["verdict"])


# ------------------------------------------------------------------------------ CLI Commands (via service layer)
def cmd_devices(args, cfg, ui):
    res = service.list_connected_devices(cfg, adb_path=getattr(args, "adb", None))
    devs = res["devices"]
    if not devs:
        ui.warn("No Android devices found. Enable USB debugging and accept the RSA prompt.")
        return 1
    rows = [(d["serial"], d["state"], d["model"], d["android_version"], d["sdk"]) for d in devs]
    ui.table("Connected Android Devices", ["Serial", "State", "Model", "Android", "SDK"], rows)
    return 0


def cmd_apps(args, cfg, ui):
    only = getattr(args, "only", "all")
    emit = _CLIEmitter(ui)
    res = service.list_installed_apps(
        cfg, adb_path=getattr(args, "adb", None), serial=getattr(args, "serial", None), only=only, emit=emit
    )
    counts = res["counts"]
    ui.info("Category breakdown: " + ", ".join(f"{c}={counts[c]}" for c in discovery.CATEGORIES))
    ui.table(f"Installed Apps ({len(res['apps'])})", APP_COLS, app_rows(res["apps"]), **APP_TABLE)
    return 0


def _resolve_scan_mode(args, ui, target_label: str = "this scan") -> str:
    """Prompt user before sending to choose Hash format vs Direct APK upload when not already set."""
    explicit = getattr(args, "scan_mode", None)
    if explicit in ("hash", "direct_upload"):
        return explicit
    if getattr(args, "yes", False) or not sys.stdin.isatty():
        args.scan_mode = "hash"
        return "hash"
    ui.info(f"Before sending {target_label} to VirusTotal, choose submission format:")
    ans = input(
        "  [1] Hash format (SHA-256 / MD5 lookup) (default)\n"
        "  [2] Direct APK upload to VirusTotal\n"
        "Select [1/2] (1): "
    ).strip()
    chosen = "direct_upload" if ans == "2" else "hash"
    args.scan_mode = chosen
    return chosen


def cmd_collect(args, cfg, ui, vt: bool):
    emit = _CLIEmitter(ui)
    only = getattr(args, "only", "all")
    packages = getattr(args, "package", None)
    selected_packages = None
    if getattr(args, "pick", False):
        if getattr(args, "limit", None) or getattr(args, "skip", 0):
            raise AdbError("use either --pick or --limit/--skip, not both.")
        app_res = service.list_installed_apps(
            cfg, adb_path=getattr(args, "adb", None), serial=getattr(args, "serial", None), only=only, emit=emit
        )
        sel = [a for a in app_res["apps"] if not packages or a["package"] in packages]
        if not sel:
            raise AdbError("no application matches the given filters.")
        selected_packages = choose_apps_interactive(sel, ui)
        if not selected_packages:
            raise AdbError("no application selected.")

    mode = "root" if getattr(args, "root", False) else "nonroot" if getattr(args, "non_root", False) else cfg["mode"]
    keys_override = None
    if vt and getattr(args, "_interactive", False):
        keys_override = _ensure_keys_interactive(cfg, ui)

    scan_mode = _resolve_scan_mode(args, ui, "connected device APKs") if vt else "hash"
    upload_authorised = True if (vt and scan_mode == "direct_upload") else (confirm_upload(args, cfg, ui) if vt else False)
    res = service.collect_and_scan(
        cfg,
        adb_path=getattr(args, "adb", None),
        serial=getattr(args, "serial", None),
        mode=mode,
        only=only,
        packages=packages,
        selected_packages=selected_packages,
        workers=getattr(args, "workers", None),
        limit=getattr(args, "limit", None),
        skip=getattr(args, "skip", 0) or 0,
        no_extract=bool(getattr(args, "no_extract", False)),
        categorize=not bool(getattr(args, "flat", False)),
        run_vt=vt,
        upload_authorised=upload_authorised,
        scan_mode=scan_mode,
        no_cache=bool(getattr(args, "no_cache", False)),
        proxies=getattr(args, "proxy", None),
        keys_override=keys_override,
        output_dir=getattr(args, "output_dir", None),
        custom_html_path=_resolve_custom_html(args),
        emit=emit,
    )
    reporter.print_scan_summary(ui, res["scan"], res["paths"])
    if vt:
        _prompt_upload_unknown_if_any(res["scan"], args, cfg, ui, scan_mode=scan_mode)
    return 0


def _prompt_upload_unknown_if_any(scan: dict, args, cfg, ui, scan_mode: str = "hash"):
    unknowns = [r for r in scan.get("apks", []) if r.get("verdict") == "unknown" and r.get("sha256")]
    if not unknowns:
        return
    rows = [
        (i, r.get("package", "-"), r.get("file", "-"), (r.get("sha256") or "")[:16] + "...")
        for i, r in enumerate(unknowns[:25], 1)
    ]
    ui.table(f"Unknown APKs Detected ({len(unknowns)} — Not in VT Database)", ["#", "Package", "APK", "SHA-256"], rows)
    if scan_mode == "hash" and sys.stdin.isatty():
        if input(f"Upload & rescan {len(unknowns)} unknown APK(s) on VirusTotal now? [y/N]: ").strip().lower() == "y":
            up_ns = argparse.Namespace(**vars(args))
            up_ns.yes = True
            up_ns.package = None
            up_ns.sha256 = None
            cmd_upload_unknown(up_ns, cfg, ui)
            return
    ui.warn(f"{len(unknowns)} APK(s) returned 'unknown'. Run `python shinra_droidx.py upload-unknown` (or option [10] in menu) to upload & rescan them.")


def cmd_scan_file(args, cfg, ui):
    raw = str(args.path).strip().strip('"').strip("'")
    filepath = Path(os.path.expanduser(raw)).resolve()
    if not filepath.is_file():
        ui.err(f"File not found: {filepath}")
        return 1

    keys = _ensure_keys_interactive(cfg, ui)
    if not keys:
        ui.err("No VirusTotal API keys configured. Configure key(s) in Settings or set VT_API_KEY.")
        return 1

    emit = _CLIEmitter(ui)
    scan_mode = _resolve_scan_mode(args, ui, filepath.name)
    upload_auth = scan_mode == "direct_upload" or bool(
        getattr(args, "upload", False)
        and (getattr(args, "yes", False) or not cfg["virustotal"]["upload_requires_confirmation"])
    )
    res = service.scan_local_file(
        filepath,
        cfg,
        upload_authorised=upload_auth,
        scan_mode=scan_mode,
        no_cache=bool(getattr(args, "no_cache", False)),
        proxies=getattr(args, "proxy", None),
        keys_override=keys,
        output_dir=getattr(args, "output_dir", None),
        custom_html_path=_resolve_custom_html(args),
        emit=emit,
    )
    if res["status"] == "needs_upload_confirmation":
        ui.warn("Hash not found in VirusTotal database.")
        if sys.stdin.isatty() and not getattr(args, "upload", False):
            if input("Directly upload this file to VirusTotal now? [y/N]: ").strip().lower() != "y":
                ui.info("Upload cancelled.")
                return 0
        elif not confirm_upload(args, cfg, ui):
            ui.info("Upload not authorised. Re-run with --upload or --scan-mode direct_upload to submit this file.")
            return 0
        res = service.scan_local_file(
            filepath,
            cfg,
            upload_authorised=True,
            scan_mode=scan_mode,
            no_cache=bool(getattr(args, "no_cache", False)),
            proxies=getattr(args, "proxy", None),
            keys_override=keys,
            output_dir=getattr(args, "output_dir", None),
            custom_html_path=_resolve_custom_html(args),
            emit=emit,
        )

    ui.display_file_report(res["raw_report"], filepath, res["sha256"], res["md5"])
    ui.ok(f"HTML report saved: {res['html_path']}")
    return 0


def cmd_analyze(args, cfg, ui):
    emit = _CLIEmitter(ui)
    keys_override = _ensure_keys_interactive(cfg, ui) if getattr(args, "_interactive", False) else None
    scan_mode = _resolve_scan_mode(args, ui, "last collected APKs")
    upload_auth = True if scan_mode == "direct_upload" else confirm_upload(args, cfg, ui)
    res = service.analyze_last_scan(
        cfg,
        upload_authorised=upload_auth,
        scan_mode=scan_mode,
        adb_path=getattr(args, "adb", None),
        serial=getattr(args, "serial", None),
        no_cache=bool(getattr(args, "no_cache", False)),
        proxies=getattr(args, "proxy", None),
        keys_override=keys_override,
        output_dir=getattr(args, "output_dir", None),
        custom_html_path=_resolve_custom_html(args),
        emit=emit,
    )
    reporter.print_scan_summary(ui, res["scan"], res["paths"])
    _prompt_upload_unknown_if_any(res["scan"], args, cfg, ui, scan_mode=scan_mode)
    return 0


def cmd_upload_unknown(args, cfg, ui):
    emit = _CLIEmitter(ui)
    info = service.get_unknown_apks(cfg)
    if not info["scan_available"]:
        ui.warn("No previous device scan found. Run scan first.")
        return 1
    items = info["items"]
    pkg_filter = set(getattr(args, "package", None) or [])
    sha_filter = {s.lower() for s in (getattr(args, "sha256", None) or [])}
    if pkg_filter:
        items = [x for x in items if x.get("package") in pkg_filter]
    if sha_filter:
        items = [x for x in items if (x.get("sha256") or "").lower() in sha_filter]
    if not items:
        ui.ok("No 'unknown' APKs found to upload and rescan.")
        return 0

    rows = [
        (
            i,
            x.get("package", "-"),
            x.get("file", "-"),
            (x.get("sha256") or "")[:16] + "...",
            "Local APK" if x.get("local_available") else ("Phone (ADB)" if x.get("device_reextractable") else "Missing"),
        )
        for i, x in enumerate(items, 1)
    ]
    ui.table(f"Unknown APKs ({len(items)})", ["#", "Package", "APK", "SHA-256", "Source"], rows)

    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            ui.warn("Non-interactive session: pass --yes to confirm uploading unknown APKs.")
            return 1
        if input(f"Directly upload & rescan {len(items)} unknown APK(s) on VirusTotal? [y/N]: ").strip().lower() != "y":
            ui.info("Upload cancelled.")
            return 0

    keys_override = _ensure_keys_interactive(cfg, ui) if getattr(args, "_interactive", False) else None
    res = service.scan_unknown_apks(
        cfg,
        packages=list(pkg_filter) or None,
        sha256s=list(sha_filter) or None,
        adb_path=getattr(args, "adb", None),
        serial=getattr(args, "serial", None),
        no_cache=True,
        proxies=getattr(args, "proxy", None),
        keys_override=keys_override,
        output_dir=getattr(args, "output_dir", None),
        custom_html_path=_resolve_custom_html(args),
        emit=emit,
    )
    reporter.print_scan_summary(ui, res["scan"], res["paths"])
    _prompt_upload_unknown_if_any(res["scan"], args, cfg, ui, scan_mode=scan_mode)
    return 0


def cmd_report(args, cfg, ui):
    emit = _CLIEmitter(ui)
    res = service.regenerate_last_report(
        cfg,
        output_dir=getattr(args, "output_dir", None),
        custom_html_path=_resolve_custom_html(args),
        emit=emit,
    )
    reporter.print_scan_summary(ui, res["scan"], res["paths"])
    _prompt_upload_unknown_if_any(res["scan"], args, cfg, ui, scan_mode=scan_mode)
    return 0


def cmd_history(cfg, ui):
    ui.show_history(service.get_history(cfg))
    return 0


def cmd_features(cfg, ui):
    info = service.get_features(cfg)
    total = len(resolve_execution_vt_keys(cfg))
    ui.display_feature_catalog(total)
    return 0


CLI_COMMAND_GUIDE = [
    ("help [cmd]", "Optional <command>", "Show full CLI command reference or deep-dive a command (e.g. help scan)"),
    ("gui", "Desktop GUI deps", "Launch the dark-crimson Desktop GUI window"),
    ("devices", "USB phone + ADB", "List connected Android phones (serial, model, Android version, SDK)"),
    ("apps", "USB phone + ADB", "List & classify installed apps (--only all|user|system)"),
    ("scan", "USB phone + ADB + VT", "Discover, hash/extract APKs, scan via VT, write HTML + JSON reports"),
    ("pull", "USB phone + ADB", "Extract & categorize APKs locally without running VirusTotal"),
    ("scan-file <path>", "Local APK/file + VT", "Hash or directly upload a local APK/file + save HTML report"),
    ("analyze", "Previous scan + VT", "Re-run VirusTotal analysis against last collected APKs"),
    ("upload-unknown", "Previous scan + VT", "Directly upload & rescan APKs that returned 'unknown' verdict"),
    ("report", "Previous scan", "Regenerate interactive HTML + JSON reports from last scan"),
    ("history", "None", "Show local file scan history timeline"),
    ("features", "None", "Show merged features & VirusTotal API key status"),
]

MENU_GUIDE = [
    ("[1]", "Local APK/file", "Scan Local File/APK (choose Hash Lookup or Direct Upload -> Terminal + HTML)"),
    ("[2]", "USB phone + ADB", "Scan Connected Phone (scope, scan mode, app picker -> Summary + HTML + JSON)"),
    ("[3]", "USB phone + ADB", "No-Extract Device Scan (hashes APKs directly on phone without saving files)"),
    ("[4]", "USB phone + ADB", "List Connected Android Devices"),
    ("[5]", "USB phone + ADB", "Browse & Classify Installed Android Apps"),
    ("[6]", "USB phone + ADB", "Pull & Categorize APKs Only (no VirusTotal lookup)"),
    ("[7]", "Previous scan", "Analyze Last Collection on VirusTotal"),
    ("[8]", "None", "View Local File Scan History"),
    ("[9]", "None", "View Merged Features & VirusTotal Key Readiness"),
    ("[10]", "Previous scan", "Upload & Rescan Unknown APKs from Last Scan"),
    ("[11]", "None", "Show Complete CLI Command & Menu Guide (help)"),
    ("[0]", "None", "Exit SHINRA DroidX"),
]


def cmd_help(args, parser, ui) -> int:
    topic = (getattr(args, "topic", None) or "").strip()
    if topic:
        sub_actions = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        choices = sub_actions[0].choices if sub_actions else {}
        if topic in choices:
            help_text = choices[topic].format_help()
            if ui.rich and Panel and Text:
                ui.c.print(Panel(Text(help_text, style="white"), title=f"[bold bright_red]HELP // {topic}[/]", border_style="red"))
            else:
                print(help_text)
            return 0
        ui.warn(f"Unknown command '{topic}'. Showing full command guide instead.")

    ui.table("Interactive Menu Options (run `python shinra_droidx.py`)", ["Option", "Requires", "Action & Output"], MENU_GUIDE)
    ui.table("Direct CLI Commands (`python shinra_droidx.py <command>`)", ["Command", "Requires", "What It Does"], CLI_COMMAND_GUIDE)
    ui.info("Deep-dive any command flags: python shinra_droidx.py help <command>   OR   python shinra_droidx.py <command> --help")
    return 0


# ------------------------------------------------------------------------------ Interactive TUI Menu
def interactive_menu(cfg: dict, ui: ShinraUI) -> int:
    ui.intro_animation()
    while True:
        cfg = load_config()
        ui.clear()
        ui.banner(pulse=True)
        keys = resolve_execution_vt_keys(cfg)
        ui.info(f"VirusTotal Multi-Key Engine: {len(keys)} key(s) armed")

        if ui.rich and Table and Panel and Prompt:
            menu = Table.grid(padding=(0, 2))
            menu.add_row("[bold bright_red][1][/]", "Scan Local File / APK (Hash Converter or Direct Upload + VT + HTML)")
            menu.add_row("[bold bright_red][2][/]", "Scan Connected Android Device (ADB + Hash Converter + VT + HTML)")
            menu.add_row("[bold red][3][/]", "Scan Android Device — No-Extract Mode (On-Device Hash Only)")
            menu.add_row("[bold yellow][4][/]", "List Connected Android Devices")
            menu.add_row("[bold yellow][5][/]", "Browse & Classify Installed Android Apps")
            menu.add_row("[bold white][6][/]", "Pull & Categorize APKs Only (No VirusTotal)")
            menu.add_row("[bold white][7][/]", "Analyze Last Collection on VirusTotal")
            menu.add_row("[bold bright_red][10][/]", "Upload & Rescan Unknown APKs from Last Scan")
            menu.add_row("[bold dim][8][/]", "View Local Scan History")
            menu.add_row("[bold dim][9][/]", "View Merged Features & API Status")
            menu.add_row("[bold bright_red][11][/]", "CLI Help & Complete Command Guide")
            menu.add_row("[bold red][0][/]", "Exit")
            ui.c.print(Panel(menu, title=f"[bold bright_red]{TOOL_NAME} // CRIMSON MAIN MENU[/]", border_style="red"))
            choice = Prompt.ask("[bold bright_red]Select an option[/]", choices=[str(i) for i in range(12)], default="1")
        else:
            print(
                "\n[1] Scan Local File/APK  [2] Scan Device  [3] No-Extract Scan  [4] Devices\n"
                "[5] Apps  [6] Pull APKs  [7] Analyze Last  [8] History  [9] Features  [10] Upload Unknown  [11] Help  [0] Exit"
            )
            choice = input("Select [1]: ").strip() or "1"

        ns = argparse.Namespace(
            config=None, adb=None, serial=None, plain=ui.plain, no_anim=not ui.animate,
            output_dir=None, log_file=None, root=False, non_root=False, package=None,
            only="all", workers=None, limit=None, skip=0, pick=False, flat=False,
            upload=False, yes=False, no_cache=False, no_extract=False, path=None,
            scan_mode=None, sha256=None, proxy=None, _interactive=True,
        )
        print()
        try:
            if choice == "0":
                ui.ok(f"Exiting {TOOL_NAME}. Stay sharp.")
                return 0
            elif choice == "1":
                ns.path = input("Enter local file / APK path: ").strip()
                custom_out = input("Optional HTML filename to save as (Enter for auto): ").strip()
                if custom_out:
                    ns.log_file = custom_out if custom_out.lower().endswith((".html", ".htm")) else custom_out + ".html"
                cmd_scan_file(ns, cfg, ui)
            elif choice in ("2", "3", "6"):
                ns.no_extract = choice == "3"
                ns.only = input("Scope [all/user/system] (default: user): ").strip() or "user"
                ns.pick = input("Use interactive app picker? [Y/n]: ").strip().lower() != "n"
                custom_out = input("Optional HTML filename to save as (Enter for auto): ").strip()
                if custom_out:
                    ns.log_file = custom_out if custom_out.lower().endswith((".html", ".htm")) else custom_out + ".html"
                cmd_collect(ns, cfg, ui, vt=(choice != "6"))
            elif choice == "4":
                cmd_devices(ns, cfg, ui)
            elif choice == "5":
                ns.only = input("Scope [all/user/system] (default: all): ").strip() or "all"
                cmd_apps(ns, cfg, ui)
            elif choice == "7":
                cmd_analyze(ns, cfg, ui)
            elif choice == "8":
                cmd_history(cfg, ui)
            elif choice == "9":
                cmd_features(cfg, ui)
            elif choice == "10":
                cmd_upload_unknown(ns, cfg, ui)
            elif choice in ("11", "help", "h", "?"):
                cmd_help(argparse.Namespace(topic=None), build_parser(), ui)
        except (AdbError, VTError) as e:
            ui.err(str(e))
        except Exception as e:
            ui.err(f"{type(e).__name__}: {e}")

        print()
        try:
            input("Press Enter to return to main menu...")
        except EOFError:
            return 0


def main(argv=None) -> int:
    init_windows_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "gui":
        from shinra_gui import launch_gui
        return launch_gui()

    cfg = load_config(getattr(args, "config", None))

    tee = None
    log_file = getattr(args, "log_file", None)
    html_only_target = bool(log_file and Path(log_file).suffix.lower() in (".html", ".htm"))
    if log_file:
        tee = Tee(None if html_only_target else log_file)
        tee.header("python3 shinra_droidx.py " + " ".join(sys.argv[1:]))
        sys.stdout = tee

    ui = ShinraUI(plain=bool(getattr(args, "plain", False)), animate=not bool(getattr(args, "no_anim", False)))
    rc = 0
    try:
        if not args.cmd:
            return interactive_menu(cfg, ui)

        ui.banner(pulse=not getattr(args, "no_anim", False))
        if args.cmd == "devices":
            rc = cmd_devices(args, cfg, ui)
        elif args.cmd == "apps":
            rc = cmd_apps(args, cfg, ui)
        elif args.cmd in ("pull", "extract"):
            rc = cmd_collect(args, cfg, ui, vt=False)
        elif args.cmd == "scan":
            rc = cmd_collect(args, cfg, ui, vt=True)
        elif args.cmd == "scan-file":
            rc = cmd_scan_file(args, cfg, ui)
        elif args.cmd == "analyze":
            rc = cmd_analyze(args, cfg, ui)
        elif args.cmd == "upload-unknown":
            rc = cmd_upload_unknown(args, cfg, ui)
        elif args.cmd == "report":
            rc = cmd_report(args, cfg, ui)
        elif args.cmd == "history":
            rc = cmd_history(cfg, ui)
        elif args.cmd == "features":
            rc = cmd_features(cfg, ui)
        elif args.cmd == "help":
            rc = cmd_help(args, parser, ui)
        return rc
    except (AdbError, VTError) as e:
        ui.err(str(e))
        return 2
    except KeyboardInterrupt:
        ui.warn("Interrupted. Re-run to resume cheaply from cache.")
        return 130
    finally:
        if tee:
            sys.stdout = tee.orig
            captured = tee.getvalue()
            tee.close()
            if not html_only_target and log_file:
                print(f"[+] Plain-text log saved: {Path(log_file).resolve()}")
            if args.cmd in ("devices", "apps", "history", "features") and log_file:
                html_out = _resolve_custom_html(args)
                if html_out:
                    reporter.write_terminal_html_snapshot(f"Command: {args.cmd}", captured, html_out)
                    print(f"[+] HTML report auto-converted: {html_out.resolve()}")


if __name__ == "__main__":
    sys.exit(main())
