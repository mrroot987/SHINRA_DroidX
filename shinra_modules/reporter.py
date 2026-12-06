"""Terminal summary dashboard, JSON report, and full-detail interactive dark-neon HTML reports for SHINRA DroidX."""
from __future__ import annotations

import html
import re
import time
from datetime import datetime
from pathlib import Path

from .__init__ import AUTHORS_MEMBERS, AUTHORS_TEAM, TAGLINE, TOOL_NAME, VERSION
from .analyzer import SEVERITY, VERDICTS, apply_app_verdicts
from .config import fmt_size, now_iso, write_json
from .discovery import CATEGORIES
from .ui import VERDICT_ICON, VERDICT_STYLE

try:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:
    box = Panel = Table = Text = None


VERDICT_MEANING = {
    "malicious": "Flagged by security vendors as malware/trojan/spyware. Inspect engine signatures and isolate immediately.",
    "suspicious": "Flagged with heuristic/PUA warnings. Review AV signatures and app origin before trusting.",
    "undetected": "Hash checked on VirusTotal and 0 vendors flagged it at scan time (not a guarantee of safety).",
    "unknown": "Hash has never been seen by VirusTotal (common for custom, side-loaded, or brand-new split APKs).",
    "failed": "Acquisition or VirusTotal query failed; this file could not be verified.",
    "unscanned": "File was not scanned (e.g. restricted permissions or VirusTotal API key not configured).",
}

BUCKET_EXPLAIN = {
    "installed": "User-installed 3rd-party app (Play Store or sideloaded APK under /data/app)",
    "system": "Pre-installed OEM/Android OS package (under /system, /product, /vendor, /apex)",
    "uninstalled": "Disabled / removed for user profile, APK still present on partition",
    "default": "Other or updated package location",
}


def mode_label(scan: dict) -> str:
    m = {"auto": "auto (root used only when needed)", "root": "root", "nonroot": "non-root"}.get(
        scan.get("mode"), str(scan.get("mode"))
    )
    return m + (", no-extract (on-device hash)" if scan.get("no_extract") else "")


def build_stats(scan: dict) -> dict:
    apps, apks = scan["apps"], scan["apks"]
    n = lambda f: sum(1 for a in apps if f(a))
    st = {
        k: sum(1 for r in apks if r.get("status") == k)
        for k in ("downloaded", "skipped_unchanged", "device_only", "restricted", "failed")
    }
    st.update(
        {
            "apps_total": len(apps),
            "apps_user": n(lambda a: a.get("category") == "user"),
            "apps_system": n(lambda a: a.get("category") == "system"),
            "apps_preinstalled": n(lambda a: a.get("preinstalled")),
            "apps_updated_system": n(lambda a: a.get("updated_system")),
            "apps_disabled": n(lambda a: not a.get("enabled", True)),
            "apps_hidden": n(lambda a: a.get("hidden_from_launcher") is True),
            "apps_flagged": n(lambda a: a.get("verdict") in ("malicious", "suspicious")),
            "processes": len(scan.get("processes", {}).get("items", [])),
            "apks_total": len(apks),
            "unique_sha256": len({r["sha256"] for r in apks if r.get("sha256")}),
            "verdicts": {v: sum(1 for r in apks if r.get("verdict") == v) for v in VERDICTS},
            "forensic_buckets": {
                c: sum(1 for a in apps if a.get("forensic_category") == c) for c in CATEGORIES
            },
        }
    )
    return st


def print_scan_summary(ui, scan: dict, paths: dict | None = None):
    """Render unified terminal forensic dashboard with verdict bars and threat callouts."""
    s = build_stats(scan)
    d, root = scan["device"], scan["root"]

    device_pairs = [
        ("Manufacturer", d.get("manufacturer") or "Unknown"),
        ("Model", d.get("model") or "Unknown"),
        ("Android", f"{d.get('android_version', '?')} (SDK {d.get('sdk', '?')})"),
        ("Serial", d.get("serial") or "Unknown"),
        ("Root", f"AVAILABLE via {root.get('method')}" if root.get("available") else "Not available"),
        ("Mode", mode_label(scan)),
    ]
    collection_pairs = [
        ("Installed apps", s["apps_total"]),
        ("User / System", f"{s['apps_user']} / {s['apps_system']}"),
        ("APK components", s["apks_total"]),
        ("Downloaded", s["downloaded"] + s["skipped_unchanged"]),
        ("On-device hashed", s["device_only"]),
        ("Restricted / Failed", f"{s['restricted']} / {s['failed']}"),
    ]

    if ui.rich:
        def sec(title, pairs):
            out = Text()
            out.append(title.upper() + "\n", style="bold bright_red")
            out.append("─" * max(20, len(title) + 4) + "\n", style="dim")
            for key, value in pairs:
                out.append("[+] ", style="bold red")
                out.append(f"{key}: ", style="bold white")
                out.append(f"{value}\n", style="white")
            return out

        grid = Table.grid(expand=True, padding=(0, 3))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_row(sec("Device Info", device_pairs), sec("APK Collection", collection_pairs))
        ui.c.print(Panel(grid, title=f"[bold bright_red]{TOOL_NAME} // SCAN SUMMARY[/]", box=box.ROUNDED, border_style="red"))

        bars = Table(box=None, show_header=False, pad_edge=False)
        bars.add_column(style="bold")
        bars.add_column(justify="right")
        bars.add_column(justify="right", style="dim")
        bars.add_column()
        total_apks = max(1, s["apks_total"])
        for v in VERDICTS:
            cnt = s["verdicts"][v]
            pct = round(100 * cnt / total_apks)
            st = VERDICT_STYLE[v]
            icon = VERDICT_ICON[v]
            fill = round(26 * cnt / total_apks)
            bar_str = "█" * fill + "░" * (26 - fill)
            bars.add_row(f"[{st}]{icon} {v.upper():<11}[/]", f"[{st}]{cnt:>4}[/]", f"{pct:>3}%", f"[{st}]{bar_str}[/]")
        mal_n, sus_n = s["verdicts"]["malicious"], s["verdicts"]["suspicious"]
        if mal_n > 0:
            verdict_title = f"[bold bright_red]VirusTotal Verdicts — CRITICAL ({mal_n} Malicious)[/]"
        elif sus_n > 0:
            verdict_title = f"[bold yellow]VirusTotal Verdicts — WARNING ({sus_n} Suspicious)[/]"
        else:
            verdict_title = "[bold green]VirusTotal Verdicts — CLEAR (0 Flagged)[/]"
        ui.c.print(Panel(bars, title=verdict_title, box=box.ROUNDED, border_style="red"))
    else:
        ui.kv("Device Info", device_pairs)
        ui.kv("APK Collection", collection_pairs)
        print("\nVirusTotal Verdicts:")
        total_apks = max(1, s["apks_total"])
        for v in VERDICTS:
            cnt = s["verdicts"][v]
            pct = round(100 * cnt / total_apks)
            print(f"  {VERDICT_ICON[v]} {v.upper():<11} {cnt:>4} ({pct:>3}%)")

    flagged = [r for r in scan["apks"] if r.get("verdict") in ("malicious", "suspicious")]
    if flagged:
        vt_res = scan["vt"]["results"]
        rows = []
        for r in flagged[:25]:
            vt = vt_res.get(r["sha256"], {})
            rows.append(
                (
                    r["package"],
                    r["file"],
                    r["verdict"].upper(),
                    f"{vt.get('malicious', 0)}M/{vt.get('suspicious', 0)}S",
                    ", ".join(list(vt.get("engines", {}))[:4]),
                )
            )
        ui.table(
            "⚠ THREAT DETECTED — Flagged APKs",
            ["Package", "File", "Verdict", "Detections", "Engines"],
            rows,
            {("Verdict", "MALICIOUS"): "bold red", ("Verdict", "SUSPICIOUS"): "bold yellow"},
        )

    bad = [r for r in scan["apks"] if r["status"] in ("restricted", "failed")]
    if bad:
        ui.warn(f"{len(bad)} APK file(s) could not be read — marked UNSCANNED, not clean.")
    ui.warn("'Undetected' means no engine flagged the file at scan time; it does not prove an APK is safe.")
    for note in scan["vt"].get("notes", []) + scan.get("warnings", []):
        ui.warn(note)
    if paths:
        if ui.rich:
            rp = Table(box=None, show_header=False, pad_edge=False)
            rp.add_column(style="bold bright_red", width=12)
            rp.add_column(style="white")
            for k, p in paths.items():
                rp.add_row(k.upper(), str(p))
            ui.c.print(Panel(rp, title="Generated Reports", box=box.ROUNDED, border_style="green"))
        else:
            for k, p in paths.items():
                ui.ok(f"{k.upper()} report: {p}")


def report_paths(report_dir: Path, scan: dict):
    serial = re.sub(r"[^\w.-]", "_", str(scan["device"].get("serial") or "device"))
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base = Path(report_dir) / f"shinra_droidx_{serial}_{stamp}"
    return base.with_suffix(".json"), base.with_suffix(".html")


def write_reports(scan: dict, report_dir: Path, cfg: dict, custom_html_path: Path | None = None) -> dict:
    apply_app_verdicts(scan["apps"], scan["apks"])
    scan["stats"] = build_stats(scan)
    scan["generated"] = now_iso()
    jp, hp = report_paths(report_dir, scan)
    html_content = render_html(scan)
    out = {}
    if cfg["report"].get("json", True):
        write_json(jp, scan)
        out["json"] = str(jp)
    if cfg["report"].get("html", True):
        Path(hp).write_text(html_content, encoding="utf-8")
        out["html"] = str(hp)
    if custom_html_path is not None:
        custom_html_path.parent.mkdir(parents=True, exist_ok=True)
        custom_html_path.write_text(html_content, encoding="utf-8")
        out["saved_html"] = str(custom_html_path.resolve())
    return out


HTML_CSS = """
:root{--bg:#090608;--bg2:#120b0f;--bg3:#1b1116;--bd:#331c23;--tx:#f4eaed;--dm:#9e818a;--ac:#ff2e4c;--ac2:#ff8596;
--mal:#ff2e4c;--sus:#ffb347;--und:#22c55e;--unk:#a78bfa;--fail:#f87171;--uns:#9e818a}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--tx);font-family:'JetBrains Mono','Fira Code',Consolas,system-ui,monospace;font-size:13px;padding:28px 22px;min-height:100vh;
background-image:radial-gradient(ellipse at top left,rgba(255,46,76,.11),transparent 55%),
radial-gradient(ellipse at bottom right,rgba(220,38,38,.08),transparent 55%),
radial-gradient(ellipse at center,rgba(255,133,150,.04),transparent 70%)}
.c{max-width:1480px;margin:auto}
header{border-left:4px solid var(--ac);padding:20px 24px;margin-bottom:22px;position:relative;overflow:hidden;
background:linear-gradient(90deg,rgba(255,46,76,.13),rgba(255,133,150,.04) 45%,transparent 85%);border-radius:0 10px 10px 0}
header::after{content:'';position:absolute;top:0;left:-100%;width:100%;height:100%;
background:linear-gradient(90deg,transparent,rgba(255,46,76,.12),transparent);animation:sweep 6s ease-in-out infinite}
@keyframes sweep{0%,100%{left:-100%}50%{left:100%}}
h1{font-size:22px;letter-spacing:1.2px;font-weight:800}
h1 .p{color:var(--ac);text-shadow:0 0 12px rgba(255,46,76,.55)}
h1 .d{color:var(--ac2);font-weight:500;font-size:14px}
.meta{margin-top:8px;color:var(--dm);font-size:12px;display:flex;flex-wrap:wrap;gap:12px}
.meta .k{color:var(--tx)}
.exec{background:var(--bg2);border:1px solid var(--bd);border-left:4px solid var(--ac2);border-radius:10px;padding:16px 20px;margin-bottom:20px;line-height:1.6}
.exec.alert{border-left-color:var(--mal);background:linear-gradient(90deg,rgba(255,46,76,.11),var(--bg2) 40%)}
.exec.warn{border-left-color:var(--sus);background:linear-gradient(90deg,rgba(255,179,71,.09),var(--bg2) 40%)}
.exec h3{font-size:14px;color:var(--ac);letter-spacing:1px;text-transform:uppercase;margin-bottom:6px}
.exec.alert h3{color:var(--mal)} .exec.warn h3{color:var(--sus)}
h2{margin:26px 0 12px;font-size:14px;letter-spacing:1.5px;text-transform:uppercase;color:var(--ac2);border-left:3px solid var(--ac);padding-left:10px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:15px 17px;position:relative;overflow:hidden;transition:.2s}
.card:hover{border-color:var(--ac);transform:translateY(-2px);box-shadow:0 4px 20px rgba(255,46,76,.12)}
.card::before{content:'';position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--ac2)}
.card.malicious::before{background:var(--mal)}.card.suspicious::before{background:var(--sus)}
.card.undetected::before{background:var(--und)}.card.unknown::before{background:var(--unk)}
.card.failed::before{background:var(--fail)}.card.unscanned::before{background:var(--uns)}
.card .n{font-size:25px;font-weight:800;line-height:1.1;color:var(--tx)}
.card.malicious .n{color:var(--mal)}.card.suspicious .n{color:var(--sus)}.card.undetected .n{color:var(--und)}
.card.unknown .n{color:var(--unk)}.card.failed .n{color:var(--fail)}.card.unscanned .n{color:var(--uns)}
.card .l{font-size:10px;color:var(--dm);letter-spacing:1.3px;margin-top:6px;text-transform:uppercase;font-weight:600}
.kv{display:grid;grid-template-columns:200px 1fr;gap:6px 14px;background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:14px 18px}
.kv div:nth-child(odd){color:var(--dm)}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:14px;padding:12px;background:var(--bg2);border:1px solid var(--bd);border-radius:8px}
.filters input{background:var(--bg3);color:var(--tx);border:1px solid var(--bd);padding:7px 12px;border-radius:6px;font-family:inherit;font-size:12px;min-width:250px;margin-left:auto}
.filters button{background:transparent;color:var(--tx);border:1px solid var(--bd);padding:6px 13px;border-radius:5px;
font-family:inherit;font-size:11px;letter-spacing:.8px;cursor:pointer;transition:.15s;font-weight:600}
.filters button:hover{border-color:var(--ac);color:var(--ac)}
.filters button.active{background:var(--ac);color:#001a10;border-color:var(--ac)}
.tw{overflow-x:auto;background:var(--bg2);border:1px solid var(--bd);border-radius:10px}
table{width:100%;border-collapse:collapse}
th{text-align:left;padding:11px 13px;font-size:10.5px;letter-spacing:1.4px;color:var(--dm);background:var(--bg3);border-bottom:1px solid var(--bd);text-transform:uppercase}
td{padding:10px 13px;font-size:12px;border-bottom:1px solid var(--bd);vertical-align:top}
tbody tr.main{cursor:pointer;transition:.1s}
tbody tr.main:hover{background:var(--bg3)}
tbody tr.row-malicious{background:rgba(255,46,99,.05);border-left:2px solid var(--mal)}
tbody tr.row-suspicious{background:rgba(255,179,71,.04);border-left:2px solid var(--sus)}
.b{display:inline-block;padding:2px 9px;border-radius:5px;font-size:11px;font-weight:700;border:1px solid currentColor;text-transform:uppercase}
.malicious{color:var(--mal)}.suspicious{color:var(--sus)}.undetected{color:var(--und)}.unknown{color:var(--unk)}.failed{color:var(--fail)}.unscanned{color:var(--uns)}
.detail-row{display:none}.detail-row td{background:#09101d;padding:12px 18px;border-bottom:1px solid var(--bd)}
.detail-grid{display:grid;grid-template-columns:160px 1fr;gap:4px 12px;font-size:11.5px;margin-bottom:8px}
.detail-grid div:nth-child(odd){color:var(--dm)}
.eng{display:inline-block;padding:2px 8px;margin:2px;font-size:10.5px;border-radius:4px;background:rgba(255,46,99,.12);border:1px solid rgba(255,46,99,.4);color:#ff8ea3}
.barwrap{background:var(--bg3);border-radius:6px;height:12px;overflow:hidden;border:1px solid var(--bd);margin:4px 0 8px}
.barfill{height:100%}
.note{background:var(--bg2);border:1px solid var(--bd);border-left:4px solid var(--sus);border-radius:6px;padding:10px 14px;margin:12px 0;color:var(--tx)}
code{font:11.5px ui-monospace,Consolas,monospace;color:var(--ac2);word-break:break-all}
pre.term{background:var(--bg2);border:1px solid var(--bd);border-radius:10px;padding:16px;overflow-x:auto;color:var(--tx);line-height:1.5;white-space:pre-wrap}
a{color:var(--ac);text-decoration:none}a:hover{text-decoration:underline}
footer{margin-top:34px;text-align:center;color:var(--dm);font-size:11px;letter-spacing:1px}
"""


def render_html(scan: dict) -> str:
    E = lambda x: html.escape("" if x is None else str(x))
    s, d, root = scan["stats"], scan["device"], scan["root"]
    vt = scan["vt"]["results"]

    running_pkgs = {p["package"]: p["pid"] for p in scan.get("processes", {}).get("items", []) if p.get("package")}
    app_lookup = {a["package"]: a for a in scan.get("apps", [])}

    mal_cnt = s["verdicts"]["malicious"]
    sus_cnt = s["verdicts"]["suspicious"]
    if mal_cnt > 0:
        exec_cls = "exec alert"
        exec_title = f"CRITICAL FINDING: {mal_cnt} Malicious APK Component(s) Detected Across {s['apps_flagged']} App(s)"
        exec_body = (
            "Security vendors on VirusTotal flagged one or more APK files on this device as malicious. "
            "Expand the highlighted red rows below to see exact AV signatures, where the APK lives on the device, "
            "whether it is user-installed or system-level, and whether its process is currently running."
        )
    elif sus_cnt > 0:
        exec_cls = "exec warn"
        exec_title = f"WARNING: {sus_cnt} Suspicious APK Component(s) Flagged"
        exec_body = (
            "No confirmed malware was found, but security vendors raised heuristic or PUA alerts. "
            "Click any yellow row below to inspect provenance, device path, and engine details."
        )
    else:
        exec_cls = "exec"
        exec_title = "NO KNOWN MALWARE FLAGGED IN SCANNED APKs"
        exec_body = (
            f"Scanned {s['apks_total']} APK component(s) across {s['apps_total']} discovered app(s) on "
            f"{d.get('manufacturer', '')} {d.get('model', '')}. Note that 'Unknown' or 'Unscanned' APKs were not "
            "verified by VirusTotal and should still be reviewed."
        )

    def badge(v):
        return f'<span class="b {E(v)}">{E(v)}</span>'

    def vt_link(sha):
        return (
            f'<a href="https://www.virustotal.com/gui/file/{sha}" rel="noopener noreferrer" target="_blank">VT ↗</a>'
            if sha and re.fullmatch(r"[0-9a-f]{64}", sha)
            else "-"
        )

    def det(r):
        x = vt.get(r.get("sha256") or "", {})
        if not x.get("analyzed"):
            return "-"
        return f"{x.get('malicious', 0)}M / {x.get('suspicious', 0)}S / {x.get('undetected', 0)}U / {x.get('harmless', 0)}H"

    cards = "".join(
        f'<div class="card"><div class="n">{E(v)}</div><div class="l">{E(k)}</div></div>'
        for k, v in [
            ("Apps Discovered", s["apps_total"]),
            ("User Apps", s["apps_user"]),
            ("System Apps", s["apps_system"]),
            ("Flagged Apps", s["apps_flagged"]),
            ("Running Procs", s["processes"]),
            ("APK Files", s["apks_total"]),
            ("On-Device Hashed", s["device_only"]),
            ("Restricted/Fail", s["restricted"] + s["failed"]),
        ]
    )
    vcards = "".join(
        f'<div class="card {v}"><div class="n">{s["verdicts"][v]}</div><div class="l">{v}</div></div>'
        for v in VERDICTS
    )

    kv = "".join(
        f"<div>{E(k)}</div><div>{E(v)}</div>"
        for k, v in [
            ("Device", f"{d.get('manufacturer', '')} {d.get('model', '')}".strip() or "?"),
            ("Serial", d.get("serial")),
            ("Android / SDK", f"{d.get('android_version', '?')} (SDK {d.get('sdk', '?')})"),
            ("Security Patch", d.get("security_patch")),
            ("ABI", d.get("abi")),
            ("Root Status", f"available via {root.get('method')}" if root.get("available") else "not available"),
            ("Collection Mode", mode_label(scan)),
            ("Scan Started", scan.get("started")),
            ("Generated", scan.get("generated")),
        ]
        if v
    )

    apk_rows = []
    for idx, r in enumerate(scan["apks"]):
        v = r.get("verdict", "unscanned")
        pkg = r["package"]
        app_meta = app_lookup.get(pkg, {})
        bucket = r.get("forensic_category", "default")
        x = vt.get(r.get("sha256") or "", {})
        engines = x.get("engines") or {}
        eng_html = "".join(f'<span class="eng">{E(k)}: {E(val)}</span>' for k, val in list(engines.items())[:20])
        pid = running_pkgs.get(pkg)
        proc_str = f"YES (PID {pid})" if pid else "Not observed in ps"
        origin_desc = BUCKET_EXPLAIN.get(bucket, bucket)
        if app_meta.get("updated_system"):
            origin_desc += " · Updated system app"
        if app_meta.get("hidden_from_launcher") is True:
            origin_desc += " · Hidden from launcher (no launcher icon)"

        apk_rows.append(
            f'<tr class="main row-{E(v)}" data-id="{idx}" data-v="{E(v)}">'
            f'<td><b>{E(app_meta.get("name", pkg))}</b><br><code>{E(pkg)}</code></td>'
            f'<td>{E(r["file"])}</td>'
            f'<td>{E(bucket)} / {E(r.get("component", "-"))}</td>'
            f'<td>{E(fmt_size(r.get("size")))}</td>'
            f'<td><code>{E((r.get("sha256") or "-")[:16])}…</code></td>'
            f'<td>{E(r.get("status"))}</td>'
            f'<td>{badge(v)}</td>'
            f'<td>{E(det(r))}</td>'
            f'<td>{vt_link(r.get("sha256"))}</td>'
            f'</tr>'
        )
        apk_rows.append(
            f'<tr class="detail-row" id="det-{idx}"><td colspan="9">'
            f'<div class="detail-grid">'
            f'<div>What This Means</div><div>{E(VERDICT_MEANING.get(v, v))}</div>'
            f'<div>Origin &amp; Category</div><div>{E(origin_desc)}</div>'
            f'<div>Device Path (Source)</div><div><code>{E(r.get("device_path") or "-")}</code></div>'
            f'<div>Local Extracted Path</div><div><code>{E(r.get("local_path") or "Not saved (--no-extract)")}</code></div>'
            f'<div>SHA-256 Digest</div><div><code>{E(r.get("sha256") or "-")}</code></div>'
            f'<div>MD5 Digest</div><div><code>{E(r.get("md5") or "-")}</code></div>'
            f'<div>Verification / Method</div><div>{E(r.get("verified") or "-")} (via {E(r.get("method") or "-")})</div>'
            f'<div>Running in Memory</div><div>{E(proc_str)}</div>'
            f'<div>Threat Label</div><div>{E(x.get("threat_label") or "-")}</div>'
            f'<div>Error (if any)</div><div>{E(r.get("error") or "-")}</div>'
            f'</div>'
            + (f'<div><b>AV Detections:</b><br>{eng_html}</div>' if eng_html else "")
            + '</td></tr>'
        )

    app_rows = "".join(
        f"<tr><td>{E(a.get('name', a['package']))}</td><td><code>{E(a['package'])}</code></td>"
        f"<td>{E(a.get('version_name', '?'))} ({E(a.get('version_code', '?'))})</td>"
        f"<td>{E(a.get('forensic_category', a.get('category', '-')))}</td>"
        f"<td>{'enabled' if a.get('enabled', True) else 'disabled'}</td>"
        f"<td>{'hidden' if a.get('hidden_from_launcher') else ('visible' if a.get('hidden_from_launcher') is False else '-')}</td>"
        f"<td>{badge(a['verdict']) if a.get('selected', True) else '-'}</td>"
        f"<td>{E(a.get('files_summary', ''))}</td></tr>"
        for a in sorted(
            scan["apps"],
            key=lambda a: (
                SEVERITY.index(a["verdict"]) if a.get("selected", True) and a.get("verdict") in SEVERITY else 99,
                a["package"],
            ),
        )
    )

    proc_rows = "".join(
        f"<tr><td>{E(p['pid'])}</td><td>{E(p['user'])}</td><td>{E(p['name'])}</td><td>{E(p['package'] or '-')}</td></tr>"
        for p in scan.get("processes", {}).get("items", [])
    )
    notes = "".join(f"<li>{E(n)}</li>" for n in scan["vt"].get("notes", []) + scan.get("warnings", []))

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(TOOL_NAME)} Report — {E(d.get('model') or d.get('serial'))}</title>
<style>{HTML_CSS}</style></head><body><div class="c">
<header>
  <h1><span class="p">$</span> {E(TOOL_NAME)} <span class="d">// {E(TAGLINE)}</span></h1>
  <div class="meta">
    <span>⏱ <span class="k">{E(scan.get('generated'))}</span></span>
    <span>📱 <span class="k">{E(d.get('manufacturer', ''))} {E(d.get('model', ''))}</span></span>
    <span>🤖 Android <span class="k">{E(d.get('android_version', '?'))}</span></span>
  </div>
</header>
<div class="{exec_cls}"><h3>{E(exec_title)}</h3><p>{E(exec_body)}</p></div>
<h2>Device &amp; Acquisition Provenance</h2><div class="kv">{kv}</div>
<h2>Overview</h2><div class="cards">{cards}</div>
<h2>VirusTotal Verdicts (Per APK Component)</h2><div class="cards">{vcards}</div>
<div class="note"><b>Tip:</b> Click any row in the <i>APK Hash &amp; Verdict Explorer</i> below to view full details: what happened, where the APK came from on the device, SHA-256/MD5 digests, process status, and AV engine signatures.</div>
{('<h2>Notes &amp; Warnings</h2><ul>' + notes + '</ul>') if notes else ''}
<h2>APK Hash &amp; Verdict Explorer ({s['apks_total']})</h2>
<div class="filters">
  <button class="active" onclick="flt(this,'ALL')">ALL ({s['apks_total']})</button>
  {"".join(f'<button onclick="flt(this,\'{v}\')">{v.upper()} ({s["verdicts"][v]})</button>' for v in VERDICTS)}
  <input id="q" placeholder="Filter by package, file, or SHA-256..." oninput="searchTbl()">
</div>
<div class="tw"><table id="apkTbl"><thead><tr>
  <th>App / Package</th><th>File</th><th>Origin / Type</th><th>Size</th><th>SHA-256</th><th>Status</th><th>Verdict</th><th>Detections</th><th>Report</th>
</tr></thead><tbody>{''.join(apk_rows)}</tbody></table></div>
<h2>Applications Summary ({s['apps_total']})</h2>
<div class="tw"><table><thead><tr><th>Name</th><th>Package</th><th>Version</th><th>Origin Bucket</th><th>State</th><th>Launcher</th><th>Overall</th><th>Files</th></tr></thead>
<tbody>{app_rows}</tbody></table></div>
<h2>Running Processes ({s['processes']})</h2>
<div class="tw"><table><thead><tr><th>PID</th><th>User</th><th>Process</th><th>Matched Package</th></tr></thead>
<tbody>{proc_rows}</tbody></table></div>
<footer>Generated by {E(TOOL_NAME)} v{E(VERSION)} · Made by {E(AUTHORS_TEAM)} ({E(" · ".join(AUTHORS_MEMBERS))}) · {E(scan.get('generated'))}</footer>
</div>
<script>
let curV='ALL';
function applyFilters(){{
  const q=(document.getElementById('q').value||'').toLowerCase();
  document.querySelectorAll('#apkTbl tbody tr.main').forEach(r=>{{
    const matchV=(curV==='ALL'||r.dataset.v===curV);
    const matchQ=(!q||r.textContent.toLowerCase().includes(q));
    r.style.display=(matchV&&matchQ)?'':'none';
    const d=document.getElementById('det-'+r.dataset.id);
    if(d&&(!matchV||!matchQ))d.style.display='none';
  }});
}}
function flt(btn,v){{
  document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active'); curV=v; applyFilters();
}}
function searchTbl(){{ applyFilters(); }}
document.querySelectorAll('#apkTbl tbody tr.main').forEach(r=>{{
  r.addEventListener('click',()=>{{
    const d=document.getElementById('det-'+r.dataset.id);
    if(d)d.style.display=(d.style.display==='table-row')?'none':'table-row';
  }});
}});
</script></body></html>"""


def write_file_html_report(
    report: dict,
    filepath: Path,
    sha256: str,
    md5: str,
    report_dir: Path,
    custom_html_path: Path | None = None,
) -> Path:
    """Generate an interactive dark-neon HTML report for a local single-file / APK scan."""
    E = lambda x: html.escape("" if x is None else str(x))
    attrs = (report or {}).get("data", {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    total = sum(stats.values()) or 1
    mal = stats.get("malicious", 0)
    sus = stats.get("suspicious", 0)
    clean = stats.get("harmless", 0) + stats.get("undetected", 0)
    level = "CRITICAL" if mal >= 5 else "MALICIOUS" if mal > 0 else "SUSPICIOUS" if sus > 0 else "CLEAN"
    vkey = "malicious" if mal > 0 else "suspicious" if sus > 0 else "undetected"
    threat_label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label") or "-"
    last_seen = attrs.get("last_analysis_date")
    last_str = datetime.fromtimestamp(last_seen).strftime("%Y-%m-%d %H:%M:%S") if last_seen else "Just now"

    results = attrs.get("last_analysis_results") or {}
    flagged = [
        (eng, info.get("category"), info.get("result") or "-")
        for eng, info in results.items()
        if info.get("category") in ("malicious", "suspicious")
    ]
    flagged.sort(key=lambda x: (x[1] != "malicious", x[0].lower()))

    exec_cls = "exec alert" if mal > 0 else "exec warn" if sus > 0 else "exec"
    exec_msg = (
        f"Risk Status: {level}. {mal} antivirus engine(s) classified this file as malicious"
        + (f" (threat family: {threat_label})." if threat_label != "-" else ".")
        if mal > 0
        else (
            f"Risk Status: {level}. {sus} engine(s) flagged suspicious heuristics."
            if sus > 0
            else f"Risk Status: CLEAN. 0 of {total} engines flagged this file on VirusTotal."
        )
    )

    eng_rows = "".join(
        f'<tr class="row-{E(cat)}"><td><b>{E(eng)}</b></td><td>{badge_span(cat)}</td><td><code>{E(sig)}</code></td></tr>'
        for eng, cat, sig in flagged
    )
    if not eng_rows:
        eng_rows = '<tr><td colspan="3" style="color:var(--und)">No security vendor flagged this file.</td></tr>'

    html_doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(TOOL_NAME)} File Report — {E(filepath.name)}</title>
<style>{HTML_CSS}</style></head><body><div class="c">
<header>
  <h1><span class="p">$</span> {E(TOOL_NAME)} <span class="d">// LOCAL FILE &amp; APK MALWARE REPORT</span></h1>
  <div class="meta">
    <span>📄 <span class="k">{E(filepath.name)}</span></span>
    <span>🧬 SHA-256 <span class="k">{E(sha256[:18])}…</span></span>
    <span>⏱ Scanned <span class="k">{E(last_str)}</span></span>
  </div>
</header>
<div class="{exec_cls}"><h3>{E(level)} — What Happened &amp; Core Verdict</h3><p>{E(exec_msg)}</p></div>
<div class="cards">
  <div class="card {vkey}"><div class="n">{E(level)}</div><div class="l">Risk Status</div></div>
  <div class="card malicious"><div class="n">{mal}/{total}</div><div class="l">Malicious</div></div>
  <div class="card suspicious"><div class="n">{sus}/{total}</div><div class="l">Suspicious</div></div>
  <div class="card undetected"><div class="n">{clean}/{total}</div><div class="l">Clean / Undetected</div></div>
</div>
<h2>File Origin &amp; Hash Converter Provenance</h2>
<div class="kv">
  <div>File Name</div><div>{E(filepath.name)}</div>
  <div>Local Source Path</div><div><code>{E(str(filepath))}</code></div>
  <div>File Size</div><div>{E(fmt_size(filepath.stat().st_size))}</div>
  <div>Detected File Type</div><div>{E(attrs.get("type_description", "Unknown"))}</div>
  <div>SHA-256 (Hash Converter)</div><div><code>{E(sha256)}</code></div>
  <div>MD5 (Hash Converter)</div><div><code>{E(md5)}</code></div>
  <div>Suggested Threat Label</div><div><b>{E(threat_label)}</b></div>
  <div>VirusTotal Full Report</div><div><a href="https://www.virustotal.com/gui/file/{E(sha256)}" target="_blank" rel="noopener noreferrer">Open on VirusTotal ↗</a></div>
</div>
<h2>Detection Ratio Breakdown</h2>
<div class="kv">
  <div>Malicious ({mal}/{total})</div><div><div class="barwrap"><div class="barfill" style="width:{min(100, round(100*mal/total))}%;background:var(--mal)"></div></div></div>
  <div>Suspicious ({sus}/{total})</div><div><div class="barwrap"><div class="barfill" style="width:{min(100, round(100*sus/total))}%;background:var(--sus)"></div></div></div>
  <div>Clean/Undetected ({clean}/{total})</div><div><div class="barwrap"><div class="barfill" style="width:{min(100, round(100*clean/total))}%;background:var(--und)"></div></div></div>
</div>
<h2>Flagged Security Vendor Signatures ({len(flagged)})</h2>
<div class="tw"><table><thead><tr><th>AV Engine</th><th>Category</th><th>Detected Threat / Signature</th></tr></thead>
<tbody>{eng_rows}</tbody></table></div>
<footer>Generated by {E(TOOL_NAME)} v{E(VERSION)} · Made by {E(AUTHORS_TEAM)} ({E(" · ".join(AUTHORS_MEMBERS))}) · {E(now_iso())}</footer>
</div></body></html>"""

    out_path = custom_html_path
    if out_path is None:
        report_dir.mkdir(parents=True, exist_ok=True)
        safe_stem = re.sub(r"[^\w.-]", "_", filepath.stem)[:40] or "file"
        stamp = time.strftime("%Y%m%d_%H%M%S")
        out_path = report_dir / f"shinra_file_{safe_stem}_{stamp}.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    return out_path.resolve()


def badge_span(cat: str) -> str:
    c = html.escape(str(cat))
    return f'<span class="b {c}">{c}</span>'


def write_terminal_html_snapshot(title: str, plain_text: str, out_html_path: Path) -> Path:
    """Wrap any saved terminal output into a clean SHINRA DroidX dark HTML page."""
    E = html.escape
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{E(TOOL_NAME)} — {E(title)}</title>
<style>{HTML_CSS}</style></head><body><div class="c">
<header>
  <h1><span class="p">$</span> {E(TOOL_NAME)} <span class="d">// {E(title)}</span></h1>
  <div class="meta"><span>⏱ <span class="k">{E(now_iso())}</span></span></div>
</header>
<h2>Captured Terminal Output</h2>
<pre class="term">{E(plain_text)}</pre>
<footer>Generated by {E(TOOL_NAME)} v{E(VERSION)} · Made by {E(AUTHORS_TEAM)}</footer>
</div></body></html>"""
    out_html_path.parent.mkdir(parents=True, exist_ok=True)
    out_html_path.write_text(doc, encoding="utf-8")
    return out_html_path.resolve()
