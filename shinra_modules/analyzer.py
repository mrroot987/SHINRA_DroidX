"""Verdict engine, aapt2 app labeling, live tree VT scanner orchestration, and local scan history."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import re
import shutil
import subprocess
import threading
import time

from .config import now_iso, read_json, write_json
from .virustotal import VTAuthError, VTError, VTQuotaError

VERDICTS = ("malicious", "suspicious", "undetected", "unknown", "failed", "unscanned")
SEVERITY = ("malicious", "suspicious", "failed", "unscanned", "unknown", "undetected")


def verdict(rec: dict, vt) -> str:
    """Never maps an inaccessible or unscanned APK to clean/safe."""
    if not rec.get("sha256") or vt is None:
        return "unscanned"
    if vt.get("error"):
        return "failed"
    if not vt.get("found") or not vt.get("analyzed"):
        return "unknown"
    if vt.get("malicious", 0) > 0:
        return "malicious"
    if vt.get("suspicious", 0) > 0:
        return "suspicious"
    return "undetected"


def apply_verdicts(records: list[dict], vt_results: dict):
    for r in records:
        vt = vt_results.get(r.get("sha256")) if r.get("sha256") else None
        r["verdict"] = verdict(r, vt)


def apply_app_verdicts(apps: list[dict], records: list[dict]):
    """Per-app overall verdict = worst verdict among its APK components."""
    by = {}
    for r in records:
        by.setdefault(r["package"], []).append(r)
    for a in apps:
        rs = by.get(a["package"])
        if not rs:
            a["verdict"], a["files_summary"] = "unscanned", "not collected (not selected)"
            continue
        counts = {}
        for r in rs:
            v = r.get("verdict", "unscanned")
            counts[v] = counts.get(v, 0) + 1
        a["verdict"] = next(v for v in SEVERITY if counts.get(v))
        a["files_summary"] = f"{len(rs)} file(s): " + ", ".join(
            f"{counts[v]} {v}" for v in SEVERITY if counts.get(v)
        )


def aapt_label(apk_path):
    tool = shutil.which("aapt2") or shutil.which("aapt")
    if not tool:
        return None
    try:
        out = subprocess.run([tool, "dump", "badging", str(apk_path)], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r"application-label:'([^']*)'", out.stdout.decode("utf-8", "replace"))
    return m.group(1) if m else None


def label_apps(apps: list[dict], records: list[dict]):
    if not (shutil.which("aapt2") or shutil.which("aapt")):
        return
    base = {
        r["package"]: r["local_path"]
        for r in records
        if r.get("component") == "base" and r.get("local_path")
    }
    for a in apps:
        p = base.get(a["package"])
        lab = aapt_label(p) if p else None
        if lab:
            a["name"], a["label_source"] = lab, "aapt"


def run_vt(
    client,
    records,
    ui,
    upload=False,
    stage=None,
    poll_interval=15,
    poll_max_minutes=15,
    tree_stream=True,
    direct_upload=False,
):
    """Adaptive VT scan: 1-3 items use a single key sequentially; 4+ items fire all keys in parallel."""
    notes, results = [], {}
    by_sha = {}
    for r in records:
        if r.get("sha256"):
            by_sha.setdefault(r["sha256"], []).append(r)
    order = list(by_sha)
    pending_all = client.load_pending()
    pending = {s: p for s, p in pending_all.items() if s in by_sha}
    state = {"done": 0, "total": max(1, len(order)), "start": time.time(), "aborted": None}
    lock = threading.Lock()

    client.single_key_mode = len(order) <= 3 or client.key_count == 1
    workers = 1 if client.single_key_mode else client.key_count
    client.on_rate_limit = lambda w, hits: ui.rate_limit_countdown(
        w, state["done"], state["total"], state["start"], hits
    )

    def persist():
        merged = {s: p for s, p in pending_all.items() if s not in by_sha}
        merged.update(pending)
        client.save_pending(merged)

    def process_sha(sha: str, bar):
        with lock:
            aborted = state["aborted"]
        if aborted:
            with lock:
                state["done"] += 1
                results[sha] = {"error": aborted}
                bar.advance()
            return

        res = {"found": False, "analyzed": False, "sha256": sha}
        try:
            if direct_upload and stage:
                if sha in pending:
                    with lock:
                        pending.setdefault(sha, {"id": None, "submitted": now_iso()})
                else:
                    rec = by_sha[sha][0]
                    with stage(rec) as path:
                        aid = client.upload(path)
                    with lock:
                        pending[sha] = {"id": aid, "submitted": now_iso()}
                        notes.append(f"direct upload {rec['package']}/{rec['file']} ({sha[:12]}...)")
            else:
                res = client.lookup(sha)
                if res["found"] and res["analyzed"]:
                    with lock:
                        results[sha] = res
                        pending.pop(sha, None)
                elif sha in pending or res["found"]:
                    with lock:
                        pending.setdefault(sha, {"id": None, "submitted": now_iso()})
                elif upload and stage:
                    rec = by_sha[sha][0]
                    with stage(rec) as path:
                        aid = client.upload(path)
                    with lock:
                        pending[sha] = {"id": aid, "submitted": now_iso()}
                        notes.append(f"uploaded {rec['package']}/{rec['file']} ({sha[:12]}...)")
                else:
                    with lock:
                        results[sha] = res
        except FileNotFoundError as e:
            with lock:
                results[sha] = res
                notes.append(f"not uploaded ({sha[:12]}...): {e}")
        except (VTAuthError, VTQuotaError) as e:
            with lock:
                state["aborted"] = str(e)
                results[sha] = {"error": state["aborted"]}
                notes.append(f"VirusTotal phase stopped: {state['aborted']}")
        except VTError as e:
            with lock:
                results[sha] = {"error": str(e)}
        except Exception as e:
            with lock:
                results[sha] = {"error": f"{type(e).__name__}: {e}"}

        with lock:
            state["done"] += 1
            persist()
            bar.advance(note=sha[:12])

    mode_tag = "single-key" if workers == 1 else f"parallel {workers} keys"
    action_label = "VirusTotal Direct Upload" if direct_upload else "VirusTotal Hash Lookup"
    with ui.progress(f"{action_label} ({mode_tag})", len(order)) as bar:
        if workers == 1:
            for sha in order:
                process_sha(sha, bar)
        else:
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(lambda s: process_sha(s, bar), order))

    aborted = state["aborted"]

    if pending and not aborted:
        deadline = time.monotonic() + poll_max_minutes * 60
        with ui.spinner(f"Waiting for {len(pending)} queued VirusTotal analysis result(s)"):
            while pending and time.monotonic() < deadline:
                for sha in list(pending):
                    p = pending[sha]
                    try:
                        res = client.analysis(p["id"], sha) if p.get("id") else client.lookup(sha)
                    except (VTAuthError, VTQuotaError) as e:
                        results[sha] = {"error": str(e)}
                        pending.pop(sha)
                        continue
                    except VTError:
                        continue
                    if res.get("done") or res.get("analyzed"):
                        results[sha] = res
                        pending.pop(sha)
                        persist()
                if pending:
                    time.sleep(poll_interval)

    for sha in pending:
        results[sha] = {
            "found": True,
            "analyzed": False,
            "pending": True,
            "sha256": sha,
            "note": "analysis still queued at VirusTotal; re-run `analyze` later",
        }
        notes.append(f"analysis for {sha[:12]}... still pending (saved for resume)")
    persist()

    # Render live tree-view summary per package (from apk-forensic)
    if tree_stream and records:
        by_pkg = {}
        for r in records:
            by_pkg.setdefault(r["package"], []).append(r)
        for serial, (pkg, recs) in enumerate(sorted(by_pkg.items()), 1):
            cat = recs[0].get("forensic_category", "default")
            ui.tree_app_start(serial, cat, pkg)
            pkg_verdicts = []
            for idx, r in enumerate(recs):
                vt = results.get(r.get("sha256") or "")
                v = verdict(r, vt)
                pkg_verdicts.append(v)
                mal = (vt or {}).get("malicious", 0)
                sus = (vt or {}).get("suspicious", 0)
                tot = (vt or {}).get("engine_count", 0)
                cached = bool((vt or {}).get("cached"))
                err_code = ((vt or {}).get("error") or "")[:24] if v == "failed" else ""
                ui.tree_apk_result(r["file"], v, mal, sus, tot, idx == len(recs) - 1, cached, err_code)
            overall = next(v for v in SEVERITY if v in pkg_verdicts)
            ui.tree_app_end(overall)

    return results, notes


# ------------------------------------------------------------------------------ Local Scan History
def load_history(cache_dir) -> list[dict]:
    path = cache_dir / "scan_history.json"
    data = read_json(path, [])
    return data if isinstance(data, list) else []


def save_history_entry(cache_dir, filename: str, sha256: str, md5: str, risk: str, malicious: int, total: int):
    path = cache_dir / "scan_history.json"
    data = load_history(cache_dir)
    data.insert(
        0,
        {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "file": filename,
            "sha256": sha256,
            "md5": md5,
            "risk": risk,
            "malicious": malicious,
            "total_engines": total,
        },
    )
    write_json(path, data[:200])
