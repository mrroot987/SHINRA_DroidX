"""APK extraction & Hash Converter (local SHA-256 + MD5 and on-device no-extract sha256sum/streaming)."""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .config import compute_hashes, sha256_file
from .device import AdbError
from .discovery import component_type

DENIED_RX = re.compile(r"permission denied|operation not permitted|access denied|not permitted|EACCES", re.I)
CHUNK = 1 << 20


def probe_files(adb, paths, root: bool = False) -> dict:
    """Hash Converter (On-Device): compute size + SHA-256 on the device in one adb call."""
    quoted = " ".join(shlex.quote(p) for p in paths)
    cmd = 'for f in %s; do echo "@@$f"; stat -c %%s "$f" 2>&1; sha256sum "$f" 2>&1; done' % quoted
    r = adb.sh(cmd, root=root, timeout=180)
    res, cur = {}, None
    for line in r.out.splitlines():
        if line.startswith("@@"):
            cur = res.setdefault(line[2:], {"size": None, "sha256": None, "error": None, "hash_tool": True})
            continue
        if cur is None or not line.strip():
            continue
        line = line.strip()
        m = re.match(r"^([0-9a-f]{64})\s", line)
        if m:
            cur["sha256"] = m.group(1)
        elif re.fullmatch(r"\d+", line):
            cur["size"] = int(line)
        elif "not found" in line and "sha256sum" in line:
            cur["hash_tool"] = False
        elif not cur["error"]:
            cur["error"] = line[:200]
    return res


def _pull_shell(adb, remote, tmp, timeout):
    r = adb.run(["pull", remote, str(tmp)], timeout=timeout)
    if r.rc != 0 or not os.path.isfile(tmp):
        return False, ((r.err or r.out).strip() or f"adb pull exit code {r.rc}")[-300:]
    return True, ""


def _stream(adb, remote, root, sink, timeout):
    cmd = "cat " + shlex.quote(remote)
    if root:
        cmd = adb.wrap_su(cmd)
    p = subprocess.Popen(adb.base() + ["exec-out", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + timeout
    try:
        while True:
            chunk = p.stdout.read(CHUNK)
            if not chunk:
                break
            sink(chunk)
            if time.monotonic() > deadline:
                p.kill()
                return False, "timeout"
        err = p.stderr.read().decode("utf-8", "replace").strip()
        rc = p.wait(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
        p.stdout.close()
        p.stderr.close()
    return (rc == 0), (err or (f"exit code {rc}" if rc else ""))


def _looks_like_error(path) -> str:
    try:
        if os.path.getsize(path) < 4096:
            with open(path, "rb") as f:
                t = f.read().decode("utf-8", "replace")
            if DENIED_RX.search(t) or t.startswith("cat:"):
                return t.strip()[:200]
    except OSError:
        pass
    return ""


def _download(adb, remote, dest: Path, method: str, timeout: int):
    """Fetch APK and convert to SHA-256 + MD5 in transit."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.unlink(missing_ok=True)
    if method == "shell":
        ok, err = _pull_shell(adb, remote, tmp, timeout)
        sha, md5 = compute_hashes(tmp) if ok else (None, None)
    else:
        h256, hmd5 = hashlib.sha256(), hashlib.md5()
        with open(tmp, "wb") as f:
            def sink(b):
                f.write(b)
                h256.update(b)
                hmd5.update(b)
            ok, err = _stream(adb, remote, True, sink, timeout)
        sha, md5 = h256.hexdigest(), hmd5.hexdigest()
        bad = _looks_like_error(tmp) if ok else ""
        if bad:
            ok, err = False, bad
    return ok, err, sha, md5, tmp


def _stream_hash(adb, remote, method, timeout):
    h256, hmd5, first = hashlib.sha256(), hashlib.md5(), []

    def sink(b):
        h256.update(b)
        hmd5.update(b)
        if not first:
            first.append(b[:300])

    ok, err = _stream(adb, remote, method == "root", sink, timeout)
    if ok and first and DENIED_RX.search(first[0].decode("utf-8", "replace")) and len(first[0]) < 300:
        return False, first[0].decode("utf-8", "replace").strip(), None, None
    return ok, err, (h256.hexdigest() if ok else None), (hmd5.hexdigest() if ok else None)


def _unique_names(paths):
    names, used = {}, set()
    for p in paths:
        base = re.sub(r"[^\w.\-+=@,~]", "_", p.rsplit("/", 1)[-1]) or "unnamed.apk"
        if base.startswith("."):
            base = "_" + base
        cand, n = base, 1
        while cand in used:
            n += 1
            stem, dot, ext = base.rpartition(".")
            cand = f"{stem}_{n}.{ext}" if dot else f"{base}_{n}"
        used.add(cand)
        names[p] = cand
    return names


def extract_package(
    adb,
    pkg: str,
    paths: list[str],
    out_dir: Path,
    mode: str,
    root_ok: bool,
    cfg: dict,
    no_extract: bool = False,
    forensic_category: str = "default",
    categorize: bool = True,
    on_file=None,
):
    """Extract and Hash-Convert every accessible APK component of one package."""
    dl = cfg["download"]
    methods = ["root"] if mode == "root" else ["shell"] if mode == "nonroot" else ["shell"] + (["root"] if root_ok else [])
    names = _unique_names(paths)
    records = []

    def emit(rec):
        records.append(rec)
        if on_file:
            on_file(rec)

    probes, last_err, remaining = {}, {}, list(paths)
    for m in methods:
        if not remaining:
            break
        try:
            res = probe_files(adb, remaining, root=(m == "root"))
        except AdbError as e:
            res = {}
            for p in remaining:
                last_err[p] = str(e)
        nxt = []
        for p in remaining:
            i = res.get(p, {"size": None, "sha256": None, "error": last_err.get(p) or "no probe output", "hash_tool": True})
            if i["sha256"] or (not i["hash_tool"] and i["size"] is not None):
                probes[p] = (m, i)
            else:
                nxt.append(p)
                last_err[p] = i["error"] or "unreadable"
        remaining = nxt

    for p in paths:
        rec = {
            "package": pkg,
            "file": names[p],
            "device_path": p,
            "component": "base" if len(paths) == 1 else component_type(names[p]),
            "forensic_category": forensic_category,
            "size": None,
            "sha256": None,
            "md5": None,
            "status": None,
            "method": None,
            "local_path": None,
            "verified": None,
            "error": None,
            "attempts": 0,
        }
        if p not in probes:
            err = last_err.get(p) or "unreadable"
            rec.update(status="restricted" if DENIED_RX.search(err) else "failed", error=err)
            emit(rec)
            continue

        m0, info = probes[p]
        dev_sha, dev_size = info["sha256"], info["size"]
        rec.update(size=dev_size, sha256=dev_sha, method=m0)
        cands = methods[methods.index(m0) :]
        dest = (out_dir / forensic_category / pkg / names[p]) if categorize else (out_dir / pkg / names[p])

        if no_extract:
            if dev_sha:
                rec.update(status="device_only", verified="sha256-computed-on-device")
            else:
                ok, err, sha, md5 = False, "", None, None
                for m in cands:
                    ok, err, sha, md5 = _stream_hash(adb, p, m, dl["timeout_seconds"])
                    if ok:
                        rec.update(method=m)
                        break
                if ok:
                    rec.update(status="device_only", sha256=sha, md5=md5, verified="sha256-streamed")
                else:
                    rec.update(status="restricted" if DENIED_RX.search(err) else "failed", error=err)
            emit(rec)
            continue

        if dev_sha and dest.is_file() and sha256_file(dest) == dev_sha:
            _, local_md5 = compute_hashes(dest)
            rec.update(status="skipped_unchanged", local_path=str(dest), md5=local_md5, verified="sha256-device-match")
            emit(rec)
            continue

        done, denied, err = False, False, ""
        for m in cands:
            for attempt in range(1, dl["retries"] + 1):
                rec["attempts"] += 1
                ok, err, sha, md5, tmp = _download(adb, p, dest, m, dl["timeout_seconds"])
                good, how = False, None
                if ok and dev_sha:
                    good, how = (sha == dev_sha), "sha256-device-match"
                elif ok:
                    sz = tmp.stat().st_size
                    with open(tmp, "rb") as fh:
                        magic = fh.read(2) == b"PK"
                    good = magic and sz > 0 and (dev_size is None or sz == dev_size)
                    how = "size+magic (device has no sha256sum)"
                if ok and good:
                    os.replace(tmp, dest)
                    rec.update(
                        status="downloaded",
                        method=m,
                        local_path=str(dest),
                        sha256=dev_sha or sha,
                        md5=md5,
                        size=dest.stat().st_size,
                        verified=how,
                        error=None,
                    )
                    done = True
                    break
                tmp.unlink(missing_ok=True)
                if ok:
                    err = "verification failed (received bytes differ from device file)"
                if DENIED_RX.search(err or ""):
                    denied = True
                    break
                denied = False
                if attempt < dl["retries"]:
                    time.sleep(dl["retry_delay_seconds"] * attempt)
            if done:
                break
        if not done:
            rec.update(status="restricted" if denied else "failed", error=(err or "download failed")[:300])
        emit(rec)
    return records


def run_extraction(adb, items, out_dir: Path, mode, root_ok, cfg, no_extract=False, categorize=True, progress=None):
    """items: [(package, [paths], forensic_category)]. Packages run in parallel."""
    def work(item):
        pkg, paths, fcat = item
        try:
            return extract_package(
                adb, pkg, paths, out_dir, mode, root_ok, cfg, no_extract, fcat, categorize, progress
            )
        except Exception as e:
            recs = [
                {
                    "package": pkg,
                    "file": p.rsplit("/", 1)[-1],
                    "device_path": p,
                    "component": "apk",
                    "forensic_category": fcat,
                    "size": None,
                    "sha256": None,
                    "md5": None,
                    "status": "failed",
                    "method": None,
                    "local_path": None,
                    "verified": None,
                    "error": f"{type(e).__name__}: {e}"[:300],
                    "attempts": 0,
                }
                for p in paths
            ]
            for r in recs:
                if progress:
                    progress(r)
            return recs

    with ThreadPoolExecutor(max_workers=max(1, cfg["download"]["workers"])) as ex:
        results = list(ex.map(work, items))
    return [r for recs in results for r in recs]


def stage_to_temp(adb, rec, tmp_dir, cfg) -> Path:
    """No-extract + authorized upload only: fetch one APK into temp dir (auto-deleted)."""
    dest = Path(tmp_dir) / (rec["sha256"][:16] + ".apk")
    ok, err, sha, _md5, tmp = _download(adb, rec["device_path"], dest, rec["method"], cfg["download"]["timeout_seconds"])
    if not ok or sha != rec["sha256"]:
        tmp.unlink(missing_ok=True)
        raise AdbError(err or "staged file hash mismatch")
    os.replace(tmp, dest)
    return dest
