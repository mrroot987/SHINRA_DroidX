"""VirusTotal API v3 client: multi-key auto-rotation, 429 cooldown failover, streaming upload, polling, cache."""
from __future__ import annotations

import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests

from .config import read_json, write_json

CHUNK = 1 << 20


class VTError(Exception):
    pass


class VTAuthError(VTError):
    pass


class VTQuotaError(VTError):
    pass


def gui_url(sha: str) -> str:
    return f"https://www.virustotal.com/gui/file/{sha}"


def _iso(ts):
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError):
        return None


def _normalize(stats: dict, results: dict, sha: str, date, extra=None) -> dict:
    engines = {
        n: (v.get("result") or v.get("category"))
        for n, v in (results or {}).items()
        if v.get("category") in ("malicious", "suspicious")
    }
    out = {
        "found": True,
        "analyzed": bool(results),
        "sha256": sha,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "timeout": int(stats.get("timeout", 0)),
        "engine_count": len(results or {}),
        "engines": engines,
        "analysis_date": _iso(date),
        "url": gui_url(sha),
    }
    out.update(extra or {})
    return out


class _MultipartFile:
    """Streams multipart/form-data without loading large APKs into RAM."""

    def __init__(self, path, field="file"):
        b = self.boundary = uuid.uuid4().hex
        name = os.path.basename(path).replace('"', "_")
        self.head = (
            f'--{b}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        self.tail = f"\r\n--{b}--\r\n".encode()
        self.fh = open(path, "rb")
        self.total = len(self.head) + os.path.getsize(path) + len(self.tail)
        self._stage, self._off = 0, 0

    def __len__(self):
        return self.total

    def read(self, n=-1):
        n = CHUNK if n is None or n < 0 else n
        out = b""
        while len(out) < n and self._stage < 3:
            if self._stage == 1:
                data = self.fh.read(n - len(out))
                if not data:
                    self._stage, self._off = 2, 0
                out += data
            else:
                part = self.head if self._stage == 0 else self.tail
                take = part[self._off : self._off + n - len(out)]
                self._off += len(take)
                out += take
                if self._off >= len(part):
                    self._stage, self._off = self._stage + 1, 0
        return out

    def __iter__(self):
        while True:
            c = self.read(CHUNK)
            if not c:
                break
            yield c

    def close(self):
        self.fh.close()


def _normalize_proxy(raw: str) -> str:
    p = (raw or "").strip()
    if p and "://" not in p:
        return f"http://{p}"
    return p


class VTClient:
    """Multi-key VirusTotal v3 client with adaptive single/parallel key dispatch, failover & optional proxies."""

    def __init__(self, cfg: dict, cache_dir, keys: list[str], proxies: list[str] | None = None,
                 sleep=time.sleep, on_rate_limit=None):
        v = cfg["virustotal"]
        self.v = v
        self.keys = [k for k in keys if k]
        if not self.keys:
            raise VTAuthError("No VirusTotal API keys configured.")
        self.proxies = [_normalize_proxy(p) for p in (proxies or []) if _normalize_proxy(p)]
        self.sleep = sleep
        self.on_rate_limit = on_rate_limit
        self.base = v["api_base"].rstrip("/")
        self.rpm_per_key = max(1, v["requests_per_minute"])
        self.timeout = v["timeout_seconds"]
        self.max_retries = v["max_retries"]
        self.backoff = v["backoff_base_seconds"]
        self.ttl = v["cache_ttl_hours"] * 3600
        self.use_cache = True
        self.single_key_mode = False

        d = Path(cache_dir)
        self.cache_path = d / "vt_cache.json"
        self.pending_path = d / "vt_pending.json"
        self.usage_path = d / "vt_usage.json"
        self.cache = read_json(self.cache_path, {})
        self._tls = threading.local()

        self._lock = threading.Lock()
        self._rate_notify_lock = threading.Lock()
        self._index = 0
        self._proxy_index = 0
        self._key_times: dict[str, list[float]] = {k: [] for k in self.keys}
        self._cooldown: dict[str, float] = {}
        self._proxy_cooldown: dict[str, float] = {}
        self.rate_limit_hits = 0

    def _session(self) -> requests.Session:
        s = getattr(self._tls, "session", None)
        if s is None:
            s = requests.Session()
            self._tls.session = s
        return s

    @property
    def key_count(self) -> int:
        return len(self.keys)

    def _pick_proxy(self) -> tuple[str | None, dict | None]:
        if not self.proxies:
            return None, None
        with self._lock:
            now = time.time()
            for i in range(len(self.proxies)):
                p = self.proxies[(self._proxy_index + i) % len(self.proxies)]
                if self._proxy_cooldown.get(p, 0) <= now:
                    self._proxy_index = (self.proxies.index(p) + 1) % len(self.proxies)
                    return p, {"http": p, "https": p}
            p = self.proxies[self._proxy_index % len(self.proxies)]
            self._proxy_index += 1
            return p, {"http": p, "https": p}

    def _pick_key(self) -> str:
        """Select a ready key (single-key for small batches, all keys concurrently for large batches)."""
        while True:
            with self._lock:
                now = time.time()
                pool = [self.keys[0]] if (self.single_key_mode and self._cooldown.get(self.keys[0], 0) <= now) else self.keys
                wait_times = []
                for i in range(len(pool)):
                    idx = (self._index + i) % len(pool)
                    k = pool[idx]
                    cd = self._cooldown.get(k, 0)
                    if cd > now:
                        wait_times.append(cd - now)
                        continue
                    times = [t for t in self._key_times.get(k, []) if now - t < 60.0]
                    self._key_times[k] = times
                    if len(times) < self.rpm_per_key:
                        times.append(now)
                        if not self.single_key_mode:
                            self._index = (self.keys.index(k) + 1) % len(self.keys)
                        return k
                    wait_times.append(max(1.0, 60.0 - (now - times[0]) + 0.5))
                wait = max(1.0, min(wait_times)) if wait_times else 5.0

            if self.on_rate_limit:
                with self._rate_notify_lock:
                    self.on_rate_limit(wait, self.rate_limit_hits)
            else:
                self.sleep(wait)

    def _count(self):
        with self._lock:
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            u = read_json(self.usage_path, {})
            if u.get("date") != today:
                u = {"date": today, "count": 0}
            limit = self.v["daily_quota"] * max(1, len(self.keys))
            if u["count"] >= limit:
                raise VTQuotaError(f"local daily quota reached ({limit} requests across {len(self.keys)} key(s)).")
            u["count"] += 1
            write_json(self.usage_path, u)

    def _request(self, method, url, body_factory=None, headers=None, req_timeout=None):
        attempt = 0
        while True:
            key = self._pick_key()
            self._count()
            proxy_url, proxy = self._pick_proxy()
            h = {"x-apikey": key, "accept": "application/json"}
            h.update(headers or {})
            body, r, err, retry_after = None, None, "", None
            try:
                body = body_factory() if body_factory else None
                r = self._session().request(
                    method, url, headers=h, data=body, proxies=proxy, timeout=(10, req_timeout or self.timeout)
                )
            except (requests.ConnectionError, requests.Timeout) as e:
                err = f"network/proxy error ({e.__class__.__name__})"
                if proxy_url:
                    now = time.time()
                    with self._lock:
                        self._proxy_cooldown[proxy_url] = now + 45
                        has_alt_proxy = any(
                            p != proxy_url and self._proxy_cooldown.get(p, 0) <= now for p in self.proxies
                        )
                    if has_alt_proxy:
                        continue
            finally:
                if body is not None and hasattr(body, "close"):
                    body.close()

            if r is not None:
                if r.status_code in (200, 201):
                    try:
                        return r.json()
                    except ValueError:
                        raise VTError("VirusTotal returned invalid JSON")
                if r.status_code == 404:
                    return None
                code = ""
                try:
                    code = r.json().get("error", {}).get("code", "")
                except ValueError:
                    pass
                if r.status_code == 401:
                    self._cooldown[key] = time.time() + 3600
                    if all(self._cooldown.get(k, 0) > time.time() for k in self.keys):
                        raise VTAuthError("VirusTotal rejected all configured API keys (HTTP 401).")
                    err = "HTTP 401 (key rotated)"
                    continue
                if r.status_code == 403:
                    raise VTError(f"HTTP 403 forbidden ({code or 'API key lacks permission'})")
                if r.status_code == 429 and code == "QuotaExceededError":
                    self._cooldown[key] = time.time() + 3600
                    if all(self._cooldown.get(k, 0) > time.time() for k in self.keys):
                        raise VTQuotaError("VirusTotal daily/monthly quota exceeded for all keys.")
                    err = "QuotaExceededError (key rotated)"
                    continue
                if r.status_code == 429:
                    self.rate_limit_hits += 1
                    ra = r.headers.get("Retry-After", "")
                    w = int(ra) if ra.isdigit() else 60
                    self._cooldown[key] = time.time() + w
                    err = "HTTP 429 (failover)"
                    # Try next available key right away if one exists
                    if any(self._cooldown.get(k, 0) <= time.time() for k in self.keys):
                        continue
                    retry_after = w
                elif r.status_code in (500, 502, 503, 504):
                    err = f"HTTP {r.status_code}"
                else:
                    raise VTError(f"HTTP {r.status_code}: {code or r.text[:140]}")

            attempt += 1
            if attempt > self.max_retries:
                raise VTError(f"giving up after {self.max_retries} retries ({err})")
            self.sleep(min(120, retry_after or self.backoff * 2 ** (attempt - 1)))

    def _cache_put(self, sha: str, res: dict):
        with self._lock:
            self.cache[sha] = {"ts": time.time(), "result": res}
            write_json(self.cache_path, self.cache)

    def load_pending(self) -> dict:
        return read_json(self.pending_path, {})

    def save_pending(self, p: dict):
        with self._lock:
            write_json(self.pending_path, p)

    def lookup(self, sha: str) -> dict:
        with self._lock:
            ent = self.cache.get(sha)
        if self.use_cache and ent and time.time() - ent["ts"] < self.ttl:
            return dict(ent["result"], cached=True)
        data = self._request("GET", f"{self.base}/files/{sha}")
        if data is None:
            return {"found": False, "analyzed": False, "sha256": sha, "url": gui_url(sha)}
        a = data["data"]["attributes"]
        threat_label = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
        res = _normalize(
            a.get("last_analysis_stats", {}),
            a.get("last_analysis_results", {}),
            sha,
            a.get("last_analysis_date"),
            {
                "type": a.get("type_description"),
                "reputation": a.get("reputation"),
                "threat_label": threat_label,
                "raw_report": data,
            },
        )
        if res["analyzed"]:
            # Store compact cache entry without massive raw_report blob
            compact = {k: v for k, v in res.items() if k != "raw_report"}
            self._cache_put(sha, compact)
        return res

    def lookup_raw(self, sha: str) -> dict | None:
        """Direct raw VT v3 JSON lookup (used by local single-file scanner dashboard)."""
        return self._request("GET", f"{self.base}/files/{sha}")

    def upload(self, path) -> str:
        size = os.path.getsize(path)
        if size > self.v["max_upload_mb"] * 1024 * 1024:
            raise VTError(f"file is {size >> 20} MB, above the {self.v['max_upload_mb']} MB limit")
        url = f"{self.base}/files"
        if size > self.v["max_direct_upload_mb"] * 1024 * 1024:
            d = self._request("GET", f"{self.base}/files/upload_url")
            if not d or "data" not in d:
                raise VTError("could not obtain upload URL for large file")
            url = d["data"]
        headers = {}

        def factory():
            m = _MultipartFile(path)
            headers["Content-Type"] = f"multipart/form-data; boundary={m.boundary}"
            return m

        data = self._request("POST", url, body_factory=factory, headers=headers, req_timeout=300)
        try:
            return data["data"]["id"]
        except (KeyError, TypeError):
            raise VTError("unexpected upload response")

    def analysis(self, aid: str, sha: str) -> dict:
        data = self._request("GET", f"{self.base}/analyses/{aid}")
        if data is None:
            raise VTError("analysis id not found")
        a = data["data"]["attributes"]
        if a.get("status") != "completed":
            return {"done": False, "status": a.get("status", "unknown")}
        res = _normalize(a.get("stats", {}), a.get("results", {}), sha, a.get("date"))
        res["done"] = True
        self._cache_put(sha, res)
        return res

    def wait_for_analysis(self, aid: str, progress_cb=None, timeout=300, interval=15):
        start = time.time()
        while time.time() - start < timeout:
            data = self._request("GET", f"{self.base}/analyses/{aid}")
            attrs = (data or {}).get("data", {}).get("attributes", {})
            status = attrs.get("status", "unknown")
            if progress_cb:
                progress_cb(status)
            if status == "completed":
                return data["data"]
            self.sleep(interval)
        raise VTError("Analysis timed out while waiting on VirusTotal engines.")
