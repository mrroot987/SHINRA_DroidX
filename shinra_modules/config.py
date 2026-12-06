"""Configuration, atomic JSON I/O, Hash Converter (SHA-256 + MD5), and API key resolution."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .__init__ import TOOL_NAME, VERSION

if getattr(sys, "frozen", False):
    BUNDLE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    ROOT = Path.home() / ".shinra_droidx"
    ROOT.mkdir(parents=True, exist_ok=True)
else:
    BUNDLE_ROOT = Path(__file__).resolve().parent.parent
    ROOT = BUNDLE_ROOT

DEFAULTS = {
    "adb_path": "auto",
    "device_serial": None,
    "mode": "auto",
    "output_dir": "shinra_output",
    "cache_dir": "shinra_cache",
    "download": {
        "workers": 3,
        "retries": 3,
        "retry_delay_seconds": 2,
        "timeout_seconds": 120,
    },
    "virustotal": {
        "api_base": "https://www.virustotal.com/api/v3",
        "api_key_env": "VT_API_KEY",
        "requests_per_minute": 4,
        "daily_quota": 500,
        "timeout_seconds": 30,
        "max_retries": 5,
        "backoff_base_seconds": 2,
        "upload_enabled": False,
        "upload_requires_confirmation": True,
        "poll_interval_seconds": 15,
        "poll_max_minutes": 15,
        "cache_ttl_hours": 72,
        "max_direct_upload_mb": 32,
        "max_upload_mb": 650,
    },
    "report": {"json": True, "html": True},
}


def deep_merge(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def local_settings_path() -> Path:
    return ROOT / "config" / "local.json"


def load_config(path=None) -> dict:
    """Merge optional JSON config file and config/local.json over DEFAULTS."""
    cfg = copy.deepcopy(DEFAULTS)
    if path:
        cfg = deep_merge(cfg, read_json(path, {}))
    else:
        for base in (ROOT, BUNDLE_ROOT):
            default_settings = base / "config" / "settings.json"
            if default_settings.is_file():
                cfg = deep_merge(cfg, read_json(default_settings, {}))
                break
    local = read_json(local_settings_path(), {})
    return deep_merge(cfg, local) if local else cfg


def save_local_settings(updates: dict) -> dict:
    """Persist user settings into config/local.json (never into source files)."""
    p = local_settings_path()
    current = read_json(p, {})
    if not isinstance(current, dict):
        current = {}
    merged = deep_merge(current, updates)
    write_json(p, merged)
    return load_config()


def mask_key(key: str) -> str:
    k = (key or "").strip()
    if len(k) <= 8:
        return "*" * len(k)
    return f"{k[:4]}...{k[-4:]}"


def data_dir(cfg: dict, key: str) -> Path:
    p = Path(cfg[key])
    if not p.is_absolute():
        p = ROOT / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def _clean_key(k: str) -> str:
    k = (k or "").strip()
    if not k or k.upper().startswith("PASTE_") or k.upper().startswith("YOUR_"):
        return ""
    return k


def resolve_vt_keys(cfg: dict, inline_keys=None) -> list[str]:
    """Collect user-configured VirusTotal API keys from env vars and config files."""
    keys: list[str] = []

    def add(raw):
        if not raw:
            return
        if isinstance(raw, str):
            for part in raw.split(","):
                c = _clean_key(part)
                if c and c not in keys:
                    keys.append(c)
        elif isinstance(raw, (list, tuple)):
            for item in raw:
                add(item)

    v = cfg.get("virustotal", {})
    add(os.environ.get("VT_API_KEYS"))
    add(os.environ.get(v.get("api_key_env", "VT_API_KEY")))
    add(inline_keys)
    add(v.get("api_keys"))
    add(v.get("api_key"))
    return keys


def resolve_execution_vt_keys(cfg: dict, inline_keys=None) -> list[str]:
    """Collect user keys plus the protected built-in pool for backend execution only."""
    from ._vault import get_builtin_keys

    keys = resolve_vt_keys(cfg, inline_keys)
    for k in get_builtin_keys():
        if k not in keys:
            keys.append(k)
    return keys


def has_builtin_keys() -> bool:
    from ._vault import get_builtin_keys
    return bool(get_builtin_keys())


def _normalize_proxy_url(raw: str) -> str:
    p = (raw or "").strip()
    if not p:
        return ""
    if "://" not in p:
        p = f"http://{p}"
    return p


def resolve_vt_proxies(cfg: dict, inline_proxies=None, cli_proxies=None) -> list[str]:
    """Collect unique HTTP/HTTPS/SOCKS proxy URLs from CLI, env VT_PROXIES, inline config, or settings."""
    proxies: list[str] = []

    def add(raw):
        if not raw:
            return
        if isinstance(raw, str):
            for part in raw.replace("\n", ",").split(","):
                p = _normalize_proxy_url(part)
                if p and p not in proxies:
                    proxies.append(p)
        elif isinstance(raw, (list, tuple)):
            for item in raw:
                add(item)

    add(cli_proxies)
    add(os.environ.get("VT_PROXIES"))
    add(inline_proxies)
    add(cfg.get("virustotal", {}).get("proxies"))
    return proxies


# ------------------------------------------------------------------------------ Hash Converter
def sha256_file(path, chunk: int = 1 << 20) -> str:
    """Hash Converter: compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def compute_hashes(path, chunk: int = 1 << 20) -> tuple[str, str]:
    """Hash Converter: compute (sha256, md5) hex digests in a single streaming pass."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            sha256.update(b)
            md5.update(b)
    return sha256.hexdigest(), md5.hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fmt_size(n) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"
