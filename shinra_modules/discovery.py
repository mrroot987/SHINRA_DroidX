"""Application discovery, forensic classification (installed/system/uninstalled/default), split-APK & process intelligence."""
from __future__ import annotations

import re

PKG_RE = re.compile(r"^[A-Za-z_][\w.]*$")
RO_PREFIXES = (
    "/system/",
    "/system_ext/",
    "/product/",
    "/vendor/",
    "/odm/",
    "/oem/",
    "/apex/",
    "/vendor_dlkm/",
    "/odm_dlkm/",
)
ABIS = {"arm64_v8a", "armeabi_v7a", "armeabi", "x86", "x86_64", "mips", "mips64"}
DENSITY_RE = re.compile(r"^((l|m|h|xh|xxh|xxxh|tv|no|any)dpi|\d+dpi)$")
LANG_RE = re.compile(r"^[a-z]{2,3}(_[A-Za-z0-9]{2,4})?$")
CATEGORIES = ("installed", "system", "uninstalled", "default")


def _parse_pm(out: str) -> dict:
    d = {}
    for line in out.splitlines():
        if not line.startswith("package:"):
            continue
        body = line[8:].strip()
        path, name = body.rsplit("=", 1) if "=" in body else ("", body)
        d[name] = path
    return d


def _pm_list(adb, flags: str, user: int):
    r = adb.sh(f"pm list packages {flags} --user {user}".replace("  ", " "), timeout=90)
    d = _parse_pm(r.out)
    if not d and (r.rc != 0 or "Exception" in r.out or "Error" in r.out):
        return None
    return d


def list_users(adb):
    r = adb.sh("pm list users")
    users = [(int(i), n) for i, n in re.findall(r"UserInfo\{(\d+):([^:}]*)", r.out)]
    return users or [(0, "Owner")]


def parse_dumpsys_packages(text: str) -> dict:
    info, cur, in_pk = {}, None, False
    rules = (
        ("version_code", r"versionCode=(\d+)"),
        ("version_name", r"versionName=(\S.*)$"),
        ("flags", r"(?:pkgFlags|flags)=\[ ?(.*?) ?\]"),
    )
    for line in text.splitlines():
        if line and not line[0].isspace():
            in_pk = line.strip() == "Packages:"
            cur = None
            continue
        if not in_pk:
            continue
        m = re.match(r"\s*Package \[([^\]]+)\]", line)
        if m:
            cur = info.setdefault(m.group(1), {})
            continue
        if cur is None:
            continue
        for key, rx in rules:
            if key not in cur:
                m = re.search(rx, line)
                if m:
                    cur[key] = m.group(1).strip()
    return info


def launcher_packages(adb, user: int):
    r = adb.sh(
        f"cmd package query-activities --user {user} --brief "
        "-a android.intent.action.MAIN -c android.intent.category.LAUNCHER",
        timeout=60,
    )
    pk = set(re.findall(r"^\s*([A-Za-z_][\w.]*)/", r.out, re.M))
    return pk or None


def classify_forensic_bucket(is_disabled: bool, is_third_party: bool, is_system: bool, base_path: str) -> str:
    """Categorize package into forensic folder bucket (from apk-forensic)."""
    if is_disabled:
        return "uninstalled"
    if is_third_party:
        return "installed"
    if is_system or any(x in (base_path or "") for x in RO_PREFIXES):
        return "system"
    return "default"


def discover(adb, only: str = "all", packages=None):
    """Return (apps, users, warnings) combining Apkoryn metadata & apk-forensic categories."""
    warnings, apps = [], {}
    users = list_users(adb)
    launcher, launcher_ok = set(), False

    for uid, uname in users:
        allp = _pm_list(adb, "-f", uid)
        if allp is None:
            warnings.append(f"user {uid} ({uname}): package list not accessible with current permissions")
            continue
        sysp = _pm_list(adb, "-s", uid) or {}
        thirdp = _pm_list(adb, "-3", uid) or {}
        disabled = _pm_list(adb, "-d", uid) or {}
        lp = launcher_packages(adb, uid)
        if lp is not None:
            launcher_ok = True
            launcher |= lp
        for pkg, base in allp.items():
            if not PKG_RE.match(pkg):
                warnings.append(f"skipped package with unexpected name: {pkg!r}")
                continue
            a = apps.setdefault(
                pkg,
                {
                    "package": pkg,
                    "users": [],
                    "base_path": base,
                    "system": pkg in sysp,
                    "third_party": pkg in thirdp,
                    "_dis": [],
                },
            )
            a["users"].append(uid)
            if pkg in disabled:
                a["_dis"].append(uid)

    meta = parse_dumpsys_packages(adb.sh("dumpsys package packages", timeout=180).out)
    out = []
    for pkg, a in sorted(apps.items()):
        m = meta.get(pkg, {})
        base = a["base_path"] or ""
        flags = m.get("flags", "")
        updated = a["system"] and ("UPDATED_SYSTEM_APP" in flags or base.startswith("/data/"))
        enabled = len(a["_dis"]) < len(a["users"])
        forensic_cat = classify_forensic_bucket(not enabled, a["third_party"], a["system"], base)
        out.append(
            {
                "package": pkg,
                "name": pkg,
                "label_source": "package-name",
                "version_name": m.get("version_name", "unknown"),
                "version_code": m.get("version_code", "unknown"),
                "category": "system" if a["system"] else "user",
                "forensic_category": forensic_cat,
                "updated_system": bool(updated),
                "preinstalled": bool(a["system"] or base.startswith(RO_PREFIXES)),
                "enabled": enabled,
                "hidden_from_launcher": (pkg not in launcher) if launcher_ok else None,
                "users": a["users"],
                "base_path": base,
            }
        )

    if packages:
        wanted = set(packages)
        missing = sorted(wanted - {a["package"] for a in out})
        if missing:
            warnings.append("package(s) not installed: " + ", ".join(missing))
    return out, [{"id": u, "name": n} for u, n in users], warnings


def component_type(filename: str) -> str:
    base = filename.rsplit(".", 1)[0] if filename.lower().endswith(".apk") else filename
    if base == "base":
        return "base"
    if base.startswith("split_config."):
        s = base[len("split_config.") :]
        if s in ABIS:
            return "abi"
        if DENSITY_RE.match(s):
            return "density"
        if LANG_RE.match(s):
            return "language"
        return "config"
    if base.startswith("split_"):
        return "dynamic-feature"
    return "apk" if filename.lower().endswith(".apk") else "other"


def collect_paths(adb, apps, chunk: int = 40, progress=None) -> dict:
    """APK paths per package using batched `pm path` calls."""
    by_user = {}
    for a in apps:
        by_user.setdefault(a["users"][0] if a["users"] else 0, []).append(a["package"])
    out = {}
    for user, pkgs in by_user.items():
        for i in range(0, len(pkgs), chunk):
            part = pkgs[i : i + chunk]
            cmd = 'for p in %s; do echo "@@$p"; pm path --user %d $p 2>&1; done' % (" ".join(part), user)
            r = adb.sh(cmd, timeout=120)
            cur = None
            for line in r.out.splitlines():
                if line.startswith("@@"):
                    cur = line[2:].strip()
                    out[cur] = {"paths": [], "error": None}
                elif cur is None or not line.strip():
                    continue
                elif line.startswith("package:"):
                    out[cur]["paths"].append(line[8:].strip())
                else:
                    out[cur]["error"] = line.strip()
            if progress:
                progress(len(part))
    for a in apps:
        out.setdefault(a["package"], {"paths": [], "error": "no output from pm path"})
    return out


def list_processes(adb, packages=None, root: bool = False):
    """Running processes mapped to installed package names."""
    pkgs = set(packages or [])
    for cmd in ("ps -A -o PID,USER,NAME", "ps -A", "ps"):
        r = adb.sh(cmd, root=root)
        lines = [l for l in r.out.splitlines() if l.strip()]
        if len(lines) < 2:
            continue
        head = lines[0].split()
        try:
            i_pid, i_user = head.index("PID"), head.index("USER")
            i_name = next(head.index(h) for h in ("NAME", "CMD", "COMMAND") if h in head)
        except (ValueError, StopIteration):
            continue
        items = []
        for l in lines[1:]:
            c = l.split(None, len(head) - 1)
            if len(c) < len(head):
                continue
            name = c[i_name].strip()
            base = name.split(":")[0]
            items.append({"pid": c[i_pid], "user": c[i_user], "name": name, "package": base if base in pkgs else None})
        users = {i["user"] for i in items}
        note = ""
        if not root and len(users) <= 3:
            note = "List is likely partial: non-root ADB hides other users' processes (hidepid)."
        return items, note
    return [], "Process list unavailable (ps returned nothing)."
