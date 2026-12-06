"""SHINRA DroidX modular forensic & malware analysis engine."""
from __future__ import annotations

VERSION = "1.0.0"
TOOL_NAME = "SHINRA DroidX"
TAGLINE = "DISCOVER · HASH · ANALYZE · NEUTRALIZE"
AUTHORS_TEAM = "Team WHITE DIAMOND"
AUTHORS_MEMBERS = ("mr.root", "Abdullah Al Zunayed Maruf", "Mainul Islam")

FEATURE_CATALOG = [
    {
        "feature": "Hash Converter (Local & On-Device)",
        "kind": "UNIQUE",
        "source": "MR.R00t + Apkoryn",
        "description": (
            "Converts downloaded APKs or local files to SHA-256 + MD5 hashes before querying VirusTotal; "
            "supports --no-extract on-device sha256sum / exec-out streaming without saving APKs locally."
        ),
    },
    {
        "feature": "Multi-Key Auto-Rotation & Failover",
        "kind": "UNIQUE",
        "source": "apk-forensic",
        "description": (
            "Rotates across multiple VirusTotal API keys with sliding-window throttling (4 req/min/key), "
            "automatic 429/401 cooldown failover, and live ETA countdown."
        ),
    },
    {
        "feature": "Hybrid Root / Non-Root ADB Acquisition",
        "kind": "UNIQUE",
        "source": "Apkoryn",
        "description": (
            "Auto-detects adbd uid=0, su -c, and su 0; tries normal ADB shell first and escalates to root "
            "only for restricted paths, with parallel workers, PK-magic check, and byte-identical resume."
        ),
    },
    {
        "feature": "Smart APK, Category & Process Intelligence",
        "kind": "UNIQUE",
        "source": "Apkoryn + apk-forensic",
        "description": (
            "Multi-user package discovery, categorized export (installed/system/uninstalled/default), "
            "split-APK component typing, hidden-launcher & updated-system flags, aapt2 labels, and ps correlation."
        ),
    },
    {
        "feature": "Local File Scanner & Scan History",
        "kind": "UNIQUE",
        "source": "MR.R00t",
        "description": (
            "Interactive single-file / local APK scanner with large-file (>32MB) multipart upload, "
            "analysis polling, threat classification label, visual detection bars, and persistent scan history."
        ),
    },
    {
        "feature": "Animated Terminal UI, Tree Stream & Tee Logger",
        "kind": "UNIQUE",
        "source": "All 3 Variants",
        "description": (
            "Decrypt-scramble intro animation, pulsing status line, Rich progress bars, live tree-view "
            "verdict stream (╭─ ├─ ╰─), plain-ASCII fallback, and -o/--output plain-text Tee mirroring."
        ),
    },
    {
        "feature": "Interactive Dark-Neon HTML & JSON Reports",
        "kind": "COMMON+",
        "source": "apk-forensic + Apkoryn",
        "description": (
            "Cyberpunk dark HTML dashboard with verdict filter buttons, expandable AV engine badges, "
            "searchable APK hash table, app worst-verdict rollup, and running processes."
        ),
    },
]
