<p align="center">
  <img src="docs/logo.svg" alt="SHINRA DroidX Logo" width="760">
</p>

<h1 align="center">SHINRA DroidX</h1>
<p align="center">
  <strong>DISCOVER · HASH · ANALYZE · NEUTRALIZE</strong><br>
  Cross-Platform Android Malware Forensics &amp; VirusTotal Threat Analysis Workstation<br>
  Available as both a <strong>Native Desktop GUI App</strong> (<code>pywebview</code> + FastAPI) and an <strong>Animated Terminal CLI</strong>.
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%20%7C%20Kali%20Linux%20%7C%20macOS-58D5E8?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-39D99A?style=flat-square">
  <img alt="Interfaces" src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI-A78BFA?style=flat-square">
</p>

---

## Table of Contents
1. [Key Features](#key-features)
2. [Screenshots (Desktop GUI & CLI)](#screenshots-desktop-gui--cli)
3. [Prerequisites](#prerequisites)
4. [Step-by-Step Installation](#step-by-step-installation)
   - [Windows 10 / 11](#windows-10--11)
   - [Linux (Kali Linux / Debian / Ubuntu)](#linux-kali-linux--debian--ubuntu)
   - [macOS (Apple Silicon & Intel)](#macos-apple-silicon--intel)
5. [Quick Start — Desktop GUI](#quick-start--desktop-gui)
6. [Quick Start — Terminal CLI](#quick-start--terminal-cli)
7. [VirusTotal Engine & Proxy Rotation Setup](#virustotal-engine--proxy-rotation-setup)
8. [Building Standalone Executables](#building-standalone-executables)
9. [Project Structure & Testing](#project-structure--testing)

---

## Key Features

| Feature | Type | Highlights |
| :--- | :--- | :--- |
| **Hash Converter (Local & On-Device)** | `UNIQUE` | Converts local files/APKs or device APKs into **SHA-256 + MD5** digests before querying VirusTotal. Supports `--no-extract` on-device `sha256sum` / `exec-out` streaming without storing APKs on disk. |
| **Adaptive Multi-Key + Proxy Engine** | `UNIQUE` | Uses 1 key sequentially for small batches (1–3 items) and fires all keys concurrently for 4+ items. Automatically rotates keys & HTTP/HTTPS/SOCKS proxies on HTTP `429` / `401` / network errors. |
| **Hybrid Root / Non-Root ADB Acquisition** | `UNIQUE` | Auto-detects `adbd` (`uid=0`), `su -c`, and `su 0`. Tries standard ADB shell first and escalates to root only for restricted paths, with parallel workers, `PK` ZIP verification, and byte-identical resume. |
| **Smart APK & Process Intelligence** | `UNIQUE` | Multi-user package discovery, categorized buckets (`installed`, `system`, `uninstalled`, `default`), split-APK component typing (`base`, `abi`, `language`, `density`, `dynamic-feature`), hidden-launcher flags, `aapt2` labels, and `ps` correlation. |
| **Desktop GUI + Live Radar & Console** | `UNIQUE` | Native `pywebview` window over a `127.0.0.1` FastAPI backend with USB connect hero animation, live radar progress ring, drag-and-drop local file scanner, explicit upload confirmation modal, and live log drawer. |
| **Interactive Dark-Neon HTML & JSON Reports** | `COMMON+` | Self-contained dark HTML forensic reports with executive verdict summary, provenance drilldown, verdict filters, search bar, and expandable AV engine signatures. |

---

## Screenshots (Desktop GUI & CLI)

### Desktop GUI (`shinra_gui.py`)

| Dashboard | Connected Devices (ADB) |
| :---: | :---: |
| ![GUI Dashboard](docs/screenshots/gui_dashboard.png) | ![GUI Devices](docs/screenshots/gui_devices.png) |

| Device Scan Control Panel | Local File Drag &amp; Drop |
| :---: | :---: |
| ![GUI Scan Device](docs/screenshots/gui_scan_device.png) | ![GUI Scan File](docs/screenshots/gui_scan_file.png) |

| Settings &amp; Feature Catalog |
| :---: |
| ![GUI Settings](docs/screenshots/gui_settings.png) |

### Terminal CLI (`shinra_droidx.py`)

| Merged Feature Architecture | CLI Command Reference |
| :---: | :---: |
| ![CLI Features](docs/screenshots/cli_features.png) | ![CLI Help](docs/screenshots/cli_help.png) |

---

## Prerequisites

- **Python**: Version `3.10` or newer (`3.11`–`3.15` supported).
- **Android Platform-Tools (`adb`)**: Required only for scanning a connected Android phone (local APK/file scanning works without `adb`).
- **Android Phone Setup** *(for device scans)*:
  1. On your Android device, open **Settings → About Phone** and tap **Build Number** 7 times to enable Developer Options.
  2. Open **Settings → Developer Options** and enable **USB Debugging**.
  3. Connect your phone via USB and accept the **"Allow USB debugging"** RSA prompt.

---

## Step-by-Step Installation

Clone the repository first on any OS:
```bash
git clone https://github.com/mrroot987/SHINRA_DroidX.git
cd SHINRA_DroidX
```

### Windows 10 / 11

**Option A — One-Step Setup Script (Recommended)**
1. Install [Python 3.10+](https://www.python.org/downloads/) (check **"Add Python to PATH"** during setup).
2. Install [Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools) and add the `platform-tools` folder to your Windows `PATH`.
3. Open PowerShell in the `SHINRA_DroidX` folder and run:
   ```powershell
   .\install.ps1
   ```
4. Launch the app:
   ```powershell
   # Desktop GUI
   .\.venv\Scripts\python.exe shinra_gui.py

   # Terminal CLI
   .\.venv\Scripts\python.exe shinra_droidx.py
   ```

**Option B — Manual Setup**
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python.exe shinra_gui.py
```

---

### Linux (Kali Linux / Debian / Ubuntu)

1. Install system dependencies (`adb`, virtual environment support, and WebKitGTK for the native `pywebview` window):
   ```bash
   sudo apt update
   sudo apt install -y adb python3 python3-pip python3-venv python3-gi gir1.2-webkit2-4.1
   ```
2. Run the automated installer (safe for Kali's PEP 668 externally-managed Python):
   ```bash
   chmod +x install.sh
   ./install.sh
   ```
3. Launch the app:
   ```bash
   # Desktop GUI
   .venv/bin/python shinra_gui.py

   # Terminal CLI
   .venv/bin/python shinra_droidx.py
   ```
   *(If `adb devices` shows `no permissions`, add a udev rule or run `sudo adb start-server` first.)*

---

### macOS (Apple Silicon & Intel)

1. Install [Homebrew](https://brew.sh/) if not already installed, then install `adb` and Python 3:
   ```bash
   brew install android-platform-tools python3
   ```
2. Run the automated installer:
   ```bash
   chmod +x install.sh
   ./install.sh
   ```
3. Launch the app:
   ```bash
   # Desktop GUI (uses native WKWebView)
   .venv/bin/python shinra_gui.py

   # Terminal CLI
   .venv/bin/python shinra_droidx.py
   ```

---

## Quick Start — Desktop GUI

Launch the native desktop window using either command:
```bash
python shinra_gui.py
# or
python shinra_droidx.py gui
```

**What you can do inside the GUI:**
1. **Dashboard**: View VirusTotal engine readiness, connected device count, last scan threat summary, and quick action cards.
2. **Devices (ADB)**: Monitor USB connection state (`Searching`, `Connected`, `Unauthorized`) and inspect device serial, model, manufacturer, Android version, and SDK.
3. **Apps Browser**: Browse and search installed `User`, `System`, or `All` packages with category and hidden-launcher flags.
4. **Scan Device / Pull & Extract**: Choose between **Hash-Convert & Lookup** or **Direct APK Upload Scan**, configure scope, root mode (`auto` / `nonroot` / `root`), parallel workers, `--no-extract` on-device hashing, or load a checkbox app picker, then watch live radar progress and tree-view verdicts. If any APKs return `unknown`, upload and rescan them in one click right below the scan summary or in **Analyze / Report**.
5. **Scan Local File**: Drag and drop any `.apk` or binary file directly from Explorer/Finder/Files in either **Hash-Convert & Lookup** or **Direct APK Upload Scan** mode (with an explicit confirmation dialog before uploading unknown hashes in Hash Lookup mode).
6. **Reports & History**: Preview generated dark-neon HTML forensic reports inline and search local scan history.

---

## Quick Start — Terminal CLI

Run without arguments for the animated interactive terminal menu:
```bash
python shinra_droidx.py
```

Or run direct subcommands:
```bash
# List connected Android devices
python shinra_droidx.py devices

# List & classify installed user apps
python shinra_droidx.py apps --only user

# Scan connected phone with interactive app picker & save HTML report
python shinra_droidx.py scan --only user --pick -o device_report.html

# Scan using Direct APK Upload mode instead of hash-only lookup
python shinra_droidx.py scan --only user --scan-mode direct_upload

# Fast scan: hash APKs directly on device without saving files locally
python shinra_droidx.py scan --only user --no-extract -o quick_scan.html

# Upload & rescan APKs that returned "unknown" in the last scan
python shinra_droidx.py upload-unknown --yes

# Pull & categorize APKs only (no VirusTotal lookup)
python shinra_droidx.py pull --only user

# Scan a single local APK / file (Hash Lookup or Direct Upload mode)
python shinra_droidx.py scan-file path/to/sample.apk -o sample_report.html
python shinra_droidx.py scan-file path/to/sample.apk --scan-mode direct_upload

# View all merged features & engine readiness
python shinra_droidx.py features
```

---

## VirusTotal Engine & Proxy Rotation Setup

- **Built-in Engine Pool**: Both the Desktop GUI and CLI include a protected built-in multi-key pool out of the box (never displayed or leaked in the GUI or settings API).
- **Adding Custom Keys (Optional)**:
  - **GUI**: Open **Settings & Features → VirusTotal API Key Pool** to add or clear your own personal API keys (saved locally in git-ignored `config/local.json`).
  - **Environment variable**: `export VT_API_KEY="your_key"` or `export VT_API_KEYS="key1,key2"`.
- **Proxy Rotation (Optional, for IP rate-limit protection)**:
  - **GUI**: Add HTTP/HTTPS/SOCKS proxy URLs (one per line) under **Settings & Features → Proxies** and click **Save Settings**.
  - **CLI**: Pass `--proxy` (repeatable):
    ```bash
    python shinra_droidx.py scan --only user --proxy http://127.0.0.1:8080 --proxy socks5h://127.0.0.1:9050
    ```
  - **Environment variable**: `export VT_PROXIES="http://127.0.0.1:8080,socks5h://127.0.0.1:9050"`.

---

## Building Standalone Executables

Package SHINRA DroidX as a double-clickable native desktop app via PyInstaller:

- **Windows (`.exe`)**:
  ```powershell
  .\packaging\build_windows.ps1
  # Output: dist\SHINRA_DroidX.exe
  ```
- **macOS (`.app`) & Linux binary**:
  ```bash
  ./packaging/build_unix.sh
  # macOS: dist/SHINRA_DroidX.app
  # Linux: dist/SHINRA_DroidX
  ```

---

## Project Structure & Testing

```text
SHINRA_DroidX/
├── shinra_droidx.py           # Main CLI + interactive TUI entry point
├── shinra_gui.py              # Native pywebview desktop GUI launcher
├── install.ps1                # Windows one-step installer
├── install.sh                 # Linux / Kali / macOS one-step installer
├── requirements.txt           # Python dependencies
├── .gitignore                 # Excludes local configs, outputs, caches, venvs
├── docs/
│   ├── logo.svg               # Project banner logo (replaceable)
│   └── screenshots/           # GUI & CLI screenshots
├── packaging/
│   ├── shinra_gui.spec        # Cross-platform PyInstaller spec
│   ├── build_windows.ps1      # Windows .exe build script
│   └── build_unix.sh          # macOS .app / Linux binary build script
├── shinra_modules/
│   ├── _vault.py              # Protected built-in key vault
│   ├── analyzer.py            # Verdict engine, aapt2 labels, scan history
│   ├── config.py              # Config loader, Hash Converter (SHA-256 + MD5)
│   ├── device.py              # Cross-platform ADB & hybrid root detection
│   ├── discovery.py           # Package discovery, classification, ps correlation
│   ├── extractor.py           # Parallel APK pull & no-extract on-device hashing
│   ├── reporter.py            # Terminal dashboard, JSON & dark-neon HTML reports
│   ├── server.py              # Local FastAPI REST + WebSocket backend (127.0.0.1)
│   ├── service.py             # UI-agnostic service layer shared by CLI & GUI
│   ├── ui.py                  # Animated Rich terminal UI & Tee logger
│   ├── virustotal.py          # Adaptive multi-key + proxy failover VT client
│   └── web/                   # Desktop SPA frontend (index.html, styles.css, app.js)
└── tests/
    └── test_shinra_droidx.py  # Automated unit, service, CLI & FastAPI tests
```

Run the automated test suite (uses a local mock VirusTotal HTTP server and mocked ADB):
```bash
python -m unittest tests/test_shinra_droidx.py -v
```
