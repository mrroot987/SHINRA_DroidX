<p align="center">
  <img src="docs/logo.svg" alt="SHINRA DroidX Logo" width="760">
</p>

<h1 align="center">SHINRA DroidX</h1>
<p align="center">
  <strong>DISCOVER · HASH · ANALYZE · NEUTRALIZE</strong><br>
  Cross-Platform Android Malware Forensics &amp; VirusTotal Threat Analysis Workstation<br>
  Available as both a <strong>Dark-Crimson Desktop GUI App</strong> and an <strong>Animated Terminal CLI</strong>.
</p>

<p align="center">
  <img alt="Team" src="https://img.shields.io/badge/Made%20By-Team%20WHITE%20DIAMOND-FF2E4C?style=flat-square">
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%20%7C%20Kali%20Linux%20%7C%20macOS-180E13?style=flat-square&labelColor=FF2E4C">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-22C55E?style=flat-square">
  <img alt="Interfaces" src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI-FF2E4C?style=flat-square">
</p>

---

## Credits — ⚡ Team WHITE DIAMOND

SHINRA DroidX is designed and maintained by **Team WHITE DIAMOND**:

- **mr.root**
- **Abdullah Al Zunayed Maruf**
- **Mainul Islam**

---

## Key Features (Simple & Practical)

1. **Two Flexible Scan Modes (GUI & CLI)**:
   - **Hash-Convert & Lookup** *(Default)*: Computes `SHA-256` + `MD5` locally or directly on your phone (`--no-extract`) and queries VirusTotal.
   - **Direct APK Upload Scan** (`--scan-mode direct_upload`): Uploads APKs directly to VirusTotal for deep full-engine analysis.
2. **Unknown APK Detection + One-Click Upload & Rescan**:
   - After a hash scan completes, APKs not found in VirusTotal (`unknown`) are listed separately in both the **Desktop GUI** and **CLI** (`upload-unknown` / option `[10]`) so you can directly upload & rescan them with one action.
3. **3 Free Starter API Keys + Adaptive Multi-Key & Proxy Engine**:
   - **First-Time Testing**: Comes pre-loaded with **3 free built-in VirusTotal API keys** so you can test immediately after install.
   - **Second-Time & Heavy Testing**: Add your own free/paid VirusTotal API keys via GUI Settings (`Settings & Features`) or `VT_API_KEY` / `VT_API_KEYS`.
   - Uses 1 key sequentially for 1–3 items, fires all keys concurrently for 4+ items, rotates HTTP/HTTPS/SOCKS proxies automatically (`--proxy` or Settings), and shows a **live Rest / Cooldown countdown timer** between rate-limit waits in both GUI and CLI.
4. **Root & Non-Root ADB Phone Scanning**:
   - Automatically detects `adb`, root (`su`), installed user/system apps, split APKs, and running processes, and exports interactive dark-crimson **HTML** & **JSON** reports.

---

## Screenshots (Desktop GUI & CLI)

### Desktop GUI (`shinra_gui.py`)

| Dashboard | Connected Devices (ADB) |
| :---: | :---: |
| ![GUI Dashboard](docs/screenshots/gui_dashboard.png) | ![GUI Devices](docs/screenshots/gui_devices.png) |

| Device Scan &amp; Mode Selector | Unknown APKs Direct Upload Panel |
| :---: | :---: |
| ![GUI Scan Device](docs/screenshots/gui_scan_device.png) | ![GUI Analyze & Unknowns](docs/screenshots/gui_analyze.png) |

| Local File Drag &amp; Drop Scanner | Settings &amp; Proxies |
| :---: | :---: |
| ![GUI Scan File](docs/screenshots/gui_scan_file.png) | ![GUI Settings](docs/screenshots/gui_settings.png) |

### Terminal CLI (`shinra_droidx.py`)

| Crimson Interactive Menu | Unknown APKs Upload &amp; Live Rest Timer |
| :---: | :---: |
| ![CLI Menu](docs/screenshots/cli_menu.png) | ![CLI Unknown Upload](docs/screenshots/cli_unknown_upload.png) |

| Merged Feature Architecture | CLI Command Reference |
| :---: | :---: |
| ![CLI Features](docs/screenshots/cli_features.png) | ![CLI Help](docs/screenshots/cli_help.png) |

---

## Requirements (GUI & CLI)

### Core Requirements (Required for Both CLI & GUI)
- **Python**: `3.10` or newer (`3.11`–`3.15` supported)
- **Android Platform-Tools (`adb`)**: Required only for scanning a connected phone over USB *(local APK/file scanning works without `adb`)*
- **Android Phone Setup** *(for device scans)*: Enable **Developer Options → USB Debugging** and accept the RSA prompt on your phone

### Interface-Specific Requirements
| Interface | Windows 10 / 11 | Linux (Kali / Debian / Ubuntu) | macOS |
| :--- | :--- | :--- | :--- |
| **Terminal CLI** (`shinra_droidx.py`) | Python 3.10+ + `pip install -r requirements.txt` | `python3`, `python3-venv`, `adb` | Homebrew `python3`, `android-platform-tools` |
| **Desktop GUI** (`shinra_gui.py`) | Built-in Edge WebView2 (pre-installed on Win 10/11) | `python3-gi` + `gir1.2-webkit2-4.1` (`webkit2gtk`) | Built-in Apple WKWebView (pre-installed) |

> **Python Packages (`requirements.txt`)**: `rich`, `requests[socks]`, `fastapi`, `uvicorn`, `websockets`, `python-multipart`, `pywebview`.

---

## Easy Installation

Clone the repository first:
```bash
git clone https://github.com/mrroot987/SHINRA_DroidX.git
cd SHINRA_DroidX
```

### Windows 10 / 11 *(No virtual environment setup required)*
Just make sure **Python 3.10+** is installed, then run directly:
```powershell
pip install -r requirements.txt
```
*(Or run `.\install.ps1` — no `.venv` needed.)*

Run directly with `python`:
```powershell
python shinra_gui.py      # Desktop GUI (auto-installs missing GUI libs if needed)
python shinra_droidx.py   # Terminal CLI
```

### Linux (Kali Linux / Debian / Ubuntu)
Install system packages + Python requirements directly (no virtual environment required):
```bash
sudo apt update && sudo apt install -y adb python3 python3-pip python3-gi gir1.2-webkit2-4.1
pip install -r requirements.txt --break-system-packages
```
*(Or run `./install.sh` if you prefer an isolated `.venv`.)*

Run the tool:
```bash
python3 shinra_gui.py     # Desktop GUI
python3 shinra_droidx.py  # Terminal CLI
```

### macOS (Apple Silicon & Intel)
```bash
brew install android-platform-tools python3
chmod +x install.sh && ./install.sh
```
Run the tool:
```bash
.venv/bin/python shinra_gui.py      # Desktop GUI
.venv/bin/python shinra_droidx.py   # Terminal CLI
```

---

## Easy Uninstallation

Remove the virtual environment and temporary build caches cleanly anytime:

### Windows 10 / 11
```powershell
# Interactive uninstall (asks whether to also clear local reports & config)
.\uninstall.ps1

# Or remove everything (venv + caches + reports + local config) in one command:
.\uninstall.ps1 -All -Yes
```

### Linux (Kali / Debian / Ubuntu) & macOS
```bash
# Interactive uninstall
chmod +x uninstall.sh && ./uninstall.sh

# Or remove everything (venv + caches + reports + local config) in one command:
./uninstall.sh --all --yes
```

To completely delete the folder afterwards:
- **Windows**: `cd .. ; Remove-Item -Recurse -Force SHINRA_DroidX`
- **Linux / macOS**: `cd .. && rm -rf SHINRA_DroidX`

---

## Quick Usage Guide

### 1. VirusTotal API Keys & Proxy Setup
- **First-Time Testing**: Ready immediately with **3 free built-in starter keys** (hidden from UI/settings).
- **Your Own API Keys (Recommended for 2nd-time / regular scanning)**:
  - **GUI**: Go to **Settings & Features → VirusTotal API Key Pool** and save your own key(s) into local git-ignored `config/local.json`.
  - **CLI / Env**:
    ```bash
    export VT_API_KEYS="your_key_1,your_key_2"
    ```
- **Proxies (Optional, HTTP / HTTPS / SOCKS5)**:
  - **GUI**: Enter proxy URLs in **Settings & Features → Proxies** (e.g. `http://127.0.0.1:8080` or `socks5h://127.0.0.1:9050`).
  - **CLI**:
    ```bash
    python shinra_droidx.py scan --only user --proxy http://127.0.0.1:8080 --proxy socks5h://127.0.0.1:9050
    ```

### 2. CLI Deep-Dive Help Inside Terminal
Anytime in your terminal, view the built-in command guide or inspect flags for a specific command:
```bash
# Show the full interactive menu + CLI command table
python shinra_droidx.py help

# Deep-dive all flags and options for any specific command
python shinra_droidx.py help scan
python shinra_droidx.py help scan-file
python shinra_droidx.py help upload-unknown
# (or append --help to any command, e.g. python shinra_droidx.py scan --help)
```

### 3. Interactive Menu Guide (`python shinra_droidx.py`)
Running `python shinra_droidx.py` with no arguments opens the **Crimson Interactive Menu**. Type any option number:

| Option | What It Requires | What Happens &amp; Prompts | Output Produced |
| :---: | :--- | :--- | :--- |
| **`1`** | Local `.apk` / file | Enter file path, choose `[1] Hash Lookup` or `[2] Direct Upload`, optionally allow upload if unknown, optional `.html` filename. | Terminal Security Report (`CRITICAL`/`MALICIOUS`/`SUSPICIOUS`/`CLEAN`), detection bars, SHA-256/MD5, saved HTML report. |
| **`2`** | Phone + USB Debugging (`adb`) | Choose scope (`user`/`all`/`system`), scan mode (`Hash` or `Direct Upload`), optional interactive app picker, optional `.html` filename. Prompts to upload any `unknown` APKs after scan. | Live tree verdicts per APK, terminal summary dashboard, saved `.apk` buckets (`shinra_output/apks/`), `.json` + `.html` reports. |
| **`3`** | Phone + USB Debugging (`adb`) | Same as **`2`**, except hashes APKs directly on the phone (`sha256sum` / `exec-out`) without saving APKs locally. | Fast scan summary + `.json` &amp; `.html` reports (no local APK copies stored). |
| **`4`** | Phone + USB Debugging (`adb`) | Queries `adb devices` and device properties immediately. | Terminal table: Serial, State (`device`/`unauthorized`), Model, Manufacturer, Android version, SDK. |
| **`5`** | Phone + USB Debugging (`adb`) | Choose scope (`all`/`user`/`system`). | Numbered package table with forensic category (`installed`/`system`/`uninstalled`) and launcher/status notes. |
| **`6`** | Phone + USB Debugging (`adb`) | Choose scope (`user`/`all`/`system`) and app picker. Skips VirusTotal completely. | Extracted APKs sorted by category + collection summary + `.json`/`.html` inventory reports. |
| **`7`** | Previous `scan` / `pull` cache | Re-runs VirusTotal lookup on the last collected APKs (`shinra_cache/last_scan.json`). Prompts for unknown uploads if found. | Updated verdicts in terminal + refreshed `.json` &amp; `.html` reports. |
| **`8`** | None *(after any file scan)* | Reads local file scan history. | Terminal table showing Timestamp, File, SHA-256, Risk verdict, and Engine ratio. |
| **`9`** | None | Displays active VirusTotal key readiness and module overview. | Feature catalog table + armed API key count banner. |
| **`10`** | Previous scan with `unknown` APKs | Lists all APKs marked `unknown` in your last scan, asks `[y/N]`, then directly uploads &amp; rescans them on VirusTotal (re-extracting via ADB if needed). | Updated terminal verdicts + regenerated `.json` &amp; `.html` reports. |
| **`11`** | None | Prints the complete CLI &amp; Interactive Menu command reference (`help`). | Formatted terminal command guide tables. |
| **`0`** | None | Exits SHINRA DroidX cleanly. | Clean exit. |

### 4. Direct CLI Commands Reference (`python shinra_droidx.py <command>`)

| Command | Requires | Purpose &amp; Example Usage | Output Produced |
| :--- | :--- | :--- | :--- |
| **`gui`** | GUI deps (`pywebview`) | Launch the desktop window: `python shinra_droidx.py gui` | Opens native dark-crimson Desktop GUI. |
| **`help [cmd]`** | None | Show full CLI guide or deep-dive one command: `python shinra_droidx.py help scan` | Formatted CLI menu/command reference or command flags. |
| **`devices`** | Phone + `adb` | Check USB phone visibility: `python shinra_droidx.py devices` | Connected device table (Serial, Model, Android, SDK). |
| **`apps`** | Phone + `adb` | List installed apps: `python shinra_droidx.py apps --only user` | Numbered app inventory &amp; forensic bucket breakdown. |
| **`scan`** | Phone + `adb` + VT keys | Full device scan: `python shinra_droidx.py scan --only user --pick -o report.html` | Extracted APKs (unless `--no-extract`), live tree verdicts, terminal dashboard, `.json` + `.html` report. |
| **`pull`** *(alias: `extract`)* | Phone + `adb` | Extract &amp; hash APKs only (offline): `python shinra_droidx.py pull --only user` | Categorized local APKs under `shinra_output/apks/` + inventory `.json`/`.html` report. |
| **`scan-file <path>`** | Local file + VT keys | Scan local APK/binary: `python shinra_droidx.py scan-file app.apk -o out.html` | SHA-256/MD5 hashes, risk level, flagged AV signatures, saved HTML report. |
| **`analyze`** | Previous scan + VT keys | Re-scan last collection on VT: `python shinra_droidx.py analyze --upload` | Updated VirusTotal verdicts + regenerated `.json`/`.html` reports. |
| **`upload-unknown`** | Previous scan (`unknown` APKs) | Directly upload &amp; rescan unknown APKs: `python shinra_droidx.py upload-unknown --yes` | Uploads only `unknown` APKs, updates `last_scan.json`, regenerates reports. |
| **`report`** | Previous scan | Rebuild reports offline: `python shinra_droidx.py report -o clean.html` | Fresh HTML &amp; JSON reports without calling ADB or VirusTotal. |
| **`history`** | None | View past local file scans: `python shinra_droidx.py history` | Terminal history table of scanned files and risk status. |
| **`features`** | None | Inspect modules &amp; key count: `python shinra_droidx.py features` | Feature breakdown + armed API key status. |

### 5. Essential Flags for Deep-Dive Usage
- **Scope & Selection**: `--only {all,user,system}` filters app type; `--pick` lets you select apps by number/range (e.g. `1-5, 8` or `first 10` or `all`); `--package com.example.app` targets one package; `--limit N` / `--skip N` slices batches.
- **Acquisition Mode**: `--root` / `--non-root` forces root or standard ADB shell (default is `auto`); `--no-extract` hashes directly on device without saving APKs; `--flat` disables category folders.
- **Scan Mode & Uploads**: `--scan-mode hash` (default SHA-256/MD5 lookup) vs `--scan-mode direct_upload` (uploads APK files directly to VirusTotal); `--upload --yes` allows uploading unknown samples automatically without interactive prompt; `--no-cache` bypasses cached VT results.
- **IP Proxy & Output**: `--proxy http://127.0.0.1:8080` or `--proxy socks5h://127.0.0.1:9050` (repeatable) rotates proxy IPs; `-o report.html` saves a custom interactive HTML report (or `-o log.txt` saves both plain-text log + HTML); `--plain` / `--no-anim` disables ANSI colors/animations for scripting.

---

## Standalone Executables (Optional)

- **Windows (`.exe`)**: `.\packaging\build_windows.ps1` → `dist\SHINRA_DroidX.exe`
- **Linux / macOS**: `./packaging/build_unix.sh` → `dist/SHINRA_DroidX`

---

## Project Structure & Testing

```text
SHINRA_DroidX/
├── shinra_droidx.py          # CLI / animated crimson TUI entry point
├── shinra_gui.py             # Native Desktop GUI entry point (pywebview + FastAPI)
├── requirements.txt          # Cross-platform Python dependencies
├── install.ps1 / uninstall.ps1   # Windows installer & uninstaller
├── install.sh  / uninstall.sh    # Linux / macOS installer & uninstaller
├── docs/                     # Red logo.svg & GUI/CLI screenshots
├── packaging/                # PyInstaller specs for Windows, Linux & macOS
├── shinra_modules/           # Core ADB, hashing, VirusTotal, proxy, service & Web UI
└── tests/
    └── test_shinra_droidx.py # Automated unit & integration test suite
```

Run the automated test suite:
```bash
python -m unittest tests/test_shinra_droidx.py -v
```
