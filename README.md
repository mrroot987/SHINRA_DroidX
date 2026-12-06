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

### 2. Common CLI Commands
```bash
# Launch animated crimson interactive menu
python shinra_droidx.py

# List connected Android devices & installed user apps
python shinra_droidx.py devices
python shinra_droidx.py apps --only user

# Scan connected phone (Hash Convert & Lookup — default)
python shinra_droidx.py scan --only user --pick -o device_report.html

# Scan connected phone with Direct APK Upload mode
python shinra_droidx.py scan --only user --scan-mode direct_upload

# Fast no-extract on-device hash scan
python shinra_droidx.py scan --only user --no-extract

# Directly upload & rescan APKs that returned "unknown" in the last scan
python shinra_droidx.py upload-unknown --yes

# Scan a single local APK / file (Hash Lookup or Direct Upload)
python shinra_droidx.py scan-file sample.apk -o sample_report.html
python shinra_droidx.py scan-file sample.apk --scan-mode direct_upload
```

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
