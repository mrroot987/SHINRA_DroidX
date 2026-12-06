"""ADB wrapper: discovery, device listing, full device props, hybrid root detection."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from collections import namedtuple

Result = namedtuple("Result", "rc out err")
Device = namedtuple("Device", "serial state extras")


class AdbError(Exception):
    pass


def find_adb(configured: str = "auto") -> str:
    """Locate the adb executable (PATH, SDK env vars, common install dirs)."""
    if configured and configured != "auto":
        p = shutil.which(configured) or (configured if os.path.isfile(configured) else None)
        if p:
            return p
        raise AdbError(f"adb not found at configured path: {configured}")
    p = shutil.which("adb")
    if p:
        return p
    exe = "adb.exe" if os.name == "nt" else "adb"
    cands = []
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(var):
            cands.append(os.path.join(os.environ[var], "platform-tools", exe))
    if os.name == "nt":
        cands.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", exe))
    else:
        cands += [
            "/usr/bin/adb",
            "/usr/lib/android-sdk/platform-tools/adb",
            "/opt/homebrew/bin/adb",
            "/usr/local/bin/adb",
            os.path.expanduser("~/Android/Sdk/platform-tools/adb"),
            os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
        ]
    for c in cands:
        if os.path.isfile(c):
            return c
    raise AdbError(
        "adb not found. Install Android platform-tools and add it to PATH, or pass --adb PATH."
    )


def list_devices(adb_path: str):
    try:
        p = subprocess.run([adb_path, "devices", "-l"], capture_output=True, timeout=45)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise AdbError(f"cannot run adb: {e}")
    out = p.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    devs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or line.startswith(("*", "List of")):
            continue
        extras = dict(x.split(":", 1) for x in parts[2:] if ":" in x)
        devs.append(Device(parts[0], parts[1], extras))
    return devs


def pick_device(devices, serial=None) -> Device:
    if serial:
        for d in devices:
            if d.serial == serial:
                if d.state != "device":
                    raise AdbError(f"device {serial} is '{d.state}' (accept USB debugging prompt / reconnect).")
                return d
        raise AdbError(f"device {serial} not found. Run: python shinra_droidx.py devices")
    ready = [d for d in devices if d.state == "device"]
    if len(ready) == 1:
        return ready[0]
    if len(ready) > 1:
        raise AdbError("multiple devices connected; choose one with --serial SERIAL.")
    bad = [d for d in devices if d.state != "device"]
    if bad:
        raise AdbError(
            f"device {bad[0].serial} is '{bad[0].state}'. Unlock it and accept 'Allow USB debugging'."
        )
    raise AdbError("no Android device found. Enable USB debugging and connect the device.")


class Adb:
    def __init__(self, path: str, serial: str = None, timeout: int = 60):
        self.path = path
        self.serial = serial
        self.timeout = timeout
        self.su_style = None  # None | "adbd" | "-c" | "0"

    def base(self):
        return [self.path] + (["-s", self.serial] if self.serial else [])

    def run(self, args, timeout=None) -> Result:
        try:
            p = subprocess.run(self.base() + list(args), capture_output=True, timeout=timeout or self.timeout)
        except FileNotFoundError:
            raise AdbError(f"adb executable not found: {self.path}")
        except subprocess.TimeoutExpired:
            raise AdbError(f"adb {args[0]} timed out")
        dec = lambda b: b.decode("utf-8", "replace").replace("\r\n", "\n")
        return Result(p.returncode, dec(p.stdout), dec(p.stderr))

    def wrap_su(self, cmd: str) -> str:
        if self.su_style == "-c":
            return "su -c " + shlex.quote(cmd)
        if self.su_style == "0":
            return "su 0 sh -c " + shlex.quote(cmd)
        return cmd

    def sh(self, cmd: str, root: bool = False, timeout=None) -> Result:
        return self.run(["shell", self.wrap_su(cmd) if root else cmd], timeout=timeout)

    def device_info(self) -> dict:
        r = self.sh("getprop")
        props = dict(re.findall(r"^\[([^\]]+)\]: \[(.*)\]$", r.out, re.M))
        g = lambda k: props.get(k, "")
        return {
            "serial": self.serial,
            "manufacturer": g("ro.product.manufacturer"),
            "model": g("ro.product.model"),
            "device": g("ro.product.device"),
            "android_version": g("ro.build.version.release"),
            "sdk": g("ro.build.version.sdk"),
            "security_patch": g("ro.build.version.security_patch"),
            "abi": g("ro.product.cpu.abi"),
            "build_type": g("ro.build.type"),
            "fingerprint": g("ro.build.fingerprint"),
        }

    def detect_root(self) -> dict:
        """Try adbd-root, then `su -c`, then `su 0`."""
        info = {"available": False, "method": None, "detail": ""}
        try:
            r = self.sh("id", timeout=15)
            if re.search(r"uid=0\b", r.out):
                self.su_style = "adbd"
                return {"available": True, "method": "adbd (shell already uid 0)", "detail": r.out.strip()}
            for style, probe in (("-c", "su -c id"), ("0", "su 0 id")):
                r = self.run(["shell", probe], timeout=25)
                if re.search(r"uid=0\b", r.out):
                    self.su_style = style
                    return {
                        "available": True,
                        "method": f"su ({probe.split(' id')[0]})",
                        "detail": r.out.strip(),
                    }
                info["detail"] = ((r.out + r.err).strip() or f"exit code {r.rc}")[:200]
        except AdbError as e:
            info["detail"] = str(e)
        return info
