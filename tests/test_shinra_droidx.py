"""Automated unit & mock-server tests for SHINRA DroidX."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

import shinra_droidx  # noqa: E402
from shinra_modules import analyzer, reporter  # noqa: E402
from shinra_modules.config import DEFAULTS, compute_hashes, deep_merge, resolve_vt_keys  # noqa: E402
from shinra_modules.discovery import classify_forensic_bucket, component_type  # noqa: E402
from shinra_modules.ui import ShinraUI  # noqa: E402
from shinra_modules.virustotal import VTClient  # noqa: E402


class _MockVT:
    seen_keys = []
    known = {}
    analyses = {}
    upload_count = 0

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, payload, headers=None):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length) if length else b""
            key = self.headers.get("x-apikey")
            _MockVT.seen_keys.append(key)
            if self.path == "/api/v3/files":
                _MockVT.upload_count += 1
                aid = f"mock-aid-{_MockVT.upload_count}"
                # Extract uploaded file payload between multipart headers and boundary
                mal, sus, und = 2, 0, 18
                _MockVT.analyses[aid] = (mal, sus, und)
                # Try matching any known uploadedsha trigger in body
                m = re.search(rb"\r\n\r\n(.*?)\r\n--shinra", raw_body, re.S)
                if m:
                    sha = hashlib.sha256(m.group(1)).hexdigest()
                    _MockVT.known[sha] = (mal, sus, und)
                return self._send(200, {"data": {"id": aid}})
            return self._send(404, {})

        def do_GET(self):
            key = self.headers.get("x-apikey")
            _MockVT.seen_keys.append(key)
            if key == "badkey":
                return self._send(401, {"error": {"code": "WrongCredentialsError"}})
            if key == "ratelimited":
                return self._send(429, {"error": {"code": "TooManyRequestsError"}}, {"Retry-After": "1"})
            ma = re.match(r"/api/v3/analyses/([^/]+)$", self.path)
            if ma:
                aid = ma.group(1)
                if aid not in _MockVT.analyses:
                    return self._send(404, {})
                mal, sus, und = _MockVT.analyses[aid]
                res = {f"AV{i}": {"category": "malicious", "result": "Android.Trojan"} for i in range(mal)}
                res.update({f"Ok{i}": {"category": "undetected", "result": None} for i in range(und)})
                return self._send(
                    200,
                    {
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "stats": {"malicious": mal, "suspicious": sus, "undetected": und, "harmless": 0},
                                "results": res,
                                "date": 1760000000,
                            }
                        }
                    },
                )
            m = re.match(r"/api/v3/files/([0-9a-f]{64})$", self.path)
            if not m:
                return self._send(404, {})
            sha = m.group(1)
            if sha not in _MockVT.known:
                return self._send(404, {"error": {"code": "NotFoundError"}})
            mal, sus, und = _MockVT.known[sha]
            res = {f"AV{i}": {"category": "malicious", "result": "Android.Trojan"} for i in range(mal)}
            res.update({f"Sus{i}": {"category": "suspicious", "result": "PUA"} for i in range(sus)})
            res.update({f"Ok{i}": {"category": "undetected", "result": None} for i in range(und)})
            return self._send(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": mal, "suspicious": sus, "undetected": und, "harmless": 0},
                            "last_analysis_results": res,
                            "last_analysis_date": 1760000000,
                            "type_description": "Android",
                            "popular_threat_classification": {"suggested_threat_label": "trojan.android/fake"},
                        }
                    }
                },
            )


class ShinraDroidXTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockVT.Handler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_hash_converter_and_classifications(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.apk"
            payload = b"PK\x03\x04shinra-test-payload"
            p.write_bytes(payload)
            sha, md5 = compute_hashes(p)
            self.assertEqual(sha, hashlib.sha256(payload).hexdigest())
            self.assertEqual(md5, hashlib.md5(payload).hexdigest())

        self.assertEqual(component_type("base.apk"), "base")
        self.assertEqual(component_type("split_config.arm64_v8a.apk"), "abi")
        self.assertEqual(component_type("split_config.en.apk"), "language")
        self.assertEqual(classify_forensic_bucket(True, True, False, "/data/app/x"), "uninstalled")
        self.assertEqual(classify_forensic_bucket(False, True, False, "/data/app/x"), "installed")
        self.assertEqual(classify_forensic_bucket(False, False, True, "/system/app/x"), "system")

    def test_multi_key_failover_and_report(self):
        _MockVT.seen_keys.clear()
        payload = b"PK\x03\x04malware-sample"
        sha = hashlib.sha256(payload).hexdigest()
        _MockVT.known[sha] = (3, 1, 20)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = deep_merge(
                DEFAULTS,
                {
                    "cache_dir": str(td_path / "cache"),
                    "output_dir": str(td_path / "out"),
                    "virustotal": {"api_base": f"http://127.0.0.1:{self.port}/api/v3", "requests_per_minute": 60},
                },
            )
            client = VTClient(cfg, td_path / "cache", ["badkey", "ratelimited", "goodkey"], sleep=lambda _: None)
            res = client.lookup(sha)
            self.assertTrue(res["found"])
            self.assertEqual(res["malicious"], 3)
            self.assertEqual(_MockVT.seen_keys, ["badkey", "ratelimited", "goodkey"])

            # Verify report HTML/JSON generation
            scan = {
                "tool": "SHINRA DroidX",
                "version": "1.0.0",
                "started": "2026-12-05T14:00:00+00:00",
                "finished": "2026-12-05T14:01:00+00:00",
                "device": {"serial": "EMU5554", "manufacturer": "Google", "model": "Pixel", "android_version": "14", "sdk": "34"},
                "root": {"available": False, "method": None},
                "mode": "auto",
                "no_extract": False,
                "users": [{"id": 0, "name": "Owner"}],
                "warnings": [],
                "apps": [
                    {
                        "package": "com.evil.demo",
                        "name": "Evil Demo",
                        "version_name": "1.0",
                        "version_code": "1",
                        "category": "user",
                        "forensic_category": "installed",
                        "enabled": True,
                        "selected": True,
                    }
                ],
                "processes": {"items": [{"pid": "101", "user": "u0_a1", "name": "com.evil.demo", "package": "com.evil.demo"}], "note": ""},
                "apks": [
                    {
                        "package": "com.evil.demo",
                        "file": "base.apk",
                        "component": "base",
                        "forensic_category": "installed",
                        "size": len(payload),
                        "sha256": sha,
                        "status": "downloaded",
                    }
                ],
                "vt": {"enabled": True, "results": {sha: res}, "notes": []},
            }
            analyzer.apply_verdicts(scan["apks"], scan["vt"]["results"])
            paths = reporter.write_reports(scan, td_path / "out" / "reports", cfg)
            self.assertTrue(Path(paths["json"]).is_file())
            self.assertTrue(Path(paths["html"]).is_file())
            html_txt = Path(paths["html"]).read_text(encoding="utf-8")
            self.assertIn("SHINRA DroidX", html_txt)
            self.assertIn("com.evil.demo", html_txt)

    def test_scan_file_cli_and_tee_log(self):
        payload = b"PK\x03\x04local-file-test"
        sha = hashlib.sha256(payload).hexdigest()
        _MockVT.known[sha] = (6, 0, 50)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sample = td_path / "test_sample.apk"
            sample.write_bytes(payload)
            cfg_file = td_path / "cfg.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "cache_dir": str(td_path / "cache"),
                        "output_dir": str(td_path / "out"),
                        "virustotal": {
                            "api_base": f"http://127.0.0.1:{self.port}/api/v3",
                            "api_key": "goodkey",
                            "requests_per_minute": 60,
                        },
                    }
                ),
                encoding="utf-8",
            )
            log_file = td_path / "scan_log.txt"
            rc = shinra_droidx.main(
                ["scan-file", str(sample), "--config", str(cfg_file), "--plain", "--no-anim", "-o", str(log_file)]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(log_file.is_file())
            auto_html = td_path / "scan_log.html"
            self.assertTrue(auto_html.is_file())
            html_content = auto_html.read_text(encoding="utf-8")
            self.assertIn("CRITICAL", html_content)
            self.assertIn(sha, html_content)
            txt = log_file.read_text(encoding="utf-8")
            self.assertIn("SHINRA DroidX", txt)
            self.assertIn("CRITICAL", txt)
            self.assertIn(sha, txt)

            hist = analyzer.load_history(td_path / "cache")
            self.assertEqual(len(hist), 1)
            self.assertEqual(hist[0]["risk"], "CRITICAL")

            feat_html = td_path / "features.html"
            rc2 = shinra_droidx.main(["features", "--plain", "--no-anim", "-o", str(feat_html)])
            self.assertEqual(rc2, 0)
            self.assertTrue(feat_html.is_file())
            self.assertIn("Hash Converter", feat_html.read_text(encoding="utf-8"))

    def test_resolve_vt_keys_ignores_placeholders(self):
        cfg = {"virustotal": {"api_key": "PASTE_YOUR_KEY", "api_key_env": "VT_API_KEY"}}
        self.assertEqual(resolve_vt_keys(cfg, ["YOUR_KEY_HERE", "abc123"]), ["abc123"])

    def test_adaptive_single_vs_parallel_keys_and_proxies(self):
        from shinra_modules.config import resolve_vt_proxies

        shas = []
        for i in range(5):
            s = hashlib.sha256(f"apk-{i}".encode()).hexdigest()
            _MockVT.known[s] = (0, 0, 10)
            shas.append(s)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = deep_merge(
                DEFAULTS,
                {
                    "cache_dir": str(td_path / "cache"),
                    "virustotal": {"api_base": f"http://127.0.0.1:{self.port}/api/v3", "requests_per_minute": 60},
                },
            )
            ui = ShinraUI(plain=True, animate=False)
            keys = ["k1", "k2", "k3"]

            # 1) Small batch (<=3): uses single key
            _MockVT.seen_keys.clear()
            c_small = VTClient(cfg, td_path / "cache", keys, sleep=lambda _: None)
            recs_small = [{"package": f"p{i}", "file": "base.apk", "sha256": shas[i]} for i in range(2)]
            analyzer.run_vt(c_small, recs_small, ui, tree_stream=False)
            self.assertEqual(set(_MockVT.seen_keys), {"k1"})

            # 2) Large batch (>=4): fires all keys in parallel
            _MockVT.seen_keys.clear()
            c_big = VTClient(cfg, td_path / "cache", keys, sleep=lambda _: None)
            c_big.use_cache = False
            recs_big = [{"package": f"p{i}", "file": "base.apk", "sha256": shas[i]} for i in range(5)]
            analyzer.run_vt(c_big, recs_big, ui, tree_stream=False)
            self.assertEqual(set(_MockVT.seen_keys), {"k1", "k2", "k3"})

            # 3) Proxy normalization & failover rotation
            plist = resolve_vt_proxies(cfg, ["127.0.0.1:8080"], ["socks5h://127.0.0.1:9050"])
            self.assertEqual(plist, ["socks5h://127.0.0.1:9050", "http://127.0.0.1:8080"])
            c_proxy = VTClient(cfg, td_path / "cache", keys, proxies=plist)
            self.assertEqual(c_proxy._pick_proxy()[1]["http"], "socks5h://127.0.0.1:9050")
            self.assertEqual(c_proxy._pick_proxy()[1]["http"], "http://127.0.0.1:8080")
            # Cooldown dead proxy -> skips dead proxy on next pick
            c_proxy._proxy_cooldown["socks5h://127.0.0.1:9050"] = 9e12
            self.assertEqual(c_proxy._pick_proxy()[1]["http"], "http://127.0.0.1:8080")

            # 4) Built-in vault keys loaded for execution but never leaked in GUI settings/dashboard
            from shinra_modules import config as cfg_mod, service
            from shinra_modules._vault import get_builtin_keys
            exec_keys = cfg_mod.resolve_execution_vt_keys(cfg)
            builtin = get_builtin_keys()
            self.assertEqual(len(builtin), 3)
            for bk in builtin:
                self.assertIn(bk, exec_keys)
            pub = service.get_settings_public(cfg)
            dash = service.get_dashboard_summary(cfg)
            for bk in builtin:
                self.assertNotIn(bk, json.dumps(pub))
                self.assertNotIn(bk[:4], json.dumps(pub.get("keys_masked", [])))
                self.assertNotIn(bk, json.dumps(dash))

    def test_service_layer_scan_and_settings(self):
        from unittest.mock import patch
        from shinra_modules import config as cfg_mod, service

        known_payload = b"PK\x03\x04service-known"
        known_sha = hashlib.sha256(known_payload).hexdigest()
        _MockVT.known[known_sha] = (2, 0, 40)
        unknown_payload = b"PK\x03\x04service-unknown-sample"

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            known_file = td_path / "known.apk"
            known_file.write_bytes(known_payload)
            unknown_file = td_path / "unknown.apk"
            unknown_file.write_bytes(unknown_payload)

            with patch.object(cfg_mod, "ROOT", td_path):
                # Settings store masks keys and never returns raw key values
                pub = service.update_settings(
                    {
                        "api_keys": ["goodkey1234567890"],
                        "mode": "nonroot",
                        "workers": 4,
                        "proxies": ["http://127.0.0.1:8888"],
                    }
                )
                self.assertEqual(pub["keys_count"], 1)
                self.assertEqual(pub["keys_masked"], ["good...7890"])
                self.assertNotIn("goodkey1234567890", json.dumps(pub))
                self.assertEqual(pub["mode"], "nonroot")
                self.assertEqual(pub["workers"], 4)

                cfg = deep_merge(
                    cfg_mod.load_config(),
                    {
                        "cache_dir": str(td_path / "cache"),
                        "output_dir": str(td_path / "out"),
                        "virustotal": {
                            "api_base": f"http://127.0.0.1:{self.port}/api/v3",
                            "api_key": "goodkey",
                            "proxies": [],
                            "requests_per_minute": 60,
                        },
                    },
                )

                events = []
                res = service.scan_local_file(known_file, cfg, emit=events.append)
                self.assertEqual(res["status"], "completed")
                self.assertEqual(res["risk"], "MALICIOUS")
                self.assertTrue(Path(res["html_path"]).is_file())
                ev_types = {e["type"] for e in events}
                self.assertIn("stage", ev_types)
                self.assertIn("log", ev_types)
                self.assertIn("complete", ev_types)

                # Unknown hash without upload_authorised must prompt rather than auto-upload
                events2 = []
                res2 = service.scan_local_file(unknown_file, cfg, upload_authorised=False, emit=events2.append)
                self.assertEqual(res2["status"], "needs_upload_confirmation")
                self.assertTrue(any(e["type"] == "upload_confirmation_required" for e in events2))

                reports = service.list_reports(cfg)
                self.assertEqual(len(reports), 1)
                self.assertEqual(len(service.get_history(cfg)), 1)

    def test_service_collect_and_scan_with_mock_adb(self):
        from unittest.mock import patch
        from shinra_modules import config as cfg_mod, service

        fake_sha = hashlib.sha256(b"PK\x03\x04mock-device-apk").hexdigest()
        _MockVT.known[fake_sha] = (1, 0, 30)

        class FakeAdb:
            path = "fake-adb"
            serial = "EMU-MOCK"
            su_style = None

            def device_info(self):
                return {"serial": "EMU-MOCK", "manufacturer": "Fake", "model": "MockPhone", "android_version": "14", "sdk": "34"}

            def detect_root(self):
                return {"available": False, "method": None, "detail": "mock non-root"}

        fake_apps = [
            {
                "package": "com.mock.app",
                "name": "Mock App",
                "version_name": "1.0",
                "version_code": "1",
                "category": "user",
                "forensic_category": "installed",
                "updated_system": False,
                "preinstalled": False,
                "enabled": True,
                "hidden_from_launcher": False,
                "users": [0],
                "base_path": "/data/app/com.mock.app/base.apk",
            }
        ]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cfg = deep_merge(
                DEFAULTS,
                {
                    "cache_dir": str(td_path / "cache"),
                    "output_dir": str(td_path / "out"),
                    "virustotal": {
                        "api_base": f"http://127.0.0.1:{self.port}/api/v3",
                        "api_key": "goodkey",
                        "requests_per_minute": 60,
                    },
                },
            )
            events = []
            with (
                patch("shinra_modules.service._connect", return_value=FakeAdb()),
                patch("shinra_modules.discovery.discover", return_value=(fake_apps, [{"id": 0, "name": "Owner"}], [])),
                patch("shinra_modules.discovery.collect_paths", return_value={"com.mock.app": {"paths": ["/data/app/com.mock.app/base.apk"], "error": None}}),
                patch("shinra_modules.discovery.list_processes", return_value=([], "")),
                patch(
                    "shinra_modules.extractor.run_extraction",
                    return_value=[
                        {
                            "package": "com.mock.app",
                            "file": "base.apk",
                            "device_path": "/data/app/com.mock.app/base.apk",
                            "component": "base",
                            "forensic_category": "installed",
                            "size": 1234,
                            "sha256": fake_sha,
                            "md5": "0" * 32,
                            "status": "device_only",
                            "method": "shell",
                            "local_path": None,
                            "verified": "sha256-computed-on-device",
                            "error": None,
                            "attempts": 0,
                        }
                    ],
                ),
            ):
                res = service.collect_and_scan(
                    cfg, selected_packages=["com.mock.app"], no_extract=True, run_vt=True, emit=events.append
                )

            self.assertEqual(res["stats"]["verdicts"]["malicious"], 1)
            self.assertTrue(Path(res["paths"]["html"]).is_file())
            self.assertTrue(any(e["type"] == "tree_apk" for e in events))
            self.assertTrue(any(e["type"] == "complete" for e in events))

    def test_fastapi_endpoints_and_websocket(self):
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from shinra_modules import config as cfg_mod, server

        sample_bytes = b"PK\x03\x04fastapi-ws-sample"
        sample_sha = hashlib.sha256(sample_bytes).hexdigest()
        _MockVT.known[sample_sha] = (0, 1, 35)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "config").mkdir(parents=True, exist_ok=True)
            (td_path / "config" / "local.json").write_text(
                json.dumps(
                    {
                        "cache_dir": str(td_path / "cache"),
                        "output_dir": str(td_path / "out"),
                        "virustotal": {
                            "api_base": f"http://127.0.0.1:{self.port}/api/v3",
                            "api_keys": ["goodkey"],
                            "requests_per_minute": 60,
                        },
                    }
                ),
                encoding="utf-8",
            )

            with patch.object(cfg_mod, "ROOT", td_path):
                client = TestClient(server.create_app())
                self.assertEqual(client.get("/").status_code, 200)
                self.assertEqual(client.get("/api/health").json()["status"], "ok")
                self.assertGreaterEqual(len(client.get("/api/features").json()["features"]), 7)

                dash = client.get("/api/dashboard").json()
                self.assertEqual(dash["keys_count"], 1)

                # Settings update & masking
                put = client.put("/api/settings", json={"add_api_key": "secretkey_998877", "mode": "nonroot"})
                self.assertEqual(put.status_code, 200)
                body = put.json()
                self.assertNotIn("secretkey_998877", json.dumps(body))
                self.assertEqual(body["mode"], "nonroot")

                # Reset to valid mock key and upload temp file
                client.put("/api/settings", json={"api_keys": ["goodkey"]})
                up = client.post("/api/upload-temp", files={"file": ("demo.apk", sample_bytes, "application/octet-stream")})
                self.assertEqual(up.status_code, 200)
                staged = up.json()
                self.assertEqual(staged["sha256"], sample_sha)

                # Stream scan-file over WebSocket
                ws_msgs = []
                with client.websocket_connect("/ws/scan-file") as ws:
                    ws.send_text(json.dumps({"token": staged["token"], "upload_authorised": False}))
                    while True:
                        msg = ws.receive_json()
                        ws_msgs.append(msg)
                        if msg["type"] in ("result", "error"):
                            break

                result_msg = next(m for m in ws_msgs if m["type"] == "result")
                self.assertEqual(result_msg["data"]["risk"], "SUSPICIOUS")

                # Verify report listing + path traversal guard
                rlist = client.get("/api/reports").json()["items"]
                self.assertEqual(len(rlist), 1)
                self.assertEqual(client.get(f"/api/reports/view?name={rlist[0]['name']}").status_code, 200)
                self.assertEqual(client.get("/api/reports/view?name=../../etc/passwd").status_code, 404)

    def test_direct_upload_mode_and_unknown_apk_rescan(self):
        from unittest.mock import patch
        from fastapi.testclient import TestClient
        from shinra_modules import config as cfg_mod, service, server

        direct_bytes = b"PK\x03\x04direct-upload-sample"
        unk_bytes = b"PK\x03\x04unknown-apk-to-rescan"
        unk_sha = hashlib.sha256(unk_bytes).hexdigest()
        clean_sha = hashlib.sha256(b"clean").hexdigest()
        _MockVT.known[clean_sha] = (0, 0, 40)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "config").mkdir(parents=True, exist_ok=True)
            (td_path / "config" / "local.json").write_text(
                json.dumps(
                    {
                        "cache_dir": str(td_path / "cache"),
                        "output_dir": str(td_path / "out"),
                        "virustotal": {
                            "api_base": f"http://127.0.0.1:{self.port}/api/v3",
                            "api_keys": ["goodkey"],
                            "poll_interval_seconds": 0,
                            "poll_max_minutes": 1,
                            "requests_per_minute": 60,
                        },
                    }
                ),
                encoding="utf-8",
            )
            direct_apk = td_path / "direct.apk"
            direct_apk.write_bytes(direct_bytes)
            unk_apk = td_path / "unknown_app.apk"
            unk_apk.write_bytes(unk_bytes)

            with patch.object(cfg_mod, "ROOT", td_path):
                cfg = cfg_mod.load_config()
                res_direct = service.scan_local_file(direct_apk, cfg, scan_mode="direct_upload")
                self.assertEqual(res_direct["status"], "completed")
                self.assertEqual(res_direct["scan_mode"], "direct_upload")
                self.assertEqual(res_direct["malicious"], 2)

                # Seed last_scan.json with 1 unknown + 1 undetected APK
                scan = {
                    "tool": "SHINRA DroidX",
                    "version": "1.0.0",
                    "started": "2026-12-06T00:00:00+00:00",
                    "finished": "2026-12-06T00:01:00+00:00",
                    "device": {"serial": "MOCKDEV", "manufacturer": "Google", "model": "Pixel", "android_version": "14", "sdk": "34"},
                    "root": {"available": False, "method": None},
                    "mode": "nonroot",
                    "no_extract": False,
                    "users": [{"id": 0, "name": "Owner"}],
                    "warnings": [],
                    "apps": [
                        {"package": "com.unk.app", "name": "Unk", "version_name": "1.0", "category": "user", "forensic_category": "installed", "selected": True},
                        {"package": "com.ok.app", "name": "Ok", "version_name": "1.0", "category": "user", "forensic_category": "installed", "selected": True},
                    ],
                    "processes": {"items": [], "note": ""},
                    "apks": [
                        {
                            "package": "com.unk.app",
                            "file": "base.apk",
                            "component": "base",
                            "forensic_category": "installed",
                            "size": len(unk_bytes),
                            "sha256": unk_sha,
                            "status": "downloaded",
                            "local_path": str(unk_apk),
                            "verdict": "unknown",
                        },
                        {
                            "package": "com.ok.app",
                            "file": "base.apk",
                            "component": "base",
                            "forensic_category": "installed",
                            "size": 5,
                            "sha256": clean_sha,
                            "status": "downloaded",
                            "verdict": "undetected",
                        },
                    ],
                    "vt": {"enabled": True, "results": {clean_sha: {"found": True, "analyzed": True, "malicious": 0, "suspicious": 0}}, "notes": []},
                }
                (td_path / "cache").mkdir(parents=True, exist_ok=True)
                cfg_mod.write_json(service.last_scan_path(cfg), scan)

                client = TestClient(server.create_app())
                unk_info = client.get("/api/unknown-apks").json()
                self.assertEqual(unk_info["unknown_count"], 1)
                self.assertEqual(unk_info["items"][0]["package"], "com.unk.app")

                ws_msgs = []
                with client.websocket_connect("/ws/upload-unknown") as ws:
                    ws.send_text(json.dumps({"sha256s": [unk_sha]}))
                    while True:
                        msg = ws.receive_json()
                        ws_msgs.append(msg)
                        if msg["type"] in ("result", "error"):
                            break
                res_msg = next(m for m in ws_msgs if m["type"] == "result")
                self.assertEqual(res_msg["data"]["unknown_count"], 0)
                self.assertEqual(res_msg["data"]["stats"]["verdicts"]["malicious"], 1)
                self.assertEqual(client.get("/api/unknown-apks").json()["unknown_count"], 0)

                # Native drag-drop local path flow over /ws/scan-file
                path_ws_msgs = []
                with client.websocket_connect("/ws/scan-file") as ws:
                    ws.send_text(json.dumps({"path": str(direct_apk), "scan_mode": "direct_upload"}))
                    while True:
                        msg = ws.receive_json()
                        path_ws_msgs.append(msg)
                        if msg["type"] in ("result", "error"):
                            break
                path_res = next(m for m in path_ws_msgs if m["type"] == "result")
                self.assertEqual(path_res["data"]["status"], "completed")
                self.assertEqual(path_res["data"]["malicious"], 2)



if __name__ == "__main__":
    unittest.main()
