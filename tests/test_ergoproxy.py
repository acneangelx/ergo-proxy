"""Automated unit and integration tests for ErgoProxy (safe, isolated, no live registry/network changes)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import AppConfig, load_config, normalize_domain, normalize_domain_list, save_config  # noqa: E402
from src.pac_server import PacServer, generate_pac_script  # noqa: E402
from src.runtime_manager import RuntimeManager  # noqa: E402
from src.subscription import (  # noqa: E402
    build_xray_config,
    extract_server_ips,
    extract_vless_links,
    parse_vless_uri,
)
from src.updater import (  # noqa: E402
    ReleaseInfo,
    build_swap_script,
    check_for_update,
    download_update,
    is_newer_version,
    parse_sha256_text,
    parse_version,
)
from src.win_system import build_no_proxy_value  # noqa: E402
from src.zapret_runner import parse_strategy_bat, sync_ipset_exclude  # noqa: E402

XRAY_EXE = Path(os.environ.get("ERGO_XRAY_EXE", r"D:\Happ\core\xray.exe"))
ZAPRET_DIR = Path(os.environ.get("ERGO_ZAPRET_DIR", r"D:\Tools\zapret-discord-youtube-2.0.0"))
_NODE_WHICH = shutil.which("node")
NODE_EXE = Path(os.environ.get("ERGO_NODE_EXE") or _NODE_WHICH or r"D:\nodeJs\node.exe")

SYNTH_PBK = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"

SAMPLE_XHTTP = (
    "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:2053"
    "?encryption=none&extra=%7B%22mode%22%3A%22auto%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D"
    f"&fp=chrome&host=&mode=auto&path=%2F&pbk={SYNTH_PBK}"
    "&security=reality&sid=a1b2c3d4&sni=www.apple.com&spx=%2Fabc&type=xhttp#Germany-1"
)
SAMPLE_GRPC = (
    "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:2083"
    f"?encryption=none&fp=chrome&mode=gun&pbk={SYNTH_PBK}"
    "&security=reality&serviceName=grpc&sid=a1b2c3d4&sni=www.apple.com&spx=%2Fabc&type=grpc#Germany-2"
)
SAMPLE_RAW = (
    "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443"
    "?encryption=none&flow=xtls-rprx-vision&fp=chrome"
    f"&pbk={SYNTH_PBK}"
    "&security=reality&sid=deadbeef&sni=www.apple.com&spx=%2Fxyz&type=tcp#Germany-RAW"
)


class SubscriptionAndXrayTests(unittest.TestCase):
    def test_extract_base64_and_plain_links(self) -> None:
        raw_payload = f"{SAMPLE_XHTTP}\n{SAMPLE_GRPC}\n"
        b64_payload = base64.b64encode(raw_payload.encode("utf-8")).decode("ascii")
        # Strip padding to test missing '=' handling
        b64_unpadded = b64_payload.rstrip("=")
        extracted = extract_vless_links(b64_unpadded)
        self.assertEqual(extracted, [SAMPLE_XHTTP, SAMPLE_GRPC])
        self.assertEqual(extract_vless_links(raw_payload), [SAMPLE_XHTTP, SAMPLE_GRPC])

    def test_parse_vless_clears_flow_on_xhttp_and_grpc(self) -> None:
        xhttp_with_bad_flow = SAMPLE_XHTTP.replace("encryption=none", "encryption=none&flow=xtls-rprx-vision")
        node = parse_vless_uri(xhttp_with_bad_flow, tag="node-0")
        user = node["settings"]["vnext"][0]["users"][0]
        self.assertNotIn("flow", user)
        self.assertEqual(node["streamSettings"]["network"], "xhttp")
        self.assertEqual(node["streamSettings"]["xhttpSettings"]["mode"], "auto")

        raw_node = parse_vless_uri(SAMPLE_RAW, tag="node-0")
        self.assertEqual(raw_node["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision")
        self.assertEqual(raw_node["streamSettings"]["network"], "raw")

    def test_extract_server_ips(self) -> None:
        ips = extract_server_ips([SAMPLE_XHTTP, SAMPLE_GRPC])
        self.assertEqual(ips, ["198.51.100.10"])

    def test_xray_run_test_validates_all_configs(self) -> None:
        if not XRAY_EXE.is_file():
            self.skipTest(f"Missing {XRAY_EXE}")
        cases = [
            ("single-xhttp", [SAMPLE_XHTTP]),
            ("single-grpc", [SAMPLE_GRPC]),
            ("single-raw", [SAMPLE_RAW]),
            ("dual-xhttp-grpc-balancer", [SAMPLE_XHTTP, SAMPLE_GRPC]),
        ]
        for label, links in cases:
            with self.subTest(case=label):
                cfg = build_xray_config(links, socks_port=18808, http_port=18809)
                direct_domain_rules = [
                    r.get("domain", [])
                    for r in cfg["routing"]["rules"]
                    if r.get("outboundTag") == "direct" and "domain" in r
                ]
                self.assertTrue(direct_domain_rules)
                self.assertIn("domain:ucoz.com", direct_domain_rules[0])
                self.assertIn("domain:ru", direct_domain_rules[0])
                tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
                try:
                    json.dump(cfg, tmp, indent=2)
                    tmp.close()
                    res = subprocess.run(
                        [str(XRAY_EXE), "run", "-test", "-c", tmp.name],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=10,
                    )
                    combined = res.stdout + res.stderr
                    self.assertEqual(res.returncode, 0, msg=f"{label} failed:\n{combined}")
                    self.assertIn("Configuration OK", combined)
                finally:
                    if os.path.exists(tmp.name):
                        os.unlink(tmp.name)


class ZapretParserTests(unittest.TestCase):
    def test_all_24_strategies_parse_cleanly(self) -> None:
        if not ZAPRET_DIR.is_dir():
            self.skipTest(f"Missing {ZAPRET_DIR}")
        bats = sorted(ZAPRET_DIR.glob("general*.bat"))
        self.assertGreaterEqual(len(bats), 20)
        for bat in bats:
            with self.subTest(bat=bat.name):
                args = parse_strategy_bat(bat, ZAPRET_DIR)
                self.assertGreater(len(args), 10)
                self.assertTrue(any(a.startswith("--wf-tcp-out=") for a in args))
                for arg in args:
                    self.assertNotIn("%", arg, msg=f"Unexpanded variable in {bat.name}: {arg}")
                    # Validate file paths referenced by flags
                    for prefix in ("--lua-init=@", "--hostlist=", "--hostlist-exclude=", "--ipset=", "--ipset-exclude="):
                        if arg.startswith(prefix):
                            path_part = arg[len(prefix):]
                            resolved = (ZAPRET_DIR / "bin" / path_part).resolve()
                            self.assertTrue(
                                resolved.is_file(),
                                msg=f"{bat.name} references missing file: {path_part} -> {resolved}",
                            )

    def test_sync_ipset_exclude_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zdir = Path(td) / "zapret"
            out = sync_ipset_exclude(zdir, ["198.51.100.10", "198.51.100.10", "203.0.113.5/32"])
            lines = out.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines, ["203.0.113.113/32", "198.51.100.10/32", "203.0.113.5/32"])


class PacAndConfigTests(unittest.TestCase):
    def test_domain_normalization_and_config_roundtrip(self) -> None:
        self.assertEqual(normalize_domain("HTTPS://Example.COM:8443/path?x=1"), "example.com")
        self.assertEqual(normalize_domain("*.sub.test.org"), "sub.test.org")
        self.assertEqual(normalize_domain("  # comment"), "")
        cleaned = normalize_domain_list(["https://Notion.SO/foo", "notion.so", "*.Canva.com"])
        self.assertEqual(cleaned, ["notion.so", "canva.com"])

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(
                subscription_url="https://example.org/sub",
                cached_vless_links=[SAMPLE_XHTTP],
                zapret_strategy="general (ALT11)",
                autostart=False,
                proxy_antigravity=True,
                custom_domains=["notion.so"],
            )
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertEqual(loaded, cfg)

    def test_pac_routing_rules_with_nodejs_eval(self) -> None:
        pac_js = generate_pac_script(
            custom_domains=["notion.so", "medium.com"],
            server_ips=["198.51.100.10"],
            http_port=17809,
            socks_port=17808,
            proxy_enabled=True,
        )
        if not NODE_EXE.is_file():
            self.skipTest(f"Missing {NODE_EXE}")
        test_vectors = [
            ("claude.ai", "PROXY"),
            ("claudeusercontent.com", "PROXY"),
            ("api.anthropic.com", "PROXY"),
            ("gemini.google.com", "PROXY"),
            ("instagram.com", "PROXY"),
            ("scontent-arn2-1.cdninstagram.com", "PROXY"),
            ("open.spotify.com", "PROXY"),
            ("i.scdn.co", "PROXY"),
            ("heads-ak-spotify-com.akamaized.net", "PROXY"),
            ("soundcloud.com", "PROXY"),
            ("assets.web.soundcloud.cloud", "PROXY"),
            ("playback.media-streaming.soundcloud.cloud", "PROXY"),
            ("license.media-streaming.soundcloud.cloud", "PROXY"),
            ("a-v2.sndcdn.com", "PROXY"),
            ("js.datadome.co", "PROXY"),
            ("geo.captcha-delivery.com", "PROXY"),
            ("www.tiktok.com", "PROXY"),
            ("p16-sign-sg.tiktokcdn-eu.com", "PROXY"),
            ("x.com", "PROXY"),
            ("www.notion.so", "PROXY"),
            ("medium.com", "PROXY"),
            ("accounts.google.com", "PROXY"),
            ("www.gstatic.com", "PROXY"),
            ("lh3.googleusercontent.com", "PROXY"),
            ("redirector.gvt1.com", "PROXY"),
            ("gvt2.com", "PROXY"),
            ("play.google.com", "PROXY"),
            ("www.youtube.com", "DIRECT"),
            ("rr3---sn-abc.googlevideo.com", "DIRECT"),
            ("discord.com", "DIRECT"),
            ("gateway.discord.gg", "DIRECT"),
            ("vk.com", "DIRECT"),
            ("2ip.ru", "DIRECT"),
            ("192.168.1.1", "DIRECT"),
            ("10.126.126.2", "DIRECT"),
            ("26.10.20.30", "DIRECT"),
            ("198.51.100.10", "DIRECT"),
            ("localhost", "DIRECT"),
            ("example.org", "DIRECT"),
        ]
        runner_js = (
            pac_js
            + "\nfunction isPlainHostName(h){ return h.indexOf('.') === -1 && h.indexOf(':') === -1; }\n"
            + f"const vectors = {json.dumps(test_vectors)};\n"
            + "for (const [host, expected] of vectors) {\n"
            + "  const res = FindProxyForURL('https://' + host + '/', host);\n"
            + "  const ok = expected === 'PROXY' ? res.startsWith('PROXY 127.0.0.1:17809') : res === 'DIRECT';\n"
            + "  if (!ok) { console.error('FAIL', host, 'expected', expected, 'got', res); process.exit(1); }\n"
            + "}\n"
            + "console.log('PAC_JS_OK', vectors.length);\n"
        )
        r = subprocess.run([str(NODE_EXE), "-e", runner_js], capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("PAC_JS_OK", r.stdout)

    def test_pac_http_server_serves_script_and_show_trigger(self) -> None:
        triggered = []
        srv = PacServer(port=18810, on_show=lambda: triggered.append(True))
        srv.set_script(generate_pac_script(custom_domains=["notion.so"], proxy_enabled=True))
        url_v1 = srv.pac_url
        self.assertTrue(url_v1.endswith("/proxy.pac?v=1"), url_v1)
        srv.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(url_v1, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
                body = resp.read().decode("utf-8")
                self.assertIn("FindProxyForURL", body)
                self.assertIn("notion.so", body)

            srv.set_script(generate_pac_script(custom_domains=["medium.com"], proxy_enabled=True))
            url_v2 = srv.pac_url
            self.assertTrue(url_v2.endswith("/proxy.pac?v=2"), url_v2)
            with opener.open(url_v2, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("medium.com", resp.read().decode("utf-8"))

            with opener.open("http://127.0.0.1:18810/__show", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), b"OK")
            self.assertEqual(triggered, [True])
        finally:
            srv.stop()

    def test_build_no_proxy_value(self) -> None:
        val = build_no_proxy_value(["198.51.100.10", "localhost", "  198.51.100.11  ", ""])
        parts = val.split(",")
        self.assertIn("127.0.0.1", parts)
        self.assertIn("localhost", parts)
        self.assertIn("::1", parts)
        self.assertIn("192.168.0.0/16", parts)
        self.assertIn(".ru", parts)
        self.assertIn("ucoz.com", parts)
        self.assertIn(".ucoz.com", parts)
        self.assertIn("uid.me", parts)
        self.assertIn(".uid.me", parts)
        self.assertIn("198.51.100.10", parts)
        self.assertIn("198.51.100.11", parts)
        self.assertEqual(parts.count("localhost"), 1)


class UpdaterTests(unittest.TestCase):
    def test_version_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_version("v1.10.2-rc1"), (1, 10, 2))
        self.assertTrue(is_newer_version("v1.1.0", "1.0.0"))
        self.assertTrue(is_newer_version("v1.10.0", "v1.2.0"))
        self.assertFalse(is_newer_version("v1.1.0", "1.1.0"))
        self.assertFalse(is_newer_version("1.0.9", "v1.1.0"))

    def test_sha256_parsing(self) -> None:
        digest = "a" * 64
        self.assertEqual(parse_sha256_text(f"{digest.upper()}  ErgoProxy.exe\n"), digest)
        with self.assertRaises(ValueError):
            parse_sha256_text("not-a-hash")

    def test_check_and_download_from_mock_github_server(self) -> None:
        payload_bytes = b"MZ" + (b"ErgoProxyMockPayload" * 512)
        real_sha = hashlib.sha256(payload_bytes).hexdigest()
        bad_sha = ("0" if real_sha[0] != "0" else "1") + real_sha[1:]

        state = {"sha": real_sha, "status": 200}

        class MockGitHubHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                base_url = f"http://127.0.0.1:{srv.server_port}"
                if state["status"] != 200:
                    self.send_response(state["status"])
                    self.end_headers()
                    return
                if self.path == "/releases/latest":
                    body = json.dumps(
                        {
                            "tag_name": "v1.2.0",
                            "body": "Test changelog",
                            "html_url": f"{base_url}/tag/v1.2.0",
                            "draft": False,
                            "prerelease": False,
                            "assets": [
                                {
                                    "name": "ErgoProxy.exe",
                                    "size": len(payload_bytes),
                                    "browser_download_url": f"{base_url}/ErgoProxy.exe",
                                },
                                {
                                    "name": "ErgoProxy.exe.sha256",
                                    "size": 80,
                                    "browser_download_url": f"{base_url}/ErgoProxy.exe.sha256",
                                },
                            ],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/ErgoProxy.exe":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload_bytes)))
                    self.end_headers()
                    self.wfile.write(payload_bytes)
                    return
                if self.path == "/ErgoProxy.exe.sha256":
                    body = f"{state['sha']}  ErgoProxy.exe\n".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGitHubHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            api_url = f"http://127.0.0.1:{srv.server_port}/releases/latest"
            rel = check_for_update(current_version="1.1.0", api_url=api_url)
            self.assertIsNotNone(rel)
            assert rel is not None
            self.assertEqual(rel.version, "1.2.0")
            self.assertEqual(rel.notes, "Test changelog")

            progress_events: list[tuple[int, int]] = []
            with tempfile.TemporaryDirectory() as td:
                dest = Path(td)
                downloaded = download_update(
                    rel,
                    dest_dir=dest,
                    on_progress=lambda d, t: progress_events.append((d, t)),
                    min_size_bytes=2,
                )
                self.assertTrue(downloaded.is_file())
                self.assertEqual(downloaded.read_bytes(), payload_bytes)
                self.assertGreaterEqual(len(progress_events), 1)
                self.assertEqual(progress_events[-1][0], len(payload_bytes))

                state["sha"] = bad_sha
                with self.assertRaises(RuntimeError):
                    download_update(rel, dest_dir=dest, min_size_bytes=2)
                self.assertEqual(list(dest.glob("*.part")), [])

            state["status"] = 404
            self.assertIsNone(check_for_update(current_version="1.1.0", api_url=api_url))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_swap_script_cyrillic_path_and_powershell_syntax(self) -> None:
        new_exe = Path(r"C:\Users\Тест Пользователь\AppData\Local\ErgoProxy\updates\ErgoProxy_v1.2.0.exe")
        target_exe = Path(r"C:\Users\Тест Пользователь\Рабочий стол\ErgoProxy.exe")
        script = build_swap_script(new_exe, target_exe, wait_pid=12345)
        self.assertIn("Рабочий стол", script)

        with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8-sig") as f:
            f.write(script)
            ps1_path = Path(f.name)
        try:
            ps_cmd = (
                "$err = $null; $tok = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$tok, [ref]$err); "
                "if ($err.Count -ne 0) { $err | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        finally:
            ps1_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
