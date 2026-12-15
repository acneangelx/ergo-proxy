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
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import controller as ctrl_mod  # noqa: E402
from src.config import (  # noqa: E402
    AppConfig,
    load_config,
    normalize_domain,
    normalize_domain_list,
    parse_game_vpn_targets,
    save_config,
)
from src.constants import DEFAULT_PROXY_DOMAINS, PRIVATE_CIDRS, RUNTIME_DIR  # noqa: E402
from src.pac_server import PacServer, generate_pac_script  # noqa: E402
from src.runtime_manager import RuntimeManager  # noqa: E402
from src.strategy_tester import (  # noqa: E402
    INTERNET_SANITY_URL,
    TargetProbeResult,
    TestTarget,
    benchmark_strategies,
    load_test_targets,
    probe_https_target,
    rank_strategy_results,
    select_fast_strategies,
    summarize_strategy_result,
)
from src.subscription import (  # noqa: E402
    build_xray_config,
    extract_server_ips,
    extract_vless_links,
    parse_vless_uri,
)
from src.updater import (  # noqa: E402
    ReleaseInfo,
    check_for_update,
    cleanup_after_update,
    collect_update_targets,
    download_update,
    install_update,
    is_newer_version,
    parse_sha256_text,
    parse_version,
    same_path,
    swap_executable,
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

    def test_collect_update_targets_filters_and_dedupes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            updates = root / "updates"
            updates.mkdir()
            desk = root / "Рабочий стол"
            desk.mkdir()
            installed = desk / "ErgoProxy.exe"
            installed.write_bytes(b"MZold")
            current = root / "ErgoProxy.exe"
            current.write_bytes(b"MZold")
            staged = updates / "ErgoProxy.exe"
            staged.write_bytes(b"MZnew")
            other = root / "Other.exe"
            other.write_bytes(b"MZ")

            targets = collect_update_targets(
                current,
                [
                    f'"{installed}"',
                    str(installed),
                    str(staged),
                    str(other),
                    str(root / "missing" / "ErgoProxy.exe"),
                    "",
                ],
                updates_dir=updates,
            )
            self.assertEqual(len(targets), 2)
            self.assertTrue(same_path(targets[0], installed))
            self.assertTrue(same_path(targets[1], current))

            # Running from a staged download with no installs found -> nothing to update.
            self.assertEqual(collect_update_targets(staged, [], updates_dir=updates), [])

    def test_swap_install_and_cleanup_cyrillic_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            new_exe = root / "ErgoProxy_v9.9.9.exe"
            new_exe.write_bytes(b"MZnew")
            exe_dir = root / "Рабочий стол"
            exe_dir.mkdir()
            target = exe_dir / "ErgoProxy.exe"
            target.write_bytes(b"MZold")

            old = swap_executable(new_exe, target)
            self.assertEqual(target.read_bytes(), b"MZnew")
            self.assertEqual(old.read_bytes(), b"MZold")
            self.assertTrue(new_exe.is_file())
            self.assertFalse((exe_dir / "ErgoProxy.exe.new").exists())

            with self.assertRaises(RuntimeError):
                install_update(new_exe, [])
            missing = root / "nope" / "ErgoProxy.exe"
            with self.assertRaises(RuntimeError):
                install_update(new_exe, [missing])

            target.write_bytes(b"MZold2")
            updated = install_update(new_exe, [target, missing])
            self.assertEqual(updated, [target])
            self.assertEqual(target.read_bytes(), b"MZnew")

            cleanup_after_update([exe_dir], updates_dir=root)
            self.assertEqual(list(exe_dir.glob("*.old")), [])
            self.assertFalse(new_exe.exists())
            self.assertTrue(target.is_file())


class GameVpnTests(unittest.TestCase):
    @staticmethod
    def _find_xray_exe() -> Path | None:
        for candidate in (XRAY_EXE, RUNTIME_DIR / "xray.exe"):
            if candidate.is_file():
                return candidate
        return None

    def test_parse_game_vpn_targets(self) -> None:
        self.assertEqual(parse_game_vpn_targets(""), [])
        self.assertEqual(parse_game_vpn_targets("   "), [])
        self.assertEqual(
            parse_game_vpn_targets("connect 198.51.100.12:27015"),
            ["198.51.100.12/32"],
        )
        self.assertEqual(
            parse_game_vpn_targets("connect 198.51.100.12:27015; password secret"),
            ["198.51.100.12/32"],
        )
        self.assertEqual(
            parse_game_vpn_targets("203.0.113.0/24, 192.0.2.50:27016, 203.0.113.0/24"),
            ["203.0.113.0/24", "192.0.2.50/32"],
        )
        with self.assertRaises(ValueError):
            parse_game_vpn_targets("not-an-ip-address")

    def test_xray_tun_config_no_geo_excludes_vps_and_validates(self) -> None:
        xray_bin = self._find_xray_exe()
        for tun_routes, expect_tun_domain_rule in (
            (None, True),
            (["203.0.113.25/32"], False),
        ):
            cfg = build_xray_config(
                [SAMPLE_XHTTP, SAMPLE_GRPC],
                tun_enabled=True,
                tun_routes=tun_routes,
            )
            serialized = json.dumps(cfg)
            self.assertNotIn("geosite:", serialized)
            self.assertNotIn("geoip:", serialized)

            tun_inbounds = [ib for ib in cfg["inbounds"] if ib.get("protocol") == "tun"]
            self.assertEqual(len(tun_inbounds), 1)
            self.assertEqual(tun_inbounds[0]["settings"]["autoOutboundsInterface"], "auto")
            self.assertEqual(
                tun_inbounds[0]["settings"]["autoSystemRoutingTable"],
                tun_routes or ["0.0.0.0/0"],
            )

            direct_ip_rule = cfg["routing"]["rules"][0]
            self.assertEqual(direct_ip_rule["outboundTag"], "direct")
            for cidr in PRIVATE_CIDRS:
                self.assertIn(cidr, direct_ip_rule["ip"])
            self.assertIn("198.51.100.10/32", direct_ip_rule["ip"])

            has_tun_domain_rule = any(
                r.get("inboundTag") == ["tun-in"] and r.get("outboundTag") == "direct"
                for r in cfg["routing"]["rules"]
            )
            self.assertEqual(has_tun_domain_rule, expect_tun_domain_rule)

            if xray_bin is not None:
                res = subprocess.run(
                    [str(xray_bin), "run", "-test", "-c", "stdin:"],
                    input=serialized,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
                self.assertIn("Configuration OK.", res.stdout + res.stderr)

    def test_ensure_wintun_copies_local_dll(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dll = root / "src" / "wintun.dll"
            src_dll.parent.mkdir(parents=True)
            src_dll.write_bytes(b"MZ" + b"\x00" * 150_000)

            rm = RuntimeManager(runtime_dir=root / "runtime")
            out = rm.ensure_wintun(extra_search_paths=[src_dll])
            self.assertEqual(out, root / "runtime" / "wintun.dll")
            self.assertTrue(out.is_file())
            self.assertEqual(out.stat().st_size, 150_002)

    def test_controller_set_game_vpn_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.json"

            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", lambda url: None),
                patch.object(ctrl_mod, "set_antigravity_proxy", lambda *a, **kw: None),
                patch.object(ctrl_mod, "extract_server_ips", lambda links: ["198.51.100.10"]),
                patch.object(ctrl_mod, "is_admin", return_value=True),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.cfg.auto_select_strategy = False
                ctrl.runtime = MagicMock()
                ctrl.runtime.ensure_runtime.return_value = root
                ctrl.runtime.xray_exe.return_value = root / "xray.exe"
                ctrl.runtime.zapret_dir.return_value = root / "zapret"
                ctrl.runtime.strategy_bat_path.return_value = root / "general (ALT11).bat"
                ctrl.xray = MagicMock()
                ctrl.xray.is_running.return_value = True
                ctrl.zapret = MagicMock()
                ctrl.zapret.is_running.return_value = True
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.port = 17810
                ctrl.pac_server.pac_url = "http://127.0.0.1:17810/proxy.pac?v=1"
                ctrl.pac_server.is_running.return_value = True

                statuses: list[tuple[str, str]] = []
                ctrl.set_status_listener(lambda s, t: statuses.append((s, t)))
                ctrl.cfg.cached_vless_links = [SAMPLE_XHTTP]

                ctrl.set_game_vpn(True, targets_text="connect 203.0.113.25:27015")
                self.assertTrue(ctrl.is_enabled)
                self.assertTrue(ctrl.is_game_vpn_enabled)
                self.assertEqual(ctrl.game_vpn_routes, ["203.0.113.25/32"])
                self.assertEqual(statuses[-1], ("on", "Работает · CS2 VPN (точечный: 1 IP)"))

                ctrl.set_game_vpn(False)
                self.assertTrue(ctrl.is_enabled)
                self.assertFalse(ctrl.is_game_vpn_enabled)
                self.assertEqual(statuses[-1], ("on", "Работает · Zapret + Proxy (1 серв.)"))

                ctrl.set_game_vpn(True, targets_text="")
                self.assertEqual(statuses[-1], ("on", "Работает · CS2 / FACEIT VPN (TUN)"))
                ctrl.disable()
                self.assertFalse(ctrl.is_enabled)
                self.assertFalse(ctrl.is_game_vpn_enabled)


class StrategyTesterTests(unittest.TestCase):
    def test_load_targets_parses_real_targets_txt_and_skips_ping(self) -> None:
        zdir = ZAPRET_DIR if ZAPRET_DIR.is_dir() else RUNTIME_DIR / "zapret"
        if not (zdir / "utils" / "targets.txt").is_file():
            self.skipTest("Missing zapret targets.txt")

        targets = load_test_targets(zdir)
        self.assertGreaterEqual(len(targets), 10)
        urls = [t.url for t in targets]
        self.assertTrue(all(u.startswith(("https://", "http://")) for u in urls))
        self.assertFalse(any("1.1.1.1" in u or "8.8.8.8" in u for u in urls))
        cats = {t.category for t in targets}
        self.assertIn("youtube", cats)
        self.assertIn("discord", cats)

    def test_select_fast_strategies_and_ranking(self) -> None:
        all_s = ["general (ALT2)", "general (ALT11)", "general (ALT6)", "general (EXP)"]
        fast = select_fast_strategies(all_s, limit=3)
        self.assertEqual(fast[0], "general (ALT11)")
        self.assertEqual(fast[1], "general (ALT6)")
        self.assertEqual(len(fast), 3)

        yt = TestTarget("YT", "https://www.youtube.com", "youtube", 3)
        dc = TestTarget("DC", "https://discord.com", "discord", 3)
        cf = TestTarget("CF", "https://www.cloudflare.com", "other", 1)

        r_bad = summarize_strategy_result(
            "ALT1",
            [
                TargetProbeResult(yt, False, "timeout", 2500.0),
                TargetProbeResult(dc, False, "timeout", 2500.0),
                TargetProbeResult(cf, True, "ok", 50.0),
            ],
        )
        r_good_slow = summarize_strategy_result(
            "ALT2",
            [
                TargetProbeResult(yt, True, "ok", 300.0),
                TargetProbeResult(dc, True, "ok", 300.0),
                TargetProbeResult(cf, True, "ok", 300.0),
            ],
        )
        r_good_fast = summarize_strategy_result(
            "ALT11",
            [
                TargetProbeResult(yt, True, "ok", 90.0),
                TargetProbeResult(dc, True, "ok", 90.0),
                TargetProbeResult(cf, True, "ok", 90.0),
            ],
        )
        r_err = summarize_strategy_result("BROKEN", [], start_error="boom")

        ranked = rank_strategy_results([r_bad, r_err, r_good_slow, r_good_fast])
        self.assertEqual([r.strategy for r in ranked], ["ALT11", "ALT2", "ALT1", "BROKEN"])

    def test_probe_https_target_handles_unreachable_port(self) -> None:
        ok, status, _, _ = probe_https_target("http://127.0.0.1:9/", timeout=0.4)
        self.assertFalse(ok)
        self.assertIn(status, ("error", "timeout", "reset"))

    def test_benchmark_strategies_cancel_and_stop_on_perfect(self) -> None:
        yt = TestTarget("YT", "https://www.youtube.com", "youtube", 3)
        dc = TestTarget("DC", "https://discord.com", "discord", 3)
        active = {"name": ""}
        started: list[str] = []
        stopped = 0

        def _start(name: str) -> None:
            active["name"] = name
            started.append(name)

        def _stop() -> None:
            nonlocal stopped
            stopped += 1
            active["name"] = ""

        def _probe(url: str, timeout: float):
            if active["name"] == "ALT10":
                return (True, "ok", 100.0, "HTTP/1.1 200 OK")
            return (False, "timeout", 2500.0, "timed out")

        res = benchmark_strategies(
            ["ALT11", "ALT10", "ALT6"],
            _start,
            _stop,
            [yt, dc],
            stop_on_perfect=True,
            settle_seconds=0.0,
            probe_fn=_probe,
        )
        self.assertEqual(started, ["ALT11", "ALT10"])
        self.assertEqual(stopped, 2)
        self.assertEqual(res[0].strategy, "ALT10")

        cancel_ev = threading.Event()
        cancel_ev.set()
        res_cancelled = benchmark_strategies(
            ["ALT11", "ALT10"],
            _start,
            _stop,
            [yt, dc],
            cancel_event=cancel_ev,
            settle_seconds=0.0,
            probe_fn=_probe,
        )
        self.assertEqual(res_cancelled, [])

    def test_controller_auto_fallback_and_manual_benchmark_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.json"
            active_strat = {"name": ""}

            def _fake_zapret_start(bat_path, zapret_dir, exclude_ips=None):
                active_strat["name"] = Path(bat_path).stem

            def _fake_zapret_stop():
                active_strat["name"] = ""

            def _fake_probe(url: str, timeout: float):
                if url == INTERNET_SANITY_URL:
                    return (True, "ok", 25.0, "HTTP/1.1 200 OK")
                if active_strat["name"] == "general (ALT10)":
                    return (True, "ok", 110.0, "HTTP/1.1 200 OK")
                return (False, "timeout", 2500.0, "timed out")

            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", lambda url: None),
                patch.object(ctrl_mod, "set_antigravity_proxy", lambda *a, **kw: None),
                patch.object(ctrl_mod, "is_admin", return_value=True),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl._health_probe_fn = _fake_probe
                ctrl._health_check_delay = 0.01
                ctrl.runtime = MagicMock()
                ctrl.runtime.ensure_runtime.return_value = root
                ctrl.runtime.zapret_dir.return_value = root / "zapret"
                ctrl.runtime.list_strategies.return_value = [
                    "general (ALT11)",
                    "general (ALT10)",
                    "general (ALT6)",
                ]
                ctrl.runtime.strategy_bat_path.side_effect = lambda name: root / f"{name}.bat"
                ctrl.xray = MagicMock()
                ctrl.zapret = MagicMock()
                ctrl.zapret.start.side_effect = _fake_zapret_start
                ctrl.zapret.stop.side_effect = _fake_zapret_stop
                ctrl.zapret.is_running.side_effect = lambda: bool(active_strat["name"])
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.is_running.return_value = True

                ctrl.enable()
                deadline = time.monotonic() + 3.0
                while load_config(cfg_path).zapret_strategy != "general (ALT10)" and time.monotonic() < deadline:
                    time.sleep(0.02)

                self.assertEqual(ctrl.cfg.zapret_strategy, "general (ALT10)")
                self.assertEqual(load_config(cfg_path).zapret_strategy, "general (ALT10)")
                self.assertEqual(active_strat["name"], "general (ALT10)")

                # Manual benchmark restores active strategy even on cancel
                cancel_ev = threading.Event()
                cancel_ev.set()
                ctrl.run_strategy_benchmark(mode="fast", cancel_event=cancel_ev, probe_fn=_fake_probe)
                self.assertEqual(active_strat["name"], "general (ALT10)")
                ctrl.shutdown()


if __name__ == "__main__":
    unittest.main(verbosity=2)
