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
from src import zapret_runner as zapret_mod  # noqa: E402
from src.config import (  # noqa: E402
    AppConfig,
    clamp_window_opacity,
    load_config,
    normalize_domain,
    normalize_domain_list,
    normalize_theme_mode,
    normalize_youtube_ws_mode,
    parse_game_vpn_targets,
    save_config,
)
from src.constants import (  # noqa: E402
    APP_VERSION,
    DEFAULT_PROXY_DOMAINS,
    LOG_BACKUP_COUNT,
    LOG_MAX_BYTES,
    PRIVATE_CIDRS,
    RUNTIME_DIR,
    SUB_IDLE_BPS_THRESHOLD,
    WATCHDOG_MAX_RESTARTS,
)
from src.domain_finder import search_service_domains  # noqa: E402
from src.icon_render import generate_ico, render_icon_image  # noqa: E402
from src.pac_server import PacServer, generate_pac_script  # noqa: E402
from src.runtime_manager import RuntimeManager  # noqa: E402
from src.strategy_tester import (  # noqa: E402
    INTERNET_SANITY_URL,
    INTERNET_SANITY_URLS,
    TargetProbeResult,
    TestTarget,
    _get_ssl_context,
    benchmark_strategies,
    load_test_targets,
    probe_https_target,
    quick_health_check,
    rank_strategy_results,
    select_fast_strategies,
    summarize_strategy_result,
)
from src.subscription import (  # noqa: E402
    build_xray_config,
    extract_server_ips,
    extract_vless_links,
    parse_vless_uri,
    summarize_vless_links,
)
from src.theme import apply_hwnd_chrome, ensure_taskbar_tab, resolve_effective_theme, set_app_user_model_id  # noqa: E402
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
from src.win_system import (  # noqa: E402
    ProcessJobGuard,
    SystemLifecycleWatcher,
    build_no_proxy_value,
    has_stale_ergoproxy_pac,
    is_ergoproxy_pac_url,
    trim_working_set,
)
from src.xray_runner import XrayRunner  # noqa: E402
from src.zapret_runner import ZapretRunner, parse_strategy_bat, sync_ipset_exclude  # noqa: E402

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

    def test_summarize_vless_links_redacts_secrets(self) -> None:
        items = summarize_vless_links([SAMPLE_XHTTP, SAMPLE_GRPC, SAMPLE_RAW])
        self.assertEqual(len(items), 3)
        self.assertEqual(
            items[0],
            {"index": 1, "name": "Germany-1", "transport": "XHTTP", "security": "REALITY", "port": 2053},
        )
        self.assertEqual(
            items[1],
            {"index": 2, "name": "Germany-2", "transport": "gRPC", "security": "REALITY", "port": 2083},
        )
        self.assertEqual(
            items[2],
            {"index": 3, "name": "Germany-RAW", "transport": "TCP", "security": "REALITY", "port": 443},
        )
        raw_dump = json.dumps(items)
        self.assertNotIn("11111111-2222", raw_dump)
        self.assertNotIn("198.51.100.10", raw_dump)
        self.assertNotIn(SYNTH_PBK, raw_dump)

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
                self.assertEqual(cfg["policy"]["levels"]["0"]["handshake"], 4)
                for ib in cfg["inbounds"]:
                    if ib.get("tag") in ("socks-in", "http-in"):
                        self.assertTrue(ib["sniffing"].get("routeOnly"))
                vless_nodes = [o for o in cfg["outbounds"] if o.get("protocol") == "vless"]
                self.assertTrue(vless_nodes)
                for node in vless_nodes:
                    sockopt = node["streamSettings"].get("sockopt", {})
                    self.assertTrue(sockopt.get("tcpNoDelay"))
                    self.assertEqual(sockopt.get("tcpKeepAliveIdle"), 30)
                direct_out = next(o for o in cfg["outbounds"] if o.get("tag") == "direct")
                self.assertEqual(
                    direct_out["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4"
                )
                if len(links) >= 2:
                    ping_cfg = cfg["burstObservatory"]["pingConfig"]
                    self.assertEqual(ping_cfg["interval"], "15s")
                    self.assertEqual(ping_cfg["timeout"], "2s")
                    self.assertIn("generate_204", ping_cfg["destination"])
                direct_domain_rules = [
                    r.get("domain", [])
                    for r in cfg["routing"]["rules"]
                    if r.get("outboundTag") == "direct" and "domain" in r
                ]
                self.assertTrue(direct_domain_rules)
                self.assertIn("domain:ucoz.com", direct_domain_rules[0])
                self.assertIn("domain:ru", direct_domain_rules[0])
                self.assertIn("domain:faceit.com", direct_domain_rules[0])
                self.assertIn("domain:faceit-cdn.net", direct_domain_rules[0])
                self.assertIn("domain:hiperz.com", direct_domain_rules[0])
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
                    self.assertNotIn("freedom.domainStrategy", combined)
                    if "grpc" not in label:
                        self.assertNotIn("[Warning]", combined)
                finally:
                    if os.path.exists(tmp.name):
                        os.unlink(tmp.name)

    def test_unencrypted_public_vless_guard(self) -> None:
        plaintext_public = "vless://11111111-2222-3333-4444-555555555555@93.184.216.34:80?type=tcp&security=none#Plain"
        with self.assertRaises(ValueError):
            build_xray_config([plaintext_public])

        filtered = build_xray_config([plaintext_public, SAMPLE_GRPC])
        vless_nodes = [o for o in filtered["outbounds"] if o.get("protocol") == "vless"]
        self.assertEqual(len(vless_nodes), 1)
        self.assertEqual(vless_nodes[0]["tag"], "node-0")
        self.assertEqual(vless_nodes[0]["streamSettings"]["network"], "grpc")

    def test_custom_domains_override_xray_direct_domains(self) -> None:
        cfg_single = build_xray_config([SAMPLE_XHTTP], custom_domains=["socket.by", "198.51.100.77"])
        rules = cfg_single["routing"]["rules"]
        custom_idx = next(
            i for i, r in enumerate(rules) if "domain:socket.by" in r.get("domain", [])
        )
        direct_idx = next(
            i for i, r in enumerate(rules) if "domain:by" in r.get("domain", [])
        )
        self.assertLess(custom_idx, direct_idx)
        self.assertEqual(rules[custom_idx]["outboundTag"], "node-0")
        self.assertEqual(rules[direct_idx]["outboundTag"], "direct")
        self.assertNotIn("domain:198.51.100.77", rules[custom_idx]["domain"])

        if XRAY_EXE.is_file():
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8")
            try:
                json.dump(cfg_single, tmp)
                tmp.close()
                res = subprocess.run(
                    [str(XRAY_EXE), "run", "-test", "-c", tmp.name],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
                self.assertIn("Configuration OK", res.stdout + res.stderr)
            finally:
                if os.path.exists(tmp.name):
                    os.unlink(tmp.name)

        cfg_bal = build_xray_config([SAMPLE_XHTTP, SAMPLE_GRPC], custom_domains=["socket.by"])
        bal_rule = next(r for r in cfg_bal["routing"]["rules"] if "domain:socket.by" in r.get("domain", []))
        self.assertEqual(bal_rule.get("balancerTag"), "proxy-bal")

        cfg_pin = build_xray_config(
            [SAMPLE_XHTTP, SAMPLE_GRPC],
            preferred_node_index=1,
            custom_domains=["socket.by"],
        )
        pin_rule = next(r for r in cfg_pin["routing"]["rules"] if "domain:socket.by" in r.get("domain", []))
        self.assertEqual(pin_rule.get("outboundTag"), "node-1")

        # Verify controller reloads Xray only when XRAY_DIRECT_DOMAINS overrides change
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            with (
                patch.object(ctrl_mod, "load_config", return_value=AppConfig(cached_vless_links=[SAMPLE_XHTTP])),
                patch.object(ctrl_mod, "save_config"),
                patch.object(ctrl_mod, "extract_server_ips", return_value=["198.51.100.10"]),
                patch.object(ctrl_mod, "set_windows_pac"),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl._enabled = True
                ctrl._update_pac_script = MagicMock()
                ctrl._reload_active_proxy = MagicMock()

                # Ordinary domain: PAC updated, Xray not reloaded
                ctrl.set_custom_domains(["example.com"])
                ctrl._reload_active_proxy.assert_not_called()

                # Adding .by domain: Xray reloaded
                ctrl.set_custom_domains(["example.com", "socket.by"])
                self.assertEqual(ctrl._reload_active_proxy.call_count, 1)

                # Removing .by domain: Xray reloaded again
                ctrl.set_custom_domains(["example.com"])
                self.assertEqual(ctrl._reload_active_proxy.call_count, 2)
                self.assertFalse(cfg_path.exists())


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
            ("generativelanguage.googleapis.com", "PROXY"),
            ("cloudcode-pa.googleapis.com", "PROXY"),
            ("www.youtube.com", "DIRECT"),
            ("rr3---sn-abc.googlevideo.com", "DIRECT"),
            ("yt3.ggpht.com", "DIRECT"),
            ("lh3.ggpht.com", "PROXY"),
            ("youtubei.googleapis.com", "DIRECT"),
            ("jnn-pa.googleapis.com", "PROXY"),
            ("waa-pa.clients6.google.com", "PROXY"),
            ("ogs.google.com", "PROXY"),
            ("csp.withgoogle.com", "PROXY"),
            ("apis.google.com", "PROXY"),
            ("meet.google.com", "PROXY"),
            ("youtube.googleapis.com", "DIRECT"),
            ("yt3.googleusercontent.com", "DIRECT"),
            ("youtube-nocookie.com", "DIRECT"),
            ("www.faceit.com", "DIRECT"),
            ("api.faceit.com", "DIRECT"),
            ("assets.faceit-cdn.net", "DIRECT"),
            ("de.hiperz.com", "DIRECT"),
            ("discord.com", "DIRECT"),
            ("gateway.discord.gg", "DIRECT"),
            ("cdn.discordapp.net", "DIRECT"),
            ("fcdn.example.com", "DIRECT"),
            ("vk.com", "DIRECT"),
            ("2ip.ru", "DIRECT"),
            ("192.168.1.1", "DIRECT"),
            ("10.126.126.2", "DIRECT"),
            ("26.10.20.30", "DIRECT"),
            ("198.51.100.10", "DIRECT"),
            ("::1", "DIRECT"),
            ("fe80::1", "DIRECT"),
            ("localhost", "DIRECT"),
            ("example.org", "DIRECT"),
        ]
        runner_js = (
            pac_js
            + "\nfunction isPlainHostName(h){ return h.indexOf('.') === -1 && h.indexOf(':') === -1; }\n"
            + f"const vectors = {json.dumps(test_vectors)};\n"
            + "for (const [host, expected] of vectors) {\n"
            + "  const res = FindProxyForURL('https://' + host + '/', host);\n"
            + "  const ok = expected === 'PROXY'\n"
            + "    ? res === 'PROXY 127.0.0.1:17809; SOCKS5 127.0.0.1:17808; DIRECT'\n"
            + "    : res === 'DIRECT';\n"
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
        self.assertIn("faceit.com", parts)
        self.assertIn(".faceit.com", parts)
        self.assertIn("faceit-cdn.net", parts)
        self.assertIn("hiperz.com", parts)
        self.assertIn("198.51.100.10", parts)
        self.assertIn("198.51.100.11", parts)
        self.assertEqual(parts.count("localhost"), 1)

    def test_patreon_domains_in_default_proxy_domains(self) -> None:
        for domain in ("patreon.com", "patreonusercontent.com", "patreoncommunity.com"):
            self.assertIn(domain, DEFAULT_PROXY_DOMAINS)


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
                zapret_starts_before_disable = ctrl.zapret.start.call_count

                ctrl.set_game_vpn(False)
                self.assertTrue(ctrl.is_enabled)
                self.assertFalse(ctrl.is_game_vpn_enabled)
                self.assertEqual(ctrl.zapret.start.call_count, zapret_starts_before_disable)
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

            def _fake_zapret_start(bat_path, zapret_dir, exclude_ips=None, youtube_ws_mode=None):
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


class V130RefactorTests(unittest.TestCase):
    def test_v130_config_fields_and_opacity_clamping(self) -> None:
        self.assertEqual(clamp_window_opacity(0.5), 0.82)
        self.assertEqual(clamp_window_opacity(1.5), 1.0)
        self.assertEqual(clamp_window_opacity("bad"), 0.94)
        self.assertEqual(clamp_window_opacity(float("nan")), 0.94)
        self.assertEqual(clamp_window_opacity(None), 0.94)
        self.assertEqual(clamp_window_opacity(True), 0.94)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            p.write_text(
                json.dumps({"show_cs2_on_main": True, "window_opacity": 0.42}),
                encoding="utf-8",
            )
            loaded = load_config(p)
            self.assertTrue(loaded.show_cs2_on_main)
            self.assertEqual(loaded.window_opacity, 0.82)

            default_cfg = AppConfig.from_dict({})
            self.assertFalse(default_cfg.show_cs2_on_main)
            self.assertEqual(default_cfg.window_opacity, 0.94)

    def test_zapret_runner_stop_skips_taskkill_after_clean_exit(self) -> None:
        zr = ZapretRunner()
        proc = MagicMock()
        # Simulate clean exit after terminate()
        proc.poll.side_effect = [None, 0]
        zr._proc = proc

        with patch.object(zapret_mod.subprocess, "run") as mock_run:
            zr.stop()
            proc.terminate.assert_called_once()
            mock_run.assert_not_called()

        # Simulate initial orphan sweep when _proc is None
        zr._proc = None
        with patch.object(zapret_mod.subprocess, "run") as mock_run:
            zr.stop()
            mock_run.assert_called_once()

    def test_ssl_context_is_cached(self) -> None:
        c1 = _get_ssl_context()
        c2 = _get_ssl_context()
        self.assertIs(c1, c2)

    def test_domain_finder_v2fly_and_live_html_csp(self) -> None:
        class MockDomainHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/v2fly/notion":
                    body = (
                        b"# Notion domains\n"
                        b"notion.so\n"
                        b"full:www.notion.com # homepage\n"
                        b"notion.site @!cn\n"
                        b"notion-static.com\n"
                        b"doubleclick.net @ads\n"
                        b"onlycn.cn @cn\n"
                        b"regexp:^foo\n"
                        b"include:notion-extra\n"
                        b"vk.com\n"
                    )
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/v2fly/notion-extra":
                    # Intentional cyclic include back to notion + extra CDN
                    body = b"include:notion\nnotionusercontent.com\n"
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/v2fly/figma":
                    body = b"figma.com\n"
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/live/site":
                    html = (
                        b'<html><head>'
                        b'<script src="https://static.figma.com/app.js"></script>'
                        b'<link rel="stylesheet" href="https://cdn.sanity.io/styles.css">'
                        b'<script src="https://mybucket.s3.amazonaws.com/bundle.js"></script>'
                        b'<script src="https://www.googletagmanager.com/gtm.js"></script>'
                        b'</head><body>Hello</body></html>'
                    )
                    self.send_response(200)
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self' https://figma.site adora-start.js https://sentry.io https://s3.amazonaws.com;",
                    )
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(html)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockDomainHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_port}/v2fly"
            direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            # 1) v2fly parsing with comments, tags, include recursion & cycle guard, existing check
            res = search_service_domains(
                "notion",
                existing_domains=["notion.so"],
                v2fly_base_url=base,
                opener=direct_opener,
                use_proxy=False,
            )
            found_domains = {s.domain for s in res.suggestions}
            self.assertIn("notion.com", found_domains)
            self.assertIn("notion.site", found_domains)
            self.assertIn("notion-static.com", found_domains)
            self.assertIn("notionusercontent.com", found_domains)
            self.assertNotIn("doubleclick.net", found_domains)
            self.assertNotIn("onlycn.cn", found_domains)
            self.assertNotIn("vk.com", found_domains)
            self.assertIn("notion.so", res.already_present)
            self.assertEqual(res.sources_used, ["v2fly"])

            # 2) Auto live fallback when v2fly returns <= 1 domain ("figma")
            with patch(
                "src.domain_finder._parse_query",
                return_value=("figma", "", f"http://127.0.0.1:{srv.server_port}/live/site"),
            ):
                res_figma = search_service_domains(
                    "figma",
                    v2fly_base_url=base,
                    opener=direct_opener,
                    use_proxy=False,
                )
            by_dom = {s.domain: s for s in res_figma.suggestions}
            self.assertIn("figma.com", by_dom)
            self.assertIn("figma.site", by_dom)
            self.assertTrue(by_dom["figma.site"].recommended)
            self.assertIn("sanity.io", by_dom)
            self.assertFalse(by_dom["sanity.io"].recommended)
            self.assertIn("mybucket.s3.amazonaws.com", by_dom)
            self.assertNotIn("s3.amazonaws.com", by_dom)
            self.assertNotIn("adora-start.js", by_dom)
            self.assertNotIn("sentry.io", by_dom)
            self.assertNotIn("googletagmanager.com", by_dom)
            self.assertEqual(res_figma.sources_used, ["v2fly", "live"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_domain_finder_umbrella_and_cctld_filter(self) -> None:
        from src.domain_finder import fetch_v2fly_domains

        class MockGoogleHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/v2fly/google":
                    lines = [
                        "google.com",
                        "adgoogle.net",
                        "ggoogle.com",
                        "com.af",
                        "com.ag",
                        "google.ad",
                        "google.ae",
                        "google.berlin",
                        "google.co.za",
                        "google.com.af",
                        "google.zw",
                        "achat-followers-instagram.com",
                        "withgoogle.com",
                    ]
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write("\n".join(lines).encode("utf-8"))
                    return
                if self.path == "/v2fly/many":
                    lines = [f"svc{i}.com" for i in range(25)]
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write("\n".join(lines).encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGoogleHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_port}/v2fly"
            direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            # 1) Specific umbrella subdomain (meet.google.com) skips v2fly/google completely
            res_meet = search_service_domains(
                "https://meet.google.com/abc-defg-hij",
                v2fly_base_url=base,
                opener=direct_opener,
                use_proxy=False,
            )
            self.assertEqual(res_meet.suggestions, [])
            self.assertEqual(res_meet.already_present, ["meet.google.com"])
            self.assertEqual(res_meet.sources_used, ["input"])

            # 2) Another umbrella subdomain stays exact and never pulls google.* mirrors
            res_cal = search_service_domains(
                "https://calendar.google.com/calendar/u/0/r",
                v2fly_base_url=base,
                opener=direct_opener,
                use_proxy=False,
            )
            self.assertEqual([s.domain for s in res_cal.suggestions], ["calendar.google.com"])
            self.assertEqual(res_cal.sources_used, ["input"])

            # 3) Direct v2fly fetch filters ccTLD mirrors and spam/typosquatting clones
            google_list, found = fetch_v2fly_domains("google", direct_opener, base_url=base)
            self.assertTrue(found)
            self.assertIn("google.com", google_list)
            self.assertIn("withgoogle.com", google_list)
            for junk in ("adgoogle.net", "ggoogle.com", "com.af", "google.ad", "google.zw", "google.berlin", "google.co.za", "achat-followers-instagram.com"):
                self.assertNotIn(junk, google_list)

            # 4) Cap reduced from 60 to 15
            many_list, _ = fetch_v2fly_domains("many", direct_opener, base_url=base)
            self.assertEqual(len(many_list), 15)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_happ_killswitch_process_guard_and_service_stop(self) -> None:
        import src.win_system as ws

        # Path guard: never match ErgoProxy's runtime xray.exe
        self.assertTrue(ws._is_happ_process("Happ.exe", r"D:\Happ\Happ.exe"))
        self.assertTrue(ws._is_happ_process("happd.exe", r"D:\Happ\happd.exe"))
        self.assertTrue(ws._is_happ_process("tun2proxy.exe", r"D:\Happ\tun2\tun2proxy.exe"))
        self.assertTrue(ws._is_happ_process("tun2proxy-bin.exe", r"D:\Happ\tun2\tun2proxy-bin.exe"))
        self.assertTrue(ws._is_happ_process("xray.exe", r"D:\Happ\core\xray.exe"))
        self.assertTrue(ws._is_happ_process("sing-box.exe", r"D:\Happ\tun\sing-box.exe"))
        self.assertFalse(ws._is_happ_process("xray.exe", r"C:\Users\u\AppData\Local\ErgoProxy\runtime\xray.exe"))
        self.assertFalse(ws._is_happ_process("sing-box.exe", r"C:\Tools\Other\sing-box.exe"))

        svc_calls = []
        term_pids = []
        svc_state = {"calls": 0}

        def fake_list_services():
            svc_state["calls"] += 1
            return [("HappService", "RUNNING")] if svc_state["calls"] == 1 else []

        def fake_subproc_run(cmd, **kwargs):
            svc_calls.append(cmd)
            return MagicMock(returncode=0, stdout="", stderr="")

        fake_k32 = MagicMock()
        fake_k32.OpenProcess.side_effect = lambda flags, inherit, pid: pid
        fake_k32.TerminateProcess.side_effect = lambda h, code: (term_pids.append(h), 1)[1]

        with (
            patch.object(ws, "_list_happ_services", side_effect=fake_list_services),
            patch.object(
                ws,
                "_find_happ_processes",
                side_effect=[
                    [
                        (1172, "happd.exe", r"D:\Happ\happd.exe"),
                        (2222, "xray.exe", r"D:\Happ\core\xray.exe"),
                    ],
                    [],
                ],
            ),
            patch.object(ws.subprocess, "run", side_effect=fake_subproc_run),
            patch.object(ws, "_K32", fake_k32),
            patch.object(ws, "_reset_windows_proxy_enable", return_value=True) as mock_reset,
        ):
            res = ws.kill_happ()

        self.assertEqual(res["stopped_services"], ["HappService"])
        self.assertEqual(res["killed_processes"], ["happd.exe", "xray.exe"])
        self.assertTrue(res["proxy_reset"])
        self.assertFalse(res["still_running"])
        self.assertIn(["sc.exe", "stop", "HappService"], svc_calls)
        self.assertEqual(term_pids, [1172, 2222])
        mock_reset.assert_called_once()

    def test_monochrome_icons_and_ui_imports(self) -> None:
        raw_bytes: dict[str, bytes] = {}
        for state in ("on", "off", "busy", "tun"):
            img = render_icon_image(state, size=64)
            self.assertEqual(img.mode, "RGBA")
            self.assertEqual(img.size, (64, 64))
            px = list(img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata())
            self.assertTrue(any(a > 0 for _, _, _, a in px))
            for r, g, b, a in px:
                if a > 0:
                    self.assertEqual((r, g), (g, b), msg=f"Non-monochrome pixel in state={state}")
            raw_bytes[state] = img.tobytes()

        # All 4 icon states are visually distinct
        self.assertEqual(len(set(raw_bytes.values())), 4)

        with tempfile.TemporaryDirectory() as td:
            ico = generate_ico(Path(td) / "ergoproxy.ico")
            self.assertTrue(ico.is_file())
            self.assertGreater(ico.stat().st_size, 1000)

        import src.theme  # noqa: F401
        import src.tray  # noqa: F401
        import src.ui as ui_mod  # noqa: F401

        fake_ctrl = MagicMock()
        fake_ctrl.cfg = AppConfig(
            subscription_url="https://example.org/sub/secret",
            cached_vless_links=[SAMPLE_XHTTP],
            zapret_strategy="general (ALT11)",
            custom_domains=["notion.so"],
            show_cs2_on_main=False,
            window_opacity=0.94,
            theme_mode="dark",
            auto_connect_on_start=False,
        )
        fake_ctrl.is_enabled = False
        fake_ctrl.is_game_vpn_enabled = False
        fake_ctrl.game_vpn_routes = []
        fake_ctrl.status_state = "off"
        fake_ctrl.status_text = "Выключено"
        fake_ctrl.get_telemetry_snapshot.return_value = {
            "enabled": False,
            "status_state": "off",
            "status_text": "Выключено",
            "zapret_running": False,
            "xray_running": False,
            "game_vpn_enabled": False,
            "game_vpn_routes": [],
            "server_count": 1,
            "strategy": "general (ALT11)",
            "proxy_bps": 0,
            "proxy_session_bytes": 0,
        }
        fake_ctrl.set_theme_mode.return_value = "light"
        fake_ctrl.set_youtube_ws_mode.return_value = "ws-fake"
        fake_ctrl.set_window_opacity.return_value = 0.88
        fake_ctrl.set_custom_domains.return_value = ["figma.com"]

        with (
            patch.object(ui_mod, "ErgoController", return_value=fake_ctrl),
            patch.object(ui_mod, "TrayController", return_value=MagicMock()),
        ):
            app = ui_mod.ErgoProxyApp(start_minimized=True)
            app._strategies = ["general (ALT11)", "general (ALT10)"]
            api = app.api

            init_payload = api.get_initial_state()
            json.dumps(init_payload)
            self.assertEqual(init_payload["theme_mode"], "dark")
            self.assertEqual(init_payload["youtube_ws_mode"], "ws-disorder")
            self.assertEqual(init_payload["subscription_url"], "https://example.org/sub/secret")

            ws_res = api.set_youtube_ws_mode("ws-fake")
            json.dumps(ws_res)
            self.assertEqual(ws_res, {"ok": True, "youtube_ws_mode": "ws-fake"})
            self.assertNotIn("show_cs2_on_main", init_payload)
            self.assertEqual(len(init_payload["servers"]), 1)
            self.assertEqual(init_payload["servers"][0]["name"], "Germany-1")
            self.assertEqual(init_payload["servers"][0]["transport"], "XHTTP")

            theme_res = api.set_theme_mode("light")
            json.dumps(theme_res)
            self.assertTrue(theme_res["ok"])
            self.assertEqual(theme_res["effective_theme"], "light")

            op_res = api.set_window_opacity(0.88)
            json.dumps(op_res)
            self.assertTrue(op_res["ok"])
            self.assertEqual(op_res["opacity"], 0.88)

            def _fake_set_domains(lst):
                cleaned = list(lst)
                fake_ctrl.cfg.custom_domains = cleaned
                return cleaned

            fake_ctrl.set_custom_domains.side_effect = _fake_set_domains
            dom_res = api.save_custom_domains(["figma.com"])
            json.dumps(dom_res)
            self.assertEqual(dom_res, {"ok": True, "domains": ["figma.com"]})

            from types import SimpleNamespace
            fake_search = SimpleNamespace(
                query="notion",
                suggestions=[
                    SimpleNamespace(domain="notion.so", recommended=True, source="v2fly"),
                    SimpleNamespace(domain="notion.site", recommended=True, source="html"),
                    SimpleNamespace(domain="notion-status.com", recommended=False, source="v2fly"),
                ],
                already_present=[],
                sources_used=["v2fly", "html"],
                warning="",
            )
            with patch.object(ui_mod, "search_service_domains", return_value=fake_search) as m_search:
                add_res = api.add_service_domains("notion")
            json.dumps(add_res)
            self.assertTrue(add_res["ok"])
            self.assertTrue(m_search.call_args.kwargs.get("force_live"))
            self.assertEqual(add_res["added"], ["notion.so", "notion.site"])
            self.assertEqual(add_res["domains"], ["figma.com", "notion.so", "notion.site"])

            rm_res = api.remove_custom_domain("notion.so")
            json.dumps(rm_res)
            self.assertEqual(rm_res, {"ok": True, "removed": "notion.so", "domains": ["figma.com", "notion.site"]})

            telem = api.get_telemetry()
            json.dumps(telem)
            self.assertEqual(telem["strategy"], "general (ALT11)")

    def test_v140_theme_telemetry_and_webui_assets(self) -> None:
        self.assertEqual(normalize_theme_mode("LIGHT"), "light")
        self.assertEqual(normalize_theme_mode("auto"), "auto")
        self.assertEqual(normalize_theme_mode("invalid"), "dark")
        self.assertEqual(resolve_effective_theme("light"), "light")
        self.assertEqual(resolve_effective_theme("dark"), "dark")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(theme_mode="light", window_opacity=0.88, show_cs2_on_main=True)
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertEqual(loaded.theme_mode, "light")
            self.assertEqual(loaded.window_opacity, 0.88)
            self.assertTrue(loaded.show_cs2_on_main)

        xr = XrayRunner()
        self.assertEqual(xr.read_io_bytes(), 0)
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.pid = os.getpid()
        xr._proc = fake_proc
        val = xr.read_io_bytes()
        self.assertIsInstance(val, int)
        self.assertGreaterEqual(val, 0)

        # Telemetry rate & PID restart accumulation check
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl._enabled = True
                ctrl.zapret = MagicMock()
                ctrl.zapret.is_running.return_value = True
                ctrl.xray = MagicMock()
                ctrl.xray.is_running.return_value = True

                samples = [(101, 1000, 10.0), (101, 5000, 11.0), (202, 400, 12.0)]
                idx = {"i": 0}

                def _next_snap():
                    pid, b, _ = samples[idx["i"]]
                    ctrl.xray.pid = pid
                    ctrl.xray.read_io_bytes.return_value = b

                with patch.object(ctrl_mod.time, "monotonic", side_effect=[10.0, 11.0, 12.0, 13.0]):
                    _next_snap()
                    s0 = ctrl.get_telemetry_snapshot()
                    self.assertEqual(s0["proxy_bps"], 0)
                    self.assertEqual(s0["proxy_session_bytes"], 1000)

                    idx["i"] = 1
                    _next_snap()
                    s1 = ctrl.get_telemetry_snapshot()
                    self.assertEqual(s1["proxy_bps"], 4000)
                    self.assertEqual(s1["proxy_session_bytes"], 5000)

                    idx["i"] = 2
                    _next_snap()
                    s2 = ctrl.get_telemetry_snapshot()
                    self.assertEqual(s2["proxy_bps"], 0)
                    self.assertEqual(s2["proxy_session_bytes"], 5400)

                    ctrl._enabled = False
                    s3 = ctrl.get_telemetry_snapshot()
                    self.assertEqual(s3["proxy_session_bytes"], 0)
                    self.assertEqual(s3["proxy_bps"], 0)

        web_dir = ROOT / "src" / "web_ui"
        index_html = (web_dir / "index.html").read_text(encoding="utf-8")
        styles_css = (web_dir / "styles.css").read_text(encoding="utf-8")
        app_js = (web_dir / "app.js").read_text(encoding="utf-8")
        self.assertIn("globe-canvas", index_html)
        self.assertIn("set-cs2-btn", index_html)
        self.assertIn("view-zapret", index_html)
        self.assertIn("view-proxy", index_html)
        self.assertIn("settings-tabs", index_html)
        self.assertIn("dom-add-btn", index_html)
        self.assertIn("dom-chips-wrap", index_html)
        self.assertIn("dom-edit-mode-btn", index_html)
        self.assertIn("yt-ws-seg", index_html)
        self.assertIn('class="setting-desc" id="yt-ws-hint"', index_html)
        tab_gen_idx = index_html.find('id="tab-general"')
        tab_cs2_idx = index_html.find('id="tab-cs2"')
        yt_seg_idx = index_html.find('id="yt-ws-seg"')
        self.assertGreater(yt_seg_idx, tab_gen_idx)
        self.assertLess(yt_seg_idx, tab_cs2_idx)
        self.assertNotIn("quick-theme-btn", index_html)
        self.assertNotIn("main-cs2-bar", index_html)
        self.assertNotIn("chk-show-cs2", index_html)
        self.assertNotIn("dom-force-live", index_html)
        self.assertNotIn("dom-results-list", index_html)
        self.assertNotIn("dom-add-selected-btn", index_html)
        self.assertIn('[data-theme="light"]', styles_css)
        self.assertIn("GlobeRenderer", app_js)
        self.assertNotRegex(index_html, r'(?:src|href)\s*=\s*["\']https?://')

        # Enforce zero emoji pictographs across web_ui sources
        for emoji_ch in ("📋", "⚙", "⚡", "▶", "⏹", "★", "✓", "△", "✕", "🔄", "👁"):
            self.assertNotIn(emoji_ch, index_html)
            self.assertNotIn(emoji_ch, app_js)

        # Static cross-check: every els["..."] in app.js must be in cacheElements() AND index.html
        import re as _re

        html_ids = set(_re.findall(r'id="([^"]+)"', index_html))
        cache_block = _re.search(r"function cacheElements\(\)\s*\{.*?const ids = \[(.*?)\];", app_js, _re.S)
        self.assertIsNotNone(cache_block)
        cached_ids = set(_re.findall(r'"([^"]+)"', cache_block.group(1)))
        used_els = set(_re.findall(r'els\["([^"]+)"\]', app_js))
        self.assertEqual(used_els - cached_ids, set(), msg="Uncached els[...] references in app.js")
        self.assertEqual(used_els - html_ids, set(), msg="Missing DOM id(s) in index.html")

        if NODE_EXE.is_file():
            chk = subprocess.run(
                [str(NODE_EXE), "--check", str(web_dir / "app.js")],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(chk.returncode, 0, msg=chk.stdout + chk.stderr)


class V200ReliabilityAndPerfTests(unittest.TestCase):
    def test_version_and_rotating_logging(self) -> None:
        import logging

        self.assertEqual(APP_VERSION, "2.1.6")
        trim_working_set()

        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "ergo.log"
            ctrl_mod.setup_logging(log_file)
            root_logger = logging.getLogger()
            try:
                rotating = [
                    h for h in root_logger.handlers
                    if isinstance(h, logging.handlers.RotatingFileHandler)
                ]
                self.assertTrue(rotating)
                self.assertEqual(rotating[0].maxBytes, LOG_MAX_BYTES)
                self.assertEqual(rotating[0].backupCount, LOG_BACKUP_COUNT)
            finally:
                for h in list(root_logger.handlers):
                    root_logger.removeHandler(h)
                    try:
                        h.close()
                    except Exception:
                        pass

    def test_process_job_guard_kills_child_on_close(self) -> None:
        guard = ProcessJobGuard()
        if sys.platform == "win32":
            self.assertTrue(guard.is_active)
            self.assertFalse(guard.assign_pid(0))

        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            if sys.platform == "win32":
                self.assertTrue(guard.assign_pid(proc.pid))
            guard.close()
            if sys.platform == "win32":
                rc = proc.wait(timeout=3)
                self.assertIsNotNone(rc)
        finally:
            guard.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)

    def test_lifecycle_watcher_start_and_stop(self) -> None:
        watcher = SystemLifecycleWatcher()
        watcher.start()
        watcher.stop()
        watcher.stop()

    def test_quick_health_check_dual_sanity(self) -> None:
        self.assertEqual(len(INTERNET_SANITY_URLS), 2)

        def _fake_probe(url: str, timeout: float):
            # First sanity fails, second succeeds -> internet is still alive
            if url == INTERNET_SANITY_URLS[0]:
                return (False, "timeout", 2000.0, "timed out")
            if url == INTERNET_SANITY_URLS[1]:
                return (True, "ok", 45.0, "HTTP/1.1 200 OK")
            return (False, "reset", 300.0, "dpi reset")

        internet_ok, zapret_ok, _ = quick_health_check(probe_fn=_fake_probe)
        self.assertTrue(internet_ok)
        self.assertFalse(zapret_ok)

    def test_xray_runner_fast_poll_readiness_and_fail_fast(self) -> None:
        import socket

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_exe = root / "xray.exe"
            fake_exe.write_bytes(b"MZ")
            cfg_path = root / "xray_cfg.json"
            guard = MagicMock()
            xr = XrayRunner(config_path=cfg_path, job_guard=guard)

            # Bind ephemeral port to simulate fast port readiness
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            port = srv_sock.getsockname()[1]

            try:
                fake_proc = MagicMock()
                fake_proc.poll.return_value = None
                fake_proc.pid = 123456
                fake_proc.stdout = None
                with (
                    patch("src.xray_runner.kill_orphan_process_by_path", return_value=0),
                    patch("src.xray_runner.subprocess.Popen", return_value=fake_proc),
                    patch("src.xray_runner.subprocess.run") as mock_run_test,
                ):
                    t0 = time.monotonic()
                    xr.start(fake_exe, {"inbounds": [{"tag": "http-in", "port": port}]})
                    elapsed = time.monotonic() - t0
                    mock_run_test.assert_not_called()
                    guard.assign_pid.assert_called_once_with(123456)
                    self.assertLess(elapsed, 0.35)
                xr._proc = None

                # Fail fast when process exits immediately
                dead_proc = MagicMock()
                dead_proc.poll.return_value = 2
                dead_proc.returncode = 2
                dead_proc.pid = 999999
                dead_proc.stdout = None
                with (
                    patch("src.xray_runner.kill_orphan_process_by_path", return_value=0),
                    patch("src.xray_runner.subprocess.Popen", return_value=dead_proc),
                    self.assertRaises(RuntimeError),
                ):
                    xr.start(fake_exe, {"inbounds": [{"tag": "http-in", "port": port + 1}]})
            finally:
                srv_sock.close()

    def test_controller_watchdog_smart_reload_and_non_disruptive_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.json"

            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", lambda url: None),
                patch.object(ctrl_mod, "set_antigravity_proxy", lambda *a, **kw: None),
                patch.object(ctrl_mod, "get_local_ipv4", lambda: "192.168.1.50"),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.cfg.auto_select_strategy = False
                ctrl.cfg.subscription_url = "https://example.org/sub"
                ctrl.cfg.cached_vless_links = [SAMPLE_XHTTP]
                ctrl.runtime = MagicMock()
                ctrl.runtime.ensure_runtime.return_value = root
                ctrl.runtime.xray_exe.return_value = root / "xray.exe"
                ctrl.runtime.zapret_dir.return_value = root / "zapret"
                ctrl.runtime.strategy_bat_path.return_value = root / "general (ALT11).bat"
                ctrl.xray = MagicMock()
                ctrl.xray.is_running.return_value = True
                ctrl.xray.pid = None
                ctrl.zapret = MagicMock()
                ctrl.zapret.is_running.return_value = True
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.port = 17810
                ctrl.pac_server.pac_url = "http://127.0.0.1:17810/proxy.pac?v=1"
                ctrl.pac_server.is_running.return_value = True

                # 1) Smart reload: refresh with same VPS IP restarts Xray, does NOT restart Zapret
                ctrl.enable()
                self.assertEqual(ctrl.xray.start.call_count, 1)
                self.assertEqual(ctrl.zapret.start.call_count, 1)

                with patch.object(ctrl_mod, "fetch_subscription", return_value=[SAMPLE_GRPC]):
                    ctrl.refresh_subscription("https://example.org/sub")
                self.assertEqual(ctrl.xray.start.call_count, 2)
                self.assertEqual(ctrl.zapret.start.call_count, 1)

                # 2) Watchdog storm limit: crashes 4x within window -> restarts only WATCHDOG_MAX_RESTARTS (3)
                ctrl.xray.is_running.return_value = False
                for step in range(WATCHDOG_MAX_RESTARTS + 1):
                    ctrl.run_maintenance_tick(now_mono=100.0 + step * 5.0, now_wall=1000.0 + step * 5.0)
                self.assertEqual(ctrl.xray.start.call_count, 2 + WATCHDOG_MAX_RESTARTS)
                self.assertEqual(ctrl.status_state, "busy")
                self.assertIn("Ошибка прокси (Xray)", ctrl.status_text)

                ctrl.xray.is_running.return_value = True
                with patch.object(ctrl_mod, "fetch_subscription", return_value=[SAMPLE_GRPC]):
                    ctrl.refresh_subscription("https://example.org/sub")
                self.assertNotIn("xray", ctrl._watchdog_exhausted)
                self.assertEqual(ctrl.status_state, "on")
                self.assertIn("Работает", ctrl.status_text)

                # Invalid subscription (only unencrypted public IP) keeps existing working servers
                with patch.object(
                    ctrl_mod,
                    "fetch_subscription",
                    return_value=["vless://11111111-2222-3333-4444-555555555555@93.184.216.34:80?type=tcp&security=none#Plain"],
                ):
                    with self.assertRaises(ValueError):
                        ctrl.refresh_subscription("https://example.org/sub")
                self.assertEqual(ctrl.cfg.cached_vless_links, [SAMPLE_GRPC])

                # 3) Non-disruptive background sub sync + deferred idle hot-reload
                ctrl._last_sub_sync_ts = 50.0
                with patch.object(ctrl_mod, "fetch_subscription", return_value=[SAMPLE_XHTTP, SAMPLE_GRPC]):
                    changed = ctrl._perform_background_subscription_sync("https://example.org/sub")
                self.assertTrue(changed)
                self.assertTrue(ctrl._pending_proxy_reload)
                # Active connection is NOT interrupted immediately
                self.assertEqual(ctrl.xray.start.call_count, 3 + WATCHDOG_MAX_RESTARTS)

                # Busy traffic keeps pending reload deferred
                with patch.object(
                    ctrl,
                    "get_telemetry_snapshot",
                    return_value={"proxy_bps": SUB_IDLE_BPS_THRESHOLD + 50_000},
                ):
                    ctrl.run_maintenance_tick(now_mono=130.0, now_wall=1030.0)
                    ctrl.run_maintenance_tick(now_mono=136.0, now_wall=1036.0)
                self.assertTrue(ctrl._pending_proxy_reload)
                self.assertEqual(ctrl.xray.start.call_count, 3 + WATCHDOG_MAX_RESTARTS)

                # 2 idle ticks trigger seamless reload
                with patch.object(ctrl, "get_telemetry_snapshot", return_value={"proxy_bps": 0}):
                    ctrl.run_maintenance_tick(now_mono=142.0, now_wall=1042.0)
                    self.assertTrue(ctrl._pending_proxy_reload)
                    ctrl.run_maintenance_tick(now_mono=148.0, now_wall=1048.0)
                self.assertFalse(ctrl._pending_proxy_reload)
                self.assertEqual(ctrl.xray.start.call_count, 4 + WATCHDOG_MAX_RESTARTS)
                ctrl.shutdown()

    def test_youtube_ws_modes_taskbar_helpers_and_config(self) -> None:
        self.assertEqual(normalize_youtube_ws_mode("WS-FAKE"), "ws-fake")
        self.assertEqual(normalize_youtube_ws_mode("disabled"), "disabled")
        self.assertEqual(normalize_youtube_ws_mode("unknown"), "ws-disorder")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(youtube_ws_mode="ws-fake")
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertEqual(loaded.youtube_ws_mode, "ws-fake")

        zdir = ZAPRET_DIR if ZAPRET_DIR.is_dir() else RUNTIME_DIR / "zapret"
        bat = zdir / "general (ALT11).bat"
        if bat.is_file():
            args_off = parse_strategy_bat(bat, zdir, youtube_ws_mode="disabled")
            self.assertFalse(any("GooglevideoWS" in a for a in args_off))
            args_fake = parse_strategy_bat(bat, zdir, youtube_ws_mode="ws-fake")
            self.assertTrue(any("GooglevideoWS" in a for a in args_fake))
            self.assertIn("--blob=gz:0x00000000", args_fake)

        set_app_user_model_id("ErgoProxy.App")
        apply_hwnd_chrome(0)
        apply_hwnd_chrome(1)
        ensure_taskbar_tab(0)
        if sys.platform == "win32":
            import ctypes

            self.assertIsNone(ctypes.windll.user32.SetWindowPos.argtypes)

    def test_sustained_probe_dpi_stall_googlevideo_retry_and_stun(self) -> None:
        import socket
        import struct

        class _ProbeHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/full":
                    payload = b"X" * (40 * 1024)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path == "/stall":
                    self.send_response(200)
                    self.send_header("Content-Length", "100000")
                    self.end_headers()
                    self.wfile.write(b"Y" * (16 * 1024))
                    self.wfile.flush()
                    time.sleep(0.8)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            ok_full, st_full, _, _ = probe_https_target(
                f"http://127.0.0.1:{srv.server_port}/full", timeout=1.5
            )
            self.assertTrue(ok_full)
            self.assertEqual(st_full, "ok")

            ok_stall, st_stall, _, _ = probe_https_target(
                f"http://127.0.0.1:{srv.server_port}/stall", timeout=0.35
            )
            self.assertFalse(ok_stall)
            self.assertEqual(st_stall, "dpi_stall")
        finally:
            srv.shutdown()
            srv.server_close()

        # Verify transparent 1x retry for googlevideo.com on wssize-retry RST
        with patch(
            "src.strategy_tester._probe_http_once",
            side_effect=[
                (False, "reset", 12.0, "rst"),
                (True, "ok", 42.0, "HTTP/1.1 302 Found"),
            ],
        ) as m_probe:
            ok_gv, st_gv, _, _ = probe_https_target(
                "https://redirector.googlevideo.com/videoplayback", timeout=1.5
            )
            self.assertTrue(ok_gv)
            self.assertEqual(st_gv, "ok")
            self.assertEqual(m_probe.call_count, 2)

        # Verify UDP STUN RFC 5389 Binding probe
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("127.0.0.1", 0))
        udp_port = udp_sock.getsockname()[1]

        def _stun_server() -> None:
            udp_sock.settimeout(2.0)
            try:
                data, addr = udp_sock.recvfrom(512)
                if len(data) >= 20:
                    resp = struct.pack("!HHI", 0x0101, 0, 0x2112A442) + data[8:20]
                    udp_sock.sendto(resp, addr)
            except OSError:
                pass

        t_stun = threading.Thread(target=_stun_server, daemon=True)
        t_stun.start()
        try:
            ok_stun, st_stun, _, _ = probe_https_target(f"stun://127.0.0.1:{udp_port}", timeout=1.5)
            self.assertTrue(ok_stun)
            self.assertEqual(st_stun, "ok")
        finally:
            udp_sock.close()
            t_stun.join(timeout=1.0)


class AntigravityPatchTests(unittest.TestCase):
    def test_discover_targets_layout_and_ignores_temp_files(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "Programs" / "Antigravity"
            (root / "resources" / "bin").mkdir(parents=True)
            ext_bin = root / "resources" / "app" / "extensions" / "antigravity" / "bin"
            ext_bin.mkdir(parents=True)
            home = base / "home"
            gemini_bin = home / ".gemini" / "bin"
            gemini_bin.mkdir(parents=True)

            files = {
                "agy": root / "agy.exe",
                "ls": root / "resources" / "bin" / "language_server.exe",
                "ext1": ext_bin / "language_server_windows_x64.exe",
                "ext2": ext_bin / "language_server.exe",
                "gemini_agy": gemini_bin / "agy",
            }
            for path in files.values():
                path.write_bytes(b"ineligible")

            # Uderwriting temp/backup files must never be treated as patch targets.
            (root / "resources" / "bin" / "language_server.exe.123.agtmp").write_bytes(b"ineligible")
            (root / "resources" / "bin" / "language_server.exe.bak").write_bytes(b"ineligible")
            (root / "resources" / "bin" / "language_server.json").write_bytes(b"ineligible")
            (root / "resources" / "bin" / "agy-desktop-helper.exe").write_bytes(b"ineligible")

            found = ag.discover_targets(roots=[root], home=home)
            self.assertEqual(
                {ag._path_key(p) for p in found},
                {ag._path_key(p) for p in files.values()},
            )

            extra = base / "extra_app"
            extra.mkdir()
            extra_ls = extra / "language_server_custom.exe"
            extra_agy = extra / "agy.exe"
            extra_ls.write_bytes(b"ineligible")
            extra_agy.write_bytes(b"ineligible")
            found_extra = ag.discover_targets(
                roots=[root],
                home=home,
                extra_roots=[extra],
            )
            self.assertIn(extra_ls, found_extra)
            self.assertIn(extra_agy, found_extra)

    def test_patch_backup_states_revert_and_modified_update_skip(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            backup_dir = base / "backups"
            target = base / "language_server.exe"
            original = b"HEAD ineligible middle ineligible TAIL"
            target.write_bytes(original)

            st = ag.inspect_target(target, backup_dir=backup_dir)
            self.assertEqual(st.state, ag.PatchState.UNPATCHED)
            self.assertEqual(st.original_count, 2)
            self.assertEqual(st.patched_count, 0)

            ev = ag.patch_target(target, backup_dir=backup_dir)
            self.assertEqual(ev.outcome, ag.PatchOutcome.PATCHED)
            patched_bytes = target.read_bytes()
            self.assertEqual(patched_bytes, original.replace(b"ineligible", b"inexigible"))
            self.assertEqual(len(patched_bytes), len(original))

            st2 = ag.inspect_target(target, backup_dir=backup_dir)
            self.assertEqual(st2.state, ag.PatchState.PATCHED)
            self.assertEqual(st2.original_count, 0)
            self.assertEqual(st2.patched_count, 2)
            self.assertTrue(Path(st2.backup_path).is_file())

            backup_file, meta_file = ag._backup_paths(target, backup_dir)
            self.assertEqual(backup_file.read_bytes(), original)
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(meta["original_sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(meta["patched_sha256"], hashlib.sha256(patched_bytes).hexdigest())
            self.assertEqual(list(base.glob("*.agtmp")), [])

            ev_again = ag.patch_target(target, backup_dir=backup_dir)
            self.assertEqual(ev_again.outcome, ag.PatchOutcome.ALREADY_PATCHED)

            # Signature missing: never modified, never backed up.
            sig_file = base / "no_sig.bin"
            sig_data = b"nothing interesting here"
            sig_file.write_bytes(sig_data)
            sig_stat = sig_file.stat()
            self.assertEqual(ag.inspect_target(sig_file, backup_dir).state, ag.PatchState.SIGNATURE_MISSING)
            sig_ev = ag.patch_target(sig_file, backup_dir=backup_dir)
            self.assertEqual(sig_ev.outcome, ag.PatchOutcome.SIGNATURE_MISSING)
            self.assertEqual(sig_file.read_bytes(), sig_data)
            self.assertEqual(sig_file.stat().st_mtime_ns, sig_stat.st_mtime_ns)
            sig_backup, _ = ag._backup_paths(sig_file, backup_dir)
            self.assertFalse(sig_backup.exists())

            # Revert restores original bytes.
            rv = ag.revert_target(target, backup_dir=backup_dir)
            self.assertEqual(rv.outcome, ag.RevertOutcome.RESTORED)
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(ag.revert_target(target, backup_dir).outcome, ag.RevertOutcome.ALREADY_ORIGINAL)

            # Patch -> simulate app update (new unpatched version) -> revert must skip it,
            # then watchdog repatch refreshes backup for the new version.
            ag.patch_target(target, backup_dir=backup_dir)
            new_original = b"NEW_VERSION ineligible only-one"
            target.write_bytes(new_original)
            rv_skip = ag.revert_target(target, backup_dir=backup_dir)
            self.assertEqual(rv_skip.outcome, ag.RevertOutcome.SKIPPED_MODIFIED)
            self.assertEqual(target.read_bytes(), new_original)

            ev_new = ag.patch_target(target, backup_dir=backup_dir)
            self.assertEqual(ev_new.outcome, ag.PatchOutcome.REPATCHED)
            self.assertEqual(target.read_bytes(), new_original.replace(b"ineligible", b"inexigible"))
            self.assertEqual(backup_file.read_bytes(), new_original)

    def test_streaming_patch_handles_pattern_across_chunk_boundary(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "language_server.exe"
            prefix = b"A" * (ag.CHUNK_SIZE - 5)
            original = prefix + b"ineligible" + b"B" * 32 + b"ineligible"
            target.write_bytes(original)
            ev = ag.patch_target(target, backup_dir=base / "backups")
            self.assertEqual(ev.outcome, ag.PatchOutcome.PATCHED)
            expected = (prefix + b"inexigible" + b"B" * 32 + b"inexigible")
            self.assertEqual(target.read_bytes(), expected)
            self.assertEqual(target.stat().st_size, len(original))

            rv = ag.revert_target(target, backup_dir=base / "backups")
            self.assertEqual(rv.outcome, ag.RevertOutcome.RESTORED)
            self.assertEqual(target.read_bytes(), original)

    def test_patcher_stabilization_update_repatch_and_updater_defer(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "Antigravity"
            bin_dir = root / "resources" / "bin"
            bin_dir.mkdir(parents=True)
            home = base / "home"
            home.mkdir()
            ls = bin_dir / "language_server.exe"
            ls.write_bytes(b"v1 ineligible")
            sig = bin_dir / "language_server_no_sig.exe"
            sig.write_bytes(b"no marker here")
            sig_bytes = sig.read_bytes()

            now = [0.0]

            def _clock() -> float:
                return now[0]

            patcher = ag.AntigravityPatcher(
                backup_dir=base / "backups",
                roots=[root],
                home=home,
                stabilize_seconds=1.5,
                rescan_seconds=10.0,
                clock=_clock,
                sleep_fn=lambda _s: None,
            )
            with patch.object(ag, "list_antigravity_processes", return_value=[]):
                events = {e.path.name: e for e in patcher.poll_once()}
                self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.DEFERRED)
                self.assertEqual(ls.read_bytes(), b"v1 ineligible")
                self.assertEqual(events[sig.name].outcome, ag.PatchOutcome.SIGNATURE_MISSING)
                self.assertEqual(sig.read_bytes(), sig_bytes)

                # File changes during stabilization window -> timer resets.
                now[0] = 0.9
                ls.write_bytes(b"v1-upd ineligible")
                events = {e.path.name: e for e in patcher.poll_once()}
                self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.DEFERRED)

                now[0] = 1.8
                events = {e.path.name: e for e in patcher.poll_once()}
                self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.DEFERRED)

                now[0] = 2.5
                events = {e.path.name: e for e in patcher.poll_once()}
                self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.PATCHED)
                self.assertEqual(ls.read_bytes(), b"v1-upd inexigible")
                self.assertEqual(events[sig.name].outcome, ag.PatchOutcome.SIGNATURE_MISSING)

                # Updater active -> defer even for a stable unpatched file.
                ls.write_bytes(b"v2 ineligible")
                now[0] = 3.0
                updater = [ag.ProcessInfo(pid=77, name="AntigravitySetup.exe")]
                with patch.object(ag, "list_antigravity_processes", return_value=updater):
                    events = {e.path.name: e for e in patcher.poll_once()}
                    self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.DEFERRED)
                    self.assertEqual(ls.read_bytes(), b"v2 ineligible")

                now[0] = 4.6
                events = {e.path.name: e for e in patcher.poll_once()}
                self.assertEqual(events[ls.name].outcome, ag.PatchOutcome.REPATCHED)
                self.assertEqual(ls.read_bytes(), b"v2 inexigible")

                snap = patcher.snapshot()
                self.assertEqual(len(snap["targets"]), 2)
                ls_state = next(t for t in snap["targets"] if t["name"] == ls.name)
                self.assertEqual(ls_state["state"], ag.PatchState.PATCHED.value)
                self.assertIn("Патч активен", snap["summary"])

    def test_patcher_closes_whole_app_patches_and_restarts(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "Antigravity"
            bin_dir = root / "resources" / "bin"
            bin_dir.mkdir(parents=True)
            main = root / "Antigravity.exe"
            main.write_bytes(b"MZ")
            ls = bin_dir / "language_server.exe"
            ls.write_bytes(b"locked ineligible")
            home = base / "home"
            home.mkdir()
            procs = [
                ag.ProcessInfo(pid=101, name="Antigravity.exe", image_path=str(main), create_time=10.0),
                ag.ProcessInfo(pid=102, name="language_server.exe", image_path=str(ls), create_time=11.0),
            ]
            patcher = ag.AntigravityPatcher(
                backup_dir=base / "backups",
                roots=[root],
                home=home,
                stabilize_seconds=0.0,
                rescan_seconds=10.0,
                clock=lambda: 100.0,
                sleep_fn=lambda _s: None,
            )
            with (
                patch.object(ag, "list_antigravity_processes", return_value=procs),
                patch.object(ag, "close_antigravity_processes") as m_close,
                patch.object(ag, "launch_antigravity", return_value=True) as m_launch,
            ):
                events = patcher.poll_once(allow_restart=True)
                ls_event = next(e for e in events if e.path == ls)
                self.assertEqual(ls_event.outcome, ag.PatchOutcome.PATCHED)
                self.assertEqual(ls.read_bytes(), b"locked inexigible")
                m_close.assert_called_once()
                m_launch.assert_called_once_with(main)

            # With allow_restart=False a busy target is not closed.
            target2 = bin_dir / "language_server_2.exe"
            target2.write_bytes(b"ineligible busy")
            patcher2 = ag.AntigravityPatcher(
                backup_dir=base / "backups",
                roots=[root],
                home=home,
                stabilize_seconds=0.0,
                rescan_seconds=10.0,
                clock=lambda: 200.0,
                sleep_fn=lambda _s: None,
            )
            procs2 = [ag.ProcessInfo(pid=201, name="language_server_2.exe", image_path=str(target2))]
            with (
                patch.object(ag, "list_antigravity_processes", return_value=procs2),
                patch.object(ag, "close_antigravity_processes") as m_close2,
                patch.object(ag, "launch_antigravity") as m_launch2,
            ):
                events2 = patcher2.poll_once(allow_restart=False)
                ev2 = next(e for e in events2 if e.path == target2)
                self.assertEqual(ev2.outcome, ag.PatchOutcome.FAILED)
                self.assertIn("занят", ev2.message)
                self.assertEqual(target2.read_bytes(), b"ineligible busy")
                m_close2.assert_not_called()
                m_launch2.assert_not_called()

    def test_stale_process_detection(self) -> None:
        from src.antigravity_patch import ProcessInfo, find_stale_antigravity_processes

        procs = [
            ProcessInfo(1, "Antigravity.exe", create_time=100.0),
            ProcessInfo(2, "language_server.exe", create_time=100.8),
            ProcessInfo(3, "agy.exe", create_time=0.0),
            ProcessInfo(4, "Antigravity.exe", create_time=101.5),
        ]
        stale = find_stale_antigravity_processes(procs, 101.0, tolerance=0.5)
        self.assertEqual([p.pid for p in stale], [1])
        self.assertEqual(find_stale_antigravity_processes(procs, 0.0), [])
        self.assertEqual(find_stale_antigravity_processes(procs, -5.0), [])

    def test_launch_antigravity_uses_fresh_registry_env(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "Antigravity.exe"
            exe.write_bytes(b"MZ")
            fresh_env = {
                "PATH": os.environ.get("PATH", ""),
                "HTTP_PROXY": "http://127.0.0.1:17809",
                "HTTPS_PROXY": "http://127.0.0.1:17809",
                "NO_PROXY": "localhost,127.0.0.1",
                "NODE_USE_ENV_PROXY": "1",
            }
            with (
                patch.object(ag, "build_antigravity_launch_env", return_value=fresh_env) as m_env,
                patch.object(ag.subprocess, "Popen") as m_popen,
            ):
                self.assertTrue(ag.launch_antigravity(exe))
            m_env.assert_called_once_with()
            self.assertIs(m_popen.call_args.kwargs.get("env"), fresh_env)

    def test_revert_all_restores_patched_targets(self) -> None:
        import src.antigravity_patch as ag

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "Antigravity"
            bin_dir = root / "resources" / "bin"
            bin_dir.mkdir(parents=True)
            home = base / "home"
            home.mkdir()
            target = bin_dir / "language_server.exe"
            target.write_bytes(b"orig ineligible")
            patcher = ag.AntigravityPatcher(
                backup_dir=base / "backups",
                roots=[root],
                home=home,
                stabilize_seconds=0.0,
                rescan_seconds=10.0,
                clock=lambda: 50.0,
                sleep_fn=lambda _s: None,
            )
            with patch.object(ag, "list_antigravity_processes", return_value=[]):
                events = patcher.poll_once()
                self.assertEqual(events[0].outcome, ag.PatchOutcome.PATCHED)
                self.assertEqual(target.read_bytes(), b"orig inexigible")
                rv_events = patcher.revert_all(allow_restart=False)
                self.assertTrue(any(e.outcome == ag.RevertOutcome.RESTORED for e in rv_events))
                self.assertEqual(target.read_bytes(), b"orig ineligible")


class AntigravityLogTests(unittest.TestCase):
    def test_classify_ls_log_markers(self) -> None:
        from src.antigravity_logs import classify_ls_log_line

        cases = [
            ("ERROR: User location is not supported for the API use.", "region_400"),
            ('{"error":{"details":[{"reason": "unsupported_location"}]}}', "region_403_unsupported"),
            ("Your location is not eligible for this service", "region_403_ineligible"),
            (
                "Your current account is not eligible for Gemini Code Assist for individuals",
                "account_not_eligible",
            ),
            ("Gemini Code Assist is not currently available in your location", "account_not_eligible"),
            ("Plans of the unified session: 0 listed;", "account_not_eligible"),
            ("LoadCodeAssist response has no paid tier", "account_not_eligible"),
            (
                "VALIDATION_REQUIRED validation_url=https://accounts.google.com/o/oauth2/auth",
                "validation_required",
            ),
            (
                "URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse "
                "Trace: 0xabc ResponseID: AKwka8_xM",
                "success",
            ),
            ("I1218 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", None),
        ]
        for line, expected in cases:
            with self.subTest(line=line[:40]):
                self.assertEqual(classify_ls_log_line(line), expected)

    def test_log_discovery_tailer_partial_lines_and_rotation(self) -> None:
        from src.antigravity_logs import LsLogTailer, discover_ls_log_files

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            appdata = base / "AppData" / "Roaming"
            userprofile = base / "User"
            ls_log = appdata / "Antigravity" / "logs" / "language_server.log"
            ls_main = appdata / "Antigravity" / "logs" / "session-1" / "ls-main.log"
            cli_log1 = userprofile / ".gemini" / "antigravity-cli" / "log" / "cli-123.log"
            cli_log2 = userprofile / ".gemini" / "antigravity" / "log" / "cli-456.log"
            for f in (ls_log, ls_main, cli_log1, cli_log2):
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("old history error user location is not supported\n", encoding="utf-8")
            (userprofile / ".gemini" / "antigravity" / "log" / "other.log").write_text("x", encoding="utf-8")

            found = discover_ls_log_files(appdata=appdata, userprofile=userprofile)
            self.assertEqual(
                {str(p.resolve()) for p in found},
                {str(p.resolve()) for p in (ls_log, ls_main, cli_log1, cli_log2)},
            )

            tailer = LsLogTailer(appdata=appdata, userprofile=userprofile)
            self.assertEqual(tailer.poll(), [])  # existing history skipped
            self.assertEqual(tailer.poll(), [])

            with open(ls_log, "ab") as fh:
                fh.write(b"partial-start ")
            self.assertEqual(tailer.poll(), [])
            with open(ls_log, "ab") as fh:
                fh.write(b"rest of line\nrandom line\n")
            new_lines = tailer.poll()
            self.assertEqual([line for _, line in new_lines], ["partial-start rest of line", "random line"])

            # Size decrease => rotation/truncation; read from beginning.
            ls_log.write_bytes(b"streamGenerateContent ResponseID: new\n")
            rotated = tailer.poll()
            self.assertEqual([line for _, line in rotated], ["streamGenerateContent ResponseID: new"])

    def test_log_monitor_state_transitions(self) -> None:
        from src.antigravity_logs import AntigravityLogMonitor

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            appdata = base / "Roaming"
            userprofile = base / "User"
            log_dir = appdata / "Antigravity" / "logs"
            log_dir.mkdir(parents=True)
            log = log_dir / "language_server.log"
            log.write_text("old line\n", encoding="utf-8")

            now = [1000.0]
            monitor = AntigravityLogMonitor(
                appdata=appdata,
                userprofile=userprofile,
                clock=lambda: now[0],
            )
            self.assertEqual(monitor.poll(), [])
            snap = monitor.snapshot()
            self.assertEqual(snap["state"], "idle")
            self.assertEqual(snap["files_count"], 1)

            with open(log, "a", encoding="utf-8") as fh:
                fh.write("ERROR: User location is not supported\n")
            now[0] = 1001.0
            events = monitor.poll()
            self.assertEqual([e.category for e in events], ["region_400"])
            snap = monitor.snapshot()
            self.assertEqual(snap["state"], "region_blocked")
            self.assertEqual(snap["counts"]["region_400"], 1)
            self.assertIn("регион", snap["status_text"].lower())

            with open(log, "a", encoding="utf-8") as fh:
                fh.write(
                    "URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent "
                    "ResponseID: ok\n"
                )
            now[0] = 1002.0
            events = monitor.poll()
            self.assertEqual([e.category for e in events], ["success"])
            snap = monitor.snapshot()
            self.assertEqual(snap["state"], "ok")
            self.assertEqual(snap["last_success_ts"], 1002.0)

            with open(log, "a", encoding="utf-8") as fh:
                fh.write("Your current account is not eligible for Gemini Code Assist for individuals\n")
            monitor.poll()
            self.assertEqual(monitor.state, "account_blocked")

            with open(log, "a", encoding="utf-8") as fh:
                fh.write("VALIDATION_REQUIRED validation_url=https://accounts.google.com/verify\n")
            monitor.poll()
            self.assertEqual(monitor.state, "validation_required")


class AntigravityNetworkAndControllerTests(unittest.TestCase):
    def test_pac_routes_all_antigravity_hosts_and_no_proxy_exception(self) -> None:
        from src.antigravity_patch import AntigravityPatcher  # noqa: F401
        from src.constants import ANTIGRAVITY_PROXY_HOSTS

        self.assertTrue(set(ANTIGRAVITY_PROXY_HOSTS).issubset(set(DEFAULT_PROXY_DOMAINS)))
        no_proxy_parts = set(build_no_proxy_value(["198.51.100.10"]).lower().split(","))
        for host in ANTIGRAVITY_PROXY_HOSTS:
            self.assertNotIn(host.lower(), no_proxy_parts)

        pac_js = generate_pac_script(proxy_enabled=True)
        if not NODE_EXE.is_file():
            self.skipTest(f"Missing {NODE_EXE}")
        vectors = [(h, "PROXY") for h in ANTIGRAVITY_PROXY_HOSTS]
        vectors.extend(
            [
                ("daily-cloudcode-pa.googleapis.com", "PROXY"),
                ("cloudcode-pa.googleapis.com", "PROXY"),
                ("aicode.googleapis.com", "PROXY"),
                ("accounts.google.com", "PROXY"),
                ("oauth2.googleapis.com", "PROXY"),
                ("r1---sn-test.lh3.googleusercontent.com", "PROXY"),
                ("www.youtube.com", "DIRECT"),
                ("youtubei.googleapis.com", "DIRECT"),
            ]
        )
        runner_js = (
            pac_js
            + "\nfunction isPlainHostName(h){ return h.indexOf('.') === -1 && h.indexOf(':') === -1; }\n"
            + f"const vectors = {json.dumps(vectors)};\n"
            + "for (const [host, expected] of vectors) {\n"
            + "  const res = FindProxyForURL('https://' + host + '/', host);\n"
            + "  const ok = expected === 'PROXY' ? res === 'PROXY 127.0.0.1:17809; SOCKS5 127.0.0.1:17808; DIRECT' : res === 'DIRECT';\n"
            + "  if (!ok) { console.error('FAIL', host, expected, res); process.exit(1); }\n"
            + "}\n"
            + "console.log('AG_PAC_OK', vectors.length);\n"
        )
        r = subprocess.run([str(NODE_EXE), "-e", runner_js], capture_output=True, text=True, timeout=5)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("AG_PAC_OK", r.stdout)

    def test_xray_config_antigravity_rule_and_pinned_node(self) -> None:
        from src.constants import ANTIGRAVITY_PROXY_HOSTS

        dual = build_xray_config([SAMPLE_XHTTP, SAMPLE_GRPC])
        rules = dual["routing"]["rules"]
        ag_idx = next(
            i
            for i, r in enumerate(rules)
            if any(d == "domain:cloudcode-pa.googleapis.com" for d in r.get("domain", []))
        )
        direct_idx = next(
            i
            for i, r in enumerate(rules)
            if "domain:ucoz.com" in r.get("domain", []) and r.get("outboundTag") == "direct"
        )
        self.assertLess(ag_idx, direct_idx)
        ag_rule = rules[ag_idx]
        self.assertEqual(ag_rule.get("balancerTag"), "proxy-bal")
        for host in ANTIGRAVITY_PROXY_HOSTS:
            self.assertIn(f"domain:{host}", ag_rule["domain"])
        self.assertIn("balancers", dual["routing"])
        self.assertEqual(rules[-1].get("balancerTag"), "proxy-bal")

        single = build_xray_config([SAMPLE_XHTTP])
        ag_rule_single = next(
            r for r in single["routing"]["rules"] if "domain:accounts.google.com" in r.get("domain", [])
        )
        self.assertEqual(ag_rule_single.get("outboundTag"), "node-0")
        self.assertNotIn("balancers", single["routing"])

        pinned = build_xray_config([SAMPLE_XHTTP, SAMPLE_GRPC], preferred_node_index=1)
        pinned_rules = pinned["routing"]["rules"]
        ag_rule_pinned = next(
            r for r in pinned_rules if "domain:cloudcode-pa.googleapis.com" in r.get("domain", [])
        )
        self.assertEqual(ag_rule_pinned.get("outboundTag"), "node-1")
        self.assertNotIn("balancerTag", ag_rule_pinned)
        self.assertEqual(pinned_rules[-1].get("outboundTag"), "node-1")
        self.assertFalse(any("balancerTag" in r for r in pinned_rules))
        self.assertNotIn("balancers", pinned["routing"])

        pinned_mod = build_xray_config([SAMPLE_XHTTP, SAMPLE_GRPC], preferred_node_index=5)
        self.assertEqual(pinned_mod["routing"]["rules"][-1].get("outboundTag"), "node-1")

        if XRAY_EXE.is_file():
            for label, cfg in (("dual", dual), ("single", single), ("pinned", pinned)):
                with self.subTest(config=label):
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
                        self.assertEqual(res.returncode, 0, msg=combined)
                        self.assertIn("Configuration OK", combined)
                    finally:
                        if os.path.exists(tmp.name):
                            os.unlink(tmp.name)

    def test_config_roundtrip_antigravity_fields_and_timestamp_parse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.json"
            cfg = AppConfig(
                antigravity_unlock=True,
                antigravity_protect=True,
                antigravity_env_updated_ts=1234.5,
            )
            save_config(cfg, p)
            loaded = load_config(p)
            self.assertEqual(loaded, cfg)
            self.assertTrue(loaded.antigravity_unlock)
            self.assertTrue(loaded.antigravity_protect)
            self.assertEqual(loaded.antigravity_env_updated_ts, 1234.5)

            for bad in ("oops", True, None, -1, float("inf"), float("nan")):
                malformed = AppConfig.from_dict({"antigravity_env_updated_ts": bad})
                self.assertEqual(malformed.antigravity_env_updated_ts, 0.0, msg=repr(bad))
            parsed = AppConfig.from_dict({"antigravity_env_updated_ts": "42.25"})
            self.assertEqual(parsed.antigravity_env_updated_ts, 42.25)

    def test_controller_env_timestamp_failover_stale_restart_and_status(self) -> None:
        import src.antigravity_patch as ag
        from src.antigravity_logs import LogEvent

        with tempfile.TemporaryDirectory() as td:
            root_dir = Path(td)
            cfg_path = root_dir / "config.json"
            fake_root = root_dir / "Antigravity"
            fake_bin = fake_root / "resources" / "bin"
            fake_bin.mkdir(parents=True)
            fake_home = root_dir / "home"
            fake_home.mkdir()
            fake_ls = fake_bin / "language_server.exe"
            fake_ls.write_bytes(b"binary ineligible")
            log_dir = root_dir / "Roaming" / "Antigravity" / "logs"
            log_dir.mkdir(parents=True)
            log_file = log_dir / "language_server.log"
            log_file.write_text("", encoding="utf-8")

            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", lambda url: None),
                patch.object(ctrl_mod, "set_antigravity_proxy", lambda *a, **kw: None),
                patch.object(ctrl_mod, "get_local_ipv4", lambda: "192.168.1.50"),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.cfg.auto_select_strategy = False
                ctrl.cfg.subscription_url = "https://example.org/sub"
                ctrl.cfg.cached_vless_links = [SAMPLE_XHTTP, SAMPLE_GRPC]
                ctrl.cfg.proxy_antigravity = True
                ctrl.runtime = MagicMock()
                ctrl.runtime.ensure_runtime.return_value = root_dir
                ctrl.runtime.xray_exe.return_value = root_dir / "xray.exe"
                ctrl.runtime.zapret_dir.return_value = root_dir / "zapret"
                ctrl.runtime.strategy_bat_path.return_value = root_dir / "general (ALT11).bat"
                ctrl.xray = MagicMock()
                ctrl.xray.start = MagicMock()
                ctrl.xray.is_running.return_value = True
                ctrl.xray.pid = None
                ctrl.zapret = MagicMock()
                ctrl.zapret.is_running.return_value = True
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.port = 17810
                ctrl.pac_server.pac_url = "http://127.0.0.1:17810/proxy.pac?v=1"
                ctrl.pac_server.is_running.return_value = True
                ctrl.antigravity_patcher = ag.AntigravityPatcher(
                    backup_dir=root_dir / "backups",
                    roots=[fake_root],
                    home=fake_home,
                    stabilize_seconds=0.0,
                    rescan_seconds=10.0,
                    clock=lambda: 10.0,
                    sleep_fn=lambda _s: None,
                )
                ctrl.antigravity_log_monitor = ctrl_mod.AntigravityLogMonitor(
                    appdata=root_dir / "Roaming",
                    userprofile=fake_home,
                )

                ctrl.enable()
                self.assertGreater(ctrl.cfg.antigravity_env_updated_ts, 0.0)
                self.assertEqual(ctrl.xray.start.call_count, 1)

                self.assertTrue(ctrl.set_antigravity_unlock(True))
                self.assertTrue(ctrl.set_antigravity_protect(True))
                with (
                    patch.object(ag, "list_antigravity_processes", return_value=[]),
                    patch.object(ctrl_mod, "list_antigravity_processes", return_value=[]),
                ):
                    ctrl.run_antigravity_tick()
                    self.assertEqual(fake_ls.read_bytes(), b"binary inexigible")

                    # Region error with 2 servers and no stale env processes -> rotate pinned node.
                    ctrl.xray.start.reset_mock()
                    ctrl._ag_last_failover_ts = 0.0
                    evt = LogEvent(timestamp=1.0, path=log_file, category="region_400", line="user location is not supported")
                    with patch.object(ctrl_mod.time, "monotonic", return_value=1000.0):
                        ctrl._handle_antigravity_event(evt)
                    self.assertEqual(ctrl._antigravity_failover_index, 1)
                    self.assertEqual(ctrl.xray.start.call_count, 1)
                    xray_cfg = ctrl.xray.start.call_args[0][1]
                    ag_rule = next(
                        r for r in xray_cfg["routing"]["rules"]
                        if "domain:cloudcode-pa.googleapis.com" in r.get("domain", [])
                    )
                    self.assertEqual(ag_rule.get("outboundTag"), "node-1")
                    self.assertEqual(xray_cfg["routing"]["rules"][-1].get("outboundTag"), "node-1")
                    self.assertIn("Germany-2", ctrl._ag_warning)

                    # Rate limit blocks immediate second rotation.
                    with patch.object(ctrl_mod.time, "monotonic", return_value=1002.0):
                        ctrl._handle_antigravity_event(evt)
                    self.assertEqual(ctrl.xray.start.call_count, 1)
                    self.assertEqual(ctrl._antigravity_failover_index, 1)

                    # After rate limit expires -> rotates to next node.
                    with patch.object(ctrl_mod.time, "monotonic", return_value=1030.0):
                        ctrl._handle_antigravity_event(evt)
                    self.assertEqual(ctrl.xray.start.call_count, 2)
                    self.assertEqual(ctrl._antigravity_failover_index, 0)

                    # Stale env process -> restart instead of node rotation.
                    ctrl.xray.start.reset_mock()
                    ctrl._ag_last_restart_ts = 0.0
                    stale_proc = ag.ProcessInfo(
                        pid=555,
                        name="Antigravity.exe",
                        create_time=ctrl.cfg.antigravity_env_updated_ts - 5.0,
                    )
                    with (
                        patch.object(ctrl_mod, "list_antigravity_processes", return_value=[stale_proc]),
                        patch.object(ctrl_mod, "restart_antigravity_app", return_value=True) as m_restart,
                        patch.object(ctrl_mod.time, "monotonic", return_value=2000.0),
                    ):
                        ctrl._handle_antigravity_event(evt)
                        self.assertEqual(m_restart.call_count, 1)
                        ctrl.xray.start.assert_not_called()
                        with patch.object(ctrl_mod.time, "monotonic", return_value=2005.0):
                            ctrl._handle_antigravity_event(evt)
                        self.assertEqual(m_restart.call_count, 1)  # rate-limited

                    # Proxy disabled -> warning only.
                    with patch.object(ctrl_mod, "list_antigravity_processes", return_value=[]):
                        ctrl.cfg.proxy_antigravity = False
                        ctrl._ag_warning = ""
                        with patch.object(ctrl_mod.time, "monotonic", return_value=3000.0):
                            ctrl._handle_antigravity_event(evt)
                        self.assertIn("Проксировать Antigravity", ctrl._ag_warning)
                        ctrl.xray.start.reset_mock()
                        ctrl._handle_antigravity_event(evt)
                        ctrl.xray.start.assert_not_called()
                        ctrl.cfg.proxy_antigravity = True

                    status = ctrl.get_antigravity_status()
                    json.dumps(status)
                    self.assertTrue(status["unlock"])
                    self.assertTrue(status["protect"])
                    self.assertEqual(status["patch_summary"], "Патч активен (1/1)")
                    self.assertEqual(status["targets"][0]["state"], "patched")
                    self.assertIn("diagnostics", status)
                    self.assertIn("warning", status)
                    self.assertIn("summary", status)

                    telemetry = ctrl.get_telemetry_snapshot()
                    json.dumps(telemetry)
                    self.assertIn("antigravity", telemetry)
                    self.assertEqual(telemetry["antigravity"]["patch_summary"], "Патч активен (1/1)")

                    # Subscription refresh resets pinned node.
                    with patch.object(
                        ctrl_mod,
                        "fetch_subscription",
                        return_value=[SAMPLE_GRPC, SAMPLE_XHTTP],
                    ):
                        ctrl.refresh_subscription("https://example.org/sub")
                    self.assertIsNone(ctrl._antigravity_failover_index)

                    # Rollback disables unlock and restores original bytes.
                    rb = ctrl.revert_antigravity_patch()
                    self.assertTrue(rb["ok"])
                    self.assertGreaterEqual(rb["restored"], 1)
                    self.assertFalse(ctrl.cfg.antigravity_unlock)
                    self.assertEqual(fake_ls.read_bytes(), b"binary ineligible")

                ctrl.shutdown()

    def test_build_antigravity_launch_env_strips_stale_and_reads_registry(self) -> None:
        import src.win_system as win_mod

        base_env = {
            "PATH": "C:\\Windows",
            "HTTPS_PROXY": "http://old:1",
            "http_proxy": "http://lower:1",
            "NO_PROXY": "old",
            "NODE_USE_ENV_PROXY": "0",
            "AG_LS_PROXY": "stale",
            "CUSTOM": "keep",
        }
        registry_env = {
            "HTTP_PROXY": "http://127.0.0.1:17809",
            "HTTPS_PROXY": "http://127.0.0.1:17809",
            "NO_PROXY": "localhost,127.0.0.1",
            "NODE_USE_ENV_PROXY": "1",
        }
        with patch.object(win_mod, "_read_user_env_values", return_value=registry_env):
            env = win_mod.build_antigravity_launch_env(base_env)
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:17809")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:17809")
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1")
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
        self.assertEqual(env["CUSTOM"], "keep")
        self.assertNotIn("http_proxy", env)
        self.assertNotIn("AG_LS_PROXY", env)

        with patch.object(win_mod, "_read_user_env_values", return_value={}):
            disabled_env = win_mod.build_antigravity_launch_env(base_env)
        for name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "NO_PROXY",
            "NODE_USE_ENV_PROXY",
            "AG_LS_PROXY",
        ):
            self.assertNotIn(name, disabled_env)
        self.assertEqual(disabled_env["CUSTOM"], "keep")

    def test_set_antigravity_proxy_reports_changed_only_on_real_change(self) -> None:
        import contextlib

        import src.win_system as win_mod

        values: dict[str, str] = {}

        def fake_open(*args, **kwargs):
            return contextlib.nullcontext(object())

        def fake_query(key, name):
            if name in values:
                return values[name], win_mod.winreg.REG_SZ
            raise FileNotFoundError(name)

        def fake_set(key, name, reserved, kind, value):
            values[name] = value

        def fake_delete(key, name):
            if name not in values:
                raise FileNotFoundError(name)
            del values[name]

        with (
            patch.object(win_mod.winreg, "OpenKey", fake_open),
            patch.object(win_mod.winreg, "QueryValueEx", fake_query),
            patch.object(win_mod.winreg, "SetValueEx", fake_set),
            patch.object(win_mod.winreg, "DeleteValue", fake_delete),
            patch.object(win_mod, "_broadcast_environment_change", lambda: None),
            patch.object(win_mod.threading, "Thread"),
        ):
            self.assertTrue(
                win_mod.set_antigravity_proxy(
                    True,
                    "http://127.0.0.1:17809",
                    extra_no_proxy=["198.51.100.10"],
                )
            )
            self.assertFalse(
                win_mod.set_antigravity_proxy(
                    True,
                    "http://127.0.0.1:17809",
                    extra_no_proxy=["198.51.100.10"],
                )
            )
            self.assertEqual(values["HTTPS_PROXY"], "http://127.0.0.1:17809")
            self.assertEqual(values["NODE_USE_ENV_PROXY"], "1")
            self.assertIn("198.51.100.10", values["NO_PROXY"])
            self.assertTrue(win_mod.set_antigravity_proxy(False))
            self.assertFalse(win_mod.set_antigravity_proxy(False))
            self.assertEqual(values, {})

    def test_reload_keeps_antigravity_env_timestamp_and_marks_new_enable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.cfg.proxy_antigravity = True
                ctrl.cfg.dirty_ag_proxy_set = True
                ctrl.cfg.antigravity_env_updated_ts = 123.0
                with patch.object(ctrl_mod, "set_antigravity_proxy", return_value=False) as m_env:
                    ctrl._sync_antigravity_proxy_env(True, ["198.51.100.10"])
                    self.assertEqual(ctrl.cfg.antigravity_env_updated_ts, 123.0)
                    self.assertTrue(ctrl.cfg.dirty_ag_proxy_set)
                    m_env.assert_called_once()
                with patch.object(ctrl_mod, "set_antigravity_proxy", return_value=True):
                    ctrl._sync_antigravity_proxy_env(True, ["198.51.100.11"])
                self.assertEqual(ctrl.cfg.antigravity_env_updated_ts, 123.0)

                ctrl.cfg.antigravity_env_updated_ts = 0.0
                with patch.object(ctrl_mod, "set_antigravity_proxy", return_value=True):
                    ctrl._sync_antigravity_proxy_env(True, ["198.51.100.10"])
                self.assertGreater(ctrl.cfg.antigravity_env_updated_ts, 123.0)

                with patch.object(ctrl_mod, "set_antigravity_proxy", return_value=True) as m_clear:
                    ctrl._sync_antigravity_proxy_env(False)
                    m_clear.assert_called_once_with(
                        False,
                        f"http://127.0.0.1:{ctrl_mod.HTTP_PORT}",
                        extra_no_proxy=(),
                    )
                self.assertEqual(ctrl.cfg.antigravity_env_updated_ts, 0.0)
                self.assertFalse(ctrl.cfg.dirty_ag_proxy_set)

    def test_webui_antigravity_controls_and_ui_api(self) -> None:
        web_dir = ROOT / "src" / "web_ui"
        index_html = (web_dir / "index.html").read_text(encoding="utf-8")
        app_js = (web_dir / "app.js").read_text(encoding="utf-8")
        for needle in (
            "chk-ag-unlock",
            "chk-ag-protect",
            "ag-status-desc",
            "ag-restart-btn",
            "ag-rollback-btn",
            "Разблокировка входа Antigravity",
            "Защита от ошибки 400 (Antigravity)",
        ):
            self.assertIn(needle, index_html)
        for needle in (
            "set_antigravity_unlock",
            "set_antigravity_protect",
            "restart_antigravity",
            "revert_antigravity_patch",
            "renderAntigravityStatus",
            "snap.antigravity",
        ):
            self.assertIn(needle, app_js)

        import src.ui as ui_mod
        from types import SimpleNamespace

        fake_ctrl = MagicMock()
        fake_ctrl.cfg = AppConfig(
            proxy_antigravity=True,
            antigravity_unlock=True,
            antigravity_protect=True,
        )
        fake_ctrl.is_enabled = False
        fake_ctrl.is_game_vpn_enabled = False
        fake_ctrl.game_vpn_routes = []
        fake_ctrl.status_state = "off"
        fake_ctrl.status_text = "Выключено"
        fake_ctrl.get_antigravity_status.return_value = {
            "unlock": True,
            "protect": True,
            "summary": "Патч активен (1/1)",
            "warning": "",
        }
        fake_ctrl.set_antigravity_unlock.return_value = True
        fake_ctrl.set_antigravity_protect.return_value = True
        fake_ctrl.restart_antigravity.return_value = True
        fake_ctrl.revert_antigravity_patch.return_value = {
            "ok": True,
            "events": [],
            "restored": 1,
            "summary": "Восстановлено оригиналов: 1",
        }
        with (
            patch.object(ui_mod, "ErgoController", return_value=fake_ctrl),
            patch.object(ui_mod, "TrayController", return_value=MagicMock()),
        ):
            app = ui_mod.ErgoProxyApp(start_minimized=True)
            api = app.api
            init_payload = api.get_initial_state()
            json.dumps(init_payload)
            self.assertTrue(init_payload["antigravity_unlock"])
            self.assertTrue(init_payload["antigravity_protect"])
            self.assertEqual(init_payload["antigravity"]["summary"], "Патч активен (1/1)")
            self.assertEqual(api.set_antigravity_unlock(False), {"ok": True, "antigravity_unlock": False})
            self.assertEqual(api.set_antigravity_protect(False), {"ok": True, "antigravity_protect": False})
            self.assertEqual(api.restart_antigravity(), {"ok": True})
            rb = api.revert_antigravity_patch()
            json.dumps(rb)
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["restored"], 1)



class PacStaleCleanupTests(unittest.TestCase):
    def test_is_ergoproxy_pac_url(self) -> None:
        self.assertTrue(is_ergoproxy_pac_url("http://127.0.0.1:17810/proxy.pac?v=2"))
        self.assertTrue(is_ergoproxy_pac_url("http://localhost:17810/proxy.pac"))
        self.assertTrue(is_ergoproxy_pac_url("http://[::1]:17810/proxy.pac"))
        self.assertFalse(is_ergoproxy_pac_url("http://127.0.0.1:17809/proxy.pac"))
        self.assertFalse(is_ergoproxy_pac_url("http://127.0.0.1:17810/other"))
        self.assertFalse(is_ergoproxy_pac_url("http://example.com/proxy.pac"))
        self.assertFalse(is_ergoproxy_pac_url(None))
        self.assertFalse(is_ergoproxy_pac_url(""))

    def test_has_stale_ergoproxy_pac_detects_registry_and_connection_cache(self) -> None:
        import src.win_system as win_mod

        with patch.object(win_mod, "get_windows_pac_url", return_value="http://127.0.0.1:17810/proxy.pac?v=2"):
            with patch.object(win_mod, "_read_wininet_connection_bytes", return_value=b""):
                self.assertTrue(has_stale_ergoproxy_pac())

        with patch.object(win_mod, "get_windows_pac_url", return_value=None):
            with patch.object(
                win_mod,
                "_read_wininet_connection_bytes",
                return_value=b"\x00" * 20 + b"http://127.0.0.1:17810/proxy.pac?v=2" + b"\x00" * 10,
            ):
                self.assertTrue(has_stale_ergoproxy_pac())
            with patch.object(
                win_mod,
                "_read_wininet_connection_bytes",
                return_value="http://localhost:17810/proxy.pac".encode("utf-16le"),
            ):
                self.assertTrue(has_stale_ergoproxy_pac())
            with patch.object(
                win_mod,
                "_read_wininet_connection_bytes",
                return_value=b"http://example.com/proxy.pac",
            ):
                self.assertFalse(has_stale_ergoproxy_pac())

    def test_controller_initialize_clears_leftover_local_pac_without_dirty_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            save_config(AppConfig(dirty_proxy_set=False), cfg_path)
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "has_stale_ergoproxy_pac", return_value=True),
                patch.object(ctrl_mod, "set_windows_pac") as m_pac,
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.runtime = MagicMock()
                ctrl.runtime.list_strategies.return_value = []
                ctrl.pac_server = MagicMock()
                ctrl._start_maintenance_thread = MagicMock()
                ctrl._start_antigravity_thread = MagicMock()
                ctrl.initialize()
                m_pac.assert_called_once_with(None)
                self.assertFalse(ctrl.cfg.dirty_proxy_set)

    def test_controller_initialize_clears_leftover_antigravity_env_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            save_config(
                AppConfig(dirty_ag_proxy_set=True, antigravity_env_updated_ts=999.0),
                cfg_path,
            )
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "has_stale_ergoproxy_pac", return_value=False),
                patch.object(ctrl_mod, "set_windows_pac"),
                patch.object(ctrl_mod, "set_antigravity_proxy") as m_ag,
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.runtime = MagicMock()
                ctrl.runtime.list_strategies.return_value = []
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.is_running.return_value = True
                ctrl._start_maintenance_thread = MagicMock()
                ctrl._start_antigravity_thread = MagicMock()
                ctrl.initialize()
                m_ag.assert_called_once_with(False)
                self.assertFalse(ctrl.cfg.dirty_ag_proxy_set)
                self.assertEqual(ctrl.cfg.antigravity_env_updated_ts, 0.0)

    def test_build_direct_connection_settings_blob(self) -> None:
        import struct
        import src.win_system as win_mod

        existing = bytes.fromhex(
            "46000000b701000005000000000000000000000024000000"
            + b"http://127.0.0.1:17810/proxy.pac?v=3".hex()
            + "00" * 32
        )
        self.assertEqual(len(existing), 92)
        direct = win_mod._build_direct_connection_settings_blob(existing)
        self.assertEqual(len(direct), 56)
        ver, cnt, flags, proxy_len, bypass_len, pac_len = struct.unpack_from("<IIIIII", direct, 0)
        self.assertEqual(ver, 0x46)
        self.assertEqual(cnt, 0x1B8)
        self.assertEqual(flags, 1)
        self.assertEqual((proxy_len, bypass_len, pac_len), (0, 0, 0))
        self.assertNotIn(b"17810/proxy.pac", direct)
        self.assertNotIn("17810/proxy.pac".encode("utf-16le"), direct)

        fallback = win_mod._build_direct_connection_settings_blob(b"corrupt")
        ver2, cnt2, flags2, p2, b2, u2 = struct.unpack_from("<IIIIII", fallback, 0)
        self.assertEqual((ver2, cnt2, flags2, p2, b2, u2), (0x46, 2, 1, 0, 0, 0))

    def test_has_stale_ergoproxy_pac_checks_saved_legacy_settings(self) -> None:
        import src.win_system as win_mod

        def _fake_read(value_name: str = "DefaultConnectionSettings") -> bytes:
            if value_name == "SavedLegacySettings":
                return b"\x00" * 20 + b"http://127.0.0.1:17810/proxy.pac?v=3" + b"\x00" * 10
            return b"\x46\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00" + b"\x00" * 44

        with (
            patch.object(win_mod, "get_windows_pac_url", return_value=None),
            patch.object(win_mod, "_read_wininet_connection_bytes", side_effect=_fake_read),
        ):
            self.assertTrue(has_stale_ergoproxy_pac())

    def test_set_windows_pac_none_triggers_binary_fallback_when_stale(self) -> None:
        import src.win_system as win_mod

        clean_wininet = {"ok": True, "flags": 1, "proxy": None, "auto_config_url": None}
        clean_winhttp = {"auto_detect": False, "auto_config_url": None, "proxy": None, "proxy_bypass": None}

        # Case 1: API returns False -> forces blob rewrite BEFORE Internet Settings update
        for proxy_val in ("127.0.0.1:17809", "127.0.0.1:10809"):
            order: list[str] = []
            fake_key = MagicMock()
            fake_key.__enter__.return_value = fake_key
            fake_key.__exit__.return_value = False

            def _del(_k, name, _o=order):
                _o.append(f"del:{name}")
                if name == "AutoConfigURL":
                    raise FileNotFoundError

            def _set(_k, name, _r, _t, val, _o=order):
                _o.append(f"set:{name}={val}")

            with (
                patch.object(win_mod.winreg, "OpenKey", return_value=fake_key),
                patch.object(win_mod.winreg, "DeleteValue", side_effect=_del),
                patch.object(win_mod.winreg, "QueryValueEx", return_value=(proxy_val, 1)),
                patch.object(win_mod.winreg, "SetValueEx", side_effect=_set),
                patch.object(
                    win_mod,
                    "_set_wininet_per_connection_pac",
                    side_effect=lambda u, _o=order: (_o.append(f"wininet_set:{u}"), False)[1],
                ),
                patch.object(win_mod, "has_stale_ergoproxy_pac", return_value=False),
                patch.object(win_mod, "get_wininet_per_connection_state", return_value=clean_wininet),
                patch.object(win_mod, "get_winhttp_ie_proxy_config", return_value=clean_winhttp),
                patch.object(
                    win_mod,
                    "_force_clear_wininet_connection_blobs",
                    side_effect=lambda _o=order: _o.append("force_blobs"),
                ) as m_force,
                patch.object(
                    win_mod,
                    "notify_wininet_settings_changed",
                    side_effect=lambda _o=order: _o.append("notify"),
                ) as m_notify,
            ):
                win_mod.set_windows_pac(None)
                m_force.assert_called_once()
                m_notify.assert_called_once()
                self.assertEqual(
                    order,
                    [
                        "wininet_set:None",
                        "force_blobs",
                        "del:AutoConfigURL",
                        "del:ProxyServer",
                        "set:ProxyEnable=0",
                        "notify",
                    ],
                )

        # Case 2: API returns True but WinHTTP still reports ErgoProxy PAC -> forces blob rewrite before registry write
        order2: list[str] = []
        fake_key2 = MagicMock()
        fake_key2.__enter__.return_value = fake_key2
        fake_key2.__exit__.return_value = False
        with (
            patch.object(win_mod.winreg, "OpenKey", return_value=fake_key2),
            patch.object(win_mod.winreg, "DeleteValue", side_effect=FileNotFoundError),
            patch.object(win_mod.winreg, "QueryValueEx", side_effect=FileNotFoundError),
            patch.object(win_mod.winreg, "SetValueEx", side_effect=lambda _k, n, _r, _t, v: order2.append(f"set:{n}={v}")),
            patch.object(
                win_mod,
                "_set_wininet_per_connection_pac",
                side_effect=lambda u: (order2.append(f"wininet_set:{u}"), True)[1],
            ),
            patch.object(win_mod, "has_stale_ergoproxy_pac", return_value=False),
            patch.object(win_mod, "get_wininet_per_connection_state", return_value=clean_wininet),
            patch.object(
                win_mod,
                "get_winhttp_ie_proxy_config",
                return_value={"auto_detect": False, "auto_config_url": "http://127.0.0.1:17810/proxy.pac?v=3", "proxy": None, "proxy_bypass": None},
            ),
            patch.object(win_mod, "_force_clear_wininet_connection_blobs", side_effect=lambda: order2.append("force_blobs")) as m_force,
            patch.object(win_mod, "notify_wininet_settings_changed", side_effect=lambda: order2.append("notify")) as m_notify,
        ):
            win_mod.set_windows_pac(None)
            m_force.assert_called_once()
            m_notify.assert_called_once()
            self.assertEqual(order2, ["wininet_set:None", "force_blobs", "set:ProxyEnable=0", "notify"])

        # Case 3: Remote corporate ProxyServer is NOT deleted, only ProxyEnable=0 is cleared
        fake_key3 = MagicMock()
        fake_key3.__enter__.return_value = fake_key3
        fake_key3.__exit__.return_value = False
        deleted: list[str] = []
        with (
            patch.object(win_mod.winreg, "OpenKey", return_value=fake_key3),
            patch.object(win_mod.winreg, "DeleteValue", side_effect=lambda _k, n: deleted.append(n)),
            patch.object(win_mod.winreg, "QueryValueEx", return_value=("proxy.corp.example:8080", 1)),
            patch.object(win_mod.winreg, "SetValueEx") as m_set,
            patch.object(win_mod, "_set_wininet_per_connection_pac", return_value=True),
            patch.object(win_mod, "has_stale_ergoproxy_pac", return_value=False),
            patch.object(win_mod, "get_wininet_per_connection_state", return_value=clean_wininet),
            patch.object(win_mod, "get_winhttp_ie_proxy_config", return_value=clean_winhttp),
            patch.object(win_mod, "_force_clear_wininet_connection_blobs") as m_force,
            patch.object(win_mod, "notify_wininet_settings_changed"),
        ):
            win_mod.set_windows_pac(None)
            self.assertNotIn("ProxyServer", deleted)
            m_set.assert_any_call(fake_key3, "ProxyEnable", 0, win_mod.winreg.REG_DWORD, 0)
            m_force.assert_not_called()

    def test_reset_windows_proxy_enable_cases(self) -> None:
        import src.win_system as ws

        # Case 1: no ErgoProxy PAC active -> delegates to set_windows_pac(None)
        with (
            patch.object(ws, "get_windows_pac_url", return_value=None),
            patch.object(ws, "set_windows_pac") as m_clear,
            patch.object(ws, "_set_wininet_per_connection_pac") as m_wininet,
        ):
            self.assertTrue(ws._reset_windows_proxy_enable())
            m_clear.assert_called_once_with(None)
            m_wininet.assert_not_called()

        # Case 2: ErgoProxy PAC active -> re-asserts PAC in WinINet, deletes loopback ProxyServer, sets ProxyEnable=0
        pac_url = f"http://127.0.0.1:{ws.PAC_PORT}/proxy.pac?v=3"
        fake_key = MagicMock()
        fake_key.__enter__.return_value = fake_key
        fake_key.__exit__.return_value = False
        deleted: list[str] = []
        with (
            patch.object(ws, "get_windows_pac_url", return_value=pac_url),
            patch.object(ws, "_set_wininet_per_connection_pac") as m_wininet,
            patch.object(ws, "set_windows_pac") as m_clear,
            patch.object(ws.winreg, "OpenKey", return_value=fake_key),
            patch.object(ws.winreg, "QueryValueEx", return_value=("127.0.0.1:10809", ws.winreg.REG_SZ)),
            patch.object(ws.winreg, "DeleteValue", side_effect=lambda k, name: deleted.append(name)),
            patch.object(ws.winreg, "SetValueEx") as m_set,
            patch.object(ws, "notify_wininet_settings_changed") as m_notify,
        ):
            self.assertTrue(ws._reset_windows_proxy_enable())
            m_clear.assert_not_called()
            m_wininet.assert_called_once_with(pac_url)
            self.assertEqual(deleted, ["ProxyServer"])
            m_set.assert_called_once_with(fake_key, "ProxyEnable", 0, ws.winreg.REG_DWORD, 0)
            m_notify.assert_called_once()

    def test_cleanup_on_stop_clears_pac_before_stopping_xray(self) -> None:
        direct_pac_url = "http://127.0.0.1:17810/proxy.pac?v=2"

        # Case 1: pac_server running and proxy was active -> two-phase DIRECT PAC push then clear
        order1: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            save_config(AppConfig(dirty_proxy_set=True, proxy_antigravity=True), cfg_path)
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", side_effect=lambda url: order1.append(f"pac:{url}")),
                patch.object(ctrl_mod, "set_antigravity_proxy", side_effect=lambda en, **kw: order1.append(f"ag:{en}")),
                patch.object(ctrl_mod.time, "sleep"),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.is_running.return_value = True
                ctrl.pac_server.pac_url = direct_pac_url
                ctrl._update_pac_script = lambda enabled, ips: order1.append(f"script:{enabled}")
                ctrl.xray = MagicMock()
                ctrl.xray.stop.side_effect = lambda: order1.append("xray_stop")
                ctrl.zapret = MagicMock()
                ctrl.zapret.stop.side_effect = lambda: order1.append("zapret_stop")
                ctrl._cleanup_on_stop()
        self.assertEqual(
            order1,
            ["script:False", f"pac:{direct_pac_url}", "pac:None", "ag:False", "xray_stop", "zapret_stop"],
        )

        # Case 2: pac_server not running -> skips phase-1 PAC push
        order2: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            save_config(AppConfig(dirty_proxy_set=True, proxy_antigravity=True), cfg_path)
            with (
                patch.object(ctrl_mod, "load_config", lambda: load_config(cfg_path)),
                patch.object(ctrl_mod, "save_config", lambda cfg: save_config(cfg, cfg_path)),
                patch.object(ctrl_mod, "set_windows_pac", side_effect=lambda url: order2.append(f"pac:{url}")),
                patch.object(ctrl_mod, "set_antigravity_proxy", side_effect=lambda en, **kw: order2.append(f"ag:{en}")),
            ):
                ctrl = ctrl_mod.ErgoController()
                ctrl.pac_server = MagicMock()
                ctrl.pac_server.is_running.return_value = False
                ctrl._update_pac_script = lambda enabled, ips: order2.append(f"script:{enabled}")
                ctrl.xray = MagicMock()
                ctrl.xray.stop.side_effect = lambda: order2.append("xray_stop")
                ctrl.zapret = MagicMock()
                ctrl.zapret.stop.side_effect = lambda: order2.append("zapret_stop")
                ctrl._cleanup_on_stop()
        self.assertEqual(
            order2,
            ["script:False", "pac:None", "ag:False", "xray_stop", "zapret_stop"],
        )

    def test_pac_http_server_sends_strict_no_cache_headers(self) -> None:
        srv = PacServer(port=18811)
        srv.set_script(generate_pac_script(proxy_enabled=False))
        srv.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(srv.pac_url, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(
                    resp.headers.get("Cache-Control"),
                    "no-store, no-cache, must-revalidate, max-age=0",
                )
                self.assertEqual(resp.headers.get("Pragma"), "no-cache")
                self.assertEqual(resp.headers.get("Expires"), "0")
                self.assertEqual(resp.headers.get("Connection"), "close")
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
