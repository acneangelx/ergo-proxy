"""Subscription fetching, VLESS URI parsing, and Xray config generation."""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import ssl
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

from .constants import (
    GAME_TUN_DIRECT_DOMAINS,
    GAME_TUN_DIRECT_TLDS,
    HTTP_PORT,
    PRIVATE_CIDRS,
    SOCKS_PORT,
    TUN_DNS,
    TUN_GATEWAY,
    TUN_MTU,
    TUN_NAME,
    XRAY_DIRECT_DOMAINS,
)


def _decode_base64_text(raw_text: str) -> str:
    """Decode standard or URL-safe base64 string, padding '=' automatically."""
    cleaned = "".join(raw_text.strip().split())
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(cleaned).decode("utf-8", errors="replace")
            if "vless://" in decoded.lower():
                return decoded
        except Exception:
            continue
    return raw_text


def extract_vless_links(raw_payload: str) -> list[str]:
    """Extract all vless:// links from plain text or base64-encoded subscription payload."""
    text = raw_payload.strip()
    if not text:
        return []
    if "vless://" not in text.lower():
        text = _decode_base64_text(text)

    links: list[str] = []
    seen: set[str] = set()
    for line in text.replace("\r", "\n").splitlines():
        for part in line.split():
            if part.lower().startswith("vless://") and part not in seen:
                seen.add(part)
                links.append(part)
    return links


def fetch_subscription(url_or_links: str, timeout: float = 10.0) -> list[str]:
    """Fetch subscription links from an HTTP/HTTPS URL or extract pasted vless:// URIs."""
    text = url_or_links.strip()
    if not text:
        return []
    if "vless://" in text.lower() and not text.lower().startswith(("http://", "https://")):
        links = extract_vless_links(text)
        if not links:
            raise ValueError("Не удалось распознать ссылки vless://")
        return links

    if not text.lower().startswith(("http://", "https://")):
        raise ValueError("Введите URL подписки (http/https) или ссылки vless://")

    headers = {"User-Agent": "v2rayN/7.0"}
    req = urllib.request.Request(text, headers=headers)

    body = None
    last_err: Exception | None = None
    contexts = [ssl.create_default_context(), ssl._create_unverified_context()]
    for ctx in contexts:
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=ctx),
            )
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            break
        except ssl.SSLError as exc:
            last_err = exc
            continue
        except urllib.error.URLError as exc:
            last_err = exc
            if isinstance(exc.reason, ssl.SSLError):
                continue
            raise

    if body is None:
        raise RuntimeError(f"Ошибка загрузки подписки: {last_err}")

    links = extract_vless_links(body)
    if not links:
        raise ValueError("Подписка загружена, но в ней нет ни одной ссылки vless://")
    return links


def _safe_json(raw: str) -> dict:
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def parse_vless_uri(uri: str, tag: str = "node-0") -> dict:
    """Convert a vless:// share URI into an Xray outbound dict."""
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "vless":
        raise ValueError(f"Поддерживаются только ссылки vless:// (получено {parsed.scheme})")
    uuid = unquote(parsed.username or "").strip()
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    if not uuid or not host:
        raise ValueError(f"Некорректная ссылка vless://: {uri[:40]}...")

    qs = parse_qs(parsed.query, keep_blank_values=True)

    def q(key: str, default: str = "") -> str:
        vals = qs.get(key)
        return vals[0] if vals else default

    raw_type = q("type", "raw").lower().strip() or "raw"
    security = q("security", "none").lower().strip() or "none"
    encryption = q("encryption", "none").strip() or "none"
    flow = q("flow", "").strip()

    network_map = {
        "tcp": "raw",
        "raw": "raw",
        "xhttp": "xhttp",
        "splithttp": "xhttp",
        "grpc": "grpc",
        "ws": "ws",
        "httpupgrade": "httpupgrade",
    }
    network = network_map.get(raw_type, raw_type)

    # Xray rejects non-empty flow on non-RAW/non-XTLS transports like XHTTP or gRPC.
    if network != "raw":
        flow = ""

    user_obj: dict = {"id": uuid, "encryption": encryption}
    if flow:
        user_obj["flow"] = flow

    stream: dict = {"network": network, "security": security}

    if network == "xhttp":
        extra_raw = _safe_json(q("extra"))
        mode = q("mode") or str(extra_raw.get("mode", "") or "auto")
        path = q("path") or str(extra_raw.get("path", "") or "/")
        xhost = q("host") or str(extra_raw.get("host", "") or "")
        xhttp_settings: dict = {"path": path, "mode": mode}
        if xhost:
            xhttp_settings["host"] = xhost
        extra_clean = {
            k: v for k, v in extra_raw.items() if k not in ("mode", "path", "host")
        }
        xpad = q("xPaddingBytes") or q("x_padding_bytes")
        if xpad and "xPaddingBytes" not in extra_clean:
            extra_clean["xPaddingBytes"] = xpad
        if extra_clean:
            xhttp_settings["extra"] = extra_clean
        stream["xhttpSettings"] = xhttp_settings
    elif network == "grpc":
        service_name = q("serviceName") or q("path") or "grpc"
        stream["grpcSettings"] = {
            "serviceName": service_name,
            "multiMode": q("mode").lower() == "multi",
        }
    elif network == "ws":
        ws_settings: dict = {"path": q("path") or "/"}
        ws_host = q("host") or q("sni")
        if ws_host:
            ws_settings["host"] = ws_host
        stream["wsSettings"] = ws_settings
    elif network == "httpupgrade":
        hu_settings: dict = {"path": q("path") or "/"}
        hu_host = q("host") or q("sni")
        if hu_host:
            hu_settings["host"] = hu_host
        stream["httpupgradeSettings"] = hu_settings

    fp = q("fp", "chrome").strip() or "chrome"
    sni = q("sni", "").strip()
    if security == "reality":
        pbk = q("pbk", "").strip()
        sid = q("sid", "").strip()
        spx = q("spx", "/").strip() or "/"
        stream["realitySettings"] = {
            "fingerprint": fp,
            "serverName": sni or host,
            "publicKey": pbk,
            "shortId": sid,
            "spiderX": spx,
        }
    elif security == "tls":
        tls_settings: dict = {
            "serverName": sni or q("host", "") or host,
            "fingerprint": fp,
        }
        alpn_raw = q("alpn", "").strip()
        if alpn_raw:
            tls_settings["alpn"] = [a.strip() for a in alpn_raw.split(",") if a.strip()]
        if q("allowInsecure", "") in ("1", "true"):
            tls_settings["allowInsecure"] = True
        stream["tlsSettings"] = tls_settings

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
        "streamSettings": stream,
    }


def extract_server_ips(links: list[str]) -> list[str]:
    """Return unique IPv4 addresses for all servers referenced in vless:// links."""
    ips: list[str] = []
    seen: set[str] = set()
    for link in links:
        try:
            host = (urlparse(link.strip()).hostname or "").strip()
        except Exception:
            continue
        if not host:
            continue
        ip_str = ""
        try:
            addr = ipaddress.ip_address(host)
            if addr.version == 4:
                ip_str = str(addr)
        except ValueError:
            try:
                resolved = socket.gethostbyname(host)
                addr = ipaddress.ip_address(resolved)
                if addr.version == 4:
                    ip_str = str(addr)
            except Exception:
                ip_str = ""
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def build_xray_config(
    links: list[str],
    socks_port: int = SOCKS_PORT,
    http_port: int = HTTP_PORT,
    tun_enabled: bool = False,
    tun_routes: list[str] | None = None,
    server_ips: list[str] | None = None,
) -> dict:
    """Build complete Xray JSON config with local SOCKS5/HTTP inbounds and optional Wintun TUN."""
    if not links:
        raise ValueError("Список серверов пуст")

    node_outbounds = [parse_vless_uri(link, tag=f"node-{i}") for i, link in enumerate(links)]

    inbounds: list[dict] = [
        {
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            "tag": "socks-in",
        },
        {
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            "tag": "http-in",
        },
    ]

    direct_cidrs: list[str] = list(PRIVATE_CIDRS)
    seen_cidrs: set[str] = set(direct_cidrs)
    if tun_enabled:
        resolved_ips = list(server_ips) if server_ips is not None else extract_server_ips(links)
        for ip in resolved_ips:
            cidr = ip if "/" in ip else f"{ip}/32"
            if cidr not in seen_cidrs:
                seen_cidrs.add(cidr)
                direct_cidrs.append(cidr)

    rules: list[dict] = [
        {
            "type": "field",
            "ip": direct_cidrs,
            "outboundTag": "direct",
        },
        {
            "type": "field",
            "domain": [f"domain:{d}" for d in XRAY_DIRECT_DOMAINS],
            "outboundTag": "direct",
        },
    ]

    if tun_enabled:
        routes = list(tun_routes) if tun_routes else ["0.0.0.0/0"]
        tun_settings: dict = {
            "name": TUN_NAME,
            "desc": "Wintun",
            "MTU": TUN_MTU,
            "gateway": [TUN_GATEWAY],
            "autoSystemRoutingTable": routes,
            "autoOutboundsInterface": "auto",
            "autoSystemDnsToGateway": False,
        }
        if routes == ["0.0.0.0/0"]:
            tun_settings["DNS"] = list(TUN_DNS)
            rules.append(
                {
                    "type": "field",
                    "inboundTag": ["tun-in"],
                    "domain": [
                        *(f"domain:{d}" for d in GAME_TUN_DIRECT_DOMAINS),
                        *(f"domain:{tld}" for tld in GAME_TUN_DIRECT_TLDS),
                    ],
                    "outboundTag": "direct",
                }
            )

        inbounds.append(
            {
                "tag": "tun-in",
                "port": 0,
                "protocol": "tun",
                "settings": tun_settings,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        )

    cfg: dict = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": node_outbounds + [{"tag": "direct", "protocol": "freedom"}],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }

    if len(node_outbounds) >= 2:
        cfg["burstObservatory"] = {
            "subjectSelector": ["node-"],
            "pingConfig": {
                "destination": "http://cp.cloudflare.com/",
                "connectivity": "",
                "interval": "2m",
                "sampling": 2,
                "timeout": "4s",
            },
        }
        cfg["routing"]["balancers"] = [
            {
                "tag": "proxy-bal",
                "selector": ["node-"],
                "strategy": {"type": "leastPing"},
                "fallbackTag": "node-0",
            }
        ]
        cfg["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "balancerTag": "proxy-bal"}
        )
    else:
        cfg["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "outboundTag": "node-0"}
        )

    return cfg
