"""Subscription fetching, VLESS URI parsing, and Xray config generation."""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, unquote, urlparse

from .constants import (
    ANTIGRAVITY_PROXY_HOSTS,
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
            "idle_timeout": 60,
            "health_check_timeout": 15,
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

    stream["sockopt"] = {
        "tcpKeepAliveIdle": 30,
        "tcpKeepAliveInterval": 10,
        "tcpNoDelay": True,
    }

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
        "streamSettings": stream,
    }


_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: dict[str, tuple[float, str]] = {}
_DNS_CACHE_TTL_SEC = 600.0


def _resolve_host_ipv4(host: str) -> str:
    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        cached = _DNS_CACHE.get(host)
        if cached is not None and (now - cached[0]) < _DNS_CACHE_TTL_SEC:
            return cached[1]
    ip_str = ""
    try:
        resolved = socket.gethostbyname(host)
        addr = ipaddress.ip_address(resolved)
        if addr.version == 4:
            ip_str = str(addr)
    except Exception:
        ip_str = ""
    if ip_str:
        with _DNS_CACHE_LOCK:
            _DNS_CACHE[host] = (time.monotonic(), ip_str)
    return ip_str


def extract_server_ips(links: list[str]) -> list[str]:
    """Return unique IPv4 addresses for all servers referenced in vless:// links."""
    hosts: list[str] = []
    seen_hosts: set[str] = set()
    for link in links:
        try:
            host = (urlparse(link.strip()).hostname or "").strip()
        except Exception:
            continue
        if host and host not in seen_hosts:
            seen_hosts.add(host)
            hosts.append(host)

    resolved_map: dict[str, str] = {}
    to_lookup: list[str] = []
    for host in hosts:
        try:
            addr = ipaddress.ip_address(host)
            if addr.version == 4:
                resolved_map[host] = str(addr)
            else:
                resolved_map[host] = ""
        except ValueError:
            to_lookup.append(host)

    if len(to_lookup) == 1:
        resolved_map[to_lookup[0]] = _resolve_host_ipv4(to_lookup[0])
    elif len(to_lookup) > 1:
        with ThreadPoolExecutor(max_workers=min(4, len(to_lookup))) as pool:
            for host, ip_str in zip(to_lookup, pool.map(_resolve_host_ipv4, to_lookup)):
                resolved_map[host] = ip_str

    ips: list[str] = []
    seen_ips: set[str] = set()
    for host in hosts:
        ip_str = resolved_map.get(host, "")
        if ip_str and ip_str not in seen_ips:
            seen_ips.add(ip_str)
            ips.append(ip_str)
    return ips


def summarize_vless_links(links: list[str]) -> list[dict[str, object]]:
    """Return safe, redacted display metadata (name, transport, security, port) for cached VLESS links."""
    transport_labels = {
        "xhttp": "XHTTP",
        "splithttp": "XHTTP",
        "grpc": "gRPC",
        "raw": "TCP",
        "tcp": "TCP",
        "ws": "WS",
        "httpupgrade": "HTTPUpgrade",
    }
    security_labels = {
        "reality": "REALITY",
        "tls": "TLS",
        "none": "NONE",
    }
    summary: list[dict[str, object]] = []
    for idx, raw in enumerate(links, start=1):
        try:
            parsed = urlparse(str(raw).strip())
            params = parse_qs(parsed.query, keep_blank_values=True)
            raw_type = str((params.get("type") or ["tcp"])[0] or "tcp").lower().strip()
            sec = str((params.get("security") or ["none"])[0] or "none").lower().strip()
            name = unquote((parsed.fragment or "").strip()) or f"Server {idx}"
            port = int(parsed.port or 443)
        except Exception:
            name = f"Server {idx}"
            raw_type = "tcp"
            sec = "none"
            port = 443
        summary.append(
            {
                "index": idx,
                "name": name,
                "transport": transport_labels.get(raw_type, raw_type.upper() or "TCP"),
                "security": security_labels.get(sec, sec.upper() or "NONE"),
                "port": port,
            }
        )
    return summary


def _is_unencrypted_public_vless(outbound: dict) -> bool:
    """Return True if outbound is plaintext VLESS pointing to a public IP (rejected by Xray 26+)."""
    if outbound.get("protocol") != "vless":
        return False
    stream = outbound.get("streamSettings") or {}
    security = str(stream.get("security") or "none").lower().strip()
    if security != "none":
        return False
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    if not vnext:
        return False
    server = vnext[0]
    users = server.get("users") or []
    encryption = str(users[0].get("encryption") or "none").lower().strip() if users else "none"
    if encryption != "none":
        return False
    addr_raw = str(server.get("address") or "").strip()
    try:
        addr = ipaddress.ip_address(addr_raw)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local)


def build_xray_config(
    links: list[str],
    socks_port: int = SOCKS_PORT,
    http_port: int = HTTP_PORT,
    tun_enabled: bool = False,
    tun_routes: list[str] | None = None,
    server_ips: list[str] | None = None,
    preferred_node_index: int | None = None,
    custom_domains: list[str] | tuple[str, ...] | None = None,
) -> dict:
    """Build complete Xray JSON config with local SOCKS5/HTTP inbounds and optional Wintun TUN.

    When ``preferred_node_index`` is set, proxy traffic is pinned to that VLESS node
    instead of using the leastPing balancer (used for Antigravity region failover).
    """
    if not links:
        raise ValueError("Список серверов пуст")

    node_outbounds: list[dict] = []
    for link in links:
        ob = parse_vless_uri(link, tag="node-tmp")
        if _is_unencrypted_public_vless(ob):
            continue
        ob["tag"] = f"node-{len(node_outbounds)}"
        node_outbounds.append(ob)
    if not node_outbounds:
        raise ValueError("В подписке нет зашифрованных VLESS-серверов (TLS/REALITY)")

    inbounds: list[dict] = [
        {
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
            "tag": "socks-in",
        },
        {
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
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

    pinned_tag: str | None = None
    if preferred_node_index is not None:
        try:
            idx = int(preferred_node_index)
        except (TypeError, ValueError):
            idx = 0
        idx = max(0, idx) % len(node_outbounds)
        pinned_tag = f"node-{idx}"

    use_balancer = len(node_outbounds) >= 2 and pinned_tag is None
    antigravity_outbound: dict = (
        {"outboundTag": pinned_tag}
        if pinned_tag is not None
        else ({"balancerTag": "proxy-bal"} if use_balancer else {"outboundTag": "node-0"})
    )

    proxy_custom_domains: list[str] = []
    seen_custom_domains: set[str] = set()
    for raw_dom in custom_domains or ():
        dom = (raw_dom or "").strip().lower().lstrip(".")
        if not dom or dom in seen_custom_domains:
            continue
        try:
            ipaddress.ip_address(dom)
            continue
        except ValueError:
            pass
        seen_custom_domains.add(dom)
        proxy_custom_domains.append(dom)

    rules: list[dict] = [
        {
            "type": "field",
            "ip": direct_cidrs,
            "outboundTag": "direct",
        },
        # Antigravity gate/auth/support hosts must always traverse Xray -> VPS.
        {
            "type": "field",
            "domain": [f"domain:{d}" for d in ANTIGRAVITY_PROXY_HOSTS],
            **antigravity_outbound,
        },
    ]
    # User custom domains override XRAY_DIRECT_DOMAINS (matching PAC priority).
    if proxy_custom_domains:
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in proxy_custom_domains],
                **antigravity_outbound,
            }
        )
    rules.append(
        {
            "type": "field",
            "domain": [f"domain:{d}" for d in XRAY_DIRECT_DOMAINS],
            "outboundTag": "direct",
        }
    )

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
        "policy": {
            "levels": {
                "0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5}
            },
            "system": {"statsInboundUplink": False, "statsInboundDownlink": False},
        },
        "inbounds": inbounds,
        "outbounds": node_outbounds
        + [
            {
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {"domainStrategy": "UseIPv4", "tcpNoDelay": True}
                },
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }

    if use_balancer:
        cfg["burstObservatory"] = {
            "subjectSelector": ["node-"],
            "pingConfig": {
                "destination": "http://cp.cloudflare.com/generate_204",
                "connectivity": "",
                "interval": "15s",
                "sampling": 2,
                "timeout": "2s",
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
    elif pinned_tag is not None:
        cfg["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "outboundTag": pinned_tag}
        )
    else:
        cfg["routing"]["rules"].append(
            {"type": "field", "network": "tcp,udp", "outboundTag": "node-0"}
        )

    return cfg
