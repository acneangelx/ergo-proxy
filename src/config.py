"""Configuration persistence and domain normalization for ErgoProxy."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .constants import CONFIG_PATH


def normalize_domain(raw: str) -> str:
    """Normalize a user-entered domain or URL into a clean lowercase hostname."""
    s = raw.strip().lower()
    if not s or s.startswith("#"):
        return ""
    if "://" in s:
        parsed = urlparse(s)
        s = parsed.netloc or parsed.path
    else:
        s = s.split("/", 1)[0]
    s = s.split(":", 1)[0]
    while s.startswith("*.") or s.startswith("."):
        s = s[2:] if s.startswith("*.") else s[1:]
    s = s.strip()
    if not s or any(ch.isspace() for ch in s):
        return ""
    return s


def normalize_domain_list(items: list[str] | tuple[str, ...]) -> list[str]:
    """Normalize and deduplicate a list of domain strings while preserving order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        d = normalize_domain(item)
        if d and d not in seen:
            seen.add(d)
            result.append(d)
    return result


def parse_game_vpn_targets(raw: str) -> list[str]:
    """Parse CS2/FACEIT connect commands, IPv4 addresses, or CIDRs into deduplicated CIDRs."""
    text = str(raw or "").strip()
    if not text:
        return []

    cleaned = re.sub(r"(?im)^\s*connect\s+", "", text)
    cleaned = re.split(r";\s*password\b", cleaned, maxsplit=1, flags=re.IGNORECASE)[0]

    tokens = [tok.strip() for tok in re.split(r"[\s,;]+", cleaned) if tok.strip()]
    cidrs: list[str] = []
    seen: set[str] = set()

    for tok in tokens:
        if tok.lower() in ("connect", "password"):
            continue
        candidate = tok
        if "/" not in candidate and ":" in candidate:
            host_part, port_part = candidate.rsplit(":", 1)
            if port_part.isdigit():
                candidate = host_part
        try:
            if "/" in candidate:
                net = ipaddress.ip_network(candidate, strict=False)
                if net.version == 4:
                    cidr = str(net)
                    if cidr not in seen:
                        seen.add(cidr)
                        cidrs.append(cidr)
            else:
                addr = ipaddress.ip_address(candidate)
                if addr.version == 4:
                    cidr = f"{addr}/32"
                    if cidr not in seen:
                        seen.add(cidr)
                        cidrs.append(cidr)
        except ValueError:
            continue

    if not cidrs:
        raise ValueError(
            "Не найдено ни одного IPv4-адреса или подсети. "
            "Пример: connect 198.51.100.12:27015 или оставьте поле пустым для полного TUN."
        )
    return cidrs


def clamp_window_opacity(value: object, default: float = 0.94) -> float:
    """Parse window opacity and clamp safely to [0.82, 1.0]."""
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return default
    if not math.isfinite(num):
        return default
    return max(0.82, min(1.0, round(num, 2)))


def _parse_timestamp(value: object, default: float = 0.0) -> float:
    """Parse a non-negative finite unix timestamp safely."""
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return default
    if not math.isfinite(num) or num < 0:
        return default
    return num


YOUTUBE_WS_MODES: tuple[str, ...] = ("ws-disorder", "ws-fake", "ws-disorder2", "disabled")


def normalize_theme_mode(value: object, default: str = "dark") -> str:
    """Normalize theme mode into 'dark', 'light', or 'auto'."""
    s = str(value or "").strip().lower()
    if s in ("dark", "light", "auto"):
        return s
    return default


def normalize_youtube_ws_mode(value: object, default: str = "ws-disorder") -> str:
    """Normalize Zapret YouTube WS profile mode."""
    s = str(value or "").strip().lower()
    if s in YOUTUBE_WS_MODES:
        return s
    return default


@dataclass
class AppConfig:
    """Persistent user configuration for ErgoProxy."""

    subscription_url: str = ""
    cached_vless_links: list[str] = field(default_factory=list)
    zapret_strategy: str = "general (ALT11)"
    youtube_ws_mode: str = "ws-disorder"
    auto_select_strategy: bool = True
    autostart: bool = False
    proxy_antigravity: bool = False
    antigravity_unlock: bool = False
    antigravity_protect: bool = False
    antigravity_env_updated_ts: float = 0.0
    custom_domains: list[str] = field(default_factory=list)
    game_vpn_targets: str = ""
    show_cs2_on_main: bool = False
    window_opacity: float = 0.94
    theme_mode: str = "dark"
    auto_connect_on_start: bool = True
    dirty_proxy_set: bool = False
    dirty_ag_proxy_set: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> AppConfig:
        return cls(
            subscription_url=str(data.get("subscription_url", "")).strip(),
            cached_vless_links=[
                str(x).strip()
                for x in data.get("cached_vless_links", [])
                if str(x).strip()
            ],
            zapret_strategy=str(data.get("zapret_strategy", "general (ALT11)")).strip()
            or "general (ALT11)",
            youtube_ws_mode=normalize_youtube_ws_mode(data.get("youtube_ws_mode", "ws-disorder")),
            auto_select_strategy=bool(data.get("auto_select_strategy", True)),
            autostart=bool(data.get("autostart", False)),
            proxy_antigravity=bool(data.get("proxy_antigravity", False)),
            antigravity_unlock=bool(data.get("antigravity_unlock", False)),
            antigravity_protect=bool(data.get("antigravity_protect", False)),
            antigravity_env_updated_ts=_parse_timestamp(data.get("antigravity_env_updated_ts", 0.0)),
            custom_domains=normalize_domain_list(data.get("custom_domains", [])),
            game_vpn_targets=str(data.get("game_vpn_targets", "") or "").strip(),
            show_cs2_on_main=bool(data.get("show_cs2_on_main", False)),
            window_opacity=clamp_window_opacity(data.get("window_opacity", 0.94)),
            theme_mode=normalize_theme_mode(data.get("theme_mode", "dark")),
            auto_connect_on_start=bool(data.get("auto_connect_on_start", True)),
            dirty_proxy_set=bool(data.get("dirty_proxy_set", False)),
            dirty_ag_proxy_set=bool(data.get("dirty_ag_proxy_set", False)),
        )


def load_config(path: Path = CONFIG_PATH) -> AppConfig:
    """Load config from JSON file, returning defaults if missing or invalid."""
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return AppConfig.from_dict(data)
    except Exception:
        pass
    return AppConfig()


def save_config(cfg: AppConfig, path: Path = CONFIG_PATH) -> None:
    """Atomically write configuration to JSON file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".cfg_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
