"""Configuration persistence and domain normalization for ErgoProxy."""

from __future__ import annotations

import json
import os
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


@dataclass
class AppConfig:
    """Persistent user configuration for ErgoProxy."""

    subscription_url: str = ""
    cached_vless_links: list[str] = field(default_factory=list)
    zapret_strategy: str = "general (ALT11)"
    autostart: bool = False
    proxy_antigravity: bool = False
    custom_domains: list[str] = field(default_factory=list)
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
            autostart=bool(data.get("autostart", False)),
            proxy_antigravity=bool(data.get("proxy_antigravity", False)),
            custom_domains=normalize_domain_list(data.get("custom_domains", [])),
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
