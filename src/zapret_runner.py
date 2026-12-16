"""Zapret 2.0.0 batch parser, ipset exclusion sync, and hidden process runner."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from collections import deque
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .win_system import ProcessJobGuard

logger = logging.getLogger("ErgoProxy")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

YOUTUBE_WS_PROFILES = {
    "ws-fake": (
        '--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 '
        '--lua-desync=multidisorder:pos=1,midsld:ip_id=zero',
        '--blob=gz:0x00000000',
    ),
    "ws-disorder": (
        '--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero',
        '',
    ),
    "ws-disorder2": (
        '--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero',
        '',
    ),
}


def _read_youtube_ws_vars(zapret_dir: Path, mode_override: str | None = None) -> tuple[str, str]:
    """Read YouTube WS mode from mode_override or utils/youtube_ws.enabled."""
    if mode_override is not None and mode_override.strip():
        requested = mode_override.strip().lower()
    else:
        flag_file = zapret_dir / "utils" / "youtube_ws.enabled"
        requested = "ws-disorder"
        if flag_file.is_file():
            try:
                text = flag_file.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"(?im)^mode=([a-z][a-z0-9-]*)$", text.strip())
                if m:
                    requested = m.group(1).lower()
            except OSError:
                pass

    if requested == "disabled" or requested not in YOUTUBE_WS_PROFILES:
        return ("", "")

    actions, extra = YOUTUBE_WS_PROFILES[requested]
    opts = (
        '--wf-tcp-empty=1 --ipcache-hostname=1 '
        '--lua-init=@"..\\lua\\wssize-compensate.lua" '
        '--lua-init=@"..\\lua\\wssize-retry.lua"'
    )
    if extra:
        opts = f"{opts} {extra}"
    profile = (
        '--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com '
        '--payload=all --in-range=-s1 --lua-desync=wssize_first_retry '
        '--lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 '
        f'--payload=tls_client_hello {actions} --new'
    )
    return (opts, profile)


def _read_game_filter_vars(zapret_dir: Path) -> tuple[str, str, str]:
    """Read game filter ranges matching service.bat load_game_filter."""
    flag_file = zapret_dir / "utils" / "game_filter.enabled"
    if not flag_file.is_file():
        return ("12", "12", "12")

    mode = "disabled"
    tcp_range = "1024-65535"
    udp_range = "1024-65535"
    try:
        for line in flag_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            k, v = line.split("=", 1)
            kl = k.strip().lower()
            v = v.strip()
            if kl == "mode":
                mode = v.lower()
            elif kl == "tcp" and v:
                tcp_range = v
            elif kl == "udp" and v:
                udp_range = v
    except OSError:
        return ("12", "12", "12")

    if mode == "all":
        return (tcp_range, tcp_range, udp_range)
    if mode == "tcp":
        return (tcp_range, tcp_range, "12")
    if mode == "udp":
        return (udp_range, "12", udp_range)
    return ("12", "12", "12")


def tokenize_windows_cmdline(cmdline: str) -> list[str]:
    """Split a Windows command string into argv tokens while preserving joined quotes like --flag=\"a b\"."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    i = 0
    n = len(cmdline)
    while i < n:
        ch = cmdline[i]
        if ch == '"':
            in_quotes = not in_quotes
        elif ch.isspace() and not in_quotes:
            if buf:
                tokens.append("".join(buf))
                buf.clear()
        else:
            buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def parse_strategy_bat(
    bat_path: Path,
    zapret_dir: Path,
    youtube_ws_mode: str | None = None,
) -> list[str]:
    """Parse a Zapret 2.0.0 general*.bat file and return exact winws2.exe argument list."""
    raw_lines = bat_path.read_text(encoding="utf-8", errors="replace").splitlines()
    start_idx = -1
    for idx, line in enumerate(raw_lines):
        if "winws2.exe" in line.lower():
            start_idx = idx
            break
    if start_idx < 0:
        raise ValueError(f"В файле стратегии {bat_path.name} не найден запуск winws2.exe")

    joined_parts: list[str] = []
    for line in raw_lines[start_idx:]:
        s = line.strip()
        if not s:
            continue
        if s.endswith("^"):
            joined_parts.append(s[:-1].rstrip())
        else:
            joined_parts.append(s)

    full_line = " ".join(joined_parts)
    m = re.search(r'winws2\.exe["\s]+(.*)$', full_line, flags=re.IGNORECASE)
    if not m:
        raise ValueError(f"Не удалось извлечь аргументы winws2.exe из {bat_path.name}")
    args_str = m.group(1)

    gf, gf_tcp, gf_udp = _read_game_filter_vars(zapret_dir)
    yt_opts, yt_profile = _read_youtube_ws_vars(zapret_dir, mode_override=youtube_ws_mode)

    replacements = {
        "%BIN%": ".\\",
        "%LISTS%": "..\\lists\\",
        "%LUA%": "..\\lua\\",
        "%GameFilter%": gf,
        "%GameFilterTCP%": gf_tcp,
        "%GameFilterUDP%": gf_udp,
        "%YoutubeWSOptions%": yt_opts,
        "%YoutubeWSProfile%": yt_profile,
    }
    for var, val in replacements.items():
        args_str = args_str.replace(var, val)

    unexpanded = re.findall(r"%[A-Za-z0-9_~]+%", args_str)
    if unexpanded:
        raise ValueError(f"Неподставленные переменные в {bat_path.name}: {unexpanded}")

    return tokenize_windows_cmdline(args_str)


def sync_ipset_exclude(zapret_dir: Path, ips: list[str]) -> Path:
    """Write proxy server IPv4s alongside the required dummy CIDR to ipset-exclude-user.txt."""
    target = zapret_dir / "lists" / "ipset-exclude-user.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = ["203.0.113.113/32"]
    seen = set(lines)
    for ip in ips:
        cidr = ip if "/" in ip else f"{ip}/32"
        if cidr not in seen:
            seen.add(cidr)
            lines.append(cidr)
    payload = "\n".join(lines) + "\n"
    if target.is_file():
        try:
            if target.read_text(encoding="utf-8", errors="replace") == payload:
                return target
        except OSError:
            pass
    target.write_text(payload, encoding="utf-8")
    return target


class ZapretRunner:
    """Manages hidden background execution of winws2.exe."""

    def __init__(self, job_guard: ProcessJobGuard | None = None) -> None:
        self._job_guard = job_guard
        self._proc: subprocess.Popen | None = None
        self._logs: deque[str] = deque(maxlen=80)

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def recent_logs(self) -> list[str]:
        return list(self._logs)

    def start(
        self,
        bat_path: Path,
        zapret_dir: Path,
        exclude_ips: list[str] | None = None,
        youtube_ws_mode: str | None = None,
    ) -> None:
        self.stop()
        sync_ipset_exclude(zapret_dir, exclude_ips or [])

        winws = zapret_dir / "bin" / "winws2.exe"
        if not winws.is_file():
            raise FileNotFoundError(f"Не найден бинарник Zapret: {winws}")

        args = parse_strategy_bat(bat_path, zapret_dir, youtube_ws_mode=youtube_ws_mode)
        cmd = [str(winws)] + args

        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0

        self._logs.clear()
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(zapret_dir / "bin"),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            startupinfo=si,
        )
        if self._job_guard is not None and self._proc.pid:
            self._job_guard.assign_pid(self._proc.pid)
        Thread(target=self._drain_output, args=(self._proc,), daemon=True).start()

    def _drain_output(self, proc: subprocess.Popen) -> None:
        if not proc.stdout:
            return
        try:
            for line in proc.stdout:
                s = line.strip()
                if s:
                    self._logs.append(s)
                    logger.debug("[winws2] %s", s)
        except Exception:
            pass

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        need_taskkill = proc is None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except Exception:
                        pass
            need_taskkill = proc.poll() is None

        # Only invoke taskkill for initial orphan sweep (proc is None) or if terminate/kill failed.
        if need_taskkill:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/IM", "winws2.exe"],
                    capture_output=True,
                    creationflags=_CREATE_NO_WINDOW,
                    timeout=3,
                )
            except Exception:
                pass
