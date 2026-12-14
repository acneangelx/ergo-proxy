"""GitHub Releases auto-updater and atomic self-replacement for ErgoProxy."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .constants import APP_VERSION, GITHUB_RELEASES_API, HTTP_PORT, UPDATES_DIR

logger = logging.getLogger("ErgoProxy")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)


@dataclass(frozen=True)
class ReleaseInfo:
    """Metadata for an available GitHub release."""

    version: str
    tag: str
    download_url: str
    sha256_url: str
    size_bytes: int
    notes: str
    html_url: str


def parse_version(tag: str) -> tuple[int, ...]:
    """Parse a release tag like 'v1.10.2-rc1' into an integer tuple (1, 10, 2)."""
    clean = (tag or "").strip()
    if clean.lower().startswith("v"):
        clean = clean[1:].strip()
    parts: list[int] = []
    for seg in clean.split("."):
        m = re.match(r"(\d+)", seg.strip())
        if not m:
            break
        parts.append(int(m.group(1)))
    return tuple(parts) if parts else (0,)


def is_newer_version(remote: str, current: str) -> bool:
    """Return True if remote version is strictly newer than current version."""
    r = parse_version(remote)
    c = parse_version(current)
    width = max(len(r), len(c))
    r_pad = r + (0,) * (width - len(r))
    c_pad = c + (0,) * (width - len(c))
    return r_pad > c_pad


def parse_sha256_text(text: str) -> str:
    """Extract a 64-char hex SHA-256 digest from a checksum file."""
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text or "")
    if not m:
        raise ValueError("Не удалось прочитать контрольную сумму SHA-256")
    return m.group(1).lower()


def _open_url(
    url: str,
    headers: dict[str, str],
    timeout: float,
    proxy_port: int,
    use_proxy_fallback: bool,
):
    """Open URL directly first, falling back to local Xray HTTP proxy if enabled."""
    req_direct = urllib.request.Request(url, headers=headers)
    direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        return direct_opener.open(req_direct, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 or not use_proxy_fallback:
            raise
        exc.close()
    except Exception:
        if not use_proxy_fallback:
            raise

    proxy_url = f"http://127.0.0.1:{proxy_port}"
    req_proxy = urllib.request.Request(url, headers=headers)
    proxy_opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    return proxy_opener.open(req_proxy, timeout=timeout)


def check_for_update(
    current_version: str = APP_VERSION,
    api_url: str = GITHUB_RELEASES_API,
    proxy_port: int = HTTP_PORT,
    use_proxy_fallback: bool = False,
    timeout: float = 8.0,
) -> ReleaseInfo | None:
    """Check GitHub Releases latest endpoint; return ReleaseInfo if newer exe exists."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"ErgoProxy/{current_version}",
    }
    try:
        with _open_url(api_url, headers, timeout, proxy_port, use_proxy_fallback) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            exc.close()
            return None
        raise

    data = json.loads(raw)
    if not isinstance(data, dict):
        return None
    if data.get("draft") or data.get("prerelease"):
        return None

    tag = str(data.get("tag_name") or "").strip()
    if not tag or not is_newer_version(tag, current_version):
        return None

    download_url = ""
    sha256_url = ""
    size_bytes = 0
    for asset in data.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").strip().lower()
        browser_url = str(asset.get("browser_download_url") or "").strip()
        if name == "ergoproxy.exe" and browser_url:
            download_url = browser_url
            size_bytes = int(asset.get("size") or 0)
        elif name == "ergoproxy.exe.sha256" and browser_url:
            sha256_url = browser_url

    if not download_url:
        return None

    clean_version = tag[1:].strip() if tag.lower().startswith("v") else tag
    return ReleaseInfo(
        version=clean_version,
        tag=tag,
        download_url=download_url,
        sha256_url=sha256_url,
        size_bytes=size_bytes,
        notes=str(data.get("body") or "").strip(),
        html_url=str(data.get("html_url") or "").strip(),
    )


def download_update(
    release: ReleaseInfo,
    dest_dir: Path = UPDATES_DIR,
    on_progress: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
    proxy_port: int = HTTP_PORT,
    use_proxy_fallback: bool = False,
    timeout: float = 30.0,
    min_size_bytes: int = 5 * 1024 * 1024,
) -> Path:
    """Download release executable, verify PE header and SHA-256, return staged path."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    for stale in dest_dir.glob("ErgoProxy_v*.exe.part"):
        try:
            stale.unlink()
        except OSError:
            pass

    part_path = dest_dir / f"ErgoProxy_v{release.version}.exe.part"
    final_path = dest_dir / f"ErgoProxy_v{release.version}.exe"
    headers = {"User-Agent": f"ErgoProxy/{APP_VERSION}"}

    if cancel_event and cancel_event.is_set():
        raise RuntimeError("Загрузка отменена")

    hasher = hashlib.sha256()
    downloaded = 0
    try:
        with _open_url(
            release.download_url, headers, timeout, proxy_port, use_proxy_fallback
        ) as resp:
            try:
                header_len = int(resp.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                header_len = 0
            total = header_len or release.size_bytes or 0

            with open(part_path, "wb") as fh:
                while True:
                    if cancel_event and cancel_event.is_set():
                        raise RuntimeError("Загрузка отменена")
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    fh.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if on_progress is not None:
                        on_progress(downloaded, total)

        if downloaded < min_size_bytes:
            raise RuntimeError("Скачанный файл слишком мал или неполный")

        with open(part_path, "rb") as fh:
            magic = fh.read(2)
        if magic != b"MZ":
            raise RuntimeError("Скачанный файл не является исполняемым файлом Windows")

        if release.sha256_url:
            with _open_url(
                release.sha256_url, headers, timeout, proxy_port, use_proxy_fallback
            ) as resp:
                sha_text = resp.read().decode("utf-8", errors="replace")
            expected = parse_sha256_text(sha_text)
            actual = hasher.hexdigest().lower()
            if actual != expected:
                raise RuntimeError("Контрольная сумма SHA-256 не совпала — файл повреждён")

        os.replace(part_path, final_path)
        return final_path
    except Exception:
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError:
            pass
        raise


def _ps_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_swap_script(new_exe: Path, target_exe: Path, wait_pid: int) -> str:
    """Build Unicode-safe PowerShell script to atomically swap target_exe and relaunch."""
    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$waitPid = {int(wait_pid)}",
            f"$newExe = {_ps_single_quote(str(new_exe))}",
            f"$target = {_ps_single_quote(str(target_exe))}",
            "$backup = $target + '.bak'",
            "",
            "try {",
            "    Wait-Process -Id $waitPid -Timeout 10 -ErrorAction SilentlyContinue",
            "} catch {}",
            "Start-Sleep -Milliseconds 600",
            "",
            "$swapped = $false",
            "for ($i = 0; $i -lt 25; $i++) {",
            "    try {",
            "        if (Test-Path -LiteralPath $backup) {",
            "            Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue",
            "        }",
            "        if (Test-Path -LiteralPath $target) {",
            "            [System.IO.File]::Move($target, $backup)",
            "        }",
            "        try {",
            "            [System.IO.File]::Copy($newExe, $target, $true)",
            "            $swapped = $true",
            "            break",
            "        } catch {",
            "            if ((Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $target)) {",
            "                try { [System.IO.File]::Move($backup, $target) } catch {}",
            "            }",
            "            throw",
            "        }",
            "    } catch {",
            "        Start-Sleep -Milliseconds 500",
            "    }",
            "}",
            "",
            "if ($swapped) {",
            "    Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue",
            "    Remove-Item -LiteralPath $newExe -Force -ErrorAction SilentlyContinue",
            "    Start-Process -FilePath $target -WorkingDirectory (Split-Path -Parent $target)",
            "}",
            "",
            "Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue",
            "",
        ]
    )


def clean_pyinstaller_env() -> dict[str, str]:
    """Return process env without PyInstaller _MEI*/_PYI_* or proxy variables."""
    strip_exact = {
        "tcl_library",
        "tk_library",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "node_use_env_proxy",
    }
    return {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith(("_mei", "_pyi_")) and k.lower() not in strip_exact
    }


def launch_update_installer(
    new_exe: Path,
    target_exe: Path | None = None,
    updates_dir: Path = UPDATES_DIR,
) -> Path:
    """Spawn a detached hidden PowerShell updater that replaces the frozen exe and relaunches."""
    if target_exe is None:
        if not getattr(sys, "frozen", False):
            raise RuntimeError("Автообновление работает только в собранном ErgoProxy.exe")
        target_exe = Path(sys.executable).resolve()

    updates_dir.mkdir(parents=True, exist_ok=True)
    script_path = updates_dir / "apply_update.ps1"
    script_text = build_swap_script(new_exe=new_exe, target_exe=target_exe, wait_pid=os.getpid())
    # UTF-8 with BOM is required so Windows PowerShell 5.1 reads Cyrillic paths cleanly.
    script_path.write_text(script_text, encoding="utf-8-sig")

    subprocess.Popen(
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(script_path),
        ],
        env=clean_pyinstaller_env(),
        creationflags=_DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW,
        close_fds=True,
    )
    return script_path
