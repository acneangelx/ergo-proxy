"""Windows registry, WinINet PAC refresh, environment var, Task Scheduler, and mutex helpers."""

from __future__ import annotations

from collections.abc import Iterable
import base64
import ctypes
import logging
import os
import subprocess
import sys
import urllib.request
import winreg

from .constants import (
    AG_NO_PROXY_ENTRIES,
    AUTOSTART_TASK_NAME,
    HTTP_PORT,
    MUTEX_NAME,
    PAC_PORT,
    SOCKS_PORT,
)

logger = logging.getLogger("ErgoProxy")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_INTERNET_OPTION_REFRESH = 37
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_HWND_BROADCAST = 0xFFFF
_WM_SETTINGCHANGE = 0x001A
_SMTO_ABORTIFHUNG = 0x0002
_ERROR_ALREADY_EXISTS = 183


def is_admin() -> bool:
    """Return True if the current process runs with elevated administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def acquire_single_instance_mutex(name: str = MUTEX_NAME) -> int | None:
    """Create a named mutex; returns handle if primary instance, or None if already running."""
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if kernel32.GetLastError() == _ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return None
    return handle


def release_mutex(handle: int | None) -> None:
    if handle:
        try:
            ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            pass


def signal_existing_instance(port: int = PAC_PORT) -> None:
    """Ask the running ErgoProxy instance to restore its window from tray."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/__show", timeout=1.5) as resp:
            resp.read()
    except Exception:
        pass


def notify_wininet_settings_changed() -> None:
    """Notify WinINet / browsers immediately about proxy setting updates."""
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_REFRESH, 0, 0)
    except Exception as exc:
        logger.warning("InternetSetOptionW failed: %s", exc)


def set_windows_pac(pac_url: str | None) -> None:
    """Set or remove Windows AutoConfigURL (PAC) for the current user."""
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        _INTERNET_SETTINGS_KEY,
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        if pac_url:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
        else:
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except FileNotFoundError:
                pass
    notify_wininet_settings_changed()


def build_no_proxy_value(extra_hosts: Iterable[str] = ()) -> str:
    """Build deduplicated comma-separated NO_PROXY list for Antigravity IDE."""
    items: list[str] = []
    seen: set[str] = set()
    for raw in (*AG_NO_PROXY_ENTRIES, *extra_hosts):
        entry = str(raw).strip()
        if not entry:
            continue
        low = entry.lower()
        if low in seen:
            continue
        seen.add(low)
        items.append(entry)
    return ",".join(items)


def set_antigravity_proxy(
    enabled: bool,
    proxy_url: str = f"http://127.0.0.1:{HTTP_PORT}",
    extra_no_proxy: Iterable[str] = (),
) -> None:
    """Set or remove Antigravity proxy env vars in HKCU\\Environment and notify Windows."""
    managed_vars = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY")
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        if enabled:
            no_proxy_val = build_no_proxy_value(extra_no_proxy)
            winreg.SetValueEx(key, "HTTP_PROXY", 0, winreg.REG_SZ, proxy_url)
            winreg.SetValueEx(key, "HTTPS_PROXY", 0, winreg.REG_SZ, proxy_url)
            winreg.SetValueEx(key, "NO_PROXY", 0, winreg.REG_SZ, no_proxy_val)
            winreg.SetValueEx(key, "NODE_USE_ENV_PROXY", 0, winreg.REG_SZ, "1")
        else:
            for var_name in managed_vars:
                try:
                    winreg.DeleteValue(key, var_name)
                except FileNotFoundError:
                    pass

        # Always clean legacy AI Unlocker variable so Antigravity does not inherit stale state.
        try:
            winreg.DeleteValue(key, "AG_LS_PROXY")
        except FileNotFoundError:
            pass

    try:
        res = ctypes.c_ulong(0)
        ctypes.windll.user32.SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            0,
            "Environment",
            _SMTO_ABORTIFHUNG,
            1500,
            ctypes.byref(res),
        )
    except Exception as exc:
        logger.warning("WM_SETTINGCHANGE broadcast failed: %s", exc)


def current_executable_command() -> tuple[str, str]:
    """Return (executable, arguments) suitable for Task Scheduler autostart."""
    if getattr(sys, "frozen", False):
        return (sys.executable, "--minimized")
    # Dev fallback (when launched directly via python.exe)
    main_py = os.path.abspath(os.path.join(os.path.dirname(__file__), "main.py"))
    return (sys.executable, f'"{main_py}" --minimized')


def set_autostart(enabled: bool, task_name: str = AUTOSTART_TASK_NAME) -> None:
    """Create or remove an elevated Windows logon scheduled task with a 10s delay."""
    if not enabled:
        ps = f"Unregister-ScheduledTask -TaskName '{task_name}' -Confirm:$false -ErrorAction SilentlyContinue"
    else:
        exe_path, arg_str = current_executable_command()
        exe_escaped = exe_path.replace("'", "''")
        arg_escaped = arg_str.replace("'", "''")
        ps = (
            f"$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; "
            f"$action = New-ScheduledTaskAction -Execute '{exe_escaped}' -Argument '{arg_escaped}'; "
            f"$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user; "
            f"$trigger.Delay = 'PT10S'; "
            f"$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; "
            f"$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            f"-ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew; "
            f"Register-ScheduledTask -TaskName '{task_name}' -Action $action -Trigger $trigger "
            f"-Principal $principal -Settings $settings -Force | Out-Null"
        )

    encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    res = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=_CREATE_NO_WINDOW,
        timeout=15,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"Не удалось изменить автозапуск: {err}")


def discover_install_locations(task_name: str = AUTOSTART_TASK_NAME) -> list[str]:
    """Return ErgoProxy.exe paths used by the autostart task and by Desktop/Start Menu/taskbar shortcuts."""
    ps = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        f"$t = Get-ScheduledTask -TaskName '{task_name}'; "
        "if ($t) { $t.Actions | ForEach-Object { $_.Execute } }; "
        "$sh = New-Object -ComObject WScript.Shell; "
        "$roots = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('CommonDesktopDirectory'), "
        "[Environment]::GetFolderPath('StartMenu'), [Environment]::GetFolderPath('CommonStartMenu'), "
        "(Join-Path $env:APPDATA 'Microsoft\\Internet Explorer\\Quick Launch')); "
        "Get-ChildItem -Path $roots -Filter *.lnk -Recurse -Force | ForEach-Object { "
        "$p = $sh.CreateShortcut($_.FullName).TargetPath; if ($p -like '*ErgoProxy.exe') { $p } }"
    )
    encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            timeout=20,
        )
    except Exception as exc:
        logger.warning("Install location discovery failed: %s", exc)
        return []
    return [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]


def is_autostart_enabled(task_name: str = AUTOSTART_TASK_NAME) -> bool:
    """Check if the scheduled task currently exists."""
    ps = f"if (Get-ScheduledTask -TaskName '{task_name}' -ErrorAction SilentlyContinue) {{ exit 0 }} else {{ exit 1 }}"
    encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=10,
        )
        return res.returncode == 0
    except Exception:
        return False


def open_telegram_proxy(port: int = SOCKS_PORT) -> None:
    """Open Telegram Desktop's one-click SOCKS5 proxy confirmation dialog."""
    os.startfile(f"tg://socks?server=127.0.0.1&port={port}")
