"""Windows registry, WinINet PAC refresh, environment var, Task Scheduler, and mutex helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import base64
import ctypes
import ctypes.wintypes as wintypes
import logging
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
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
_INTERNET_CONNECTIONS_KEY = _INTERNET_SETTINGS_KEY + r"\Connections"
_INTERNET_OPTION_REFRESH = 37
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_INTERNET_OPTION_PER_CONNECTION_OPTION = 75
_INTERNET_OPTION_PROXY_SETTINGS_CHANGED = 95
_INTERNET_PER_CONN_FLAGS = 1
_INTERNET_PER_CONN_PROXY_SERVER = 2
_INTERNET_PER_CONN_PROXY_BYPASS = 3
_INTERNET_PER_CONN_AUTOCONFIG_URL = 4
_INTERNET_PER_CONN_FLAGS_UI = 10
_PROXY_TYPE_DIRECT = 1
_PROXY_TYPE_PROXY = 2
_PROXY_TYPE_AUTO_PROXY_URL = 4
_WININET_CONN_VALUES = ("DefaultConnectionSettings", "SavedLegacySettings")
_HWND_BROADCAST = 0xFFFF
_WM_SETTINGCHANGE = 0x001A
_SMTO_ABORTIFHUNG = 0x0002
_ERROR_ALREADY_EXISTS = 183

_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_QUERYENDSESSION = 0x0011
_WM_ENDSESSION = 0x0016
_WM_POWERBROADCAST = 0x0218
_PBT_APMRESUMESUSPEND = 0x0007
_PBT_APMRESUMEAUTOMATIC = 0x0012


class _JobIoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JobBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JobExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JobBasicLimitInformation),
        ("IoInfo", _JobIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _ProcessEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


_K32 = None
if sys.platform == "win32":
    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    _K32.CreateJobObjectW.restype = ctypes.c_void_p
    _K32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _K32.SetInformationJobObject.restype = ctypes.c_int
    _K32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    _K32.AssignProcessToJobObject.restype = ctypes.c_int
    _K32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _K32.OpenProcess.restype = ctypes.c_void_p
    _K32.TerminateProcess.argtypes = [ctypes.c_void_p, wintypes.UINT]
    _K32.TerminateProcess.restype = wintypes.BOOL
    _K32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _K32.WaitForSingleObject.restype = wintypes.DWORD
    _K32.CloseHandle.argtypes = [ctypes.c_void_p]
    _K32.CloseHandle.restype = wintypes.BOOL
    _K32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _K32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _K32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    _K32.Process32FirstW.restype = wintypes.BOOL
    _K32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ProcessEntry32W)]
    _K32.Process32NextW.restype = wintypes.BOOL
    _K32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _K32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _K32.GetCurrentProcess.argtypes = []
    _K32.GetCurrentProcess.restype = ctypes.c_void_p
    _K32.SetProcessWorkingSetSize.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
    ]
    _K32.SetProcessWorkingSetSize.restype = wintypes.BOOL
    _K32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _K32.GetModuleHandleW.restype = ctypes.c_void_p


class ProcessJobGuard:
    """Win32 Job Object with KILL_ON_JOB_CLOSE so child processes never outlive ErgoProxy."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._job: int | None = None
        if sys.platform != "win32" or _K32 is None:
            return
        job = _K32.CreateJobObjectW(None, None)
        if not job:
            logger.warning("CreateJobObjectW failed (err=%s)", ctypes.get_last_error())
            return
        info = _JobExtendedLimitInformation()
        info.BasicLimitInformation.LimitFlags = (
            _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | _JOB_OBJECT_LIMIT_BREAKAWAY_OK
        )
        ok = _K32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            logger.warning("SetInformationJobObject failed (err=%s)", ctypes.get_last_error())
            _K32.CloseHandle(job)
            return
        self._job = job

    @property
    def is_active(self) -> bool:
        return self._job is not None

    def assign_pid(self, pid: int) -> bool:
        if sys.platform != "win32" or _K32 is None or pid <= 0 or pid == os.getpid():
            return False
        with self._lock:
            job = self._job
            if not job:
                return False
            proc_handle = _K32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
            if not proc_handle:
                logger.debug(
                    "OpenProcess(%d) for Job assignment failed (err=%s)",
                    pid,
                    ctypes.get_last_error(),
                )
                return False
            try:
                ok = bool(_K32.AssignProcessToJobObject(job, proc_handle))
                if not ok:
                    logger.debug(
                        "AssignProcessToJobObject(%d) failed (err=%s)",
                        pid,
                        ctypes.get_last_error(),
                    )
                return ok
            finally:
                _K32.CloseHandle(proc_handle)

    def close(self) -> None:
        if sys.platform != "win32" or _K32 is None:
            self._job = None
            return
        with self._lock:
            job = self._job
            self._job = None
        if job:
            try:
                _K32.CloseHandle(job)
            except Exception:
                pass


def kill_orphan_process_by_path(exe_path: Path) -> int:
    """Terminate lingering child processes whose exact full image path matches exe_path."""
    if sys.platform != "win32" or _K32 is None:
        return 0
    target_norm = os.path.normcase(os.path.abspath(str(exe_path)))
    snap = _K32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return 0

    killed = 0
    my_pid = os.getpid()
    pe = _ProcessEntry32W()
    pe.dwSize = ctypes.sizeof(pe)
    buf = ctypes.create_unicode_buffer(1024)
    try:
        if not _K32.Process32FirstW(snap, ctypes.byref(pe)):
            return 0
        while True:
            pid = int(pe.th32ProcessID)
            if pid > 0 and pid != my_pid:
                h_query = _K32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h_query:
                    img_norm = ""
                    try:
                        size = wintypes.DWORD(len(buf))
                        if _K32.QueryFullProcessImageNameW(h_query, 0, buf, ctypes.byref(size)):
                            img_norm = os.path.normcase(os.path.abspath(buf.value))
                    finally:
                        _K32.CloseHandle(h_query)
                    if img_norm == target_norm:
                        h_term = _K32.OpenProcess(_PROCESS_TERMINATE | _SYNCHRONIZE, False, pid)
                        if not h_term:
                            h_term = _K32.OpenProcess(_PROCESS_TERMINATE, False, pid)
                        if h_term:
                            try:
                                if _K32.TerminateProcess(h_term, 1):
                                    _K32.WaitForSingleObject(h_term, 1500)
                                    killed += 1
                                    logger.info("Terminated orphan process %s (pid=%d)", exe_path.name, pid)
                            finally:
                                _K32.CloseHandle(h_term)
            if not _K32.Process32NextW(snap, ctypes.byref(pe)):
                break
    except Exception as exc:
        logger.debug("kill_orphan_process_by_path error: %s", exc)
    finally:
        _K32.CloseHandle(snap)
    return killed


_HAPP_EXACT_PROCESS_NAMES = frozenset(
    {
        "happ.exe",
        "happd.exe",
        "happ-diag.exe",
        "happ-tcping.exe",
        "tun2proxy.exe",
        "tun2proxy-bin.exe",
        "udpgw-server.exe",
    }
)
_HAPP_PATH_GUARDED_NAMES = frozenset({"xray.exe", "sing-box.exe"})
_HAPP_ACTIVE_STATES = frozenset({"RUNNING", "START_PENDING", "STOP_PENDING"})


def _is_happ_process(exe_name: str, full_path: str) -> bool:
    low_name = str(exe_name or "").strip().lower()
    if low_name in _HAPP_EXACT_PROCESS_NAMES:
        return True
    if low_name in _HAPP_PATH_GUARDED_NAMES:
        low_path = str(full_path or "").replace("/", "\\").lower()
        return "\\happ\\" in low_path
    return False


def _list_happ_services() -> list[tuple[str, str]]:
    """Return active Windows services belonging to Happ (e.g. HappService)."""
    if sys.platform != "win32":
        return []
    services: list[tuple[str, str]] = []
    try:
        res = subprocess.run(
            ["sc.exe", "query", "type=", "service", "state=", "active"],
            capture_output=True,
            text=True,
            encoding="oem",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            timeout=4,
        )
        cur_name = ""
        for raw_line in (res.stdout or "").splitlines():
            line = raw_line.strip()
            if line.upper().startswith("SERVICE_NAME:"):
                cur_name = line.split(":", 1)[1].strip()
            elif line.upper().startswith("STATE") and cur_name:
                if "happ" in cur_name.lower():
                    state_tok = ""
                    parts = line.split()
                    for tok in parts:
                        up = tok.upper()
                        if up in _HAPP_ACTIVE_STATES or up == "STOPPED":
                            state_tok = up
                            break
                    if state_tok in _HAPP_ACTIVE_STATES:
                        services.append((cur_name, state_tok))
                cur_name = ""
    except Exception as exc:
        logger.debug("_list_happ_services error: %s", exc)

    if not services:
        try:
            res = subprocess.run(
                ["sc.exe", "query", "HappService"],
                capture_output=True,
                text=True,
                encoding="oem",
                errors="replace",
                creationflags=_CREATE_NO_WINDOW,
                timeout=4,
            )
            text_up = (res.stdout or "").upper()
            if any(st in text_up for st in _HAPP_ACTIVE_STATES):
                for st in _HAPP_ACTIVE_STATES:
                    if st in text_up:
                        services.append(("HappService", st))
                        break
        except Exception as exc:
            logger.debug("sc query HappService fallback error: %s", exc)

    return services


def _find_happ_processes() -> list[tuple[int, str, str]]:
    """Return [(pid, exe_name, full_path)] for running Happ processes (never touches ErgoProxy runtime)."""
    if sys.platform != "win32" or _K32 is None:
        return []
    snap = _K32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return []

    matches: list[tuple[int, str, str]] = []
    my_pid = os.getpid()
    pe = _ProcessEntry32W()
    pe.dwSize = ctypes.sizeof(pe)
    buf = ctypes.create_unicode_buffer(1024)
    try:
        if not _K32.Process32FirstW(snap, ctypes.byref(pe)):
            return []
        while True:
            pid = int(pe.th32ProcessID)
            exe_name = str(pe.szExeFile or "")
            low_name = exe_name.lower()
            if pid > 0 and pid != my_pid and (
                low_name in _HAPP_EXACT_PROCESS_NAMES or low_name in _HAPP_PATH_GUARDED_NAMES
            ):
                full_path = ""
                h_query = _K32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h_query:
                    try:
                        size = wintypes.DWORD(len(buf))
                        if _K32.QueryFullProcessImageNameW(h_query, 0, buf, ctypes.byref(size)):
                            full_path = buf.value
                    finally:
                        _K32.CloseHandle(h_query)
                if _is_happ_process(exe_name, full_path):
                    matches.append((pid, exe_name, full_path))
            if not _K32.Process32NextW(snap, ctypes.byref(pe)):
                break
    except Exception as exc:
        logger.debug("_find_happ_processes error: %s", exc)
    finally:
        _K32.CloseHandle(snap)
    return matches


def _reset_windows_proxy_enable() -> bool:
    """Clear leftover manual ProxyEnable=1, loopback ProxyServer, and WinINet proxy flags (e.g. from Happ)."""
    if sys.platform != "win32":
        return False
    try:
        cur_pac = get_windows_pac_url()
        if cur_pac and is_ergoproxy_pac_url(cur_pac):
            _set_wininet_per_connection_pac(cur_pac)
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                _INTERNET_SETTINGS_KEY,
                0,
                winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
            ) as key:
                try:
                    proxy_server, _kind = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    proxy_server = None
                if _is_local_manual_proxy(proxy_server):
                    try:
                        winreg.DeleteValue(key, "ProxyServer")
                    except FileNotFoundError:
                        pass
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            notify_wininet_settings_changed()
        else:
            set_windows_pac(None)
        return True
    except Exception as exc:
        logger.debug("_reset_windows_proxy_enable error: %s", exc)
        return False


def get_happ_status() -> dict:
    """Return live status of Happ Windows services and processes."""
    services = _list_happ_services()
    procs = _find_happ_processes()
    return {
        "running": bool(services or procs),
        "services": [name for name, _ in services],
        "processes": sorted({name for _, name, _ in procs}),
    }


def kill_happ() -> dict:
    """Stop Happ Windows services, terminate Happ processes (never ErgoProxy xray), and reset ProxyEnable."""
    stopped_services: list[str] = []
    killed_processes: list[str] = []

    services = _list_happ_services()
    for svc_name, _ in services:
        try:
            subprocess.run(
                ["sc.exe", "stop", svc_name],
                capture_output=True,
                text=True,
                encoding="oem",
                errors="replace",
                creationflags=_CREATE_NO_WINDOW,
                timeout=5,
            )
            stopped_services.append(svc_name)
        except Exception as exc:
            logger.warning("Failed to stop service %s: %s", svc_name, exc)

    if stopped_services:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not _list_happ_services():
                break
            time.sleep(0.25)

    procs = _find_happ_processes()
    if sys.platform == "win32" and _K32 is not None:
        for pid, exe_name, _full_path in procs:
            h_term = _K32.OpenProcess(_PROCESS_TERMINATE | _SYNCHRONIZE, False, pid)
            if not h_term:
                h_term = _K32.OpenProcess(_PROCESS_TERMINATE, False, pid)
            if h_term:
                try:
                    if _K32.TerminateProcess(h_term, 1):
                        _K32.WaitForSingleObject(h_term, 1500)
                        if exe_name not in killed_processes:
                            killed_processes.append(exe_name)
                        logger.info("Terminated Happ process %s (pid=%d)", exe_name, pid)
                finally:
                    _K32.CloseHandle(h_term)

    proxy_reset = _reset_windows_proxy_enable()
    after = get_happ_status()
    return {
        "stopped_services": stopped_services,
        "killed_processes": killed_processes,
        "proxy_reset": proxy_reset,
        "still_running": bool(after["running"]),
    }


class SystemLifecycleWatcher:
    """Invisible Win32 top-level window listening for shutdown/logoff and wake-from-sleep."""

    def __init__(
        self,
        on_session_end: Callable[[], None] | None = None,
        on_system_resume: Callable[[], None] | None = None,
    ) -> None:
        self._on_session_end = on_session_end
        self._on_system_resume = on_system_resume
        self._lock = threading.Lock()
        self._hwnd: int = 0
        self._thread: threading.Thread | None = None
        self._session_ended = False
        self._last_resume_ts = 0.0
        self._wndproc_ref = None

    def start(self) -> None:
        if sys.platform != "win32" or _K32 is None:
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            ready = threading.Event()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(ready,),
                name="ErgoLifecycleWatcher",
                daemon=True,
            )
            self._thread.start()
        ready.wait(timeout=1.5)

    def _run_loop(self, ready: threading.Event) -> None:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        lresult_type = ctypes.c_ssize_t
        wndproc_type = ctypes.WINFUNCTYPE(
            lresult_type,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        class _WndClassExW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", wndproc_type),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", ctypes.c_void_p),
                ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p),
                ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", ctypes.c_void_p),
            ]

        u32.DefWindowProcW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        u32.DefWindowProcW.restype = lresult_type
        u32.RegisterClassExW.argtypes = [ctypes.POINTER(_WndClassExW)]
        u32.RegisterClassExW.restype = wintypes.ATOM
        u32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            ctypes.c_void_p,
            wintypes.LPVOID,
        ]
        u32.CreateWindowExW.restype = wintypes.HWND
        u32.GetMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
        ]
        u32.GetMessageW.restype = wintypes.BOOL
        u32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.TranslateMessage.restype = wintypes.BOOL
        u32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.DispatchMessageW.restype = lresult_type
        u32.DestroyWindow.argtypes = [wintypes.HWND]
        u32.DestroyWindow.restype = wintypes.BOOL
        u32.PostQuitMessage.argtypes = [ctypes.c_int]
        u32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]

        watcher = self

        @wndproc_type
        def _wnd_proc(hwnd, msg, wparam, lparam):
            if msg == _WM_QUERYENDSESSION:
                return 1
            if msg == _WM_ENDSESSION:
                if wparam:
                    with watcher._lock:
                        already = watcher._session_ended
                        watcher._session_ended = True
                    if not already and watcher._on_session_end is not None:
                        try:
                            watcher._on_session_end()
                        except Exception as exc:
                            logger.warning("Session end cleanup failed: %s", exc)
                return 0
            if msg == _WM_POWERBROADCAST:
                if wparam in (_PBT_APMRESUMESUSPEND, _PBT_APMRESUMEAUTOMATIC):
                    now = time.monotonic()
                    fire = False
                    with watcher._lock:
                        if now - watcher._last_resume_ts >= 3.0:
                            watcher._last_resume_ts = now
                            fire = True
                    if fire and watcher._on_system_resume is not None:
                        threading.Thread(
                            target=watcher._on_system_resume,
                            name="ErgoSystemResume",
                            daemon=True,
                        ).start()
                return 1
            if msg == _WM_CLOSE:
                u32.DestroyWindow(hwnd)
                return 0
            if msg == _WM_DESTROY:
                u32.PostQuitMessage(0)
                return 0
            return u32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc_ref = _wnd_proc
        hinst = _K32.GetModuleHandleW(None)
        cls_name = f"ErgoProxyLifecycle_{os.getpid()}_{id(self)}"
        wc = _WndClassExW()
        wc.cbSize = ctypes.sizeof(wc)
        wc.lpfnWndProc = _wnd_proc
        wc.hInstance = hinst
        wc.lpszClassName = cls_name

        atom = u32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            ready.set()
            return
        # Invisible top-level window (parent=None) receives WM_ENDSESSION and WM_POWERBROADCAST.
        hwnd = u32.CreateWindowExW(0, cls_name, "ErgoLifecycle", 0, 0, 0, 0, 0, None, None, hinst, None)
        with self._lock:
            self._hwnd = int(hwnd or 0)
        ready.set()
        if not hwnd:
            u32.UnregisterClassW(cls_name, hinst)
            return

        msg = wintypes.MSG()
        try:
            while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                u32.TranslateMessage(ctypes.byref(msg))
                u32.DispatchMessageW(ctypes.byref(msg))
        finally:
            with self._lock:
                self._hwnd = 0
            try:
                u32.UnregisterClassW(cls_name, hinst)
            except Exception:
                pass
            self._wndproc_ref = None

    def stop(self) -> None:
        if sys.platform != "win32":
            return
        with self._lock:
            hwnd = self._hwnd
            thread = self._thread
        if hwnd:
            try:
                u32 = ctypes.WinDLL("user32", use_last_error=True)
                u32.PostMessageW.argtypes = [
                    wintypes.HWND,
                    wintypes.UINT,
                    wintypes.WPARAM,
                    wintypes.LPARAM,
                ]
                u32.PostMessageW.restype = wintypes.BOOL
                u32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            except Exception:
                pass
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        with self._lock:
            self._thread = None


def trim_working_set() -> None:
    """Ask Windows to trim non-essential working set pages when hiding UI to tray."""
    if sys.platform != "win32" or _K32 is None:
        return
    try:
        proc = _K32.GetCurrentProcess()
        if proc:
            _K32.SetProcessWorkingSetSize(proc, ctypes.c_size_t(-1), ctypes.c_size_t(-1))
    except Exception:
        pass


def get_local_ipv4() -> str:
    """Return the primary local outbound IPv4 address via a zero-packet UDP connect."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 53))
        return str(sock.getsockname()[0] or "")
    except OSError:
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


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


_ISO_WININET_DLL = None
_ISO_WINHTTP_DLL = None
_ISO_KERNEL32_GLOBAL_DLL = None
_ISO_USER32_BROADCAST_DLL = None


def _get_wininet_dll():
    """Return an isolated WinINet handle without mutating global ctypes.windll."""
    global _ISO_WININET_DLL
    if _ISO_WININET_DLL is None:
        dll = ctypes.WinDLL("wininet", use_last_error=True)
        dll.InternetSetOptionW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dll.InternetSetOptionW.restype = wintypes.BOOL
        dll.InternetQueryOptionW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
        ]
        dll.InternetQueryOptionW.restype = wintypes.BOOL
        _ISO_WININET_DLL = dll
    return _ISO_WININET_DLL


def _get_winhttp_dll():
    """Return an isolated WinHTTP handle without mutating global ctypes.windll."""
    global _ISO_WINHTTP_DLL
    if _ISO_WINHTTP_DLL is None:
        dll = ctypes.WinDLL("winhttp", use_last_error=True)
        dll.WinHttpGetIEProxyConfigForCurrentUser.argtypes = [ctypes.c_void_p]
        dll.WinHttpGetIEProxyConfigForCurrentUser.restype = wintypes.BOOL
        _ISO_WINHTTP_DLL = dll
    return _ISO_WINHTTP_DLL


def _get_kernel32_global_dll():
    """Return an isolated kernel32 handle for GlobalFree without mutating ctypes.windll."""
    global _ISO_KERNEL32_GLOBAL_DLL
    if _ISO_KERNEL32_GLOBAL_DLL is None:
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        dll.GlobalFree.argtypes = [wintypes.HANDLE]
        dll.GlobalFree.restype = wintypes.HANDLE
        _ISO_KERNEL32_GLOBAL_DLL = dll
    return _ISO_KERNEL32_GLOBAL_DLL


def _get_user32_broadcast_dll():
    """Return an isolated user32 handle for WM_SETTINGCHANGE broadcasts."""
    global _ISO_USER32_BROADCAST_DLL
    if _ISO_USER32_BROADCAST_DLL is None:
        dll = ctypes.WinDLL("user32", use_last_error=True)
        dll.SendMessageTimeoutW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPCWSTR,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        dll.SendMessageTimeoutW.restype = ctypes.c_ssize_t
        _ISO_USER32_BROADCAST_DLL = dll
    return _ISO_USER32_BROADCAST_DLL


class _WinHttpCurrentUserIEProxyConfig(ctypes.Structure):
    _fields_ = [
        ("fAutoDetect", wintypes.BOOL),
        ("lpszAutoConfigUrl", ctypes.c_void_p),
        ("lpszProxy", ctypes.c_void_p),
        ("lpszProxyBypass", ctypes.c_void_p),
    ]


def get_winhttp_ie_proxy_config() -> dict[str, object]:
    """Read current-user IE/WinHTTP proxy config (used by Firefox/WinHTTP)."""
    result: dict[str, object] = {
        "auto_detect": False,
        "auto_config_url": None,
        "proxy": None,
        "proxy_bypass": None,
    }
    try:
        cfg = _WinHttpCurrentUserIEProxyConfig()
        winhttp = _get_winhttp_dll()
        if not winhttp.WinHttpGetIEProxyConfigForCurrentUser(ctypes.byref(cfg)):
            return result
        kernel32 = _get_kernel32_global_dll()
        result["auto_detect"] = bool(cfg.fAutoDetect)
        for field_name, out_key in (
            ("lpszAutoConfigUrl", "auto_config_url"),
            ("lpszProxy", "proxy"),
            ("lpszProxyBypass", "proxy_bypass"),
        ):
            ptr = getattr(cfg, field_name)
            if ptr:
                try:
                    text = ctypes.wstring_at(ptr)
                    result[out_key] = text or None
                finally:
                    kernel32.GlobalFree(wintypes.HANDLE(ptr))
    except Exception as exc:
        logger.debug("WinHttpGetIEProxyConfigForCurrentUser failed: %s", exc)
    return result


def _broadcast_internet_settings_change() -> None:
    try:
        res = ctypes.c_size_t(0)
        _get_user32_broadcast_dll().SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            0,
            "Internet Settings",
            _SMTO_ABORTIFHUNG,
            300,
            ctypes.byref(res),
        )
    except Exception as exc:
        logger.debug("WM_SETTINGCHANGE (Internet Settings) failed: %s", exc)


def notify_wininet_settings_changed() -> None:
    """Notify WinINet / WinHTTP / browsers immediately about proxy setting updates."""
    try:
        wininet = _get_wininet_dll()
        wininet.InternetSetOptionW(None, _INTERNET_OPTION_PROXY_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, _INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, _INTERNET_OPTION_REFRESH, None, 0)
    except Exception as exc:
        logger.warning("InternetSetOptionW failed: %s", exc)
    threading.Thread(
        target=_broadcast_internet_settings_change,
        name="ErgoInetBroadcast",
        daemon=True,
    ).start()


class _InternetPerConnOptionValue(ctypes.Union):
    _fields_ = [
        ("dwValue", wintypes.DWORD),
        ("pszValue", wintypes.LPWSTR),
        ("ftValue", wintypes.FILETIME),
    ]


class _InternetPerConnOption(ctypes.Structure):
    _fields_ = [
        ("dwOption", wintypes.DWORD),
        ("value", _InternetPerConnOptionValue),
    ]


class _InternetPerConnOptionList(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("pszConnection", wintypes.LPWSTR),
        ("dwOptionCount", wintypes.DWORD),
        ("dwOptionError", wintypes.DWORD),
        ("pOptions", ctypes.POINTER(_InternetPerConnOption)),
    ]


class _InternetPerConnOptionQueryValue(ctypes.Union):
    _fields_ = [
        ("dwValue", wintypes.DWORD),
        ("pszValue", ctypes.c_void_p),
        ("ftValue", wintypes.FILETIME),
    ]


class _InternetPerConnOptionQuery(ctypes.Structure):
    _fields_ = [
        ("dwOption", wintypes.DWORD),
        ("value", _InternetPerConnOptionQueryValue),
    ]


class _InternetPerConnOptionQueryList(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("pszConnection", wintypes.LPWSTR),
        ("dwOptionCount", wintypes.DWORD),
        ("dwOptionError", wintypes.DWORD),
        ("pOptions", ctypes.POINTER(_InternetPerConnOptionQuery)),
    ]


def get_wininet_per_connection_state() -> dict[str, object]:
    """Read current WinINet per-connection proxy state (read-only)."""
    result: dict[str, object] = {
        "ok": False,
        "flags": 0,
        "proxy": None,
        "auto_config_url": None,
    }
    try:
        opts = (_InternetPerConnOptionQuery * 3)()
        opts[0].dwOption = _INTERNET_PER_CONN_FLAGS
        opts[1].dwOption = _INTERNET_PER_CONN_PROXY_SERVER
        opts[2].dwOption = _INTERNET_PER_CONN_AUTOCONFIG_URL
        option_list = _InternetPerConnOptionQueryList()
        option_list.dwSize = ctypes.sizeof(_InternetPerConnOptionQueryList)
        option_list.pszConnection = None
        option_list.dwOptionCount = 3
        option_list.dwOptionError = 0
        option_list.pOptions = opts
        buf_size = wintypes.DWORD(ctypes.sizeof(option_list))
        wininet = _get_wininet_dll()
        ok = bool(
            wininet.InternetQueryOptionW(
                None,
                _INTERNET_OPTION_PER_CONNECTION_OPTION,
                ctypes.byref(option_list),
                ctypes.byref(buf_size),
            )
        )
        if not ok:
            return result
        kernel32 = _get_kernel32_global_dll()
        result["ok"] = True
        result["flags"] = int(opts[0].value.dwValue)
        for idx, out_key in ((1, "proxy"), (2, "auto_config_url")):
            ptr = opts[idx].value.pszValue
            if ptr:
                try:
                    text = ctypes.wstring_at(ptr)
                    result[out_key] = text or None
                finally:
                    kernel32.GlobalFree(wintypes.HANDLE(ptr))
    except Exception as exc:
        logger.debug("InternetQueryOptionW(PER_CONNECTION_OPTION) failed: %s", exc)
    return result


def _set_wininet_per_connection_pac(pac_url: str | None) -> bool:
    """Apply or clear per-connection WinINet PAC/proxy settings via InternetSetOptionW."""
    try:
        wininet = _get_wininet_dll()
        flags = (_PROXY_TYPE_DIRECT | _PROXY_TYPE_AUTO_PROXY_URL) if pac_url else _PROXY_TYPE_DIRECT
        # Keep string buffers alive for the duration of InternetSetOptionW.
        # Pass "" (not None) when clearing so WinINet explicitly wipes values.
        pac_str = str(pac_url).strip() if pac_url else ""
        empty = ""

        def _invoke(clear_manual_proxy: bool) -> tuple[bool, int, int]:
            count = 4 if (not pac_url and clear_manual_proxy) else 2
            opts = (_InternetPerConnOption * count)()
            opts[0].dwOption = _INTERNET_PER_CONN_FLAGS
            opts[0].value.dwValue = flags
            opts[1].dwOption = _INTERNET_PER_CONN_AUTOCONFIG_URL
            opts[1].value.pszValue = pac_str
            if count == 4:
                opts[2].dwOption = _INTERNET_PER_CONN_PROXY_SERVER
                opts[2].value.pszValue = empty
                opts[3].dwOption = _INTERNET_PER_CONN_PROXY_BYPASS
                opts[3].value.pszValue = empty
            option_list = _InternetPerConnOptionList()
            option_list.dwSize = ctypes.sizeof(_InternetPerConnOptionList)
            option_list.pszConnection = None
            option_list.dwOptionCount = count
            option_list.dwOptionError = 0
            option_list.pOptions = opts
            ctypes.set_last_error(0)
            ok = bool(
                wininet.InternetSetOptionW(
                    None,
                    _INTERNET_OPTION_PER_CONNECTION_OPTION,
                    ctypes.byref(option_list),
                    ctypes.sizeof(option_list),
                )
            )
            return ok, ctypes.get_last_error(), int(option_list.dwOptionError)

        ok, err, opt_err = _invoke(clear_manual_proxy=True)
        if not ok and not pac_url:
            ok, err, opt_err = _invoke(clear_manual_proxy=False)
        if not ok:
            logger.warning(
                "InternetSetOptionW(PER_CONNECTION_OPTION, pac=%s) failed: winerr=%s opt_err=%s",
                bool(pac_url),
                err,
                opt_err,
            )
        return ok
    except Exception as exc:
        logger.warning("Failed to update WinINet connection PAC state: %s", exc)
        return False


def _reset_wininet_connection_to_direct() -> bool:
    """Clear cached WinINet connection flags/PAC URL left in DefaultConnectionSettings."""
    return _set_wininet_per_connection_pac(None)


def _build_direct_connection_settings_blob(existing: bytes = b"") -> bytes:
    """Build a minimal Windows WinINet 0x46 direct connection settings REG_BINARY record."""
    counter = 1
    if len(existing) >= 12 and struct.unpack_from("<I", existing, 0)[0] == 0x46:
        counter = struct.unpack_from("<I", existing, 4)[0]
    next_counter = (counter + 1) & 0xFFFFFFFF
    header = struct.pack("<IIIIII", 0x46, next_counter, _PROXY_TYPE_DIRECT, 0, 0, 0)
    return header + (b"\x00" * 32)


def _force_clear_wininet_connection_blobs() -> None:
    """Rewrite DefaultConnectionSettings and SavedLegacySettings directly to PROXY_TYPE_DIRECT."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _INTERNET_CONNECTIONS_KEY,
            0,
            winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
        ) as key:
            for value_name in _WININET_CONN_VALUES:
                exists = False
                existing = b""
                try:
                    raw, kind = winreg.QueryValueEx(key, value_name)
                    exists = True
                    if kind == winreg.REG_BINARY and isinstance(raw, (bytes, bytearray)):
                        existing = bytes(raw)
                except FileNotFoundError:
                    exists = False
                if value_name == "DefaultConnectionSettings" or exists:
                    new_blob = _build_direct_connection_settings_blob(existing)
                    winreg.SetValueEx(key, value_name, 0, winreg.REG_BINARY, new_blob)
    except OSError as exc:
        logger.warning("Failed to force-clear WinINet connection blobs: %s", exc)


def get_windows_pac_url() -> str | None:
    """Read HKCU AutoConfigURL without modifying system settings."""
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _INTERNET_SETTINGS_KEY,
            0,
            winreg.KEY_QUERY_VALUE,
        ) as key:
            value, _kind = winreg.QueryValueEx(key, "AutoConfigURL")
    except (FileNotFoundError, OSError):
        return None
    text = str(value or "").strip()
    return text or None


def is_ergoproxy_pac_url(url: str | None) -> bool:
    """Return True when URL points to ErgoProxy's own local PAC endpoint."""
    if not url:
        return False
    try:
        from urllib.parse import urlsplit

        parsed = urlsplit(str(url).strip())
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        path = parsed.path.lower()
    except Exception:
        return False
    if host not in ("127.0.0.1", "localhost", "::1"):
        return False
    if port != PAC_PORT:
        return False
    return path.endswith("/proxy.pac") or path == "/"


def _is_local_manual_proxy(proxy_server: str | None) -> bool:
    """Return True when ProxyServer points to any loopback address (127.0.0.1/localhost/[::1])."""
    if not proxy_server:
        return False
    text = str(proxy_server).strip().lower()
    if not text:
        return False
    return any(host in text for host in ("127.0.0.1", "localhost", "[::1]"))


def _is_ergoproxy_manual_proxy(proxy_server: str | None) -> bool:
    """Return True when ProxyServer points to ErgoProxy's local HTTP/SOCKS listener."""
    if not proxy_server:
        return False
    text = str(proxy_server).strip().lower()
    if not text:
        return False
    targets = (
        f"127.0.0.1:{HTTP_PORT}",
        f"localhost:{HTTP_PORT}",
        f"127.0.0.1:{SOCKS_PORT}",
        f"localhost:{SOCKS_PORT}",
    )
    return any(target in text for target in targets)


def _read_wininet_connection_bytes(value_name: str = "DefaultConnectionSettings") -> bytes:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _INTERNET_CONNECTIONS_KEY,
            0,
            winreg.KEY_QUERY_VALUE,
        ) as key:
            value, kind = winreg.QueryValueEx(key, value_name)
    except (FileNotFoundError, OSError):
        return b""
    if kind != winreg.REG_BINARY or not isinstance(value, (bytes, bytearray)):
        return b""
    return bytes(value)


def has_stale_ergoproxy_pac() -> bool:
    """Detect leftover AutoConfigURL or cached WinINet connection state from ErgoProxy."""
    if is_ergoproxy_pac_url(get_windows_pac_url()):
        return True
    markers = (
        f"127.0.0.1:{PAC_PORT}/proxy.pac",
        f"localhost:{PAC_PORT}/proxy.pac",
        f"[::1]:{PAC_PORT}/proxy.pac",
    )
    for value_name in _WININET_CONN_VALUES:
        data = _read_wininet_connection_bytes(value_name)
        if not data:
            continue
        for marker in markers:
            if marker.encode("ascii") in data or marker.encode("utf-16le") in data:
                return True
    return False


def set_windows_pac(pac_url: str | None) -> None:
    """Set or remove Windows AutoConfigURL (PAC) for the current user.

    WinINet per-connection blobs (Connections\\DefaultConnectionSettings &
    SavedLegacySettings) are always updated BEFORE HKCU\\...\\Internet Settings so
    Firefox's RegNotifyChangeKeyValue watcher reads already-updated state instead
    of re-caching a stale PAC URL or dead loopback proxy.
    """
    if pac_url:
        _set_wininet_per_connection_pac(pac_url)
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            _INTERNET_SETTINGS_KEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        notify_wininet_settings_changed()
        return

    # 1) Clear WinINet per-connection flags/PAC/proxy FIRST (before touching Internet Settings).
    ok = _set_wininet_per_connection_pac(None)

    # 2) Verify WinINet/WinHTTP/registry state right now and force-rewrite binary blobs
    #    before firing RegNotifyChangeKeyValue on Internet Settings.
    wininet_state = get_wininet_per_connection_state()
    winhttp_state = get_winhttp_ie_proxy_config()
    wininet_stale = bool(
        wininet_state.get("ok")
        and (
            wininet_state.get("flags") != _PROXY_TYPE_DIRECT
            or bool(wininet_state.get("auto_config_url"))
            or _is_local_manual_proxy(str(wininet_state.get("proxy") or ""))
        )
    )
    winhttp_stale = is_ergoproxy_pac_url(
        str(winhttp_state.get("auto_config_url") or "")
    ) or _is_local_manual_proxy(str(winhttp_state.get("proxy") or ""))
    if (not ok) or has_stale_ergoproxy_pac() or wininet_stale or winhttp_stale:
        logger.warning(
            "WinINet PAC reset left stale state (api_ok=%s, wininet=%s, winhttp=%s); rewriting connection blobs",
            ok,
            wininet_state,
            winhttp_state,
        )
        _force_clear_wininet_connection_blobs()

    # 3) LAST: mutate HKCU\...\Internet Settings so Firefox's RegNotifyChangeKeyValue
    #    observes the already-cleared DefaultConnectionSettings & SavedLegacySettings.
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        _INTERNET_SETTINGS_KEY,
        0,
        winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
    ) as key:
        try:
            winreg.DeleteValue(key, "AutoConfigURL")
        except FileNotFoundError:
            pass
        try:
            proxy_server, _kind = winreg.QueryValueEx(key, "ProxyServer")
        except FileNotFoundError:
            proxy_server = None
        if _is_local_manual_proxy(proxy_server):
            try:
                winreg.DeleteValue(key, "ProxyServer")
            except FileNotFoundError:
                pass
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)

    # 4) Notify WinINet/WinHTTP/browsers and log final post-disable proxy state.
    notify_wininet_settings_changed()
    final_wininet = get_wininet_per_connection_state()
    final_winhttp = get_winhttp_ie_proxy_config()
    logger.info("Windows proxy cleared: wininet=%s winhttp=%s", final_wininet, final_winhttp)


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


def _broadcast_environment_change() -> None:
    try:
        res = ctypes.c_size_t(0)
        _get_user32_broadcast_dll().SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            0,
            "Environment",
            _SMTO_ABORTIFHUNG,
            300,
            ctypes.byref(res),
        )
    except Exception as exc:
        logger.warning("WM_SETTINGCHANGE broadcast failed: %s", exc)


_AG_PROXY_ENV_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY")
_AG_LEGACY_PROXY_ENV_VAR = "AG_LS_PROXY"


def _read_user_env_values(names: Iterable[str]) -> dict[str, str]:
    """Read selected REG_SZ/REG_EXPAND_SZ values from HKCU\\Environment."""
    values: dict[str, str] = {}
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Environment",
            0,
            winreg.KEY_QUERY_VALUE,
        ) as key:
            for name in names:
                try:
                    value, kind = winreg.QueryValueEx(key, name)
                except FileNotFoundError:
                    continue
                if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                    values[name] = str(value)
    except OSError:
        pass
    return values


def build_antigravity_launch_env(
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build child env from fresh HKCU proxy values instead of stale ErgoProxy env."""
    env = os.environ.copy() if base_env is None else dict(base_env)
    managed = {
        name.casefold() for name in (*_AG_PROXY_ENV_VARS, _AG_LEGACY_PROXY_ENV_VAR)
    }
    for key in list(env.keys()):
        if key.casefold() in managed:
            env.pop(key, None)
    env.update(_read_user_env_values(_AG_PROXY_ENV_VARS))
    return env


def set_antigravity_proxy(
    enabled: bool,
    proxy_url: str = f"http://127.0.0.1:{HTTP_PORT}",
    extra_no_proxy: Iterable[str] = (),
    wait: bool = False,
) -> bool:
    """Set or remove Antigravity proxy env vars in HKCU\\Environment and notify Windows.

    Returns True when the managed environment values actually changed.
    """
    managed_vars = _AG_PROXY_ENV_VARS
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Environment",
        0,
        winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE,
    ) as key:
        old_values: dict[str, str] = {}
        for var_name in managed_vars:
            try:
                old_value, _kind = winreg.QueryValueEx(key, var_name)
            except FileNotFoundError:
                continue
            old_values[var_name] = str(old_value)

        desired: dict[str, str] = {}
        if enabled:
            no_proxy_val = build_no_proxy_value(extra_no_proxy)
            desired = {
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "NO_PROXY": no_proxy_val,
                "NODE_USE_ENV_PROXY": "1",
            }
            for var_name, value in desired.items():
                winreg.SetValueEx(key, var_name, 0, winreg.REG_SZ, value)
        else:
            for var_name in managed_vars:
                try:
                    winreg.DeleteValue(key, var_name)
                except FileNotFoundError:
                    pass

        # Always clean legacy AI Unlocker variable so Antigravity does not inherit stale state.
        try:
            winreg.DeleteValue(key, _AG_LEGACY_PROXY_ENV_VAR)
        except FileNotFoundError:
            pass

    changed = old_values != desired
    broadcaster = threading.Thread(
        target=_broadcast_environment_change,
        name="ErgoEnvBroadcast",
        daemon=True,
    )
    broadcaster.start()
    if wait:
        broadcaster.join(timeout=0.35)
    return changed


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


def read_clipboard_text() -> str:
    """Safely read Unicode text from the Windows clipboard without Tkinter."""
    if sys.platform != "win32":
        return ""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int

    if not user32.OpenClipboard(None):
        return ""
    try:
        handle = user32.GetClipboardData(13)  # CF_UNICODETEXT
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return str(ctypes.wstring_at(ptr) or "").strip()
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return ""
    finally:
        try:
            user32.CloseClipboard()
        except Exception:
            pass


def open_logs_folder(log_path: Path) -> None:
    """Open Explorer highlighting ergoproxy.log or opening its parent folder."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if log_path.is_file():
        subprocess.Popen(["explorer", f"/select,{log_path}"])
    else:
        os.startfile(str(log_path.parent))


def show_error_dialog(title: str, message: str) -> None:
    """Display a native Win32 modal error dialog (no Tkinter required)."""
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.MessageBoxW(None, str(message), str(title), 0x10)
            return
        except Exception:
            pass
    print(f"[{title}] {message}", file=sys.stderr)
