"""Hidden local-proxy Xray process runner for ErgoProxy."""

from __future__ import annotations

import ctypes
import json
import logging
import os
import socket
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING

from .constants import HTTP_PORT, XRAY_CONFIG_PATH
from .win_system import kill_orphan_process_by_path

if TYPE_CHECKING:
    from .win_system import ProcessJobGuard

logger = logging.getLogger("ErgoProxy")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


_K32_IO = None
if sys.platform == "win32":
    _K32_IO = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32_IO.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _K32_IO.OpenProcess.restype = ctypes.c_void_p
    _K32_IO.GetProcessIoCounters.argtypes = [ctypes.c_void_p, ctypes.POINTER(_IoCounters)]
    _K32_IO.GetProcessIoCounters.restype = ctypes.c_int
    _K32_IO.CloseHandle.argtypes = [ctypes.c_void_p]
    _K32_IO.CloseHandle.restype = ctypes.c_int


def _clean_xray_env() -> dict[str, str]:
    """Strip inherited proxy env vars so Xray never loops through itself."""
    proxy_vars = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "node_use_env_proxy"}
    return {k: v for k, v in os.environ.items() if k.lower() not in proxy_vars}


def _resolve_ready_port(config_dict: dict, explicit_port: int | None) -> int:
    if explicit_port is not None and explicit_port > 0:
        return int(explicit_port)
    inbounds = config_dict.get("inbounds")
    if isinstance(inbounds, list):
        for tag in ("http-in", "socks-in"):
            for ib in inbounds:
                if isinstance(ib, dict) and ib.get("tag") == tag:
                    port = ib.get("port")
                    if isinstance(port, int) and port > 0:
                        return port
        for ib in inbounds:
            if isinstance(ib, dict):
                port = ib.get("port")
                if isinstance(port, int) and port > 0:
                    return port
    return HTTP_PORT


class XrayRunner:
    """Runs bundled xray.exe silently as a local SOCKS5/HTTP proxy (with optional TUN)."""

    def __init__(
        self,
        config_path: Path = XRAY_CONFIG_PATH,
        job_guard: ProcessJobGuard | None = None,
    ) -> None:
        self.config_path = config_path
        self._job_guard = job_guard
        self._proc: subprocess.Popen | None = None
        self._logs: deque[str] = deque(maxlen=100)

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return proc.pid
        return None

    def read_io_bytes(self) -> int:
        """Read transferred proxy socket bytes of running xray.exe via Win32 GetProcessIoCounters."""
        if sys.platform != "win32" or _K32_IO is None:
            return 0
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return 0
        try:
            handle = _K32_IO.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, proc.pid)
            if not handle:
                return 0
            try:
                counters = _IoCounters()
                if not _K32_IO.GetProcessIoCounters(handle, ctypes.byref(counters)):
                    return 0
                # Socket IOCP reads/writes on Windows accumulate in OtherTransferCount (inbound + outbound).
                return int(counters.OtherTransferCount // 2)
            finally:
                _K32_IO.CloseHandle(handle)
        except Exception:
            return 0

    def recent_logs(self) -> list[str]:
        return list(self._logs)

    def validate_config(self, xray_exe: Path, config_path: Path | None = None) -> None:
        """Explicitly validate an Xray config file via `xray run -test`."""
        target_cfg = config_path or self.config_path
        check = subprocess.run(
            [str(xray_exe), "run", "-test", "-c", str(target_cfg)],
            env=_clean_xray_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            timeout=10,
        )
        if check.returncode != 0:
            err_msg = (check.stdout + "\n" + check.stderr).strip()
            raise RuntimeError(f"Ошибка конфига Xray:\n{err_msg[-500:]}")

    def start(
        self,
        xray_exe: Path,
        config_dict: dict,
        ready_port: int | None = None,
    ) -> None:
        self.stop()
        if not xray_exe.is_file():
            raise FileNotFoundError(f"Не найден бинарник Xray: {xray_exe}")

        kill_orphan_process_by_path(xray_exe)

        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(config_dict, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        clean_env = _clean_xray_env()
        probe_port = _resolve_ready_port(config_dict, ready_port)

        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0

        self._logs.clear()
        self._proc = subprocess.Popen(
            [str(xray_exe), "run", "-c", str(self.config_path)],
            cwd=str(xray_exe.parent),
            env=clean_env,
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

        # Poll local port readiness (~25ms cadence) instead of blind sleep; fail fast if process dies.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                time.sleep(0.05)
                tail = "\n".join(list(self._logs)[-10:]) or f"exit code {self._proc.returncode}"
                self._proc = None
                raise RuntimeError(f"Xray завершился сразу после запуска:\n{tail}")
            probe_sock: socket.socket | None = None
            try:
                probe_sock = socket.create_connection(("127.0.0.1", probe_port), timeout=0.05)
                return
            except OSError:
                pass
            finally:
                if probe_sock is not None:
                    try:
                        probe_sock.close()
                    except OSError:
                        pass
            time.sleep(0.025)

        if self._proc.poll() is not None:
            time.sleep(0.05)
            tail = "\n".join(list(self._logs)[-10:]) or f"exit code {self._proc.returncode}"
            self._proc = None
            raise RuntimeError(f"Xray завершился сразу после запуска:\n{tail}")

    def _drain_output(self, proc: subprocess.Popen) -> None:
        if not proc.stdout:
            return
        try:
            for line in proc.stdout:
                s = line.strip()
                if s:
                    self._logs.append(s)
                    logger.debug("[xray] %s", s)
        except Exception:
            pass

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.5)
                except Exception:
                    pass
