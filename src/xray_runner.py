"""Hidden local-proxy Xray process runner for ErgoProxy."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from collections import deque
from pathlib import Path
from threading import Thread

from .constants import XRAY_CONFIG_PATH

logger = logging.getLogger("ErgoProxy")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


class XrayRunner:
    """Runs bundled xray.exe silently as a local SOCKS5/HTTP proxy (no TUN)."""

    def __init__(self, config_path: Path = XRAY_CONFIG_PATH) -> None:
        self.config_path = config_path
        self._proc: subprocess.Popen | None = None
        self._logs: deque[str] = deque(maxlen=100)

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def recent_logs(self) -> list[str]:
        return list(self._logs)

    def start(self, xray_exe: Path, config_dict: dict) -> None:
        self.stop()
        if not xray_exe.is_file():
            raise FileNotFoundError(f"Не найден бинарник Xray: {xray_exe}")

        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(config_dict, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        # Strip inherited proxy env vars so Xray never loops through itself.
        proxy_vars = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "node_use_env_proxy"}
        clean_env = {k: v for k, v in os.environ.items() if k.lower() not in proxy_vars}

        # Validate configuration before spawning long-running process.
        check = subprocess.run(
            [str(xray_exe), "run", "-test", "-c", str(self.config_path)],
            env=clean_env,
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
        Thread(target=self._drain_output, args=(self._proc,), daemon=True).start()

        # Confirm xray stayed alive after binding local SOCKS5/HTTP ports.
        time.sleep(0.45)
        if self._proc.poll() is not None:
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
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
