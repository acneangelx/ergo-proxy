"""Runtime bundle extraction and binary path resolution for ErgoProxy."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from .constants import (
    BUNDLE_VERSION,
    HTTP_PORT,
    RUNTIME_DIR,
    WINTUN_DOWNLOAD_URL,
    WINTUN_ZIP_SHA256,
)


def get_resource_path(relative_path: str) -> Path:
    """Resolve a bundled resource path in both dev and PyInstaller frozen modes."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = Path(getattr(sys, "_MEIPASS"))
    else:
        base = Path(__file__).resolve().parent.parent
    return base / relative_path


class RuntimeManager:
    """Manages one-time extraction of embedded xray.exe and zapret binaries."""

    def __init__(
        self,
        runtime_dir: Path = RUNTIME_DIR,
        bundle_path: Path | None = None,
    ) -> None:
        self.runtime_dir = runtime_dir
        self._explicit_bundle = bundle_path

    def bundle_zip_path(self) -> Path:
        if self._explicit_bundle is not None:
            return self._explicit_bundle
        frozen_candidate = get_resource_path("runtime_bundle.zip")
        if frozen_candidate.exists():
            return frozen_candidate
        dev_candidate = get_resource_path("build/runtime_bundle.zip")
        return dev_candidate

    def version_file(self) -> Path:
        return self.runtime_dir / "version.txt"

    def xray_exe(self) -> Path:
        return self.runtime_dir / "xray.exe"

    def wintun_dll(self) -> Path:
        return self.runtime_dir / "wintun.dll"

    def zapret_dir(self) -> Path:
        return self.runtime_dir / "zapret"

    def zapret_bin_dir(self) -> Path:
        return self.zapret_dir() / "bin"

    def winws_exe(self) -> Path:
        return self.zapret_bin_dir() / "winws2.exe"

    def zapret_lists_dir(self) -> Path:
        return self.zapret_dir() / "lists"

    def is_ready(self) -> bool:
        if not self.xray_exe().is_file() or not self.winws_exe().is_file():
            return False
        vfile = self.version_file()
        if not vfile.is_file():
            return False
        try:
            return vfile.read_text(encoding="utf-8").strip() == BUNDLE_VERSION
        except OSError:
            return False

    def ensure_runtime(self) -> Path:
        """Extract runtime_bundle.zip once if missing or outdated."""
        if self.is_ready():
            return self.runtime_dir

        bundle = self.bundle_zip_path()
        if not bundle.is_file():
            raise FileNotFoundError(
                f"Не найден встроенный архив компонентов: {bundle}"
            )

        staging = self.runtime_dir.parent / f"{self.runtime_dir.name}.staging"
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(bundle, "r") as zf:
            zf.extractall(staging)

        (staging / "version.txt").write_text(BUNDLE_VERSION, encoding="utf-8")

        if self.runtime_dir.exists():
            backup = self.runtime_dir.parent / f"{self.runtime_dir.name}.old"
            if backup.exists():
                shutil.rmtree(backup, ignore_errors=True)
            os.replace(self.runtime_dir, backup)
            os.replace(staging, self.runtime_dir)
            shutil.rmtree(backup, ignore_errors=True)
        else:
            os.replace(staging, self.runtime_dir)

        return self.runtime_dir

    @staticmethod
    def _is_valid_wintun(path: Path) -> bool:
        try:
            if not path.is_file() or path.stat().st_size <= 100_000:
                return False
            with open(path, "rb") as fh:
                return fh.read(2) == b"MZ"
        except OSError:
            return False

    @staticmethod
    def _copy_atomic(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix=".wt_", suffix=".tmp")
        os.close(fd)
        try:
            shutil.copy2(src, tmp_name)
            os.replace(tmp_name, dst)
        except Exception:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise

    def ensure_wintun(
        self,
        proxy_port: int = HTTP_PORT,
        use_proxy_fallback: bool = False,
        extra_search_paths: list[Path] | None = None,
    ) -> Path:
        """Ensure wintun.dll exists next to xray.exe via local copy or verified download."""
        target = self.wintun_dll()
        if self._is_valid_wintun(target):
            return target

        local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        candidates: list[Path] = [
            get_resource_path("wintun.dll"),
            *(extra_search_paths or []),
            Path(r"C:\Program Files\FlyFrogLLC\Happ\core\wintun.dll"),
            Path(r"C:\Program Files\WireGuard\wintun.dll"),
            local_app / "easytier-gui" / "wintun.dll",
        ]
        for candidate in candidates:
            if self._is_valid_wintun(candidate):
                self._copy_atomic(candidate, target)
                return target

        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        fd, zip_tmp_name = tempfile.mkstemp(dir=str(self.runtime_dir), prefix=".wintun_", suffix=".zip")
        os.close(fd)
        zip_tmp = Path(zip_tmp_name)
        try:
            req = urllib.request.Request(WINTUN_DOWNLOAD_URL, headers={"User-Agent": "ErgoProxy"})
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                resp = opener.open(req, timeout=20.0)
            except Exception:
                if not use_proxy_fallback:
                    raise
                proxy_url = f"http://127.0.0.1:{proxy_port}"
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
                )
                resp = opener.open(req, timeout=20.0)

            hasher = hashlib.sha256()
            try:
                with open(zip_tmp, "wb") as out_f:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        out_f.write(chunk)
                        hasher.update(chunk)
            finally:
                resp.close()

            if hasher.hexdigest().lower() != WINTUN_ZIP_SHA256:
                raise RuntimeError("Контрольная сумма wintun-0.14.1.zip не совпала")

            with zipfile.ZipFile(zip_tmp, "r") as zf:
                member = "wintun/bin/amd64/wintun.dll"
                if member not in zf.namelist():
                    raise RuntimeError("В архиве wintun не найден wintun/bin/amd64/wintun.dll")
                fd_dll, dll_tmp_name = tempfile.mkstemp(
                    dir=str(self.runtime_dir), prefix=".wt_", suffix=".tmp"
                )
                try:
                    with os.fdopen(fd_dll, "wb") as dst_f, zf.open(member, "r") as src_f:
                        shutil.copyfileobj(src_f, dst_f)
                    os.replace(dll_tmp_name, target)
                except Exception:
                    if os.path.exists(dll_tmp_name):
                        try:
                            os.unlink(dll_tmp_name)
                        except OSError:
                            pass
                    raise

            if not self._is_valid_wintun(target):
                raise RuntimeError("Извлечённый wintun.dll повреждён")
            return target
        finally:
            if zip_tmp.exists():
                try:
                    zip_tmp.unlink()
                except OSError:
                    pass

    def list_strategies(self) -> list[str]:
        """Return available Zapret general*.bat strategy names with ALT11 first."""
        zdir = self.zapret_dir()
        if not zdir.is_dir():
            return ["general (ALT11)"]

        def _sort_key(stem: str) -> tuple[int, list[tuple[int, int | str]]]:
            if stem.lower() == "general (alt11)":
                return (0, [])
            parts: list[tuple[int, int | str]] = []
            for tok in re.split(r"(\d+)", stem.lower()):
                if tok.isdigit():
                    parts.append((0, int(tok)))
                else:
                    parts.append((1, tok))
            return (1, parts)

        stems = [p.stem for p in zdir.glob("general*.bat") if p.is_file()]
        if not stems:
            return ["general (ALT11)"]
        return sorted(stems, key=_sort_key)

    def strategy_bat_path(self, strategy_name: str) -> Path:
        name = strategy_name if strategy_name.lower().endswith(".bat") else f"{strategy_name}.bat"
        candidate = self.zapret_dir() / name
        if candidate.is_file():
            return candidate
        fallback = self.zapret_dir() / "general (ALT11).bat"
        if fallback.is_file():
            return fallback
        bats = sorted(self.zapret_dir().glob("general*.bat"))
        if bats:
            return bats[0]
        raise FileNotFoundError(f"Не найден файл стратегии Zapret: {candidate}")
