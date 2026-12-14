"""Runtime bundle extraction and binary path resolution for ErgoProxy."""

from __future__ import annotations

import os
import re
import shutil
import sys
import zipfile
from pathlib import Path

from .constants import BUNDLE_VERSION, RUNTIME_DIR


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
