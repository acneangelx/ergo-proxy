"""Build script for packaging ErgoProxy into a standalone single-file .exe."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ZAPRET_SRC = Path(os.environ.get("ERGO_ZAPRET_DIR", r"D:\Tools\zapret-discord-youtube-2.0.0"))
XRAY_SRC = Path(os.environ.get("ERGO_XRAY_EXE", r"D:\Happ\core\xray.exe"))
WINTUN_SRC = Path(os.environ.get("ERGO_WINTUN_DLL", str(XRAY_SRC.parent / "wintun.dll")))
TARGET_DEPLOY = Path(os.environ.get("ERGO_DEPLOY_EXE", r"D:\Tools\ErgoProxy\ErgoProxy.exe"))

BUILD_DIR = ROOT / "build"
DIST_DIR = Path(os.environ.get("ERGO_DIST_DIR", str(ROOT / "dist")))
BUNDLE_ZIP = BUILD_DIR / "runtime_bundle.zip"
ICON_PATH = ROOT / "assets" / "ergoproxy.ico"


def _compute_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def create_runtime_bundle() -> Path:
    if not ZAPRET_SRC.is_dir():
        raise FileNotFoundError(f"Zapret folder not found: {ZAPRET_SRC}")
    if not XRAY_SRC.is_file():
        raise FileNotFoundError(f"xray.exe not found: {XRAY_SRC}")

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    tmp_zip = BUILD_DIR / "runtime_bundle.zip.tmp"
    if tmp_zip.exists():
        tmp_zip.unlink()

    print(f"Creating {BUNDLE_ZIP} ...")
    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.write(XRAY_SRC, arcname="xray.exe")
        if WINTUN_SRC.is_file():
            zf.write(WINTUN_SRC, arcname="wintun.dll")
            print(f"Bundled wintun.dll from {WINTUN_SRC}")

        for item in ZAPRET_SRC.rglob("*"):
            if not item.is_file():
                continue
            rel = item.relative_to(ZAPRET_SRC)
            # Skip large unneeded ipset backup to keep bundle lean
            if rel.as_posix().lower() == "lists/ipset-all.txt.backup":
                continue
            zf.write(item, arcname=f"zapret/{rel.as_posix()}")

    tmp_zip.replace(BUNDLE_ZIP)
    size_mb = BUNDLE_ZIP.stat().st_size / (1024 * 1024)
    print(f"Bundle created: {BUNDLE_ZIP} ({size_mb:.2f} MB)")
    return BUNDLE_ZIP


def build_exe(deploy: bool = True) -> Path:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from src.icon_render import generate_ico

    generate_ico(ICON_PATH)
    create_runtime_bundle()

    entry_script = ROOT / "run_ergoproxy.py"
    if not entry_script.is_file():
        entry_script.write_text(
            "from src.main import main\nraise SystemExit(main())\n",
            encoding="utf-8",
        )

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--uac-admin",
        "--name",
        "ErgoProxy",
        "--icon",
        str(ICON_PATH),
        "--paths",
        str(ROOT),
        "--collect-all",
        "webview",
        "--collect-all",
        "pythonnet",
        "--collect-all",
        "clr_loader",
        "--exclude-module",
        "tkinter",
        "--exclude-module",
        "customtkinter",
        "--exclude-module",
        "numpy",
        "--exclude-module",
        "unittest",
        "--exclude-module",
        "pydoc",
        "--exclude-module",
        "doctest",
        "--exclude-module",
        "pdb",
        "--add-data",
        f"{BUNDLE_ZIP};.",
        "--add-data",
        f"{ICON_PATH};assets",
        "--add-data",
        f"{ROOT / 'src' / 'web_ui'};web_ui",
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(BUILD_DIR / "pyi_work"),
        "--specpath",
        str(BUILD_DIR),
        str(entry_script),
    ]
    print("Running PyInstaller...")
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {res.returncode}")

    built_exe = DIST_DIR / "ErgoProxy.exe"
    if not built_exe.is_file():
        raise FileNotFoundError(f"Expected output executable missing: {built_exe}")

    digest = _compute_sha256(built_exe)
    sha_file = DIST_DIR / "ErgoProxy.exe.sha256"
    sha_file.write_text(f"{digest}  ErgoProxy.exe\n", encoding="utf-8")
    print(f"SHA-256 written: {sha_file} ({digest})")

    if not deploy:
        size_mb = built_exe.stat().st_size / (1024 * 1024)
        print(f"Built OK (no-deploy): {built_exe} ({size_mb:.2f} MB)")
        return built_exe

    TARGET_DEPLOY.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(built_exe, TARGET_DEPLOY)
        size_mb = TARGET_DEPLOY.stat().st_size / (1024 * 1024)
        print(f"Deployed: {TARGET_DEPLOY} ({size_mb:.2f} MB)")
        return TARGET_DEPLOY
    except PermissionError:
        size_mb = built_exe.stat().st_size / (1024 * 1024)
        print(f"Built OK: {built_exe} ({size_mb:.2f} MB) — {TARGET_DEPLOY} is currently running (close it to overwrite)")
        return built_exe


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build ErgoProxy standalone executable.")
    parser.add_argument(
        "--no-deploy",
        action="store_true",
        help="Do not copy the built exe to TARGET_DEPLOY (build inside dist/ only).",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    env_no_deploy = os.environ.get("ERGO_NO_DEPLOY", "").strip().lower() in ("1", "true", "yes")
    build_exe(deploy=not (args.no_deploy or env_no_deploy))
