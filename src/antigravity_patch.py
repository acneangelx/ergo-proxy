"""Antigravity binary patch, backup/rollback and auto-repatch watchdog.

The patch is a same-length byte replacement: ``ineligible`` -> ``inexigible``.
All binaries are scanned/patched in streaming chunks so large (200+ MB)
language_server binaries never need to be loaded into RAM twice.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable

from .constants import (
    ANTIGRAVITY_BACKUP_DIR,
    ANTIGRAVITY_RESCAN_INTERVAL_SEC,
    ANTIGRAVITY_STABILIZE_SEC,
)
from .win_system import build_antigravity_launch_env

logger = logging.getLogger("ErgoProxy")

PATCH_ORIGINAL = b"ineligible"
PATCH_REPLACEMENT = b"inexigible"
CHUNK_SIZE = 1024 * 1024

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_DETACHED_PROCESS = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_BAD_SUFFIXES = (
    ".bak",
    ".tmp",
    ".agtmp",
    ".json",
    ".old",
    ".orig",
    ".backup",
    ".log",
    ".sha256",
)


class PatchState(str, Enum):
    """Current patch state of a single Antigravity target binary."""

    PATCHED = "patched"
    UNPATCHED = "unpatched"
    SIGNATURE_MISSING = "signature_missing"
    MISSING = "missing"
    ERROR = "error"


PATCH_STATE_LABELS: dict[PatchState, str] = {
    PatchState.PATCHED: "Пропатчен",
    PatchState.UNPATCHED: "Не пропатчен",
    PatchState.SIGNATURE_MISSING: "Сигнатура не найдена",
    PatchState.MISSING: "Файл не найден",
    PatchState.ERROR: "Ошибка чтения",
}


class PatchOutcome(str, Enum):
    """Result of one watchdog pass over a single target."""

    ALREADY_PATCHED = "already_patched"
    PATCHED = "patched"
    REPATCHED = "repatched"
    SIGNATURE_MISSING = "signature_missing"
    DEFERRED = "deferred"
    FAILED = "failed"


PATCH_OUTCOME_LABELS: dict[PatchOutcome, str] = {
    PatchOutcome.ALREADY_PATCHED: "Уже пропатчен",
    PatchOutcome.PATCHED: "Пропатчен",
    PatchOutcome.REPATCHED: "Перепатчен после обновления",
    PatchOutcome.SIGNATURE_MISSING: "Сигнатура не найдена (файл не изменён)",
    PatchOutcome.DEFERRED: "Отложено",
    PatchOutcome.FAILED: "Ошибка",
}


class RevertOutcome(str, Enum):
    """Result of restoring a binary from its backup."""

    RESTORED = "restored"
    ALREADY_ORIGINAL = "already_original"
    SKIPPED_MODIFIED = "skipped_modified"
    NO_BACKUP = "no_backup"
    FAILED = "failed"


@dataclass
class TargetStatus:
    path: Path
    state: PatchState
    size: int = 0
    mtime: float = 0.0
    original_count: int = 0
    patched_count: int = 0
    error: str = ""
    backup_path: str = ""

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "name": self.path.name,
            "state": self.state.value,
            "state_label": PATCH_STATE_LABELS.get(self.state, self.state.value),
            "size": self.size,
            "mtime": self.mtime,
            "original_count": self.original_count,
            "patched_count": self.patched_count,
            "error": self.error,
            "backup_path": self.backup_path,
        }


@dataclass
class PatchEvent:
    path: Path
    outcome: PatchOutcome
    message: str = ""

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "name": self.path.name,
            "outcome": self.outcome.value,
            "outcome_label": PATCH_OUTCOME_LABELS.get(self.outcome, self.outcome.value),
            "message": self.message,
        }


@dataclass
class RevertEvent:
    path: Path
    outcome: RevertOutcome
    message: str = ""

    def to_dict(self) -> dict:
        return {
            "path": str(self.path),
            "name": self.path.name,
            "outcome": self.outcome.value,
            "message": self.message,
        }


@dataclass
class ProcessInfo:
    pid: int
    name: str
    image_path: str = ""
    create_time: float = 0.0

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "name": self.name,
            "image_path": self.image_path,
            "create_time": self.create_time,
        }


# ---------------------------------------------------------------------------
# Windows process helpers
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_uint32),
            ("cntUsage", ctypes.c_uint32),
            ("th32ProcessID", ctypes.c_uint32),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_uint32),
            ("cntThreads", ctypes.c_uint32),
            ("th32ParentProcessID", ctypes.c_uint32),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_uint32),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    _K32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    _K32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _K32.Process32FirstW.restype = ctypes.c_int
    _K32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESSENTRY32W)]
    _K32.Process32NextW.restype = ctypes.c_int
    _K32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _K32.OpenProcess.restype = ctypes.c_void_p
    _K32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    _K32.QueryFullProcessImageNameW.restype = ctypes.c_int
    _K32.GetProcessTimes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    _K32.GetProcessTimes.restype = ctypes.c_int
    _K32.CloseHandle.argtypes = [ctypes.c_void_p]
    _K32.CloseHandle.restype = ctypes.c_int
else:  # pragma: no cover - non-Windows fallback
    _K32 = None


def _path_key(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _is_antigravity_process_name(name: str) -> bool:
    low = name.casefold()
    if low in ("agy.exe", "agy"):
        return True
    return (
        low.startswith("antigravity")
        or low.startswith("language_server")
        or low.startswith("agy-")
    )


def list_antigravity_processes() -> list[ProcessInfo]:
    """Return running Antigravity / language_server / agy processes."""
    if sys.platform != "win32" or _K32 is None:
        return []
    snap = _K32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return []

    result: list[ProcessInfo] = []
    my_pid = os.getpid()
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(entry)
    path_buf = ctypes.create_unicode_buffer(1024)
    try:
        if not _K32.Process32FirstW(snap, ctypes.byref(entry)):
            return []
        while True:
            pid = int(entry.th32ProcessID)
            name = str(entry.szExeFile or "")
            if pid > 0 and pid != my_pid and _is_antigravity_process_name(name):
                image_path = ""
                create_time = 0.0
                handle = _K32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                if handle:
                    try:
                        size = ctypes.c_uint32(len(path_buf))
                        if _K32.QueryFullProcessImageNameW(handle, 0, path_buf, ctypes.byref(size)):
                            image_path = path_buf.value
                        creation = ctypes.c_uint64(0)
                        exit_t = ctypes.c_uint64(0)
                        kernel_t = ctypes.c_uint64(0)
                        user_t = ctypes.c_uint64(0)
                        if _K32.GetProcessTimes(
                            handle,
                            ctypes.byref(creation),
                            ctypes.byref(exit_t),
                            ctypes.byref(kernel_t),
                            ctypes.byref(user_t),
                        ):
                            ft = int(creation.value)
                            if ft > 116444736000000000:
                                create_time = (ft - 116444736000000000) / 10_000_000.0
                    finally:
                        _K32.CloseHandle(handle)
                result.append(
                    ProcessInfo(
                        pid=pid,
                        name=name,
                        image_path=image_path,
                        create_time=create_time,
                    )
                )
            if not _K32.Process32NextW(snap, ctypes.byref(entry)):
                break
    except Exception as exc:
        logger.debug("Process enumeration failed: %s", exc)
    finally:
        _K32.CloseHandle(snap)
    return result


def find_stale_antigravity_processes(
    processes: Iterable[ProcessInfo],
    env_updated_ts: float,
    tolerance: float = 0.5,
) -> list[ProcessInfo]:
    """Return processes started before the proxy environment variables were applied."""
    try:
        updated = float(env_updated_ts or 0.0)
    except (TypeError, ValueError):
        return []
    if updated <= 0.0:
        return []
    stale: list[ProcessInfo] = []
    for proc in processes:
        if proc.create_time > 0.0 and (proc.create_time + max(0.0, tolerance)) < updated:
            stale.append(proc)
    return stale


def _taskkill_pids(pids: list[int], force: bool, timeout: float) -> None:
    if not pids:
        return
    cmd = ["taskkill"]
    for pid in pids:
        cmd.extend(["/PID", str(pid)])
    cmd.append("/T")
    if force:
        cmd.append("/F")
    try:
        subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
            timeout=timeout,
        )
    except Exception as exc:
        logger.debug("taskkill failed: %s", exc)


def close_antigravity_processes(
    processes: Iterable[ProcessInfo] | None = None,
    timeout: float = 3.0,
) -> int:
    """Close the whole Antigravity app (main window + helpers + language_server)."""
    procs = list(processes) if processes is not None else list_antigravity_processes()
    pids = sorted({p.pid for p in procs if p.pid > 0 and p.pid != os.getpid()})
    if not pids:
        return 0
    _taskkill_pids(pids, force=False, timeout=timeout)
    remaining = [
        p.pid
        for p in list_antigravity_processes()
        if p.pid in set(pids) or _is_antigravity_process_name(p.name)
    ]
    if remaining:
        _taskkill_pids(sorted(set(remaining)), force=True, timeout=timeout)
        time.sleep(0.25)
    return len(pids)


def launch_antigravity(exe_path: str | Path) -> bool:
    """Start Antigravity main executable detached."""
    exe = Path(exe_path)
    if not exe.is_file():
        return False
    try:
        try:
            env = build_antigravity_launch_env()
        except Exception:
            env = os.environ.copy()
        subprocess.Popen(
            [str(exe)],
            cwd=str(exe.parent),
            env=env,
            close_fds=True,
            creationflags=_DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP,
        )
        logger.info("Antigravity launched: %s", exe)
        return True
    except Exception as exc:
        logger.warning("Failed to launch Antigravity (%s): %s", exe, exc)
        return False


def restart_antigravity_app(
    exe_path: str | Path | None = None,
    wait_seconds: float = 0.7,
) -> bool:
    """Close all Antigravity processes and start the main application again."""
    procs = list_antigravity_processes()
    main_exe = Path(exe_path) if exe_path else find_main_executable(processes=procs)
    if procs:
        close_antigravity_processes(procs)
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    if main_exe is not None and main_exe.is_file():
        return launch_antigravity(main_exe)
    return False


# ---------------------------------------------------------------------------
# Path discovery
# ---------------------------------------------------------------------------


def _find_ci(parent: Path, name: str) -> Path | None:
    if not parent.is_dir():
        return None
    exact = parent / name
    try:
        if exact.exists():
            return exact
    except OSError:
        return None
    target = name.casefold()
    try:
        for child in parent.iterdir():
            if child.name.casefold() == target:
                return child
    except OSError:
        return None
    return None


def _resolve_ci_path(raw: str | Path) -> Path | None:
    path = Path(raw)
    try:
        if path.exists():
            return path
    except OSError:
        pass
    parts = path.parts
    if not parts:
        return None
    cur = Path(parts[0])
    for part in parts[1:]:
        nxt = _find_ci(cur, part)
        if nxt is None:
            return None
        cur = nxt
    try:
        return cur if cur.exists() else None
    except OSError:
        return None


def _is_candidate_filename(name: str) -> bool:
    low = name.casefold()
    if low.endswith(_BAD_SUFFIXES) or ".agtmp" in low:
        return False
    if low in ("agy", "agy.exe"):
        return True
    return low.startswith("language_server")


def _default_app_roots() -> list[Path]:
    env = os.environ
    home = Path(env.get("USERPROFILE") or Path.home())
    local = Path(env.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    pf = Path(env.get("PROGRAMFILES") or r"C:\Program Files")
    pf86 = Path(env.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)")
    return [
        local / "Programs" / "Antigravity",
        local / "Programs" / "antigravity",
        local / "Antigravity",
        local / "antigravity",
        pf / "Antigravity",
        pf86 / "Antigravity",
    ]


def _add_candidate(out: list[Path], seen: set[str], candidate: Path | None) -> None:
    if candidate is None:
        return
    try:
        if not candidate.is_file():
            return
    except OSError:
        return
    if not _is_candidate_filename(candidate.name):
        return
    key = _path_key(candidate)
    if key in seen:
        return
    seen.add(key)
    out.append(candidate)


def _scan_bin_dir(bin_dir: Path | None, out: list[Path], seen: set[str]) -> None:
    if bin_dir is None or not bin_dir.is_dir():
        return
    try:
        children = list(bin_dir.iterdir())
    except OSError:
        return
    for child in children:
        try:
            if child.is_file() and child.name.casefold().startswith("language_server"):
                _add_candidate(out, seen, child)
        except OSError:
            continue


def _scan_app_root(root: Path | None, out: list[Path], seen: set[str]) -> None:
    if root is None or not root.is_dir():
        return
    for name in ("agy.exe", "agy"):
        _add_candidate(out, seen, _find_ci(root, name))
    resources = _find_ci(root, "resources")
    if resources is not None and resources.is_dir():
        _scan_bin_dir(_find_ci(resources, "bin"), out, seen)
        app_dir = _find_ci(resources, "app")
        if app_dir is not None:
            ext_dir = _find_ci(app_dir, "extensions")
            if ext_dir is not None:
                ag_ext = _find_ci(ext_dir, "antigravity")
                if ag_ext is not None:
                    _scan_bin_dir(_find_ci(ag_ext, "bin"), out, seen)


def discover_targets(
    roots: Iterable[str | Path] | None = None,
    home: str | Path | None = None,
    extra_roots: Iterable[str | Path] | None = None,
) -> list[Path]:
    """Discover all Antigravity binaries that can be patched."""
    out: list[Path] = []
    seen: set[str] = set()

    raw_roots = list(roots) if roots is not None else _default_app_roots()
    for raw in raw_roots:
        _scan_app_root(_resolve_ci_path(raw), out, seen)

    if home is None:
        home_path = Path(os.environ.get("USERPROFILE") or Path.home())
    else:
        home_path = Path(home)
    gemini = _find_ci(home_path, ".gemini")
    if gemini is not None:
        gemini_bin = _find_ci(gemini, "bin")
        if gemini_bin is not None:
            for name in ("agy", "agy.exe"):
                _add_candidate(out, seen, _find_ci(gemini_bin, name))

    for raw in extra_roots or ():
        resolved = _resolve_ci_path(raw)
        if resolved is None:
            continue
        if resolved.is_file():
            _add_candidate(out, seen, resolved)
        elif resolved.is_dir():
            _scan_app_root(resolved, out, seen)
            for name in ("agy.exe", "agy"):
                _add_candidate(out, seen, _find_ci(resolved, name))
            _scan_bin_dir(resolved, out, seen)

    return sorted(out, key=lambda p: _path_key(p))


def find_main_executable(
    target: str | Path | None = None,
    processes: Iterable[ProcessInfo] | None = None,
    roots: Iterable[str | Path] | None = None,
    home: str | Path | None = None,
    extra_roots: Iterable[str | Path] | None = None,
) -> Path | None:
    """Locate Antigravity.exe for relaunch after a patch or failover restart."""
    procs = list(processes) if processes is not None else list_antigravity_processes()
    for proc in procs:
        if proc.name.casefold() in ("antigravity.exe", "antigravity") and proc.image_path:
            candidate = Path(proc.image_path)
            try:
                if candidate.is_file():
                    return candidate
            except OSError:
                pass

    if target is not None:
        cur = Path(target).parent
        for _ in range(6):
            for name in ("Antigravity.exe", "Antigravity"):
                candidate = _find_ci(cur, name)
                if candidate is not None and candidate.is_file():
                    return candidate
            if cur.parent == cur:
                break
            cur = cur.parent

    raw_roots = list(roots) if roots is not None else _default_app_roots()
    for extra in extra_roots or ():
        raw_roots.append(extra)
    for raw in raw_roots:
        root = _resolve_ci_path(raw)
        if root is None or not root.is_dir():
            continue
        for name in ("Antigravity.exe", "Antigravity"):
            candidate = _find_ci(root, name)
            if candidate is not None and candidate.is_file():
                return candidate
    return None


# ---------------------------------------------------------------------------
# Streaming scan / patch / backup / revert
# ---------------------------------------------------------------------------


def _scan_counts_and_hash(
    path: Path,
    patterns: tuple[bytes, ...] = (PATCH_ORIGINAL, PATCH_REPLACEMENT),
    want_hash: bool = False,
) -> tuple[dict[bytes, int], str]:
    counts: dict[bytes, int] = {p: 0 for p in patterns}
    carries: dict[bytes, bytes] = {p: b"" for p in patterns}
    hasher = hashlib.sha256() if want_hash else None
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            if hasher is not None:
                hasher.update(chunk)
            for pat in patterns:
                keep = max(0, len(pat) - 1)
                data = carries[pat] + chunk
                start = 0
                while True:
                    idx = data.find(pat, start)
                    if idx == -1:
                        break
                    counts[pat] += 1
                    start = idx + len(pat)
                carries[pat] = data[-keep:] if keep else b""
    return counts, hasher.hexdigest() if hasher is not None else ""


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _copy_with_hash(src: Path, dst: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    size = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            size += len(chunk)
            fout.write(chunk)
        fout.flush()
        try:
            os.fsync(fout.fileno())
        except OSError:
            pass
    return hasher.hexdigest(), size


def _write_stream_replacing(src: Path, dst: Path) -> tuple[str, int, int]:
    """Write src to dst replacing PATCH_ORIGINAL with PATCH_REPLACEMENT, streaming."""
    pat = PATCH_ORIGINAL
    repl = PATCH_REPLACEMENT
    keep = max(0, len(pat) - 1)
    hasher = hashlib.sha256()
    total = 0
    replaced = 0
    pending = b""

    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            chunk = fin.read(CHUNK_SIZE)
            eof = not chunk
            if chunk:
                pending += chunk
            safe_len = len(pending) if eof else max(0, len(pending) - keep)
            if safe_len <= 0 and not eof:
                continue
            out = bytearray()
            pos = 0
            search_from = 0
            while True:
                idx = pending.find(pat, search_from)
                if idx == -1 or idx >= safe_len:
                    break
                out.extend(pending[pos:idx])
                out.extend(repl)
                replaced += 1
                pos = idx + len(pat)
                search_from = pos
            if pos <= safe_len:
                out.extend(pending[pos:safe_len])
                carry_start = safe_len
            else:
                # A replacement started before safe_len and extended past it.
                carry_start = pos
            pending = pending[carry_start:]
            if out:
                data = bytes(out)
                hasher.update(data)
                total += len(data)
                fout.write(data)
            if eof:
                break
        fout.flush()
        try:
            os.fsync(fout.fileno())
        except OSError:
            pass
    return hasher.hexdigest(), total, replaced


def _backup_paths(path: Path, backup_dir: Path) -> tuple[Path, Path]:
    digest = hashlib.sha256(_path_key(path).encode("utf-8")).hexdigest()[:16]
    stem = f"{digest}_{Path(path).name}"
    return backup_dir / f"{stem}.bak", backup_dir / f"{stem}.json"


def _load_meta(meta_path: Path) -> dict:
    try:
        if meta_path.is_file():
            data = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _save_meta(meta_path: Path, data: dict) -> None:
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = meta_path.with_name(f"{meta_path.name}.{os.getpid()}.agtmp")
    try:
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, meta_path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def inspect_target(path: Path, backup_dir: Path | None = None) -> TargetStatus:
    """Inspect a binary without modifying it."""
    target = Path(path)
    try:
        st = target.stat()
    except FileNotFoundError:
        return TargetStatus(path=target, state=PatchState.MISSING, error="Файл не найден")
    except OSError as exc:
        return TargetStatus(path=target, state=PatchState.ERROR, error=str(exc))
    if not target.is_file():
        return TargetStatus(path=target, state=PatchState.MISSING, error="Не является файлом")
    try:
        counts, _ = _scan_counts_and_hash(target)
    except OSError as exc:
        return TargetStatus(
            path=target,
            state=PatchState.ERROR,
            size=st.st_size,
            mtime=st.st_mtime,
            error=str(exc),
        )
    orig_count = counts.get(PATCH_ORIGINAL, 0)
    patched_count = counts.get(PATCH_REPLACEMENT, 0)
    if orig_count > 0:
        state = PatchState.UNPATCHED
    elif patched_count > 0:
        state = PatchState.PATCHED
    else:
        state = PatchState.SIGNATURE_MISSING
    backup_path = ""
    if backup_dir is not None:
        bpath, _ = _backup_paths(target, Path(backup_dir))
        if bpath.is_file():
            backup_path = str(bpath)
    return TargetStatus(
        path=target,
        state=state,
        size=st.st_size,
        mtime=st.st_mtime,
        original_count=orig_count,
        patched_count=patched_count,
        backup_path=backup_path,
    )


def _ensure_backup(
    target: Path,
    backup_dir: Path,
    meta: dict,
    meta_path: Path,
    backup_path: Path,
    current_sha: str,
) -> dict:
    backup_dir.mkdir(parents=True, exist_ok=True)
    if backup_path.is_file() and meta.get("original_sha256") == current_sha:
        try:
            if backup_path.stat().st_size == target.stat().st_size:
                return meta
        except OSError:
            pass
    tmp = backup_path.with_name(f"{backup_path.name}.{os.getpid()}.agtmp")
    try:
        copied_sha, copied_size = _copy_with_hash(target, tmp)
        if copied_sha != current_sha:
            raise RuntimeError("Файл изменился во время создания резервной копии")
        os.replace(tmp, backup_path)
        meta = dict(meta)
        meta.update(
            {
                "path": str(target),
                "backup_file": backup_path.name,
                "original_sha256": copied_sha,
                "original_size": copied_size,
                "backed_up_ts": time.time(),
            }
        )
        _save_meta(meta_path, meta)
        return meta
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def patch_target(
    path: Path,
    backup_dir: Path = ANTIGRAVITY_BACKUP_DIR,
    was_previously_patched: bool = False,
) -> PatchEvent:
    """Patch a single binary atomically after creating/refreshing its backup."""
    target = Path(path)
    backup_root = Path(backup_dir)
    if not target.is_file():
        return PatchEvent(target, PatchOutcome.FAILED, "Файл не найден")
    try:
        counts, orig_sha = _scan_counts_and_hash(target, want_hash=True)
    except OSError as exc:
        return PatchEvent(target, PatchOutcome.FAILED, f"Ошибка чтения: {exc}")
    orig_count = counts.get(PATCH_ORIGINAL, 0)
    patched_count = counts.get(PATCH_REPLACEMENT, 0)
    if orig_count == 0:
        if patched_count > 0:
            return PatchEvent(target, PatchOutcome.ALREADY_PATCHED, "Патч уже применён")
        return PatchEvent(
            target,
            PatchOutcome.SIGNATURE_MISSING,
            "Сигнатура ineligible не найдена — файл не изменён",
        )

    backup_path, meta_path = _backup_paths(target, backup_root)
    meta = _load_meta(meta_path)
    previously = bool(was_previously_patched or meta.get("patched_sha256"))
    try:
        meta = _ensure_backup(target, backup_root, meta, meta_path, backup_path, orig_sha)
    except Exception as exc:
        return PatchEvent(target, PatchOutcome.FAILED, f"Резервная копия не создана: {exc}")

    tmp = target.with_name(f"{target.name}.{os.getpid()}.agtmp")
    try:
        patched_sha, patched_size, replaced = _write_stream_replacing(target, tmp)
        if replaced <= 0:
            raise RuntimeError("Вхождения для замены не найдены при записи")
        if patched_size != target.stat().st_size:
            raise RuntimeError("Размер файла изменился при патче")
        os.replace(tmp, target)
    except Exception as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return PatchEvent(target, PatchOutcome.FAILED, f"Не удалось заменить файл: {exc}")

    meta = dict(meta)
    meta.update(
        {
            "path": str(target),
            "backup_file": backup_path.name,
            "original_sha256": orig_sha,
            "patched_sha256": patched_sha,
            "patched_size": patched_size,
            "patched_ts": time.time(),
            "replacements": replaced + patched_count,
        }
    )
    try:
        _save_meta(meta_path, meta)
    except Exception as exc:
        logger.warning("Antigravity patch metadata save failed: %s", exc)

    outcome = PatchOutcome.REPATCHED if previously else PatchOutcome.PATCHED
    logger.info(
        "Antigravity binary %s: %s (%d occurrence(s))",
        target,
        outcome.value,
        replaced,
    )
    return PatchEvent(
        target,
        outcome,
        f"Заменено вхождений: {replaced}",
    )


def revert_target(
    path: Path,
    backup_dir: Path = ANTIGRAVITY_BACKUP_DIR,
) -> RevertEvent:
    """Restore a binary from backup only when it still matches our patched hash."""
    target = Path(path)
    backup_root = Path(backup_dir)
    backup_path, meta_path = _backup_paths(target, backup_root)
    meta = _load_meta(meta_path)
    original_sha = str(meta.get("original_sha256") or "")
    patched_sha = str(meta.get("patched_sha256") or "")
    if not backup_path.is_file() or not original_sha:
        return RevertEvent(target, RevertOutcome.NO_BACKUP, "Резервная копия не найдена")
    if not target.is_file():
        return RevertEvent(target, RevertOutcome.FAILED, "Целевой файл не найден")
    try:
        current_sha = _sha256_file(target)
    except OSError as exc:
        return RevertEvent(target, RevertOutcome.FAILED, f"Ошибка чтения: {exc}")

    if current_sha == original_sha:
        meta.pop("patched_sha256", None)
        meta.pop("patched_size", None)
        meta["reverted_ts"] = time.time()
        try:
            _save_meta(meta_path, meta)
        except Exception:
            pass
        return RevertEvent(target, RevertOutcome.ALREADY_ORIGINAL, "Файл уже оригинальный")
    if not patched_sha or current_sha != patched_sha:
        return RevertEvent(
            target,
            RevertOutcome.SKIPPED_MODIFIED,
            "Файл изменён обновлением Antigravity — резервная копия не восстановлена",
        )
    try:
        backup_sha = _sha256_file(backup_path)
    except OSError as exc:
        return RevertEvent(target, RevertOutcome.FAILED, f"Ошибка резервной копии: {exc}")
    if backup_sha != original_sha:
        return RevertEvent(target, RevertOutcome.FAILED, "Резервная копия повреждена")

    tmp = target.with_name(f"{target.name}.{os.getpid()}.agtmp")
    try:
        copied_sha, _ = _copy_with_hash(backup_path, tmp)
        if copied_sha != original_sha:
            raise RuntimeError("Контрольная сумма резервной копии не совпала")
        os.replace(tmp, target)
    except Exception as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return RevertEvent(target, RevertOutcome.FAILED, f"Не удалось восстановить файл: {exc}")

    meta.pop("patched_sha256", None)
    meta.pop("patched_size", None)
    meta["reverted_ts"] = time.time()
    try:
        _save_meta(meta_path, meta)
    except Exception as exc:
        logger.warning("Antigravity revert metadata save failed: %s", exc)
    logger.info("Antigravity binary restored from backup: %s", target)
    return RevertEvent(target, RevertOutcome.RESTORED, "Оригинал восстановлен")


def _is_updater_active(processes: Iterable[ProcessInfo], target: Path | None = None) -> bool:
    for proc in processes:
        low = proc.name.casefold()
        if low in ("squirrel.exe", "update.exe"):
            return True
        if ("antigravity" in low or low.startswith("agy")) and any(
            key in low for key in ("update", "setup", "install", "squirrel")
        ):
            return True
    return False


def _is_target_busy(processes: Iterable[ProcessInfo], target: Path) -> bool:
    key = _path_key(target)
    low_name = target.name.casefold()
    for proc in processes:
        if proc.image_path and _path_key(proc.image_path) == key:
            return True
        pn = proc.name.casefold()
        if low_name.startswith("language_server"):
            if pn.startswith("language_server") or pn.startswith("antigravity"):
                return True
        elif low_name in ("agy", "agy.exe"):
            if pn in ("agy", "agy.exe") or pn.startswith("agy-"):
                return True
    return False


def summarize_statuses(statuses: list[TargetStatus]) -> str:
    if not statuses:
        return "Antigravity не найдена"
    patched = sum(1 for s in statuses if s.state == PatchState.PATCHED)
    unpatched = sum(1 for s in statuses if s.state == PatchState.UNPATCHED)
    missing_sig = sum(1 for s in statuses if s.state == PatchState.SIGNATURE_MISSING)
    errors = sum(1 for s in statuses if s.state in (PatchState.ERROR, PatchState.MISSING))
    if patched == len(statuses):
        return f"Патч активен ({patched}/{len(statuses)})"
    if patched > 0 and unpatched == 0:
        parts = [f"Патч активен ({patched}/{len(statuses)})"]
        if missing_sig:
            parts.append(f"без сигнатуры {missing_sig}")
        if errors:
            parts.append(f"ошибок {errors}")
        return ", ".join(parts)
    if unpatched > 0:
        parts = [f"Ожидает патча: {unpatched} из {len(statuses)}"]
        if patched:
            parts.append(f"пропатчено {patched}")
        if missing_sig:
            parts.append(f"без сигнатуры {missing_sig}")
        return ", ".join(parts)
    if missing_sig == len(statuses):
        return "Сигнатура ineligible не найдена — файлы не изменены"
    out = []
    if patched:
        out.append(f"пропатчено {patched}/{len(statuses)}")
    if missing_sig:
        out.append(f"без сигнатуры {missing_sig}")
    if errors:
        out.append(f"ошибок {errors}")
    return "Antigravity: " + ", ".join(out) if out else "Antigravity не найдена"


class AntigravityPatcher:
    """Periodic Antigravity binary inspector/patcher with stabilization and restart."""

    def __init__(
        self,
        backup_dir: str | Path | None = None,
        roots: Iterable[str | Path] | None = None,
        home: str | Path | None = None,
        extra_roots: Iterable[str | Path] | None = None,
        stabilize_seconds: float = ANTIGRAVITY_STABILIZE_SEC,
        rescan_seconds: float = ANTIGRAVITY_RESCAN_INTERVAL_SEC,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self.backup_dir = Path(backup_dir) if backup_dir is not None else ANTIGRAVITY_BACKUP_DIR
        self._roots = list(roots) if roots is not None else None
        self._home = home
        self._extra_roots = list(extra_roots) if extra_roots is not None else []
        self.stabilize_seconds = max(0.0, float(stabilize_seconds))
        self.rescan_seconds = max(0.0, float(rescan_seconds))
        self._clock = clock or time.monotonic
        self._sleep = sleep_fn or time.sleep
        self._lock = threading.RLock()
        self._targets: list[Path] = []
        self._statuses: dict[str, TargetStatus] = {}
        self._stat_cache: dict[str, tuple[int, int]] = {}
        self._stable: dict[str, tuple[int, int, float]] = {}
        self._patched_paths: set[str] = set()
        self._last_attempt: dict[str, float] = {}
        self._last_rescan: float | None = None
        self._ever_refreshed = False

    def _discover(self) -> list[Path]:
        return discover_targets(
            roots=self._roots,
            home=self._home,
            extra_roots=self._extra_roots,
        )

    def refresh_statuses(self, now: float | None = None) -> list[TargetStatus]:
        """Rescan targets and refresh statuses whose size/mtime changed."""
        with self._lock:
            current = self._clock() if now is None else now
            targets = self._discover()
            target_keys = {_path_key(p): p for p in targets}
            # Drop vanished paths from caches.
            for key in list(self._statuses.keys()):
                if key not in target_keys:
                    self._statuses.pop(key, None)
                    self._stat_cache.pop(key, None)
                    self._stable.pop(key, None)
            for key, target in target_keys.items():
                try:
                    st = target.stat()
                except OSError:
                    continue
                sig = (st.st_size, st.st_mtime_ns)
                if self._stat_cache.get(key) == sig and key in self._statuses:
                    continue
                status = inspect_target(target, backup_dir=self.backup_dir)
                self._statuses[key] = status
                self._stat_cache[key] = sig
                if status.state != PatchState.UNPATCHED:
                    self._stable.pop(key, None)
            self._targets = targets
            self._last_rescan = current
            self._ever_refreshed = True
            return self._ordered_statuses()

    def _ordered_statuses(self) -> list[TargetStatus]:
        result: list[TargetStatus] = []
        for path in self._targets:
            status = self._statuses.get(_path_key(path))
            if status is not None:
                result.append(status)
        return result

    def has_targets(self) -> bool:
        with self._lock:
            return self._ever_refreshed

    def snapshot(self) -> dict:
        with self._lock:
            statuses = self._ordered_statuses()
            return {
                "targets": [s.to_dict() for s in statuses],
                "summary": summarize_statuses(statuses),
                "backup_dir": str(self.backup_dir),
                "scanned": self._ever_refreshed,
            }

    def _maybe_refresh_target(self, target: Path) -> TargetStatus | None:
        key = _path_key(target)
        try:
            st = target.stat()
        except OSError:
            status = TargetStatus(path=target, state=PatchState.MISSING)
            self._statuses[key] = status
            self._stat_cache.pop(key, None)
            return status
        sig = (st.st_size, st.st_mtime_ns)
        if self._stat_cache.get(key) == sig and key in self._statuses:
            return self._statuses[key]
        status = inspect_target(target, backup_dir=self.backup_dir)
        self._statuses[key] = status
        self._stat_cache[key] = sig
        self._stable.pop(key, None)
        return status

    def _apply_patch_with_restart(
        self,
        target: Path,
        processes: list[ProcessInfo],
        allow_restart: bool,
    ) -> PatchEvent:
        key = _path_key(target)
        main_exe = find_main_executable(
            target=target,
            processes=processes,
            roots=self._roots,
            home=self._home,
            extra_roots=self._extra_roots,
        )
        had_processes = bool(processes)
        if processes:
            close_antigravity_processes(processes)
            self._sleep(0.35)
        event = patch_target(
            target,
            self.backup_dir,
            was_previously_patched=(key in self._patched_paths),
        )
        if event.outcome in (PatchOutcome.PATCHED, PatchOutcome.REPATCHED):
            self._patched_paths.add(key)
        if allow_restart and had_processes and main_exe is not None and main_exe.is_file():
            launch_antigravity(main_exe)
        return event

    def poll_once(self, allow_restart: bool = True) -> list[PatchEvent]:
        """One watchdog pass: discover/rescan, defer unstable files, patch when ready."""
        events: list[PatchEvent] = []
        with self._lock:
            now = self._clock()
            if (
                not self._ever_refreshed
                or self._last_rescan is None
                or self.rescan_seconds <= 0
                or (now - self._last_rescan) >= self.rescan_seconds
            ):
                self.refresh_statuses(now=now)

            processes: list[ProcessInfo] | None = None
            for target in list(self._targets):
                key = _path_key(target)
                status = self._maybe_refresh_target(target)
                if status is None:
                    continue
                if status.state == PatchState.PATCHED:
                    self._stable.pop(key, None)
                    events.append(PatchEvent(target, PatchOutcome.ALREADY_PATCHED))
                    continue
                if status.state == PatchState.SIGNATURE_MISSING:
                    self._stable.pop(key, None)
                    events.append(
                        PatchEvent(
                            target,
                            PatchOutcome.SIGNATURE_MISSING,
                            "Сигнатура ineligible не найдена — файл не изменён",
                        )
                    )
                    continue
                if status.state in (PatchState.MISSING, PatchState.ERROR):
                    self._stable.pop(key, None)
                    events.append(
                        PatchEvent(
                            target,
                            PatchOutcome.FAILED,
                            status.error or "Файл недоступен",
                        )
                    )
                    continue

                try:
                    st = target.stat()
                except OSError as exc:
                    events.append(PatchEvent(target, PatchOutcome.FAILED, str(exc)))
                    continue
                sig = (st.st_size, st.st_mtime_ns)

                if self.stabilize_seconds > 0:
                    pending = self._stable.get(key)
                    if pending is None or pending[0] != sig[0] or pending[1] != sig[1]:
                        self._stable[key] = (sig[0], sig[1], now)
                        pending = self._stable[key]
                    if (now - pending[2]) < self.stabilize_seconds:
                        events.append(
                            PatchEvent(
                                target,
                                PatchOutcome.DEFERRED,
                                "Ожидание стабилизации файла",
                            )
                        )
                        continue

                if processes is None:
                    processes = list_antigravity_processes()
                if _is_updater_active(processes, target):
                    events.append(
                        PatchEvent(
                            target,
                            PatchOutcome.DEFERRED,
                            "Обновление Antigravity активно — патч отложен",
                        )
                    )
                    continue
                self._stable.pop(key, None)

                last_try = self._last_attempt.get(key)
                if last_try is not None and (now - last_try) < 1.0:
                    events.append(
                        PatchEvent(target, PatchOutcome.DEFERRED, "Повтор после ошибки")
                    )
                    continue
                self._last_attempt[key] = now

                busy = _is_target_busy(processes, target)
                event: PatchEvent | None = None
                if busy and allow_restart:
                    try:
                        event = self._apply_patch_with_restart(target, processes, allow_restart)
                    except Exception as exc:
                        event = PatchEvent(target, PatchOutcome.FAILED, str(exc))
                elif busy and not allow_restart:
                    event = PatchEvent(
                        target,
                        PatchOutcome.FAILED,
                        "Файл занят запущенной Antigravity",
                    )
                else:
                    try:
                        event = patch_target(
                            target,
                            self.backup_dir,
                            was_previously_patched=(key in self._patched_paths),
                        )
                    except Exception as exc:
                        event = PatchEvent(target, PatchOutcome.FAILED, str(exc))
                    if event.outcome == PatchOutcome.FAILED and allow_restart:
                        procs_now = processes or list_antigravity_processes()
                        if procs_now:
                            try:
                                event = self._apply_patch_with_restart(
                                    target, procs_now, allow_restart
                                )
                            except Exception as exc:
                                event = PatchEvent(target, PatchOutcome.FAILED, str(exc))
                    elif event.outcome in (PatchOutcome.PATCHED, PatchOutcome.REPATCHED):
                        self._patched_paths.add(key)

                if event.outcome in (PatchOutcome.PATCHED, PatchOutcome.REPATCHED):
                    self._patched_paths.add(key)
                    self._stable.pop(key, None)
                    self._maybe_refresh_target(target)
                events.append(event)
        return events

    def revert_all(self, allow_restart: bool = True) -> list[RevertEvent]:
        """Restore all patched targets from backup (skips files changed by updates)."""
        events: list[RevertEvent] = []
        with self._lock:
            if not self._ever_refreshed:
                self.refresh_statuses()
            processes: list[ProcessInfo] | None = None
            for target in list(self._targets):
                key = _path_key(target)
                try:
                    event = revert_target(target, self.backup_dir)
                except Exception as exc:
                    event = RevertEvent(target, RevertOutcome.FAILED, str(exc))
                if event.outcome == RevertOutcome.FAILED and allow_restart:
                    if processes is None:
                        processes = list_antigravity_processes()
                    if processes:
                        main_exe = find_main_executable(
                            target=target,
                            processes=processes,
                            roots=self._roots,
                            home=self._home,
                            extra_roots=self._extra_roots,
                        )
                        close_antigravity_processes(processes)
                        self._sleep(0.35)
                        try:
                            event = revert_target(target, self.backup_dir)
                        except Exception as exc:
                            event = RevertEvent(target, RevertOutcome.FAILED, str(exc))
                        if main_exe is not None and main_exe.is_file():
                            launch_antigravity(main_exe)
                if event.outcome in (RevertOutcome.RESTORED, RevertOutcome.ALREADY_ORIGINAL):
                    self._patched_paths.discard(key)
                self._maybe_refresh_target(target)
                events.append(event)
        return events
