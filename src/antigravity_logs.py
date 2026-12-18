"""Antigravity language_server log discovery, tailing and error classification."""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

REGION_400 = "region_400"
REGION_403_UNSUPPORTED = "region_403_unsupported"
REGION_403_INELIGIBLE = "region_403_ineligible"
SUCCESS = "success"
ACCOUNT_NOT_ELIGIBLE = "account_not_eligible"
VALIDATION_REQUIRED = "validation_required"

REGION_CATEGORIES = frozenset({REGION_400, REGION_403_UNSUPPORTED, REGION_403_INELIGIBLE})
ACCOUNT_CATEGORIES = frozenset({ACCOUNT_NOT_ELIGIBLE})
VALIDATION_CATEGORIES = frozenset({VALIDATION_REQUIRED})
ALL_CATEGORIES = (
    REGION_400,
    REGION_403_UNSUPPORTED,
    REGION_403_INELIGIBLE,
    SUCCESS,
    ACCOUNT_NOT_ELIGIBLE,
    VALIDATION_REQUIRED,
)

LOG_EVENT_LABELS = {
    REGION_400: "Ошибка 400: регион не поддерживается",
    REGION_403_UNSUPPORTED: "Ошибка 403: unsupported_location",
    REGION_403_INELIGIBLE: "Ошибка 403: регион не подходит для сервиса",
    SUCCESS: "Успешный запрос streamGenerateContent",
    ACCOUNT_NOT_ELIGIBLE: "Аккаунт Google не подходит для Antigravity",
    VALIDATION_REQUIRED: "Google требует подтверждение входа (VALIDATION_REQUIRED)",
}

LOG_STATE_IDLE = "idle"
LOG_STATE_OK = "ok"
LOG_STATE_REGION_BLOCKED = "region_blocked"
LOG_STATE_ACCOUNT_BLOCKED = "account_blocked"
LOG_STATE_VALIDATION_REQUIRED = "validation_required"

LOG_STATE_LABELS = {
    LOG_STATE_IDLE: "Ожидание",
    LOG_STATE_OK: "Работает",
    LOG_STATE_REGION_BLOCKED: "Ошибка региона",
    LOG_STATE_ACCOUNT_BLOCKED: "Аккаунт не подходит",
    LOG_STATE_VALIDATION_REQUIRED: "Требуется подтверждение",
}

LOG_STATE_TEXTS = {
    LOG_STATE_IDLE: "Antigravity: ожидание запросов (логи проверяются)",
    LOG_STATE_OK: "Antigravity: запросы проходят через прокси",
    LOG_STATE_REGION_BLOCKED: "Antigravity: ошибка региона 400/403",
    LOG_STATE_ACCOUNT_BLOCKED: "Antigravity: аккаунт Google не подходит (не региональная ошибка)",
    LOG_STATE_VALIDATION_REQUIRED: "Antigravity: требуется подтверждение входа (VALIDATION_REQUIRED)",
}


def _norm_key(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def classify_ls_log_line(line: str) -> str | None:
    """Classify one language_server log line into a status category."""
    if not line:
        return None
    low = line.casefold()
    if not low.strip():
        return None
    compact = " ".join(low.split())

    if "validation_required" in low and (
        "validation_url" in low or "accounts.google.com" in low
    ):
        return VALIDATION_REQUIRED
    if "validation_url" in low and "accounts.google.com" in low:
        return VALIDATION_REQUIRED

    if "your current account is not eligible for gemini code assist for individuals" in compact:
        return ACCOUNT_NOT_ELIGIBLE
    if "not currently available in your location" in compact:
        return ACCOUNT_NOT_ELIGIBLE
    if "plans of the unified session: 0 listed;" in compact:
        return ACCOUNT_NOT_ELIGIBLE
    if "loadcodeassist response has no paid tier" in compact:
        return ACCOUNT_NOT_ELIGIBLE

    if "streamgeneratecontent" in low and "responseid:" in low:
        return SUCCESS

    if re.search(r'"reason"\s*:\s*"unsupported_location"', low):
        return REGION_403_UNSUPPORTED
    if "your location is not eligible for this service" in compact:
        return REGION_403_INELIGIBLE
    if "user location is not supported" in compact:
        return REGION_400
    return None


def _find_ci_entry(parent: Path, name: str) -> Path | None:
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
        nxt = _find_ci_entry(cur, part)
        if nxt is None:
            return None
        cur = nxt
    try:
        return cur if cur.exists() else None
    except OSError:
        return None


def _discover_extra(extra_dirs: Iterable[str | Path] | None) -> list[Path]:
    found: list[Path] = []
    for raw in extra_dirs or ():
        root = Path(raw)
        if root.is_file():
            found.append(root)
            continue
        if not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_file() and entry.name.casefold().endswith(".log"):
                    found.append(entry)
                elif entry.is_dir():
                    for sub in entry.iterdir():
                        if sub.is_file() and sub.name.casefold().endswith(".log"):
                            found.append(sub)
            except OSError:
                continue
    return found


def discover_ls_log_files(
    appdata: str | Path | None = None,
    userprofile: str | Path | None = None,
    extra_dirs: Iterable[str | Path] | None = None,
) -> list[Path]:
    """Find Antigravity language_server / CLI log files."""
    found: list[Path] = []
    seen: set[str] = set()

    def _add(path: Path | None) -> None:
        if path is None:
            return
        try:
            if not path.is_file():
                return
        except OSError:
            return
        key = _norm_key(path)
        if key in seen:
            return
        seen.add(key)
        found.append(path)

    if appdata is None:
        appdata_path = Path(
            os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming")
        )
    else:
        appdata_path = Path(appdata)

    if appdata_path.is_dir():
        try:
            children = list(appdata_path.iterdir())
        except OSError:
            children = []
        for child in children:
            try:
                if not child.is_dir() or not child.name.casefold().startswith("antigravity"):
                    continue
            except OSError:
                continue
            logs_dir = _find_ci_entry(child, "logs")
            if logs_dir is None or not logs_dir.is_dir():
                continue
            _add(_find_ci_entry(logs_dir, "language_server.log"))
            try:
                sub_entries = list(logs_dir.iterdir())
            except OSError:
                sub_entries = []
            for sub in sub_entries:
                try:
                    if sub.is_dir():
                        _add(_find_ci_entry(sub, "ls-main.log"))
                except OSError:
                    continue

    if userprofile is None:
        userprofile_path = Path(os.environ.get("USERPROFILE") or Path.home())
    else:
        userprofile_path = Path(userprofile)

    for rel in (
        (".gemini", "antigravity-cli", "log"),
        (".gemini", "antigravity", "log"),
    ):
        log_dir = _resolve_ci_path(userprofile_path.joinpath(*rel))
        if log_dir is None or not log_dir.is_dir():
            continue
        try:
            entries = list(log_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            try:
                if not entry.is_file():
                    continue
            except OSError:
                continue
            low = entry.name.casefold()
            if low.startswith("cli-") and low.endswith(".log"):
                _add(entry)

    for extra in _discover_extra(extra_dirs):
        _add(extra)

    return sorted(found, key=_norm_key)


class LsLogTailer:
    """Incrementally tail log files; first discovery skips existing history."""

    def __init__(
        self,
        appdata: str | Path | None = None,
        userprofile: str | Path | None = None,
        extra_dirs: Iterable[str | Path] | None = None,
    ) -> None:
        self.appdata = appdata
        self.userprofile = userprofile
        self.extra_dirs = list(extra_dirs) if extra_dirs is not None else []
        self._offsets: dict[str, int] = {}
        self._buffers: dict[str, bytes] = {}
        self._seen: set[str] = set()
        self._missing: set[str] = set()

    def discover(self) -> list[Path]:
        return discover_ls_log_files(
            appdata=self.appdata,
            userprofile=self.userprofile,
            extra_dirs=self.extra_dirs,
        )

    def poll(self, files: Iterable[str | Path] | None = None) -> list[tuple[Path, str]]:
        current = [Path(p) for p in files] if files is not None else self.discover()
        current_keys = {_norm_key(p) for p in current}
        for key in self._seen:
            if key not in current_keys:
                self._missing.add(key)

        new_lines: list[tuple[Path, str]] = []
        for path in current:
            key = _norm_key(path)
            try:
                st = path.stat()
            except OSError:
                continue
            if key not in self._seen:
                self._seen.add(key)
                self._missing.discard(key)
                # First discovery: seek to end and skip historical lines.
                self._offsets[key] = st.st_size
                self._buffers[key] = b""
                continue
            offset = self._offsets.get(key, st.st_size)
            if key in self._missing:
                self._missing.discard(key)
                offset = 0
                self._buffers[key] = b""
            if st.st_size < offset:
                # Log rotation / truncation: read the new file from the start.
                offset = 0
                self._buffers[key] = b""
            if st.st_size <= offset:
                self._offsets[key] = offset
                continue
            try:
                with open(path, "rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
            except OSError:
                continue
            if not chunk:
                continue
            self._offsets[key] = offset + len(chunk)
            buf = self._buffers.get(key, b"") + chunk
            parts = buf.split(b"\n")
            self._buffers[key] = parts.pop()
            for raw in parts:
                text = raw.rstrip(b"\r").decode("utf-8", errors="replace")
                if text:
                    new_lines.append((path, text))
        return new_lines


@dataclass
class LogEvent:
    timestamp: float
    path: Path
    category: str
    line: str

    def to_dict(self) -> dict:
        preview = self.line if len(self.line) <= 300 else self.line[:297] + "..."
        return {
            "timestamp": self.timestamp,
            "path": str(self.path),
            "file": self.path.name,
            "category": self.category,
            "label": LOG_EVENT_LABELS.get(self.category, self.category),
            "line": preview,
        }


class AntigravityLogMonitor:
    """Tails Antigravity logs and keeps a compact diagnostic status."""

    def __init__(
        self,
        appdata: str | Path | None = None,
        userprofile: str | Path | None = None,
        extra_dirs: Iterable[str | Path] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._tailer = LsLogTailer(
            appdata=appdata,
            userprofile=userprofile,
            extra_dirs=extra_dirs,
        )
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._state = LOG_STATE_IDLE
        self._counts: dict[str, int] = {c: 0 for c in ALL_CATEGORIES}
        self._last_event: LogEvent | None = None
        self._last_error_category = ""
        self._last_error_ts = 0.0
        self._last_success_ts = 0.0
        self._files_count = 0
        self._polled_once = False

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def last_error_category(self) -> str:
        with self._lock:
            return self._last_error_category

    def _apply_event(self, event: LogEvent) -> None:
        cat = event.category
        self._counts[cat] = self._counts.get(cat, 0) + 1
        self._last_event = event
        if cat in REGION_CATEGORIES:
            self._state = LOG_STATE_REGION_BLOCKED
            self._last_error_category = cat
            self._last_error_ts = event.timestamp
        elif cat in ACCOUNT_CATEGORIES:
            self._state = LOG_STATE_ACCOUNT_BLOCKED
            self._last_error_category = cat
            self._last_error_ts = event.timestamp
        elif cat in VALIDATION_CATEGORIES:
            self._state = LOG_STATE_VALIDATION_REQUIRED
            self._last_error_category = cat
            self._last_error_ts = event.timestamp
        elif cat == SUCCESS:
            self._state = LOG_STATE_OK
            self._last_success_ts = event.timestamp

    def poll(self) -> list[LogEvent]:
        files = self._tailer.discover()
        new_lines = self._tailer.poll(files)
        now = self._clock()
        events: list[LogEvent] = []
        with self._lock:
            self._files_count = len(files)
            self._polled_once = True
            for path, line in new_lines:
                category = classify_ls_log_line(line)
                if category is None:
                    continue
                event = LogEvent(timestamp=now, path=path, category=category, line=line)
                events.append(event)
                self._apply_event(event)
        return events

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "state": self._state,
                "state_label": LOG_STATE_LABELS.get(self._state, self._state),
                "status_text": LOG_STATE_TEXTS.get(self._state, ""),
                "counts": dict(self._counts),
                "last_event": self._last_event.to_dict() if self._last_event else None,
                "last_error_category": self._last_error_category,
                "last_error_label": LOG_EVENT_LABELS.get(
                    self._last_error_category, self._last_error_category
                ),
                "last_error_ts": self._last_error_ts,
                "last_success_ts": self._last_success_ts,
                "files_count": self._files_count,
                "polled": self._polled_once,
            }
