"""WebView2 GPU-accelerated UI bridge and pystray integration for ErgoProxy."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

import webview

from .config import clamp_window_opacity, normalize_domain_list
from .constants import APP_NAME, APP_VERSION, HTTP_PORT, PAC_PORT, SOCKS_PORT, WEBVIEW_DATA_DIR
from .controller import ErgoController
from .domain_finder import search_service_domains
from .runtime_manager import get_resource_path
from .strategy_tester import StrategyResult, rank_strategy_results
from .subscription import summarize_vless_links
from .theme import (
    apply_hwnd_chrome,
    bring_hwnd_to_front,
    ensure_taskbar_tab,
    resolve_effective_theme,
)
from .tray import TrayController
from .updater import (
    ReleaseInfo,
    check_for_update,
    collect_update_targets,
    download_update,
    install_update,
    relaunch_executable,
    same_path,
)
from .win_system import (
    SystemLifecycleWatcher,
    discover_install_locations,
    read_clipboard_text,
    trim_working_set,
)

logger = logging.getLogger("ErgoProxy")


def _resolve_web_ui_index() -> Path:
    frozen = get_resource_path("web_ui/index.html")
    if frozen.is_file():
        return frozen
    return Path(__file__).resolve().parent / "web_ui" / "index.html"


def _serialize_strategy_result(res: StrategyResult) -> dict[str, Any]:
    return {
        "strategy": res.strategy,
        "passed": res.passed,
        "total": res.total,
        "yt_passed": res.yt_passed,
        "yt_total": res.yt_total,
        "dc_passed": res.dc_passed,
        "dc_total": res.dc_total,
        "other_passed": res.other_passed,
        "other_total": res.other_total,
        "avg_latency_ms": res.avg_latency_ms,
        "start_error": res.start_error,
    }


def _serialize_release(rel: ReleaseInfo | None) -> dict[str, Any] | None:
    if rel is None:
        return None
    return asdict(rel)


class ErgoWebApi:
    """Thread-safe JS API exposed to WebView2 frontend via window.pywebview.api."""

    def __init__(self, app: ErgoProxyApp) -> None:
        self._app = app

    def get_initial_state(self) -> dict[str, Any]:
        ctrl = self._app.controller
        cfg = ctrl.cfg
        ag_state: dict[str, Any]
        try:
            raw_ag = ctrl.get_antigravity_status()
            ag_state = raw_ag if isinstance(raw_ag, dict) else {}
        except Exception:
            ag_state = {}
        try:
            raw_happ = ctrl.get_happ_status()
            happ_state = (
                raw_happ
                if isinstance(raw_happ, dict)
                else {"running": False, "services": [], "processes": []}
            )
        except Exception:
            happ_state = {"running": False, "services": [], "processes": []}
        return {
            "version": APP_VERSION,
            "enabled": ctrl.is_enabled,
            "status_state": ctrl.status_state,
            "status_text": ctrl.status_text,
            "game_vpn_enabled": ctrl.is_game_vpn_enabled,
            "game_vpn_routes": list(ctrl.game_vpn_routes),
            "server_count": len(cfg.cached_vless_links),
            "servers": summarize_vless_links(cfg.cached_vless_links),
            "strategy": cfg.zapret_strategy,
            "youtube_ws_mode": cfg.youtube_ws_mode,
            "strategies": list(self._app._strategies) if self._app._strategies else [cfg.zapret_strategy],
            "subscription_url": cfg.subscription_url,
            "auto_select_strategy": cfg.auto_select_strategy,
            "autostart": cfg.autostart,
            "proxy_antigravity": cfg.proxy_antigravity,
            "antigravity_unlock": bool(getattr(cfg, "antigravity_unlock", False)),
            "antigravity_protect": bool(getattr(cfg, "antigravity_protect", False)),
            "antigravity": ag_state,
            "game_vpn_targets": cfg.game_vpn_targets,
            "custom_domains": list(cfg.custom_domains),
            "theme_mode": cfg.theme_mode,
            "effective_theme": resolve_effective_theme(cfg.theme_mode),
            "window_opacity": cfg.window_opacity,
            "pending_update": _serialize_release(self._app._pending_update),
            "happ": happ_state,
        }

    def get_telemetry(self) -> dict[str, Any]:
        return self._app.controller.get_telemetry_snapshot()

    def get_clipboard(self) -> str:
        return read_clipboard_text()

    def toggle_power(self, sub_text: str = "", strategy: str = "") -> dict[str, Any]:
        return self._app.toggle_power_async(str(sub_text or "").strip(), str(strategy or "").strip())

    def refresh_subscription(self, sub_text: str = "") -> dict[str, Any]:
        return self._app.refresh_subscription_async(str(sub_text or "").strip())

    def paste_and_refresh_subscription(self) -> dict[str, Any]:
        text = read_clipboard_text()
        if not text:
            return {"ok": False, "text": "", "error": "Буфер обмена пуст."}
        res = self._app.refresh_subscription_async(text)
        res["text"] = text
        return res

    def toggle_game_vpn(self, targets_text: str = "", sub_text: str = "") -> dict[str, Any]:
        return self._app.toggle_game_vpn_async(
            str(targets_text or "").strip(),
            str(sub_text or "").strip(),
        )

    def set_strategy(self, choice: str) -> dict[str, Any]:
        try:
            self._app.controller.set_strategy(str(choice).strip())
            self._app._push_status_snapshot()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_youtube_ws_mode(self, mode: str) -> dict[str, Any]:
        try:
            norm = self._app.controller.set_youtube_ws_mode(str(mode).strip())
            return {"ok": True, "youtube_ws_mode": norm}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_auto_select_strategy(self, enabled: bool) -> dict[str, Any]:
        try:
            self._app.controller.set_auto_select_strategy(bool(enabled))
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        try:
            self._app.controller.set_autostart(bool(enabled))
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_proxy_antigravity(self, enabled: bool) -> dict[str, Any]:
        try:
            self._app.controller.set_proxy_antigravity(bool(enabled))
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_antigravity_unlock(self, enabled: bool) -> dict[str, Any]:
        try:
            self._app.controller.set_antigravity_unlock(bool(enabled))
            return {"ok": True, "antigravity_unlock": bool(enabled)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_antigravity_protect(self, enabled: bool) -> dict[str, Any]:
        try:
            self._app.controller.set_antigravity_protect(bool(enabled))
            return {"ok": True, "antigravity_protect": bool(enabled)}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def restart_antigravity(self) -> dict[str, Any]:
        try:
            ok = self._app.controller.restart_antigravity()
            if ok is False:
                return {"ok": False, "error": "Не удалось найти или запустить Antigravity."}
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def revert_antigravity_patch(self) -> dict[str, Any]:
        try:
            res = self._app.controller.revert_antigravity_patch()
            if isinstance(res, dict):
                payload = dict(res)
                payload.setdefault("ok", True)
                json.dumps(payload)
                return payload
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_theme_mode(self, mode: str) -> dict[str, Any]:
        try:
            norm = self._app.controller.set_theme_mode(mode)
            eff = resolve_effective_theme(norm)
            self._app.apply_native_chrome()
            return {"ok": True, "theme_mode": norm, "effective_theme": eff}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def set_window_opacity(self, opacity: float) -> dict[str, Any]:
        try:
            clamped = self._app.controller.set_window_opacity(clamp_window_opacity(opacity))
            self._app.apply_native_chrome()
            return {"ok": True, "opacity": clamped}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def connect_telegram(self) -> dict[str, Any]:
        ctrl = self._app.controller
        if not ctrl.is_enabled or not ctrl.cfg.cached_vless_links:
            return {
                "ok": False,
                "error": "Сначала вставьте подписку и включите ErgoProxy, чтобы запустить локальный SOCKS5.",
            }
        try:
            ctrl.connect_telegram()
            return {"ok": True}
        except Exception as exc:
            return {
                "ok": False,
                "error": f"Не удалось открыть Telegram ({exc}). SOCKS5: 127.0.0.1:{SOCKS_PORT}",
            }

    def open_logs_folder(self) -> dict[str, Any]:
        try:
            self._app.controller.open_logs_folder()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def get_happ_status(self) -> dict[str, Any]:
        try:
            return {"ok": True, **self._app.controller.get_happ_status()}
        except Exception as exc:
            return {"ok": False, "running": False, "services": [], "processes": [], "error": str(exc)}

    def kill_happ(self) -> dict[str, Any]:
        try:
            res = self._app.controller.kill_happ()
            return {"ok": True, **res, "happ": self._app.controller.get_happ_status()}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def search_domains(
        self,
        query: str,
        existing_list: list[str] | None = None,
        force_live: bool = False,
    ) -> dict[str, Any]:
        ctrl = self._app.controller
        use_proxy = ctrl.is_enabled and bool(ctrl.cfg.cached_vless_links)
        try:
            existing = normalize_domain_list(existing_list or ctrl.cfg.custom_domains)
            res = search_service_domains(
                query,
                existing_domains=existing,
                proxy_port=HTTP_PORT,
                use_proxy=use_proxy,
                force_live=bool(force_live),
            )
            return {
                "ok": True,
                "query": res.query,
                "suggestions": [asdict(s) for s in res.suggestions],
                "already_present": list(res.already_present),
                "sources_used": list(res.sources_used),
                "warning": res.warning,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def save_custom_domains(self, domains: list[str] | None = None) -> dict[str, Any]:
        try:
            cleaned = self._app.controller.set_custom_domains(domains or [])
            return {"ok": True, "domains": cleaned}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def add_service_domains(self, query: str) -> dict[str, Any]:
        raw = str(query or "").strip()
        if not raw:
            return {"ok": False, "error": "Введите название сервиса или адрес сайта."}
        ctrl = self._app.controller
        use_proxy = ctrl.is_enabled and bool(ctrl.cfg.cached_vless_links)
        try:
            existing = normalize_domain_list(ctrl.cfg.custom_domains)
            res = search_service_domains(
                raw,
                existing_domains=existing,
                proxy_port=HTTP_PORT,
                use_proxy=use_proxy,
                force_live=True,
            )
            to_add = [s.domain for s in res.suggestions if s.recommended]
            if not to_add:
                to_add = [s.domain for s in res.suggestions[:3]]

            if to_add:
                merged = normalize_domain_list([*existing, *to_add])
                cleaned = ctrl.set_custom_domains(merged)
                existing_set = set(existing)
                added = [d for d in cleaned if d not in existing_set]
            else:
                cleaned = existing
                added = []

            return {
                "ok": True,
                "query": res.query,
                "added": added,
                "domains": cleaned,
                "already_present": list(res.already_present),
                "sources_used": list(res.sources_used),
                "warning": res.warning,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def remove_custom_domain(self, domain: str) -> dict[str, Any]:
        try:
            targets = normalize_domain_list([str(domain or "")])
            if not targets:
                return {"ok": False, "error": "Некорректный домен."}
            target = targets[0]
            ctrl = self._app.controller
            existing = normalize_domain_list(ctrl.cfg.custom_domains)
            updated = [d for d in existing if d != target]
            cleaned = ctrl.set_custom_domains(updated)
            return {"ok": True, "removed": target, "domains": cleaned}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def start_benchmark(self, mode: str = "fast") -> dict[str, Any]:
        return self._app.start_benchmark_async("full" if mode == "full" else "fast")

    def stop_benchmark(self) -> dict[str, Any]:
        self._app.stop_benchmark()
        return {"ok": True}

    def check_updates_manual(self) -> dict[str, Any]:
        self._app._check_updates_async(silent=False)
        return {"ok": True}

    def start_update_download(self) -> dict[str, Any]:
        return self._app.start_update_download_async()

    def cancel_update_download(self) -> dict[str, Any]:
        self._app.cancel_update_download()
        return {"ok": True}

    def minimize_window(self) -> None:
        self._app.minimize_window()

    def hide_to_tray(self) -> None:
        self._app.hide_to_tray()


class ErgoProxyApp:
    """Main WebView2 window + system tray lifecycle coordinator."""

    _WIN_WIDTH = 700
    _WIN_HEIGHT = 456

    def __init__(
        self,
        start_minimized: bool = False,
        on_release_mutex: Callable[[], None] | None = None,
    ) -> None:
        self._start_minimized = start_minimized
        self._on_release_mutex = on_release_mutex
        self._busy = False
        self._closing = False
        self._quitting = False
        self._quit_lock = threading.Lock()
        self._loaded = False
        self._icon_applied = False
        self._checking_updates = False
        self._pending_update: ReleaseInfo | None = None
        self._strategies: list[str] = []
        self._benchmark_running = False
        self._benchmark_cancel = threading.Event()
        self._update_downloading = False
        self._update_cancel = threading.Event()
        self._hwnd = 0
        self._window: webview.Window | None = None

        WEBVIEW_DATA_DIR.mkdir(parents=True, exist_ok=True)
        os.environ["WEBVIEW2_USER_DATA_FOLDER"] = str(WEBVIEW_DATA_DIR)

        self.controller = ErgoController(on_show_window=self.show_window)
        self.controller.set_status_listener(self._on_status_changed_threadsafe)
        self._lifecycle_watcher = SystemLifecycleWatcher(
            on_session_end=self.quit_app,
            on_system_resume=self.controller.handle_system_resume,
        )

        self.tray = TrayController(
            on_open=self.show_window,
            on_toggle=self._tray_toggle_power,
            on_exit=self.quit_app,
            is_enabled_fn=lambda: self.controller.is_enabled,
            on_open_settings=self._open_settings_from_tray,
            on_check_updates=self._on_manual_check_updates,
            update_label_fn=lambda: (
                f"Обновить до v{self._pending_update.version}"
                if self._pending_update
                else "Проверить обновления"
            ),
            on_toggle_game_vpn=self._tray_toggle_game_vpn,
            is_game_vpn_enabled_fn=lambda: self.controller.is_game_vpn_enabled,
            show_game_vpn_fn=lambda: False,
        )

        self.api = ErgoWebApi(self)

    def _emit_js_event(self, payload: dict[str, Any]) -> None:
        win = self._window
        if win is None or not self._loaded or self._quitting:
            return
        try:
            raw = json.dumps(payload, ensure_ascii=False)
            win.evaluate_js(f"window.__ergoEvent && window.__ergoEvent({raw});")
        except Exception:
            pass

    def _resolve_hwnd(self) -> int:
        win = self._window
        if win is not None:
            try:
                native = getattr(win, "native", None)
                if native is not None and hasattr(native, "Handle"):
                    handle = native.Handle
                    val = int(handle.ToInt64()) if hasattr(handle, "ToInt64") else int(handle.ToInt32())
                    if val:
                        self._hwnd = val
                        return val
            except Exception:
                pass
        return self._hwnd

    def _ensure_winforms_taskbar(self) -> None:
        win = self._window
        if win is None:
            return
        native = getattr(win, "native", None)
        if native is None or not hasattr(native, "ShowInTaskbar"):
            return
        try:
            if not getattr(native, "InvokeRequired", False) and not native.ShowInTaskbar:
                native.ShowInTaskbar = True
        except Exception:
            pass

    def apply_native_chrome(self, with_icon: bool = False) -> None:
        self._ensure_winforms_taskbar()
        hwnd = self._resolve_hwnd()
        if not hwnd:
            return
        eff_theme = resolve_effective_theme(self.controller.cfg.theme_mode)
        ico_path: Path | None = None
        if with_icon and not self._icon_applied:
            cand = get_resource_path("assets/ergoproxy.ico")
            if cand.is_file():
                ico_path = cand
                self._icon_applied = True
        apply_hwnd_chrome(
            hwnd,
            theme=eff_theme,
            opacity=self.controller.cfg.window_opacity,
            icon_path=ico_path,
        )

    def _on_status_changed_threadsafe(self, state: str, text: str) -> None:
        if self._quitting:
            return
        tray_state = "tun" if (state == "on" and self.controller.is_game_vpn_enabled) else state
        self.tray.update_state(tray_state, text)
        self._emit_js_event(
            {
                "type": "status",
                "state": state,
                "text": text,
                "enabled": self.controller.is_enabled,
                "busy": self._busy or state == "busy",
                "game_vpn_enabled": self.controller.is_game_vpn_enabled,
                "game_vpn_routes": list(self.controller.game_vpn_routes),
                "strategy": self.controller.cfg.zapret_strategy,
                "server_count": len(self.controller.cfg.cached_vless_links),
                "servers": summarize_vless_links(self.controller.cfg.cached_vless_links),
            }
        )

    def _push_status_snapshot(self) -> None:
        self._on_status_changed_threadsafe(
            self.controller.status_state,
            self.controller.status_text,
        )

    def update_tray_from_controller(self) -> None:
        state = "busy" if self._busy else ("on" if self.controller.is_enabled else "off")
        tray_state = "tun" if (state == "on" and self.controller.is_game_vpn_enabled) else state
        self.tray.update_state(tray_state, self.controller.status_text)

    def _on_before_show(self) -> None:
        self._ensure_winforms_taskbar()
        self.apply_native_chrome(with_icon=True)

    def _on_loaded(self) -> None:
        self._loaded = True
        self.apply_native_chrome(with_icon=True)
        if not self._start_minimized:
            hwnd = self._resolve_hwnd()
            if hwnd:
                ensure_taskbar_tab(hwnd)
        self._push_status_snapshot()
        self._emit_js_event({"type": "visibility", "visible": not self._start_minimized})

    def _on_shown(self) -> None:
        self.apply_native_chrome(with_icon=not self._icon_applied)
        hwnd = self._resolve_hwnd()
        if hwnd:
            ensure_taskbar_tab(hwnd)
        self._emit_js_event({"type": "visibility", "visible": True})

    def _on_closing(self) -> bool | None:
        if self._quitting:
            return True
        threading.Thread(target=self.hide_to_tray, daemon=True).start()
        return False

    def _on_webview_started(self) -> None:
        self.tray.start()
        self._lifecycle_watcher.start()
        try:
            strategies = self.controller.initialize()
            self._strategies = list(strategies)
            self._emit_js_event(
                {
                    "type": "initialized",
                    "strategies": self._strategies,
                    "strategy": self.controller.cfg.zapret_strategy,
                }
            )
            self._push_status_snapshot()
            if self._start_minimized and self.controller.cfg.auto_connect_on_start:
                self.toggle_power_async(
                    self.controller.cfg.subscription_url,
                    self.controller.cfg.zapret_strategy,
                )
            threading.Timer(3.5, lambda: self._check_updates_async(silent=True)).start()
        except Exception as exc:
            logger.exception("Initialization failed")
            self._emit_js_event(
                {"type": "toast", "message": f"Ошибка распаковки компонентов: {exc}"}
            )

    def toggle_power_async(self, sub_text: str, strategy: str) -> dict[str, Any]:
        if self._busy:
            return {"ok": False, "error": "Выполняется другая операция..."}
        self._busy = True
        self._push_status_snapshot()

        def _worker() -> None:
            try:
                if self.controller.is_enabled:
                    self.controller.disable()
                else:
                    self.controller.enable(
                        sub_text or None,
                        strategy or None,
                    )
            except Exception as exc:
                self._emit_js_event({"type": "toast", "message": str(exc)})
            finally:
                self._busy = False
                self._push_status_snapshot()

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True}

    def _tray_toggle_power(self) -> None:
        self.toggle_power_async(
            self.controller.cfg.subscription_url,
            self.controller.cfg.zapret_strategy,
        )

    def refresh_subscription_async(self, sub_text: str) -> dict[str, Any]:
        if self._busy:
            return {"ok": False, "error": "Выполняется другая операция..."}

        def _worker() -> None:
            try:
                cnt = self.controller.refresh_subscription(sub_text)
                self._emit_js_event(
                    {
                        "type": "subscription_refreshed",
                        "count": cnt,
                        "servers": summarize_vless_links(self.controller.cfg.cached_vless_links),
                    }
                )
                self._push_status_snapshot()
            except Exception as exc:
                self._emit_js_event({"type": "subscription_refreshed", "count": 0, "error": str(exc)})

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True}

    def toggle_game_vpn_async(self, targets_text: str, sub_text: str) -> dict[str, Any]:
        if self._busy:
            return {"ok": False, "error": "Выполняется другая операция..."}
        self._busy = True
        self._push_status_snapshot()
        want = not self.controller.is_game_vpn_enabled

        def _worker() -> None:
            try:
                self.controller.set_game_vpn(
                    enabled=want,
                    targets_text=targets_text,
                    subscription_text=sub_text or None,
                )
            except Exception as exc:
                self._emit_js_event({"type": "toast", "message": str(exc)})
            finally:
                self._busy = False
                self._push_status_snapshot()

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True}

    def _tray_toggle_game_vpn(self) -> None:
        self.toggle_game_vpn_async(
            self.controller.cfg.game_vpn_targets,
            self.controller.cfg.subscription_url,
        )

    def start_benchmark_async(self, mode: str) -> dict[str, Any]:
        if self._benchmark_running:
            return {"ok": False, "error": "Проверка стратегий уже выполняется."}
        self._benchmark_running = True
        self._benchmark_cancel.clear()

        def _on_progress(idx: int, total: int, strat: str, res: StrategyResult | None) -> None:
            if res is None:
                self._emit_js_event(
                    {
                        "type": "benchmark_progress",
                        "index": idx,
                        "total": total,
                        "strategy": strat,
                        "result": None,
                    }
                )
            else:
                collected.append(res)
                ranked = [_serialize_strategy_result(r) for r in rank_strategy_results(collected)]
                self._emit_js_event(
                    {
                        "type": "benchmark_progress",
                        "index": idx,
                        "total": total,
                        "strategy": strat,
                        "result": _serialize_strategy_result(res),
                        "ranked": ranked,
                    }
                )

        collected: list[StrategyResult] = []

        def _worker() -> None:
            try:
                ranked = self.controller.run_strategy_benchmark(
                    mode=mode,
                    cancel_event=self._benchmark_cancel,
                    on_progress=_on_progress,
                )
                self._emit_js_event(
                    {
                        "type": "benchmark_done",
                        "ranked": [_serialize_strategy_result(r) for r in ranked],
                        "cancelled": self._benchmark_cancel.is_set(),
                    }
                )
            except Exception as exc:
                self._emit_js_event({"type": "benchmark_done", "error": str(exc)})
            finally:
                self._benchmark_running = False

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True}

    def stop_benchmark(self) -> None:
        self._benchmark_cancel.set()

    def _check_updates_async(self, silent: bool = True) -> None:
        if self._checking_updates or self._quitting:
            return
        self._checking_updates = True

        def _worker() -> None:
            rel: ReleaseInfo | None = None
            err: str | None = None
            try:
                rel = check_for_update(
                    current_version=APP_VERSION,
                    proxy_port=HTTP_PORT,
                    use_proxy_fallback=self.controller.is_enabled,
                )
            except Exception as exc:
                err = str(exc)
                logger.warning("Update check failed: %s", exc)
            finally:
                self._checking_updates = False

            if rel is not None:
                self._pending_update = rel
                self.update_tray_from_controller()
                if not silent and self._window is not None:
                    self.show_window()
            self._emit_js_event(
                {
                    "type": "update_check_done",
                    "release": _serialize_release(rel),
                    "error": err,
                    "silent": silent,
                }
            )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_manual_check_updates(self) -> None:
        self.show_window()
        if self._pending_update is not None:
            self._emit_js_event({"type": "navigate", "view": "view-update"})
        else:
            self._check_updates_async(silent=False)

    def start_update_download_async(self) -> dict[str, Any]:
        if self._pending_update is None:
            return {"ok": False, "error": "Нет доступного обновления."}
        if self._update_downloading:
            return {"ok": False, "error": "Загрузка уже выполняется."}

        self._update_downloading = True
        self._update_cancel.clear()
        release = self._pending_update
        last_ts = 0.0

        def _on_progress(downloaded: int, total: int) -> None:
            nonlocal last_ts
            now = time.monotonic()
            if now - last_ts < 0.08 and (total <= 0 or downloaded < total):
                return
            last_ts = now
            self._emit_js_event(
                {"type": "update_progress", "downloaded": downloaded, "total": total}
            )

        def _worker() -> None:
            try:
                new_exe = download_update(
                    release,
                    on_progress=_on_progress,
                    cancel_event=self._update_cancel,
                    use_proxy_fallback=self.controller.is_enabled,
                )
                self._emit_js_event({"type": "update_ready"})
                self._apply_downloaded_update(new_exe)
            except Exception as exc:
                self._emit_js_event(
                    {
                        "type": "update_error",
                        "error": str(exc),
                        "cancelled": self._update_cancel.is_set(),
                    }
                )
            finally:
                self._update_downloading = False

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True}

    def cancel_update_download(self) -> None:
        self._update_cancel.set()

    def _apply_downloaded_update(self, new_exe: Path) -> None:
        if not getattr(sys, "frozen", False):
            self._emit_js_event(
                {
                    "type": "update_error",
                    "error": f"Обновление скачано в {new_exe} (автоподмена работает только в ErgoProxy.exe).",
                }
            )
            return

        current_exe = Path(sys.executable).resolve()
        try:
            installs = discover_install_locations()
            targets = collect_update_targets(current_exe, installs)
            logger.info("Applying update %s to: %s", new_exe, [str(t) for t in targets])
            updated = install_update(new_exe, targets)

            relaunch_exe = updated[0]
            for cand in updated:
                if any(same_path(cand, Path(i)) for i in installs):
                    relaunch_exe = cand
                    break

            with self._quit_lock:
                self._quitting = True
            try:
                self._lifecycle_watcher.stop()
            except Exception:
                pass
            try:
                self.controller.shutdown()
            finally:
                self.tray.stop()
                if self._on_release_mutex is not None:
                    self._on_release_mutex()

            relaunch_executable(relaunch_exe)
            if self._window is not None:
                try:
                    self._window.destroy()
                except Exception:
                    pass
        except Exception as exc:
            logger.error("Update install failed: %s", exc)
            self._emit_js_event({"type": "update_error", "error": f"Ошибка установки: {exc}"})

    def _open_settings_from_tray(self) -> None:
        self.show_window()
        self._emit_js_event({"type": "navigate", "view": "view-settings"})

    def minimize_window(self) -> None:
        if self._window is not None:
            try:
                self._window.minimize()
            except Exception:
                pass

    def hide_to_tray(self) -> None:
        if self._window is not None:
            self._emit_js_event({"type": "visibility", "visible": False})
            try:
                self._window.hide()
            except Exception:
                pass
            trim_working_set()

    def show_window(self) -> None:
        if self._window is not None:
            try:
                self._ensure_winforms_taskbar()
                self._window.show()
                hwnd = self._resolve_hwnd()
                if hwnd:
                    bring_hwnd_to_front(hwnd)
                    self.apply_native_chrome(with_icon=not self._icon_applied)
                    ensure_taskbar_tab(hwnd)
                self._emit_js_event({"type": "visibility", "visible": True})
            except Exception:
                pass

    def quit_app(self) -> None:
        with self._quit_lock:
            if self._quitting:
                return
            self._quitting = True
        self._benchmark_cancel.set()
        self._update_cancel.set()
        try:
            self._lifecycle_watcher.stop()
        except Exception:
            pass
        try:
            self.controller.shutdown()
        finally:
            self.tray.stop()
            if self._on_release_mutex is not None:
                self._on_release_mutex()
            if self._window is not None:
                try:
                    self._window.destroy()
                except Exception:
                    pass

    def run(self) -> None:
        eff_theme = resolve_effective_theme(self.controller.cfg.theme_mode)
        bg = "#F5F5F7" if eff_theme == "light" else "#09090B"
        index_path = _resolve_web_ui_index()
        ico = get_resource_path("assets/ergoproxy.ico")

        self._window = webview.create_window(
            APP_NAME,
            url=str(index_path),
            js_api=self.api,
            width=self._WIN_WIDTH,
            height=self._WIN_HEIGHT,
            resizable=False,
            hidden=self._start_minimized,
            frameless=True,
            easy_drag=False,
            shadow=True,
            background_color=bg,
            text_select=False,
            zoomable=False,
        )
        self._window.events.before_show += self._on_before_show
        self._window.events.loaded += self._on_loaded
        self._window.events.shown += self._on_shown
        self._window.events.closing += self._on_closing

        webview.start(
            func=self._on_webview_started,
            gui="edgechromium",
            http_server=True,
            private_mode=False,
            storage_path=str(WEBVIEW_DATA_DIR),
            icon=str(ico) if ico.is_file() else None,
            debug=False,
        )

    mainloop = run
