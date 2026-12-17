"""Core orchestration controller for ErgoProxy (Zapret + Xray + PAC + Windows settings)."""

from __future__ import annotations

import logging
import logging.handlers
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from .config import (
    AppConfig,
    clamp_window_opacity,
    load_config,
    normalize_domain_list,
    normalize_theme_mode,
    normalize_youtube_ws_mode,
    parse_game_vpn_targets,
    save_config,
)
from .constants import (
    HTTP_PORT,
    LOG_BACKUP_COUNT,
    LOG_MAX_BYTES,
    LOG_PATH,
    PAC_PORT,
    SOCKS_PORT,
    SUB_AUTO_REFRESH_SEC,
    SUB_IDLE_BPS_THRESHOLD,
    SUB_INITIAL_SYNC_DELAY_SEC,
    WATCHDOG_INTERVAL_SEC,
    WATCHDOG_MAX_RESTARTS,
    WATCHDOG_WINDOW_SEC,
)
from .pac_server import PacServer, generate_pac_script
from .runtime_manager import RuntimeManager
from .strategy_tester import (
    DISCORD_VOICE_STUN_TARGET,
    QUICK_HEALTH_TARGETS,
    ProbeFn,
    StrategyResult,
    benchmark_strategies,
    load_test_targets,
    probe_https_target,
    quick_health_check,
    select_fast_strategies,
    summarize_strategy_result,
)
from .subscription import build_xray_config, extract_server_ips, fetch_subscription
from .win_system import (
    ProcessJobGuard,
    get_local_ipv4,
    is_admin,
    open_logs_folder,
    open_telegram_proxy,
    set_antigravity_proxy,
    set_autostart,
    set_windows_pac,
)
from .xray_runner import XrayRunner
from .zapret_runner import ZapretRunner

logger = logging.getLogger("ErgoProxy")


def setup_logging(log_path: Path = LOG_PATH) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        log_path,
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[handler],
        force=True,
    )


class ErgoController:
    """Coordinates Zapret, Xray, PAC server, Watchdog, Auto-Sync, and Windows integration."""

    def __init__(self, on_show_window: Callable[[], None] | None = None) -> None:
        self.cfg: AppConfig = load_config()
        self.runtime = RuntimeManager()
        self._job_guard = ProcessJobGuard()
        self.zapret = ZapretRunner(job_guard=self._job_guard)
        self.xray = XrayRunner(job_guard=self._job_guard)
        self.pac_server = PacServer(port=PAC_PORT, on_show=on_show_window)

        self._lock = threading.RLock()
        self._enabled = False
        self._game_vpn_enabled = False
        self._game_vpn_routes: list[str] = []
        self._enable_gen = 0
        self._shut_down = False
        self._shutdown_done = False
        self._benchmark_lock = threading.Lock()
        self._benchmarking = False
        self._benchmark_cancel: threading.Event | None = None
        self._health_probe_fn: ProbeFn = probe_https_target
        self._health_check_delay = 0.8
        self._status_state = "off"  # "off" | "on" | "busy"
        self._status_text = "Выключено"
        self._on_status_change: Callable[[str, str], None] | None = None

        self._active_zapret_exclude_ips: tuple[str, ...] = ()
        self._maintenance_stop = threading.Event()
        self._maintenance_thread: threading.Thread | None = None
        self._init_mono = 0.0
        self._last_tick_mono = 0.0
        self._last_tick_wall = 0.0
        self._last_local_ip = ""
        self._last_resume_handled_ts = 0.0
        self._restart_history: dict[str, deque[float]] = {
            "xray": deque(),
            "zapret": deque(),
        }
        self._watchdog_exhausted: set[str] = set()
        self._last_sub_sync_ts: float | None = None
        self._sub_sync_in_progress = False
        self._pending_proxy_reload = False
        self._idle_ticks = 0

        self._telemetry_lock = threading.Lock()
        self._last_xray_pid: int | None = None
        self._last_io_bytes = 0
        self._last_io_ts = 0.0
        self._session_io_base = 0

    def set_status_listener(self, cb: Callable[[str, str], None]) -> None:
        self._on_status_change = cb

    def _emit_status(self, state: str, text: str) -> None:
        self._status_state = state
        self._status_text = text
        if self._on_status_change is not None:
            try:
                self._on_status_change(state, text)
            except Exception:
                pass

    @property
    def is_enabled(self) -> bool:
        return self._enabled

    @property
    def is_game_vpn_enabled(self) -> bool:
        return self._game_vpn_enabled

    @property
    def game_vpn_routes(self) -> list[str]:
        return list(self._game_vpn_routes)

    @property
    def status_state(self) -> str:
        return self._status_state

    @property
    def status_text(self) -> str:
        return self._status_text

    def initialize(self) -> list[str]:
        """Extract runtime if needed, recover from dirty exit, and start passive PAC/IPC server."""
        if self.cfg.dirty_proxy_set:
            try:
                set_windows_pac(None)
            except Exception as exc:
                logger.warning("Crash recovery PAC cleanup failed: %s", exc)
            self.cfg.dirty_proxy_set = False
            save_config(self.cfg)

        if self.cfg.dirty_ag_proxy_set:
            try:
                set_antigravity_proxy(False)
            except Exception as exc:
                logger.warning("Crash recovery AG_LS_PROXY cleanup failed: %s", exc)
            self.cfg.dirty_ag_proxy_set = False
            save_config(self.cfg)

        self.runtime.ensure_runtime()
        if not self.pac_server.is_running():
            self.pac_server.set_script(generate_pac_script(proxy_enabled=False))
            self.pac_server.start()
        self._start_maintenance_thread()
        return self.runtime.list_strategies()

    def _update_pac_script(self, proxy_active: bool, server_ips: list[str]) -> None:
        script = generate_pac_script(
            custom_domains=self.cfg.custom_domains,
            server_ips=server_ips,
            http_port=HTTP_PORT,
            socks_port=SOCKS_PORT,
            proxy_enabled=proxy_active,
        )
        self.pac_server.set_script(script)

    def _record_zapret_ips(self, server_ips: list[str] | tuple[str, ...]) -> None:
        self._active_zapret_exclude_ips = tuple(sorted(set(server_ips)))

    def refresh_subscription(self, url_input: str | None = None) -> int:
        """Fetch latest links from subscription_url (or pasted vless://) and update cache."""
        with self._lock:
            target = (url_input if url_input is not None else self.cfg.subscription_url).strip()
            self.cfg.subscription_url = target
            self._pending_proxy_reload = False
            self._idle_ticks = 0
            if not target:
                self.cfg.cached_vless_links = []
                save_config(self.cfg)
                if self._enabled:
                    self._reload_active_proxy()
                return 0

            links = fetch_subscription(target)
            server_ips = extract_server_ips(links)
            # Validate links before overwriting working cached servers.
            self._build_current_xray_config(links, server_ips=server_ips)
            self.cfg.cached_vless_links = links
            save_config(self.cfg)

            if self._enabled:
                self._reload_active_proxy()
            self._restart_history["xray"].clear()
            self._watchdog_exhausted.discard("xray")
            return len(links)

    def _resolve_links_for_start(self, url_input: str | None = None) -> list[str]:
        if (
            url_input is None
            and not self.cfg.subscription_url.strip()
            and self.cfg.cached_vless_links
        ):
            return list(self.cfg.cached_vless_links)

        target = (url_input if url_input is not None else self.cfg.subscription_url).strip()
        if target != self.cfg.subscription_url:
            self.cfg.subscription_url = target
            self.cfg.cached_vless_links = []
            save_config(self.cfg)

        if not target:
            return []

        if self.cfg.cached_vless_links:
            return list(self.cfg.cached_vless_links)

        links = fetch_subscription(target)
        self.cfg.cached_vless_links = links
        save_config(self.cfg)
        return links

    def _build_current_xray_config(
        self, links: list[str], server_ips: list[str] | None = None
    ) -> dict:
        return build_xray_config(
            links,
            socks_port=SOCKS_PORT,
            http_port=HTTP_PORT,
            tun_enabled=self._game_vpn_enabled,
            tun_routes=self._game_vpn_routes if self._game_vpn_routes else None,
            server_ips=server_ips,
        )

    def _reload_active_proxy(self) -> None:
        links = list(self.cfg.cached_vless_links)
        server_ips = extract_server_ips(links)
        if links:
            xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
            self.xray.start(self.runtime.xray_exe(), xray_cfg)
            self._restart_history["xray"].clear()
            self._watchdog_exhausted.discard("xray")
            self._update_pac_script(True, server_ips)
            set_windows_pac(self.pac_server.pac_url)
            self.cfg.dirty_proxy_set = True
            if self.cfg.proxy_antigravity:
                set_antigravity_proxy(
                    True,
                    f"http://127.0.0.1:{HTTP_PORT}",
                    extra_no_proxy=server_ips,
                )
                self.cfg.dirty_ag_proxy_set = True
        else:
            self._game_vpn_enabled = False
            self._game_vpn_routes = []
            self.xray.stop()
            self._update_pac_script(False, [])
            set_windows_pac(None)
            self.cfg.dirty_proxy_set = False
            if self.cfg.dirty_ag_proxy_set:
                set_antigravity_proxy(False)
                self.cfg.dirty_ag_proxy_set = False
        save_config(self.cfg)

        # Restart Zapret only when server IPs changed (avoids dropping Discord/YouTube on port/transport switch).
        ip_key = tuple(sorted(set(server_ips)))
        if self.zapret.is_running() and ip_key != self._active_zapret_exclude_ips:
            bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
            self.zapret.start(
                bat_path,
                self.runtime.zapret_dir(),
                exclude_ips=server_ips,
                youtube_ws_mode=self.cfg.youtube_ws_mode,
            )
            self._record_zapret_ips(server_ips)

        self._update_running_status_text(len(links))

    def _update_running_status_text(self, server_count: int) -> None:
        if not self._enabled:
            self._emit_status("off", "Выключено")
            return
        if self._game_vpn_enabled and server_count > 0:
            if self._game_vpn_routes:
                self._emit_status(
                    "on", f"Работает · CS2 VPN (точечный: {len(self._game_vpn_routes)} IP)"
                )
            else:
                self._emit_status("on", "Работает · CS2 / FACEIT VPN (TUN)")
            return
        if server_count > 0:
            self._emit_status("on", f"Работает · Zapret + Proxy ({server_count} серв.)")
        else:
            self._emit_status("on", "Работает · Только Zapret (нет подписки)")

    def _schedule_post_enable_health_check(self, gen: int) -> None:
        if not self.cfg.auto_select_strategy or self._game_vpn_enabled:
            return

        def _worker() -> None:
            if self._health_check_delay > 0:
                time.sleep(self._health_check_delay)

            with self._lock:
                if (
                    not self._enabled
                    or self._enable_gen != gen
                    or self._game_vpn_enabled
                    or self._benchmarking
                ):
                    return

            internet_ok, zapret_ok, current_probes = quick_health_check(
                probe_fn=self._health_probe_fn
            )
            if zapret_ok or not internet_ok:
                return

            if not self._benchmark_lock.acquire(blocking=False):
                return
            self._benchmarking = True
            try:
                with self._lock:
                    if not self._enabled or self._enable_gen != gen or self._game_vpn_enabled:
                        return
                    prev_strategy = self.cfg.zapret_strategy
                    links = list(self.cfg.cached_vless_links)
                    server_ips = extract_server_ips(links) if links else []
                    all_strats = self.runtime.list_strategies()
                    candidates = [
                        s for s in select_fast_strategies(all_strats, limit=8) if s != prev_strategy
                    ]
                    if not candidates:
                        return
                    self._emit_status("busy", "Автоподбор стратегии Zapret...")

                    cancel_ev = threading.Event()
                    self._benchmark_cancel = cancel_ev

                def _start_candidate(name: str) -> None:
                    with self._lock:
                        if not self._enabled or self._enable_gen != gen or self._game_vpn_enabled:
                            cancel_ev.set()
                            raise RuntimeError("Cancelled")
                        bat = self.runtime.strategy_bat_path(name)
                        self.zapret.start(
                            bat,
                            self.runtime.zapret_dir(),
                            exclude_ips=server_ips,
                            youtube_ws_mode=self.cfg.youtube_ws_mode,
                        )

                def _stop_candidate() -> None:
                    self.zapret.stop()

                settle = 0.6 if self._health_check_delay >= 0.2 else 0.0
                results = benchmark_strategies(
                    candidates,
                    _start_candidate,
                    _stop_candidate,
                    QUICK_HEALTH_TARGETS,
                    stop_on_perfect=True,
                    settle_seconds=settle,
                    probe_timeout=3.2,
                    cancel_event=cancel_ev,
                    probe_fn=self._health_probe_fn,
                )

                with self._lock:
                    if not self._enabled or self._enable_gen != gen or self._game_vpn_enabled:
                        return
                    cur_summary = summarize_strategy_result(prev_strategy, current_probes)
                    best = results[0] if results else None
                    chosen = prev_strategy
                    if (
                        best is not None
                        and not best.start_error
                        and best.weighted_score > cur_summary.weighted_score
                    ):
                        chosen = best.strategy
                        self.cfg.zapret_strategy = chosen
                        save_config(self.cfg)
                        logger.info(
                            "Auto-selected working Zapret strategy: %s -> %s",
                            prev_strategy,
                            chosen,
                        )

                    bat = self.runtime.strategy_bat_path(chosen)
                    self.zapret.start(
                        bat,
                        self.runtime.zapret_dir(),
                        exclude_ips=server_ips,
                        youtube_ws_mode=self.cfg.youtube_ws_mode,
                    )
                    self._record_zapret_ips(server_ips)
                    self._update_running_status_text(len(links))
            except Exception as exc:
                logger.warning("Auto-select strategy failed: %s", exc)
                with self._lock:
                    if self._enabled and self._enable_gen == gen:
                        try:
                            links = list(self.cfg.cached_vless_links)
                            server_ips = extract_server_ips(links) if links else []
                            bat = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                            self.zapret.start(
                                bat,
                                self.runtime.zapret_dir(),
                                exclude_ips=server_ips,
                                youtube_ws_mode=self.cfg.youtube_ws_mode,
                            )
                            self._record_zapret_ips(server_ips)
                            self._update_running_status_text(len(links))
                        except Exception:
                            pass
            finally:
                with self._lock:
                    if self._benchmark_cancel is not None:
                        self._benchmark_cancel = None
                self._benchmarking = False
                self._benchmark_lock.release()

        threading.Thread(target=_worker, daemon=True).start()

    def enable(self, subscription_text: str | None = None, strategy_name: str | None = None) -> None:
        with self._lock:
            self._enable_gen += 1
            gen = self._enable_gen
            self._emit_status("busy", "Запуск...")
            try:
                self.runtime.ensure_runtime()
                if strategy_name:
                    self.cfg.zapret_strategy = strategy_name
                links = self._resolve_links_for_start(subscription_text)
                server_ips = extract_server_ips(links)

                if not self.pac_server.is_running():
                    self.pac_server.start()

                bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                if links:
                    xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        f_xray = pool.submit(self.xray.start, self.runtime.xray_exe(), xray_cfg)
                        f_zap = pool.submit(
                            self.zapret.start,
                            bat_path,
                            self.runtime.zapret_dir(),
                            exclude_ips=server_ips,
                            youtube_ws_mode=self.cfg.youtube_ws_mode,
                        )
                        f_xray.result()
                        f_zap.result()
                    self._record_zapret_ips(server_ips)
                    self._update_pac_script(True, server_ips)
                    set_windows_pac(self.pac_server.pac_url)
                    self.cfg.dirty_proxy_set = True
                    if self.cfg.proxy_antigravity:
                        set_antigravity_proxy(
                            True,
                            f"http://127.0.0.1:{HTTP_PORT}",
                            extra_no_proxy=server_ips,
                        )
                        self.cfg.dirty_ag_proxy_set = True
                else:
                    self.xray.stop()
                    self._update_pac_script(False, [])
                    set_windows_pac(None)
                    self.cfg.dirty_proxy_set = False
                    self.zapret.start(
                        bat_path,
                        self.runtime.zapret_dir(),
                        exclude_ips=server_ips,
                        youtube_ws_mode=self.cfg.youtube_ws_mode,
                    )
                    self._record_zapret_ips(server_ips)

                save_config(self.cfg)

                self._enabled = True
                self._last_local_ip = get_local_ipv4()
                self._pending_proxy_reload = False
                self._idle_ticks = 0
                self._restart_history["xray"].clear()
                self._restart_history["zapret"].clear()
                self._watchdog_exhausted.clear()
                self._update_running_status_text(len(links))
                logger.info("ErgoProxy enabled (strategy=%s, servers=%d)", self.cfg.zapret_strategy, len(links))
                self._schedule_post_enable_health_check(gen)
            except Exception as exc:
                logger.exception("Enable failed")
                self._cleanup_on_stop()
                self._emit_status("busy", f"Ошибка: {exc}")
                raise

    def _cleanup_on_stop(self) -> None:
        self._enable_gen += 1
        if self._benchmark_cancel is not None:
            self._benchmark_cancel.set()
        self._game_vpn_enabled = False
        self._game_vpn_routes = []
        self._active_zapret_exclude_ips = ()
        self._pending_proxy_reload = False
        self._idle_ticks = 0
        self.zapret.stop()
        self.xray.stop()
        self._update_pac_script(False, [])
        try:
            set_windows_pac(None)
        except Exception as exc:
            logger.warning("Failed to clear Windows PAC: %s", exc)
        if self.cfg.dirty_ag_proxy_set or self.cfg.proxy_antigravity:
            try:
                set_antigravity_proxy(False)
            except Exception as exc:
                logger.warning("Failed to clear Antigravity proxy env: %s", exc)
        self.cfg.dirty_proxy_set = False
        self.cfg.dirty_ag_proxy_set = False
        save_config(self.cfg)
        self._enabled = False

    def disable(self) -> None:
        with self._lock:
            self._cleanup_on_stop()
            self._emit_status("off", "Выключено")
            logger.info("ErgoProxy disabled")

    def shutdown(self) -> None:
        """Full cleanup before exiting the process (idempotent and non-blocking on cancel)."""
        self._shut_down = True
        self._maintenance_stop.set()
        cancel = self._benchmark_cancel
        if cancel is not None:
            cancel.set()
        with self._lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True
            self._cleanup_on_stop()
            self.pac_server.stop()
            self._job_guard.close()
            logger.info("ErgoProxy shutdown complete")

    def set_strategy(self, strategy_name: str) -> None:
        with self._lock:
            self._enable_gen += 1
            self.cfg.zapret_strategy = strategy_name
            save_config(self.cfg)
            if self._enabled:
                server_ips = extract_server_ips(self.cfg.cached_vless_links)
                bat_path = self.runtime.strategy_bat_path(strategy_name)
                self.zapret.start(
                    bat_path,
                    self.runtime.zapret_dir(),
                    exclude_ips=server_ips,
                    youtube_ws_mode=self.cfg.youtube_ws_mode,
                )
                self._record_zapret_ips(server_ips)

    def set_youtube_ws_mode(self, mode: str) -> str:
        """Persist Zapret YouTube WS profile mode and reload winws2 if enabled."""
        with self._lock:
            norm = normalize_youtube_ws_mode(mode)
            self.cfg.youtube_ws_mode = norm
            save_config(self.cfg)
            if self._enabled and not self._benchmarking:
                server_ips = extract_server_ips(self.cfg.cached_vless_links)
                bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                self.zapret.start(
                    bat_path,
                    self.runtime.zapret_dir(),
                    exclude_ips=server_ips,
                    youtube_ws_mode=norm,
                )
                self._record_zapret_ips(server_ips)
            return norm

    def set_auto_select_strategy(self, enabled: bool) -> None:
        with self._lock:
            self.cfg.auto_select_strategy = bool(enabled)
            save_config(self.cfg)

    def run_strategy_benchmark(
        self,
        mode: str = "fast",
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[int, int, str, StrategyResult | None], None] | None = None,
        probe_fn: ProbeFn | None = None,
    ) -> list[StrategyResult]:
        """Benchmark Zapret strategies and restore the previous state on exit or cancel."""
        if not is_admin():
            raise RuntimeError("Для проверки стратегий Zapret требуются права администратора.")
        if not self._benchmark_lock.acquire(blocking=False):
            raise RuntimeError("Проверка стратегий уже выполняется.")

        self._benchmarking = True
        was_enabled = False
        prev_strategy = self.cfg.zapret_strategy
        server_ips: list[str] = []
        eff_cancel = cancel_event if cancel_event is not None else threading.Event()
        try:
            with self._lock:
                if self._game_vpn_enabled:
                    raise RuntimeError(
                        "Сначала выключите CS2 / FACEIT VPN (TUN), чтобы проверить стратегии Zapret напрямую."
                    )
                self._enable_gen += 1
                was_enabled = self._enabled
                prev_strategy = self.cfg.zapret_strategy
                links = list(self.cfg.cached_vless_links)
                server_ips = extract_server_ips(links) if links else []

                self.runtime.ensure_runtime()
                all_strats = self.runtime.list_strategies()
                strategies = (
                    select_fast_strategies(all_strats, limit=8)
                    if mode == "fast"
                    else list(all_strats)
                )
                targets = [*load_test_targets(self.runtime.zapret_dir()), DISCORD_VOICE_STUN_TARGET]
                self._benchmark_cancel = eff_cancel

            def _start_strat(name: str) -> None:
                with self._lock:
                    if eff_cancel.is_set() or self._shut_down:
                        eff_cancel.set()
                        raise RuntimeError("Cancelled")
                    bat_path = self.runtime.strategy_bat_path(name)
                    self.zapret.start(
                        bat_path,
                        self.runtime.zapret_dir(),
                        exclude_ips=server_ips,
                        youtube_ws_mode=self.cfg.youtube_ws_mode,
                    )

            def _stop_strat() -> None:
                self.zapret.stop()

            return benchmark_strategies(
                strategies,
                _start_strat,
                _stop_strat,
                targets,
                stop_on_perfect=False,
                settle_seconds=0.6 if probe_fn is None else 0.0,
                cancel_event=eff_cancel,
                on_progress=on_progress,
                probe_fn=probe_fn or self._health_probe_fn,
            )
        finally:
            try:
                with self._lock:
                    if self._benchmark_cancel is eff_cancel:
                        self._benchmark_cancel = None
                    if was_enabled and self._enabled and not self._shut_down:
                        bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                        self.zapret.start(
                            bat_path,
                            self.runtime.zapret_dir(),
                            exclude_ips=server_ips,
                            youtube_ws_mode=self.cfg.youtube_ws_mode,
                        )
                        self._record_zapret_ips(server_ips)
                    else:
                        self.zapret.stop()
                        self._active_zapret_exclude_ips = ()
            except Exception as exc:
                logger.warning("Failed to restore Zapret state after benchmark: %s", exc)
            self._benchmarking = False
            self._benchmark_lock.release()

    def set_game_vpn(
        self,
        enabled: bool,
        targets_text: str | None = None,
        subscription_text: str | None = None,
    ) -> None:
        """Enable or disable native Xray Wintun TUN for CS2 / FACEIT servers."""
        with self._lock:
            raw_targets = self.cfg.game_vpn_targets if targets_text is None else targets_text
            routes = parse_game_vpn_targets(raw_targets) if enabled else []
            if targets_text is not None:
                self.cfg.game_vpn_targets = targets_text.strip()
                save_config(self.cfg)

            if not enabled:
                self._game_vpn_enabled = False
                self._game_vpn_routes = []
                if self._enabled:
                    links = list(self.cfg.cached_vless_links)
                    if links:
                        self._emit_status("busy", "Отключение CS2 VPN...")
                        server_ips = extract_server_ips(links)
                        xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                        self.xray.start(self.runtime.xray_exe(), xray_cfg)
                        self._update_running_status_text(len(links))
                    else:
                        self._reload_active_proxy()
                logger.info("CS2 / FACEIT Game VPN disabled")
                return

            if not is_admin():
                raise RuntimeError("Для CS2 / FACEIT VPN (TUN) требуются права администратора.")

            links = (
                list(self.cfg.cached_vless_links)
                if self._enabled and self.cfg.cached_vless_links
                else self._resolve_links_for_start(subscription_text)
            )
            if not links:
                raise ValueError("Сначала добавьте подписку VLESS, чтобы включить VPN для CS2.")

            self._emit_status("busy", "Подготовка Wintun (CS2 VPN)...")
            self.runtime.ensure_wintun(
                proxy_port=HTTP_PORT,
                use_proxy_fallback=self._enabled,
            )

            self._game_vpn_enabled = True
            self._game_vpn_routes = routes

            if self._enabled:
                server_ips = extract_server_ips(links)
                try:
                    xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                    self.xray.start(self.runtime.xray_exe(), xray_cfg)
                    self._update_running_status_text(len(links))
                except Exception as exc:
                    logger.exception("Failed to start Xray Game TUN")
                    self._game_vpn_enabled = False
                    self._game_vpn_routes = []
                    try:
                        self.xray.start(
                            self.runtime.xray_exe(),
                            self._build_current_xray_config(links, server_ips=server_ips),
                        )
                        self._update_running_status_text(len(links))
                    except Exception:
                        self._cleanup_on_stop()
                        self._emit_status("busy", f"Ошибка CS2 VPN: {exc}")
                    raise
            else:
                self.enable(subscription_text=subscription_text)

            logger.info(
                "CS2 / FACEIT Game VPN enabled (routes=%s)",
                self._game_vpn_routes or ["0.0.0.0/0"],
            )

    def set_proxy_antigravity(self, enabled: bool) -> None:
        with self._lock:
            self.cfg.proxy_antigravity = enabled
            if self._enabled and self.cfg.cached_vless_links:
                server_ips = extract_server_ips(self.cfg.cached_vless_links)
                set_antigravity_proxy(
                    enabled,
                    f"http://127.0.0.1:{HTTP_PORT}",
                    extra_no_proxy=server_ips,
                )
                self.cfg.dirty_ag_proxy_set = enabled
            elif not enabled and self.cfg.dirty_ag_proxy_set:
                set_antigravity_proxy(False)
                self.cfg.dirty_ag_proxy_set = False
            save_config(self.cfg)

    def set_autostart(self, enabled: bool) -> None:
        with self._lock:
            set_autostart(enabled)
            self.cfg.autostart = enabled
            save_config(self.cfg)

    def set_custom_domains(self, raw_domains: list[str]) -> list[str]:
        with self._lock:
            cleaned = normalize_domain_list(raw_domains)
            self.cfg.custom_domains = cleaned
            save_config(self.cfg)
            if self._enabled and self.cfg.cached_vless_links:
                server_ips = extract_server_ips(self.cfg.cached_vless_links)
                self._update_pac_script(True, server_ips)
                set_windows_pac(self.pac_server.pac_url)
            return cleaned

    def set_show_cs2_on_main(self, show: bool) -> None:
        """Persist whether CS2 controls are pinned to the main window."""
        with self._lock:
            self.cfg.show_cs2_on_main = bool(show)
            save_config(self.cfg)

    def set_window_opacity(self, opacity: float) -> float:
        """Clamp, persist, and return window opacity setting."""
        with self._lock:
            clamped = clamp_window_opacity(opacity)
            self.cfg.window_opacity = clamped
            save_config(self.cfg)
            return clamped

    def set_theme_mode(self, mode: str) -> str:
        """Persist theme mode ('dark', 'light', or 'auto') and return normalized value."""
        with self._lock:
            norm = normalize_theme_mode(mode)
            self.cfg.theme_mode = norm
            save_config(self.cfg)
            return norm

    def open_logs_folder(self) -> None:
        """Open Explorer highlighting the ErgoProxy log file."""
        open_logs_folder(LOG_PATH)

    def get_telemetry_snapshot(self) -> dict:
        """Return live route status and Xray socket throughput snapshot for the UI."""
        with self._telemetry_lock:
            enabled = self._enabled
            status_state = self._status_state
            status_text = self._status_text
            game_vpn = self._game_vpn_enabled
            game_routes = list(self._game_vpn_routes)
            strategy = self.cfg.zapret_strategy
            server_count = len(self.cfg.cached_vless_links)
            zapret_running = self.zapret.is_running()
            xray_running = self.xray.is_running()
            pid = self.xray.pid if xray_running else None
            cur_bytes = self.xray.read_io_bytes() if (enabled and xray_running) else 0
            now = time.monotonic()

            bps = 0
            if not enabled:
                self._session_io_base = 0
                self._last_io_bytes = 0
                self._last_xray_pid = None
                self._last_io_ts = now
                total_bytes = 0
            elif not xray_running or pid is None:
                if self._last_xray_pid is not None:
                    self._session_io_base += self._last_io_bytes
                self._last_xray_pid = None
                self._last_io_bytes = 0
                self._last_io_ts = now
                total_bytes = self._session_io_base
            elif self._last_xray_pid != pid or cur_bytes < self._last_io_bytes:
                if self._last_xray_pid is not None:
                    self._session_io_base += self._last_io_bytes
                self._last_xray_pid = pid
                self._last_io_bytes = cur_bytes
                self._last_io_ts = now
                total_bytes = self._session_io_base + cur_bytes
            else:
                delta = max(0, cur_bytes - self._last_io_bytes)
                dt = max(0.05, now - self._last_io_ts) if self._last_io_ts > 0 else 1.0
                bps = int(round(delta / dt))
                self._last_io_bytes = cur_bytes
                self._last_io_ts = now
                total_bytes = self._session_io_base + cur_bytes

            return {
                "enabled": enabled,
                "status_state": status_state,
                "status_text": status_text,
                "zapret_running": zapret_running,
                "xray_running": xray_running,
                "game_vpn_enabled": game_vpn,
                "game_vpn_routes": game_routes,
                "server_count": server_count,
                "strategy": strategy,
                "proxy_bps": bps,
                "proxy_session_bytes": total_bytes,
            }

    def connect_telegram(self) -> None:
        open_telegram_proxy(SOCKS_PORT)

    # ==================== Automation: Watchdog, Recovery & Non-Disruptive Sync ====================

    def _start_maintenance_thread(self) -> None:
        if self._shut_down:
            return
        if self._maintenance_thread is not None and self._maintenance_thread.is_alive():
            return
        now_m = time.monotonic()
        self._init_mono = now_m
        self._last_tick_mono = now_m
        self._last_tick_wall = time.time()
        self._maintenance_stop.clear()
        self._maintenance_thread = threading.Thread(
            target=self._maintenance_loop,
            name="ErgoMaintenance",
            daemon=True,
        )
        self._maintenance_thread.start()

    def _maintenance_loop(self) -> None:
        while not self._maintenance_stop.wait(WATCHDOG_INTERVAL_SEC):
            try:
                self.run_maintenance_tick()
            except Exception as exc:
                logger.warning("Maintenance tick failed: %s", exc)

    def _can_watchdog_restart(self, key: str, now_mono: float) -> bool:
        hist = self._restart_history[key]
        cutoff = now_mono - WATCHDOG_WINDOW_SEC
        while hist and hist[0] < cutoff:
            hist.popleft()
        return len(hist) < WATCHDOG_MAX_RESTARTS

    def _perform_background_subscription_sync(self, url: str) -> bool:
        """Fetch subscription URL in background and queue non-disruptive apply if links changed."""
        try:
            new_links = fetch_subscription(url, timeout=8.0)
        except Exception as exc:
            logger.debug("Background subscription check skipped (%s): %s", url[:32], exc)
            return False
        if not new_links:
            return False

        with self._lock:
            if self._shut_down or self.cfg.subscription_url.strip() != url.strip():
                return False
            if new_links == self.cfg.cached_vless_links:
                return False
            self.cfg.cached_vless_links = list(new_links)
            save_config(self.cfg)
            logger.info("Background subscription updated (%d server(s) cached)", len(new_links))
            if self._enabled:
                self._pending_proxy_reload = True
                self._idle_ticks = 0
            else:
                self._emit_status(self._status_state, self._status_text)
            return True

    def handle_system_resume(self, reason: str = "resume", delay_sec: float = 2.5) -> None:
        """Soft-reset Xray sockets and re-verify Zapret health after wake/network change."""
        now_m = time.monotonic()
        if (
            self._shut_down
            or not self._enabled
            or (now_m - self._last_resume_handled_ts) < 5.0
        ):
            return
        self._last_resume_handled_ts = now_m
        logger.info("System/network resume detected (%s); scheduling recovery", reason)

        def _worker() -> None:
            if delay_sec > 0 and self._maintenance_stop.wait(delay_sec):
                return
            with self._lock:
                if self._shut_down or not self._enabled or self._benchmarking:
                    return
                ip_now = get_local_ipv4()
                if ip_now:
                    self._last_local_ip = ip_now
                links = list(self.cfg.cached_vless_links)
                if links and not self._game_vpn_enabled:
                    try:
                        server_ips = extract_server_ips(links)
                        xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                        self.xray.start(self.runtime.xray_exe(), xray_cfg)
                        self._pending_proxy_reload = False
                        self._idle_ticks = 0
                    except Exception as exc:
                        logger.warning("Resume Xray refresh failed: %s", exc)
                gen = self._enable_gen
            self._schedule_post_enable_health_check(gen)

        threading.Thread(target=_worker, name="ErgoResumeRecovery", daemon=True).start()

    def run_maintenance_tick(
        self,
        now_mono: float | None = None,
        now_wall: float | None = None,
    ) -> None:
        """Single maintenance pass: sleep/network check, process watchdog, and idle sub apply."""
        if self._shut_down:
            return

        mono = time.monotonic() if now_mono is None else now_mono
        wall = time.time() if now_wall is None else now_wall

        if self._init_mono <= 0.0:
            self._init_mono = mono
        prev_mono = self._last_tick_mono
        prev_wall = self._last_tick_wall
        self._last_tick_mono = mono
        self._last_tick_wall = wall

        # 1) Sleep / wall-clock jump & local IP change detection
        resumed = False
        if prev_mono > 0.0 and prev_wall > 0.0 and self._enabled and not self._benchmarking:
            wall_dt = wall - prev_wall
            mono_dt = mono - prev_mono
            if (wall_dt - mono_dt) > 20.0:
                resumed = True
                self.handle_system_resume(reason="clock_jump")
            elif not self._game_vpn_enabled:
                cur_ip = get_local_ipv4()
                if cur_ip and self._last_local_ip and cur_ip != self._last_local_ip:
                    self._last_local_ip = cur_ip
                    resumed = True
                    self.handle_system_resume(reason="network_change")
                elif cur_ip and not self._last_local_ip:
                    self._last_local_ip = cur_ip

        # 2) Process Watchdog (auto-restart xray.exe / winws2.exe with storm protection)
        if self._enabled and not self._benchmarking and not resumed:
            with self._lock:
                if self._enabled and not self._shut_down and not self._benchmarking:
                    links = list(self.cfg.cached_vless_links)
                    server_ips = extract_server_ips(links) if links else []

                    if links and not self.xray.is_running():
                        if self._can_watchdog_restart("xray", mono):
                            self._restart_history["xray"].append(mono)
                            try:
                                xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                                self.xray.start(self.runtime.xray_exe(), xray_cfg)
                                self._watchdog_exhausted.discard("xray")
                                self._pending_proxy_reload = False
                                self._idle_ticks = 0
                                self._update_running_status_text(len(links))
                                logger.warning(
                                    "Watchdog restarted xray.exe (%d/%d)",
                                    len(self._restart_history["xray"]),
                                    WATCHDOG_MAX_RESTARTS,
                                )
                            except Exception as exc:
                                logger.warning("Watchdog Xray restart failed: %s", exc)
                        elif "xray" not in self._watchdog_exhausted:
                            self._watchdog_exhausted.add("xray")
                            self._emit_status("busy", "Ошибка прокси (Xray) · проверьте подписку")
                            logger.error(
                                "Watchdog stopped restarting xray.exe after %d failures in %ds",
                                WATCHDOG_MAX_RESTARTS,
                                int(WATCHDOG_WINDOW_SEC),
                            )

                    if not self.zapret.is_running():
                        if self._can_watchdog_restart("zapret", mono):
                            self._restart_history["zapret"].append(mono)
                            try:
                                bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                                self.zapret.start(
                                    bat_path,
                                    self.runtime.zapret_dir(),
                                    exclude_ips=server_ips,
                                    youtube_ws_mode=self.cfg.youtube_ws_mode,
                                )
                                self._record_zapret_ips(server_ips)
                                logger.warning(
                                    "Watchdog restarted winws2.exe (%d/%d)",
                                    len(self._restart_history["zapret"]),
                                    WATCHDOG_MAX_RESTARTS,
                                )
                            except Exception as exc:
                                logger.warning("Watchdog Zapret restart failed: %s", exc)
                        elif "zapret" not in self._watchdog_exhausted:
                            self._watchdog_exhausted.add("zapret")
                            logger.error(
                                "Watchdog stopped restarting winws2.exe after %d failures in %ds",
                                WATCHDOG_MAX_RESTARTS,
                                int(WATCHDOG_WINDOW_SEC),
                            )

        # 3) Non-disruptive background subscription check (HTTP/HTTPS URLs only)
        sub_url = self.cfg.subscription_url.strip()
        if sub_url.lower().startswith(("http://", "https://")) and not self._sub_sync_in_progress:
            due = (
                (mono - self._init_mono) >= SUB_INITIAL_SYNC_DELAY_SEC
                if self._last_sub_sync_ts is None
                else (mono - self._last_sub_sync_ts) >= SUB_AUTO_REFRESH_SEC
            )
            if due:
                self._last_sub_sync_ts = mono
                self._sub_sync_in_progress = True

                def _bg_sync() -> None:
                    try:
                        self._perform_background_subscription_sync(sub_url)
                    finally:
                        self._sub_sync_in_progress = False

                threading.Thread(target=_bg_sync, name="ErgoSubSync", daemon=True).start()

        # 4) Deferred idle hot-reload (never disrupts active proxy traffic or CS2 TUN)
        if (
            self._pending_proxy_reload
            and self._enabled
            and not self._game_vpn_enabled
            and not self._benchmarking
            and not self._shut_down
        ):
            bps = self.get_telemetry_snapshot().get("proxy_bps", 0)
            if bps <= SUB_IDLE_BPS_THRESHOLD:
                self._idle_ticks += 1
            else:
                self._idle_ticks = 0

            if self._idle_ticks >= 2:
                with self._lock:
                    if (
                        self._pending_proxy_reload
                        and self._enabled
                        and not self._game_vpn_enabled
                        and not self._benchmarking
                        and not self._shut_down
                    ):
                        self._pending_proxy_reload = False
                        self._idle_ticks = 0
                        try:
                            self._reload_active_proxy()
                        except Exception as exc:
                            logger.warning("Deferred subscription reload failed: %s", exc)
