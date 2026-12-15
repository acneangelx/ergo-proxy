"""Core orchestration controller for ErgoProxy (Zapret + Xray + PAC + Windows settings)."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

from .config import (
    AppConfig,
    load_config,
    normalize_domain_list,
    parse_game_vpn_targets,
    save_config,
)
from .constants import HTTP_PORT, LOG_PATH, PAC_PORT, SOCKS_PORT
from .pac_server import PacServer, generate_pac_script
from .runtime_manager import RuntimeManager
from .strategy_tester import (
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
    is_admin,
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
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(log_path, encoding="utf-8"),
        ],
    )


class ErgoController:
    """Coordinates Zapret, Xray, PAC server, and Windows integration."""

    def __init__(self, on_show_window: Callable[[], None] | None = None) -> None:
        self.cfg: AppConfig = load_config()
        self.runtime = RuntimeManager()
        self.zapret = ZapretRunner()
        self.xray = XrayRunner()
        self.pac_server = PacServer(port=PAC_PORT, on_show=on_show_window)

        self._lock = threading.RLock()
        self._enabled = False
        self._game_vpn_enabled = False
        self._game_vpn_routes: list[str] = []
        self._enable_gen = 0
        self._shut_down = False
        self._benchmark_lock = threading.Lock()
        self._benchmarking = False
        self._health_probe_fn: ProbeFn = probe_https_target
        self._health_check_delay = 0.8
        self._status_state = "off"  # "off" | "on" | "busy"
        self._status_text = "Выключено"
        self._on_status_change: Callable[[str, str], None] | None = None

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

    def refresh_subscription(self, url_input: str | None = None) -> int:
        """Fetch latest links from subscription_url (or pasted vless://) and update cache."""
        with self._lock:
            target = (url_input if url_input is not None else self.cfg.subscription_url).strip()
            self.cfg.subscription_url = target
            if not target:
                self.cfg.cached_vless_links = []
                save_config(self.cfg)
                if self._enabled:
                    self._reload_active_proxy()
                return 0

            links = fetch_subscription(target)
            self.cfg.cached_vless_links = links
            save_config(self.cfg)

            if self._enabled:
                self._reload_active_proxy()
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

        # Restart Zapret so ipset-exclude-user.txt picks up any new server IPs
        if self.zapret.is_running():
            bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
            self.zapret.start(bat_path, self.runtime.zapret_dir(), exclude_ips=server_ips)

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

                def _start_candidate(name: str) -> None:
                    with self._lock:
                        if not self._enabled or self._enable_gen != gen or self._game_vpn_enabled:
                            cancel_ev.set()
                            raise RuntimeError("Cancelled")
                        bat = self.runtime.strategy_bat_path(name)
                        self.zapret.start(bat, self.runtime.zapret_dir(), exclude_ips=server_ips)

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
                        and (best.yt_passed + best.dc_passed)
                        > (cur_summary.yt_passed + cur_summary.dc_passed)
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
                    self.zapret.start(bat, self.runtime.zapret_dir(), exclude_ips=server_ips)
                    self._update_running_status_text(len(links))
            except Exception as exc:
                logger.warning("Auto-select strategy failed: %s", exc)
                with self._lock:
                    if self._enabled and self._enable_gen == gen:
                        try:
                            links = list(self.cfg.cached_vless_links)
                            server_ips = extract_server_ips(links) if links else []
                            bat = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                            self.zapret.start(bat, self.runtime.zapret_dir(), exclude_ips=server_ips)
                            self._update_running_status_text(len(links))
                        except Exception:
                            pass
            finally:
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

                if links:
                    xray_cfg = self._build_current_xray_config(links, server_ips=server_ips)
                    self.xray.start(self.runtime.xray_exe(), xray_cfg)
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

                bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                self.zapret.start(bat_path, self.runtime.zapret_dir(), exclude_ips=server_ips)
                save_config(self.cfg)

                self._enabled = True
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
        self._game_vpn_enabled = False
        self._game_vpn_routes = []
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
        """Full cleanup before exiting the process (idempotent)."""
        with self._lock:
            if self._shut_down:
                return
            self._shut_down = True
            self._cleanup_on_stop()
            self.pac_server.stop()
            logger.info("ErgoProxy shutdown complete")

    def set_strategy(self, strategy_name: str) -> None:
        with self._lock:
            self._enable_gen += 1
            self.cfg.zapret_strategy = strategy_name
            save_config(self.cfg)
            if self._enabled:
                server_ips = extract_server_ips(self.cfg.cached_vless_links)
                bat_path = self.runtime.strategy_bat_path(strategy_name)
                self.zapret.start(bat_path, self.runtime.zapret_dir(), exclude_ips=server_ips)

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
                targets = load_test_targets(self.runtime.zapret_dir())

            def _start_strat(name: str) -> None:
                bat_path = self.runtime.strategy_bat_path(name)
                self.zapret.start(bat_path, self.runtime.zapret_dir(), exclude_ips=server_ips)

            def _stop_strat() -> None:
                self.zapret.stop()

            return benchmark_strategies(
                strategies,
                _start_strat,
                _stop_strat,
                targets,
                stop_on_perfect=False,
                settle_seconds=0.6 if probe_fn is None else 0.0,
                cancel_event=cancel_event,
                on_progress=on_progress,
                probe_fn=probe_fn or self._health_probe_fn,
            )
        finally:
            try:
                with self._lock:
                    if was_enabled and self._enabled:
                        bat_path = self.runtime.strategy_bat_path(self.cfg.zapret_strategy)
                        self.zapret.start(
                            bat_path, self.runtime.zapret_dir(), exclude_ips=server_ips
                        )
                    else:
                        self.zapret.stop()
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
                    self._emit_status("busy", "Отключение CS2 VPN...")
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

    def connect_telegram(self) -> None:
        open_telegram_proxy(SOCKS_PORT)
