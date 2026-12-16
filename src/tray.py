"""System tray icon controller using pystray."""

from __future__ import annotations

from typing import Callable

import pystray

from .constants import APP_NAME
from .icon_render import render_icon_image


class TrayController:
    """Manages Windows system tray icon and context menu."""

    def __init__(
        self,
        on_open: Callable[[], None],
        on_toggle: Callable[[], None],
        on_exit: Callable[[], None],
        is_enabled_fn: Callable[[], bool],
        on_open_settings: Callable[[], None] | None = None,
        on_check_updates: Callable[[], None] | None = None,
        update_label_fn: Callable[[], str] | None = None,
        on_toggle_game_vpn: Callable[[], None] | None = None,
        is_game_vpn_enabled_fn: Callable[[], bool] | None = None,
        show_game_vpn_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._on_open = on_open
        self._on_toggle = on_toggle
        self._on_exit = on_exit
        self._is_enabled = is_enabled_fn
        self._on_open_settings = on_open_settings
        self._on_check_updates = on_check_updates
        self._update_label_fn = update_label_fn
        self._on_toggle_game_vpn = on_toggle_game_vpn
        self._is_game_vpn_enabled = is_game_vpn_enabled_fn
        self._show_game_vpn = show_game_vpn_fn

        self._icons = {
            "off": render_icon_image("off", size=64),
            "on": render_icon_image("on", size=64),
            "busy": render_icon_image("busy", size=64),
            "tun": render_icon_image("tun", size=64),
        }

        items: list[pystray.MenuItem] = [
            pystray.MenuItem("Открыть ErgoProxy", lambda icon, item: self._on_open(), default=True),
            pystray.MenuItem(
                lambda item: "Выключить" if self._is_enabled() else "Включить",
                lambda icon, item: self._on_toggle(),
            ),
        ]
        if self._on_open_settings is not None:
            items.append(
                pystray.MenuItem(
                    "Настройки",
                    lambda icon, item: self._on_open_settings(),
                )
            )
        if self._on_toggle_game_vpn is not None and self._is_game_vpn_enabled is not None:
            items.append(
                pystray.MenuItem(
                    lambda item: (
                        "Выключить CS2 VPN"
                        if self._is_game_vpn_enabled()
                        else "Включить CS2 / FACEIT VPN"
                    ),
                    lambda icon, item: self._on_toggle_game_vpn(),
                    visible=lambda item: bool(
                        (self._show_game_vpn() if self._show_game_vpn else True)
                        or self._is_game_vpn_enabled()
                    ),
                )
            )
        items.extend(
            [
                pystray.MenuItem(
                    lambda item: (
                        self._update_label_fn()
                        if self._update_label_fn
                        else "Проверить обновления"
                    ),
                    lambda icon, item: self._on_check_updates() if self._on_check_updates else None,
                ),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Выход", lambda icon, item: self._on_exit()),
            ]
        )

        menu = pystray.Menu(*items)

        self._icon = pystray.Icon(
            APP_NAME,
            self._icons["off"],
            f"{APP_NAME} — Выключено",
            menu,
        )

    def start(self) -> None:
        self._icon.run_detached()

    def update_state(self, state: str, status_text: str) -> None:
        try:
            self._icon.icon = self._icons.get(state, self._icons["off"])
            self._icon.title = f"{APP_NAME} — {status_text}"[:120]
            self._icon.update_menu()
        except Exception:
            pass

    def stop(self) -> None:
        try:
            self._icon.stop()
        except Exception:
            pass
