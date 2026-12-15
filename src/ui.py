"""CustomTkinter minimalist dark UI for ErgoProxy."""

from __future__ import annotations

import logging
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox
from typing import Callable

import customtkinter as ctk

from .constants import APP_NAME, APP_VERSION, HTTP_PORT, SOCKS_PORT
from .controller import ErgoController
from .runtime_manager import get_resource_path
from .strategy_tester import StrategyResult, rank_strategy_results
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
from .win_system import discover_install_locations

logger = logging.getLogger("ErgoProxy")

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

BG_ROOT = "#0D1117"
BG_CARD = "#161B22"
BORDER_CARD = "#262C36"
ACCENT = "#00D4AA"
ACCENT_HOVER = "#00B592"
ACCENT_DARK = "#062A24"
DANGER = "#E5534B"
DANGER_HOVER = "#C93C37"
WARN = "#F59E0B"
BTN_MUTED = "#21262D"
BTN_MUTED_HOVER = "#2D333B"
TEXT_MAIN = "#F0F6FC"
TEXT_SUB = "#8B949E"


def _bind_layout_independent_shortcuts(widget: tk.Widget) -> None:
    """Allow Ctrl+A/C/V/X in Tkinter inputs regardless of RU/EN keyboard layout."""

    def _on_ctrl_key(event: tk.Event) -> str | None:
        # Handle Russian/non-Latin layouts via Windows virtual keycode.
        kc = getattr(event, "keycode", 0)
        if kc == 86:  # V
            widget.event_generate("<<Paste>>")
            return "break"
        if kc == 67:  # C
            widget.event_generate("<<Copy>>")
            return "break"
        if kc == 88:  # X
            widget.event_generate("<<Cut>>")
            return "break"
        if kc == 65:  # A
            if isinstance(widget, tk.Entry):
                widget.select_range(0, tk.END)
                widget.icursor(tk.END)
            elif isinstance(widget, tk.Text):
                widget.tag_add("sel", "1.0", "end-1c")
            return "break"
        return None

    menu = tk.Menu(widget, tearoff=0, bg=BG_CARD, fg=TEXT_MAIN, activebackground=BTN_MUTED_HOVER)
    menu.add_command(label="Вставить", command=lambda: widget.event_generate("<<Paste>>"))
    menu.add_command(label="Копировать", command=lambda: widget.event_generate("<<Copy>>"))
    menu.add_command(label="Вырезать", command=lambda: widget.event_generate("<<Cut>>"))

    def _show_menu(event: tk.Event) -> str:
        menu.tk_popup(event.x_root, event.y_root)
        return "break"

    widget.bind("<Control-KeyPress>", _on_ctrl_key, add="+")
    widget.bind("<Button-3>", _show_menu, add="+")


def _prepare_modal_dialog(
    dialog: ctk.CTkToplevel,
    master: ctk.CTk,
    title: str,
    geometry: str,
) -> None:
    """Apply consistent dark theme, icon, modality, and centered geometry to a modal dialog."""
    dialog.title(title)
    dialog.geometry(geometry)
    dialog.resizable(False, False)
    dialog.configure(fg_color=BG_ROOT)
    dialog.transient(master)
    dialog.grab_set()

    ico = get_resource_path("assets/ergoproxy.ico")
    if ico.is_file():
        try:
            dialog.after(150, lambda: dialog.iconbitmap(str(ico)))
        except Exception:
            pass

    def _center() -> None:
        if not dialog.winfo_exists():
            return
        dialog.update_idletasks()
        mx = master.winfo_x()
        my = master.winfo_y()
        mw = master.winfo_width()
        mh = master.winfo_height()
        w = dialog.winfo_width()
        h = dialog.winfo_height()
        dialog.geometry(f"+{mx + (mw - w) // 2}+{my + (mh - h) // 2}")

    dialog.after(50, _center)


class CustomDomainsDialog(ctk.CTkToplevel):
    """Compact modal window for managing user custom proxy domains."""

    def __init__(self, master: ctk.CTk, controller: ErgoController) -> None:
        super().__init__(master)
        self.controller = controller
        _prepare_modal_dialog(self, master, "Дополнительные домены", "410x380")

        info = ctk.CTkLabel(
            self,
            text=(
                "AI (Claude, Gemini, Antigravity, ChatGPT), Instagram,\n"
                "Spotify, SoundCloud, TikTok, X и Telegram уже встроены.\n"
                "Сюда допишите редкие домены (по одному на строке):"
            ),
            text_color=TEXT_SUB,
            font=ctk.CTkFont(size=12),
            justify="left",
        )
        info.pack(anchor="w", padx=18, pady=(16, 8))

        self.textbox = ctk.CTkTextbox(
            self,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            text_color=TEXT_MAIN,
            font=ctk.CTkFont(family="Consolas", size=12),
            corner_radius=8,
        )
        self.textbox.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        if controller.cfg.custom_domains:
            self.textbox.insert("1.0", "\n".join(controller.cfg.custom_domains) + "\n")
        _bind_layout_independent_shortcuts(self.textbox._textbox)

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(0, 16))

        ctk.CTkButton(
            btn_row,
            text="Отмена",
            width=100,
            height=34,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            command=self.destroy,
        ).pack(side="left")

        ctk.CTkButton(
            btn_row,
            text="Сохранить",
            width=140,
            height=34,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color="#071318",
            font=ctk.CTkFont(weight="bold"),
            command=self._save,
        ).pack(side="right")

    def _save(self) -> None:
        raw_text = self.textbox.get("1.0", "end")
        lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
        self.controller.set_custom_domains(lines)
        self.destroy()


class UpdateDialog(ctk.CTkToplevel):
    """Non-intrusive GitHub release update prompt with progress bar and SHA-256 verification."""

    def __init__(
        self,
        master: ctk.CTk,
        release: ReleaseInfo,
        use_proxy_fallback: Callable[[], bool],
        on_ready: Callable[[Path], None],
    ) -> None:
        super().__init__(master)
        self._release = release
        self._use_proxy_fallback = use_proxy_fallback
        self._on_ready = on_ready
        self._downloading = False
        self._finishing = False
        self._cancel_event = threading.Event()

        _prepare_modal_dialog(self, master, "Обновление ErgoProxy", "430x350")
        self.protocol("WM_DELETE_WINDOW", self._on_later)

        ctk.CTkLabel(
            self,
            text=f"Доступна новая версия v{release.version}",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=ACCENT,
        ).pack(anchor="w", padx=18, pady=(16, 2))

        size_str = (
            f" · {release.size_bytes / (1024 * 1024):.1f} МБ" if release.size_bytes else ""
        )
        ctk.CTkLabel(
            self,
            text=f"Текущая: v{APP_VERSION}  →  Новая: v{release.version}{size_str}",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SUB,
        ).pack(anchor="w", padx=18, pady=(0, 10))

        notes_box = ctk.CTkTextbox(
            self,
            height=135,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            text_color=TEXT_MAIN,
            font=ctk.CTkFont(size=12),
            corner_radius=8,
        )
        notes_box.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notes_box.insert("1.0", release.notes or "Исправления маршрутизации и улучшения стабильности.")
        notes_box.configure(state="disabled")

        self.progress = ctk.CTkProgressBar(
            self,
            height=8,
            progress_color=ACCENT,
            fg_color=BG_CARD,
        )
        self.progress.set(0)
        self.progress.pack(fill="x", padx=18, pady=(0, 6))

        self.status_lbl = ctk.CTkLabel(
            self,
            text="Все настройки, подписки и домены сохранятся.",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SUB,
            wraplength=390,
            justify="left",
        )
        self.status_lbl.pack(anchor="w", padx=18, pady=(0, 12))

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=18, pady=(0, 16))

        self.later_btn = ctk.CTkButton(
            btn_row,
            text="Обновить позже",
            width=140,
            height=36,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            command=self._on_later,
        )
        self.later_btn.pack(side="left")

        self.update_btn = ctk.CTkButton(
            btn_row,
            text="Обновить",
            width=160,
            height=36,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color="#071318",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_update_click,
        )
        self.update_btn.pack(side="right")

    def _on_later(self) -> None:
        if self._finishing:
            return
        if self._downloading:
            self._cancel_event.set()
        self.destroy()

    def _on_update_click(self) -> None:
        if self._downloading or self._finishing:
            return
        self._downloading = True
        self._cancel_event.clear()
        self.update_btn.configure(state="disabled", text="Загрузка...")
        self.later_btn.configure(text="Отмена")
        self.status_lbl.configure(text="Подключение к GitHub Releases...", text_color=TEXT_SUB)

        last_ui_ts = 0.0

        def _on_progress(downloaded: int, total: int) -> None:
            nonlocal last_ui_ts
            now = time.monotonic()
            if now - last_ui_ts < 0.08 and (total <= 0 or downloaded < total):
                return
            last_ui_ts = now
            try:
                self.after(0, lambda d=downloaded, t=total: self._set_progress(d, t))
            except Exception:
                pass

        def _worker() -> None:
            try:
                new_exe = download_update(
                    self._release,
                    on_progress=_on_progress,
                    cancel_event=self._cancel_event,
                    use_proxy_fallback=self._use_proxy_fallback(),
                )
                self.after(0, lambda p=new_exe: self._finish_download(p))
            except Exception as exc:
                self.after(0, lambda e=str(exc): self._on_download_error(e))

        threading.Thread(target=_worker, daemon=True).start()

    def _set_progress(self, downloaded: int, total: int) -> None:
        if not self.winfo_exists():
            return
        mb_done = downloaded / (1024 * 1024)
        if total > 0:
            self.progress.set(min(1.0, downloaded / total))
            mb_tot = total / (1024 * 1024)
            self.status_lbl.configure(
                text=f"Скачивание: {mb_done:.1f} / {mb_tot:.1f} МБ...",
                text_color=TEXT_SUB,
            )
        else:
            self.status_lbl.configure(
                text=f"Скачивание: {mb_done:.1f} МБ...",
                text_color=TEXT_SUB,
            )

    def _finish_download(self, new_exe: Path) -> None:
        if not self.winfo_exists():
            return
        self._downloading = False
        self._finishing = True
        self.progress.set(1.0)
        self.later_btn.configure(state="disabled")
        self.status_lbl.configure(
            text="Проверка SHA-256 пройдена. Перезапуск...",
            text_color=ACCENT,
        )
        self.after(200, lambda p=new_exe: self._on_ready(p))

    def _on_download_error(self, err: str) -> None:
        if not self.winfo_exists():
            return
        self._downloading = False
        if self._cancel_event.is_set():
            return
        self.progress.set(0)
        self.update_btn.configure(state="normal", text="Обновить")
        self.later_btn.configure(text="Обновить позже")
        self.status_lbl.configure(text=f"Ошибка: {err}", text_color=DANGER)


class StrategyTesterDialog(ctk.CTkToplevel):
    """Interactive Zapret strategy benchmark and selector modal."""

    def __init__(
        self,
        master: ctk.CTk,
        controller: ErgoController,
        on_applied: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(master)
        self.controller = controller
        self._on_applied = on_applied
        self._running = False
        self._cancel_event = threading.Event()
        self._results: list[StrategyResult] = []
        self._selected_strategy: str | None = None
        self._row_buttons: dict[str, ctk.CTkButton] = {}

        _prepare_modal_dialog(self, master, "Автоподбор стратегии Zapret", "480x510")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        ctk.CTkLabel(
            self,
            text="Проверка стратегий напрямую (в обход прокси)",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=TEXT_MAIN,
        ).pack(anchor="w", padx=16, pady=(14, 2))

        ctk.CTkLabel(
            self,
            text="Пингует YouTube, Discord и Cloudflare через каждый ALT и находит лучший для вашего провайдера.",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SUB,
            wraplength=445,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 10))

        self.mode_seg = ctk.CTkSegmentedButton(
            self,
            values=["Быстрый (8)", "Полный (все)"],
            height=30,
            fg_color=BG_CARD,
            selected_color=ACCENT,
            selected_hover_color=ACCENT_HOVER,
            text_color=TEXT_MAIN,
            text_color_disabled=TEXT_SUB,
        )
        self.mode_seg.set("Быстрый (8)")
        self.mode_seg.pack(fill="x", padx=16, pady=(0, 8))

        self.progress = ctk.CTkProgressBar(
            self,
            height=8,
            progress_color=ACCENT,
            fg_color=BG_CARD,
        )
        self.progress.pack(fill="x", padx=16, pady=(0, 4))
        self.progress.set(0)

        self.status_lbl = ctk.CTkLabel(
            self,
            text="Нажмите «Запустить», чтобы начать проверку.",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SUB,
            anchor="w",
        )
        self.status_lbl.pack(fill="x", padx=16, pady=(0, 8))

        self.results_frame = ctk.CTkScrollableFrame(
            self,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            corner_radius=8,
        )
        self.results_frame.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=16, pady=(0, 16))

        self.start_btn = ctk.CTkButton(
            btn_row,
            text="▶  Запустить",
            width=150,
            height=36,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            border_color=BORDER_CARD,
            border_width=1,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_start_or_stop,
        )
        self.start_btn.pack(side="left")

        self.apply_btn = ctk.CTkButton(
            btn_row,
            text="Применить выбранную",
            width=190,
            height=36,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color="#071318",
            font=ctk.CTkFont(size=12, weight="bold"),
            state="disabled",
            command=self._on_apply,
        )
        self.apply_btn.pack(side="right")

    def _on_close(self) -> None:
        if self._running:
            self._cancel_event.set()
        self.destroy()

    def _on_start_or_stop(self) -> None:
        if self._running:
            self._cancel_event.set()
            self.start_btn.configure(state="disabled", text="Остановка...")
            self.status_lbl.configure(text="Остановка проверки...", text_color=WARN)
            return

        self._running = True
        self._cancel_event.clear()
        self._results = []
        self._selected_strategy = None
        self._render_results()
        self.progress.set(0)
        self.apply_btn.configure(state="disabled")
        self.mode_seg.configure(state="disabled")
        self.start_btn.configure(text="⏹  Стоп", fg_color=DANGER, hover_color=DANGER_HOVER)

        mode = "fast" if self.mode_seg.get().startswith("Быстрый") else "full"

        def _on_progress(idx: int, total: int, strat: str, res: StrategyResult | None) -> None:
            def _ui() -> None:
                if not self.winfo_exists():
                    return
                if res is None:
                    self.status_lbl.configure(
                        text=f"[{idx}/{total}] Проверка {strat}...",
                        text_color=WARN,
                    )
                    self.progress.set(max(0.02, (idx - 1) / max(1, total)))
                else:
                    self._results.append(res)
                    self._results = rank_strategy_results(self._results)
                    if self._results and not self._results[0].start_error:
                        self._selected_strategy = self._results[0].strategy
                    self._render_results()
                    self.progress.set(idx / max(1, total))

            try:
                self.after(0, _ui)
            except Exception:
                pass

        def _worker() -> None:
            err: str | None = None
            try:
                ranked = self.controller.run_strategy_benchmark(
                    mode=mode,
                    cancel_event=self._cancel_event,
                    on_progress=_on_progress,
                )
            except Exception as exc:
                ranked = []
                err = str(exc)

            def _done() -> None:
                if not self.winfo_exists():
                    return
                self._running = False
                self.mode_seg.configure(state="normal")
                self.start_btn.configure(
                    state="normal",
                    text="▶  Запустить",
                    fg_color=BTN_MUTED,
                    hover_color=BTN_MUTED_HOVER,
                )
                if err:
                    self.status_lbl.configure(text=f"Ошибка: {err}", text_color=DANGER)
                    messagebox.showerror(APP_NAME, err)
                    return

                if ranked:
                    self._results = ranked
                    if not ranked[0].start_error:
                        self._selected_strategy = ranked[0].strategy
                    self._render_results()

                if self._selected_strategy:
                    self.apply_btn.configure(state="normal")

                if self._cancel_event.is_set():
                    self.status_lbl.configure(text="Проверка остановлена.", text_color=TEXT_SUB)
                elif self._results:
                    best = self._results[0]
                    self.status_lbl.configure(
                        text=f"Лучшая: {best.strategy} (YT {best.yt_passed}/{best.yt_total}, DC {best.dc_passed}/{best.dc_total})",
                        text_color=ACCENT,
                    )
                else:
                    self.status_lbl.configure(text="Стратегии не найдены.", text_color=TEXT_SUB)

            try:
                self.after(0, _done)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _select_strategy(self, strategy: str) -> None:
        self._selected_strategy = strategy
        self._update_row_styles()
        if not self._running:
            self.apply_btn.configure(state="normal")

    def _update_row_styles(self) -> None:
        for strat, btn in self._row_buttons.items():
            if strat == self._selected_strategy:
                btn.configure(fg_color=ACCENT_DARK, border_color=ACCENT, border_width=1)
            else:
                btn.configure(fg_color=BG_ROOT, border_color=BORDER_CARD, border_width=1)

    def _render_results(self) -> None:
        for child in self.results_frame.winfo_children():
            child.destroy()
        self._row_buttons.clear()

        for idx, res in enumerate(self._results):
            if res.start_error:
                badge = "✕"
                txt_color = DANGER
                summary = f"{badge}  {res.strategy}  ·  ошибка запуска"
            else:
                if idx == 0 and res.yt_passed == res.yt_total and res.dc_passed == res.dc_total:
                    badge = "★"
                    txt_color = ACCENT
                elif res.yt_passed > 0 and res.dc_passed > 0:
                    badge = "✓"
                    txt_color = TEXT_MAIN
                elif res.passed > 0:
                    badge = "△"
                    txt_color = WARN
                else:
                    badge = "✕"
                    txt_color = TEXT_SUB
                lat = f"{int(round(res.avg_latency_ms))} ms" if res.avg_latency_ms < 9000 else "—"
                summary = (
                    f"{badge}  {res.strategy}   |   "
                    f"YT {res.yt_passed}/{res.yt_total} · "
                    f"DC {res.dc_passed}/{res.dc_total} · "
                    f"CF {res.other_passed}/{res.other_total}   ({lat})"
                )

            btn = ctk.CTkButton(
                self.results_frame,
                text=summary,
                height=32,
                corner_radius=6,
                anchor="w",
                fg_color=BG_ROOT,
                hover_color=BTN_MUTED_HOVER,
                border_color=BORDER_CARD,
                border_width=1,
                text_color=txt_color,
                font=ctk.CTkFont(size=11),
                command=lambda s=res.strategy: self._select_strategy(s),
            )
            btn.pack(fill="x", padx=4, pady=3)
            self._row_buttons[res.strategy] = btn

        self._update_row_styles()

    def _on_apply(self) -> None:
        if not self._selected_strategy or self._running:
            return
        chosen = self._selected_strategy
        self.apply_btn.configure(state="disabled", text="Применение...")

        def _worker() -> None:
            try:
                self.controller.set_strategy(chosen)
                if self._on_applied is not None:
                    self.after(0, lambda s=chosen: self._on_applied(s))
                self.after(0, self.destroy)
            except Exception as exc:
                self.after(
                    0,
                    lambda e=str(exc): (
                        self.apply_btn.configure(state="normal", text="Применить выбранную"),
                        messagebox.showerror(APP_NAME, e),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()


class ErgoProxyApp(ctk.CTk):
    """Main ErgoProxy desktop window + tray lifecycle."""

    def __init__(
        self,
        start_minimized: bool = False,
        on_release_mutex: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self._start_minimized = start_minimized
        self._on_release_mutex = on_release_mutex
        self._busy = False
        self._checking_updates = False
        self._pending_update: ReleaseInfo | None = None
        self._domains_dialog: CustomDomainsDialog | None = None
        self._update_dialog: UpdateDialog | None = None
        self._tester_dialog: StrategyTesterDialog | None = None

        self.title(APP_NAME)
        self.geometry("440x600")
        self.resizable(False, False)
        self.configure(fg_color=BG_ROOT)

        ico = get_resource_path("assets/ergoproxy.ico")
        if ico.is_file():
            try:
                self.iconbitmap(str(ico))
            except Exception:
                pass

        self.controller = ErgoController(on_show_window=lambda: self.after(0, self.show_window))
        self.controller.set_status_listener(self._on_status_changed_threadsafe)

        self.tray = TrayController(
            on_open=lambda: self.after(0, self.show_window),
            on_toggle=lambda: self.after(0, self._on_toggle_click),
            on_exit=lambda: self.after(0, self.quit_app),
            is_enabled_fn=lambda: self.controller.is_enabled,
            on_check_updates=lambda: self.after(0, self._on_manual_check_updates),
            update_label_fn=lambda: (
                f"Обновить до v{self._pending_update.version}"
                if self._pending_update
                else "Проверить обновления"
            ),
            on_toggle_game_vpn=lambda: self.after(0, self._on_game_vpn_toggle),
            is_game_vpn_enabled_fn=lambda: self.controller.is_game_vpn_enabled,
        )

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.hide_to_tray)

        self.tray.start()
        self._bootstrap()

    def _build_ui(self) -> None:
        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=20, pady=18)

        # Header
        header = ctk.CTkFrame(container, fg_color="transparent")
        header.pack(fill="x", pady=(0, 14))

        title_lbl = ctk.CTkLabel(
            header,
            text=APP_NAME,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT_MAIN,
        )
        title_lbl.pack(side="left")

        ctk.CTkLabel(
            header,
            text=f"v{APP_VERSION}",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SUB,
        ).pack(side="left", padx=(8, 0), pady=(5, 0))

        self.status_badge = ctk.CTkFrame(
            header,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            corner_radius=14,
        )
        self.status_badge.pack(side="right")

        self.status_dot = ctk.CTkLabel(
            self.status_badge,
            text="●",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SUB,
        )
        self.status_dot.pack(side="left", padx=(10, 4), pady=4)

        self.status_lbl = ctk.CTkLabel(
            self.status_badge,
            text="Загрузка...",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=TEXT_SUB,
        )
        self.status_lbl.pack(side="left", padx=(0, 10), pady=4)

        self.update_banner = ctk.CTkButton(
            container,
            text="",
            height=30,
            corner_radius=8,
            fg_color=ACCENT_DARK,
            hover_color="#0A3B33",
            border_color=ACCENT,
            border_width=1,
            text_color=ACCENT,
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._open_update_dialog,
        )

        # Primary Power Toggle Button
        self.toggle_btn = ctk.CTkButton(
            container,
            text="⏻  ВКЛЮЧИТЬ",
            height=52,
            corner_radius=12,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            text_color="#071318",
            font=ctk.CTkFont(size=16, weight="bold"),
            command=self._on_toggle_click,
        )
        self.toggle_btn.pack(fill="x", pady=(0, 14))

        # Subscription Card
        sub_card = ctk.CTkFrame(
            container,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            corner_radius=12,
        )
        sub_card.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            sub_card,
            text="Подписка (URL 3x-ui или vless://)",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_MAIN,
        ).pack(anchor="w", padx=14, pady=(12, 6))

        sub_row = ctk.CTkFrame(sub_card, fg_color="transparent")
        sub_row.pack(fill="x", padx=14, pady=(0, 6))

        self.sub_var = tk.StringVar(value=self.controller.cfg.subscription_url)
        self.sub_entry = ctk.CTkEntry(
            sub_row,
            textvariable=self.sub_var,
            placeholder_text="https://ip:2096/sub/... или vless://...",
            height=36,
            fg_color=BG_ROOT,
            border_color=BORDER_CARD,
            text_color=TEXT_MAIN,
        )
        self.sub_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _bind_layout_independent_shortcuts(self.sub_entry._entry)
        self.sub_entry.bind("<Return>", lambda e: self._on_refresh_subscription())

        self.refresh_btn = ctk.CTkButton(
            sub_row,
            text="🔄",
            width=40,
            height=36,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            font=ctk.CTkFont(size=15),
            command=self._on_refresh_subscription,
        )
        self.refresh_btn.pack(side="right")

        self.sub_info_lbl = ctk.CTkLabel(
            sub_card,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_SUB,
        )
        self.sub_info_lbl.pack(anchor="w", padx=14, pady=(0, 10))
        self._refresh_sub_caption()

        # CS2 / FACEIT Game VPN Card
        game_card = ctk.CTkFrame(
            container,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            corner_radius=10,
        )
        game_card.pack(fill="x", pady=(0, 10))

        game_row = ctk.CTkFrame(game_card, fg_color="transparent")
        game_row.pack(fill="x", padx=10, pady=(8, 4))

        self.game_vpn_btn = ctk.CTkButton(
            game_row,
            text="🎮 CS2: ВЫКЛ",
            width=108,
            height=28,
            corner_radius=7,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            border_color=BORDER_CARD,
            border_width=1,
            text_color=TEXT_MAIN,
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._on_game_vpn_toggle,
        )
        self.game_vpn_btn.pack(side="left", padx=(0, 6))

        self.game_target_var = tk.StringVar(value=self.controller.cfg.game_vpn_targets)
        self.game_target_entry = ctk.CTkEntry(
            game_row,
            textvariable=self.game_target_var,
            placeholder_text="connect IP:port (пусто = TUN)",
            height=28,
            fg_color=BG_ROOT,
            border_color=BORDER_CARD,
            text_color=TEXT_MAIN,
            font=ctk.CTkFont(size=11),
        )
        self.game_target_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        _bind_layout_independent_shortcuts(self.game_target_entry._entry)

        self.paste_game_btn = ctk.CTkButton(
            game_row,
            text="📋",
            width=30,
            height=28,
            corner_radius=7,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            font=ctk.CTkFont(size=12),
            command=self._on_paste_game_target,
        )
        self.paste_game_btn.pack(side="right")

        self.game_info_lbl = ctk.CTkLabel(
            game_card,
            text="",
            font=ctk.CTkFont(size=10),
            text_color=TEXT_SUB,
        )
        self.game_info_lbl.pack(anchor="w", padx=12, pady=(0, 6))
        self._refresh_game_vpn_ui()

        # Strategy & Options Card
        opt_card = ctk.CTkFrame(
            container,
            fg_color=BG_CARD,
            border_color=BORDER_CARD,
            border_width=1,
            corner_radius=12,
        )
        opt_card.pack(fill="x", pady=(0, 12))

        strat_row = ctk.CTkFrame(opt_card, fg_color="transparent")
        strat_row.pack(fill="x", padx=14, pady=(12, 8))

        ctk.CTkLabel(
            strat_row,
            text="Стратегия Zapret:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_MAIN,
        ).pack(side="left")

        self.auto_strat_btn = ctk.CTkButton(
            strat_row,
            text="⚡ Подбор",
            width=76,
            height=32,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            border_color=BORDER_CARD,
            border_width=1,
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._on_open_strategy_tester,
        )
        self.auto_strat_btn.pack(side="right", padx=(6, 0))

        self.strategy_var = tk.StringVar(value=self.controller.cfg.zapret_strategy)
        self.strategy_menu = ctk.CTkOptionMenu(
            strat_row,
            variable=self.strategy_var,
            values=[self.controller.cfg.zapret_strategy],
            width=150,
            height=32,
            fg_color=BG_ROOT,
            button_color=BTN_MUTED,
            button_hover_color=BTN_MUTED_HOVER,
            dropdown_fg_color=BG_CARD,
            command=self._on_strategy_selected,
        )
        self.strategy_menu.pack(side="right")

        self.auto_select_var = tk.BooleanVar(value=self.controller.cfg.auto_select_strategy)
        self.auto_select_chk = ctk.CTkCheckBox(
            opt_card,
            text="Автоподбор стратегии при сбое",
            variable=self.auto_select_var,
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MAIN,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            checkmark_color="#071318",
            command=self._on_auto_select_toggle,
        )
        self.auto_select_chk.pack(anchor="w", padx=14, pady=(2, 8))

        self.autostart_var = tk.BooleanVar(value=self.controller.cfg.autostart)
        self.autostart_chk = ctk.CTkCheckBox(
            opt_card,
            text="Автозапуск с Windows",
            variable=self.autostart_var,
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MAIN,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            checkmark_color="#071318",
            command=self._on_autostart_toggle,
        )
        self.autostart_chk.pack(anchor="w", padx=14, pady=(0, 8))

        self.ag_var = tk.BooleanVar(value=self.controller.cfg.proxy_antigravity)
        self.ag_chk = ctk.CTkCheckBox(
            opt_card,
            text="Проксировать Antigravity",
            variable=self.ag_var,
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MAIN,
            fg_color=ACCENT,
            hover_color=ACCENT_HOVER,
            checkmark_color="#071318",
            command=self._on_ag_toggle,
        )
        self.ag_chk.pack(anchor="w", padx=14, pady=(0, 12))

        # Bottom action buttons
        actions = ctk.CTkFrame(container, fg_color="transparent")
        actions.pack(fill="x", pady=(0, 10))

        ctk.CTkButton(
            actions,
            text="Подключить Telegram",
            height=38,
            corner_radius=10,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            border_color=BORDER_CARD,
            border_width=1,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_connect_telegram,
        ).pack(side="left", fill="x", expand=True, padx=(0, 6))

        ctk.CTkButton(
            actions,
            text="+ Домены",
            width=125,
            height=38,
            corner_radius=10,
            fg_color=BTN_MUTED,
            hover_color=BTN_MUTED_HOVER,
            border_color=BORDER_CARD,
            border_width=1,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_open_domains,
        ).pack(side="right", padx=(6, 0))

        # Footer
        ctk.CTkLabel(
            container,
            text=f"SOCKS5 :{SOCKS_PORT} · HTTP :{HTTP_PORT} · PAC / CS2 TUN · крестик сворачивает в трей",
            font=ctk.CTkFont(size=10),
            text_color=TEXT_SUB,
        ).pack(side="bottom")

    def _refresh_game_vpn_ui(self) -> None:
        if self.controller.is_game_vpn_enabled:
            self.game_vpn_btn.configure(
                text="🎮 CS2: ВКЛ",
                fg_color=ACCENT,
                hover_color=ACCENT_HOVER,
                border_color=ACCENT,
                text_color="#071318",
            )
            routes = self.controller.game_vpn_routes
            if routes:
                summary = ", ".join(routes[:2])
                if len(routes) > 2:
                    summary += f" (+{len(routes) - 2})"
                self.game_info_lbl.configure(
                    text=f"TUN: {summary} (FACEIT AC напрямую)",
                    text_color=ACCENT,
                )
            else:
                self.game_info_lbl.configure(
                    text="TUN активен · весь игровой трафик (UDP/TCP)",
                    text_color=ACCENT,
                )
        else:
            self.game_vpn_btn.configure(
                text="🎮 CS2: ВЫКЛ",
                fg_color=BTN_MUTED,
                hover_color=BTN_MUTED_HOVER,
                border_color=BORDER_CARD,
                text_color=TEXT_MAIN,
            )
            self.game_info_lbl.configure(
                text="CS2 / FACEIT · пусто = весь TUN, или вставьте connect IP:port",
                text_color=TEXT_SUB,
            )

    def _refresh_sub_caption(self) -> None:
        cnt = len(self.controller.cfg.cached_vless_links)
        if cnt > 0:
            self.sub_info_lbl.configure(
                text=f"Серверов в кэше: {cnt} (автопереключение активно)",
                text_color=ACCENT,
            )
        elif self.sub_var.get().strip():
            self.sub_info_lbl.configure(
                text="Нажмите 🔄 или Включить, чтобы загрузить серверы",
                text_color=TEXT_SUB,
            )
        else:
            self.sub_info_lbl.configure(
                text="Подписка не задана — при включении заработает только Zapret",
                text_color=TEXT_SUB,
            )

    def _on_status_changed_threadsafe(self, state: str, text: str) -> None:
        if getattr(self, "_closing", False):
            return
        try:
            self.after(0, lambda s=state, t=text: self._apply_status_ui(s, t))
        except Exception:
            pass

    def _apply_status_ui(self, state: str, text: str) -> None:
        if getattr(self, "_closing", False):
            return
        self.status_lbl.configure(text=text)
        if state == "on":
            self.status_dot.configure(text_color=ACCENT)
            self.status_lbl.configure(text_color=ACCENT)
            self.status_badge.configure(border_color=ACCENT)
            self.toggle_btn.configure(
                text="⏻  ВЫКЛЮЧИТЬ",
                fg_color=DANGER,
                hover_color=DANGER_HOVER,
                text_color=TEXT_MAIN,
                state="normal",
            )
            if self.controller.cfg.zapret_strategy != self.strategy_var.get():
                self.strategy_var.set(self.controller.cfg.zapret_strategy)
        elif state == "busy":
            self.status_dot.configure(text_color=WARN)
            self.status_lbl.configure(text_color=WARN)
            self.status_badge.configure(border_color=WARN)
            self.toggle_btn.configure(state="disabled")
        else:
            self.status_dot.configure(text_color=TEXT_SUB)
            self.status_lbl.configure(text_color=TEXT_SUB)
            self.status_badge.configure(border_color=BORDER_CARD)
            self.toggle_btn.configure(
                text="⏻  ВКЛЮЧИТЬ",
                fg_color=ACCENT,
                hover_color=ACCENT_HOVER,
                text_color="#071318",
                state="normal",
            )
        self._refresh_game_vpn_ui()
        self.tray.update_state(state, text)

    def _bootstrap(self) -> None:
        if self._start_minimized:
            self.withdraw()

        def _worker() -> None:
            try:
                strategies = self.controller.initialize()
                self.after(0, lambda: self._on_initialized(strategies))
            except Exception as exc:
                self.after(
                    0,
                    lambda: (
                        self._apply_status_ui("busy", "Ошибка инициализации"),
                        messagebox.showerror(APP_NAME, f"Ошибка распаковки компонентов:\n{exc}"),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_initialized(self, strategies: list[str]) -> None:
        if strategies:
            self.strategy_menu.configure(values=strategies)
            if self.controller.cfg.zapret_strategy in strategies:
                self.strategy_var.set(self.controller.cfg.zapret_strategy)
            else:
                self.strategy_var.set(strategies[0])
        self._apply_status_ui("off", "Выключено")
        if self._start_minimized and self.controller.cfg.auto_connect_on_start:
            self._on_toggle_click()
        self.after(3500, lambda: self._check_updates_async(silent=True))

    def _check_updates_async(self, silent: bool = True) -> None:
        if self._checking_updates or getattr(self, "_closing", False):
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
            try:
                self.after(0, lambda r=rel, e=err, s=silent: self._on_update_checked(r, e, s))
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_update_checked(
        self,
        release: ReleaseInfo | None,
        err: str | None,
        silent: bool,
    ) -> None:
        if getattr(self, "_closing", False):
            return
        if err:
            if not silent:
                messagebox.showwarning(APP_NAME, f"Не удалось проверить обновления:\n{err}")
            return
        if release is None:
            if not silent:
                messagebox.showinfo(
                    APP_NAME,
                    f"У вас установлена актуальная версия (v{APP_VERSION}).",
                )
            return

        self._pending_update = release
        self.update_banner.configure(
            text=f"⬆ Доступно обновление v{release.version} — Нажмите, чтобы обновить"
        )
        if not self.update_banner.winfo_manager():
            self.update_banner.pack(fill="x", pady=(0, 10), before=self.toggle_btn)
            self.geometry("440x640")

        cur_state = "busy" if self._busy else ("on" if self.controller.is_enabled else "off")
        self.tray.update_state(cur_state, self.status_lbl.cget("text"))

        if not silent or self.state() != "withdrawn":
            self._open_update_dialog()

    def _open_update_dialog(self) -> None:
        if self._pending_update is None:
            return
        if self._update_dialog is not None and self._update_dialog.winfo_exists():
            self._update_dialog.focus()
            return
        self._update_dialog = UpdateDialog(
            self,
            self._pending_update,
            use_proxy_fallback=lambda: self.controller.is_enabled,
            on_ready=self._apply_downloaded_update,
        )

    def _on_manual_check_updates(self) -> None:
        self.show_window()
        if self._pending_update is not None:
            self._open_update_dialog()
        else:
            self._check_updates_async(silent=False)

    def _apply_downloaded_update(self, new_exe: Path) -> None:
        if self._update_dialog is not None and self._update_dialog.winfo_exists():
            self._update_dialog.destroy()

        if not getattr(sys, "frozen", False):
            messagebox.showinfo(
                APP_NAME,
                f"Обновление скачано в:\n{new_exe}\n\n"
                "Автоматическая подмена работает только в собранном ErgoProxy.exe.",
            )
            return

        current_exe = Path(sys.executable).resolve()
        installs = discover_install_locations()
        targets = collect_update_targets(current_exe, installs)
        logger.info("Applying update %s to: %s", new_exe, [str(t) for t in targets])
        try:
            updated = install_update(new_exe, targets)
        except Exception as exc:
            logger.error("Update install failed: %s", exc)
            messagebox.showerror(APP_NAME, f"Не удалось установить обновление:\n{exc}")
            return

        # Relaunch the installed copy (autostart/shortcut target) first, the current exe otherwise.
        relaunch_exe = updated[0]
        for cand in updated:
            if any(same_path(cand, Path(i)) for i in installs):
                relaunch_exe = cand
                break

        self._closing = True
        try:
            self.controller.shutdown()
        finally:
            self.tray.stop()
            if self._on_release_mutex is not None:
                self._on_release_mutex()

        try:
            relaunch_executable(relaunch_exe)
        except Exception as exc:
            logger.error("Relaunch failed: %s", exc)
            messagebox.showerror(
                APP_NAME,
                f"Обновление установлено, но перезапуск не удался:\n{exc}\n\n"
                f"Запустите вручную: {relaunch_exe}",
            )
        finally:
            try:
                self.destroy()
            except Exception:
                pass

    def _on_toggle_click(self) -> None:
        if self._busy:
            return
        self._busy = True
        sub_text = self.sub_var.get().strip()
        strategy = self.strategy_var.get()

        def _worker() -> None:
            try:
                if self.controller.is_enabled:
                    self.controller.disable()
                else:
                    self.controller.enable(sub_text, strategy)
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror(APP_NAME, str(exc)))
                self.after(0, lambda: self._apply_status_ui("off", "Выключено"))
            finally:
                self._busy = False
                self.after(0, self._refresh_sub_caption)
                self.after(0, lambda: self.toggle_btn.configure(state="normal"))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_paste_game_target(self) -> None:
        try:
            clip = self.clipboard_get().strip()
        except Exception:
            clip = ""
        if not clip:
            return
        self.game_target_var.set(clip)
        self._refresh_game_vpn_ui()

    def _on_game_vpn_toggle(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.toggle_btn.configure(state="disabled")
        self.game_vpn_btn.configure(state="disabled")
        want = not self.controller.is_game_vpn_enabled
        targets_text = self.game_target_var.get().strip()
        sub_text = self.sub_var.get().strip()

        def _worker() -> None:
            try:
                self.controller.set_game_vpn(
                    enabled=want,
                    targets_text=targets_text,
                    subscription_text=sub_text,
                )
            except Exception as exc:
                self.after(0, lambda e=str(exc): messagebox.showerror(APP_NAME, e))
            finally:
                def _done() -> None:
                    self._busy = False
                    self.toggle_btn.configure(state="normal")
                    self.game_vpn_btn.configure(state="normal")
                    self._refresh_sub_caption()
                    self._refresh_game_vpn_ui()

                self.after(0, _done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_auto_select_toggle(self) -> None:
        want = bool(self.auto_select_var.get())
        try:
            self.controller.set_auto_select_strategy(want)
        except Exception as exc:
            self.auto_select_var.set(not want)
            messagebox.showerror(APP_NAME, str(exc))

    def _on_open_strategy_tester(self) -> None:
        if self._tester_dialog is not None and self._tester_dialog.winfo_exists():
            self._tester_dialog.focus()
            return
        self._tester_dialog = StrategyTesterDialog(
            self,
            self.controller,
            on_applied=lambda s: self.strategy_var.set(s),
        )

    def _on_refresh_subscription(self) -> None:
        if self._busy:
            return
        sub_text = self.sub_var.get().strip()
        self.refresh_btn.configure(state="disabled")
        self.sub_info_lbl.configure(text="Загрузка подписки...", text_color=WARN)

        def _worker() -> None:
            try:
                cnt = self.controller.refresh_subscription(sub_text)
                self.after(0, lambda: self._after_sub_refresh(cnt, None))
            except Exception as exc:
                self.after(0, lambda: self._after_sub_refresh(0, str(exc)))

        threading.Thread(target=_worker, daemon=True).start()

    def _after_sub_refresh(self, cnt: int, err: str | None) -> None:
        self.refresh_btn.configure(state="normal")
        if err:
            self.sub_info_lbl.configure(text=f"Ошибка: {err}", text_color=DANGER)
        else:
            self._refresh_sub_caption()
            if cnt == 0:
                messagebox.showinfo(APP_NAME, "Подписка очищена.")

    def _on_strategy_selected(self, choice: str) -> None:
        def _worker() -> None:
            try:
                self.controller.set_strategy(choice)
            except Exception as exc:
                self.after(0, lambda: messagebox.showerror(APP_NAME, str(exc)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_autostart_toggle(self) -> None:
        want = bool(self.autostart_var.get())
        try:
            self.controller.set_autostart(want)
        except Exception as exc:
            self.autostart_var.set(not want)
            messagebox.showerror(APP_NAME, str(exc))

    def _on_ag_toggle(self) -> None:
        want = bool(self.ag_var.get())
        try:
            self.controller.set_proxy_antigravity(want)
            if want:
                messagebox.showinfo(
                    APP_NAME,
                    "Проксирование Antigravity включено.\n"
                    "Если Antigravity уже запущен, перезапустите его один раз после включения ErgoProxy.",
                )
        except Exception as exc:
            self.ag_var.set(not want)
            messagebox.showerror(APP_NAME, str(exc))

    def _on_connect_telegram(self) -> None:
        if not self.controller.is_enabled or not self.controller.cfg.cached_vless_links:
            messagebox.showinfo(
                APP_NAME,
                "Сначала вставьте подписку и нажмите «ВКЛЮЧИТЬ», чтобы локальный SOCKS5 прокси был запущен.",
            )
            return
        try:
            self.controller.connect_telegram()
        except Exception as exc:
            messagebox.showerror(
                APP_NAME,
                f"Не удалось открыть Telegram ({exc}).\n"
                f"Можно настроить вручную в Telegram: SOCKS5 → 127.0.0.1 : {SOCKS_PORT}",
            )

    def _on_open_domains(self) -> None:
        if self._domains_dialog is not None and self._domains_dialog.winfo_exists():
            self._domains_dialog.focus()
            return
        self._domains_dialog = CustomDomainsDialog(self, self.controller)

    def hide_to_tray(self) -> None:
        self.withdraw()

    def show_window(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()

    def quit_app(self) -> None:
        self._closing = True
        try:
            self.controller.shutdown()
        finally:
            self.tray.stop()
            try:
                self.destroy()
            except Exception:
                pass
