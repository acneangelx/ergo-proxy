"""Application entrypoint for ErgoProxy."""

from __future__ import annotations

import sys
from tkinter import messagebox

from .constants import APP_NAME, PAC_PORT
from .controller import setup_logging
from .ui import ErgoProxyApp
from .win_system import (
    acquire_single_instance_mutex,
    release_mutex,
    signal_existing_instance,
)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    start_minimized = "--minimized" in args

    setup_logging()

    if getattr(sys, "frozen", False):
        from pathlib import Path

        from .updater import cleanup_after_update

        cleanup_after_update([Path(sys.executable).resolve().parent])

    mutex = acquire_single_instance_mutex()
    if mutex is None:
        signal_existing_instance(PAC_PORT)
        return 0

    released = False

    def _release_once() -> None:
        nonlocal released
        if not released:
            released = True
            release_mutex(mutex)

    app: ErgoProxyApp | None = None
    try:
        app = ErgoProxyApp(start_minimized=start_minimized, on_release_mutex=_release_once)
        app.mainloop()
        return 0
    except Exception as exc:
        try:
            messagebox.showerror(APP_NAME, f"Критическая ошибка запуска:\n{exc}")
        except Exception:
            pass
        return 1
    finally:
        if app is not None:
            try:
                app.controller.shutdown()
            except Exception:
                pass
        _release_once()


if __name__ == "__main__":
    raise SystemExit(main())
