"""Application entrypoint for ErgoProxy."""

from __future__ import annotations

import atexit
import sys

from .constants import APP_NAME, PAC_PORT
from .controller import setup_logging
from .theme import set_app_user_model_id
from .ui import ErgoProxyApp
from .win_system import (
    acquire_single_instance_mutex,
    release_mutex,
    show_error_dialog,
    signal_existing_instance,
)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    start_minimized = "--minimized" in args

    set_app_user_model_id("ErgoProxy.App")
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
        atexit.register(app.controller.shutdown)
        app.run()
        return 0
    except Exception as exc:
        show_error_dialog(APP_NAME, f"Критическая ошибка запуска:\n{exc}")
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
