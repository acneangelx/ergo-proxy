"""CLI helper to build assets/ergoproxy.ico from src.icon_render."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.icon_render import generate_ico, render_icon_image  # noqa: E402


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "ergoproxy.ico"
    generate_ico(out)
    print(f"Generated {out}")
