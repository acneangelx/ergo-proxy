"""Icon rendering utilities shared by tray icon and .ico build script."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

STATE_COLORS = {
    "on": ("#00D4AA", "#0B1622", "#E6FFFA"),
    "off": ("#5A6577", "#11161D", "#9BA3AF"),
    "busy": ("#F59E0B", "#1A140A", "#FEF3C7"),
}


def render_icon_image(state: str = "on", size: int = 256) -> Image.Image:
    """Render an anti-aliased ErgoProxy badge icon for 'on', 'off', or 'busy' state."""
    accent, bg, fg = STATE_COLORS.get(state, STATE_COLORS["off"])
    scale = 2
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = int(s * 0.06)
    draw.ellipse(
        (pad, pad, s - pad, s - pad),
        fill=bg,
        outline=accent,
        width=max(4, int(s * 0.085)),
    )

    inner_pad = int(s * 0.20)
    draw.arc(
        (inner_pad, inner_pad, s - inner_pad, s - inner_pad),
        start=210,
        end=35,
        fill=accent,
        width=max(2, int(s * 0.032)),
    )

    bar_left = int(s * 0.34)
    bar_right = int(s * 0.68)
    mid_right = int(s * 0.61)
    spine_w = max(3, int(s * 0.095))
    bar_h = max(3, int(s * 0.085))
    top_y = int(s * 0.32)
    bot_y = int(s * 0.68)
    mid_y = s // 2

    draw.rounded_rectangle(
        (bar_left, top_y, bar_left + spine_w, bot_y),
        radius=spine_w // 2,
        fill=fg,
    )
    draw.rounded_rectangle(
        (bar_left, top_y, bar_right, top_y + bar_h),
        radius=bar_h // 2,
        fill=fg,
    )
    draw.rounded_rectangle(
        (bar_left + spine_w // 2, mid_y - bar_h // 2, mid_right, mid_y + bar_h // 2),
        radius=bar_h // 2,
        fill=accent,
    )
    draw.rounded_rectangle(
        (bar_left, bot_y - bar_h, bar_right, bot_y),
        radius=bar_h // 2,
        fill=fg,
    )

    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_ico(output_path: Path) -> Path:
    """Create a multi-resolution Windows .ico file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base = render_icon_image("on", size=256)
    base.save(output_path, format="ICO", sizes=sizes)
    return output_path
