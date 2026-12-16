"""Monochrome geometric icon rendering shared by UI, tray icon, and Windows .ico build."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

# Pure grayscale palettes: (bg, border, primary_fg, secondary_fg)
STATE_PALETTES = {
    "on": ("#0B0B0B", "#F4F4F4", "#FFFFFF", "#FFFFFF"),
    "off": ("#0E0E0E", "#424242", "#787878", "#5E5E5E"),
    "busy": ("#141414", "#A8A8A8", "#D4D4D4", "#949494"),
    "tun": ("#F2F2F2", "#CCCCCC", "#0B0B0B", "#0B0B0B"),
}


def render_icon_image(state: str = "on", size: int = 256) -> Image.Image:
    """Render an anti-aliased monochrome squircle icon for 'on', 'off', 'busy', or 'tun'."""
    bg, border, fg, fg_alt = STATE_PALETTES.get(state, STATE_PALETTES["off"])
    scale = 4
    s = max(16, size) * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = max(2, int(round(s * 0.055)))
    outer_r = max(4, int(round(s * 0.24)))
    border_w = max(3, int(round(s * 0.062)))
    if state == "off":
        border_w = max(2, int(round(s * 0.045)))

    draw.rounded_rectangle(
        (pad, pad, s - pad, s - pad),
        radius=outer_r,
        fill=bg,
        outline=border,
        width=border_w,
    )

    # Cohesive architectural "E" portal mark
    bar_r = max(1, int(round(s * 0.025)))
    left_x = int(round(s * 0.275))
    right_x = int(round(s * 0.725))
    mid_right_x = int(round(s * 0.595)) if state != "busy" else int(round(s * 0.510))

    spine_w = max(3, int(round(s * 0.105)))
    bar_h = max(3, int(round(s * 0.095)))

    top_y = int(round(s * 0.275))
    bot_y = int(round(s * 0.725))
    mid_y = s // 2

    # Middle bar starts flush from spine interior so it never bites into the stem
    draw.rounded_rectangle(
        (left_x + spine_w // 2, mid_y - bar_h // 2, mid_right_x, mid_y + bar_h // 2),
        radius=bar_r,
        fill=fg_alt,
    )
    # Top bar
    draw.rounded_rectangle(
        (left_x, top_y, right_x, top_y + bar_h),
        radius=bar_r,
        fill=fg,
    )
    # Bottom bar
    draw.rounded_rectangle(
        (left_x, bot_y - bar_h, right_x, bot_y),
        radius=bar_r,
        fill=fg,
    )
    # Vertical stem drawn cleanly on top for crisp silhouette
    draw.rounded_rectangle(
        (left_x, top_y, left_x + spine_w, bot_y),
        radius=bar_r,
        fill=fg,
    )

    # Minimalist state pip at right end of middle portal track
    if state == "on":
        dot_r = max(2, int(round(s * 0.048)))
        cx = int(round(s * 0.695))
        draw.ellipse((cx - dot_r, mid_y - dot_r, cx + dot_r, mid_y + dot_r), fill=fg)
    elif state == "tun":
        pip = max(2, int(round(s * 0.048)))
        cx = int(round(s * 0.695))
        draw.rounded_rectangle(
            (cx - pip, mid_y - pip, cx + pip, mid_y + pip),
            radius=max(1, pip // 3),
            fill=fg,
        )

    return img.resize((size, size), Image.Resampling.LANCZOS)


def render_header_logo(size: int = 24) -> Image.Image:
    """Render compact monochrome logo image for the main window header."""
    return render_icon_image("on", size=size)


def generate_ico(output_path: Path) -> Path:
    """Create a multi-resolution Windows .ico file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base = render_icon_image("on", size=256)
    base.save(output_path, format="ICO", sizes=sizes)
    return output_path
