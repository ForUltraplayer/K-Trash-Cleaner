#!/usr/bin/env python3
"""
@file scripts/gen_icon.py
@brief Generate multi-size K-Trash Cleaner (ktc) Windows icon and PNG previews.
"""

from __future__ import annotations

import io
import math
import struct
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"

BG_TOP = (0x1E, 0x26, 0x38, 255)
BG_BOTTOM = (0x12, 0x17, 0x22, 255)
BG_SOLID = (0x16, 0x1B, 0x26, 255)
RIM = (0x3D, 0x4E, 0x6B, 255)
CYAN = (0x22, 0xD3, 0xEE, 255)
CYAN_LIGHT = (0x67, 0xE8, 0xF9, 255)
MINT = (0x34, 0xD3, 0x99, 255)
MINT_DARK = (0x10, 0xB9, 0x81, 255)
MINT_HIGHLIGHT = (0xA7, 0xF3, 0xD0, 220)
AMBER = (0xF5, 0x9E, 0x0B, 255)
AMBER_BRIGHT = (0xFB, 0xBF, 0x24, 255)


def make_vertical_gradient(
    size: int, top: tuple[int, ...], bottom: tuple[int, ...]
) -> Image.Image:
    grad = Image.new("RGBA", (size, size))
    px = grad.load()
    denom = max(size - 1, 1)
    for y in range(size):
        t = y / denom
        r = round(top[0] + (bottom[0] - top[0]) * t)
        g = round(top[1] + (bottom[1] - top[1]) * t)
        b = round(top[2] + (bottom[2] - top[2]) * t)
        for x in range(size):
            px[x, y] = (r, g, b, 255)
    return grad


def rotated_points(
    points: list[tuple[float, float]], cx: float, cy: float, angle_deg: float
) -> list[tuple[float, float]]:
    rad = math.radians(angle_deg)
    cos_a = math.cos(rad)
    sin_a = math.sin(rad)
    out = []
    for x, y in points:
        dx = x - cx
        dy = y - cy
        out.append((cx + dx * cos_a - dy * sin_a, cy + dx * sin_a + dy * cos_a))
    return out


def rounded_rect_poly(
    x0: float, y0: float, x1: float, y1: float, radius: float, steps: int = 10
) -> list[tuple[float, float]]:
    r = max(0.0, min(radius, (x1 - x0) / 2.0, (y1 - y0) / 2.0))
    pts: list[tuple[float, float]] = []
    corners = [
        (x1 - r, y0 + r, -90, 0),
        (x1 - r, y1 - r, 0, 90),
        (x0 + r, y1 - r, 90, 180),
        (x0 + r, y0 + r, 180, 270),
    ]
    for cx, cy, start, end in corners:
        for i in range(steps + 1):
            ang = math.radians(start + (end - start) * (i / steps))
            pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    return pts


def smooth_trapezoid_poly(
    tl: float, tr: float, bl: float, br: float, top: float, bot: float, r_top: float, r_bot: float, steps: int = 10
) -> list[tuple[float, float]]:
    """Build a tapered trapezoid with tangent-aligned rounded corners (no bulges)."""
    pts: list[tuple[float, float]] = []
    # Top-right corner
    for i in range(steps + 1):
        ang = math.radians(-90 + 90 * (i / steps))
        pts.append((tr - r_top + r_top * math.cos(ang), top + r_top + r_top * math.sin(ang)))
    # Bottom-right corner
    dx_r = br - tr
    dy_r = bot - top
    len_r = math.hypot(dx_r, dy_r)
    ux_r, uy_r = dx_r / len_r, dy_r / len_r
    p1 = (br - ux_r * r_bot, bot - uy_r * r_bot)
    p2 = (br - r_bot, bot)
    ctrl = (br, bot)
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p1[0] + 2 * (1 - t) * t * ctrl[0] + t**2 * p2[0]
        y = (1 - t) ** 2 * p1[1] + 2 * (1 - t) * t * ctrl[1] + t**2 * p2[1]
        pts.append((x, y))
    # Bottom-left corner
    dx_l = bl - tl
    dy_l = bot - top
    len_l = math.hypot(dx_l, dy_l)
    ux_l, uy_l = dx_l / len_l, dy_l / len_l
    p1 = (bl + r_bot, bot)
    p2 = (bl - ux_l * r_bot, bot - uy_l * r_bot)
    ctrl = (bl, bot)
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p1[0] + 2 * (1 - t) * t * ctrl[0] + t**2 * p2[0]
        y = (1 - t) ** 2 * p1[1] + 2 * (1 - t) * t * ctrl[1] + t**2 * p2[1]
        pts.append((x, y))
    # Top-left corner
    for i in range(steps + 1):
        ang = math.radians(180 + 90 * (i / steps))
        pts.append((tl + r_top + r_top * math.cos(ang), top + r_top + r_top * math.sin(ang)))
    return pts


def draw_four_point_star(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    outer: float,
    inner: float,
    fill: tuple[int, ...],
) -> None:
    pts = []
    for i in range(8):
        ang = math.radians(-90 + i * 45)
        r = outer if i % 2 == 0 else inner
        pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    draw.polygon(pts, fill=fill)


def render_large_icon(size: int) -> Image.Image:
    ss = 4
    w = size * ss
    pad = round(w * (0.04 if size >= 48 else 0.03))
    radius = round(w * 0.22)
    rim_w = max(ss, round(w * (0.024 if size >= 48 else 0.032)))

    # Rounded badge with subtle navy gradient and crisp outer rim.
    mask = Image.new("L", (w, w), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [pad, pad, w - pad - 1, w - pad - 1], radius=radius, fill=255
    )
    bg = (
        make_vertical_gradient(w, BG_TOP, BG_BOTTOM)
        if size >= 48
        else Image.new("RGBA", (w, w), BG_SOLID)
    )
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    img.paste(bg, (0, 0), mask)

    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(
        [pad, pad, w - pad - 1, w - pad - 1],
        radius=radius,
        outline=RIM,
        width=rim_w,
    )

    # Clean tapered bin body in bright mint with tangent-smooth rounded corners.
    body_top = w * 0.41
    body_bot = w * 0.835
    body_tl = w * 0.255
    body_tr = w * 0.695
    body_bl = w * 0.305
    body_br = w * 0.645

    body_poly = smooth_trapezoid_poly(
        body_tl,
        body_tr,
        body_bl,
        body_br,
        body_top,
        body_bot,
        r_top=w * 0.022,
        r_bot=w * 0.075,
    )
    body_mask = Image.new("L", (w, w), 0)
    ImageDraw.Draw(body_mask).polygon(body_poly, fill=255)
    body_fill = (
        make_vertical_gradient(w, MINT, MINT_DARK)
        if size >= 48
        else Image.new("RGBA", (w, w), MINT)
    )
    img.paste(body_fill, (0, 0), body_mask)

    # Crisp subtle top inner lip highlight on bin body.
    draw.rounded_rectangle(
        [body_tl + w * 0.025, body_top + w * 0.014, body_tr - w * 0.025, body_top + w * 0.036],
        radius=w * 0.011,
        fill=MINT_HIGHLIGHT,
    )

    # Two bold vertical cutout ribs in badge navy so the bin reads instantly at every size.
    rib_top = w * 0.50
    rib_bot = w * 0.745
    rib_w = w * (0.060 if size >= 48 else 0.072)
    center_x = (body_tl + body_tr) * 0.5
    rib_gap = w * 0.095
    for rx in (center_x - rib_gap, center_x + rib_gap):
        draw.rounded_rectangle(
            [rx - rib_w * 0.5, rib_top, rx + rib_w * 0.5, rib_bot],
            radius=rib_w * 0.5,
            fill=BG_SOLID,
        )

    # Clean lifted tilted cyan lid with hollow rounded handle (no cluttering arc behind it).
    pivot_x = w * 0.45
    pivot_y = w * 0.285
    lid_angle = -14.0
    handle_poly = rotated_points(
        rounded_rect_poly(w * 0.355, w * 0.17, w * 0.535, w * 0.275, w * 0.032),
        pivot_x,
        pivot_y,
        lid_angle,
    )
    handle_cut = rotated_points(
        rounded_rect_poly(w * 0.398, w * 0.208, w * 0.492, w * 0.265, w * 0.014),
        pivot_x,
        pivot_y,
        lid_angle,
    )
    lid_poly = rotated_points(
        rounded_rect_poly(w * 0.195, w * 0.245, w * 0.675, w * 0.328, w * 0.040),
        pivot_x,
        pivot_y,
        lid_angle,
    )
    draw.polygon(handle_poly, fill=CYAN_LIGHT)
    draw.polygon(handle_cut, fill=BG_TOP if size >= 48 else BG_SOLID)
    draw.polygon(lid_poly, fill=CYAN)

    # Crisp amber 4-point spark separated cleanly from the lid and badge rim.
    spark_cx = w * 0.79
    spark_cy = w * 0.26
    spark_outer = w * (0.11 if size >= 48 else 0.125)
    spark_inner = spark_outer * 0.32
    draw_four_point_star(draw, spark_cx, spark_cy, spark_outer, spark_inner, AMBER)
    draw_four_point_star(
        draw, spark_cx, spark_cy, spark_outer * 0.58, spark_inner * 0.58, AMBER_BRIGHT
    )

    if size >= 256:
        draw_four_point_star(draw, w * 0.815, w * 0.44, w * 0.042, w * 0.015, CYAN_LIGHT)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def render_16px_icon() -> Image.Image:
    """Pixel-aligned 16x16 icon so lid, bin ribs, and amber spark remain razor-sharp."""
    img = Image.new("RGBA", (16, 16), (0, 0, 0, 0))
    px = img.load()

    # Rounded badge with 1px rim for light & dark taskbar contrast.
    for y in range(16):
        for x in range(16):
            if x in (0, 15) and y in (0, 15):
                continue
            is_edge = x in (0, 15) or y in (0, 15) or (x in (1, 14) and y in (1, 14))
            px[x, y] = RIM if is_edge else BG_SOLID

    # Clean flat-topped lifted lid bar on row 4 with centered handle on row 3,
    # leaving 1px air gap above the bin body on row 6.
    for x in range(2, 10):
        px[x, 4] = CYAN
    for x in (4, 5, 6):
        px[x, 3] = CYAN_LIGHT

    # Bold mint tapered bin body (rows 6-13) with 1px air gap under row 4 lid.
    for y in range(6, 12):
        for x in range(3, 10):
            px[x, y] = MINT
    for x in range(4, 9):
        px[x, 12] = MINT
        px[x, 13] = MINT

    # Two crisp 1px dark cutout ribs.
    for y in range(8, 12):
        px[5, y] = BG_SOLID
        px[7, y] = BG_SOLID

    # Clean 3x3 amber '+' spark at upper right, keeping 1px air gap from bin and rim.
    for sx, sy in [(12, 2), (11, 3), (12, 3), (13, 3), (12, 4)]:
        px[sx, sy] = AMBER
    px[12, 3] = AMBER_BRIGHT

    return img


def encode_bmp_ico_entry(img: Image.Image) -> bytes:
    """Encode an RGBA image as a 32bpp BGRA bottom-up BITMAPINFOHEADER + 1bpp AND mask."""
    rgba = img.convert("RGBA")
    w, h = rgba.size
    px = rgba.load()

    header = struct.pack(
        "<IIIHHIIIIII",
        40,
        w,
        h * 2,
        1,
        32,
        0,
        w * h * 4,
        0,
        0,
        0,
        0,
    )

    xor_rows = bytearray()
    and_stride = ((w + 31) // 32) * 4
    and_rows = bytearray()
    for y in range(h - 1, -1, -1):
        row_mask = bytearray(and_stride)
        for x in range(w):
            r, g, b, a = px[x, y]
            xor_rows.extend((b, g, r, a))
            if a < 16:
                row_mask[x // 8] |= 1 << (7 - (x % 8))
        and_rows.extend(row_mask)

    return header + bytes(xor_rows) + bytes(and_rows)


def encode_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def pack_ico(frames: list[tuple[int, bytes]]) -> bytes:
    count = len(frames)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + count * 16
    entries = bytearray()
    payload = bytearray()
    for size, data in frames:
        dim_byte = 0 if size >= 256 else size
        entries.extend(
            struct.pack("<BBBBHHII", dim_byte, dim_byte, 0, 0, 1, 32, len(data), offset)
        )
        payload.extend(data)
        offset += len(data)
    return header + bytes(entries) + bytes(payload)


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    img_16 = render_16px_icon()
    img_32 = render_large_icon(32)
    img_48 = render_large_icon(48)
    img_256 = render_large_icon(256)

    img_16.save(ASSETS_DIR / "icon-16.png", format="PNG", optimize=True)
    img_48.save(ASSETS_DIR / "icon-48.png", format="PNG", optimize=True)
    img_256.save(ASSETS_DIR / "icon-256.png", format="PNG", optimize=True)

    ico_bytes = pack_ico(
        [
            (16, encode_bmp_ico_entry(img_16)),
            (32, encode_bmp_ico_entry(img_32)),
            (48, encode_bmp_ico_entry(img_48)),
            (256, encode_png_bytes(img_256)),
        ]
    )
    (ASSETS_DIR / "ktc.ico").write_bytes(ico_bytes)
    print(f"Generated icon assets in {ASSETS_DIR} ({len(ico_bytes)} bytes ICO)")


if __name__ == "__main__":
    main()
