#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""meshlet tray icons — new hex-relay mark, generated at 16px and 32px.

The mark keeps the original pointy-top hexagon silhouette (so existing muscle
memory survives) but replaces the hollow nut hole with three links converging
on a centre node. The Windows tray renders 16px natively, so both sizes are
generated from the same distance-field renderer rather than downscaled.

Usage:
    python3 gen_icons.py            # regenerate all state PNGs + icon.png
    python3 gen_icons.py --verify   # regenerate + structural assertions
"""

import math
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATES = ("online", "degraded", "offline", "error")

COLORS = {
    "online":   (0x32, 0x60, 0x72),
    "degraded": (0xC9, 0x7B, 0x2E),
    "offline":  (0x69, 0x6F, 0x74),
    "error":    (0xEF, 0x44, 0x44),
}

HEX = ((16.0, 2.6), (27.6, 9.3), (27.6, 22.7), (16.0, 29.4), (4.4, 22.7), (4.4, 9.3))
SPOKES = (((16.0, 16.0), (16.0, 8.0)),
          ((16.0, 16.0), (9.0, 20.0)),
          ((16.0, 16.0), (23.0, 20.0)))
CENTER = (16.0, 16.0)

GEOMETRY = {
    16: {"hex": 2.0, "spoke": 1.2, "center": 1.9, "feather": 0.35},
    32: {"hex": 3.0, "spoke": 1.8, "center": 3.2, "feather": 0.6},
}


def clamp01(v):
    return max(0.0, min(1.0, v))


def segment_distance(px, py, a, b):
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    length_sq = dx * dx + dy * dy
    if length_sq == 0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_sq))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def band(distance, half_width, feather):
    return clamp01((half_width + feather - distance) / (2 * feather))


def coverage(x, y, size):
    """Coverage 0..1 at pixel centre (x+0.5, y+0.5), distance-field AA."""
    scale = size / 32.0
    px, py = x + 0.5, y + 0.5
    geom = GEOMETRY[size]
    feather = geom["feather"]

    points = [(vx * scale, vy * scale) for vx, vy in HEX]
    hex_dist = min(
        segment_distance(px, py, points[i], points[(i + 1) % len(points)])
        for i in range(len(points))
    )
    alpha = band(hex_dist, geom["hex"] / 2.0, feather)

    for a, b in SPOKES:
        sa = (a[0] * scale, a[1] * scale)
        sb = (b[0] * scale, b[1] * scale)
        alpha = max(alpha, band(segment_distance(px, py, sa, sb), geom["spoke"] / 2.0, feather))

    cx, cy = CENTER[0] * scale, CENTER[1] * scale
    center_dist = math.hypot(px - cx, py - cy)
    alpha = max(alpha, band(center_dist, geom["center"], feather))
    return alpha


def render_rgba(state, size):
    rgb = COLORS[state]
    out = bytearray(size * size * 4)
    for y in range(size):
        for x in range(size):
            a = round(coverage(x, y, size) * 255)
            if a:
                i = (y * size + x) * 4
                out[i:i + 4] = bytes(rgb) + bytes([a])
    return bytes(out)


def chunk(type_, data):
    return (struct.pack(">I", len(data)) + type_ + data
            + struct.pack(">I", zlib.crc32(type_ + data) & 0xFFFFFFFF))


def png_bytes(size, rgba):
    stride = size * 4
    raw = b"".join(b"\x00" + rgba[y * stride:(y + 1) * stride] for y in range(size))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def write_ico(path, png):
    """ICO container with one 32x32 PNG image (used by the Windows app icon)."""
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(png), 6 + 16)
    path.write_bytes(header + entry + png)


def verify():
    for size in (16, 32):
        for state in STATES:
            rgba = render_rgba(state, size)
            for y in range(size):
                for x in range(size):
                    i = (y * size + x) * 4
                    if rgba[i + 3] and tuple(rgba[i:i + 3]) != COLORS[state]:
                        raise AssertionError(f"{state}@{size}: stray colour at ({x},{y})")
            cx = int(size / 2) * size + int(size / 2)
            assert rgba[cx * 4 + 3] > 200, f"{state}@{size}: centre node missing"
            assert rgba[1 * 4 + 3] == 0, f"{state}@{size}: transparent corner expected"
        colours = [COLORS[s] for s in STATES]
        assert len(set(colours)) == 4, "state colours must be distinct"
    print("verify OK: 4 states x 2 sizes")


def main():
    for size in (16, 32):
        for state in STATES:
            rgba = render_rgba(state, size)
            suffix = "-16" if size == 16 else ""
            path = HERE / f"icon-{state}{suffix}.png"
            path.write_bytes(png_bytes(size, rgba))
            print(f"wrote {path.name}")
    (HERE / "icon.png").write_bytes(png_bytes(32, render_rgba("online", 32)))
    write_ico(HERE / "icon.ico", png_bytes(32, render_rgba("online", 32)))
    print("wrote icon.png, icon.ico")
    if "--verify" in sys.argv:
        verify()
    return 0


if __name__ == "__main__":
    sys.exit(main())
