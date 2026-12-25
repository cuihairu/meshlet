#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate custom Meshlet branding assets for the Windows MSI installer.

Pure standard library (no Pillow / ImageMagick needed) so the assets are
reproducible on any CI runner or developer machine. Produces WiX v3 standard
UI bitmaps and icons sized to the exact WixUI requirements:

  apps/cli/wix/assets/WixUIBannerBmp.bmp       493 x 58  (24-bit BMP)
  apps/cli/wix/assets/WixUIDialogBmp.bmp       493 x 312 (24-bit BMP)
  apps/cli/wix/assets/WixUIExclamationIco.ico  32 x 32   (32-bit ICO)
  apps/cli/wix/assets/WixUIInfoIco.ico         32 x 32   (32-bit ICO)

Palette follows apps/tray-app/src/settings/settings.css:
deep navy background, warm orange accent, mint green online signal.
The hex-relay mark geometry matches assets/icons/meshlet.svg and
apps/tray-app/src-tauri/icons/gen_icons.py.

Usage:
    python3 scripts/gen-msi-brand-assets.py            # regenerate
    python3 scripts/gen-msi-brand-assets.py --verify   # regenerate + assert sizes
"""

import math
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "apps" / "cli" / "wix" / "assets"

NAVY = (0x10, 0x18, 0x21)
NAVY_DARK = (0x0D, 0x14, 0x1C)
NAVY_LIGHT = (0x1B, 0x2A, 0x3A)
ORANGE = (0xC9, 0x7B, 0x2E)
ORANGE_LIGHT = (0xF0, 0xB8, 0x77)
MINT = (0x5D, 0xCA, 0xA5)
WHITE = (0xE6, 0xED, 0xF3)
MUTED = (0x9F, 0xB0, 0xBF)
MESH = (0x22, 0x38, 0x4A)
WARN = (0xE8, 0x9B, 0x3B)
# WiX v3 standard UI draws its own black Tahoma Title/Description text on top
# of WixUIBannerBmp (x=20..486, y=8..51) and WixUIDialogBmp (x=180..473,
# y=27..187 on Welcome/Exit). Those zones must stay light and text-free;
# branding lives on the edges and in the bottom-left safe zone (x<180, y>240).
PAPER = (0xFA, 0xFB, 0xFD)
PAPER_BOTTOM = (0xEC, 0xF2, 0xF7)
WATERMARK = (0xB9, 0xCB, 0xD9)
INK = (0x2A, 0x38, 0x46)

# 5x7 bitmap font: enough for the installer's short uppercase captions.
FONT = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11110", "10001", "10001", "10001", "10001", "10001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01110"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "I": ("11111", "00100", "00100", "00100", "00100", "00100", "11111"),
    "J": ("00111", "00010", "00010", "00010", "10010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "11011", "10001"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
    ".": ("00000", "00000", "00000", "00000", "00000", "01100", "01100"),
    " ": ("00000",) * 7,
}


class Canvas:
    def __init__(self, w, h, bg=(0, 0, 0)):
        self.w = w
        self.h = h
        self.buf = bytearray(bytes(bg) * (w * h))

    def blend(self, x, y, color, alpha=1.0):
        if x < 0 or y < 0 or x >= self.w or y >= self.h or alpha <= 0:
            return
        i = (y * self.w + x) * 3
        a = min(1.0, alpha)
        if a >= 1.0:
            self.buf[i:i + 3] = bytes(color)
        else:
            for c in range(3):
                self.buf[i + c] = int(
                    self.buf[i + c] * (1 - a) + color[c] * a + 0.5
                )

    def rect(self, x0, y0, x1, y1, color, alpha=1.0):
        for y in range(max(0, y0), min(self.h, y1)):
            for x in range(max(0, x0), min(self.w, x1)):
                self.blend(x, y, color, alpha)

    def gradient(self, top, bottom, horizontal=False):
        for y in range(self.h):
            t = y / max(1, self.h - 1)
            for x in range(self.w):
                if horizontal:
                    t = x / max(1, self.w - 1)
                color = tuple(
                    int(top[c] * (1 - t) + bottom[c] * t + 0.5) for c in range(3)
                )
                self.blend(x, y, color)

    def text(self, text, x, y, scale, color, spacing=1):
        cursor = x
        for ch in text.upper():
            glyph = FONT.get(ch, FONT[" "])
            for row, bits in enumerate(glyph):
                for col, bit in enumerate(bits):
                    if bit == "1":
                        self.rect(
                            cursor + col * scale,
                            y + row * scale,
                            cursor + (col + 1) * scale,
                            y + (row + 1) * scale,
                            color,
                        )
            cursor += (5 + spacing) * scale
        return cursor - x


def dist_to_segment(px, py, a, b):
    ax, ay = a
    bx, by = b
    dx, dy = bx - ax, by - ay
    length_sq = dx * dx + dy * dy
    if length_sq == 0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_sq))
    return math.hypot(px - ax - t * dx, py - ay - t * dy)


def draw_mark(canvas, x0, y0, size, ss=4):
    """Draw the pointy-top hex-relay mark with 4x supersampled antialiasing."""
    hex_pts = ((16.0, 2.6), (27.6, 9.3), (27.6, 22.7),
               (16.0, 29.4), (4.4, 22.7), (4.4, 9.3))
    edges = [(hex_pts[i], hex_pts[(i + 1) % 6]) for i in range(6)]
    spokes = [((16.0, 16.0), (16.0, 8.0)),
              ((16.0, 16.0), (9.0, 20.0)),
              ((16.0, 16.0), (23.0, 20.0))]
    k = size / 32.0
    for py in range(y0, y0 + size):
        for px in range(x0, x0 + size):
            acc = [0.0, 0.0, 0.0]
            alpha = 0.0
            for sy in range(ss):
                uy = ((py - y0) + (sy + 0.5) / ss) / k
                for sx in range(ss):
                    ux = ((px - x0) + (sx + 0.5) / ss) / k
                    hd = min(dist_to_segment(ux, uy, a, b) for a, b in edges)
                    sd = min(dist_to_segment(ux, uy, a, b) for a, b in spokes)
                    cd = math.hypot(ux - 16.0, uy - 16.0)
                    hw = 1.45 if hd < sd else 0.9
                    cov_h = max(0.0, min(1.0, (hw + 0.35 - hd) / 0.7))
                    cov_s = max(0.0, min(1.0, (0.9 + 0.35 - sd) / 0.7))
                    cov_c = max(0.0, min(1.0, (3.0 + 0.35 - cd) / 0.7))
                    cov = max(cov_h, cov_s, cov_c)
                    if cov <= 0:
                        continue
                    if cov_c >= max(cov_h, cov_s):
                        col = MINT
                    elif cov_h >= cov_s:
                        col = ORANGE_LIGHT if ux < 16 else ORANGE
                    else:
                        col = ORANGE
                    for c in range(3):
                        acc[c] += col[c] * cov
                    alpha += cov
            n = ss * ss
            if alpha > 0:
                avg = tuple(int(acc[c] / alpha + 0.5) for c in range(3))
                canvas.blend(px, py, avg, alpha / n)


def draw_hex_outline(canvas, cx, cy, radius, color, width=2.0, alpha=0.5):
    pts = []
    for i in range(6):
        angle = math.radians(-90 + i * 60)
        pts.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle)))
    edges = [(pts[i], pts[(i + 1) % 6]) for i in range(6)]
    x0 = max(0, int(cx - radius - width - 1))
    x1 = min(canvas.w, int(cx + radius + width + 2))
    y0 = max(0, int(cy - radius - width - 1))
    y1 = min(canvas.h, int(cy + radius + width + 2))
    for y in range(y0, y1):
        for x in range(x0, x1):
            d = min(dist_to_segment(x + 0.5, y + 0.5, a, b) for a, b in edges)
            cov = max(0.0, min(1.0, (width / 2 + 0.5 - d) / 1.0))
            if cov > 0:
                canvas.blend(x, y, color, cov * alpha)


def write_bmp(canvas, path):
    row_size = ((canvas.w * 3 + 3) // 4) * 4
    pixel_bytes = row_size * canvas.h
    header = struct.pack(
        "<2sIHHI", b"BM", 54 + pixel_bytes, 0, 0, 54
    )
    dib = struct.pack(
        "<IiiHHIIiiII", 40, canvas.w, canvas.h, 1, 24, 0,
        pixel_bytes, 2835, 2835, 0, 0
    )
    with open(path, "wb") as f:
        f.write(header)
        f.write(dib)
        for y in range(canvas.h - 1, -1, -1):
            row = bytearray(row_size)
            for x in range(canvas.w):
                i = (y * canvas.w + x) * 3
                r, g, b = canvas.buf[i:i + 3]
                row[x * 3:x * 3 + 3] = bytes((b, g, r))
            f.write(row)


def write_ico(canvas, path):
    xor_size = canvas.w * canvas.h * 4
    and_row = ((canvas.w + 31) // 32) * 4
    and_size = and_row * canvas.h
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII", canvas.w, canvas.h, 0, 0, 1, 32,
        40 + xor_size + and_size, 22
    )
    dib = struct.pack(
        "<IiiHHIIiiII", 40, canvas.w, canvas.h * 2, 1, 32, 0,
        xor_size + and_size, 2835, 2835, 0, 0
    )
    with open(path, "wb") as f:
        f.write(header)
        f.write(entry)
        f.write(dib)
        for y in range(canvas.h - 1, -1, -1):
            for x in range(canvas.w):
                i = (y * canvas.w + x) * 3
                r, g, b = canvas.buf[i:i + 3]
                f.write(bytes((b, g, r, 255)))
        f.write(bytes(and_size))


def make_banner():
    # Banner controls (from WiX 3.14 WixUI_Common): Title at x=20..286,
    # y=8..28 and Description at x=33..486, y=31..51, both in black Tahoma.
    # Keep the entire center light and free of any custom glyphs.
    c = Canvas(493, 58, PAPER)
    c.gradient(PAPER, PAPER_BOTTOM, horizontal=True)
    c.rect(0, 0, 5, 58, NAVY)
    c.rect(5, 0, 8, 58, ORANGE)
    c.rect(0, 55, 493, 58, ORANGE, alpha=0.9)
    return c


def make_dialog():
    # WelcomeDlg / ExitDialog place Title (x=180..473, y=27..107) and
    # Description (x=180..473, y=107..187) over the full-size dialog bitmap;
    # banner-style dialogs add controls from x=27, y=80. Therefore all
    # readable custom artwork stays on the 9px left/top/bottom edge accents,
    # faint background hexagons, and the bottom-left safe zone x<180, y>240.
    c = Canvas(493, 312, PAPER)
    c.gradient(PAPER, PAPER_BOTTOM)
    c.rect(0, 0, 493, 4, ORANGE, alpha=0.95)
    c.rect(0, 0, 6, 312, NAVY)
    c.rect(6, 0, 9, 312, ORANGE, alpha=0.85)
    c.rect(0, 309, 493, 312, ORANGE, alpha=0.85)
    draw_hex_outline(c, 410, 170, 165, WATERMARK, width=1.2, alpha=0.35)
    draw_hex_outline(c, 410, 170, 115, WATERMARK, width=1.0, alpha=0.28)
    draw_hex_outline(c, 410, 170, 65, WATERMARK, width=1.0, alpha=0.22)
    draw_mark(c, 24, 254, 46)
    c.text("MESHLET", 80, 264, 2, INK, spacing=1)
    c.text("OVERLAY NETWORK", 80, 284, 1, ORANGE, spacing=1)
    return c


def make_disk_icon(base, light, symbol):
    c = Canvas(32, 32, (0, 0, 0))
    cx, cy, r = 16.0, 16.0, 14.0
    for y in range(32):
        for x in range(32):
            d = math.hypot(x + 0.5 - cx, y + 0.5 - cy)
            edge = max(0.0, min(1.0, (r + 0.5 - d)))
            if edge <= 0:
                continue
            shade = 0.25 + 0.35 * max(0.0, (cy - y) / 32.0)
            col = tuple(
                int(base[i] * (1 - shade) + light[i] * shade + 0.5)
                for i in range(3)
            )
            c.blend(x, y, col, edge)
    if symbol == "!":
        c.rect(14, 7, 18, 20, (28, 18, 8))
        c.rect(14, 22, 18, 26, (28, 18, 8))
    else:
        c.rect(14, 7, 18, 11, WHITE)
        c.rect(14, 13, 18, 25, WHITE)
    return c


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    write_bmp(make_banner(), OUT / "WixUIBannerBmp.bmp")
    write_bmp(make_dialog(), OUT / "WixUIDialogBmp.bmp")
    write_ico(make_disk_icon(WARN, ORANGE_LIGHT, "!"), OUT / "WixUIExclamationIco.ico")
    write_ico(make_disk_icon((0x32, 0x60, 0x72), (0x5D, 0xCA, 0xA5), "i"), OUT / "WixUIInfoIco.ico")
    print(f"generated 4 MSI branding assets in {OUT}")
    if "--verify" in sys.argv:
        files = {
            "WixUIBannerBmp.bmp": (493, 58),
            "WixUIDialogBmp.bmp": (493, 312),
            "WixUIExclamationIco.ico": (32, 32),
            "WixUIInfoIco.ico": (32, 32),
        }
        for name, (w, h) in files.items():
            data = (OUT / name).read_bytes()
            if name.endswith(".bmp"):
                assert struct.unpack_from("<I", data, 18)[0] == w
                assert struct.unpack_from("<I", data, 22)[0] == h
            else:
                assert data[6] == w and data[7] == h
            print(f"  OK {name} {w}x{h} {len(data)} bytes")


if __name__ == "__main__":
    main()
