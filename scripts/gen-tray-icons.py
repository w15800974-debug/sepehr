#!/usr/bin/env python3
"""Generates the four 64x64 tray icons (ring + dot, anti-aliased) with the stdlib only.
   usage: scripts/gen-tray-icons.py  → apps/desktop/src-tauri/icons/tray-*.png"""
import math, struct, zlib, pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "apps/desktop/src-tauri/icons"
STATES = {
    "idle": (0x9C, 0xA3, 0xB5),
    "connecting": (0xE5, 0xB8, 0x5B),  # Celestial Gold
    "connected": (0x2D, 0xD4, 0xBF),   # Serene Turquoise
    "error": (0xF2, 0x6D, 0x7D),       # Balanced Coral
}
N = 64

def coverage(d, r):  # 1 inside radius r, soft 1px edge
    return max(0.0, min(1.0, r - d + 0.5))

def png(rgba):
    raw = b"".join(b"\x00" + bytes(row) for row in rgba)
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", N, N, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")

for name, (r, g, b) in STATES.items():
    rows = []
    for y in range(N):
        row = []
        for x in range(N):
            d = math.hypot(x + 0.5 - N / 2, y + 0.5 - N / 2)
            ring = coverage(d, 29) * (1 - coverage(d, 20))
            dot = coverage(d, 11)
            disc = coverage(d, 19) * 0.22  # faint inner glass
            a = max(ring, dot, disc)
            row += [r, g, b, int(255 * a)]
        rows.append(row)
    (OUT / f"tray-{name}.png").write_bytes(png(rows))
    print("wrote", OUT / f"tray-{name}.png")
