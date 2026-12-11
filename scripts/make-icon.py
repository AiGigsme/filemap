#!/usr/bin/env python3
"""Generate FileMap's AppIcon.icns from a treemap-style tile drawing.

Stdlib-only PNG writer (zlib). Writes assets/icon.iconset/*.png then
callers run `iconutil -c icns`. Re-run after editing COLORS/RECTS.
"""
import os
import struct
import zlib

# (x, y, w, h, rgb) in a 100x100 design space: big blocks like the treemap.
RECTS = [
    (6, 6, 52, 44, (64, 132, 150)),    # Code teal
    (60, 6, 34, 44, (64, 150, 96)),    # Image green
    (6, 52, 26, 42, (165, 95, 55)),    # App orange
    (34, 52, 42, 20, (170, 140, 70)),  # Doc amber
    (34, 74, 60, 20, (70, 120, 180)),  # Audio blue
    (78, 52, 16, 42, (150, 70, 110)),  # Video pink
]
BG = (24, 27, 36)
BORDER = (10, 11, 16)


def write_png(path, size):
    rows = []
    for py in range(size):
        row = bytearray(b"\x00")  # filter: none
        dy = py * 100 // size
        for px in range(size):
            dx = px * 100 // size
            rgb = BG
            for (x, y, w, h, c) in RECTS:
                if x <= dx < x + w and y <= dy < y + h:
                    rgb = c
                    # 1px design-space border on rect edges
                    if dx == x or dy == y or dx == x + w - 1 or dy == y + h - 1:
                        rgb = BORDER
                    break
            row += bytes(rgb)
        rows.append(bytes(row))
    raw = b"".join(rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    chunks = b"IHDR" + ihdr
    data = zlib.compress(raw, 9)
    png = b"\x89PNG\r\n\x1a\n"
    png += struct.pack(">I", len(ihdr)) + chunks + struct.pack(">I", zlib.crc32(chunks) & 0xFFFFFFFF)
    png += struct.pack(">I", len(data)) + b"IDAT" + data + struct.pack(
        ">I", zlib.crc32(b"IDAT" + data) & 0xFFFFFFFF
    )
    png += struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(png)


def main():
    out = os.path.join(os.path.dirname(__file__), "..", "assets", "icon.iconset")
    os.makedirs(out, exist_ok=True)
    specs = [
        ("icon_16x16.png", 16),
        ("icon_16x16@2x.png", 32),
        ("icon_32x32.png", 32),
        ("icon_32x32@2x.png", 64),
        ("icon_128x128.png", 128),
        ("icon_128x128@2x.png", 256),
        ("icon_256x256.png", 256),
        ("icon_256x256@2x.png", 512),
        ("icon_512x512.png", 512),
        ("icon_512x512@2x.png", 1024),
    ]
    for name, size in specs:
        write_png(os.path.join(out, name), size)
    print(f"wrote {len(specs)} PNGs to {out}")


if __name__ == "__main__":
    main()
