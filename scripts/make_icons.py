#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Builds the extension's icons from the HID-HOP site icon (HOP Guard on a plug).

    .venv/bin/python scripts/make_icons.py [path/to/hopguard-icon-192.png]

Writes extension/icons/:
  icon-{16,32,48,128}.png   the icon itself (the extensions page, the store)
  ok-{16,32,48}.png         toolbar: paired, dongle reachable (green dot)
  warn-{16,32,48}.png       toolbar: paired, but the dongle or helper is not there (amber dot)
  off-{16,32,48}.png        toolbar: not paired (greyed, no dot)

The source lives in hid-hop-docs/marketing/brand/icons; change it there first.
"""
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageEnhance

ROOT = Path(__file__).resolve().parent.parent
SRC = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "hid-hop-docs/marketing/brand/icons/hopguard-icon-192.png"
OUT = ROOT / "extension/icons"
OUT.mkdir(exist_ok=True)

art = Image.open(SRC).convert("RGBA")
# Trim the empty margin so the figure fills a 16-pixel toolbar slot, then square it.
box = art.getbbox()
art = art.crop(box)
side = max(art.size)
square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
square.paste(art, ((side - art.width) // 2, (side - art.height) // 2))


def sized(n):
    return square.resize((n, n), Image.LANCZOS)


def dotted(n, colour):
    """The icon with a status dot in the lower right, ringed so it reads on any toolbar colour."""
    scale = 8                                   # draw large, shrink for a smooth edge
    big = square.resize((n * scale, n * scale), Image.LANCZOS)
    d = ImageDraw.Draw(big)
    r = int(n * scale * 0.2)
    cx = cy = n * scale - r - scale // 2
    d.ellipse((cx - r - scale, cy - r - scale, cx + r + scale, cy + r + scale), fill=(255, 255, 255, 255))
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=colour)
    return big.resize((n, n), Image.LANCZOS)


def greyed(n):
    img = sized(n)
    alpha = img.getchannel("A").point(lambda a: int(a * 0.6))
    grey = ImageEnhance.Color(img.convert("RGB")).enhance(0.0).convert("RGBA")
    grey.putalpha(alpha)
    return grey


for n in (16, 32, 48, 128):
    sized(n).save(OUT / f"icon-{n}.png")
for n in (16, 32, 48):
    dotted(n, (30, 158, 98, 255)).save(OUT / f"ok-{n}.png")
    dotted(n, (217, 137, 43, 255)).save(OUT / f"warn-{n}.png")
    greyed(n).save(OUT / f"off-{n}.png")
print("wrote", len(list(OUT.glob("*.png"))), "icons to", OUT)

# A contact sheet to look at, on a dark and a light toolbar colour.
sheet = Image.new("RGBA", (4 * 80, 2 * 80), (0, 0, 0, 0))
for row, bg in enumerate(((43, 43, 46, 255), (240, 240, 243, 255))):
    for col, name in enumerate(("icon", "ok", "warn", "off")):
        tile = Image.new("RGBA", (80, 80), bg)
        small = Image.open(OUT / f"{name}-16.png").resize((32, 32), Image.NEAREST)
        tile.alpha_composite(small, (4, 24))
        tile.alpha_composite(Image.open(OUT / f"{name}-32.png"), (44, 24))
        sheet.paste(tile, (col * 80, row * 80))
sheet = sheet.resize((sheet.width * 2, sheet.height * 2), Image.NEAREST)
sheet.save("/tmp/hidhop-icons/sheet.png")
