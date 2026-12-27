#!/usr/bin/env python3
"""Generate Uronto VPN app icons (paper plane on blue->green gradient).

Icons are generated in CI instead of committed as binaries, so the
repository stays text-only. Requires Pillow: pip install pillow
"""
import os

from PIL import Image, ImageDraw

S = 1024
OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    grad = Image.new("RGB", (S, S))
    px = grad.load()
    for y in range(S):
        for x in range(0, S, 4):
            t = (x + y) / (2 * S)
            r = int(13 + (0 - 13) * t)
            g = int(92 + (168 - 92) * t)
            b = int(255 + (107 - 255) * t)
            for dx in range(4):
                px[x + dx, y] = (r, g, b)
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([8, 8, S - 8, S - 8], radius=220, fill=255)
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)

    def p(x, y):
        return (x / 24 * S * 0.62 + S * 0.19, y / 24 * S * 0.62 + S * 0.19)

    d.polygon([p(22, 2), p(15, 22), p(11, 13), p(2, 9)], fill=(255, 255, 255, 255))
    d.line([p(22, 2), p(11, 13)], fill=(13, 92, 255, 255), width=26)
    d.line([p(11, 13), p(15, 22)], fill=(0, 120, 90, 255), width=18)

    img.save(os.path.join(OUT, "icon.png"))
    for size, name in [(32, "32x32.png"), (128, "128x128.png"), (256, "128x128@2x.png")]:
        img.resize((size, size), Image.LANCZOS).save(os.path.join(OUT, name))
    img.save(
        os.path.join(OUT, "icon.ico"),
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print("icons generated in", os.path.normpath(OUT))


if __name__ == "__main__":
    main()
