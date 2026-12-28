#!/usr/bin/env python3
"""Generate Uronto VPN app icons — U Mark logo (owner-chosen 2026-12-28).

Gradient "U" (blue -> cyan -> green) with a wing tip on the right arm
and a dot over the left arm, on a deep navy rounded square.
Icons are generated in CI instead of committed as binaries, so the
repository stays text-only. Requires Pillow: pip install pillow
"""
import os

from PIL import Image, ImageDraw

S = 1024
OUT = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "icons")


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient(size, stops):
    """Diagonal (bottom-left -> top-right) gradient image."""
    img = Image.new("RGB", (size, size))
    px = img.load()
    for y in range(size):
        for x in range(0, size, 4):
            t = (x + (size - y)) / (2 * size)
            c = stops[-1][1]
            for i in range(len(stops) - 1):
                if stops[i][0] <= t <= stops[i + 1][0]:
                    span = stops[i + 1][0] - stops[i][0]
                    c = lerp(stops[i][1], stops[i + 1][1], (t - stops[i][0]) / span)
                    break
            for dx in range(4):
                if x + dx < size:
                    px[x + dx, y] = c
    return img


def main():
    os.makedirs(OUT, exist_ok=True)
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    bg = gradient(S, [(0, (37, 99, 235)), (0.55, (6, 182, 212)), (1, (16, 185, 129))])
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([8, 8, S - 8, S - 8], radius=220, fill=255)
    img.paste(bg, (0, 0), mask)

    layer = Image.new("L", (S, S), 0)
    d = ImageDraw.Draw(layer)

    def p(x, y):
        return (x / 100 * S, y / 100 * S)

    w = int(19 / 100 * S)
    # U path sampled as points (left arm, quadratic bottom, right arm),
    # drawn as thick segments with round joints so the curve stays smooth.
    pts = [(24, 25), (24, 56)]
    for i in range(1, 33):
        t = i / 32
        pts.append(((1 - t) ** 2 * 24 + 2 * (1 - t) * t * 24 + t * t * 50,
                    (1 - t) ** 2 * 56 + 2 * (1 - t) * t * 82 + t * t * 82))
    for i in range(1, 33):
        t = i / 32
        pts.append(((1 - t) ** 2 * 50 + 2 * (1 - t) * t * 76 + t * t * 76,
                    (1 - t) ** 2 * 82 + 2 * (1 - t) * t * 82 + t * t * 56))
    pts.append((76, 29))
    d.line([p(x, y) for x, y in pts], fill=255, width=w, joint="curve")
    for cx, cy in pts[::4] + [pts[-1]]:
        r = w / 2
        ex, ey = p(cx, cy)
        d.ellipse([ex - r, ey - r, ex + r, ey + r], fill=255)
    img.paste(Image.new('RGB',(S,S),(255,255,255)), (0, 0), layer)

    d = ImageDraw.Draw(img)
    wing = []
    for (x0, y0), (cx, cy), (x1, y1) in [((76, 33), (86, 19), (94, 15)),
                                         ((94, 15), (88, 29), (81, 39))]:
        for i in range(21):
            t = i / 20
            wing.append(p((1 - t) ** 2 * x0 + 2 * (1 - t) * t * cx + t * t * x1,
                          (1 - t) ** 2 * y0 + 2 * (1 - t) * t * cy + t * t * y1))
    d.polygon(wing, fill=(255, 255, 255, 255))
    r = 6 / 100 * S
    cx, cy = p(24, 13)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=(255, 255, 255, 255))

    img.save(os.path.join(OUT, "icon-v2.png"))
    for size, name in [(32, "32x32-v2.png"), (128, "128x128-v2.png"), (256, "128x128@2x-v2.png")]:
        img.resize((size, size), Image.LANCZOS).save(os.path.join(OUT, name))
    img.save(os.path.join(OUT, "icon-v2.ico"),
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("icons generated in", os.path.normpath(OUT))


if __name__ == "__main__":
    main()
