"""Render the app icon set: a teal clock-wheel with amber hands.

    python make_icons.py OUT_DIR      (needs: pip install resvg_py pillow)

The design lives in a 1024x1024 frame. Android adaptive-icon layers use the
larger viewBox (-256..1280) because launchers show only the middle 72/108
of each layer, so the visible crop matches the iOS icon. The notification
icon is a white silhouette on transparent, as Android requires.
"""
import io
import sys

import resvg_py
from PIL import Image

OUT = sys.argv[1]

FULL = "0 0 1024 1024"
ADAPTIVE = "-256 -256 1536 1536"

SPOKES = "".join(
    f'<line x1="512" y1="512" x2="512" y2="210" transform="rotate({a} 512 512)"/>' for a in range(0, 360, 45)
)


def wheel(rim, spokes, hands, hub, face):
    return f"""
<circle cx="512" cy="512" r="330" fill="{face}" stroke="{rim}" stroke-width="56"/>
<g stroke="{spokes}" stroke-width="30" stroke-linecap="round">{SPOKES}</g>
<circle cx="512" cy="512" r="230" fill="{face}"/>
<g stroke="{hands}" stroke-width="58" stroke-linecap="round" fill="none">
  <path d="M512 512 V330"/><path d="M512 512 L640 600"/>
</g>
<circle cx="512" cy="512" r="46" fill="{hub}"/>
"""


COLOR = wheel("#FFFFFF", "#B7E4DE", "#F59E0B", "#F59E0B", "#0F766E")
BACKGROUND = '<rect x="-512" y="-512" width="2048" height="2048" fill="#0F766E"/>'
MONO = wheel("#000", "#000", "#000", "#000", "none")


def svg(view, body, size):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}" width="{size}" height="{size}">{body}</svg>'


def render(view, body, size, name):
    png = resvg_py.svg_to_bytes(svg_string=svg(view, body, size))
    Image.open(io.BytesIO(bytes(png))).save(f"{OUT}/{name}")


# iOS / general icon: full-bleed teal (iOS rounds the corners itself).
render(FULL, BACKGROUND + COLOR, 1024, "icon.png")
# Android adaptive: the background colour is in app.json; this is the wheel alone.
render(ADAPTIVE, COLOR, 1024, "android-icon-foreground.png")
render(ADAPTIVE, MONO, 1024, "android-icon-monochrome.png")
# Android status-bar notification icon: white on transparent.
render(FULL, wheel("#FFF", "#FFF", "#FFF", "#FFF", "none"), 96, "notification-icon.png")
render(FULL, BACKGROUND + COLOR, 48, "favicon.png")
print("icons written to", OUT)
