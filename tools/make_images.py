#!/usr/bin/env python3
"""Regenerate the README images from the real project output.

    python tools/make_images.py

Produces:
  images/demo_report.png    - the actual demo report, rendered as a
                              terminal-window screenshot (PIL).
  images/schema_diagram.png - the telemetry schema and how each hunt maps
                              tables -> MITRE ATT&CK techniques (PIL).
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo import build_report  # noqa: E402

FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")
MONO = str(FONT_DIR / "DejaVuSansMono.ttf")
MONO_BOLD = str(FONT_DIR / "DejaVuSansMono-Bold.ttf")
SANS = str(FONT_DIR / "DejaVuSans.ttf")
SANS_BOLD = str(FONT_DIR / "DejaVuSans-Bold.ttf")


# --------------------------------------------------------------------------
# 1. Terminal screenshot of the real demo report
# --------------------------------------------------------------------------
def render_terminal(text: str, out_path: Path) -> None:
    font = ImageFont.truetype(MONO, 15)
    font_bold = ImageFont.truetype(MONO_BOLD, 15)
    lines = text.splitlines()
    line_h = 21
    probe = ImageDraw.Draw(Image.new("RGB", (1, 1)))
    text_w = max(int(probe.textlength(line, font=font)) for line in lines)
    width = text_w + 56
    height = 52 + line_h * len(lines) + 24

    img = Image.new("RGB", (width, height), "#0D1117")
    draw = ImageDraw.Draw(img)
    # Window chrome
    draw.rectangle([0, 0, width, 38], fill="#161B22")
    for i, color in enumerate(["#FF5F57", "#FEBC2E", "#28C840"]):
        cx = 22 + i * 22
        draw.ellipse([cx - 6, 13, cx + 6, 25], fill=color)
    title = "threatquery - python demo.py"
    tw = probe.textlength(title, font=font)
    draw.text(((width - tw) / 2, 11), title, font=font, fill="#8B949E")

    y = 52
    for line in lines:
        if "planted attack: FOUND" in line or line.strip().startswith(
                "Summary:"):
            draw.text((28, y), line, font=font_bold, fill="#3FB950")
        elif line.startswith("HUNT"):
            draw.text((28, y), line, font=font_bold, fill="#58A6FF")
        elif line.startswith("MITRE"):
            draw.text((28, y), line, font=font, fill="#8B949E")
        elif line.startswith("="):
            draw.text((28, y), line, font=font, fill="#30363D")
        else:
            draw.text((28, y), line, font=font, fill="#E6EDF3")
        y += line_h
    img.save(out_path)
    print(f"wrote {out_path} ({img.width}x{img.height})")


# --------------------------------------------------------------------------
# 2. Schema + hunt/MITRE mapping diagram
# --------------------------------------------------------------------------
TABLES: list[tuple[str, list[str]]] = [
    ("auth_events",
     ["id", "ts", "user_name", "host", "src_ip", "auth_type", "success"]),
    ("process_events",
     ["id", "ts", "host", "user_name", "process", "parent_process",
      "cmdline"]),
    ("dns_queries",
     ["id", "ts", "host", "user_name", "query_name", "domain",
      "query_type"]),
    ("http_requests",
     ["id", "ts", "host", "user_name", "method", "domain", "url",
      "user_agent", "status", "bytes_out"]),
]

# (title, mitre, source table index)
HUNTS: list[tuple[str, str, int]] = [
    ("01 Beaconing", "T1071.001 Web Protocols (C2)", 3),
    ("02 Password Spraying", "T1110.003 Brute Force", 0),
    ("03 Lateral Movement", "T1021 Remote Services", 0),
    ("04 DNS Tunneling", "T1071.004 DNS / T1048.003 Exfiltration", 2),
    ("05 Off-Hours DB Access", "T1078 Valid Accounts", 0),
    ("06 Suspicious Parents", "T1204.002 / T1059.001 PowerShell", 1),
]
COLORS = ["#2563EB", "#DC2626", "#EA580C", "#7C3AED", "#0891B2", "#16A34A"]


def render_schema(out_path: Path) -> None:
    width, height = 1500, 1120
    img = Image.new("RGB", (width, height), "#FFFFFF")
    draw = ImageDraw.Draw(img)
    title_f = ImageFont.truetype(SANS_BOLD, 30)
    head_f = ImageFont.truetype(SANS_BOLD, 19)
    body_f = ImageFont.truetype(SANS, 16)
    small_f = ImageFont.truetype(SANS, 15)

    draw.text((40, 26), "ThreatQuery - telemetry schema and hunt mapping",
              font=title_f, fill="#111827")
    draw.text((40, 66),
              "SQLite database built by threatquery/generator.py - "
              "hunts are standalone .sql files in hunts/",
              font=small_f, fill="#6B7280")

    # Table boxes (left column)
    tx, tw = 40, 440
    table_y: list[tuple[int, int]] = []
    y = 116
    for name, cols in TABLES:
        h = 36 + len(cols) * 21 + 10
        table_y.append((y, y + h))
        draw.rounded_rectangle([tx, y, tx + tw, y + h], radius=8,
                               outline="#374151", width=2, fill="#F9FAFB")
        draw.rounded_rectangle([tx, y, tx + tw, y + 36], radius=8,
                               fill="#1F2937")
        draw.rectangle([tx, y + 18, tx + tw, y + 36], fill="#1F2937")
        draw.text((tx + 14, y + 8), name, font=head_f, fill="#FFFFFF")
        cy = y + 44
        for col in cols:
            draw.text((tx + 16, cy), col, font=body_f, fill="#374151")
            cy += 21
        y += h + 18

    # Hunt boxes (right column), spread over the same vertical range
    hx, hw = 920, 540
    total_h = table_y[-1][1] - table_y[0][0]
    box_h, gap = 92, (total_h - 6 * 92) // 5
    hunt_y: list[int] = []
    y = table_y[0][0]
    for i, (title, mitre, _src) in enumerate(HUNTS):
        hunt_y.append(y)
        color = COLORS[i]
        draw.rounded_rectangle([hx, y, hx + hw, y + box_h], radius=8,
                               outline=color, width=2, fill="#FFFFFF")
        draw.rounded_rectangle([hx, y, hx + 10, y + box_h], radius=4,
                               fill=color)
        draw.text((hx + 24, y + 12), title, font=head_f, fill="#111827")
        draw.text((hx + 24, y + 44), "MITRE ATT&CK  " + mitre,
                  font=small_f, fill="#4B5563")
        y += box_h + gap

    # Arrows from source tables to hunts
    for i, (_title, _mitre, src) in enumerate(HUNTS):
        color = COLORS[i]
        y1 = (table_y[src][0] + table_y[src][1]) // 2
        y2 = hunt_y[i] + box_h // 2
        mid_x = (tx + tw + hx) // 2 + (i % 3 - 1) * 26
        draw.line([tx + tw, y1, mid_x, y1], fill=color, width=3)
        draw.line([mid_x, y1, mid_x, y2], fill=color, width=3)
        draw.line([mid_x, y2, hx - 8, y2], fill=color, width=3)
        draw.polygon([(hx - 8, y2 - 6), (hx - 8, y2 + 6), (hx + 2, y2)],
                     fill=color)

    img.save(out_path)
    print(f"wrote {out_path} ({img.width}x{img.height})")


def main() -> None:
    images = ROOT / "images"
    images.mkdir(exist_ok=True)
    render_terminal(build_report(), images / "demo_report.png")
    render_schema(images / "schema_diagram.png")


if __name__ == "__main__":
    main()
