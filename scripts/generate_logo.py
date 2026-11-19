"""Generate official 256x256 GuardedPay TapeOut SVG + PNG Logo (Zero Forbidden Colors)."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib

PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = PROJECT_ROOT / "materials" / "submission"

SVG_LOGO_256 = """<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256" fill="none">
  <rect width="256" height="256" rx="44" fill="#141413"/>
  <rect x="18" y="18" width="220" height="220" rx="32" fill="#1B1A18" stroke="#D97706" stroke-width="4"/>
  <!-- Silicon Wafer Pins -->
  <line x1="18" y1="84" x2="58" y2="84" stroke="#D97706" stroke-width="6" stroke-linecap="round"/>
  <line x1="18" y1="128" x2="58" y2="128" stroke="#D97706" stroke-width="6" stroke-linecap="round"/>
  <line x1="18" y1="172" x2="58" y2="172" stroke="#DC2626" stroke-width="6" stroke-linecap="round"/>
  <line x1="198" y1="128" x2="238" y2="128" stroke="#15803D" stroke-width="7" stroke-linecap="round"/>
  <!-- NAND Shield Gate Body -->
  <path d="M58 62H124C162 62 186 88 186 128C186 168 162 194 124 194H58V62Z" fill="#23211E" stroke="#F59E0B" stroke-width="6"/>
  <!-- Inversion Bubble (Conduction Pin) -->
  <circle cx="198" cy="128" r="11" fill="#15803D" stroke="#FAF8F5" stroke-width="4"/>
  <!-- Inner Fuse Symbol -->
  <path d="M84 128H106L116 104L132 152L142 128H160" stroke="#FAF8F5" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def render_256_png() -> bytes:
    w, h = 256, 256
    obsidian = (20, 20, 19, 255)
    panel = (27, 26, 24, 255)
    elevated = (35, 33, 30, 255)
    amber = (217, 119, 6, 255)
    amber_bright = (245, 158, 11, 255)
    pine = (21, 128, 61, 255)
    cinnabar = (220, 38, 38, 255)
    ivory = (250, 248, 245, 255)

    rows = bytearray()
    for y in range(h):
        rows.append(0)  # Filter type 0 (None)
        for x in range(w):
            px = obsidian
            if 18 <= x < 238 and 18 <= y < 238:
                if x < 23 or x >= 233 or y < 23 or y >= 233:
                    px = amber
                else:
                    px = panel

            # Input & output pins
            if 18 <= x <= 58 and 81 <= y <= 87:
                px = amber
            elif 18 <= x <= 58 and 125 <= y <= 131:
                px = amber
            elif 18 <= x <= 58 and 169 <= y <= 175:
                px = cinnabar
            elif 198 <= x <= 238 and 124 <= y <= 132:
                px = pine

            # NAND gate silhouette (left rectangle + right semicircle centered at (124, 128) r=66)
            in_left_box = 58 <= x <= 124 and 62 <= y <= 194
            dx_n = x - 124
            dy_n = y - 128
            dist_sq = dx_n * dx_n + dy_n * dy_n
            in_right_arc = x > 124 and dist_sq <= 66 * 66
            if in_left_box or in_right_arc:
                on_border = (
                    (58 <= x <= 64 and 62 <= y <= 194)
                    or (58 <= x <= 124 and (62 <= y <= 68 or 188 <= y <= 194))
                    or (x > 124 and 60 * 60 <= dist_sq <= 66 * 66)
                )
                px = amber_bright if on_border else elevated

                # Inner horizontal fuse bar
                if 84 <= x <= 160 and 125 <= y <= 131:
                    px = ivory
                elif 112 <= x <= 136 and 104 <= y <= 152 and abs((x - 124) * 2 - (y - 128)) <= 7:
                    px = amber_bright

            # NAND output bubble at (198, 128), r=13
            bdx = x - 198
            bdy = y - 128
            bdist = bdx * bdx + bdy * bdy
            if bdist <= 13 * 13:
                px = ivory if bdist >= 9 * 9 else pine

            rows.extend(px)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    svg_path = OUT_DIR / "guardedpay_tapeout_logo_256.svg"
    png_path = OUT_DIR / "guardedpay_tapeout_logo_256.png"
    svg_path.write_text(SVG_LOGO_256, encoding="utf-8")
    png_bytes = render_256_png()
    png_path.write_bytes(png_bytes)
    print(f"[Logo] Wrote {svg_path.name} ({svg_path.stat().st_size} B) & {png_path.name} ({len(png_bytes)} B, 256x256 RGBA)")


if __name__ == "__main__":
    main()
