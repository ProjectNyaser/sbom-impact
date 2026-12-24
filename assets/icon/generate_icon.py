"""Generate the sbom-impact app and tray icons.

Requires Pillow and, to rebuild the Windows resource object, windres on PATH.
Run from the repository root or this directory:

    python assets/icon/generate_icon.py

Writes icon-256.png, tray-32.png and icon.ico next to this script, then
compiles assets/icon/app.rc into rsrc_windows_amd64.syso at the repo root
(skipped with a warning if windres is not available).
"""

import shutil
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

INK = (43, 53, 61, 255)        # deep ink tile
RIM = (76, 92, 104, 255)       # tile rim for dark taskbars
PAPER = (246, 240, 228, 255)   # warm paper (top face)
SEAL = (83, 125, 150, 255)     # seal blue (left face)
SEAL_D = (59, 96, 119, 255)    # darker seal blue (right face)
BOLT = (232, 139, 96, 255)     # warm coral impact bolt
EDGE = (32, 42, 50, 255)
OUTLINE = (43, 53, 61, 255)


def draw_icon(size: int) -> Image.Image:
    scale = 8
    w = size * scale
    img = Image.new("RGBA", (w, w), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    k = w / 256.0

    def p(x: float, y: float) -> tuple[float, float]:
        return (x * k, y * k)

    # rounded-square tile with a subtle rim so it stays visible on dark taskbars
    draw.rounded_rectangle([p(8, 8), p(248, 248)], radius=54 * k, fill=INK)
    draw.rounded_rectangle(
        [p(10, 10), p(246, 246)], radius=52 * k, outline=RIM, width=max(1, round(3.5 * k))
    )

    # isometric package (a component cube from an SBOM)
    top = (128, 48)
    top_right = (196, 88)
    bottom_right = (196, 168)
    bottom = (128, 208)
    bottom_left = (60, 168)
    top_left = (60, 88)
    center = (128, 128)

    draw.polygon([p(*top), p(*top_right), p(*center), p(*top_left)], fill=PAPER)
    draw.polygon([p(*top_left), p(*center), p(*bottom), p(*bottom_left)], fill=SEAL)
    draw.polygon([p(*center), p(*top_right), p(*bottom_right), p(*bottom)], fill=SEAL_D)

    line_width = max(1, round(2.4 * k))
    for a, b in ((top_left, center), (center, top), (center, bottom)):
        draw.line([p(*a), p(*b)], fill=EDGE, width=line_width)

    # impact bolt crossing the package
    bolt = [(171, 32), (97, 140), (133, 140), (85, 226), (182, 106), (146, 106)]
    draw.polygon([p(*pt) for pt in bolt], fill=BOLT)
    draw.line(
        [p(*pt) for pt in bolt + [bolt[0]]],
        fill=OUTLINE,
        width=max(1, round(1.6 * k)),
        joint="curve",
    )

    return img.resize((size, size), Image.LANCZOS)


def write_ico(path: Path) -> None:
    entries = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    blobs = []
    for size in entries:
        from io import BytesIO

        buf = BytesIO()
        draw_icon(size).save(buf, format="PNG", optimize=True)
        blobs.append(buf.getvalue())

    import struct

    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory = bytearray()
    for size, blob in zip(entries, blobs):
        dim = 0 if size >= 256 else size
        directory += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(blob), offset)
        offset += len(blob)
    path.write_bytes(header + bytes(directory) + b"".join(blobs))


def write_resource() -> None:
    windres = shutil.which("windres")
    if not windres:
        print("windres not found; rsrc_windows_amd64.syso was not rebuilt")
        return
    subprocess.run(
        [
            windres,
            "-I",
            "assets/icon",
            "-i",
            "assets/icon/app.rc",
            "-O",
            "coff",
            "--codepage=65001",
            "-o",
            "rsrc_windows_amd64.syso",
        ],
        cwd=ROOT,
        check=True,
    )


def main() -> None:
    draw_icon(256).save(HERE / "icon-256.png", optimize=True)
    draw_icon(32).save(HERE / "tray-32.png", optimize=True)
    write_ico(HERE / "icon.ico")
    write_resource()


if __name__ == "__main__":
    main()
