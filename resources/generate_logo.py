"""Generate the project logo and GitHub social preview as SVG.

The logo is an ATT&CK-style matrix (tactic columns of technique cells) where a
few cells light up and are joined by curved links, turning the matrix into a
small Obsidian-like note graph.

Usage (stdlib only):

    python3 resources/generate_logo.py

Writes resources/logo.svg and resources/social-preview.svg. Render the PNGs
with any SVG renderer that handles gradients correctly, for example on macOS:

    qlmanage -t -s 512 -o resources resources/logo.svg
    mv resources/logo.svg.png resources/logo.png

Quick Look only renders square images: for the social preview, render a copy
with viewBox and height set to 1280 and crop the top 1280 x 640. Upload
social-preview.png under the repository's Settings > Social preview.
"""

from itertools import pairwise
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent

# Matrix geometry (logo viewBox is 256 x 256).
COLUMNS = [5, 3, 6, 4, 5]  # technique cells per tactic column
X0, CELL_W, COL_GAP = 31, 30, 12
Y0, HEADER_H, CELL_H, ROW_GAP = 35, 12, 22, 7

# Highlighted cells as (column, row).
CHAIN = [(0, 1), (1, 2), (2, 1), (3, 2), (4, 1)]
BRANCHES = [((1, 2), (2, 4)), ((3, 2), (4, 3))]

# Palette.
BG_TOP, BG_BOTTOM = "#1b1e2e", "#0e1019"
HEADER, CELL, CELL_LIT = "#5b6382", "#262a3d", "#2a2140"
VIOLET, NODE = "#8b7cf6", "#f5f3ff"
CHAIN_START, CHAIN_END = "#f2b134", "#e5484d"
TEXT, TEXT_MUTED = "#f5f3ff", "#a9b0c8"
FONT = "Inter, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"

Cell = tuple[int, int]


def center(cell: Cell) -> tuple[float, float]:
    """Return the centre point of a technique cell."""
    col, row = cell
    x = X0 + col * (CELL_W + COL_GAP) + CELL_W / 2
    y = Y0 + HEADER_H + ROW_GAP + row * (CELL_H + ROW_GAP) + CELL_H / 2
    return x, y


def curve(a: Cell, b: Cell) -> str:
    """Return an S-shaped cubic Bézier segment from cell a to cell b."""
    (x1, y1), (x2, y2) = center(a), center(b)
    mx = (x1 + x2) / 2
    return f"C{mx:.1f} {y1:.1f} {mx:.1f} {y2:.1f} {x2:.1f} {y2:.1f}"


def defs() -> str:
    """Return the shared gradient definitions."""
    return (
        "<defs>"
        '<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
        f'<stop offset="0" stop-color="{BG_TOP}"/><stop offset="1" stop-color="{BG_BOTTOM}"/>'
        "</linearGradient>"
        '<linearGradient id="lk" x1="0" y1="0" x2="1" y2="0">'
        f'<stop offset="0" stop-color="{CHAIN_START}"/><stop offset="1" stop-color="{CHAIN_END}"/>'
        "</linearGradient>"
        "</defs>"
    )


def icon() -> list[str]:
    """Return the SVG elements of the logo in its 256 x 256 coordinate space."""
    lit = set(CHAIN) | {cell for edge in BRANCHES for cell in edge}
    parts = ['<rect width="256" height="256" rx="52" fill="url(#bg)"/>']

    for col, rows in enumerate(COLUMNS):
        col_x = X0 + col * (CELL_W + COL_GAP)
        parts.append(
            f'<rect x="{col_x}" y="{Y0}" width="{CELL_W}" height="{HEADER_H}" rx="3" fill="{HEADER}"/>'
        )
        for row in range(rows):
            cell_y = Y0 + HEADER_H + ROW_GAP + row * (CELL_H + ROW_GAP)
            style = (
                f'fill="{CELL_LIT}" stroke="{VIOLET}" stroke-width="2"'
                if (col, row) in lit
                else f'fill="{CELL}"'
            )
            parts.append(
                f'<rect x="{col_x}" y="{cell_y}" width="{CELL_W}" height="{CELL_H}" rx="5" {style}/>'
            )

    for a, b in BRANCHES:
        x, y = center(a)
        parts.append(
            f'<path d="M{x:.1f} {y:.1f} {curve(a, b)}" fill="none" stroke="{VIOLET}" '
            'stroke-width="3" stroke-linecap="round" opacity="0.8"/>'
        )

    x, y = center(CHAIN[0])
    chain = " ".join(curve(a, b) for a, b in pairwise(CHAIN))
    parts.append(
        f'<path d="M{x:.1f} {y:.1f} {chain}" fill="none" stroke="url(#lk)" '
        'stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'
    )

    for cell in sorted(lit):
        x, y = center(cell)
        radius = 6 if cell in CHAIN else 4.5
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{NODE}" '
            f'stroke="{VIOLET}" stroke-width="2.5"/>'
        )
    return parts


def logo_svg() -> str:
    """Return the square logo document."""
    return "\n".join(
        [
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" '
            'role="img" aria-label="obsidian-mitre-attack logo">',
            defs(),
            *icon(),
            "</svg>",
            "",
        ]
    )


def social_preview_svg() -> str:
    """Return the 1280 x 640 GitHub social preview document."""
    return "\n".join(
        [
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" '
            'width="1280" height="640" role="img" aria-label="obsidian-mitre-attack">',
            defs(),
            '<rect width="1280" height="640" fill="url(#bg)"/>',
            '<g transform="translate(110 160) scale(1.25)">',
            *icon(),
            "</g>",
            f'<g font-family="{FONT}">',
            f'<text x="500" y="290" font-size="60" font-weight="700" fill="{TEXT}">'
            "obsidian-mitre-attack</text>",
            f'<text x="502" y="350" font-size="30" fill="{TEXT_MUTED}">'
            "MITRE ATT&amp;CK® as linked Obsidian notes</text>",
            f'<text x="502" y="420" font-size="24" font-weight="600" fill="{CHAIN_START}">'
            "Enterprise · Mobile · ICS · ATLAS</text>",
            "</g>",
            f'<rect x="502" y="372" width="160" height="4" rx="2" fill="{VIOLET}"/>',
            "</svg>",
            "",
        ]
    )


def main() -> None:
    """Write the SVG files next to this script."""
    (OUT_DIR / "logo.svg").write_text(logo_svg(), encoding="utf-8")
    (OUT_DIR / "social-preview.svg").write_text(social_preview_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()
