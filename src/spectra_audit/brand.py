"""The six colours of Spectra and its sign, an endless knot. Terminal, HTML and PDF all take them from here."""

from __future__ import annotations

from math import cos, hypot, pi, sin

NIGHT, PLUM, WINE, ORCHID, ROSE, PETAL = "#0C0420", "#5D3C64", "#7B466A", "#9F6496", "#BA6E8F", "#D391B0"
PALETTE = (NIGHT, PLUM, WINE, ORCHID, ROSE, PETAL)

THREADS = (1, 2, 3, 5, 4, 3, 1)  # colours across the ribbon, lit a little off its middle
WIDTH, GAP = 0.98, 0.21          # of the ribbon, and of the clear edge beside a strand that passes over another
REACH = 3.7                      # from the middle to beyond the outermost edge


def point(u: float, aside: float = 0) -> tuple[float, float]:
    """A place on the ribbon: ``u`` radians along the knot and ``aside`` from its middle line."""
    def middle(at: float) -> tuple[float, float]:
        reach = 2.3 + 0.86 * cos(3 * at)
        return reach * cos(2 * at), -reach * sin(2 * at)

    x, y = middle(u)
    if not aside:
        return x, y
    (ax, ay), (bx, by) = middle(u + 1e-4), middle(u - 1e-4)
    dx, dy = ax - bx, ay - by
    size = hypot(dx, dy)
    return x + dy / size * aside, y - dx / size * aside


def arcs() -> list[tuple[bool, float, float]]:
    """The six parts of the knot in the order to draw them: first those below, then those that pass over them."""
    return [(over, (2 * turn + 1 - over) * pi / 3, (2 * turn + 2 - over) * pi / 3) for over in (False, True) for turn in range(3)]


def emblem(ground: str, label: str = "") -> str:
    """The knot as a woven ribbon for paper and pages, on a surface of the colour ``ground``."""
    steps, gap = 44, WIDTH / len(THREADS)

    def line(first: float, last: float, aside: float) -> str:
        places = (point(first + (last - first) * step / steps, aside) for step in range(steps + 1))
        return "M" + "L".join(f"{x * 10:.1f} {y * 10:.1f}" for x, y in places)

    parts = []
    for over, first, last in arcs():
        if over:
            parts.append(f'<path d="{line(first, last, 0)}" stroke="{ground}" stroke-width="{(WIDTH + 2 * GAP) * 10:.1f}"/>')
        for index, tone in enumerate(THREADS):
            aside = (index - (len(THREADS) - 1) / 2) * gap
            parts.append(f'<path d="{line(first - 0.03, last + 0.03, aside)}" stroke="{PALETTE[tone]}" '
                         f'stroke-width="{gap * 7.4:.2f}"/>')
    name = f'role="img" aria-label="{label}"' if label else 'aria-hidden="true"'
    return f'<svg class="emblem" viewBox="-37 -37 74 74" fill="none" {name}>{"".join(parts)}</svg>'
