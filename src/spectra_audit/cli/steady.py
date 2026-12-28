"""A live view that repaints only the lines that changed, so that nothing flickers."""

from __future__ import annotations

from rich.console import Console, ConsoleOptions, ConsoleRenderable, RenderResult
from rich.control import Control
from rich.live import Live
from rich.segment import ControlType, Segment
from rich.styled import Styled

_UP, _WIPE = ControlType.CURSOR_UP, ControlType.ERASE_IN_LINE


def _mode(text: str) -> Segment:
    return Segment(text, None, [(ControlType.CARRIAGE_RETURN,)])


class Steady(Live):
    """Rich wipes everything it shows before each repaint. This one writes over it, and never outgrows the window."""

    _lines: list[list[Segment]] | None = None
    _size: tuple[int, int] = (0, 0)

    def process_renderables(self, renderables: list[ConsoleRenderable]) -> list[ConsoleRenderable]:
        console = self.console
        # A console with a style of its own wraps everything that is printed, also the empty control of a refresh.
        bare = [item.renderable if isinstance(item, Styled) else item for item in renderables]
        if console.legacy_windows or not console.is_interactive or not all(isinstance(item, Control) for item in bare):
            self._lines = None  # something is printed above the view, so all of it moves
            return super().process_renderables(renderables)
        with self._lock:
            size = (console.width, console.height)
            lines = console.render_lines(self.renderable, console.options, pad=False)[:max(size[1] - 1, 1)]
            old = self._lines if size == self._size else None
            wipe = self._live_render.position_cursor() if old is None else None
            self._lines, self._size = lines, size
            self._live_render._shape = Segment.get_shape(lines)
            return [*bare, _Repaint(old or [], lines, wipe)]


class _Repaint:
    def __init__(self, old: list[list[Segment]], new: list[list[Segment]], wipe: Control | None) -> None:
        self.old, self.new, self.wipe = old, new, wipe

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        yield _mode("\x1b[?2026h")  # terminals that know this show the whole repaint at once, others ignore it
        if self.wipe is not None:
            yield self.wipe
        else:
            yield Control(ControlType.CARRIAGE_RETURN, *[(_UP, 1)] * (len(self.old) - 1))
        for index, line in enumerate(self.new):
            if index:
                yield Segment.line()
            if index < len(self.old) and self.old[index] == line:
                continue
            yield from line
            if Segment.get_line_length(line) < options.max_width:
                yield Control((_WIPE, 0))
        below = len(self.old) - len(self.new)
        for _ in range(below):
            yield Segment.line()
            yield Control((_WIPE, 2))
        if below > 0:
            yield Control(*[(_UP, 1)] * below)
        yield _mode("\x1b[?2026l")
