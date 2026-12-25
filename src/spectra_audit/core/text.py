"""Making text from an untrusted repository safe to show or store."""

from __future__ import annotations

import math
import re
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator

# Terminal control sequences and invisible direction overrides. A file name or a
# line of code must not be able to repaint the user's terminal.
_CONTROL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]|[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff]")


def clean(text: str) -> str:
    """Drop control characters and bidirectional overrides."""
    return _BIDI.sub("", _CONTROL.sub("", text.replace("\r\n", "\n")))


class Lines:
    """Line numbers of offsets, without counting from the top every time."""

    def __init__(self, text: str):
        self.starts = [0, *(m.end() for m in re.finditer("\n", text))]

    def at(self, offset: int) -> int:
        return bisect_right(self.starts, offset)


def between(text: str, first: re.Pattern[str] | str, last: re.Pattern[str] | str) -> Iterator[tuple[int, int, int, int]]:
    """Every stretch from one marker to the next closing one: (start, inner start, inner end, end).

    A regular expression such as ``<!--.*?-->`` starts over at every opening
    marker when none is closed, which takes hours in a file made for that.
    """
    first, last = re.compile(first), re.compile(last)
    at = 0
    while (opened := first.search(text, at)) and (closed := last.search(text, opened.end())):
        yield opened.start(), opened.end(), closed.start(), closed.end()
        at = closed.end()


def one_line(text: str, limit: int = 0) -> str:
    flat = " ".join(clean(text).split())
    if limit and len(flat) > limit:
        return flat[: limit - 1].rstrip() + "…"
    return flat


def has_bidi(text: str) -> bool:
    return re.search("[\u202a-\u202e\u2066-\u2069]", text) is not None


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values())


def mask(secret: str) -> str:
    """Enough of a secret to recognise it, never enough to use it."""
    if len(secret) <= 8:
        return "•" * len(secret)
    keep = 4 if len(secret) >= 16 else 2
    return secret[:keep] + "•" * 8


def plural(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def fence(code: str, lang: str = "") -> str:
    """A Markdown code block that the code inside cannot close early."""
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{code.rstrip()}\n{ticks}"
