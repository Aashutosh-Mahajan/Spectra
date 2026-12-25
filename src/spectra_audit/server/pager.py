"""Cutting long replies to a size the client passes on.

Every client has a limit for the reply of a tool. Some cut what is longer,
others write it to a file that a locked-down session may not open. Both would
leave an agent with half an assignment, so the server does the cutting: at the
end of a paragraph, and with a ticket for the rest.
"""

from __future__ import annotations

import itertools
import threading
from collections import OrderedDict

REPLY_LIMIT = 20_000     # bytes; agents whose limit is known bring their own
_FOOTER = 260
_KEPT = 40               # tickets


def size(text: str) -> int:
    return len(text) if text.isascii() else len(text.encode("utf-8", "replace"))


def cut(text: str, limit: int) -> tuple[str, str]:
    """The longest beginning that fits, ending with a paragraph or at least a line, and the rest."""
    if size(text) <= limit:
        return text, ""
    head = text[:limit] if text.isascii() else text.encode("utf-8", "replace")[:limit].decode("utf-8", "ignore")
    for mark, least in (("\n\n", 0.6), ("\n", 0.3)):
        at = head.rfind(mark)
        if at >= len(head) * least:
            return head[:at], text[at:].lstrip("\n")
    return head, text[len(head):]


class Pager:
    """Keeps the rest of cut replies. Safe to use from several threads."""

    def __init__(self, limit: int = REPLY_LIMIT) -> None:
        self.limit = max(limit, 2_000)
        self._rest: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._numbers = itertools.count(1)
        self._guard = threading.Lock()

    def fit(self, text: str, what: str = "reply") -> str:
        """``text`` as it is, or its beginning and a ticket for the rest."""
        if size(text) <= self.limit:
            return text
        head, rest = cut(text, self.limit - _FOOTER)
        with self._guard:
            ticket = f"p{next(self._numbers)}"
            self._rest[ticket] = (what, rest)
            while len(self._rest) > _KEPT:
                self._rest.popitem(last=False)
        parts = -(-size(rest) // (self.limit - _FOOTER))
        return (f'{head}\n\n[This {what} goes on: {parts} more part{"s" if parts > 1 else ""}. Call spectra_more with ticket '
                f'"{ticket}" now, before anything else.]')

    def more(self, ticket: str) -> str:
        """The next part, or an empty string for a ticket that is not known."""
        with self._guard:
            what, rest = self._rest.pop(ticket.strip(), ("", ""))
        return self.fit(rest, what) if rest else ""

    def waiting(self, what: str) -> str:
        """The ticket of a cut text of this kind that nobody has fetched."""
        with self._guard:
            return next((ticket for ticket, (kind, _) in self._rest.items() if kind == what), "")
