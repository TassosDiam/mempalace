"""Where a long text is cut into the pieces of a drawer.

Each piece is read by itself. A part of a value is most often no value to a rule, and one that was cut
from the word beside it is a number like any other, so the halves of what is hidden in the text would
be shown in its pieces. A cut that would do that goes back to where it does not. Every other one stays
where it was, and no piece is longer than it may be.
"""

from __future__ import annotations

import bisect
import re
from typing import TYPE_CHECKING, Iterator, List, Optional, Set, Tuple

from .spans import Hit
from .worded import AWAY

if TYPE_CHECKING:
    from .mask import Mask

_ESCAPED = 6  # as many characters a letter takes that is written as an escape
# As far as a value can be from what says what it is, with room for the rest of that word.
_NEAR = AWAY * _ESCAPED + 2 * AWAY

# Of a place on the map that is written as two values. No other value is like this.
_HALF = re.compile(r"-?[0-9]+\.[0-9]+")


def pieces(mask: "Mask", text: str, size: int) -> List[str]:
    """``text`` in pieces of at most ``size`` characters, that together are ``text``."""
    return _Cuts(mask, text, size).pieces()


def shown(mask: "Mask", text: str, size: int) -> Set[str]:
    """The values of ``text`` that can be read in one of its :func:`pieces`."""
    out: Set[str] = set()
    hits, at = mask.found(text, names=False), 0
    for piece in pieces(mask, text, size):
        there = [(at + hit.start, at + hit.end) for hit in mask.found(piece, False, piece=True)]
        here = (hit for hit in hits if at <= hit.start < at + len(piece))
        out.update(text[hit.start : hit.end] for hit in here if not _is_in(hit, there))
        at += len(piece)
    return out


class _Cuts:
    """Those of one text. ``own`` are the values in it that are known by what they are or by their own
    word, in order. One that is only the same as one of these is hidden where that one is too, and no
    cut is moved for it: a later one can come between them."""

    def __init__(self, mask: "Mask", text: str, size: int):
        self._mask, self._text, self._size = mask, text, size
        hits = mask.found(text, names=False) if len(text) > size else []
        self._whole = _whole(text, hits)
        self._starts = [start for start, _ in self._whole]
        self._own = mask.found(text, names=False, alone=True) if hits else []
        self._own_starts = [hit.start for hit in self._own]

    def pieces(self) -> List[str]:
        out, start = [], 0
        while len(self._text) - start > self._size:
            cut = self._next(start)
            out.append(self._text[start:cut])
            start = cut
        return [*out, self._text[start:]]

    def _next(self, start: int) -> int:
        """Where the piece that begins at ``start`` ends."""
        cut = self._in_none(start + self._size)
        if cut <= start:
            return start + self._size  # the value is longer than a piece
        while True:  # each time it goes back, or is the one
            places = (self._place_for(hit, start, cut) for hit in self._shown_at(start, cut))
            back = next((place for place in places if place is not None), None)
            if back is None:  # what is shown still is so wherever it is cut
                return cut
            cut = back

    def _in_none(self, cut: int) -> int:
        """``cut``, or the start of the value that it is in."""
        i = bisect.bisect_left(self._starts, cut) - 1  # the last one that begins before it
        return self._starts[i] if i >= 0 and self._whole[i][1] > cut else cut

    def _place_for(self, hit: Hit, start: int, cut: int) -> Optional[int]:
        """A cut between the two that hides ``hit`` in the piece behind it; None where there is none."""
        for at in map(self._in_none, (hit.start, *_before(self._text, hit.start))):
            if start < at < cut and not self._shown_in(at, at + self._size, [hit]):
                return at
        return None

    def _shown_at(self, start: int, cut: int) -> List[Hit]:
        """Those of ``own`` near ``cut`` that can be read in the piece before it, or in the one behind
        it."""
        first, second, last = (
            bisect.bisect_left(self._own_starts, at)
            for at in (max(start, cut - _NEAR), cut, cut + min(_NEAR, self._size))
        )
        before = self._shown_in(start, cut, self._own[first:second])
        return before + self._shown_in(cut, cut + self._size, self._own[second:last])

    def _shown_in(self, begins: int, ends: int, hits: List[Hit]) -> List[Hit]:
        """Those of ``hits`` that can be read between the two."""
        if not hits:
            return []
        found = self._mask.found(self._text[begins:ends], names=False, piece=True, alone=True)
        there = [(begins + hit.start, begins + hit.end) for hit in found]
        return [hit for hit in hits if not _is_in(hit, there)]


def _whole(text: str, hits: List[Hit]) -> List[Tuple[int, int]]:
    """Where each of ``hits`` is, and the two halves of a place as one: a half that is cut from its own
    other one is taken for one with the next, and so is each behind it, up to one that has none."""
    out: List[Tuple[int, int]] = []
    half = None  # the first one of two, while the other is looked for
    for hit in hits:
        is_half = _HALF.fullmatch(text, hit.start, hit.end)
        if is_half and half is not None and hit.start - half.end < _NEAR:
            out[-1], half = (half.start, hit.end), None
        else:
            out.append((hit.start, hit.end))
            half = hit if is_half else None
    return out


def _is_in(hit: Hit, places: List[Tuple[int, int]]) -> bool:
    return any(start <= hit.start and hit.end <= end for start, end in places)


def _before(text: str, value: int) -> Iterator[int]:
    """Where each word before the ``value`` begins, from the nearest on, as far back as the one can be
    that says what it is."""
    for at in range(value - 1, max(0, value - _NEAR), -1):
        if text[at].isalnum() and not text[at - 1].isalnum():
            yield at
