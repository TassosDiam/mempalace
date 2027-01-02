"""What was found in a text, and which of it stays where two of them overlap."""

from __future__ import annotations

from typing import Iterable, List, NamedTuple

HOME = "~"  # what the home folder is shown as


class NotOpened(Exception):
    """Why a call is not run: it would store something else than what was meant, or look for it.
    Holds no name."""


class Hit(NamedTuple):
    """``name`` is the stand-in without its brackets, or :data:`HOME`. ``rank`` says how far the text is from what
    was looked for: 0 as it is spelled, 1 in other letters, 2 with another ending or other marks."""

    start: int
    end: int
    name: str
    rank: int = 0


def widest(hits: Iterable[Hit], length: int) -> List[Hit]:
    """``hits`` in a text of ``length`` characters without those that overlap, in order.

    The widest is taken first, then every other that still fits beside what was taken: a name that
    the wider one left out would else be read. Of two as wide the one that is spelled so stays, and
    of two that are spelled so the one that came first."""
    taken = bytearray(length)
    kept = []
    for hit in sorted(hits, key=lambda h: (h.start - h.end, h.rank)):
        if taken.find(1, hit.start, hit.end) < 0:
            taken[hit.start : hit.end] = b"\1" * (hit.end - hit.start)
            kept.append(hit)
    return sorted(kept)
