"""What each stand-in stood for in a text that another one is put over.

The list does not say how a name is written in a drawer. ``ΜΑΡΙΑΣ``, ``Μαρίας`` and ``Μαρία`` are all
shown as ``[PERSON_1]``, and ``/home/zoe/shop`` as ``~/shop``. An agent that changes one word of what
it was shown gives the rest of it back, and there the stored words have to stay as they are. So each
stand-in in the new text is looked for in the old one, as that was shown, by the words beside it, and
one that stands there between the same words stands for what was stored there.

Words are compared and no white space, so it does not matter how the lines are broken. Two of them
beside it have to be the same, or one where no other stand-in has the place: else it is a new one. A
``~`` can be anything, as in "~5 days", so it takes the same path behind it, and three words when there
is no path. Of those without digits two can be of other values, and it takes more to tell them apart
(:mod:`mempalace.personal.bare`).
"""

from __future__ import annotations

import bisect
import re
from typing import TYPE_CHECKING, Container, Dict, List, NamedTuple, Optional, Sequence, Tuple

from .. import redact as _redact
from ..redact_gates import redact_value
from . import bare as _bare, entries as _entries, rules
from .edges import OF_WORDS
from .spans import HOME

if TYPE_CHECKING:
    from .mask import Mask

BETWEEN = "\n\n"  # two texts that were read together
_LINE = "\n"  # the start and the end of a line, however many are empty
_TOKEN = re.compile(rf"{_entries.STAND_IN.pattern}|{rules.BARE}|\w+|\n\s*|[^\w\s]")
_BARE = re.compile(rules.BARE)
# What follows a ``~`` in the path of a file, as far as it is compared.
_PATH = re.compile(r"[^\s'\"`<>|;,)~]{0,400}")
_TO_A_BLANK = re.compile(r"\S*\s?")
# How many words beside it have to be the same, and how many beside a ``~`` that is no path.
_LEAST, _LEAST_ALONE = 2, 3
_NEAR, _FAR = 8, 32  # how many on each side tell most, and how many are compared at all
_LETTERS = 12  # as many as a letter takes that is written as an escape
_BEFORE = 4  # what the same word before it is worth: in many languages that one says its case


class Mark(NamedTuple):
    """Where a stand-in or a ``~`` was shown, and what was stored there. A stand-in that is a part of
    the stored text stands for itself. ``at_the_edge`` are whole words that were hidden only because
    the text begins or ends with them."""

    start: int
    shown: str
    words: str
    at_the_edge: bool = False

    @property
    def is_hidden(self) -> bool:
        return self.words != self.shown


class _Side(NamedTuple):
    """What is beside one, from the next word on."""

    before: Tuple[str, ...]
    after: Tuple[str, ...]


class _Alike:
    """The marks that are shown the same, by what is beside them. ``numbers`` are in their order."""

    def __init__(self) -> None:
        self.numbers: List[int] = []
        self.sides: List[_Side] = []
        self._sorted: Optional[Tuple[List[Tuple[Tuple[str, ...], int]], ...]] = None

    def add(self, number: int, side: _Side) -> None:
        self.numbers.append(number)
        self.sides.append(side)

    def nearest(
        self, side: _Side, last: int, least: int, but: Container[int] = ()
    ) -> Optional[int]:
        """The number of the one that has most of ``side`` beside it, in its own line first, and the
        ``least`` of it at all. Of two as near it is the one behind ``last``."""
        following = bisect.bisect_right(self.numbers, last)
        # The longest same beginning is next to the place where it would be sorted in.
        if self._sorted is None:
            self._sorted = tuple(
                sorted((one[n][:_NEAR], at) for at, one in enumerate(self.sides)) for n in (0, 1)
            )
        near = {following: None}  # the first of them wins where two are as near
        for n, order in enumerate(self._sorted):
            place = bisect.bisect_left(order, (side[n][:_NEAR], following))
            near.update((at, None) for _, at in order[max(0, place - 1) : place + 1])
        best, most = None, (0, 0)
        for at in near:
            if at >= len(self.numbers) or self.numbers[at] in but:
                continue
            (before, far_before), (after, far_after) = map(_same, side, self.sides[at])
            if far_before + far_after < least:
                continue
            likely = min(before, _NEAR) + min(after, _NEAR) + (_BEFORE if before else 0)
            if (likely, far_before + far_after) > most:
                best, most = self.numbers[at], (likely, far_before + far_after)
        return best


class Before:
    """``text`` is what is stored in a drawer, and ``shown`` what an agent that reads it sees. A model
    can have read several at once, one below the other."""

    def __init__(self, mask: "Mask", *texts: str):
        with _redact.reading():
            # A secret is not put back: it would be taken out again when it is stored.
            texts = tuple(redact_value({"content": text})["content"] for text in texts)
        self.text = BETWEEN.join(texts)
        shown, length, hidden = [], 0, {}
        for text in texts:
            at = 0
            for hit in mask.found(text, names=False, piece=True):
                stand_in = HOME if hit.name == HOME else f"[{hit.name}]"
                if _BARE.fullmatch(stand_in):
                    rules.remember(hit.name, "")  # an agent was shown it, also by another process
                shown += text[at : hit.start], stand_in
                length += hit.start - at
                hidden[length] = text[hit.start : hit.end], hit.rank == OF_WORDS
                at, length = hit.end, length + len(stand_in)
            shown += text[at:], BETWEEN
            length += len(text) - at + len(BETWEEN)
        self.shown = "".join(shown[:-1])
        self._seen = _seen(self.shown)
        self.marks = [
            Mark(start, token, *hidden.get(start, (token,))) for start, token, _, _ in self._seen
        ]
        self._alike: Dict[str, _Alike] = {}

    def links(self, text: str) -> Dict[int, Mark]:
        """Which one each stand-in and each ``~`` in ``text`` was, by where it begins in ``text``.
        One that is new is not there. Raises :class:`~mempalace.personal.spans.NotOpened` where that
        cannot be told of one without digits."""
        if text == self.shown:
            return {mark.start: mark for mark in self.marks}
        out = self._by_what_is_beside(text)
        for name in sorted({m.group() for m in _BARE.finditer(text)}):
            there = {mark.start: mark for mark in self.marks if mark.shown == name}
            if any(mark.is_hidden for mark in there.values()):
                words = [mark.words for mark in there.values()]
                placed = _bare.places(self.shown, text, name, words)
                out.update((start, there[was]) for start, was in placed.items())
        return out

    def _by_what_is_beside(self, text: str) -> Dict[int, Mark]:
        """:meth:`links` of all but those without digits."""
        if not self._alike:
            hidden = set()
            for number, (_, token, key, side) in enumerate(self._seen):
                if _BARE.fullmatch(key):
                    continue
                self._alike.setdefault(key, _Alike()).add(number, side)
                if token != HOME or self.marks[number].is_hidden:
                    hidden.add(key)
            # A ``~`` that was never the home folder before this path stays what it is.
            self._alike = {key: self._alike[key] for key in hidden}
        numbers: Dict[int, int] = {}
        last, left = -1, []
        for start, _, key, side in _seen(text):
            alike = self._alike.get(key)
            if alike is None:
                continue
            number = alike.nearest(side, last, _least(key))
            if number is None:
                if key[0] != HOME:
                    left.append((start, alike, side, last))
            else:
                numbers[start] = last = number
        # One that went from its place is more likely this one than gone.
        taken = set(numbers.values())
        for start, alike, side, last in left:
            number = alike.nearest(side, last, 1, taken)
            if number is not None:
                numbers[start] = number
                taken.add(number)
        return {start: self.marks[number] for start, number in numbers.items()}

    def is_beside_the_same(self, mark: Mark, text: str, start: int) -> bool:
        """Whether what touches ``mark`` is also what touches the same at ``start`` in ``text``."""
        size = len(mark.shown)
        return _touching(self.shown, mark.start, size) == _touching(text, start, size)


def _seen(text: str) -> List[Tuple[int, str, str, _Side]]:
    """The stand-ins and the ``~`` in ``text``: where each begins, how it is written, what it has to
    be the same in, and what is beside it."""
    tokens, places = [_LINE], []
    for m in _TOKEN.finditer(text):
        token = m.group()
        if token[0] == _LINE:
            token = _LINE
        elif token == HOME or (token[0] == "[" and len(token) > 1):
            places.append((len(tokens), m.start(), token))
        tokens.append(token)
    tokens.append(_LINE)
    return [
        (
            start,
            token,
            token + _path(text, start + 1) if token == HOME else token,
            _Side(
                tuple(tokens[max(0, n - _FAR) : n][::-1]),
                tuple(tokens[n + 1 : n + 1 + _FAR]),
            ),
        )
        for n, start, token in places
    ]


def _least(key: str) -> int:
    if key[0] != HOME:
        return _LEAST
    return 1 if key[1:2] in ("/", "\\") else _LEAST_ALONE


def _touching(text: str, start: int, size: int) -> Tuple[str, str]:
    """What is right before and behind a place, as far as the next blank. A line break before it is a
    letter where the text is in quotes."""
    before = text[max(0, start - _LETTERS) : start]
    after = text[start + size : start + size + _LETTERS]
    begins, ends = (_TO_A_BLANK.match(part).group() for part in (before[::-1], after))
    return begins.rstrip(" "), ends.rstrip()


def _path(text: str, start: int) -> str:
    found = _PATH.match(text, start)
    return found.group().rstrip(".:!?") if found else ""


def _same(one: Sequence[str], other: Sequence[str]) -> Tuple[int, int]:
    """How many at the beginning of both are the same: as far as the line goes, and of all."""
    line, count = 0, 0
    for a, b in zip(one, other):
        if a != b:
            break
        count += 1
        if a == _LINE and not line:
            line = count
    return line or count, count
