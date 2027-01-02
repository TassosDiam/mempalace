"""The words that a call put back in the place of stand-ins, which its answer must not say.

An answer is read for the names in the list, each as a word of its own. What a tool says of its own
arguments can hold one in another way: glued to other letters, or cut by a limit. So these words are
looked for in those ways too, in the answer of this call alone. Not in the text of a drawer, which has
to be shown the same by every call: what an agent writes back is compared with that
(:mod:`mempalace.personal.before`).

Only long ones are. In "the channel c[PERSON_4]ot be read" the stand-in would say which name it is.
"""

from __future__ import annotations

import re
from typing import Iterable, Iterator, List, Pattern, Set, Tuple

from .edges import Edges
from .reading import WORD, Reading, fold
from .spans import Hit

_LONG, _TWO_WORDS, _PART = 8, 6, 5  # letters and digits, of one word, of more, and of what was left
_MARKS = r"[\W_]{1,3}"
_RANK = 3  # a whole form of the same width says more
# What can follow the place where a text was cut: dots, or the digits that an id ends with.
_AFTER_A_CUT = re.compile(r"(?:_[0-9a-f]{4,}(?:_(?:chunk_)?[0-9]+)?)?[\W_]*\Z")
_TAIL = 200


class Opened:
    def __init__(self) -> None:
        self._seen: Set[Tuple[str, str]] = set()
        self._whole: List[Tuple[str, Pattern[str]]] = []
        self._edges = Edges({})
        self._names: Set[str] = set()  # the entries

    def add(self, shown: str, words: str, is_name: bool = False) -> None:
        """``words`` were put back in the place of the stand-in ``shown``, which ``is_name`` says was
        in the name of a wing, a room, an agent or an entity."""
        if is_name:
            self._names.add(_entry(shown[1:-1]))
        if (shown, words) in self._seen:
            return
        self._seen.add((shown, words))
        found = WORD.findall(fold(words))
        letters = sum(map(len, found))
        if letters >= (_TWO_WORDS if len(found) > 1 else _LONG):
            name = shown[1:-1]
            self._whole.append((name, re.compile(_MARKS.join(map(re.escape, found)))))
            self._edges.add(name, words)

    def hits(self, text: str, reads: Iterable[Reading], said: bool) -> Iterator[Hit]:
        """Where they are in ``text``, and with ``said``, for what this package wrote, also a part
        of one that the end of it cut."""
        if not self._whole:
            return
        for read, back in reads:
            low = fold(read)
            for name, words in self._whole:
                for m in words.finditer(low):
                    yield Hit(back(m.start()), back(m.end()), name, _RANK)
        if said:
            tail = max(0, len(text) - _TAIL)
            cut = _AFTER_A_CUT.search(text, tail)
            end = cut.start() if cut else len(text)
            for hit in self._edges.hits(text[:end]):
                if hit.end >= end and _letters(text[hit.start : hit.end]) >= _PART:
                    yield hit

    def is_name(self, name: str) -> bool:
        """Whether a name of the same entry was given as one. The tools write those in small letters,
        so what this package says of them is read so too."""
        return _entry(name) in self._names


def _entry(name: str) -> str:
    return name.partition(".")[0]


def _letters(text: str) -> int:
    return sum(map(len, WORD.findall(text)))
