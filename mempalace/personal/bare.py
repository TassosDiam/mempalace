"""Which value each stand-in without digits was, in a text that is written anew.

Without a key all dates of birth are ``[BIRTH]``, so when an agent writes a drawer anew only the words
beside each one say which of them it was. A wrong guess would store the birthday of somebody as that
of somebody else, and nobody would be told. So a value goes back where the words say so, or where no
other is left, and the call is stopped where a value would be lost or could be the wrong one.

Nothing has to be guessed where the text was only changed between them, unless the new words are those
of another one. Else the clause that one is in tells most, and then how many words are the same on both
of its sides, next to it.
"""

from __future__ import annotations

import bisect
import re
from typing import Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from . import entries as _entries, rules
from .spans import NotOpened

_TOKEN = re.compile(
    rf"(?P<word>{_entries.STAND_IN.pattern}|{rules.BARE}|\w+)"
    r"|(?P<end>\n\s*|[.;!?]+(?!\S))|[^\w\s]"
)
_FAR = 32  # how many words on each side are compared
_MORE = 2  # how many more of them have to be the same than beside any other value
_MOST = 300_000  # how often two places are compared: a second or so


class _Place(NamedTuple):
    """Where one is, and the words before it and behind it, from the next one on: those of its own
    clause, and all."""

    start: int
    token: int  # its number in the text
    clause: Tuple[Tuple[str, ...], Tuple[str, ...]]
    before: Tuple[str, ...]
    after: Tuple[str, ...]


def places(shown: str, text: str, name: str, values: Sequence[str]) -> Dict[int, int]:
    """Where each ``name`` in ``text`` begins that was one in ``shown``, and where it began there. The
    ``values`` are what they were, in their order. One that is not there is new."""
    (tokens, old), (written, new) = _read(shown, name), _read(text, name)
    pairs = _in_place(tokens, old, written, new, values)
    if pairs is None:
        pairs = _ByWords(name, old, new, values).pairs
    return {new[n].start: old[o].start for n, o in pairs.items()}


def _read(text: str, name: str) -> Tuple[List[str], List[_Place]]:
    """What ``text`` consists of but for its blanks, and each ``name`` in it."""
    tokens: List[str] = []
    words: List[str] = []
    breaks, found = [0], []  # the number of the word that each clause begins with
    for m in _TOKEN.finditer(text):
        token = m.group().casefold()
        if m["end"]:
            token = token[0]
            breaks.append(len(words))
        elif m["word"]:
            if m.group() == name:
                found.append((m.start(), len(tokens), len(words)))
            words.append(token)
        tokens.append(token)
    breaks.append(len(words))
    out = []
    for start, token_at, n in found:
        i = bisect.bisect_right(breaks, n)
        first, last = max(breaks[i - 1], n - _FAR), min(breaks[i], n + 1 + _FAR)
        out.append(
            _Place(
                start,
                token_at,
                (tuple(words[first:n]), tuple(words[n + 1 : last])),
                tuple(words[max(0, n - _FAR) : n][::-1]),
                tuple(words[n + 1 : n + 1 + _FAR]),
            )
        )
    return tokens, out


def _in_place(
    tokens: List[str],
    old: List[_Place],
    written: List[str],
    new: List[_Place],
    values: Sequence[str],
) -> Optional[Dict[int, int]]:
    """Which is which where only what is between them was changed, or one of them for something else;
    None where more was, or where one beside the change has now more of the words of another value."""
    size = min(len(tokens), len(written))
    first = _same(tokens, written)
    last = min(_same(tokens[::-1], written[::-1]), size - first)
    gone, more = len(tokens) - first - last, len(written) - first - last
    if any(first <= place.token < first + more for place in new):
        return None
    lost = sum(first <= place.token < first + gone for place in old)
    if lost and not (gone == 1 and more):
        return None
    before = sum(place.token < first for place in old)
    pairs = {n: n if n < before else n + lost for n in range(len(new))}
    for n in {before - 1, before} & pairs.keys():
        told, value = _what_tells(new[n], old), values[pairs[n]]
        if max(told) > max(count for o, count in enumerate(told) if values[o] == value):
            return None
    return pairs


def _what_tells(place: _Place, old: List[_Place]) -> List[int]:
    """How many words beside it are also beside each ``old`` one."""
    before, after = place.before, place.after
    return [_same(before, one.before) + _same(after, one.after) for one in old]


class _ByWords:
    """``pairs`` has the number in ``old`` for that in ``new``. Raises :class:`NotOpened` where the
    words do not say it."""

    def __init__(self, name: str, old: List[_Place], new: List[_Place], values: Sequence[str]):
        self._name, self._old, self._new, self._values = name, old, new, values
        self._told: Dict[int, List[int]] = {}
        self._used: Set[int] = set()
        self.pairs: Dict[int, int] = {}
        left = self._by_clause()
        left = self._by_what_is_beside(left)
        self._the_last(left)

    def _by_clause(self) -> List[int]:
        """Takes those that are in a clause as it was, where that was one of the same value."""
        there: Dict[Tuple, List[int]] = {}
        for o, place in enumerate(self._old):
            if any(place.clause):
                there.setdefault(place.clause, []).append(o)
        asked: Dict[Tuple, List[int]] = {}
        left = []
        for n, place in enumerate(self._new):
            same = there.get(place.clause, ())
            if len({self._values[o] for o in same}) == 1:
                asked.setdefault(place.clause, []).append(n)
            else:
                left.append(n)
        for clause, numbers in asked.items():
            left += self._share(numbers, there[clause])
        return sorted(left)

    def _by_what_is_beside(self, left: List[int]) -> List[int]:
        """Takes those that have more of the same words beside them than beside any other value."""
        asked: Dict[str, List[int]] = {}
        out = []
        for n in left:
            told = self._what_tells(n)
            best = max(range(len(told)), key=told.__getitem__)
            value = self._values[best]
            others = [count for o, count in enumerate(told) if self._values[o] != value]
            if told[best] and told[best] >= max(others, default=-_MORE) + _MORE:
                asked.setdefault(value, []).append(n)
            else:
                out.append(n)
        for value, numbers in asked.items():
            out += self._share(numbers, [o for o, v in enumerate(self._values) if v == value])
        return sorted(out)

    def _the_last(self, left: List[int]) -> None:
        """Takes those that no words tell of, where only one value is left for them."""
        unused = [o for o in range(len(self._old)) if o not in self._used]
        if not left or not unused:
            return  # some were taken out, or are of another text
        value = self._values[unused[0]]
        if any(self._values[o] != value for o in unused):
            raise self._unclear()
        for n in left:
            told = self._what_tells(n)
            if max(told) > max(c for o, c in enumerate(told) if self._values[o] == value):
                raise self._unclear()
        self._share(left, unused)

    def _share(self, numbers: List[int], there: Sequence[int]) -> List[int]:
        """Gives each of ``numbers`` one of those ``there``, all of one value, and gives back those for
        which there is none: the ones that the fewest words tell of."""
        free = [o for o in there if o not in self._used]
        if len(numbers) > len(free) and free:
            most = {n: max(self._what_tells(n)[o] for o in there) for n in numbers}
            numbers = sorted(numbers, key=most.__getitem__, reverse=True)
            if most[numbers[len(free) - 1]] == most[numbers[len(free)]]:
                raise self._unclear()
        self.pairs.update(zip(numbers, free))
        self._used.update(free[: len(numbers)])
        return numbers[len(free) :]

    def _what_tells(self, n: int) -> List[int]:
        if n not in self._told:
            if (len(self._told) + 1) * len(self._old) > _MOST:
                raise self._unclear()
            self._told[n] = _what_tells(self._new[n], self._old)
        return self._told[n]

    def _unclear(self) -> NotOpened:
        return NotOpened(
            f"a text holds {self._name} for more than one value, and the words beside them do not say "
            "which is which. Keep the words around each as they were shown, or change the values one "
            "at a time"
        )


def _same(one: Sequence[str], other: Sequence[str]) -> int:
    """How many at the beginning of both are the same."""
    count = 0
    for a, b in zip(one, other):
        if a != b:
            break
        count += 1
    return count
