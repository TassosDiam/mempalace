"""Values looked for in what a store holds, also where only a piece of one is left.

SQLite cuts a text that is longer than a page, a drawer ends in the middle of a key, and the graph
keeps a name in lower case. So a value is looked for in any case, as written and as JSON and the
graph write it, and a long one also by its pieces: a text of many lines by each line, a long line by
windows of 16 characters. A piece that reads as words says nothing and is not looked for.
"""

from __future__ import annotations

import bisect
import json
import re
from typing import Dict, Iterable, Iterator, List, Sequence, Set, Tuple

import numpy as np

from .known import _HALF_FROM, _MIN_DISTINCT, _MIN_LENGTH, _PLAIN, _worth_finding
from .samples import _reads_as_words

_WINDOW = 16
_LONG_WORD = 16  # letters: few words of a text are longer
_LETTERS = re.compile(rf"(?<![A-Za-z0-9])[A-Za-z]{{{_MIN_LENGTH},}}(?![A-Za-z0-9])")
_HOST = re.compile(r"[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::[0-9]+)?")
_WORDS = re.compile(r"[A-Za-z_\- ]+")
_JOINED_OR_LONG = re.compile(rf"[A-Za-z][_\- ]+[A-Za-z]|[A-Za-z]{{{_LONG_WORD}}}")


def _pieces(value: str) -> Iterator[str]:
    lines = [line.strip() for line in value.splitlines()]
    for line in lines:
        if len(lines) > 1 and len(line) >= _MIN_LENGTH:
            yield line
        if len(line) >= 2 * _WINDOW:
            for start in range(0, len(line) - _WINDOW + 1, _WINDOW):
                yield line[start : start + _WINDOW]
            yield line[-_WINDOW:]
        elif len(line) >= _HALF_FROM:
            middle = len(line) // 2
            yield line[:middle]
            yield line[middle:]


def says_something(text: str) -> bool:
    """Whether finding ``text`` says that a secret is there: it is long enough, and neither words
    nor an address. A random value can have letters only, or a dot as the name of a host has, and
    then it is told by how its parts read."""
    if _worth_finding("", text):
        return True
    if _HOST.fullmatch(text):
        parts = re.split("[.:]", text)
        return any(_worth_finding("", part) and not _reads_as_words(part) for part in parts)
    return any(
        len(set(part)) >= _MIN_DISTINCT and not _PLAIN.fullmatch(part) and not _reads_as_words(part)
        for part in _LETTERS.findall(text)
    )


def looked_for(value: str) -> bool:
    """Whether a value that was hidden in one place is worth a look in the others. Of the values
    that read as words, "correct-horse-battery" is; one short word, as in "PASSWORD=somewhere", is
    not: it would be found on every page."""
    if says_something(value):
        return True
    return (
        len(value) >= _MIN_LENGTH
        and len(set(value)) >= _MIN_DISTINCT
        and _WORDS.fullmatch(value) is not None
        and _JOINED_OR_LONG.search(value) is not None
    )


def forms(text: str) -> Set[bytes]:
    """``text`` as a file can hold it: as written, as JSON writes it and as an id of the graph
    does, in lower case."""
    graph = text.replace("%", "%25").replace("_", "%5F")
    written = (
        text,
        json.dumps(text)[1:-1],
        json.dumps(text, ensure_ascii=False)[1:-1],
        graph,
        graph.replace(" ", "_"),
    )
    return {encoded(form) for form in written}


def encoded(text: str) -> bytes:
    """The bytes that are searched: ASCII letters in lower case, the rest as it is."""
    return text.encode("utf-8", "surrogatepass").lower()


# ── Many strings in one pass ─────────────────────────────────────────────

KEY = 8  # bytes looked up at each place; no string is shorter
_STEP = 1 << 20  # bytes of the text in one step of numpy, so that its arrays stay in the cache
_SMALL = 600  # bytes under which a plain loop is faster
_MIX = np.uint64(0x9E3779B97F4A7C15)


def _key_at(text: bytes) -> int:
    """Where to take the key of ``text``: its middle, since tokens of one kind begin alike. A key
    of few different bytes, as in a line of dashes, would stop at every line of a table."""
    middle = (len(text) - KEY) // 2
    if len(set(text[middle : middle + KEY])) >= KEY // 2:
        return middle
    near = range(max(0, middle - 64), min(len(text) - KEY, middle + 64) + 1)
    return max(near, key=lambda at: len(set(text[at : at + KEY])))


class Search:
    """Where strings of 8 bytes or more stand in a text, in one pass however many they are."""

    def __init__(self, strings: Iterable[bytes]):
        self._by_key: Dict[bytes, List[Tuple[bytes, int]]] = {}
        for text in set(strings):
            at = _key_at(text)
            self._by_key.setdefault(text[at : at + KEY], []).append((text, at))
        # A table of bits says "no" for nearly every place of a text without asking the dict.
        bits = min(24, max(12, (32 * len(self._by_key)).bit_length()))
        self._shift = np.uint64(64 - bits)
        self._table = np.zeros(1 << bits, dtype=bool)
        self._table[self._slots(np.frombuffer(b"".join(self._by_key), dtype="<u8"))] = True

    def _slots(self, keys: np.ndarray) -> np.ndarray:
        return (keys * _MIX) >> self._shift

    def _candidates(self, data: bytes) -> Iterator[int]:
        places = len(data) - KEY + 1
        if places < _SMALL:
            yield from range(places)
            return
        for start in range(0, places, _STEP):
            for at in range(start, min(start + KEY, places)):
                count = min(_STEP, len(data) - at) // KEY
                keys = np.frombuffer(data, dtype="<u8", count=count, offset=at)
                hits = np.flatnonzero(self._table[self._slots(keys)])
                yield from (at + KEY * hits).tolist()

    def places(self, data: bytes) -> Iterator[Tuple[bytes, int]]:
        """Each string that stands in ``data`` with where it begins, once for every place."""
        if not self._by_key:
            return
        for at in self._candidates(data):
            for text, inside in self._by_key.get(data[at : at + KEY], ()):
                if at >= inside and data.startswith(text, at - inside):
                    yield text, at - inside

    def in_texts(self, texts: Sequence[bytes]) -> Iterator[Tuple[bytes, int]]:
        """Each string that stands in one of ``texts``, with the number of that text."""
        starts, at = [], 0
        for text in texts:
            starts.append(at)
            at += len(text)
        for text, place in self.places(b"".join(texts)):
            n = bisect.bisect_right(starts, place) - 1
            if place + len(text) <= starts[n] + len(texts[n]):
                yield text, n


# ── Values, and pieces of them ───────────────────────────────────────────


HIDDEN = "<known secret>"  # in a name, for a value or a piece of one
_NAMED = 8  # letters and digits of a value that a name can show
_LONG_NAMED = 12  # of them, in words too: "correct_mountains" is no name by chance


def _bare(text: str) -> Tuple[str, List[int]]:
    """The letters and digits of ``text`` in lower case, and the place of each in it."""
    found = [(part, i) for i, c in enumerate(text) for part in c.lower() if part.isalnum()]
    return "".join(part for part, _ in found), [i for _, i in found]


class Needles:
    """The forms and the pieces of ``values``; what is found is named by its number in them."""

    def __init__(self, values: Sequence[str]):
        self._whole: Dict[bytes, int] = {}
        self._parts: Dict[bytes, Set[int]] = {}
        self._named: Set[str] = set()  # every 8 letters or digits in a row
        for i, value in enumerate(values):
            for form in forms(value):
                self._whole.setdefault(form, i)
            for piece in _pieces(value):
                if says_something(piece):
                    for form in forms(piece):
                        self._parts.setdefault(form, set()).add(i)
            bare = _bare(value)[0]
            self._named.update(bare[at : at + _NAMED] for at in range(len(bare) - _NAMED + 1))
        self._search = Search((*self._whole, *self._parts))
        self.longest = max(map(len, (*self._whole, *self._parts)), default=0)

    def find(self, data: bytes) -> Tuple[Set[int], Set[int]]:
        """The values that stand in ``data`` whole, and those with only a piece there."""
        seen = {form for form, _ in self._search.places(data.lower())}
        whole = {self._whole[form] for form in seen if form in self._whole}
        part = {i for form in seen for i in self._parts.get(form, ())}
        return whole, part - whole

    def find_in_file(self, path: str, start: int, size: int) -> Tuple[Set[int], Set[int]]:
        """:meth:`find` for the ``size`` bytes from ``start``, and as many more as one value that
        begins in them can need."""
        with open(path, "rb") as handle:
            handle.seek(start)
            return self.find(handle.read(size + self.longest))

    def holding(self, texts: Sequence[str]) -> List[int]:
        """The numbers of the texts with a value or a piece of one."""
        return sorted({n for _, n in self._search.in_texts([encoded(text) for text in texts])})

    def cut(self, one: str, two: str) -> bool:
        """Whether a value or a piece of one stands on both sides of the cut between two texts."""
        end, start = encoded(one)[-self.longest :], encoded(two)[: self.longest]
        return any(at < len(end) < at + len(form) for form, at in self._search.places(end + start))

    def hide(self, name: str) -> str:
        """``name`` without any of the values, nor 8 characters of one in a row. MemPalace makes the
        name of a wing and the id of a drawer from other names, in lower case, with "_" for most of
        what is no letter and cut to a length, so only letters and digits are compared."""
        bare, places = _bare(name)
        spans: List[Tuple[int, int]] = []
        for at in range(len(bare) - _NAMED + 1):
            if bare[at : at + _NAMED] in self._named:
                start = spans.pop()[0] if spans and at <= spans[-1][1] else at
                spans.append((start, at + _NAMED))
        # A word that a phrase shares with a name says nothing of the phrase.
        spans = [
            (places[start], places[end - 1] + 1)
            for start, end in spans
            if end - start >= _LONG_NAMED or says_something(bare[start:end])
        ]
        # And as written, for a value with few letters.
        raw = name.encode("utf-8", "surrogatepass")
        for form, at in self._search.places(raw.lower()):
            start = len(raw[:at].decode("utf-8", "surrogatepass"))
            spans.append((start, start + len(form.decode("utf-8", "surrogatepass"))))
        out, shown = [], 0
        for start, end in sorted(spans):
            if start > shown or not out:
                out += [name[shown:start], HIDDEN]
            shown = max(shown, end)
        return "".join((*out, name[shown:]))
