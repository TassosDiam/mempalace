"""Values looked for in what a store holds, also where only a piece of one is left.

SQLite cuts a text that is longer than a page, a drawer ends in the middle of a key, and the graph
keeps a name in lower case. So a value is looked for in any case, as written and as JSON and the
graph write it, and a long one also by its pieces: a text of many lines by each line, a long line by
windows of 16 characters. A piece that reads as words says nothing and is not looked for.
"""

from __future__ import annotations

import json
import re
from typing import Dict, Iterator, Sequence, Set, Tuple

from .known import _HALF_FROM, _MIN_DISTINCT, _MIN_LENGTH, _PLAIN, _worth_finding
from .samples import _reads_as_words

_WINDOW = 16
_LETTERS = re.compile(rf"(?<![A-Za-z0-9])[A-Za-z]{{{_MIN_LENGTH},}}(?![A-Za-z0-9])")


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
    nor an address. A random value can have letters only, and then it is told by how it reads."""
    if _worth_finding("", text):
        return True
    return any(
        len(set(part)) >= _MIN_DISTINCT and not _PLAIN.fullmatch(part) and not _reads_as_words(part)
        for part in _LETTERS.findall(text)
    )


def _forms(text: str) -> Set[bytes]:
    graph = text.replace("%", "%25").replace("_", "%5F")
    written = (
        text,
        json.dumps(text)[1:-1],
        json.dumps(text, ensure_ascii=False)[1:-1],
        graph,
        graph.replace(" ", "_"),
    )
    return {form.encode("utf-8", "surrogatepass").lower() for form in written}


class Needles:
    """The forms and the pieces of ``values``; what is found is named by its number in them."""

    def __init__(self, values: Sequence[str]):
        self._whole: Dict[bytes, int] = {}
        self._parts: Dict[bytes, Set[int]] = {}
        for i, value in enumerate(values):
            for form in _forms(value):
                self._whole.setdefault(form, i)
            for piece in _pieces(value):
                if says_something(piece):
                    for form in _forms(piece):
                        self._parts.setdefault(form, set()).add(i)
        self.longest = max(map(len, (*self._whole, *self._parts)), default=0)

    def find(self, data: bytes) -> Tuple[Set[int], Set[int]]:
        """The values that stand in ``data`` whole, and those with only a piece there."""
        data = data.lower()
        whole = {i for form, i in self._whole.items() if form in data}
        part: Set[int] = set()
        for form, values in self._parts.items():
            if not values <= whole | part and form in data:
                part |= values
        return whole, part - whole

    def find_in_file(self, path: str, start: int, size: int) -> Tuple[Set[int], Set[int]]:
        """:meth:`find` for the ``size`` bytes from ``start``, and as many more as one value that
        begins in them can need."""
        with open(path, "rb") as handle:
            handle.seek(start)
            return self.find(handle.read(size + self.longest))
