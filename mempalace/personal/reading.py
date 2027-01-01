"""How a text is read for personal data: its words, its letters without case or accent, and what
its written escapes stand for.

A name can stand in a text in another writing than its own: after the ``\\n`` of a JSON string, as
``%CE%9C…`` in an address, with its accents as characters of their own. So a text is read more than
once (:func:`readings`): as it is, and with its escapes undone, one layer after the other. Every
reading says where in the text itself a place of it is.
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from html.entities import html5
from typing import Callable, Iterator, List, Optional, Tuple

# A word is a run of letters and digits. An underscore ends one, as in ``maria_lanari``.
WORD = re.compile(r"[^\W_]+")
WORD_STARTS = r"(?<![^\W_])"
WORD_ENDS = r"(?![^\W_])"


class _Folded(dict):
    """A letter without case or accent, one for one, and every final sigma as the other one."""

    def __missing__(self, code: int) -> str:
        char = chr(code)
        bare = unicodedata.normalize("NFD", char.lower())
        bare = "".join(c for c in bare if not unicodedata.combining(c))
        self[code] = folded = {"ς": "σ"}.get(bare, bare) if len(bare) == 1 else char
        return folded


_FOLDED = _Folded()


def fold(text: str) -> str:
    """``text`` without case and accents, every character where it was."""
    return text.lower() if text.isascii() else text.translate(_FOLDED)


# ── Written escapes ──────────────────────────────────────────────────────

_LAYERS = 4  # an address in a JSON string in a JSON string
_ODD = re.compile(r"[\\%&\x1b\u0300-\u036f]")
_ESCAPE = re.compile(
    r"(?P<colour>(?:\x1b|\\e)\[[0-9;]*[A-Za-z])"  # a written \x1b is undone to this first
    r"|(?P<unit>(?<!\\)(?:\\+u[0-9a-fA-F]{4})+)"
    r"|(?P<percent>(?:%[0-9a-fA-F]{2})+)"
    r"|(?P<hex>(?<!\\)(?:\\+x[0-9a-fA-F]{2})+)"
    r"|(?P<octal>(?<!\\)(?:\\+[0-3][0-7]{2})+)"  # git writes the name of a file so
    r"|(?P<control>\\[abefnrtv])"
    r"|(?P<quote>(?<!\\)\\+['\"])"  # repr and JSON
    r"|(?P<entity>&(?:\#[0-9]{1,7}|\#[xX][0-9a-fA-F]{1,6}|[A-Za-z]{2,8});)"
    r"|(?P<accented>[^\W\d_][\u0300-\u036f]+)"
)
_ONE = re.compile(r"(\\+)([ux]?)([0-9a-fA-F]+)")
_Chars = List[Tuple[str, int]]  # characters, each with how much of the text it takes


def _of_bytes(raw: bytes, width: int) -> _Chars:
    """The characters of UTF-8, each byte of which takes ``width``; a blank for one that is none."""
    chars = []
    for char in raw.decode("utf-8", "surrogateescape"):
        if "\udc80" <= char <= "\udcff":
            chars.append((" ", width))
        else:
            chars.append((char, width * len(char.encode("utf-8"))))
    return chars


def _of_rows(piece: str, base: int) -> _Chars:
    """The characters of escapes that each have a row of backslashes before them. JSON in JSON writes
    two, and four in the next one. They are undone together: one by one, some would stay between two
    letters of a word. What is more than such a number is of the text, as in the name of a folder."""
    chars: _Chars = []
    raw, width = bytearray(), 0
    for row, letter, digits in _ONE.findall(piece):
        own = len(row) & -len(row)
        more, taken = len(row) - own, own + len(letter) + len(digits)
        if more or taken != width:
            chars += _of_bytes(bytes(raw), width)
            raw.clear()
        chars += [("\\", 1)] * more
        width = taken
        if letter == "u":
            chars.append((chr(int(digits, base)), width))
        else:
            raw.append(int(digits, base))
    return chars + _of_bytes(bytes(raw), width)


def _of_entity(name: str) -> Optional[str]:
    """What ``&name`` is, with the semicolon in ``name``; ``None`` when it is nothing."""
    if name[0] != "#":
        meant = html5.get(name)
        return meant if meant is None or len(meant) == 1 else " "
    number = int(name[2:-1], 16) if name[1] in "xX" else int(name[1:-1])
    return chr(number) if number <= 0x10FFFF else None


def _meant(kind: Optional[str], piece: str) -> Optional[_Chars]:
    if kind == "percent":
        return _of_bytes(bytes.fromhex(piece.replace("%", "")), 3)
    if kind in ("unit", "hex", "octal"):
        return _of_rows(piece, 8 if kind == "octal" else 16)
    if kind == "entity":
        char = _of_entity(piece[1:])
        return None if char is None else [(char, len(piece))]
    if kind == "accented":
        return [(unicodedata.normalize("NFC", piece)[0], len(piece))]
    if kind == "quote":
        return [(piece[-1], len(piece))]
    return [(" ", len(piece))]


class _Undone:
    """A text with one layer of its escapes undone."""

    def __init__(self, text: str):
        out: List[str] = []
        # From ``_here[i]`` on, a place of this reading is ``_there[i]`` of the text.
        self._here, self._there = [0], [0]
        length = at = 0
        for m in _ESCAPE.finditer(text):
            chars = _meant(m.lastgroup, m.group())
            if chars is None:
                continue
            out.append(text[at : m.start()])
            length += m.start() - at
            at = m.start()
            for char, taken in chars:
                self._here.append(length)
                self._there.append(at)
                out.append(char)
                length, at = length + 1, at + taken
            self._here.append(length)
            self._there.append(at)
        out.append(text[at:])
        self.text = "".join(out)

    def back(self, place: int) -> int:
        i = bisect.bisect_right(self._here, place) - 1
        return self._there[i] + place - self._here[i]


def _itself(place: int) -> int:
    return place


# A text, and where in the one it was made of a place of it is.
Reading = Tuple[str, Callable[[int], int]]


def readings(text: str) -> Iterator[Reading]:
    """``text`` as it is, then with its escapes undone, as long as there are any. Each comes with a
    function that says where in ``text`` a place of it is."""
    back: Callable[[int], int] = _itself
    yield text, back
    for _ in range(_LAYERS):
        undone = _Undone(text) if _ODD.search(text) else None
        if undone is None or undone.text == text:
            return
        text, back = undone.text, _through(undone.back, back)
        yield text, back


def _through(inner: Callable[[int], int], outer: Callable[[int], int]) -> Callable[[int], int]:
    return lambda place: outer(inner(place))
