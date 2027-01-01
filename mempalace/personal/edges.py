"""A part of a value at the edge of a piece of text.

A drawer is often a piece of a longer text, and where it was cut can lie inside a name: one piece ends
in "Kostas Vr", and the next begins with "en". So the first and the last words of a piece are also
looked for as a part of a form: three letters or digits of one and more, two numbers of an address,
and the name of the home folder. One or two letters stay, and a whole word that is also the end or the
beginning of a name is hidden with them. It has a rank of its own, for it need not have been cut.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Callable, Dict, Iterator, List, Mapping, NamedTuple, Sequence, Tuple

from .listed import EXACT, IPV4, spelled, stand_in, stem
from .reading import WORD, fold, readings
from .spans import HOME, Hit

_LEAST = 3
# A whole form of the same width says more, and of the parts of one those that end with a word.
OF_WORDS, OF_A_PART = 3, 4
# How much of a text can hold a part of a form, every letter of which is written as six.
_REACH = 1_300
_NEAR = 200  # and how much beside a placeholder, of which a text can hold thousands
_GAP = re.compile(r"\s+|[\W_]{1,3}")
_IN_ADDRESS = re.compile(r"[._-]")
_JOINED = re.compile(r"[_-]{1,3}")


class _Form(NamedTuple):
    name: str
    words: Tuple[str, ...]
    marks: Tuple[str, ...]  # before each word, and after the last
    exact: bool
    address: bool


def _of(text: str) -> Tuple[List[str], List[str], List[int]]:
    """The words of ``text``, the marks before each and after the last, and where the words begin."""
    words, marks, starts, at = [], [], [], 0
    for m in WORD.finditer(text):
        words.append(m.group())
        marks.append(text[at : m.start()])
        starts.append(m.start())
        at = m.end()
    return words, [*marks, text[at:]], starts


def _same(one: str, other: str, exact: bool) -> bool:
    return one == other or (not exact and stem(one) == stem(other))


def _begins(part: str, word: str, exact: bool) -> bool:
    return word.startswith(part)


def _ends(part: str, word: str, exact: bool) -> bool:
    if word.endswith(part):
        return True
    body = stem(part)
    return not exact and body != part and len(body) > 2 and stem(word).endswith(body)


class Edges:
    """The forms of a list and the home folder, by what a piece can end or begin with."""

    def __init__(self, entries: Mapping[str, Sequence[str]], homes: Sequence[str] = ()):
        self._first: Dict[str, List[_Form]] = {}
        self._last: Dict[str, List[_Form]] = {}
        self._longest = 0
        self._homes = [home for home in homes if re.search(r"[/\\].*[/\\]", home)]
        for entry, forms in entries.items():
            for number, form in enumerate(forms, 1):
                self.add(stand_in(entry, number), form)

    def add(self, name: str, form: str) -> None:
        exact = form.startswith(EXACT)
        text = unicodedata.normalize("NFC", spelled(form))
        words, marks, _ = _of(text if exact else fold(text))
        if not words:
            return
        row = _Form(name, tuple(words), tuple(marks), exact, bool(IPV4.fullmatch(text)))
        self._longest = max(self._longest, len(words))
        for table, word in ((self._first, words[0]), (self._last, words[-1])):
            for key in _keys(word, table is self._last):
                table.setdefault(key, []).append(row)

    def hits(self, text: str) -> Iterator[Hit]:
        """A part of a value that ``text`` begins with, and one that it ends with."""
        for read, back in readings(text[:_REACH]):
            for start, end, name, rank in self._at_the_start(read):
                yield Hit(back(start), back(end), name, rank)
        shift = max(0, len(text) - _REACH)
        for read, back in readings(text[shift:]):
            for start, end, name, rank in self._at_the_end(read):
                yield Hit(shift + back(start), shift + back(end), name, rank)

    def beside(self, text: str, start: int, end: int) -> Iterator[Hit]:
        """What touches the placeholder at ``start`` to ``end`` and is the rest of a value: the secret
        that was there took a part of it, as in "http://a:name@host" where "name@host" is listed."""
        for read, back in readings(text[end : end + _NEAR]):
            for begins, ends, name, _ in self._at_the_start(read):
                if begins == 0:
                    yield Hit(end, end + back(ends), name, OF_A_PART)
        at = max(0, start - _NEAR)
        before = text[at:start]
        if before and not before[-1].isspace():
            for read, back in readings(before):
                for begins, _, name, _ in self._at_the_end(read):
                    yield Hit(at + back(begins), start, name, OF_A_PART)

    def _at_the_end(self, read: str) -> Iterator[Tuple[int, int, str, int]]:
        for home in self._homes:
            # From one letter of its name on. The whole of it is found anywhere.
            for length in range(len(home) - 1, _name_at(home), -1):
                start = len(read) - length
                if read.endswith(home[:length]) and not re.search(r"[\w.~-]\Z", read[:start]):
                    yield start, len(read), HOME, OF_A_PART
                    break
        words, marks, starts = _of(read)
        for count, form, rank in self._parts(words, marks, self._first, _begins, False):
            yield starts[-count], len(read.rstrip()), form.name, rank

    def _at_the_start(self, read: str) -> Iterator[Tuple[int, int, str, int]]:
        for home in self._homes:
            name = _name_at(home)
            for begins in range(1, max(name + 1, len(home) - _LEAST + 1)):
                end = len(home) - begins
                if read.startswith(home[begins:]) and read[end : end + 1] in ("", "/", "\\"):
                    yield 0, end, HOME, OF_A_PART
                    break
        words, marks, starts = _of(read)
        # Seen from the end of the form, so that both sides are read by the same rules.
        for count, form, rank in self._parts(words[::-1], marks[::-1], self._last, _ends, True):
            start = len(read) - len(read.lstrip())
            yield start, starts[count - 1] + len(words[count - 1]), form.name, rank

    def _parts(
        self,
        words: Sequence[str],
        marks: Sequence[str],
        table: Dict[str, List[_Form]],
        is_part: Callable[[str, str, bool], bool],
        mirrored: bool,
    ) -> Iterator[Tuple[int, _Form, int]]:
        """Each form that the last words of a text are the first part of, how many words of it, and
        the rank of that. ``mirrored`` is the same for the start of a text, with everything from back
        to front."""
        if not words or not table:
            return
        folded = [fold(word) for word in words[-self._longest :]]
        for count in range(1, len(folded) + 1):
            for key in _keys(folded[-count], mirrored):
                for form in table.get(key, ()):
                    rank = self._is_a_part(form, count, words, folded, marks, is_part, mirrored)
                    if rank:
                        yield count, form, rank

    @staticmethod
    def _is_a_part(form, count, words, folded, marks, is_part, mirrored) -> int:
        """The rank of the last ``count`` words as a part of ``form``; 0 when they are none. All that
        is there of an address can be whole numbers, and still be cut."""
        whole = form.words[::-1] if mirrored else form.words
        between = form.marks[::-1] if mirrored else form.marks
        if count > len(whole) or (form.address and count < 2):
            return 0
        there = (words if form.exact else folded)[-count:]
        if sum(map(len, there)) < _LEAST:
            return 0
        cut, of = there[-1], whole[count - 1]
        complete = _same(cut, of, form.exact)
        if complete and count == len(whole) and (cut == of or not of.startswith(cut)):
            return 0  # all of it, which is found anywhere
        if not complete and not is_part(cut, of, form.exact):
            return 0
        if any(not _same(a, b, form.exact) for a, b in zip(there[:-1], whole)):
            return 0
        gaps = marks[len(marks) - count : -1]
        if any(not (_IN_ADDRESS if form.address else _GAP).fullmatch(gap) for gap in gaps):
            return 0
        # A mark at the very edge is one of the form's, or what a path or a wing has for it, after a
        # word that is there whole.
        loose = marks[-1].strip()
        if loose and not (
            complete
            and (between[count].strip() == loose or _JOINED.fullmatch(marks[-1]) is not None)
        ):
            return 0
        are_words = complete and not form.address and count < len(whole)
        return OF_WORDS if are_words else OF_A_PART


def _name_at(home: str) -> int:
    """Where the name of the folder begins in its path."""
    return max(home.rfind("/"), home.rfind("\\")) + 1


def _keys(word: str, mirrored: bool) -> List[str]:
    """What the first word of a form, or with ``mirrored`` its last, is looked up by: two letters, for
    a word can be cut, and two more without its ending."""
    word = fold(word)
    if not mirrored:
        return [word[:2]]
    return list(dict.fromkeys((word[-2:], stem(word).rstrip("*")[-2:])))
