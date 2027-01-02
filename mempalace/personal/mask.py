"""What an agent sees in place of the user's own data.

A form of the personal list is shown as its stand-in, ``[PERSON_1]``, and the home folder as ``~``.
What a rule knows by its form is shown as ``[EMAIL_c5658306]`` (:mod:`mempalace.personal.rules`).
What is stored keeps the real words: :mod:`mempalace.redact_gates` puts what it shows through here,
after it hid the secrets.

A placeholder and a stand-in of this list or of a rule are never read again, so a text can pass twice: the second
time hides the same, or a little more where two words came together. They are known by their whole
form: a bracket that only begins like one is a text, and a name can stand in it.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Optional, Tuple

from .. import paths, redact as _redact
from ..redact_gates import keys_apart
from . import entries as _entries, given, names as _names, palace_record, rules
from .edges import Edges
from .fields import (
    FIELDS,
    FILE,
    KEYED_BY_NAMES,
    MAY_BE_A_REPOSITORY,
    NAMES,
    OTHER,
    PIECES,
    SAID,
    has_pieces,
    kind_of,
)
from .listed import Listed
from .opened import Opened
from .reading import Reading, readings
from .spans import HOME, Hit, widest

_KEPT = ""  # the name of a place that is left as it is
# How many values in a row can touch each other. Each time takes as long as the text.
_ROUNDS = 4
_REACH = 400  # as far as one reaches, with each letter of it written as an escape
_TOUCHES = re.compile(r"[\w:@%+\-]")
# A wing, an id or a file in a sentence: a tool joined words with "_", or put it in quotes.
_JOINED = re.compile(r"[\w.-]+")
_QUOTED = re.compile(r"""(?<!\w)'[^'\n]{1,200}'(?!\w)|"[^"\n]{1,200}"|`[^`\n]{1,200}`""")


class Known:
    """What is hidden on this machine: the personal list, the home folder, and what the rules find
    that are not ``off``."""

    def __init__(
        self,
        entries: _entries.Entries,
        listed: Listed,
        homes: Tuple[str, ...],
        off: FrozenSet[str] = frozenset(),
    ):
        self.entries, self.listed, self.homes, self.off = entries, listed, homes, off
        self.edges = Edges(entries, homes)
        self.marked: _names.Marked = {}


class Mask:
    """One pass over what is shown. ``hidden`` counts what it hid, and ``opened`` is what the call
    that is answered put back (:mod:`mempalace.personal.opened`)."""

    def __init__(self, known: Known, opened: Optional[Opened] = None):
        self._known, self._opened = known, opened
        self._called: Optional[rules.Called] = None
        self.marks = True  # behind the names that take one; for whoever gives a name to a tool
        self.hidden = 0

    @property
    def entries(self) -> _entries.Entries:
        return self._known.entries

    @property
    def homes(self) -> Tuple[str, ...]:
        return self._known.homes

    @property
    def marked(self) -> _names.Marked:
        """Which names that were shown have a mark."""
        return self._known.marked

    def after(self, opened: Opened) -> "Mask":
        """A mask for the answer of a call that put ``opened`` back."""
        return Mask(self._known, opened)

    def form(self, name: str) -> Optional[str]:
        """What the stand-in ``name``, without brackets, stands for, as far as that is known."""
        words = self._known.listed.form(name)
        return given.value(name) if words is None else words

    def found(self, text: str, names: bool, piece: bool = False, alone: bool = False) -> List[Hit]:
        """What :meth:`text` would hide, in order. With ``alone`` only what would be hidden wherever
        ``text`` is cut, as long as that is beside no value (:mod:`mempalace.personal.cutting`)."""
        hits = self._hits(text, names, piece, alone=alone)
        return [hit for hit in hits if hit.name != _KEPT]

    # ── A text ──

    def text(self, text: str, names: bool = False, piece: bool = False, said: bool = False) -> str:
        """All of ``text``; the same object when there is nothing in it. ``names`` says that it is a
        name or an id, and ``piece`` that it is one of a drawer, which can have been cut from a longer
        one and is shown the same whatever the call opened. ``said`` says that this package wrote it,
        so what has a "_" in it or stands in quotes is a name too."""
        hits = self._hits(text, names, piece, said)
        return self._shown(text, hits, 0, len(text)) if hits else text

    def name(self, name: str, kind: str, repository: bool = False) -> str:
        """All of a ``name``, or an id, so that it finds its own when it is given to a tool
        (:mod:`mempalace.personal.names`). ``kind`` is one of :mod:`mempalace.personal.fields`, and
        ``repository`` says that an owner in it is to be read."""
        hits = self._hits(name, not repository, False)
        seen = self._shown(name, hits, 0, len(name)) if hits else name
        if seen == name:
            return name
        if kind == FILE or not self.marks:
            return seen
        return _names.shown(self, name, seen, kind)

    def first(self, text: str, length: int, piece: bool = False) -> str:
        """What the first ``length`` characters of ``text`` become. A value that the cut falls in is
        there as its whole stand-in."""
        hits = [hit for hit in self._hits(text, False, piece) if hit.start < length]
        return self._shown(text, hits, 0, length)

    def last(self, text: str, length: int, piece: bool = False, said: bool = False) -> str:
        """:meth:`first` for the last ``length`` characters."""
        begins = max(0, len(text) - length)
        hits = [hit for hit in self._hits(text, False, piece, said) if hit.end > begins]
        return self._shown(text, hits, begins, len(text))

    def _shown(self, text: str, hits: Iterable[Hit], begins: int, ends: int) -> str:
        out, at = [], begins
        for hit in hits:
            out.append(text[at : hit.start])
            at = hit.end
            if hit.name == _KEPT:
                out.append(text[hit.start : hit.end])
                continue
            out.append(HOME if hit.name == HOME else f"[{hit.name}]")
            rules.remember(hit.name, text[hit.start : hit.end])
            self.hidden += 1
        out.append(text[at:ends])
        return "".join(out)

    def _hits(
        self, text: str, names: bool, piece: bool, said: bool = False, alone: bool = False
    ) -> List[Hit]:
        known = self._known
        reads = list(readings(text))
        found = self._of_the_list(text, names, piece, reads)
        found += _homes(known.homes, reads)
        by_rules = list(rules.hits(text, names, reads, self._call, known.off, alone))
        if piece:
            by_rules += rules.cut_hits(text, self._call, known.off)
        found += by_rules
        found += self._beside(text, by_rules, names, piece, alone)
        if said:
            is_name = bytearray(len(text))
            joined = (m for m in _JOINED.finditer(text) if "_" in m.group())
            for m in (*joined, *_QUOTED.finditer(text)):
                is_name[m.start() : m.end()] = b"\1" * len(m.group())
            opened = self._opened
            if 1 in is_name or opened is not None:
                found += [
                    hit
                    for hit in (
                        *known.listed.hits(text, True, reads),
                        *rules.hits(text, True, reads, self._call, known.off),
                    )
                    if is_name.find(0, hit.start, hit.end) < 0
                    or (opened is not None and opened.is_name(hit.name))
                ]
        # A drawer shows the same text whatever a call opened: an agent writes it back.
        if self._opened is not None and not piece:
            found += self._opened.hits(text, reads, said)
        if not found:
            return found
        kept = self._left_alone(text)
        if kept:
            taken = bytearray(len(text))
            for hit in kept:
                taken[hit.start : hit.end] = b"\1" * (hit.end - hit.start)
            found = [hit for hit in found if taken.find(1, hit.start, hit.end) < 0]
        return sorted([*widest(found, len(text)), *kept])

    def _of_the_list(
        self, text: str, names: bool, piece: bool, reads: Optional[List[Reading]] = None
    ) -> List[Hit]:
        """The forms of the list in ``text``, and the parts of one where it or a value was cut."""
        return [*self._known.listed.hits(text, names, reads), *self._parts(text, piece)]

    def _parts(self, text: str, piece: bool) -> List[Hit]:
        edges = self._known.edges
        found = list(edges.hits(text)) if piece else []
        for m in _redact._KEEP.finditer(text) if "[redacted " in text else ():
            found += edges.beside(text, *m.span())
        return found

    def _beside(
        self, text: str, hits: List[Hit], names: bool, piece: bool, alone: bool
    ) -> List[Hit]:
        """What touches one of ``hits``, and is a word of its own once that is hidden: a name of the
        list, or another value."""
        known, found, apart = self._known, [], text
        for _ in range(_ROUNDS):
            # Of two that overlap only the one that is hidden is gone.
            apart, places = _without_those_that_touch(apart, widest(hits, len(text)))
            if not places:
                break
            touching, hits = {at for place in places for at in place}, []
            # To a pattern it can be a part of the same with a mark between them too.
            near = {at + step for at in touching for step in (-1, 0, 1)}
            for begins, ends in _around(places, len(text)):
                part = apart[begins:ends]
                reads = list(readings(part))
                of_list = known.listed.hits(part, names, reads)
                by_rules = rules.hits(part, names, reads, self._call, known.off, alone)
                for some, edges in ((of_list, touching), (by_rules, near)):
                    for start, end, name, rank in some:
                        hit = Hit(begins + start, begins + end, name, rank)
                        if hit.start in edges or hit.end in edges:
                            hits.append(hit)
            found += hits
        return found if apart is text else [*found, *self._parts(apart, piece)]

    def _call(self, kind: str, value: str) -> str:
        if self._called is None:
            self._called = rules.caller()
        return self._called(kind, value)

    def _left_alone(self, text: str) -> List[Hit]:
        """The placeholders in ``text``, and the stand-ins of this list and of the rules."""
        if "[" not in text:
            return []
        kept = [Hit(*m.span(), _KEPT) for m in _redact._KEEP.finditer(text)]
        return kept + [Hit(*m.span(), _KEPT) for m in _entries.stand_ins(text, self._known.entries)]

    # ── An answer ──

    def value(self, value: Any) -> Any:
        """``value`` with every string in it read, each as the key it is under says
        (:mod:`mempalace.personal.fields`); the same object when nothing changed."""
        return self._under("", value, piece=False, named_keys="")

    def _under(self, key: str, value: Any, piece: bool, named_keys: str) -> Any:
        """``named_keys`` says which kind of names the keys of a record in ``value`` are, if any."""
        if isinstance(value, str):
            if key in NAMES:
                return self.name(value, kind_of(key), key in MAY_BE_A_REPOSITORY and "/" in value)
            return self.text(value, piece=piece and key in PIECES, said=key in SAID)
        if isinstance(value, dict):
            return self._record(value, named_keys or KEYED_BY_NAMES.get(key, ""))
        if isinstance(value, (list, tuple)):
            # A record in a list has fields, whatever the list is called.
            out = [
                self._record(item, "")
                if isinstance(item, dict)
                else self._under(key, item, piece, named_keys)
                for item in value
            ]
            if all(a is b for a, b in zip(out, value)):
                return value
            # A changed tuple comes back as a plain one: a subclass may not rebuild from one iterable.
            return tuple(out) if isinstance(value, tuple) else out
        return value

    def _record(self, value: Dict[Any, Any], named_keys: str) -> Any:
        piece = has_pieces(value)
        out, names = {}, {}
        for key, item in value.items():
            is_text = isinstance(key, str)
            if is_text and (named_keys or key not in FIELDS):
                shown = self.name(key, named_keys or OTHER)
                if shown is not key:
                    names[key] = shown
            under = OTHER if named_keys else ""
            out[key] = self._under(key if is_text else "", item, piece, under)
        if names:
            names = keys_apart(value, names)
            return {names.get(key, key): item for key, item in out.items()}
        return value if all(out[key] is value[key] for key in value) else out


def _without_those_that_touch(text: str, hits: Iterable[Hit]) -> Tuple[str, List[Tuple[int, int]]]:
    """``text`` with a blank for each letter of those ``hits`` that something touches, a letter or a
    mark that can be a part of a value, and where they are."""
    pieces, places, at = [], [], 0
    for start, end, *_ in sorted(hits):
        beside = text[max(0, start - 1) : start], text[end : end + 1]
        if start >= at and any(map(_TOUCHES.match, beside)):
            pieces += text[at:start], " " * (end - start)
            places.append((start, end))
            at = end
    return ("".join((*pieces, text[at:])), places) if places else (text, places)


def _around(places: Iterable[Tuple[int, int]], length: int) -> Iterator[Tuple[int, int]]:
    """The parts of a text that hold all that can touch one of ``places``. They do not overlap, so
    together they are no longer than it."""
    begins = ends = 0
    for start, end in places:
        if start - _REACH > ends:
            if ends:
                yield begins, ends
            begins = start - _REACH
        ends = min(length, end + _REACH)
    yield begins, ends


def _homes(homes: Iterable[str], reads: Iterable[Reading]) -> List[Hit]:
    return [
        Hit(back(m.start()), back(m.end()), HOME)
        for home in homes
        for read, back in reads
        if home in read
        for m in paths.whole_folder(home).finditer(read)
    ]


# ── Of this installation ─────────────────────────────────────────────────


def without_a_list() -> Mask:
    """A mask for what is said while the list, or a setting, cannot be used: it knows the home folder
    and every rule."""
    return Mask(Known({}, Listed({}), paths.home_folders()))


def of_the_rules() -> Mask:
    """A mask that hides what the rules find, and nothing of the list."""
    return Mask(Known({}, Listed({}), (), rules.off()))


_lock = threading.Lock()
_cached: Optional[Known] = None


def current(opened: Optional[Opened] = None) -> Mask:
    """A mask with the list of this installation, read again when the file changes. Raises
    :class:`~mempalace.redact.PersonalListUnavailable` when the list cannot be used, or is shorter
    than the palace knows it: what it hid before would be shown."""
    global _cached
    try:
        personal = _entries.current()
    except _entries.PersonalListUnusable as exc:
        why = f"the {exc}"
    else:
        why = palace_record.check(personal.entries)
    if why:
        raise _redact.PersonalListUnavailable(why)
    homes, off = paths.home_folders(), rules.off()
    with _lock:
        known = _cached
        is_same = known is not None and known.entries is personal.entries
        if not is_same or (known.homes, known.off) != (homes, off):
            _cached = known = Known(personal.entries, personal.listed, homes, off)
        return Mask(known, opened)
