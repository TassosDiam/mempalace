"""What an agent sees in place of the user's own data.

A form of the personal list is shown as its stand-in, ``[PERSON_1]``, and the home folder as ``~``.
What is stored keeps the real words: :mod:`mempalace.redact_gates` puts what it shows through here,
after it hid the secrets.

A placeholder and a stand-in of this list are never read again, so a text can pass twice: the second
time hides the same, or a little more where two words came together. They are known by their whole
form: a bracket that only begins like one is a text, and a name can stand in it.
"""

from __future__ import annotations

import re
import threading
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .. import paths, redact as _redact
from ..redact_gates import keys_apart
from . import entries as _entries, names as _names, palace_record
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
# A wing, an id or a file in a sentence: a tool joined words with "_", or put it in quotes.
_JOINED = re.compile(r"[\w.-]+")
_QUOTED = re.compile(r"""(?<!\w)'[^'\n]{1,200}'(?!\w)|"[^"\n]{1,200}"|`[^`\n]{1,200}`""")


class Known:
    """What is hidden on this machine: the personal list and the home folder."""

    def __init__(self, entries: _entries.Entries, listed: Listed, homes: Tuple[str, ...]):
        self.entries, self.listed, self.homes = entries, listed, homes
        self.edges = Edges(entries, homes)
        self.marked: _names.Marked = {}


class Mask:
    """One pass over what is shown. ``hidden`` counts what it hid, and ``opened`` is what the call
    that is answered put back (:mod:`mempalace.personal.opened`)."""

    def __init__(self, known: Known, opened: Optional[Opened] = None):
        self._known, self._opened = known, opened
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
        """What the stand-in ``name``, without brackets, stands for."""
        return self._known.listed.form(name)

    def found(self, text: str, names: bool, piece: bool = False) -> List[Hit]:
        """What :meth:`text` would hide, in order."""
        return [hit for hit in self._hits(text, names, piece) if hit.name != _KEPT]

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
            self.hidden += 1
        out.append(text[at:ends])
        return "".join(out)

    def _hits(self, text: str, names: bool, piece: bool, said: bool = False) -> List[Hit]:
        known = self._known
        reads = list(readings(text))
        found = [*known.listed.hits(text, names, reads), *_homes(known.homes, reads)]
        if said:
            is_name = bytearray(len(text))
            joined = (m for m in _JOINED.finditer(text) if "_" in m.group())
            for m in (*joined, *_QUOTED.finditer(text)):
                is_name[m.start() : m.end()] = b"\1" * len(m.group())
            opened = self._opened
            if 1 in is_name or opened is not None:
                found += [
                    hit
                    for hit in known.listed.hits(text, True, reads)
                    if is_name.find(0, hit.start, hit.end) < 0
                    or (opened is not None and opened.is_name(hit.name))
                ]
        if piece:
            found += known.edges.hits(text)
        for m in _redact._KEEP.finditer(text) if "[redacted " in text else ():
            found += known.edges.beside(text, *m.span())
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

    def _left_alone(self, text: str) -> List[Hit]:
        """The placeholders in ``text``, and the stand-ins of this list."""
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
    """A mask for what is said while the list cannot be used: it knows the home folder alone."""
    return Mask(Known({}, Listed({}), paths.home_folders()))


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
    homes = paths.home_folders()
    with _lock:
        known = _cached
        if known is None or known.entries is not personal.entries or known.homes != homes:
            _cached = known = Known(personal.entries, personal.listed, homes)
        return Mask(known, opened)
