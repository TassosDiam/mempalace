"""The way back: what an agent gives a tool with a stand-in in it, with the real words in its place.

Each tool says beside its schema what its arguments hold (``holds`` in ``TOOLS``), and each kind has
its own way back:

* ``text`` is opened wherever the words would be hidden again in what is stored. In ``x[PERSON_1]y``
  they would be shown, so there the stand-in stays, and the answer says so.
* ``query`` is opened by the search itself (:func:`question`), after all that cuts it or counts it.
* ``name`` is that of a wing, a room, an agent or an entity. One that cannot be opened stops the
  call, for it would be looked for, or stored, as somebody else.
* ``id`` stops it too: what an id is made of cannot be told from how it is shown.
* ``path`` is the place of a file, where ``~`` is the home folder.
* ``exact`` is never opened: its checksum is of what was given.
* ``over`` is put in the place of stored words. The list does not say which case of a name those
  had, so it stops the call.
* ``plain`` holds no name: a date, a number, a choice.
* ``fields`` is an object, or a list of them, and each field says it for itself.

An argument that says nothing is taken for a plain one. Whoever hid the names opens them, so a session
with a hub sends them as they are.
"""

from __future__ import annotations

import bisect
import itertools
import json
import re
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)

from .. import paths, redact as _redact
from ..redact import PersonalListUnavailable
from . import entries as _entries, mask as _mask
from .reading import readings

TEXT, QUERY, NAME, ID = "text", "query", "name", "id"
PATH, EXACT, OVER, PLAIN, FIELDS = "path", "exact", "over", "plain", "fields"
KINDS = frozenset((TEXT, QUERY, NAME, ID, PATH, EXACT, OVER, PLAIN, FIELDS))

# A question and an entity take a stand-in without its brackets too: people leave them out.
_WITHOUT_BRACKETS = frozenset(["entity"])
_BARE = re.compile(r"(?<!\w)([A-Z]+_[0-9]+(?:\.[0-9]+)?)(?!\w)")
# One that a rule gave, for a value that is in no list.
_OF_A_RULE = re.compile(r"[A-Z]+_[0-9a-f]{8}")
_WORD = re.compile(r"[^\W_]{3,}")
# How often a text is read again after some of it was closed. Each time takes as long as the text.
_ROUNDS = 4


class NotOpened(Exception):
    """Why a call is not run: it would store something else than what was meant, or look for it.
    Holds no name."""


class _StandIn(NamedTuple):
    start: int
    end: int
    shown: str
    words: Optional[str]  # what it stands for; None where that is not known


class Arguments:
    """The way back for the arguments of one call. ``opened`` is what it opened, the words under each
    stand-in, and ``kept`` what stays as it is written."""

    def __init__(self, holds: Mapping[str, str], writes: bool):
        self._kinds = {
            name: kind for kind, names in holds.items() if kind != FIELDS for name in names.split()
        }
        self._writes = writes
        self._read = False
        self._known: Optional[_mask.Mask] = None  # stays None where the list cannot be used
        self.opened: Dict[str, str] = {}
        self.names: Set[str] = set()  # those of ``opened`` that were a name, or in one
        self.kept: Dict[str, None] = {}

    # ── Any value ──

    def of(self, arguments: Mapping[str, Any]) -> Any:
        """``arguments`` with what they hold opened; the same object when nothing is."""
        return self._record(arguments, "", None)

    def _record(self, value: Mapping[str, Any], where: str, kind: Optional[str]) -> Any:
        """``where`` is the argument, and ``kind`` what it holds: all that is in it holds the same,
        but for its keys, which stay. Without a ``kind`` each field is one of its own."""
        out = {}
        for key, item in value.items():
            inner = where if kind else f"{where}.{key}" if where else str(key)
            if isinstance(key, str):
                self._string(key, inner, EXACT if kind else PLAIN)
            out[key] = self._value(item, inner, kind or self._kinds.get(inner))
        return value if all(out[key] is value[key] for key in value) else out

    def _value(self, value: Any, where: str, kind: Optional[str]) -> Any:
        if isinstance(value, str):
            return self._string(value, where, kind or PLAIN)
        if isinstance(value, dict):
            return self._record(value, where, kind)
        if isinstance(value, (list, tuple)):
            out = [self._value(item, where, kind) for item in value]
            return value if all(a is b for a, b in zip(out, value)) else out
        return value

    # ── A text of each kind ──

    def _string(self, text: str, where: str, kind: str) -> str:
        if kind == PATH and (text == "~" or text.startswith("~/")):
            text = next(iter(paths.home_folders()), "~") + text[1:]
        found = self._stand_ins(text, where in _WITHOUT_BRACKETS)
        if not found:
            return text
        first = found[0].shown
        if self._known is None:
            if self._writes:
                raise NotOpened(f"'{where}' holds {first}, and the list of names cannot be read")
            return text
        if kind == TEXT:
            out, done = self._placed(text, found, names=False)
            self._keep(one for one in found if one not in done)
            return out
        if kind in (NAME, PATH):
            return self._whole(text, where, found, kind == NAME)
        if kind == ID:
            raise NotOpened(
                f"'{where}' is an id, and {first} in it stands for a part that is hidden from "
                "agents, so nothing can be found by it as it is shown"
            )
        if self._writes and kind != EXACT:
            why = (
                "and mempalace_update_drawer cannot tell how the name is written in the drawer"
                if kind == OVER
                else "and takes no name"
            )
            raise NotOpened(f"'{where}' holds {first}, {why}")
        self._keep(found)
        return text

    def _whole(self, text: str, where: str, found: List[_StandIn], is_name: bool) -> str:
        """A name or a path, all of it opened."""
        for one in found:
            if one.words is None:
                raise NotOpened(f"'{where}' holds {one.shown}, which stands for nothing known here")
        glued = NotOpened(
            f"'{where}' holds {found[0].shown}, which can only be put back where it is a word of "
            "its own"
        )
        if not text.isprintable():
            raise glued
        # The owner of a repository is shown in a text, and "owner/name" can be one of those.
        out, done = self._placed(text, found, names=is_name and "/" not in text)
        if len(done) < len(found):
            raise glued
        if is_name:
            # The tools write a name in a way of their own, and answer with that.
            there = [hit.name for hit in self._mask.found(out, names=True)]
            for spelled in _spellings(out):
                if [hit.name for hit in self._mask.found(spelled, names=True)] != there:
                    raise glued
            self.names.update(one.shown for one in found)
        return out

    def question(self, text: str) -> str:
        """What is looked for when ``text`` is asked."""
        found = self._stand_ins(text, bare=True)
        return text if self._known is None else self._placed(text, found, names=False)[0]

    def _keep(self, found: Iterable[_StandIn]) -> None:
        if self._writes:
            self.kept.update((one.shown, None) for one in found)

    # ── The stand-ins in a text ──

    @property
    def _mask(self) -> _mask.Mask:
        assert self._known is not None
        return self._known

    def _stand_ins(self, text: str, bare: bool = False) -> List[_StandIn]:
        """What in ``text`` is written as one, but for what is no name here, as ``[RFC_3]``."""
        if "[" not in text and not (bare and "_" in text):
            return []
        if not self._read:
            self._read = True
            try:
                self._known = _mask.current()
            except PersonalListUnavailable:
                pass
        mask, found = self._known, []
        for m in _entries.stand_ins(text, None):
            if mask is None or m[1] in mask.entries or _is_like_one(m[1], mask.entries):
                words = mask.form(m.group()[1:-1]) if mask is not None else None
                found.append(_StandIn(*m.span(), m.group(), words))
        if bare and mask is not None:
            inside = {one.start + 1 for one in found}
            for m in _BARE.finditer(text):
                words = mask.form(m[1])
                if words is not None and m.start() not in inside:
                    found.append(_StandIn(*m.span(), f"[{m[1]}]", words))
            found.sort(key=lambda one: one.start)
        return found

    def _placed(self, text: str, found: List[_StandIn], names: bool) -> Tuple[str, List[_StandIn]]:
        """``text`` with the words of each stand-in that would be hidden again, and which those are.
        All of them are tried together and read once, so it takes as long as the text."""
        left = _apart(text, found)
        for _ in range(_ROUNDS if left else 0):
            good = left
            # An error can hold it as it is in quotes, where a line break is a letter.
            for write, quote in ((str, ""), (_in_quotes, '"'), (_as_repr, "'")):
                shown = self._hidden(text, left, names, write, quote)
                good = [one for one in good if one in shown]
            if good == left:
                self.opened.update((one.shown, one.words or "") for one in left)
                return "".join(_pieces(text, left, str)), left
            left = good
        return text, []

    def _hidden(
        self,
        text: str,
        left: List[_StandIn],
        names: bool,
        write: Callable[[str], str],
        quote: str,
    ) -> Set[_StandIn]:
        """Which of ``left`` are hidden in ``text`` when all of them are opened."""
        pieces = _pieces(text, left, write)
        pieces[0], pieces[-1] = quote + pieces[0], pieces[-1] + quote
        whole = "".join(pieces)
        ends = list(itertools.accumulate(map(len, pieces)))
        hits = self._mask.found(whole, names)
        starts = [hit.start for hit in hits]
        hidden = set()
        for one, begins, end in zip(left, ends[::2], ends[1::2]):
            i = bisect.bisect_right(starts, begins) - 1
            if i >= 0 and hits[i].end >= end:
                hidden.add(one)
        # The secrets are taken out before it is stored, and one can be a part of a value: in
        # "http://a:name@host" the name is a password.
        with _redact.reading():
            clean = _redact.redact(whole)
        if clean == whole:
            return hidden
        torn = set()
        for words in {one.words or "" for one in left}:
            lost = {whole.count(word) - clean.count(word) for word in _WORD.findall(words)}
            if len(lost) > 1:
                torn.add(words)
        return {one for one in hidden if one.words not in torn}


def _pieces(text: str, opened: List[_StandIn], write: Callable[[str], str]) -> List[str]:
    """What is before each of ``opened`` and its words, in turn, and what is after the last."""
    pieces: List[str] = []
    at = 0
    for one in opened:
        pieces += (write(text[at : one.start]), write(one.words or ""))
        at = one.end
    return [*pieces, write(text[at:])]


def _in_quotes(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)[1:-1]


def _as_repr(text: str) -> str:
    return repr('"' + text)[2:-1]  # with the other quote in it, it escapes this one


def _apart(text: str, found: List[_StandIn]) -> List[_StandIn]:
    """Those of ``found`` that have no letter beside them when every escape in ``text`` is undone. It
    takes that to read the words where they are written as escapes too, as in JSON."""
    if not found:
        return found
    *_, (read, back) = readings(text)
    beside = {
        back(m.start()): (read[max(0, m.start() - 1) : m.start()], read[m.end() : m.end() + 1])
        for m in (*_entries.stand_ins(read, None), *_BARE.finditer(read))
    }

    def is_apart(one: _StandIn) -> bool:
        if one.start not in beside or not one.words:
            return False
        before, after = beside[one.start]
        glued = before.isalnum() and one.words[0].isalnum()
        return not glued and not (after.isalnum() and one.words[-1].isalnum())

    return [one for one in found if is_apart(one)]


def _is_like_one(name: str, entries: Iterable[str]) -> bool:
    """Whether ``name`` is written as a stand-in that an agent can have from somewhere else."""
    kind = name.rpartition("_")[0]
    return bool(_OF_A_RULE.fullmatch(name)) or any(
        entry.rpartition("_")[0] == kind for entry in entries
    )


def _spellings(name: str) -> Tuple[str, ...]:
    from ..config import normalize_wing_name
    from ..knowledge_graph import canonical_entity_name

    return normalize_wing_name(name), canonical_entity_name(name)
