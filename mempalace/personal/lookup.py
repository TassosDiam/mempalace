"""Which name or id of a palace an agent means by what it was shown.

A name that its stand-in does not say has a mark behind it, and an id digits of its own
(:mod:`mempalace.personal.names`). By those it is looked for in what is stored, and then it has to be
one that is shown as the agent wrote it: the mark alone is too short to tell.
"""

from __future__ import annotations

import bisect
from typing import (
    TYPE_CHECKING,
    Callable,
    Dict,
    Iterable,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)

from . import entries as _entries, names as _names
from .opened import Opened
from .spans import HOME, Hit

if TYPE_CHECKING:
    from .mask import Mask
    from .stored import Stored

# How far before its end a name that is not known is looked for in a text.
_LONGEST = 500


class NotFound(Exception):
    """Why a name is not known, as a clause. Holds no name."""


class Known(NamedTuple):
    """A name or an id that is stored, what it is shown as without its mark, and what is hidden."""

    stored: str
    shown: str
    hits: List[Hit]


class Place(NamedTuple):
    """Where a name or an id is in a text, with its mark behind ``end``, and the ``words`` that each
    stand-in in it stands for, by where it begins; ``None`` where the name is not known."""

    start: int
    end: int
    behind: int
    words: Optional[Dict[int, str]]


class Lookup:
    """``stored`` gives what is stored, and is ``None`` where that is somewhere else."""

    def __init__(self, mask: "Mask", stored: Optional[Callable[[], "Stored"]]):
        self._mask, self._stored = mask, stored
        self._read: Dict[str, Set[str]] = {}  # by the digits that they end with

    def expect(self, ids: Iterable[str]) -> None:
        """Finds all of ``ids`` at once. That takes no longer than one of them, which is looked for
        in every id that is stored."""
        digits = {end for end in map(_names.own_digits, ids) if end}
        if len(digits) < 2 or self._stored is None:
            return
        try:
            stored = list(self._stored().ids(digits))
        except Exception:  # each of them says it
            return
        for end in digits:
            self._read[end] = {name for name in stored if name.endswith(f"_{end}")}

    def one(self, shown: str, is_id: bool, forms: Iterable[Tuple[str, str]]) -> Known:
        """The name or the id that ``shown`` is. ``forms`` are the stand-ins in it, each with its
        words."""
        bare, mark = _names.parted(shown)
        digits = _names.own_digits(shown) if is_id else ""
        marked = _names.marker()
        if not digits and marked("") == _names.NO_KEY:
            raise NotFound(
                "it cannot be told which one without the key in redaction.key, which cannot be used"
            )
        if self._stored is None:
            raise NotFound("it is not known here")
        try:
            if digits:
                every = self._read.get(digits)
                if every is None:
                    every = set(self._stored().ids([digits]))
            else:
                of_a_kind = self._stored().ids() if is_id else self._stored().names()
                every = {name for name in of_a_kind if marked(name) == mark}
        except Exception as exc:  # a backend raises what it likes, and can say what it holds
            raise NotFound(
                f"what is stored cannot be read to find it ({type(exc).__name__})"
            ) from None
        # The answer of a call hides what the call opened in more places than another one.
        opened = Opened()
        for form, words in forms:
            opened.add(form, words)
        masks = self._mask, self._mask.after(opened)
        found = [
            known
            for name in every
            if (known := next((k for k in _looks(name, masks) if k.shown == bare), None))
        ]
        if len(found) != 1:
            how = "more than one that is stored is" if found else "nothing that is stored is"
            raise NotFound(f"{how} shown so")
        return found[0]

    def in_text(self, text: str, after: int) -> List[Place]:
        """The names with a mark, and the ids, that end in ``text`` behind ``after``. It goes from the
        last to the first: what looks like the end of one can be in the middle of a longer one."""
        found: List[Place] = []
        places = [(m.start(), m.end(), m.group()) for m in _names.MARK.finditer(text, after)]
        places += [(m.end(), m.end(), m[1]) for m in _names.ID_ENDS.finditer(text, after)]
        known = self._ending({by for *_, by in places}) if places else {}
        nameless, behinds, first = [], [], len(text)
        for end, behind, by in sorted(places, reverse=True):
            if behind > first:
                continue
            there = [one for one in known.get(by, ()) if text.endswith(one.shown, 0, end)]
            if not there:
                nameless.append((end, by))
                continue
            size = max(len(one.shown) for one in there)
            one, *more = {k.stored: k for k in there if len(k.shown) == size}.values()
            first = begins = end - size
            behinds.append(behind)
            words: Optional[Dict[int, str]] = None
            if not more and self._can_be_in_a_text(one):
                words, longer = {}, 0  # what the stand-ins so far have more than their words
                for hit in one.hits:
                    words[begins + hit.start + longer] = one.stored[hit.start : hit.end]
                    longer += len(f"[{hit.name}]") - (hit.end - hit.start)
            found.append(Place(begins, end, behind, words))
        behinds.append(0)
        behinds.reverse()
        for end, by in nameless:
            begins = _token(text, behinds[bisect.bisect(behinds, end) - 1], end)
            if by.startswith("~") or _names.ID_BEGINS.search(text, begins, end):
                found.append(Place(begins, end, end, None))
        return sorted(found, key=lambda place: place.end)

    def _ending(self, ends: Set[str]) -> Dict[str, List[Known]]:
        """What is stored with one of ``ends``, which are marks and the digits of ids."""
        found: Dict[str, List[Known]] = {}
        if self._stored is None:
            return found
        marks = {end for end in ends if end.startswith("~")}
        digits = ends - marks
        marked = _names.marker()

        def take(names: Iterable[str], by: Callable[[str], str]) -> None:
            for name in names:
                end = by(name)
                if end in ends and all(name != one.stored for one in found.get(end, ())):
                    looks = _looks(name, (self._mask,))
                    found.setdefault(end, []).extend(one for one in looks if one.hits)

        try:
            stored = self._stored()
            if marks:
                take(stored.names(), marked)
                if not marks <= found.keys():
                    take(stored.ids(), marked)
            if digits:
                take(stored.ids(digits), _names.own_digits)
        except Exception:  # what is not found stays as it is written, and the answer says so
            pass
        return found

    def _can_be_in_a_text(self, one: Known) -> bool:
        """Whether all that is hidden in the name is put back in a text, and hidden there again."""
        if HOME in {hit.name for hit in one.hits} or any(
            _entries.stand_ins(one.stored, self._mask.entries)
        ):
            return False
        there = self._mask.found(one.stored, names=False)
        return all(
            any(wide.start <= hit.start and hit.end <= wide.end for wide in there)
            for hit in one.hits
        )


def _looks(name: str, masks: Iterable["Mask"]) -> Iterable[Known]:
    """What ``name`` is shown as by each of ``masks``, as a name and with an owner in it to be read."""
    for mask in masks:
        for names in (True, False):
            hits = mask.found(name, names)
            yield Known(name, mask.text(name, names), hits)


def _token(text: str, begins: int, ends: int) -> int:
    """Where the last word of ``text[begins:ends]`` begins."""
    begins = max(begins, ends - _LONGEST)
    while ends > begins and not text[ends - 1].isspace():
        ends -= 1
    return ends
