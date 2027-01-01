"""How the name of a wing, a room, an agent or an entity is shown when a part of it is hidden.

Two names can hold the same form of the list, as the wings ``Kostas Vren`` and ``kostas-vren`` do, and
an agent that was shown one of them as ``[PERSON_1]`` has to find that one again. So a name that the
stand-in alone does not bring back is shown with a mark behind it, ``[PERSON_1]~7bf0``, by which it is
found in what is stored (:mod:`mempalace.personal.stored`). The mark is made of the whole name with
the key of this machine: without that key nobody can try names against it, and a name keeps its mark
whatever else the palace holds.

Whether the stand-in alone brings a name back depends on how the tools write that kind of name
(:func:`mempalace.personal.fields.kind_of`). Most names have no mark, since the tools wrote them.

An id that ends with digits of its own has no mark either. It is found by those digits.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import TYPE_CHECKING, Callable, Dict, Tuple

from .. import redact as _redact
from .fields import AGENT, ENTITY, ID, WING

if TYPE_CHECKING:
    from .mask import Mask

NO_KEY = "~?"  # instead of a mark, where the key cannot be used
MARK = re.compile(r"~(?:[0-9a-f]{4}|\?)(?![\w?])")
_LAST = re.compile(f"(?s:(.+)){MARK.pattern}\\Z")
# An id as this package makes them. What comes before the last digits is made of names.
_MADE = r"(?:drawer|diary|closet|hallway|task|t)_"
_DIGITS = r"_([0-9a-f]{8,64}(?:_(?:chunk_)?[0-9]+)?)"
_OWN_ID = re.compile(rf"{_MADE}(?s:.+){_DIGITS}\Z")
# The same in a text, where only the end of one is clear: what it is made of can have blanks.
ID_BEGINS = re.compile(rf"(?<!\w){_MADE}")
ID_ENDS = re.compile(rf"{_DIGITS}(?!\w)")
# How many names are remembered, each with whether it needs a mark.
_KEPT = 20_000

Marked = Dict[Tuple[str, str, str], bool]


def marker() -> Callable[[str], str]:
    """What gives a name its mark, for many names: the key is read once."""
    try:
        key = _redact._hash_key()
    except _redact.RedactionKeyUnusable:
        return lambda name: NO_KEY
    return lambda name: _made(key, name)


def mark(name: str) -> str:
    """The mark of ``name``, or :data:`NO_KEY`."""
    return marker()(name)


def _made(key: bytes, name: str) -> str:
    data = b"name\0" + name.encode("utf-8", "surrogatepass")
    return "~" + hmac.new(key, data, hashlib.sha256).hexdigest()[:4]


def parted(shown: str) -> Tuple[str, str]:
    """``shown`` without the mark at its end, and that mark; empty where there is none."""
    found = _LAST.match(shown)
    return (found[1], shown[found.end(1) :]) if found else (shown, "")


def own_digits(name: str) -> str:
    """What the id ``name`` ends with that no other id does; empty for one that somebody made up."""
    found = _OWN_ID.match(name)
    return found[1] if found else ""


def shown(mask: "Mask", name: str, seen: str, kind: str) -> str:
    """``seen``, which is ``name`` with a part of it hidden, with a mark where it takes one."""
    marked = mask.marked
    known = kind, name, seen
    needs = marked.get(known)
    if needs is None:
        if len(marked) >= _KEPT:
            marked.clear()
        needs = marked[known] = not _comes_back(mask, name, seen, kind)
    return seen + mark(name) if needs else seen


def as_written(words: str, kind: str) -> str:
    """How the tools write a name of this ``kind`` that is given to them as ``words``."""
    if kind == WING:
        from ..config import normalize_wing_name

        # A filter can say "=" before the name of a wing.
        begins = "=" if words.startswith("=") else ""
        return begins + normalize_wing_name(words)
    return words.lower() if kind == AGENT else words


def _same(kind: str) -> Callable[[str], str]:
    if kind == ENTITY:
        from ..knowledge_graph import entity_id_for_name

        return entity_id_for_name
    return str


def _comes_back(mask: "Mask", name: str, seen: str, kind: str) -> bool:
    """Whether ``seen``, given to a tool, is taken for ``name``."""
    if kind == ID and own_digits(name):
        return True
    from .reveal import taken

    words, same = taken(mask, seen), _same(kind)
    return words is not None and same(as_written(words, kind)) == same(name)
