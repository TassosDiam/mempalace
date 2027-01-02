"""Personal data that no list has to name, because its form says what it is.

Every kind has a function that finds it: how somebody is reached is in
:mod:`mempalace.personal.contact` and :mod:`mempalace.personal.phones`, and the numbers of a bank in
:mod:`mempalace.personal.numbers`. What needs a word beside it is in :mod:`mempalace.personal.worded`,
and has the form of one country in :mod:`mempalace.personal.countries`.
This is the one way to all of them. In ``config.json`` ``personal_rules_off`` turns single kinds off,
and ``personal_countries`` says of which countries the forms are looked for.

A value is shown as its kind and eight digits, ``[EMAIL_c5658306]``. They are made of the value as it
is written, with the key of this machine, so one value has one stand-in in the whole palace, and who
has only the digits cannot try values against them. Who has the tools can: what an agent writes is
shown to it with the same digits, so it learns whether a value that it guessed is there. Where there
is no key it is ``[EMAIL]``. What one stands for is remembered by the process that showed it
(:mod:`mempalace.personal.given`).
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import re
import threading
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Sequence, Tuple

from .. import redact as _redact
from . import contact, countries, given, numbers, phones, worded
from .edges import OF_WORDS
from .reading import Reading, readings
from .spans import Hit

SETTING = "personal_rules_off"
COUNTRIES_SETTING = "personal_countries"

# Each by the name that the setting takes. Of two that find the same the first one stays.
RULES: Dict[str, Callable[[str, bool], contact.Places]] = {
    "email": contact.emails,
    "ip": contact.addresses,
    "mac": contact.hardware,
    "phone": phones.phones,
    "iban": numbers.ibans,
    "card": numbers.cards,
}
# And what finds a part of one where a text was cut.
_CUT: Dict[str, Callable[[str], contact.Places]] = {
    "email": contact.cut_emails,
    "ip": contact.cut_addresses,
    "mac": contact.cut_hardware,
    "phone": phones.cut_phones,
    "iban": numbers.cut_ibans,
    "card": numbers.cut_cards,
}
# What is known with a word beside it. A phone is here too, without the code of its country.
FORMS: Tuple[worded.Form, ...] = (*countries.FORMS, *worded.FORMS)
KINDS = tuple(dict.fromkeys((*RULES, *(form.kind for form in FORMS))))
_REACH = 2_000  # how much of a text can hold such a part, every letter of which is written as six

_KINDS = "|".join(name.upper() for name in KINDS)
BARE = rf"\[(?:{_KINDS})\]"  # what stands for a value where there is no key
_BARE = re.compile(_KINDS)
_NAME = re.compile(rf"({_KINDS})_[0-9a-f]{{8}}")

# A stand-in without its brackets: people leave them out. Behind the number of one of the list can
# be that of a form.
WITHOUT_BRACKETS = rf"(?:(?:{_KINDS})_[0-9a-f]{{8}}|[A-Z]+_[0-9]+(?:\.[0-9]+)?)"

_RANK = 2  # a whole form of the list that is as wide says more

Called = Callable[[str, str], str]
Names = Tuple[str, ...]


def is_one(name: str) -> bool:
    """Whether ``name``, without brackets, is a stand-in that a rule gives, or gave without a key."""
    return _NAME.fullmatch(name) is not None or given.is_bare(name)


def kind_of(name: str) -> str:
    """The kind of a stand-in that a rule gives; any other ``name`` is itself."""
    found = _NAME.fullmatch(name)
    return found[1] if found else name


def caller() -> Called:
    """What gives a value of a kind its stand-in, for many values: the key is read once."""
    try:
        key = _redact._hash_key()
    except _redact.RedactionKeyUnusable:
        return lambda kind, value: kind
    return lambda kind, value: _made(key, kind, value)


def _made(key: bytes, kind: str, value: str) -> str:
    data = f"{kind}\0{value}".encode("utf-8", "surrogatepass")
    return f"{kind}_{hmac.new(key, data, hashlib.sha256).hexdigest()[:8]}"


def remember(name: str, value: str) -> None:
    """``value`` was shown as ``name``, if that is a stand-in of a rule."""
    if _NAME.fullmatch(name):
        given.add(name, value)
    elif _BARE.fullmatch(name):
        given.add_bare(name)


# ── Which are on ─────────────────────────────────────────────────────────

_lock = threading.Lock()
_cached: Tuple[Any, FrozenSet[str]] = (None, frozenset())


def off() -> FrozenSet[str]:
    """What the settings turn off: kinds, and countries by their code. They are read again when
    ``config.json`` changes. Raises :class:`~mempalace.redact.PersonalListUnavailable` for a name that
    is none: who wrote it would else not hear that it turns nothing off."""
    global _cached
    signature = _redact.config_signature()
    with _lock:
        known, names = _cached
    if known is None or known != signature:
        from ..config import MempalaceConfig

        said = MempalaceConfig()._file_config
        names = _checked(said, SETTING, KINDS, ())
        every = tuple(countries.COUNTRIES)
        names |= frozenset(every) - _checked(said, COUNTRIES_SETTING, every, every)
        with _lock:
            _cached = signature, names
    return names


def _checked(said: Dict[str, Any], setting: str, known: Names, default: Names) -> FrozenSet[str]:
    names = said.get(setting)
    if names is None:
        return frozenset(default)
    if isinstance(names, list) and all(isinstance(name, str) and name in known for name in names):
        return frozenset(names)
    raise _redact.PersonalListUnavailable(
        f"{setting} in config.json is not a list with names of {', '.join(sorted(known))}"
    )


def forms(but: FrozenSet[str]) -> Iterator[worded.Form]:
    """Those that are looked for when ``but`` is :func:`off`."""
    return (form for form in FORMS if form.kind not in but and form.country not in but)


# ── Finding ──────────────────────────────────────────────────────────────


def hits(
    text: str,
    names: bool,
    reads: Sequence[Reading],
    called: Called,
    but: FrozenSet[str] = frozenset(),
    alone: bool = False,
) -> Iterator[Hit]:
    """Every value in ``text`` of each kind and country ``but`` those, also where two overlap.
    ``reads`` are its :func:`~mempalace.personal.reading.readings`, and ``alone`` is as in
    :func:`~mempalace.personal.worded.places`."""
    found: List[Hit] = []
    for rule, find in RULES.items():
        if rule not in but:
            within = functools.partial(find, names=names)
            found += _found(text, 0, rule, reads, within, called, _RANK)
    near = [worded.around_numbers(read) for read in reads]
    for form in forms(but) if any(read for read, _ in near) else ():
        within = functools.partial(worded.places, form, alone=alone)
        found += _found(text, 0, form.kind, near, within, called, _RANK)
    return _each_with_one_end(found)


def _each_with_one_end(found: List[Hit]) -> Iterator[Hit]:
    """``found``, where a phone number can be there with several ends: the last one that leaves the
    value behind it whole. Without one, the last."""
    by_start: Dict[int, List[Hit]] = {}
    for hit in found:
        by_start.setdefault(hit.start, []).append(hit)
    behind = None
    for start in sorted(by_start, reverse=True):
        here = sorted(by_start[start], key=lambda hit: -hit.end)
        yield next((hit for hit in here if behind is None or hit.end <= behind), here[0])
        behind = start


def cut_hits(text: str, called: Called, but: FrozenSet[str] = frozenset()) -> Iterator[Hit]:
    """A part of a value that ``text``, a piece of a longer one, begins or ends with. It has the rank
    of whole words: nothing says what it is a part of, so it goes back as it was."""
    ends = [(0, text[:_REACH])]
    if len(text) > _REACH:
        ends.append((len(text) - _REACH, text[-_REACH:]))
    for shift, part in ends:
        reads = list(readings(part))
        for rule, find in _CUT.items():
            if rule in but:
                continue
            for hit in _found(text, shift, rule, reads, find, called, OF_WORDS):
                # Where the part was cut from the piece is no edge.
                if hit.start == 0 or hit.end == len(text):
                    yield hit
        for form in forms(but):
            within = functools.partial(worded.cut_places, form)
            for hit in _found(text, shift, form.kind, reads, within, called, OF_WORDS):
                if hit.start < worded.AWAY or hit.end == len(text):
                    yield hit


def _found(
    text: str,
    shift: int,
    rule: str,
    reads: Sequence[Reading],
    find: Callable[[str], contact.Places],
    called: Called,
    rank: int,
) -> Iterator[Hit]:
    """The values that ``find`` finds in ``reads``, readings of ``text`` from ``shift`` on. The one
    with the most escapes undone is right: the "n" in ``\\nmaria@firm.gr`` is no letter of a name."""
    taken: Optional[bytearray] = None
    kind = rule.upper()
    for read, back in reversed(reads):
        found: List[Tuple[int, int]] = []
        for begins, ends in find(read):
            start, end = shift + back(begins), shift + back(ends)
            if taken is None or taken.find(1, start, end) < 0:
                found.append((start, end))
                yield Hit(start, end, called(kind, text[start:end]), rank)
        if found and len(reads) > 1:
            if taken is None:
                taken = bytearray(len(text))
            for start, end in found:
                taken[start:end] = b"\1" * (end - start)
