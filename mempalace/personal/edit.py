"""Changes of the personal list, for ``mempalace personal``.

No message repeats a form: an agent can run the command too, and what it reads leaves the machine.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .entries import ENTRY, Entries, why_not
from .fields import FIELDS
from .listed import EXACT, Listed, spelled, stand_in
from .reading import WORD

PERSON = "PERSON"
_KIND = re.compile(r"[A-Z]{2,16}")
_LAST_NUMBER = 9999


class NotTaken(ValueError):
    """The change is refused; the message says why."""


class AlreadyThere(NotTaken):
    """The entry finds this form already, as ``name``."""

    def __init__(self, name: str):
        super().__init__(f"{name} is that form already")
        self.name = name


def _new_entry(entries: Entries, kind: str) -> str:
    taken = [int(m[2]) for m in map(ENTRY.fullmatch, entries) if m and m[1] == kind]
    number = max(taken, default=0) + 1
    if number > _LAST_NUMBER:
        raise NotTaken(f"there is no number left after {kind}_{_LAST_NUMBER}")
    return f"{kind}_{number}"


def _entry_for(entries: Entries, where: str) -> str:
    """The entry that ``where`` names, or a new one of that kind."""
    where = where.strip().upper()
    if _KIND.fullmatch(where):
        return _new_entry(entries, where)
    if where in entries:
        if not any(entries[where]):
            raise NotTaken(f"{where} was removed, and its number is not given again")
        return where
    if ENTRY.fullmatch(where):
        raise NotTaken(f"there is no {where}; name its kind alone to make a new entry")
    entry, dot, _ = where.partition(".")
    if dot and entry in entries:
        raise NotTaken(f"a new form goes to the whole entry, {entry}")
    raise NotTaken("name an entry, such as PERSON_1, or a kind of 2 to 16 Latin letters")


def found_as(entries: Entries, form: str) -> Optional[str]:
    """The stand-in that ``form`` is shown as already; ``None`` when it is not in the list."""
    return _stands_for(Listed(entries), form)


def _stands_for(listed: Listed, form: str) -> Optional[str]:
    """The stand-in that all of ``form`` would be shown as."""
    text = spelled(form)
    for hit in listed.hits(text):
        if hit.start == 0 and hit.end == len(text):
            return hit.name
    return None


def _same_form(entries: Entries, entry: str, form: str) -> Optional[str]:
    """The form of another entry that ``form`` is, in some spelling of one of them."""
    others = {name: forms for name, forms in entries.items() if name != entry}
    owner = _stands_for(Listed(others), form)
    if owner is not None:
        return owner
    new = Listed({entry: (form,)})
    for name, forms in others.items():
        for number, theirs in enumerate(forms, 1):
            if theirs and _stands_for(new, theirs):
                return stand_in(name, number)
    return None


def add(entries: Entries, where: str, form: str) -> Tuple[Entries, str]:
    """``entries`` with ``form`` at the end of the entry ``where``, or in a new one when ``where`` is
    a kind such as ``PERSON``; and the stand-in of the form."""
    entry = _entry_for(entries, where)
    form = form.strip()
    if form.startswith(EXACT):
        form = EXACT + spelled(form).strip()
    why = why_not(form, entries)
    if why:
        raise NotTaken(f"the form {why}")
    owner = _same_form(entries, entry, form)
    if owner is not None:
        raise NotTaken(
            f"{owner} is that form already, and a form belongs to one entry. With {EXACT} before "
            "both of them each counts only as it is spelled"
        )
    forms = entries.get(entry, ())
    # A form with "=" finds less than the same one without, which is then no second one.
    wide = tuple("" if f.startswith(EXACT) and not form.startswith(EXACT) else f for f in forms)
    there = _stands_for(Listed({entry: wide}), form)
    if there is not None:
        raise AlreadyThere(there)
    return {**entries, entry: (*forms, form)}, stand_in(entry, len(forms) + 1)


def remove(entries: Entries, name: str) -> Entries:
    """``entries`` without the forms of ``PERSON_1``, or without the one form ``PERSON_1.2``.
    ``PERSON_1.1`` is the first form alone."""
    entry, dot, number = name.strip().upper().partition(".")
    forms = entries.get(entry, ())
    if not any(forms):
        raise NotTaken("there is no such entry; `mempalace personal list` shows them")
    if not dot:
        return {**entries, entry: ()}
    place = int(number) if re.fullmatch("[1-9][0-9]{0,3}", number) else 0
    if not 0 < place <= len(forms) or not forms[place - 1]:
        raise NotTaken(f"{entry} has no such form; `mempalace personal list` shows how many it has")
    return {**entries, entry: (*forms[: place - 1], "", *forms[place:])}


def doubts(entries: Entries, name: str) -> List[str]:
    """What the form ``name``, just added, will hide besides what it is meant for, and where it will
    not be hidden."""
    entry, _, number = name.partition(".")
    forms = entries[entry]
    form = forms[int(number or 1) - 1]
    words = WORD.findall(form)
    said = []
    if form.removeprefix(EXACT).lower() in FIELDS:
        said = [f"{name} is also the name of a field in an answer, and stays visible there"]
    if form.startswith(EXACT) or len(words) != 1 or not words[0].isalpha():
        return said
    if len(words[0]) <= 3 or re.fullmatch("[a-z]+", words[0]):
        return said + [
            f"{name} can also be a word or a name in code, and is hidden there too. With {EXACT} "
            "before it only this spelling is hidden"
        ]
    surnames = {WORD.findall(f)[-1] for f in forms if len(WORD.findall(f)) > 1}
    if entry.startswith(PERSON + "_") and words[0] not in surnames:
        said.append(f"{name} is one name alone: others with the same name are hidden as {name} too")
    return said
