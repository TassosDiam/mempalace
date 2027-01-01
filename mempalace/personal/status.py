"""What ``mempalace status`` says about the personal list. No line repeats anything from it."""

from __future__ import annotations

from typing import Optional

from ..paths import home_as_tilde
from ..redact_gates import personal_enabled
from . import entries, palace_record

NOT_YET = "This version does not hide them yet"


def count(number: int) -> str:
    return f"{number:,} {'entry' if number == 1 else 'entries'}"


def line(palace: str) -> Optional[str]:
    """How many entries there are and whether the switch is on; ``None`` for a list that cannot be
    used or that this palace had, which :func:`note` tells of."""
    try:
        personal = entries.current()
    except entries.PersonalListUnusable:
        return None
    if not personal.entries:
        if palace_record.entries_seen(palace):
            return None
        return "Personal list: none. `mempalace personal init` starts one"
    there = sum(1 for forms in personal.entries.values() if any(forms))
    switch = "on" if personal_enabled() else "off"
    where = home_as_tilde(entries.file())
    return f"Personal list: {count(there)} in {where}; redact_personal is {switch}. {NOT_YET}"


def note(palace: str) -> Optional[str]:
    """What is wrong with the list, or with the list for this palace."""
    try:
        have = len(entries.current().entries)
    except entries.PersonalListUnusable as exc:
        return f"The {home_as_tilde(exc)}. Put that right, or put back a copy of the file"
    seen = palace_record.entries_seen(palace)
    if have >= seen:
        return None
    where = home_as_tilde(entries.file())
    now = f"this one has {have:,}" if have else f"there is none at {where}"
    return (
        f"This palace was used with a personal list of {count(seen)}, and {now}. Put the old file "
        "back, or look whether MEMPALACE_CONFIG_DIR names the folder it is in. If you began a new "
        f"list on purpose, delete {home_as_tilde(palace_record.path(palace))}"
    )
