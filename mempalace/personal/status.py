"""What ``mempalace status`` says about the personal list. No line repeats anything from it."""

from __future__ import annotations

from typing import Optional

from ..paths import home_as_tilde
from ..redact_gates import personal_enabled
from . import entries, palace_record


def switch() -> str:
    if personal_enabled():
        return "redact_personal is on: agents see stand-ins, and no write that holds one is stored"
    return "redact_personal is off: agents see the names"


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
    return f"Personal list: {palace_record.count(there)} in {home_as_tilde(entries.file())}; {switch()}"


def note(palace: str) -> Optional[str]:
    """What is wrong with the list, or with the list for this palace."""
    try:
        why = palace_record.why_short(palace, len(entries.current().entries))
    except entries.PersonalListUnusable as exc:
        why = f"the {exc} (put that right, or put back a copy of the file)"
    if not why:
        return None
    said = home_as_tilde(why)
    until = ". Until then no stored text is shown" if personal_enabled() else ""
    return f"{said[0].upper()}{said[1:]}{until}"
