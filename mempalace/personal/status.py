"""What ``mempalace status`` says about the personal list and the rules beside it. No line repeats
anything from the list."""

from __future__ import annotations

from typing import FrozenSet, Optional

from ..paths import home_as_tilde
from ..redact import PersonalListUnavailable
from ..redact_gates import personal_enabled
from . import entries, palace_record, rules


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


def rules_line() -> Optional[str]:
    """What is hidden without a list, and what is not because the user said so; ``None`` where
    nothing is hidden, or where :func:`note` tells of the setting."""
    if not personal_enabled():
        return None
    try:
        off = rules.off()
    except PersonalListUnavailable:
        return None
    on = [name for name in rules.KINDS if name not in off and _is_looked_for(name, off)]
    said = f"Hidden by their form, in no list: {', '.join(on) or 'none'}"
    kinds = sorted(off & set(rules.KINDS))
    return said + (f"; {rules.SETTING} turns off {', '.join(kinds)}" if kinds else "")


def _is_looked_for(kind: str, off: FrozenSet[str]) -> bool:
    """Whether the countries that are on have this ``kind``, or it is of none."""
    return kind in rules.RULES or any(form.kind == kind for form in rules.forms(off))


def note(palace: str) -> Optional[str]:
    """What is wrong with the list, with the list for this palace, or with the setting of the
    rules."""
    try:
        rules.off()
        why = palace_record.why_short(palace, len(entries.current().entries))
    except entries.PersonalListUnusable as exc:
        why = f"the {exc} (put that right, or put back a copy of the file)"
    except PersonalListUnavailable as exc:
        why = str(exc)
    if not why:
        return None
    said = home_as_tilde(why)
    if not said.startswith((rules.SETTING, rules.COUNTRIES_SETTING)):
        said = said[0].upper() + said[1:]
    return said + (". Until then no stored text is shown" if personal_enabled() else "")
