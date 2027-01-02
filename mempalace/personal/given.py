"""What the stand-ins stand for that this process gave by a rule.

The list says what ``[PERSON_1]`` is. No file says it of ``[EMAIL_c5658306]``: it would be a catalogue
of every address in the palace. So a process remembers what it showed, as long as it runs, and a
stand-in from before, or from another process, stands for nothing known
(:mod:`mempalace.personal.reveal`).
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Optional, Set

LIMIT = 20_000  # values; the ones that were shown longest ago leave first

_lock = threading.Lock()
# None stands for two values that got the same stand-in, which then is neither.
_values: "OrderedDict[str, Optional[str]]" = OrderedDict()
_bare: Set[str] = set()


def add(name: str, value: str) -> None:
    """``value`` was shown as the stand-in ``name``, without brackets."""
    with _lock:
        if _values.get(name, value) != value:
            _values[name] = None
        elif name not in _values:
            _values[name] = value
        _values.move_to_end(name)
        while len(_values) > LIMIT:
            _values.popitem(last=False)


def value(name: str) -> Optional[str]:
    with _lock:
        return _values.get(name)


def add_bare(kind: str) -> None:
    """A value was shown as its ``kind`` alone, because there is no key to tell two of them apart."""
    with _lock:
        _bare.add(kind)


def is_bare(name: str) -> bool:
    return name in _bare


def nothing() -> bool:
    """Whether no value is remembered."""
    return not _values


def clear() -> None:
    with _lock:
        _values.clear()
        _bare.clear()
