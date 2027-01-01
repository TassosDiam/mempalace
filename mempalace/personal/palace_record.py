"""How long the personal list was that a palace was last used with.

A list that is missing looks like one that was never made. But a server that was started with another
config folder on the same palace would then show every name in it. So the palace keeps the number of
entries, and nothing else of the list. Entries are never taken out of the list, only emptied, so a
list with fewer of them lost some.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Mapping, Sequence

from .. import fsio, paths
from ..config import MempalaceConfig
from . import entries as _entries

_FILENAME = "personal_list.json"

# Palaces that this process was given by another way than the settings (``--palace``).
_given: Dict[str, None] = {}


def path(palace: str) -> Path:
    return Path(palace).expanduser() / paths.DIRNAME / _FILENAME


def entries_seen(palace: str) -> int:
    """The most entries this palace was used with; 0 when it never had a list. A record that cannot
    be read says that there was one."""
    try:
        record = json.loads(path(palace).read_text(encoding="utf-8"))
    except (FileNotFoundError, NotADirectoryError):
        return 0
    except (OSError, ValueError):
        return 1
    seen = record.get("entries") if isinstance(record, dict) else None
    return seen if type(seen) is int and seen > 0 else 1


def remember(palace: str, entries: Mapping[str, Sequence[str]]) -> None:
    """Keep the length of this list with the palace, unless it has seen a longer one. A palace that
    is not there is not made. Raises ``OSError``."""
    if len(entries) <= entries_seen(palace) or not Path(palace).expanduser().is_dir():
        return
    file = path(palace)
    fsio.make_private_dir(file.parent)
    fsio.atomic_write_json(file, {"entries": len(entries)})


def given(palace: str) -> None:
    """This process works on ``palace``, whatever palace the settings name."""
    _given[palace] = None


def count(number: int) -> str:
    return f"{number:,} {'entry' if number == 1 else 'entries'}"


def why_short(palace: str, have: int) -> str:
    """Why a list of ``have`` entries is not the one that ``palace`` was used with, as a clause;
    empty when it can be."""
    seen = entries_seen(palace)
    if have >= seen:
        return ""
    where = _entries.file()
    now = f"this one has {have:,}" if have else f"there is none at {where}"
    return (
        f"this palace was used with a personal list of {count(seen)}, and {now} (put the old file "
        "back, or look whether MEMPALACE_CONFIG_DIR names the folder it is in; if you began a new "
        # Not its path: with no list a name in it would be shown.
        f"list on purpose, delete {paths.DIRNAME}/{_FILENAME} in the folder of the palace)"
    )


def check(entries: Mapping[str, Sequence[str]]) -> str:
    """:func:`why_short` for the palaces of this process. One that saw a shorter list, or none, is
    told of this one."""
    for palace in dict.fromkeys((MempalaceConfig().palace_path, *_given)):
        why = why_short(palace, len(entries))
        if why:
            return why
        try:
            remember(palace, entries)
        except OSError:  # a palace on a disk that is not to be written
            pass
    return ""
