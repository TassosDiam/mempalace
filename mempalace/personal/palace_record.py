"""How long the personal list was that a palace was last used with.

A list that is missing looks like one that was never made. But a server that was started with another
config folder on the same palace would then show every name in it. So the palace keeps the number of
entries, and nothing else of the list. Entries are never taken out of the list, only emptied, so a
list with fewer of them lost some.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping, Sequence

from .. import fsio, paths

_FILENAME = "personal_list.json"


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
