"""Whether the ids Claude Code writes still have the form the detector keeps (``CLAUDE_ID``).

The detector leaves an id of the Claude API alone by its exact form. A later version may give its
ids another one, and they would then be judged as any random run is. Each transcript holds the
proof: Claude Code writes its ids in fields of its own, where nothing but an id stands. So every
check compares those with the known form and names a new one by its prefix, its length and the
Claude Code version that first wrote it, never by an id.
"""

from __future__ import annotations

import collections
import json
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from .. import redact

KNOWN = ""  # the name of the known form among the forms
_BLOCK_IDS = ("id", "tool_use_id")
_PREFIX = re.compile(r"[a-z]{2,12}(?:_[a-z]{2,8})?_")
_VERSION = re.compile(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}")

Forms = Dict[str, Tuple[int, str]]  # a form: how many ids, the first version that wrote one


def own_ids(record: Any) -> Iterator[str]:
    """The ids in the fields of one transcript record that hold nothing else."""
    if not isinstance(record, dict):
        return
    values = [record.get("requestId")]
    message = record.get("message")
    if isinstance(message, dict):
        values.append(message.get("id"))
        content = message.get("content")
        for block in content if isinstance(content, list) else ():
            if isinstance(block, dict):
                values += [block.get(name) for name in _BLOCK_IDS]
    yield from (value for value in values if isinstance(value, str) and value)


def form(value: str) -> Optional[str]:
    """The form of an id: ``KNOWN``, a description of another one, or None for an id no shape
    would take (a UUID, a short number), which needs no exemption."""
    if redact.CLAUDE_ID.fullmatch(value):
        return KNOWN
    if not redact.has_shape(value):
        return None
    prefix = _PREFIX.match(value)
    name = prefix.group(0) if prefix else "no prefix"
    return f"{name}, {len(value)} characters"


def _order(version: str) -> List[int]:
    return [int(part) for part in version.split(".")] if version else [1 << 30]


def merge(all_forms: Iterable[Forms]) -> Forms:
    out: Forms = {}
    for forms in all_forms:
        for name, (count, version) in forms.items():
            before = out.get(name, (0, version))
            out[name] = (before[0] + count, min(before[1], version, key=_order))
    return out


def tally(records: Iterable[Any]) -> Forms:
    """The forms of the distinct ids in ``records``."""
    seen = set()
    counts: collections.Counter = collections.Counter()
    first: Dict[str, str] = {}
    for record in records:
        for value in own_ids(record):
            if value in seen:
                continue
            seen.add(value)
            name = form(value)
            if name is None:
                continue
            version = record.get("version")
            if not (isinstance(version, str) and _VERSION.fullmatch(version)):
                version = ""
            counts[name] += 1
            first[name] = min(first.get(name, version), version, key=_order)
    return {name: (count, first[name]) for name, count in counts.items()}


def read(path: str) -> Forms:
    """The forms of the ids in one transcript; nothing for a file of another kind."""
    if not path.endswith(".jsonl"):
        return {}

    def records() -> Iterator[Any]:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue

    return tally(records())


def report(forms: Forms) -> Dict[str, Any]:
    """``forms`` as the report holds them."""
    others = sorted(
        ((name, *row) for name, row in forms.items() if name != KNOWN),
        key=lambda row: (-row[1], row[0]),
    )
    return {
        "known": forms.get(KNOWN, (0, ""))[0],
        "other": [{"form": n, "ids": count, "since": v or None} for n, count, v in others],
    }
