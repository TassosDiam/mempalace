"""What the gates would hide in rows that are stored already, and in the drawers of one file read
as one text.

A row is judged by the gate that its store writes through, so the scan finds what a write would
hide today. A drawer ends where the chunker cut the file, and a long key, a signed address or a
value and its label can stand on both sides of a cut. No drawer shows such a secret alone, so the
drawers of a file are also put together and read again.
"""

from __future__ import annotations

import collections
import functools
from types import SimpleNamespace
from typing import Any, Counter, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from .. import knowledge_graph, redact, redact_gates
from ..config import MempalaceConfig
from ..metadata_types import is_bookkeeping
from ..privacy import PRIVATE_MARKER
from .samples import changes


class Judged(NamedTuple):
    """What a gate hides in one row: how many values of each kind, the values, and the row as the
    gate leaves it."""

    kinds: Counter[str]
    values: Tuple[str, ...]
    clean: Any


def _leaves(before: Any, after: Any) -> Iterator[Tuple[str, str]]:
    """Each string of ``before`` that is another one in ``after``, and that one."""
    if isinstance(before, dict):
        for (key, value), (new_key, new) in zip(before.items(), after.items()):
            if key != new_key:
                yield key, new_key
            yield from _leaves(value, new)
    elif isinstance(before, (list, tuple)):
        for value, new in zip(before, after):
            yield from _leaves(value, new)
    elif isinstance(before, str) and before != after:
        yield before, after


def _judge(gate, value: Any) -> Judged:
    with redact.trial() as hidden:
        clean = gate(value)
    leaves = list(_leaves(value, clean))
    if not leaves:
        return Judged(collections.Counter(), (), value)
    kinds = collections.Counter(hidden)
    private = [
        after.count(PRIVATE_MARKER) - before.count(PRIVATE_MARKER) for before, after in leaves
    ]
    if any(n > 0 for n in private):
        kinds["private"] = sum(n for n in private if n > 0)
    # A value hidden for the name of its key is not counted by the detector.
    by_key = len(leaves) - sum(n > 0 for n in private) - hidden.total()
    if by_key > 0:
        kinds["assignment"] += by_key
    values = tuple(change.value for before, after in leaves for change in changes(before, after))
    return Judged(kinds, values, clean)


@functools.lru_cache(maxsize=1)
def _graph() -> SimpleNamespace:
    return SimpleNamespace(_config=MempalaceConfig())


def _graph_row(table: str, row: Dict[str, Any]) -> Judged:
    """A row of the graph. Its id spells the names it was made from, so what it shows is counted
    only where the other columns show nothing."""
    ends = ("subject", "object") if table == "triples" else ()

    def gate(columns: Dict[str, Any]) -> Dict[str, Any]:
        out = knowledge_graph._redacted_row(_graph(), table, columns)
        out.update(zip(ends, knowledge_graph._redact_ids(*[columns.get(end) for end in ends])))
        return out

    columns = _judge(gate, {key: value for key, value in row.items() if key != "id"})
    own = _judge(lambda stored: knowledge_graph._redact_ids(stored)[0], row.get("id"))
    clean = {**columns.clean, "id": own.clean}
    return Judged(columns.kinds or own.kinds, columns.values + own.values, clean)


@functools.lru_cache(maxsize=20_000)
def _field(key: str, value: str) -> Judged:
    """One field of a row's metadata. The gate reads each by its own key, and most of them are the
    same in many rows."""
    return _judge(redact_gates.redact_metadatas, {key: value})


def _drawer_row(row: Tuple[Any, Any]) -> Judged:
    document, meta = row
    text = _judge(redact_gates.redact_documents, document)
    if not isinstance(meta, dict):
        return Judged(text.kinds, text.values, (text.clean, meta))
    kinds, values, clean = collections.Counter(text.kinds), list(text.values), {}
    for key, value in meta.items():
        if isinstance(value, str):
            field = _field(key, value)
        else:
            field = _judge(redact_gates.redact_metadatas, {key: value})
        kinds.update(field.kinds)
        values.extend(field.values)
        clean.update(field.clean)
    return Judged(kinds, tuple(values), (text.clean, clean))


_GATES = {
    "value": redact_gates.redact_value,
    "text": redact_gates.redact_text,
}


def forget() -> None:
    """Read the settings again: a scan must not answer by those of an earlier one."""
    _field.cache_clear()
    _graph.cache_clear()


def judge(gate: str, value: Any) -> Judged:
    """``value``, a row of a store, as the gate named ``gate`` would write it now."""
    if gate == "row":
        return _drawer_row(value)
    if gate in ("entities", "triples"):
        return _graph_row(gate, value)
    return _judge(_GATES[gate], value)


# ── The drawers of one file ──────────────────────────────────────────────


class Drawer(NamedTuple):
    id: str
    document: Any
    metadata: Optional[Dict[str, Any]]


class Cut(NamedTuple):
    """What only the joined text of a series shows, and the drawers with a part of it."""

    kinds: Counter[str]
    ids: Set[str]
    values: Tuple[str, ...]


# Drawers of one file that agree on these came from one cut of it.
_ONE_CUT = (
    "wing",
    "ingest_mode",
    "extract_mode",
    "normalize_version",
    "convo_chunker_version",
    "general_extractor_version",
)
_LEAST_OVERLAP, _MOST_OVERLAP = 20, 200


def _parent(meta: Dict[str, Any]) -> Any:
    return meta.get("parent_drawer_id") or meta.get("parent_entry_id")


def _series_key(meta: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    if _parent(meta):
        return ("parent", _parent(meta))
    if not meta.get("source_file"):
        return None
    return ("file", meta["source_file"], *(meta.get(name) for name in _ONE_CUT))


def series(drawers: Iterable[Drawer]) -> Tuple[List[List[Drawer]], int]:
    """The drawers that were cut from one text, in their order, and how many texts are missing a
    drawer or have two in one place: those cannot be put together. A drawer with no number, as
    ``mempalace sweep`` files one for each message, was not cut from anything."""
    groups: Dict[Tuple[Any, ...], List[Drawer]] = collections.defaultdict(list)
    for drawer in drawers:
        meta = drawer.metadata or {}
        key = None if is_bookkeeping(meta, drawer.id) else _series_key(meta)
        numbered = meta.get("chunk_index") is not None
        if key is not None and numbered and isinstance(drawer.document, str):
            groups[key].append(drawer)
    found, gaps = [], 0
    for group in groups.values():
        places = [drawer.metadata.get("chunk_index") for drawer in group]
        if sorted(p for p in places if type(p) is int) != list(range(len(group))):
            gaps += 1
        elif len(group) > 1:
            found.append(sorted(group, key=lambda drawer: drawer.metadata["chunk_index"]))
    return found, gaps


def _overlap(a: str, b: str) -> int:
    """How many characters ``b`` repeats from the end of ``a``."""
    for n in range(min(_MOST_OVERLAP, len(a), len(b)), _LEAST_OVERLAP - 1, -1):
        if a.endswith(b[:n]):
            return n
    return 0


def join(drawers: List[Drawer]) -> Tuple[str, List[Tuple[int, int]]]:
    """The text the drawers were cut from, as far as they show it, and where each stands in it.

    The chunker of files repeats the end of a drawer in the next one. The others cut and repeat
    nothing: after a blank, or at the most characters a drawer takes. Any other drawer ends where
    its text did, and is kept apart from the next by a line."""
    meta = drawers[0].metadata or {}
    repeats = (
        not _parent(meta)
        and meta.get("ingest_mode") in (None, "extract")
        and "entry_index" not in meta
    )
    longest = max(len(drawer.document) for drawer in drawers)
    parts, spans, end, last = [], [], 0, ""
    for drawer in drawers:
        text = drawer.document
        shared = _overlap(last, text) if repeats else 0
        cut = last[-1:].isspace() or (len(last) == longest and not text.startswith(">"))
        if spans and not shared and (repeats or not cut):
            parts.append("\n")
            end += 1
        parts.append(text[shared:])
        spans.append((end - shared, end - shared + len(text)))
        end, last = end - shared + len(text), text
    return "".join(parts), spans


def _left(text: str, start: int, end: int, hidden: List[Tuple[int, int]]) -> bool:
    """Whether any of ``text[start:end]`` but blanks is outside the spans in ``hidden``."""
    for a, b in hidden:
        if text[start : max(start, min(a, end))].strip():
            return True
        start = max(start, b)
    return bool(text[start:end].strip())


def judge_series(drawers: List[Drawer]) -> Cut:
    """What the drawers of one text hide when they are read together and leave when each is read
    alone."""
    text, spans = join(drawers)
    kinds: Counter[str] = collections.Counter()
    ids: Set[str] = set()
    values: List[str] = []
    alone: Dict[int, List[Tuple[int, int]]] = {}

    def hidden_alone(n: int) -> List[Tuple[int, int]]:
        if n not in alone:
            document, start = drawers[n].document, spans[n][0]
            found = changes(document, redact_gates.redact_text(document))
            alone[n] = [(start + c.at, start + c.at + len(c.value)) for c in found]
        return alone[n]

    with redact.trial():
        for change in changes(text, redact_gates.redact_text(text)):
            start, end = change.at, change.at + len(change.value)
            parts = {
                drawers[n].id
                for n, (a, b) in enumerate(spans)
                if a < end
                and b > start
                and _left(text, max(a, start), min(b, end), hidden_alone(n))
            }
            if parts:
                kinds[change.kind] += 1
                ids |= parts
                values.append(change.value)
    return Cut(kinds, ids, tuple(values))
