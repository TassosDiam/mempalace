"""What the names and the ids in a palace are, for finding one again by how it was shown.

An agent that was shown ``[PERSON_1]~7bf0``, or an id with a stand-in in it, gives that back, and only
what is stored says which name or id it was (:mod:`mempalace.personal.reveal`). So this reads them
all: of the drawers and the closets, the knowledge graph, the logstream, the tunnels and the hallways.

It only reads, and makes no file. Chroma's are read from its database, without opening a collection.
"""

from __future__ import annotations

import contextlib
import itertools
import os
import sqlite3
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .fields import ID, NAMES, kind_of

# Of these a drawer has one of its own, so there can be as many as there are drawers.
_MANY = frozenset(["entities"])
_NAME_KEYS = tuple(sorted(key for key in NAMES - _MANY if kind_of(key) != ID))
_ID_KEYS = tuple(sorted(key for key in NAMES if kind_of(key) == ID))

_GRAPH_NAMES = (("entities", "name"),)
_GRAPH_IDS = (("triples", "id"),)
_LOG_NAMES = (
    *(("events", column) for column in ("stream", "room", "topic", "from_agent", "to_agent")),
    ("artifacts", "created_by"),
)
_LOG_IDS = (("events", "correlation_id"), ("events", "id"), ("artifacts", "id"))

CHROMA = "chroma.sqlite3"

Columns = Iterable[Tuple[str, str]]


class Stored:
    """One palace: its folder, and the file of its graph. ``collections`` gives the open collections
    of a palace that is not Chroma's, ``config`` says where its tunnels and hallways are, and ``text``
    gives what is in a drawer."""

    def __init__(
        self,
        palace: str,
        graph: str,
        collections: Optional[Callable[[], Iterable[Any]]] = None,
        config: Any = None,
        text: Callable[[str], Optional[str]] = lambda drawer_id: None,
    ):
        self._palace, self._graph = palace, graph
        self.text = text
        self._collections, self._config = collections, config
        self._read: Optional[List[Tuple[str, dict]]] = None

    def names(self) -> Iterator[str]:
        """The name of every wing, room, agent, entity, stream and topic. One can come twice."""
        found = (
            self._in_drawers(_NAME_KEYS),
            _columns(self._graph, _GRAPH_NAMES),
            _columns(self._log, _LOG_NAMES),
            self._of_tunnels(("wing", "room")),
            self._of_hallways(("wing", "entity_a", "entity_b")),
        )
        return filter(_is_text, itertools.chain.from_iterable(found))

    def ids(self, endings: Optional[Iterable[str]] = None) -> Iterator[str]:
        """Every id, or those that end with one of ``endings`` after a "_"."""
        ends = None if endings is None else tuple(dict.fromkeys(f"_{end}" for end in endings))
        found = (
            self._ids_of_drawers(ends),
            self._in_drawers(_ID_KEYS, ends),
            _columns(self._graph, _GRAPH_IDS, ends),
            _columns(self._log, _LOG_IDS, ends),
            self._of_tunnels(("drawer_id",)),
            self._of_hallways(("id",)),
        )
        every = filter(_is_text, itertools.chain.from_iterable(found))
        return every if ends is None else (name for name in every if name.endswith(ends))

    # ── Each store ──

    @property
    def _log(self) -> str:
        from ..logstream import LOGSTREAM_DB_FILENAME

        return os.path.join(self._palace, LOGSTREAM_DB_FILENAME)

    @property
    def _chroma(self) -> str:
        return os.path.join(self._palace, CHROMA)

    def _rows_of_collections(self) -> List[Tuple[str, dict]]:
        if self._read is None:
            self._read = []
            for collection in self._collections() if self._collections else ():
                found = collection.get_all_rows(include=["metadatas"])
                self._read += zip(found.ids, (meta or {} for meta in found.metadatas))
        return self._read

    def _in_drawers(
        self, keys: Sequence[str], ends: Optional[Sequence[str]] = None
    ) -> Iterator[Any]:
        """What the drawers have under ``keys``."""
        if self._collections is not None:
            for _, meta in self._rows_of_collections():
                yield from (meta[key] for key in keys if key in meta)
            return
        from ..stored_text import decode_value

        for name in _values_of_keys(self._chroma, keys, ends):
            yield decode_value(name)

    def _ids_of_drawers(self, ends: Optional[Sequence[str]]) -> List[Any]:
        if self._collections is not None:
            return [name for name, _ in self._rows_of_collections()]
        return _columns(self._chroma, (("embeddings", "embedding_id"),), ends)

    def _of_tunnels(self, keys: Sequence[str]) -> Iterator[Any]:
        from ..palace_graph import _load_tunnels

        for tunnel in _load_tunnels(self._own_config()):
            for end in (tunnel.get("source"), tunnel.get("target")):
                yield from ((end or {}).get(key) for key in keys)

    def _of_hallways(self, keys: Sequence[str]) -> Iterator[Any]:
        from ..hallways import _load_hallways

        for hallway in _load_hallways(self._own_config()):
            yield from (hallway.get(key) for key in keys)

    def _own_config(self) -> Any:
        if self._config is None:
            from ..config import MempalaceConfig

            self._config = MempalaceConfig(palace_path=self._palace)
        return self._config


def _is_text(name: Any) -> bool:
    return isinstance(name, str) and name != ""


# ── SQLite ───────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _open(path: str) -> Iterator[Optional[sqlite3.Connection]]:
    if not os.path.isfile(path):
        yield None
        return
    if os.path.basename(path) == CHROMA:
        # Chroma has a SQLite of its own in this process, which a plain close would take locks from.
        from ..backends._inproc_sqlite import open_reader as connect
    else:
        from ..config import connect_sqlite_read as connect

    conn = connect(path)
    try:
        conn.execute("PRAGMA busy_timeout = 3000")
        yield conn
    finally:
        conn.close()


def _rows(conn: sqlite3.Connection, sql: str, given: Sequence[Any] = ()) -> List[tuple]:
    return conn.execute(sql, tuple(given)).fetchall()


def _has(conn: sqlite3.Connection, table: str, column: str) -> bool:
    """An older file can be without it."""
    return any(row[1] == column for row in _rows(conn, f"PRAGMA table_info({table})"))


def _ending(column: str, ends: Optional[Sequence[str]]) -> Iterator[Tuple[str, List[Any]]]:
    """Conditions that hold, one or the other, where ``column`` ends with one of ``ends``."""
    if ends is None:
        yield "1", []
        return
    by_length: Dict[int, List[str]] = {}
    for end in ends:
        by_length.setdefault(len(end), []).append(end)
    for length, some in by_length.items():
        for at in range(0, len(some), 500):
            part = some[at : at + 500]
            marks = ",".join("?" * len(part))
            yield f"substr({column}, {-length}) IN ({marks})", part


def _columns(path: str, columns: Columns, ends: Optional[Sequence[str]] = None) -> List[Any]:
    """What is in each of ``columns``, a table and a name, once."""
    found: List[Any] = []
    with _open(path) as conn:
        for table, column in columns if conn is not None else ():
            if not _has(conn, table, column):
                continue
            for condition, given in _ending(column, ends):
                sql = f"SELECT DISTINCT {column} FROM {table} WHERE {condition}"
                found += (name for (name,) in _rows(conn, sql, given))
    return found


def _values_of_keys(
    path: str, keys: Sequence[str], ends: Optional[Sequence[str]] = None
) -> List[str]:
    """What the metadata in Chroma's database has under ``keys``.

    For a key with few values it goes from one to the next in the index of both, which costs one
    step for each of them and not for each drawer."""
    found: List[str] = []
    with _open(path) as conn:
        if conn is None or not _has(conn, "embedding_metadata", "string_value"):
            return found
        there = "FROM embedding_metadata WHERE key = ? AND string_value IS NOT NULL"
        for key in keys:
            if ends is not None or kind_of(key) == ID:
                for condition, given in _ending("string_value", ends):
                    sql = f"SELECT DISTINCT string_value {there} AND {condition}"
                    found += (name for (name,) in _rows(conn, sql, (key, *given)))
                continue
            ((name,),) = _rows(conn, f"SELECT MIN(string_value) {there}", (key,))
            while name is not None:
                found.append(name)
                after = f"SELECT MIN(string_value) {there} AND string_value > ?"
                ((name,),) = _rows(conn, after, (key, name))
    return found
