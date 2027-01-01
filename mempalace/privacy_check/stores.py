"""Everything a palace keeps text in, read as rows, and the files in and around it by name.

Rows come straight from the SQLite files, opened to read only: no backend is opened, nothing is
migrated or repaired, and a server can run meanwhile. The collections are the ones the database
names, not a list of ours. A store that cannot be read is reported by its name and the type of the
error, since the message can quote what it failed on.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

from .. import _model_files, paths
from ..backends import registry
from ..backends._inproc_sqlite import open_reader
from ..config import (
    DEFAULT_COLLECTION_NAME,
    MempalaceConfig,
    _is_wal_without_sidecars,
    connect_sqlite_read,
    sqlite_read_uri,
)
from ..stored_text import decode_record
from . import last_scan


class Row(NamedTuple):
    value: Any
    id: str = ""
    wing: str = ""


class Store(NamedTuple):
    """The rows of one store, and the gate that text passes on its way into it."""

    name: str
    file: str
    gate: str
    rows: List[Row]
    error: Optional[str] = None


class Contents(NamedTuple):
    """What a palace holds. ``search`` names each file where a known value can also stand outside
    a row, by its path and the name it has in the report."""

    stores: List[Store]
    search: List[Tuple[str, str]]
    copies: List[Tuple[str, str]]
    by_design: List[str]
    unknown: List[str]
    others: List[str]


DRAWERS = "drawers"
REVISIONS = "earlier texts"
_SIDECARS = ("-wal", "-shm", "-journal")
_LOCAL_BACKENDS = {"chroma", "sqlite_exact", "rust_exact"}
_PAGE = 500  # rows asked of a backend at a time
_LINES = 200  # lines of a text file that are judged as one
_SEGMENT = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")

# Files of a palace by their names. What none of these names is reported as unknown.
_PALACE_TEXT = (
    "wing-name-migration.pending.json",
    "corrupt_ids.txt",
    "replica.json",
    "mempalace_embedder.json",
    "hnsw_quarantine.json",
    "*_backend.json",
)
_PALACE_FOLDERS = {
    "rooms": "proposals",
    "wings": "proposals",
    "kg": "proposals",
    "tunnels": "proposals",
    paths.DIRNAME: "palace state",
}
_PALACE_COPIES = ("chroma.sqlite3.*", "*.drift-*", "*.corrupt-*", "*.backup", "*.backup.*")
_NO_TEXT = (".blob_seq_ids_migrated", ".collection_type_fixed", "*.lock", "milvus.db")
# One of these makes a folder a palace; the last two only outside MemPalace's own folders, where an
# older version kept the graph.
_PALACE_SIGNS = (
    "chroma.sqlite3*",
    "sqlite_exact.sqlite3*",
    "drawer_revisions.jsonl",
    *_PALACE_TEXT,
)
_PALACE_SIGNS_ELSEWHERE = (paths.KNOWLEDGE_GRAPH_FILENAME, "logstream.sqlite3")
_PALACE_COPY_SUFFIXES = (".backup", ".pre-rebuild-", ".old.", ".pre-migrate.")

# Files of MemPalace's own folder, which every palace of this user shares.
_HOME_TEXT = (
    "known_entities.json",
    "entity_registry.json",
    "known_names.json",
    "people_map.json",
    "wing_config.json",
    "identity.txt",
    "*.log",
)
_HOME_FOLDERS = {
    "hook_state": "hook state",
    "state": "mining state",
    "watch": "mining state",
    "wal": "write log",
}
_HOME_DESIGN = ("config.json", paths.REDACTION_KEY_FILENAME, paths.PERSONAL_LIST_FILENAME)
_HOME_LOCKS = ("locks", "*.lock")
_BY_PALACE = ("daemon", "server")  # folders with one for each palace, named by its key
_PALACE_KEY = re.compile(r"[0-9a-f]{24}")
_DEFAULT_PALACE = "palace"
_BESIDE = {"hallways.json*": "hallways", "tunnels.json*": "tunnels", "diary.jsonl*": "Hermes diary"}


def _named(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _is_file(path: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def files_in(path: str) -> Iterator[str]:
    """The files at or under ``path``."""
    if not os.path.isdir(path):
        if _is_file(path):
            yield path
        return
    for folder, _, names in os.walk(path):
        yield from (p for name in sorted(names) if _is_file(p := os.path.join(folder, name)))


def _entries(folder: str) -> List[str]:
    try:
        return sorted(os.listdir(folder))
    except OSError:
        return []


def _own_folders() -> Set[str]:
    """MemPalace's own folders, which hold what the palaces of a user share."""
    return {str(paths.state_home()), str(paths.config_dir())}


def _is_palace(folder: str) -> bool:
    """Whether a folder holds anything of a palace, also a damaged one or what is left of one."""
    own = any(paths.same_path(folder, one) for one in _own_folders())
    signs = _PALACE_SIGNS if own else (*_PALACE_SIGNS, *_PALACE_SIGNS_ELSEWHERE)
    if any(_named(name, signs) for name in _entries(folder)):
        return True
    return bool(registry.detect_backends_for_path(folder))


# ── Rows of a database ───────────────────────────────────────────────────


def _frozen(path: str) -> bool:
    """Whether SQLite has to be told that a database does not change. One in WAL mode that nobody
    has open needs two files beside it, and a disk that takes no writes, as that of an old copy can
    be, does not let them be made."""
    return _is_wal_without_sidecars(path) and not os.access(os.path.dirname(path), os.W_OK)


def _open(path: str):
    """A connection that reads ``path``."""
    if _frozen(path):
        return sqlite3.connect(sqlite_read_uri(path) + "&immutable=1", uri=True)
    return connect_sqlite_read(path)


def _store(name: str, file: str, gate: str, read: Callable[[], Iterable[Row]]) -> Store:
    try:
        return Store(name, file, gate, list(read()))
    except Exception as exc:  # noqa: BLE001 - one bad store does not end the scan
        return Store(name, file, gate, [], type(exc).__name__)


def _json(text: Any) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return text


def _drawer_row(row_id: str, document: Any, metadata: Any) -> Row:
    document, metadata = decode_record(document, metadata)
    wing = metadata.get("wing") if isinstance(metadata, dict) else None
    return Row((document, metadata), row_id, wing if isinstance(wing, str) else "")


def _collection_store(collection: str) -> str:
    from ..palace import AAAK_COLLECTION_NAME, ASSETS_COLLECTION_NAME, CLOSETS_COLLECTION_NAME

    names = {
        MempalaceConfig().collection_name or DEFAULT_COLLECTION_NAME: DRAWERS,
        CLOSETS_COLLECTION_NAME: "closets",
        AAAK_COLLECTION_NAME: "AAAK",
        ASSETS_COLLECTION_NAME: "assets",
    }
    return names.get(collection, f"collection {collection}")


def _tables(conn) -> Set[str]:
    return {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _chroma(palace: str) -> Iterator[Store]:
    from ..repair import extract_via_sqlite

    file = "chroma.sqlite3"
    path = os.path.join(palace, file)

    def names() -> List[str]:
        with closing(open_reader(path)) as conn:
            if "collections" not in _tables(conn):
                return []
            return [name for (name,) in conn.execute("SELECT name FROM collections ORDER BY name")]

    def lists(name: str) -> Dict[str, Dict[str, List[Any]]]:
        """The lists in the metadata of a collection, which Chroma keeps in a table of their own."""
        found: Dict[str, Dict[str, List[Any]]] = {}
        with closing(open_reader(path)) as conn:
            if "embedding_metadata_array" not in _tables(conn):
                return found
            for row_id, key, *values in conn.execute(
                "SELECT e.embedding_id, a.key, a.string_value, a.int_value, a.float_value, "
                "a.bool_value FROM embedding_metadata_array a JOIN embeddings e ON e.id = a.id "
                "JOIN segments s ON s.id = e.segment_id JOIN collections c ON c.id = s.collection "
                "WHERE c.name = ? ORDER BY a.rowid",
                (name,),
            ):
                value = next((value for value in values if value is not None), None)
                found.setdefault(row_id, {}).setdefault(key, []).append(value)
        return found

    def rows(name: str) -> Iterator[Row]:
        with_lists = lists(name)
        for row_id, document, metadata in extract_via_sqlite(palace, name):
            yield _drawer_row(row_id, document, {**metadata, **with_lists.get(row_id, {})})

    try:
        collections = names()
    except Exception as exc:  # noqa: BLE001 - reported by its type, as any store
        yield Store(DRAWERS, file, "row", [], type(exc).__name__)
        return
    live: Set[Tuple[str, Any]] = set()
    for name in collections:
        store = _store(
            _collection_store(name),
            file,
            "row",
            lambda name=name: rows(name),
        )
        live.update((row.id, row.value[0]) for row in store.rows)
        yield store

    def queued() -> Iterator[Row]:
        # Chroma keeps each write here until its index has it, also of a drawer deleted since.
        with closing(open_reader(path)) as conn:
            if "embeddings_queue" not in _tables(conn):
                return
            for row_id, text in conn.execute(
                "SELECT id, metadata FROM embeddings_queue WHERE metadata IS NOT NULL"
            ):
                metadata = _json(text)
                if not isinstance(metadata, dict) or not metadata:
                    continue  # a delete holds no text
                row = _drawer_row(row_id, metadata.pop("chroma:document", ""), metadata)
                if (row_id, row.value[0]) not in live:
                    yield row

    store = _store("earlier writes", file, "row", queued)
    if store.rows or store.error:
        yield store


def _sqlite_exact(palace: str) -> Iterator[Store]:
    file = "sqlite_exact.sqlite3"
    path = os.path.join(palace, file)
    try:
        with closing(_open(path)) as conn:
            collections = list(conn.execute("SELECT id, name FROM collections ORDER BY name"))
    except Exception as exc:  # noqa: BLE001
        yield Store(DRAWERS, file, "row", [], type(exc).__name__)
        return

    def rows(number: int) -> Iterator[Row]:
        with closing(_open(path)) as conn:
            for row_id, document, metadata in conn.execute(
                "SELECT id, document, metadata_json FROM documents WHERE collection_id = ?",
                (number,),
            ):
                yield _drawer_row(row_id, document, _json(metadata))

    for number, name in collections:
        yield _store(_collection_store(name), file, "row", lambda number=number: rows(number))


def _served(palace: str, backend: str) -> Iterator[Store]:
    """The rows of a palace whose backend is a server, asked for page by page."""
    from .. import palace as palace_ops
    from ..backends.base import PalaceNotFoundError

    def rows(name: str) -> Iterator[Row]:
        try:
            collection = palace_ops.get_collection(
                palace, name, create=False, read_only=True, backend=backend
            )
        except PalaceNotFoundError:
            return
        offset = 0
        while True:
            page = collection.get(limit=_PAGE, offset=offset, include=["documents", "metadatas"])
            yield from map(_drawer_row, page["ids"], page["documents"], page["metadatas"])
            offset += len(page["ids"])
            if len(page["ids"]) < _PAGE:
                return

    for name in palace_ops._allowed_wrapper_collection_names():
        store = _store(_collection_store(name), backend, "row", lambda name=name: rows(name))
        if store.error:
            yield Store(backend, "", "row", [], store.error)
            return
        if store.rows:
            yield store


def _table(path: str, table: str, columns: str = "*") -> Iterator[Dict[str, Any]]:
    with closing(_open(path)) as conn:
        if table not in _tables(conn):
            return
        cursor = conn.execute(f"SELECT {columns} FROM {table}")
        names = [column[0] for column in cursor.description]
        for row in cursor:
            yield dict(zip(names, row))


def _with_metadata(rows: Iterable[Dict[str, Any]]) -> Iterator[Row]:
    for row in rows:
        row["metadata"] = _json(row.pop("metadata_json", None))
        yield Row(row)


def _parsed(rows: Iterable[Dict[str, Any]]) -> Iterator[Row]:
    for row in rows:
        yield from (Row(_json(value)) for value in row.values() if value is not None)


def _database(
    path: str, file: str, name: str, tables: Iterable[Tuple[str, str, Callable]]
) -> Iterator[Store]:
    """The stores in one database, or one line for it when it cannot be read."""
    stores = [_store(store, file, gate, read) for store, gate, read in tables]
    error = next((store.error for store in stores if store.error), None)
    if error:
        yield Store(name, file, "value", [], error)
    else:
        yield from stores


def _graph(path: str, file: str) -> Iterator[Store]:
    yield from _database(
        path,
        file,
        "graph",
        (
            ("graph entities", "entities", lambda: map(Row, _table(path, "entities"))),
            ("graph facts", "triples", lambda: map(Row, _table(path, "triples"))),
        ),
    )


def _log(path: str, file: str) -> Iterator[Store]:
    yield from _database(
        path,
        file,
        "log",
        (
            ("events", "value", lambda: _with_metadata(_table(path, "events"))),
            ("artifacts", "value", lambda: _with_metadata(_table(path, "artifacts"))),
            ("refused events", "value", lambda: map(Row, _table(path, "refused_ops"))),
        ),
    )


# ── Text files ───────────────────────────────────────────────────────────


def _text_rows(path: str) -> Iterator[Row]:
    """A text file as rows: each line of a journal, each item of a JSON list, or some lines at a
    time. A line that is torn is read as text."""
    with open(path, encoding="utf-8", errors="replace") as handle:
        if ".jsonl" in os.path.basename(path):
            yield from (Row(_json(line)) for line in handle if line.strip())
            return
        text = handle.read()
    data = _json(text) if text.lstrip()[:1] in ("[", "{") else text
    if isinstance(data, list):
        yield from map(Row, data)
    elif isinstance(data, str):
        lines = data.splitlines(keepends=True)
        for start in range(0, len(lines), _LINES):
            yield Row("".join(lines[start : start + _LINES]))
    else:
        yield Row(data)


def _text(name: str, file: str, files: Iterable[str]) -> Store:
    return _store(name, file, "value", lambda: (row for path in files for row in _text_rows(path)))


# ── What is where ────────────────────────────────────────────────────────


class _Finder:
    """Walks the palace and the folders around it, and puts each file in its place."""

    def __init__(self, palace: str, explicit: bool):
        self.palace = palace
        self.graph = paths.knowledge_graph_path(palace, explicit=explicit)
        self.stores: List[Store] = []
        self.search: List[Tuple[str, str]] = []
        self.copies: List[Tuple[str, str]] = []
        self.by_design: List[str] = []
        self.unknown: List[str] = []
        self.others: List[str] = []

    def shown(self, path: str) -> str:
        inside = os.path.relpath(path, self.palace)
        return paths.home_as_tilde(path) if inside.startswith("..") else inside.replace(os.sep, "/")

    def look_in(self, path: str, shown: Optional[str] = None) -> None:
        for file in files_in(path):
            self.search.append((file, shown or self.shown(file)))

    def add_text(self, name: str, path: str) -> None:
        files = list(files_in(path))
        if files:
            self.stores.append(_text(name, self.shown(path), files))
            self.look_in(path)

    def add_copy(self, path: str) -> None:
        self.copies.append((path, self.shown(path)))
        self.look_in(path, self.shown(path))

    def add_unknown(self, path: str) -> None:
        self.unknown.append(self.shown(path) + ("/" if os.path.isdir(path) else ""))
        self.look_in(path)

    def add_database(self, path: str, read: Callable[..., Iterator[Store]], *args: Any) -> None:
        """A database, and the files SQLite keeps beside it: text can stand in those alone."""
        if _is_file(path):
            self.stores += read(*(args or (path, self.shown(path))))
            for file in (path, *(path + sidecar for sidecar in _SIDECARS)):
                self.look_in(file)

    def find(self) -> Contents:
        self.in_palace()
        beside = os.path.dirname(self.palace)
        ours = _own_folders()
        for folder in sorted({beside} | ours, key=lambda folder: (folder != beside, folder)):
            self.around(folder, folder in ours, folder == beside)
        self.of_daemon()
        self.of_other_palaces(ours)
        self.of_dsh()
        return Contents(
            self.stores, self.search, self.copies, self.by_design, self.unknown, self.others
        )

    def in_palace(self) -> None:
        databases: Dict[str, Tuple[Callable[..., Iterator[Store]], Tuple[Any, ...]]] = {
            "chroma.sqlite3": (_chroma, (self.palace,)),
            "sqlite_exact.sqlite3": (_sqlite_exact, (self.palace,)),
            paths.KNOWLEDGE_GRAPH_FILENAME: (_graph, ()),
            "logstream.sqlite3": (_log, ()),
        }
        for name, (read, args) in databases.items():
            self.add_database(os.path.join(self.palace, name), read, *args)
        for backend in registry.detect_backends_for_path(self.palace):
            if backend not in _LOCAL_BACKENDS:
                self.stores += _served(self.palace, backend)
        known = {name + sidecar for name in databases for sidecar in ("", *_SIDECARS)}
        for name in _entries(self.palace):
            path = os.path.join(self.palace, name)
            if name in known:
                continue
            if name == "drawer_revisions.jsonl":
                self.add_text(REVISIONS, path)
            elif name in _PALACE_FOLDERS:
                self.add_text(_PALACE_FOLDERS[name], path)
            elif _named(name, _PALACE_TEXT):
                self.add_text(name, path)
            elif name == "peers.json":
                self.by_design.append(self.shown(path))
            elif _named(name, _NO_TEXT) or _SEGMENT.fullmatch(name):
                self.look_in(path)
            elif _named(name, _PALACE_COPIES):
                self.add_copy(path)
            else:
                self.add_unknown(path)

    def around(self, folder: str, ours: bool, beside: bool) -> None:
        """The files in ``folder``: ``beside`` the palace, or one of MemPalace's own."""
        own = os.path.basename(self.palace)
        hallways = {"hallways.sqlite3" + sidecar for sidecar in _SIDECARS}
        graphs = {paths.KNOWLEDGE_GRAPH_FILENAME + sidecar for sidecar in _SIDECARS}
        for name in _entries(folder):
            path = os.path.join(folder, name)
            text = next((s for pattern, s in _BESIDE.items() if _named(name, (pattern,))), None)
            if name in hallways or name in graphs:
                continue
            if (ours or name == own) and paths.same_path(path, self.palace):
                continue
            if beside and name.startswith(tuple(own + suffix for suffix in _PALACE_COPY_SUFFIXES)):
                self.add_copy(path)
            elif text:
                self.add_text(text, path)
            elif name == "hallways.sqlite3":
                read = lambda path, file: _database(  # noqa: E731
                    path,
                    file,
                    "hallways",
                    (("hallways", "value", lambda: _parsed(_table(path, "hallways", "record"))),),
                )
                self.add_database(path, read)
            elif name == os.path.basename(self.graph) and paths.same_path(path, self.graph):
                self.add_database(path, _graph)
            elif ours and name in _HOME_FOLDERS:
                self.add_text(_HOME_FOLDERS[name], path)
            elif ours and _named(name, _HOME_TEXT):
                self.add_text(name, path)
            elif ours and name in _HOME_DESIGN:
                self.by_design.append(self.shown(path))
            elif ours and name == paths.KNOWLEDGE_GRAPH_FILENAME:
                self.add_copy(path)
            elif ours and _named(name, _HOME_LOCKS):
                self.look_in(path)
            elif ours and name == _DEFAULT_PALACE:
                if _is_palace(path):
                    self.others.append(self.shown(path))
            elif ours and name not in (*_BY_PALACE, last_scan.FILENAME, _model_files.FILENAME):
                self.add_unknown(path)

    def of_daemon(self) -> None:
        from .. import daemon, server_registry

        columns = "payload_json, result_json, error_json"
        read = lambda path, file: _database(  # noqa: E731
            path,
            file,
            "daemon queue",
            (("daemon queue", "value", lambda: _parsed(_table(path, "jobs", columns))),),
        )
        self.add_database(str(daemon.queue_path(self.palace)), read)
        self.add_text("daemon log", str(daemon.state_dir(self.palace) / "daemon.log"))
        self.add_text("hub state", str(server_registry.mesh_state_path(self.palace)))

    def of_other_palaces(self, ours: Set[str]) -> None:
        """What the daemon and the hub keep for a palace, under its key. A palace that was moved
        gets another key, and what is under the old one belongs to no palace that can be scanned."""
        from .. import daemon, server_registry

        for own in (daemon.state_dir(self.palace), server_registry.server_state_dir(self.palace)):
            if _is_file(str(own / "token")):
                self.by_design.append(self.shown(str(own / "token")))
            for name in _entries(str(own.parent)):
                path = str(own.parent / name)
                if name == own.name:
                    continue
                if _PALACE_KEY.fullmatch(name):
                    self.others.append(self.shown(path))
                    self.look_in(path, self.shown(path))
                elif str(own.parent.parent) in ours:
                    self.add_unknown(path)

    def of_dsh(self) -> None:
        home = os.path.expanduser((os.environ.get("DSH_HOME") or "").strip() or "~/.dsh")
        self.add_text("DSH transcripts", os.path.join(home, "mempalace", "transcripts"))


def contents(palace: str, explicit: bool = False) -> Contents:
    """What the palace at ``palace`` holds, and what is around it. ``explicit`` says that the
    palace was named by its path, which decides whose graph it reads."""
    if not Path(palace).is_dir() or not _is_palace(palace):
        raise FileNotFoundError(f"no palace at {paths.home_as_tilde(palace)}")
    return _Finder(paths.canonical_palace_path(palace), explicit).find()
