"""
cursor_import.py — The conversations Cursor kept in its database, filed once and on request.

Older versions of Cursor wrote no transcript: a conversation is only in ``state.vscdb``, a SQLite
file with everything else Cursor keeps, the login of the user too. ``mempalace import-cursor``
opens it for reading only and asks for two kinds of rows, the conversations (``composerData:``)
and their messages (``bubbleId:``), and for the list of conversations newer versions have in a
table of its own. No hook runs it.

A conversation becomes records of the form of a transcript, so the reader that knows what of one
is stored (:func:`~mempalace.normalize.cursor_conversation`) reads both. What the database does not
say in a known form is counted, not stored.

Public:
    import_conversations(database, palace_path, ...)
    database_path() -> Path
    CursorDatabaseError
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional

from .convo_miner import (
    MIN_CHUNK_SIZE,
    _compute_hallways_for_wing_safe,
    _file_chunks_locked,
    _open_convo_collection,
    _print_room_counts,
    chunk_exchanges,
    detect_convo_room,
)
from .exclusion import ExcludedProjects
from .normalize import cursor_conversation, recording_transforms
from .palace import (
    MINE_ABORTS,
    _validate_palace_fts5_after_mine,
    mine_palace_lock,
    open_aaak_collection,
    palace_write_serial,
    prefetch_mined_set,
    raise_if_files_failed,
)
from .privacy import redact_private_spans
from .redact_gates import print_off_notice
from .timeutil import parse_timestamp

# What a drawer names as its source. It is no path, so ``mempalace sync`` never takes the drawer
# for one whose file is gone.
SOURCE = "cursor-composer:"
_ROLES = ("user", "assistant")  # the types 1 and 2 of a message


class CursorDatabaseError(ValueError):
    """The file is not there, or is no database of Cursor that can be read."""


def database_path() -> Path:
    """Where Cursor keeps its database on this system."""
    if sys.platform == "win32":
        root = Path(os.environ.get("APPDATA") or "~/AppData/Roaming")
    else:
        root = Path("~/Library/Application Support" if sys.platform == "darwin" else "~/.config")
    return root.expanduser() / "Cursor" / "User" / "globalStorage" / "state.vscdb"


def _loaded(value) -> dict:
    """The object in a text of JSON, or an empty one."""
    try:
        value = json.loads(value) if isinstance(value, (str, bytes)) else None
    except (ValueError, RecursionError):
        value = None
    return value if isinstance(value, dict) else {}


@dataclass
class _Conversation:
    row: dict
    messages: List[dict]  # in the order of the conversation
    missing: int  # messages its order names and the database does not have
    subagent: bool

    @property
    def fingerprint(self) -> str:
        """What tells that the conversation went on since it was filed."""
        return hashlib.sha256(json.dumps(self.messages).encode()).hexdigest()

    @property
    def authored_at(self) -> Optional[str]:
        """The time of its last message, or of the conversation when none has one."""
        times = [m["createdAt"] for m in self.messages if isinstance(m.get("createdAt"), str)]
        times = [t for t in times if parse_timestamp(t)]
        if times:
            return max(times, key=parse_timestamp)
        for field in ("lastUpdatedAt", "createdAt"):
            if isinstance(when := self.row.get(field), (int, float)):
                return datetime.fromtimestamp(when / 1000, timezone.utc).isoformat()
        return None

    def records(self) -> Iterator[dict]:
        """Its messages as the lines of a transcript, with what the tools gave back."""
        for n, message in enumerate(self.messages):
            kind, text = message.get("type"), message.get("text")
            if kind not in (1, 2):
                continue
            blocks = [{"type": "text", "text": text}] if isinstance(text, str) else []
            if message.get("thinking"):
                blocks.append({"type": "thinking"})
            call = message.get("toolFormerData")
            if isinstance(call, dict) and isinstance(call.get("name"), str):
                given = _loaded(call.get("rawArgs")) or _loaded(call.get("params"))
                blocks.append({"type": "tool_use", "id": n, "name": call["name"], "input": given})
                result = call.get("result")
                told = _loaded(result)
                output = told.get("output", told.get("result"))
                output = output if isinstance(output, str) else result
                blocks.append({"type": "tool_result", "tool_use_id": n, "content": output})
            yield {"role": _ROLES[kind - 1], "message": {"content": blocks}}

    def left_out_by(self, excluded: ExcludedProjects) -> Optional[str]:
        """Why ``exclude_projects`` leaves it out: it is of one of them ("excluded"), or it names no
        folder ("nowhere"), as one of a version that writes the folder elsewhere would."""
        if not excluded:
            return None
        rows = (self.row, *self.messages)
        if excluded.leaves_out_records(self._places(rows)):
            return "excluded"
        if any(row.get("workspaceUris") for row in rows):
            return None
        # Without the folder that was open there is only the name of the one Cursor keeps for it.
        kept = [d for row in rows if isinstance(d := row.get("workspaceProjectDir"), str) and d]
        if any(map(excluded.covers, kept)):
            return "excluded"
        return None if kept else "nowhere"

    @staticmethod
    def _places(rows: Iterable[dict]) -> Iterator[dict]:
        """All that can say where it worked: its rows, the folders they name, and what its tools
        were given, which is JSON inside JSON there."""
        for row in rows:
            yield row
            uris = row.get("workspaceUris")
            for folder in uris if isinstance(uris, list) else ():
                yield {"cwd": folder}
            call = row.get("toolFormerData")
            if isinstance(call, dict):
                for given in ("rawArgs", "params"):
                    yield {"name": call.get("name"), "input": _loaded(call.get(given))}


class _Database:
    """The rows of ``state.vscdb`` that hold conversations. No others are asked for, and nothing is
    written, not even beside it."""

    def __init__(self, path: Path):
        self._db = None
        try:
            with open(path, "rb") as file:
                in_wal_mode = file.read(19)[18:] == b"\x02"
            # SQLite puts two files beside a database in this mode also when it only reads it. One
            # that nobody has open needs none, and is read as a file that does not change.
            alone = in_wal_mode and not Path(f"{path}-wal").exists()
            how = "immutable=1" if alone else "mode=ro"
            self._db = sqlite3.connect(f"{path.absolute().as_uri()}?{how}", uri=True)
            keys = self._ask(
                "SELECT key FROM cursorDiskKV WHERE key >= 'composerData:' AND key < 'composerData;'"
            )
            self.names = sorted(key.partition(":")[2] for (key,) in keys)
            self.total = self._ask(
                "SELECT count(*) FROM cursorDiskKV WHERE key >= 'bubbleId:' AND key < 'bubbleId;'"
            )[0][0]
            columns = {row[1] for row in self._ask("PRAGMA table_info(composerHeaders)")}
            self.listed = {}
            if {"composerId", "isSubagent"} <= columns:
                self.listed = dict(self._ask("SELECT composerId, isSubagent FROM composerHeaders"))
        except FileNotFoundError as exc:
            raise CursorDatabaseError(f"no database of Cursor at {path}") from exc
        except (OSError, sqlite3.Error) as exc:
            self.close()
            raise CursorDatabaseError(f"{path} cannot be read as Cursor's: {exc}") from exc

    def _ask(self, query: str, *values) -> list:
        # All rows at once: a query left open would keep Cursor from writing.
        return self._db.execute(query, values).fetchall()

    def close(self) -> None:
        if self._db is not None:
            self._db.close()

    def __enter__(self) -> _Database:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def read(self, name: str) -> _Conversation:
        rows = self._ask("SELECT value FROM cursorDiskKV WHERE key = 'composerData:' || ?", name)
        row = _loaded(rows[0][0]) if rows else {}
        order = row.get("fullConversationHeadersOnly")
        order = order if isinstance(order, list) else []
        named = [h.get("bubbleId") for h in order if isinstance(h, dict)]
        found = []
        for bubble in dict.fromkeys(b for b in named if isinstance(b, str)):
            query = "SELECT value FROM cursorDiskKV WHERE key = 'bubbleId:' || ? || ':' || ?"
            found += self._ask(query, name, bubble)
        messages = [_loaded(value) for (value,) in found]
        return _Conversation(row, messages, len(named) - len(messages), bool(self.listed.get(name)))


def import_conversations(
    database: Optional[str],
    palace_path: str,
    *,
    wing: Optional[str] = None,
    agent: str = "mempalace",
    dry_run: bool = False,
) -> None:
    """File every conversation of ``database``, Cursor's own when it is None, and tell what was not.

    One that is filed already and has not gone on is skipped, so a second run adds nothing.
    """
    from .config import MempalaceConfig, canonical_wing

    config = MempalaceConfig(palace_path=palace_path)
    path = Path(database).expanduser() if database else database_path()
    wing = canonical_wing(wing, "wing") if wing else "wing_api"
    with _Database(path) as db:
        if dry_run:
            return _import(db, path, palace_path, config, wing, agent, dry_run)
        with mine_palace_lock(palace_path):
            return _import(db, path, palace_path, config, wing, agent, dry_run)


def _import(db: _Database, path: Path, palace_path: str, config, wing, agent, dry_run) -> None:
    writes_at_start = palace_write_serial()
    capture, excluded = config.convo_capture, config.exclude_projects
    smallest = config.min_chunk_size_explicit
    print("\n  MemPalace Import -- conversations of Cursor")
    print(f"  Wing:    {wing}")
    print(f"  Source:  {path}")
    print(f"  Palace:  {palace_path}")
    if dry_run:
        print("  DRY RUN -- nothing will be filed")
    print(f"  {capture.line}")
    print_off_notice()

    collection = _open_convo_collection(palace_path, dry_run=dry_run)
    aaak_col = None if dry_run else open_aaak_collection(palace_path)
    filed_already = {}
    if collection is not None:
        filed_already = prefetch_mined_set(
            collection,
            extract_mode="exchange",
            source_files=[f"{SOURCE}{name}" for name in db.names],
            source_fingerprints=True,
            wing=wing,
        )
    counts, rooms, left_out, failed = Counter(), Counter(), Counter(), []
    counts["empty"] = len(set(db.listed) - set(db.names))
    counts["loose"] = db.total
    for name in db.names:
        source = f"{SOURCE}{name}"
        try:
            talk = db.read(name)
            counts["loose"] -= len(talk.messages)
            counts["missing"] += talk.missing
            if talk.messages and (why := talk.left_out_by(excluded)):
                counts[why] += 1
                continue
            if filed_already.get(source) == talk.fingerprint:
                counts["skipped"] += 1
                continue
            with recording_transforms(
                spellcheck=config.convo_spellcheck,
                redact_private=config.redact_private_spans,
                capture=capture,
            ) as run:
                text = cursor_conversation(
                    list(talk.records()), subagent=talk.subagent, only_typed=True
                )
            left_out.update(run.left_out)
            if not text:
                counts["empty"] += not run.left_out
                continue
            text = redact_private_spans(text, enabled=config.redact_private_spans, transcript=True)
            chunks = chunk_exchanges(
                text,
                chunk_size=config.chunk_size,
                min_chunk_size=MIN_CHUNK_SIZE if smallest is None else smallest,
            )
            if dry_run:
                added, here = len(chunks), Counter(detect_convo_room(c["content"]) for c in chunks)
            else:
                added, here, _skipped = _file_chunks_locked(
                    collection,
                    source,
                    chunks,
                    wing,
                    None,
                    agent,
                    "exchange",
                    authored_at=talk.authored_at,
                    source_metadata={"source_fingerprint": talk.fingerprint},
                    transforms=run.transforms,
                    aaak_col=aaak_col,
                    palace_path=palace_path,
                )
            rooms.update(here)
            counts["filed"] += 1
            counts["drawers"] += added
        except MINE_ABORTS:
            raise
        except Exception as exc:
            failed.append(source)
            print(f"  ! [error] {source}: {type(exc).__name__}: {exc}", file=sys.stderr)

    if not dry_run:
        _compute_hallways_for_wing_safe(wing, collection, counts["drawers"], config=config)
        _validate_palace_fts5_after_mine(palace_path, writes_since=writes_at_start)
    _print_summary(counts, rooms, left_out, len(failed))
    raise_if_files_failed(failed, len(db.names))


def _print_summary(counts: Counter, rooms: Counter, left_out: Counter, failed: int) -> None:
    from .capture import left_out_line

    print(f"\n  Conversations filed: {counts['filed']}")
    print(f"  Conversations skipped (already filed): {counts['skipped']}")
    for key, what in (
        ("excluded", "Conversations of excluded projects, not stored"),
        ("nowhere", "Conversations that name no folder, not stored with exclude_projects"),
        ("empty", "Conversations with no messages in the database"),
        ("missing", "Messages missing from the database"),
        ("loose", "Messages in no conversation, not read"),
    ):
        if counts[key]:
            print(f"  {what}: {counts[key]}")
    if failed:
        print(f"  Conversations failed: {failed}")
    if left_out:
        print(f"  {left_out_line(left_out)}")
    print(f"  Drawers filed: {counts['drawers']}")
    _print_room_counts(rooms)
    print()
