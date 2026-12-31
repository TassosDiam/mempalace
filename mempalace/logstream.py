"""
logstream.py — Agent coordination event log for MemPalace (RFC 003)
===================================================================

A small append-only event layer stored in the active palace directory as
``logstream.sqlite3``. Agents use it to delegate work, wait for replies,
and exchange exact patch/file artifacts through the shared MemPalace hub
without a human relaying messages between machines.

Design constraints (RFC 003):

- No Chroma dependency, no vector index open — plain SQLite only.
- Append-only: events are immutable; corrections are new events that
  reference prior events (see :meth:`Logstream.ack_event`).
- Exact payloads: event bodies and artifact content are stored verbatim.
- Safe under concurrent HTTP requests (WAL + per-instance lock, same
  pattern as ``knowledge_graph.py``).
- Explicit size limits with clear errors, never silent truncation.

Usage:
    from mempalace.logstream import Logstream

    ls = Logstream(db_path="/path/to/palace/logstream.sqlite3")
    evt = ls.append_event(
        type="task.request", stream="project/mempalace", room="delegation",
        from_agent="mac-codex", to_agent="windows-codex",
        correlation_id="task_123", body="Please fix search echo ranking.",
    )
    reply = ls.wait_events(correlation_id="task_123", type="patch.ready",
                           timeout_ms=300_000)
"""

import contextlib
import json
import logging
import os
import random
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Optional

from . import paths
from .config import sanitize_iso_temporal, strip_lone_surrogates
from .fsio import atomic_publish, read_published_bytes
from .hlc import parse as parse_hlc
from .timeutil import filename_stamp, utc_now_z

logger = logging.getLogger(__name__)

LOGSTREAM_DB_FILENAME = "logstream.sqlite3"

# Size limits (RFC 003 suggested defaults). Byte lengths of the UTF-8
# encoding, checked with explicit errors — payloads are never truncated.
DEFAULT_MAX_BODY_BYTES = 256 * 1024
DEFAULT_MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024
# Lists and objects within each other. The secret detector goes down into them, and what it cannot
# read to the end no peer is given.
MAX_METADATA_DEPTH = 100

# Wait limits: polling loop inside one MCP request, 250-1000 ms with jitter.
MAX_WAIT_TIMEOUT_MS = 300_000
_POLL_BASE_S = 0.25
_POLL_MAX_S = 1.0

MAX_LIST_LIMIT = 500
DEFAULT_LIST_LIMIT = 50

EVENT_STATUSES = frozenset(
    {"open", "claimed", "ready", "applied", "blocked", "failed", "superseded"}
)
ARTIFACT_KINDS = frozenset({"patch", "file", "log", "json", "note"})
ACK_EVENT_TYPE = "event.ack"

# Event types are dotted lowercase identifiers (task.request, patch.ready).
# Routing fields must stay structured — agents should never have to infer
# them from prose — so the character set is enforced, not just length.
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")

_MAX_ROUTING_LENGTH = 256

# How long one request of a peer may judge what it is given. A peer waits 30 seconds for an answer
# and then asks for the same page again; the verdicts are kept, so the next request gets further.
JUDGE_SECONDS = 5.0

# The texts in which a secret is looked for, in what a peer sends and in what it is given: first
# those that the author wrote, then those that were made for it.
_EVENT_FIELDS = (
    (
        "stream",
        "room",
        "topic",
        "from_agent",
        "to_agent",
        "correlation_id",
        "branch",
        "base_commit",
        "status",
        "body",
        "metadata",
    ),
    ("id", "type", "created_at", "origin_replica", "hlc", "artifact_ids"),
)
_ARTIFACT_FIELDS = (
    ("created_by", "content", "metadata"),
    ("id", "created_at", "origin_replica"),
)


# The columns of an event that are the same on every machine, whatever origin it stands under.
_OF_THE_AUTHOR = (
    "type",
    "stream",
    "room",
    "topic",
    "from_agent",
    "to_agent",
    "correlation_id",
    "branch",
    "base_commit",
    "status",
    "body",
    "created_at",
    "metadata_json",
)


def _texts(fields: tuple, record: dict) -> list:
    """The texts of an event or an artifact as the detector reads them."""
    return [{key: record.get(key) for key in part} for part in fields]


# Why an event of a peer was refused, beside the rules that found a secret in it.
UNREADABLE = "unreadable"
ID_TAKEN = "id-taken"


class RefusedOp(ValueError):
    """What a peer sent has the right form and is not stored. The next round would find the same, so
    it is written down and passed by. ``kinds`` says why: rules of the secret detector,
    ``UNREADABLE`` or ``ID_TAKEN``."""

    def __init__(self, said: str, kinds):
        self.kinds = frozenset(kinds)
        super().__init__(said)


class HoldsSecret(RefusedOp):
    """It holds what the secret detector would hide. Rewritten, it would no longer be what its author
    and every other replica hold."""

    def __init__(self, what: str, kinds):
        super().__init__(f"{what} holds a secret ({', '.join(sorted(kinds))})", kinds)


def _refuse_secrets(what: str, texts: list) -> None:
    """Raise :class:`HoldsSecret` when a write of our own would hide something in ``texts``, and
    :class:`RefusedOp` when the detector cannot read them."""
    from .redact_gates import Unreadable, secret_kinds

    try:
        kinds = secret_kinds(texts)
    except Unreadable as exc:
        raise RefusedOp(f"{what} cannot be read: {exc}", {UNREADABLE}) from None
    if kinds:
        raise HoldsSecret(what, kinds)


def could_be_refused_op(row: dict, event: dict) -> bool:
    """Whether ``event``, which a peer gives for a ``row`` of the register, can be the one that was
    refused: another one of its number is no answer to what the user asks for. An id is written down
    without its secrets. One that was taken says nothing, since the right event has another."""
    from .redact import could_be_of

    if row["kinds"] == ID_TAKEN:
        return True
    return could_be_of(row["event_id"], _sanitize_routing(event.get("id"), "id"))


def patch_placeholder_warning(kind: str, content: str) -> Optional[str]:
    """What to say of a patch that holds the placeholder of a secret, or None. ``git apply`` takes
    it for text and writes it into the file, without an error."""
    from .redact import count_placeholders

    count = count_placeholders(content) if kind == "patch" else 0
    if not count:
        return None
    return (
        f"patch content holds {count} placeholder(s) of secrets that were hidden; git apply writes "
        "a placeholder into the file as it is — put the values in by hand after applying"
    )


def _utc_now_iso() -> str:
    """Canonical UTC timestamp, second precision: YYYY-MM-DDTHH:MM:SSZ.

    Matches the canonical temporal shape accepted by
    ``config.sanitize_iso_temporal`` so ``since_created_at`` filters
    compare like against like. Ordering ties within one second are
    resolved by the SQLite rowid (``seq``), not the timestamp.
    """
    return utc_now_z()


def _new_id(prefix: str) -> str:
    """Server-generated id: readable UTC stamp + random suffix.

    Uniqueness comes from the random suffix; ordering guarantees come
    from the rowid, so clock skew between writers cannot reorder or
    collide events.
    """
    stamp = filename_stamp("T", utc=True)
    return f"{prefix}_{stamp}_{secrets.token_hex(6)}"


def _sanitize_routing(value, field_name: str, required: bool = True) -> Optional[str]:
    """Validate a short routing field (stream, room, agent, correlation_id).

    Streams may contain ``/`` (``project/mempalace``), so this is looser
    than ``config.sanitize_name`` — but null bytes, control characters,
    and over-length values are still rejected.
    """
    if value is None or value == "":
        if required:
            raise ValueError(f"{field_name} must be a non-empty string")
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    value = strip_lone_surrogates(value.strip())
    if len(value) > _MAX_ROUTING_LENGTH:
        raise ValueError(f"{field_name} exceeds maximum length of {_MAX_ROUTING_LENGTH} characters")
    if any(ord(ch) < 0x20 or ch == "\x7f" for ch in value):
        raise ValueError(f"{field_name} contains control characters")
    return value


# An error repeats what an author here gave, who has to find it. What a peer sent is never repeated,
# in this and in the next functions: its text can hold anything, and an error goes to the log and
# to what the hub shows.


def _sanitize_event_type(value, remote: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("type must be a non-empty string")
    value = value.strip()
    if not _EVENT_TYPE_RE.match(value):
        raise ValueError(
            f"{'type' if remote else f'type={value!r}'} is not a valid event type "
            "(lowercase letters, digits, '.', '_', '-'; max 64 chars)"
        )
    return value


def _sanitize_status(value, remote: bool = False) -> Optional[str]:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or value not in EVENT_STATUSES:
        allowed = ", ".join(sorted(EVENT_STATUSES))
        raise ValueError(f"{'status' if remote else f'status={value!r}'} is not one of: {allowed}")
    return value


def _sanitize_body(value, max_bytes: int, field_name: str = "body") -> str:
    """Validate verbatim payload text. Empty is allowed; ``None`` becomes ''."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if "\x00" in value:
        raise ValueError(f"{field_name} contains null bytes")
    value = strip_lone_surrogates(value)
    size = len(value.encode("utf-8"))
    if size > max_bytes:
        raise ValueError(f"{field_name} is {size} bytes; maximum is {max_bytes} bytes")
    return value


# origin_seq values are read back from JSON by every peer; 2**53-1 is the
# largest integer each of them represents exactly.
MAX_ORIGIN_SEQ = 2**53 - 1
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _sanitize_origin_seq(value) -> int:
    """A remote op's per-origin sequence number: a positive JSON-safe integer."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_ORIGIN_SEQ:
        raise ValueError(f"origin_seq is not an integer between 1 and {MAX_ORIGIN_SEQ}")
    return value


def _sanitize_page(origin, after_seq, limit) -> tuple:
    """The origin and the limit of a page of ops."""
    origin = _sanitize_routing(origin, "origin")
    if not isinstance(after_seq, int) or after_seq < 0:
        raise ValueError("after_seq must be a non-negative integer")
    if not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    return origin, min(limit, MAX_LIST_LIMIT)


def _sanitize_hlc(value) -> str:
    """A remote op's HLC stamp, in the fixed-width form ``hlc.render`` produces.

    The clock is seeded from the newest stamp in the log on every open, so a
    stamp ``hlc.parse`` rejects must never reach the table: it would sort
    above every well-formed one and fail the next ``Logstream()``.
    """
    text = _sanitize_routing(value, "hlc")
    parse_hlc(text)
    return text


def _check_depth(metadata) -> None:
    """Raise ``ValueError`` for metadata of an author here that is nested too deep. A peer's is not
    judged by this: it is refused when the detector cannot read it."""
    level = [metadata] if isinstance(metadata, dict) else []
    for _ in range(MAX_METADATA_DEPTH):
        within = {}  # each once, since a value can be in several places, itself included
        for outer in level:
            for inner in outer.values() if isinstance(outer, dict) else outer:
                if isinstance(inner, (dict, list, tuple)):
                    within[id(inner)] = inner
        level = list(within.values())
        if not level:
            return
    raise ValueError(f"metadata is nested more than {MAX_METADATA_DEPTH} levels deep")


def _sanitize_metadata(value) -> str:
    """Validate optional metadata dict and return its canonical JSON text."""
    if value is None:
        return "{}"
    if not isinstance(value, dict):
        raise ValueError("metadata must be an object")
    try:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"metadata is not JSON-serializable: {exc}") from None
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise ValueError(f"metadata exceeds maximum size of {MAX_METADATA_BYTES} bytes")
    return encoded


# ── Watch filters (RFC 003 follow-up: background watchers) ──────────────
#
# ``list_events`` filters are single-valued and positive-only, because they
# map straight onto indexed SQL equality. A watcher needs two things that
# shape cannot express:
#
#   * "wake me for task.request OR patch.ready" — several values per field
#   * "everything addressed to me EXCEPT my own broadcasts" — a negation
#
# The second is not a nicety. ``to_agent=<me>`` deliberately also matches
# broadcast events (``to_agent='*'``), and an agent's own broadcasts are
# broadcasts — so a naive watcher wakes itself every time it posts a status.
#
# Watch therefore pushes down whatever single-valued filters it can (keeping
# the SQL selective) and applies the multi-valued and negative parts here.


def normalize_watch_values(value) -> Optional[set]:
    """Coerce a watch filter argument to a set of strings, or ``None``.

    ``None`` means "any" — an absent filter, not an empty one. An argument
    holding only blanks collapses to ``None`` for the same reason, so a
    stray ``--type ""`` cannot silently match nothing forever.
    """
    if value is None:
        return None
    values = [value] if isinstance(value, str) else list(value)
    out = {str(v) for v in values if v not in (None, "")}
    return out or None


def event_matches_watch(
    event: dict,
    *,
    streams=None,
    rooms=None,
    topics=None,
    types=None,
    statuses=None,
    to_agents=None,
    from_agents=None,
    exclude_from_agents=None,
    correlation_ids=None,
) -> bool:
    """Client-side half of a watch filter. Every argument is a set or ``None``.

    Exclusion beats every positive match: an event from an excluded writer is
    rejected even when it satisfies the rest of the filter.
    """
    if exclude_from_agents and event.get("from_agent") in exclude_from_agents:
        return False

    def _ok(allowed, actual, broadcast_matches=False):
        if not allowed:
            return True
        if actual in allowed:
            return True
        # ``to_agent='*'`` reaches everyone, mirroring list_events' SQL.
        return broadcast_matches and actual == "*"

    return (
        _ok(streams, event.get("stream"))
        and _ok(rooms, event.get("room"))
        and _ok(topics, event.get("topic"))
        and _ok(types, event.get("type"))
        and _ok(statuses, event.get("status"))
        and _ok(correlation_ids, event.get("correlation_id"))
        and _ok(from_agents, event.get("from_agent"))
        and _ok(to_agents, event.get("to_agent"), broadcast_matches=True)
    )


def sanitize_watch_spec(spec: dict) -> dict:
    """Validate and normalize every value in a watch spec.

    ``list_events`` sanitizes the filters it is given, so a *single-valued*
    watch filter is checked for free by being pushed down. Multi-valued ones
    are not pushed down and were therefore compared raw, which made
    validation depend on how many values you happened to pass:
    ``--type Task.Request`` alone was rejected, while
    ``--type Task.Request --type patch.ready`` was silently accepted and then
    matched nothing, leaving the watcher waiting forever for an event type
    that cannot exist.

    Sanitizing here — with the same functions ``list_events`` uses — makes
    the two paths agree, and normalizes values (stripping whitespace) so a
    padded routing value still matches. Raises ``ValueError`` naming the
    offending value.
    """
    sanitized = {}
    for key, field in (
        ("streams", "stream"),
        ("rooms", "room"),
        ("topics", "topic"),
        ("to_agents", "to_agent"),
        ("from_agents", "from_agent"),
        ("exclude_from_agents", "exclude_from_agent"),
        ("correlation_ids", "correlation_id"),
    ):
        values = spec.get(key)
        sanitized[key] = {_sanitize_routing(v, field) for v in values} if values else values
    types = spec.get("types")
    sanitized["types"] = {_sanitize_event_type(v) for v in types} if types else types
    statuses = spec.get("statuses")
    sanitized["statuses"] = {_sanitize_status(v) for v in statuses} if statuses else statuses
    return sanitized


def pushdown_watch_filters(spec: dict) -> dict:
    """The subset of a watch spec that ``list_events`` can evaluate in SQL.

    Only single-valued fields push down. Narrowing the query is an
    optimization, never a correctness dependency — whatever stays behind is
    re-checked by :func:`event_matches_watch` on every candidate row.
    """
    pushdown = {}
    for key, column in (
        ("streams", "stream"),
        ("rooms", "room"),
        ("topics", "topic"),
        ("types", "type"),
        ("statuses", "status"),
        ("correlation_ids", "correlation_id"),
        ("to_agents", "to_agent"),
        ("from_agents", "from_agent"),
    ):
        values = spec.get(key)
        if values and len(values) == 1:
            pushdown[column] = next(iter(values))
    return pushdown


# Watch state-file conditions. "No cursor" is not one fact but four, and
# conflating them loses events: see read_watch_state.
WATCH_STATE_ABSENT = "absent"
WATCH_STATE_OK = "ok"
WATCH_STATE_EMPTY = "empty"
WATCH_STATE_CORRUPT = "corrupt"


def sanitize_watch_state_basename(agent: str) -> str:
    """Turn an agent identity into a state-file basename (no directories).

    RFC 005 identities use colons (``windows:grok:mempalace``), which are
    illegal in Windows filenames. Slashes would escape ``~/.mempalace/watch``.
    """
    agent = (agent or "").strip()
    if not agent:
        raise ValueError("agent identity is required to name a watch state file")
    # Double "_" before mapping ":" so identities that differ only in where
    # "_" and ":" sit (a:b_c:proj vs a_b:c:proj) never share one cursor file.
    safe = agent.replace("_", "__").replace(":", "_").replace("/", "_").replace("\\", "_")
    if safe in {".", ".."} or not safe:
        raise ValueError("agent identity sanitizes to an empty state-file name")
    return safe


def default_watch_state_file(agent: str, *, home: Optional[str] = None) -> str:
    """``~/.mempalace/watch/<sanitized-agent>.json`` for ``logstream watch``."""
    return str(paths.state_path("watch", f"{sanitize_watch_state_basename(agent)}.json", home=home))


def resolve_watch_state_file(state_file: Optional[str], agent: Optional[str]) -> Optional[str]:
    """Choose a watch state-file path.

    ``None`` means "apply the default from ``--agent``". An empty string is
    an explicit disable (tests, or a caller that does not want a cursor).
    A non-empty string is used as-is.
    """
    if state_file:
        return state_file
    if state_file == "":
        return None
    if agent:
        return default_watch_state_file(agent)
    return None


def read_watch_state(path: str) -> tuple:
    """Return ``(cursor, condition)`` for a watch state file.

    A cursor of ``None`` is ambiguous and the ambiguity is dangerous, so the
    condition disambiguates it:

    ``absent``
        No state file. A genuine first run — the caller may start at the tip.
    ``ok``
        A usable cursor; resume strictly after it.
    ``empty``
        The file exists and records ``cursor: null`` — the watcher started
        against an empty log and has not seen an event yet. **Not** a first
        run: treating it as one and jumping to the tip would skip whatever
        arrived while the watcher was stopped, and the next checkpoint would
        make that permanent.
    ``corrupt``
        Unreadable, truncated, or valid JSON that is not an object. Costs a
        replay, never a skip — refusing to start would cost every event
        after it, and skipping would lose them silently.
    """
    if not path:
        return None, WATCH_STATE_ABSENT
    # Deliberately no os.path.exists() preflight. It answers False both for
    # "no such file" and for "cannot traverse the parent directory", so a
    # checkpoint that exists but is momentarily unreachable would be read as
    # a first run and skip every event since the stored cursor. Opening
    # directly lets FileNotFoundError mean absent and every other OSError
    # (permissions, a directory in the way, I/O error) mean corrupt — which
    # replays. It also closes the exists()/open() race.
    try:
        payload = json.loads(read_published_bytes(path).decode("utf-8"))
    except FileNotFoundError:
        return None, WATCH_STATE_ABSENT
    except (OSError, ValueError):
        return None, WATCH_STATE_CORRUPT
    if not isinstance(payload, dict):
        return None, WATCH_STATE_CORRUPT
    cursor = payload.get("cursor")
    if isinstance(cursor, str) and cursor:
        return cursor, WATCH_STATE_OK
    if "cursor" in payload:
        return None, WATCH_STATE_EMPTY
    return None, WATCH_STATE_CORRUPT


def write_watch_cursor(path: str, cursor: str, agent: str = None, required: bool = False) -> None:
    """Persist a watch cursor atomically.

    Written to a temp file and renamed so a crash mid-write cannot leave a
    half-file that reads back as a *different, earlier* cursor — that would
    silently replay events the watcher had already handled.

    Ordinary checkpoints are best effort, because losing one costs a replay
    while crashing the watcher costs every event after it. That trade-off
    inverts for the *first* checkpoint of a fresh watch: if it never lands,
    the next launch sees no state file, calls itself a first run, and starts
    at the tip — skipping everything that arrived in between, permanently.
    Pass ``required=True`` there so the failure is raised rather than
    swallowed.
    """
    if not path:
        return
    # ``cursor`` may be None: a watcher that started against an empty log
    # must still leave a file behind, or its next launch looks like a first
    # run and skips whatever arrived in between.
    payload = {"cursor": cursor or None, "updated_at": _utc_now_iso()}
    if agent:
        payload["agent"] = agent
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        atomic_publish(
            path,
            lambda handle: json.dump(payload, handle),
            private=False,
            follow_symlinks=False,
        )
    except OSError:
        logger.debug("could not persist watch cursor to %s", path, exc_info=True)
        if required:
            raise


# The events ``e`` of :origin that a peer is given by :rules, each with its verdict ``v`` if there is
# one. It is one statement with the gap in it: a pull of another process can refuse an event and
# store the next one between two.
_SERVED = """
    FROM events e LEFT JOIN verdicts v ON v.what = 'event' AND v.id = e.id AND v.rules = :rules
    WHERE e.origin_replica = :origin AND coalesce(v.withheld, 0) = 0 AND e.origin_seq < coalesce((
        SELECT min(seq) FROM (
            SELECT origin_seq AS seq FROM refused_ops WHERE origin = :origin
            UNION ALL
            SELECT g.origin_seq FROM verdicts w CROSS JOIN events g ON g.id = w.id
            WHERE w.what = 'event' AND w.rules = :rules AND w.withheld
                AND g.origin_replica = :origin
        ) WHERE :origin != :own
    ), 9223372036854775807)
"""


# A verdict on an event or an artifact. All but the first withhold it.
_GIVEN, _HOLDS_SECRET, _UNREADABLE = 0, 1, 2


class _Judge:
    """Says for one request what is withheld, and collects what it found out in ``new``.

    With ``rules`` None, while the filter of what is shown is off, nothing is withheld.

    A verdict is kept with the rules it was made by, and the secrets that are exported to this
    process are no part of them. So a row that was found clean is looked through for those, and
    judged again when one is in it.
    """

    def __init__(self, ls: "Logstream", rules: Optional[str]):
        from .redact import exported_values

        self.ls, self.rules, self.new = ls, rules, {}
        self.turned: set = set()  # artifacts that were found clean once, and are withheld now
        self._exported = exported_values() if rules is not None else ()
        self._clean: set = set()  # artifacts with nothing exported in them
        self._looked = False
        self._end = time.monotonic() + JUDGE_SECONDS

    def event(self, event: dict, kept: Optional[int] = None) -> Optional[int]:
        """The verdict on an event, for itself and for the artifacts that it names; ``kept`` is the
        one that it has. None when the time is up."""
        if self.rules is None:
            return _GIVEN
        if kept is not None and not self._exported:
            return kept
        if kept is not None:
            if (self.new or self._looked) and self._late():
                return None
            self._looked = True
        try:
            artifact_ids = [_sanitize_routing(a, "artifact_id") for a in event["artifact_ids"]]
        except ValueError:
            # From before the ids of a peer were checked. Nobody could ask for it.
            self.new["event", event["id"]] = _UNREADABLE
            return _UNREADABLE
        # The artifacts first: each has a verdict of its own to keep, so a request that has time
        # for only one of them still brings the event nearer.
        for artifact_id in artifact_ids:
            verdict = self.artifact(artifact_id)
            if verdict is None:
                return None
            if verdict != _GIVEN:
                self.new["event", event["id"]] = verdict
                return verdict
        texts = _texts(_EVENT_FIELDS, event)
        if kept is not None and not self._is_exported(texts):
            return kept
        return self._read("event", event["id"], texts)

    def artifact(self, artifact_id: str) -> Optional[int]:
        """The verdict on an artifact; None when the time is up."""
        if self.rules is None:
            return _GIVEN
        artifact_id = _sanitize_routing(artifact_id, "artifact_id")
        if ("artifact", artifact_id) in self.new:
            return self.new["artifact", artifact_id]
        kept = self.ls._kept_verdict("artifact", artifact_id, self.rules)
        if kept is not None and (
            kept != _GIVEN or not self._exported or artifact_id in self._clean
        ):
            return kept
        artifact = self.ls.get_artifact(artifact_id)
        if artifact is None:
            return _GIVEN  # nothing to withhold, and no event is stored before its artifacts
        texts = _texts(_ARTIFACT_FIELDS, artifact)
        if kept is not None and not self._is_exported(texts):
            self._clean.add(artifact_id)
            return kept
        verdict = self._read("artifact", artifact_id, texts)
        if kept is not None and verdict:
            self.turned.add(artifact_id)
        return verdict

    def _late(self) -> bool:
        return time.monotonic() > self._end

    def _is_exported(self, texts: list) -> bool:
        from .redact_gates import mentions

        return mentions(texts, self._exported)

    def _read(self, what: str, id_: str, texts: list) -> Optional[int]:
        from .redact_gates import Unreadable, holds_secret

        if self.new and self._late():
            return None  # but never before the first, or no request would come to an end
        try:
            verdict = _HOLDS_SECRET if holds_secret(texts) else _GIVEN
        except Unreadable:
            verdict = _UNREADABLE
        self.new[what, id_] = verdict
        return verdict


class Logstream:
    """Durable append-only coordination log (events + artifacts).

    Storage and threading mirror ``KnowledgeGraph``: one SQLite file in
    WAL mode, a per-instance lock around writes, ``check_same_thread=False``
    so the MCP HTTP server can call from worker threads.
    """

    def __init__(
        self,
        db_path: str,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
        replica_id: str = None,
    ):
        from .replica import get_replica_id

        self.db_path = str(db_path)
        self.max_body_bytes = max_body_bytes
        self.max_artifact_bytes = max_artifact_bytes
        db_parent = Path(self.db_path).parent
        db_parent.mkdir(parents=True, exist_ok=True)
        try:
            db_parent.chmod(0o700)
        except (OSError, NotImplementedError):
            pass
        # RFC 004 provenance: every op is stamped with the replica that authored it.
        # replica.json lives in the palace dir (the db's parent).
        self.replica_id = replica_id or get_replica_id(str(db_parent))
        self._connection = None
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        from .hlc import HybridLogicalClock

        conn = self._conn()
        conn.executescript("""
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                type TEXT NOT NULL,
                stream TEXT NOT NULL,
                room TEXT NOT NULL,
                topic TEXT,
                from_agent TEXT NOT NULL,
                to_agent TEXT,
                correlation_id TEXT,
                branch TEXT,
                base_commit TEXT,
                status TEXT,
                body TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                origin_replica TEXT,
                origin_seq INTEGER,
                hlc TEXT
            );

            CREATE INDEX IF NOT EXISTS events_stream_created_idx
                ON events(stream, created_at);
            CREATE INDEX IF NOT EXISTS events_correlation_rowid_idx
                ON events(correlation_id);
            CREATE INDEX IF NOT EXISTS events_to_agent_rowid_idx
                ON events(to_agent);
            CREATE INDEX IF NOT EXISTS events_type_rowid_idx
                ON events(type);

            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                origin_replica TEXT
            );

            CREATE INDEX IF NOT EXISTS artifacts_sha256_idx ON artifacts(sha256);

            CREATE TABLE IF NOT EXISTS event_artifacts (
                event_id TEXT NOT NULL,
                artifact_id TEXT NOT NULL,
                PRIMARY KEY (event_id, artifact_id)
            );

            -- Events of peers that were refused, most for a secret in them, without the secret. A
            -- pull goes on after them, so each is asked for once.
            CREATE TABLE IF NOT EXISTS refused_ops (
                origin TEXT NOT NULL,
                origin_seq INTEGER NOT NULL,
                event_id TEXT NOT NULL,
                peer TEXT NOT NULL,
                kinds TEXT NOT NULL,
                rules TEXT NOT NULL,
                refused_at TEXT NOT NULL,
                PRIMARY KEY (origin, origin_seq)
            );

            -- Whether an event or an artifact is withheld from peers, by the rules of that name: 0,
            -- 1 for a secret, 2 when the detector cannot read it.
            -- A peer chooses the ids of its events, so one can be the id of an artifact here.
            CREATE TABLE IF NOT EXISTS verdicts (
                what TEXT NOT NULL,
                id TEXT NOT NULL,
                withheld INTEGER NOT NULL,
                rules TEXT NOT NULL,
                PRIMARY KEY (what, id)
            ) WITHOUT ROWID;
        """)
        self._migrate_schema(conn)
        conn.commit()
        # Seed the HLC from the newest stamp in the log so monotonicity
        # survives restarts (RFC 004 op envelope).
        self._clock = HybridLogicalClock(self.replica_id, last=self._newest_valid_hlc(conn))

    @staticmethod
    def _newest_valid_hlc(conn):
        """The newest well-formed hlc stamp in the log, or None.

        Every stamp is checked on its way in (``tick()`` locally,
        ``_sanitize_hlc`` for remote ops), but a log written before that
        check may hold one ``parse`` rejects. Such a stamp sorts above every
        well-formed one in SQLite's TEXT order, so ``max(hlc)`` would hand it
        to the clock and the replica could never be opened again. Walking
        down from the top and skipping what does not parse keeps the log
        openable; the skipped rows stay where they are and are otherwise
        inert. The first row parses in any healthy log, so this reads one.
        """
        skipped = 0
        cursor = conn.execute("SELECT hlc FROM events WHERE hlc IS NOT NULL ORDER BY hlc DESC")
        for row in cursor:
            stamp = row[0]
            try:
                parse_hlc(stamp)
            except ValueError:
                skipped += 1
                continue
            break
        else:
            stamp = None
        if skipped:
            logger.warning(
                "logstream: %d malformed hlc stamp(s) ignored while seeding the clock", skipped
            )
        return stamp

    def _migrate_schema(self, conn):
        """RFC 004 / RFC 003 migration: add provenance and topic columns to pre-existing logs.

        Fresh databases get the columns from the canonical CREATE TABLE; this
        path upgrades logs created before provenance or topic fields were added.
        Backfill stamps existing rows as authored by THIS replica with origin_seq = rowid
        and an HLC derived from created_at + rowid.
        """
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
        if "topic" not in existing:
            conn.execute("ALTER TABLE events ADD COLUMN topic TEXT")
        conn.executescript("""
            DROP INDEX IF EXISTS events_correlation_idx;
            DROP INDEX IF EXISTS events_to_agent_idx;
            DROP INDEX IF EXISTS events_topic_created_idx;
            DROP INDEX IF EXISTS events_type_idx;

            -- The implicit rowid suffix keeps append-order pages in index order.
            CREATE INDEX IF NOT EXISTS events_correlation_rowid_idx
                ON events(correlation_id);
            CREATE INDEX IF NOT EXISTS events_to_agent_rowid_idx
                ON events(to_agent);
            CREATE INDEX IF NOT EXISTS events_topic_rowid_idx
                ON events(topic);
            CREATE INDEX IF NOT EXISTS events_type_rowid_idx
                ON events(type);
        """)
        if "origin_replica" not in existing:
            conn.execute("ALTER TABLE events ADD COLUMN origin_replica TEXT")
        if "origin_seq" not in existing:
            conn.execute("ALTER TABLE events ADD COLUMN origin_seq INTEGER")
        if "hlc" not in existing:
            conn.execute("ALTER TABLE events ADD COLUMN hlc TEXT")
        art_existing = {row["name"] for row in conn.execute("PRAGMA table_info(artifacts)")}
        if "origin_replica" not in art_existing:
            conn.execute("ALTER TABLE artifacts ADD COLUMN origin_replica TEXT")

        from .hlc import render as hlc_render

        rows = conn.execute(
            "SELECT rowid, created_at FROM events WHERE origin_replica IS NULL"
        ).fetchall()
        for row in rows:
            try:
                ms = int(
                    datetime.strptime(row["created_at"], "%Y-%m-%dT%H:%M:%SZ")
                    .replace(tzinfo=timezone.utc)
                    .timestamp()
                    * 1000
                )
            except ValueError:
                ms = 0
            conn.execute(
                "UPDATE events SET origin_replica = ?, origin_seq = rowid, hlc = ? WHERE rowid = ?",
                (
                    self.replica_id,
                    hlc_render(ms, min(row["rowid"], 0xFFFFFF), self.replica_id),
                    row["rowid"],
                ),
            )
        conn.execute(
            "UPDATE artifacts SET origin_replica = ? WHERE origin_replica IS NULL",
            (self.replica_id,),
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS events_origin_seq_idx "
            "ON events(origin_replica, origin_seq)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS events_hlc_idx ON events(hlc)")

    def _conn(self):
        if self._connection is None:
            self._connection = sqlite3.connect(self.db_path, timeout=10, check_same_thread=False)
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.row_factory = sqlite3.Row
        return self._connection

    def close(self):
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # ── Row shaping ───────────────────────────────────────────────────────

    @staticmethod
    def _event_dict(row, artifact_ids: Optional[list] = None) -> dict:
        try:
            metadata = json.loads(row["metadata_json"])
        except (ValueError, TypeError):
            metadata = {}
        return {
            "id": row["id"],
            "seq": row["rowid"],
            # RFC 004 additive fields — committed compat surface. `seq` stays
            # the LOCAL arrival cursor; `origin_seq` is the author's counter;
            # `hlc` is the cross-replica display/merge order.
            "origin_replica": row["origin_replica"],
            "origin_seq": row["origin_seq"],
            "hlc": row["hlc"],
            "type": row["type"],
            "stream": row["stream"],
            "room": row["room"],
            "topic": row["topic"],
            "from_agent": row["from_agent"],
            "to_agent": row["to_agent"],
            "correlation_id": row["correlation_id"],
            "branch": row["branch"],
            "base_commit": row["base_commit"],
            "status": row["status"],
            "artifact_ids": artifact_ids or [],
            "body": row["body"],
            "created_at": row["created_at"],
            "metadata": metadata,
        }

    def _attach_artifact_ids(self, conn, events: list[dict]) -> list[dict]:
        if not events:
            return events
        by_id = {e["id"]: e for e in events}
        placeholders = ",".join("?" for _ in by_id)
        rows = conn.execute(
            f"SELECT event_id, artifact_id FROM event_artifacts "
            f"WHERE event_id IN ({placeholders}) ORDER BY artifact_id",
            list(by_id),
        ).fetchall()
        for row in rows:
            by_id[row["event_id"]]["artifact_ids"].append(row["artifact_id"])
        return events

    # ── Write operations (append-only) ────────────────────────────────────

    def append_event(
        self,
        type: str,
        stream: str,
        room: str,
        from_agent: str,
        to_agent: str = None,
        correlation_id: str = None,
        branch: str = None,
        base_commit: str = None,
        status: str = None,
        body: str = "",
        metadata: dict = None,
        artifact_ids: list = None,
        topic: str = None,
    ) -> dict:
        """Append one immutable event. Returns the stored event dict.

        ``artifact_ids`` must reference already-stored artifacts; unknown
        ids are rejected so readers never see a dangling reference.
        """
        from .redact_gates import redact_value

        _check_depth(metadata)
        # Secrets are redacted before the limits are checked, so they bound what is stored.
        # Routing fields go by the key table, so a filter redacted the same way still matches.
        routing = redact_value(
            {
                "stream": stream,
                "room": room,
                "topic": topic,
                "from_agent": from_agent,
                "to_agent": to_agent,
                "correlation_id": correlation_id,
                "branch": branch,
                "base_commit": base_commit,
                "status": status,
                "body": body,
                "metadata": metadata,
            }
        )
        stream, room, topic = routing["stream"], routing["room"], routing["topic"]
        from_agent, to_agent = routing["from_agent"], routing["to_agent"]
        correlation_id, branch = routing["correlation_id"], routing["branch"]
        base_commit, status = routing["base_commit"], routing["status"]
        body, metadata = routing["body"], routing["metadata"]
        type = _sanitize_event_type(type)
        stream = _sanitize_routing(stream, "stream")
        room = _sanitize_routing(room, "room")
        topic = _sanitize_routing(topic, "topic", required=False)
        from_agent = _sanitize_routing(from_agent, "from_agent")
        to_agent = _sanitize_routing(to_agent, "to_agent", required=False)
        correlation_id = _sanitize_routing(correlation_id, "correlation_id", required=False)
        branch = _sanitize_routing(branch, "branch", required=False)
        base_commit = _sanitize_routing(base_commit, "base_commit", required=False)
        status = _sanitize_status(status)
        body = _sanitize_body(body, self.max_body_bytes)
        metadata_json = _sanitize_metadata(metadata)

        if artifact_ids is None:
            artifact_ids = []
        if not isinstance(artifact_ids, list) or not all(
            isinstance(a, str) and a for a in artifact_ids
        ):
            raise ValueError("artifact_ids must be a list of artifact id strings")
        artifact_ids = list(dict.fromkeys(artifact_ids))  # dedup, keep order

        event_id = _new_id("evt")
        created_at = _utc_now_iso()
        hlc = self._clock.tick()

        with self._lock:
            conn = self._conn()
            with conn:
                for artifact_id in artifact_ids:
                    found = conn.execute(
                        "SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)
                    ).fetchone()
                    if not found:
                        raise ValueError(
                            f"artifact_ids references unknown artifact {artifact_id!r}"
                        )
                cursor = conn.execute(
                    "INSERT INTO events (id, type, stream, room, topic, from_agent, to_agent,"
                    " correlation_id, branch, base_commit, status, body, created_at,"
                    " metadata_json, origin_replica, hlc)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event_id,
                        type,
                        stream,
                        room,
                        topic,
                        from_agent,
                        to_agent,
                        correlation_id,
                        branch,
                        base_commit,
                        status,
                        body,
                        created_at,
                        metadata_json,
                        self.replica_id,
                        hlc,
                    ),
                )
                # Locally-authored ops use the local rowid as their per-origin
                # counter — strictly monotonic, gap-free enough for cursors.
                conn.execute(
                    "UPDATE events SET origin_seq = rowid WHERE rowid = ?",
                    (cursor.lastrowid,),
                )
                for artifact_id in artifact_ids:
                    conn.execute(
                        "INSERT INTO event_artifacts (event_id, artifact_id) VALUES (?, ?)",
                        (event_id, artifact_id),
                    )
            row = conn.execute("SELECT rowid, * FROM events WHERE id = ?", (event_id,)).fetchone()
        return self._event_dict(row, artifact_ids=list(artifact_ids))

    @staticmethod
    def _patch_content_warnings(kind: str, content: str) -> list[str]:
        """Advisory checks for ``kind=patch`` content. Never mutates content.

        Verbatim storage means we store exactly what the producer sent —
        but a diff that ``git apply`` will reject as corrupt is a broken
        handoff, so warn at store time where the producer can still fix it.
        Found in the wild during the first RFC 003 dogfood: a patch stored
        without its final trailing newline truncates the last hunk line.
        """
        if kind != "patch":
            return []
        warnings = []
        if not content.endswith("\n"):
            warnings.append(
                "patch content does not end with a trailing newline; "
                "git apply will reject the final hunk as corrupt — "
                "store the diff byte-exactly including its trailing newline"
            )
        if "\r" in content:
            warnings.append(
                "patch content contains carriage returns (CRLF line endings); "
                "git apply often rejects CRLF diffs — generate the diff with "
                "LF endings"
            )
        replaced = patch_placeholder_warning(kind, content)
        return [*warnings, replaced] if replaced else warnings

    def put_artifact(
        self,
        kind: str,
        content: str,
        created_by: str,
        metadata: dict = None,
    ) -> dict:
        """Store exact artifact content (v1: UTF-8 text only).

        Returns the artifact record without echoing ``content`` back —
        callers already hold the content; readers use :meth:`get_artifact`.
        For ``kind=patch``, a ``warnings`` list is included when the diff
        looks unappliable (missing trailing newline, CRLF endings) or a
        secret in it was replaced; the content itself is otherwise stored
        verbatim.
        """
        if not isinstance(kind, str) or kind not in ARTIFACT_KINDS:
            allowed = ", ".join(sorted(ARTIFACT_KINDS))
            raise ValueError(f"kind={kind!r} is not one of: {allowed}")
        from .redact_gates import redact_value

        _check_depth(metadata)
        # Redacted before the size check and the digest: both describe what is stored.
        redacted = redact_value(
            {"created_by": created_by, "content": content, "metadata": metadata}
        )
        created_by, content = redacted["created_by"], redacted["content"]
        metadata = redacted["metadata"]
        created_by = _sanitize_routing(created_by, "created_by")
        if not isinstance(content, str) or not content:
            raise ValueError("content must be a non-empty string")
        if "\x00" in content:
            raise ValueError("content contains null bytes")
        content = strip_lone_surrogates(content)
        raw = content.encode("utf-8")
        if len(raw) > self.max_artifact_bytes:
            raise ValueError(
                f"content is {len(raw)} bytes; maximum is {self.max_artifact_bytes} bytes"
            )
        metadata_json = _sanitize_metadata(metadata)

        artifact_id = _new_id("art")
        created_at = _utc_now_iso()
        digest = sha256(raw).hexdigest()

        with self._lock:
            conn = self._conn()
            with conn:
                conn.execute(
                    "INSERT INTO artifacts (id, kind, sha256, size_bytes, content,"
                    " created_by, created_at, metadata_json, origin_replica)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        artifact_id,
                        kind,
                        digest,
                        len(raw),
                        content,
                        created_by,
                        created_at,
                        metadata_json,
                        self.replica_id,
                    ),
                )
        record = {
            "id": artifact_id,
            "kind": kind,
            "sha256": digest,
            "size_bytes": len(raw),
            "created_by": created_by,
            "created_at": created_at,
            "origin_replica": self.replica_id,
        }
        warnings = self._patch_content_warnings(kind, content)
        if warnings:
            record["warnings"] = warnings
        return record

    def ack_event(
        self,
        event_id: str,
        from_agent: str,
        status: str = None,
        body: str = "",
        topic: str = None,
    ) -> dict:
        """Append an ``event.ack`` referencing a prior event.

        The target event is never mutated. The ack copies the target's
        stream/room/topic, copies its ``correlation_id`` (falling back to the
        target's id so request/ack stay tied together), and routes back
        to the target's ``from_agent``.
        """
        event_id = _sanitize_routing(event_id, "event_id")
        with self._lock:
            conn = self._conn()
            target = conn.execute(
                "SELECT rowid, * FROM events WHERE id = ?", (event_id,)
            ).fetchone()
        if target is None:
            raise ValueError(f"event {event_id!r} not found")

        resolved_topic = topic if topic is not None else target["topic"]

        return self.append_event(
            type=ACK_EVENT_TYPE,
            stream=target["stream"],
            room=target["room"],
            topic=resolved_topic,
            from_agent=from_agent,
            to_agent=target["from_agent"],
            correlation_id=target["correlation_id"] or target["id"],
            status=status,
            body=body,
            metadata={"ack_of": event_id},
        )

    def submit_patch(
        self,
        content: str,
        from_agent: str,
        stream: str,
        room: str = "patches",
        to_agent: str = None,
        correlation_id: str = None,
        branch: str = None,
        base_commit: str = None,
        body: str = "",
        metadata: dict = None,
        topic: str = None,
    ) -> dict:
        """Convenience wrapper: store a patch artifact + ``patch.ready`` event.

        Both writes go through the validated single-writer paths; the event
        insert re-checks the artifact exists, so readers never observe a
        ``patch.ready`` event with a dangling artifact id.
        """
        artifact = self.put_artifact(
            kind="patch",
            content=content,
            created_by=from_agent,
            metadata=metadata,
        )
        event = self.append_event(
            type="patch.ready",
            stream=stream,
            room=room,
            topic=topic,
            from_agent=from_agent,
            to_agent=to_agent,
            correlation_id=correlation_id,
            branch=branch,
            base_commit=base_commit,
            status="ready",
            body=body,
            metadata=metadata,
            artifact_ids=[artifact["id"]],
        )
        return {"artifact": artifact, "event": event}

    # ── Read operations ───────────────────────────────────────────────────

    def get_artifact(self, artifact_id: str) -> Optional[dict]:
        """Fetch one artifact by id, exact content included. None if missing."""
        artifact_id = _sanitize_routing(artifact_id, "artifact_id")
        with self._lock:
            conn = self._conn()
            row = conn.execute("SELECT * FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        if row is None:
            return None
        try:
            metadata = json.loads(row["metadata_json"])
        except (ValueError, TypeError):
            metadata = {}
        return {
            "id": row["id"],
            "kind": row["kind"],
            "sha256": row["sha256"],
            "size_bytes": row["size_bytes"],
            "content": row["content"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "origin_replica": row["origin_replica"],
            "metadata": metadata,
        }

    def list_events(
        self,
        stream: str = None,
        room: str = None,
        topic: str = None,
        type: str = None,
        to_agent: str = None,
        from_agent: str = None,
        correlation_id: str = None,
        status: str = None,
        since_event_id: str = None,
        before_event_id: str = None,
        since_created_at: str = None,
        limit: int = DEFAULT_LIST_LIMIT,
        order: str = "asc",
    ) -> list[dict]:
        """List events matching structured filters.

        Cursor and ordering semantics:

        - ``since_event_id`` is the precise cursor: strictly AFTER that
          event in append order (``rowid > anchor``), regardless of timestamp ties
          or output ordering.
        - ``before_event_id`` filters strictly BEFORE that event in append
          order (``rowid < anchor``) for reverse / historical paging.
        - ``order`` is ``'asc'`` (oldest first, default) or ``'desc'`` (newest first).
        - ``since_created_at`` is inclusive (``>=``) so second-granularity
          timestamps never skip events; callers dedup by ``id``.
        - ``to_agent`` also matches broadcast events (``to_agent='*'``).
        """
        stream = _sanitize_routing(stream, "stream", required=False)
        room = _sanitize_routing(room, "room", required=False)
        topic = _sanitize_routing(topic, "topic", required=False)
        if type not in (None, ""):
            type = _sanitize_event_type(type)
        else:
            type = None
        to_agent = _sanitize_routing(to_agent, "to_agent", required=False)
        from_agent = _sanitize_routing(from_agent, "from_agent", required=False)
        correlation_id = _sanitize_routing(correlation_id, "correlation_id", required=False)
        status = _sanitize_status(status)
        since_event_id = _sanitize_routing(since_event_id, "since_event_id", required=False)
        before_event_id = _sanitize_routing(before_event_id, "before_event_id", required=False)
        since_created_at = sanitize_iso_temporal(since_created_at, "since_created_at") or None
        if order is None:
            order = "asc"
        elif isinstance(order, str):
            order = order.lower().strip()
        if order not in ("asc", "desc"):
            raise ValueError(f"order={order!r} must be 'asc' or 'desc'")
        if not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        limit = min(limit, MAX_LIST_LIMIT)

        where = []
        params = []
        for column, value in (
            ("stream", stream),
            ("room", room),
            ("topic", topic),
            ("type", type),
            ("from_agent", from_agent),
            ("correlation_id", correlation_id),
            ("status", status),
        ):
            if value is not None:
                where.append(f"{column} = ?")
                params.append(value)
        if since_created_at is not None:
            where.append("created_at >= ?")
            params.append(since_created_at)

        with self._lock:
            conn = self._conn()
            if since_event_id is not None:
                anchor = conn.execute(
                    "SELECT rowid FROM events WHERE id = ?", (since_event_id,)
                ).fetchone()
                if anchor is None:
                    raise ValueError(f"since_event_id {since_event_id!r} not found")
                where.append("rowid > ?")
                params.append(anchor["rowid"])
            if before_event_id is not None:
                before_anchor = conn.execute(
                    "SELECT rowid FROM events WHERE id = ?", (before_event_id,)
                ).fetchone()
                if before_anchor is None:
                    raise ValueError(f"before_event_id {before_event_id!r} not found")
                where.append("rowid < ?")
                params.append(before_anchor["rowid"])

            order_clause = "DESC" if order == "desc" else "ASC"

            def fetch_rows(recipient=None):
                branch_where = list(where)
                branch_params = list(params)
                if recipient is not None:
                    branch_where.append("to_agent = ?")
                    branch_params.append(recipient)
                sql = "SELECT rowid, * FROM events"
                if branch_where:
                    sql += " WHERE " + " AND ".join(branch_where)
                sql += f" ORDER BY rowid {order_clause} LIMIT ?"
                branch_params.append(limit)
                return conn.execute(sql, branch_params).fetchall()

            if to_agent is None or to_agent == "*":
                rows = fetch_rows(to_agent)
            else:
                # Keep both bounded scans in a single SQLite read transaction so a
                # concurrent append between them cannot skip a direct event on
                # ascending pagination.
                started_tx = not conn.in_transaction
                if started_tx:
                    conn.execute("BEGIN")
                try:
                    direct_rows = fetch_rows(to_agent)
                    broadcast_rows = fetch_rows("*")
                finally:
                    if started_tx and conn.in_transaction:
                        conn.execute("ROLLBACK")
                # Each arm is capped, so the merged page sorts at most 2 * limit rows.
                rows = sorted(
                    [*direct_rows, *broadcast_rows],
                    key=lambda row: row["rowid"],
                    reverse=order == "desc",
                )[:limit]
            events = [self._event_dict(row) for row in rows]
            return self._attach_artifact_ids(conn, events)

    def latest_event_id(self) -> Optional[str]:
        """Id of the newest event, or None on an empty log.

        Live-tail consumers (the SSE stream) capture this at connect time
        as their starting cursor so they receive only post-connect events.
        """
        with self._lock:
            conn = self._conn()
            row = conn.execute("SELECT id FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
        return row["id"] if row is not None else None

    def wait_events(
        self,
        timeout_ms: int = 60_000,
        poll_interval_s: float = None,
        **filters,
    ) -> dict:
        """Block until at least one matching event exists or timeout expires.

        v1 implementation per RFC 003: a polling loop inside the request,
        sleeping 250-1000 ms with jitter. Timeouts are clamped to
        ``MAX_WAIT_TIMEOUT_MS`` and return ``{"timed_out": True,
        "events": []}`` rather than raising.

        ``filters`` accepts the same keyword filters as :meth:`list_events`.
        ``poll_interval_s`` pins the sleep (tests); default is jittered.
        """
        if not isinstance(timeout_ms, (int, float)) or timeout_ms < 0:
            raise ValueError("timeout_ms must be a non-negative number")
        timeout_ms = min(timeout_ms, MAX_WAIT_TIMEOUT_MS)
        deadline = time.monotonic() + timeout_ms / 1000.0

        attempt = 0
        while True:
            events = self.list_events(**filters)
            if events:
                return {"timed_out": False, "events": events}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"timed_out": True, "events": []}
            if poll_interval_s is not None:
                delay = poll_interval_s
            else:
                base = min(_POLL_MAX_S, _POLL_BASE_S * (1.5**attempt))
                delay = base * (0.75 + random.random() * 0.25)
            time.sleep(min(delay, remaining))
            attempt += 1

    def watch_events(
        self,
        *,
        cursor: str = None,
        poll_timeout_ms: int = MAX_WAIT_TIMEOUT_MS,
        limit: int = DEFAULT_LIST_LIMIT,
        poll_interval_s: float = None,
        **spec,
    ):
        """Yield ``(matched_events, cursor)`` forever as new events arrive.

        The long-poll primitive :meth:`wait_events` caps at
        ``MAX_WAIT_TIMEOUT_MS`` and reports a timeout, which makes it a
        building block rather than a watcher: every caller ends up writing
        the same re-arm loop, and each one has to remember to carry the
        cursor forward. This owns both.

        An idle poll yields ``([], cursor)`` rather than blocking silently,
        so a caller can implement an idle timeout, emit a heartbeat, or
        checkpoint its cursor without running a second clock.

        ``poll_timeout_ms`` may be a callable returning the timeout for
        this iteration so a caller can cap it to a remaining idle
        deadline (an idle of 400ms must not wait out a 300s long-poll).

        The cursor advances past every event *examined*, not merely those
        that matched, so a watcher that restarts never rescans what it has
        already judged. ``spec`` takes the set-valued filters described by
        :func:`event_matches_watch`.
        """
        pushdown = pushdown_watch_filters(spec)
        while True:
            timeout = poll_timeout_ms() if callable(poll_timeout_ms) else poll_timeout_ms
            if timeout is not None and int(timeout) <= 0:
                # Only reachable when an idle deadline has already elapsed —
                # a *configured* timeout of zero would make this branch spin
                # without ever polling, so callers must reject that up front
                # (the CLI does). Yield at once so the caller can exit
                # instead of waiting out another long-poll.
                yield [], cursor
                continue
            result = self.wait_events(
                timeout_ms=timeout,
                since_event_id=cursor,
                limit=limit,
                poll_interval_s=poll_interval_s,
                **pushdown,
            )
            events = result.get("events") or []
            if not events:
                yield [], cursor
                continue
            cursor = events[-1]["id"]
            yield [e for e in events if event_matches_watch(e, **spec)], cursor

    # ── Replication (RFC 004 step 0: logstream multi-master) ─────────────

    def version_vector(self) -> dict:
        """{origin_replica: highest origin_seq applied locally}.

        The complete description of this replica's knowledge — peers diff
        their vectors to compute exactly which op ranges are missing.
        """
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT origin_replica, max(origin_seq) AS top FROM events "
                "WHERE origin_replica IS NOT NULL GROUP BY origin_replica"
            ).fetchall()
        return {row["origin_replica"]: row["top"] for row in rows}

    def pull_vector(self) -> dict:
        """{origin_replica: the origin_seq a pull goes on after}: the highest that was stored or
        refused.

        It is for our own pulls and never served. A peer reads a vector as what this replica
        holds, and would not look elsewhere for an event that was refused here.
        """
        vector = self.version_vector()
        with self._lock:
            rows = self._conn().execute(
                "SELECT origin, max(origin_seq) AS top FROM refused_ops GROUP BY origin"
            )
            for row in rows:
                vector[row["origin"]] = max(vector.get(row["origin"], 0), row["top"])
        return vector

    def record_refusal(self, origin: str, origin_seq: int, event_id: str, peer: str, kinds) -> None:
        """Write down that an event of a peer was refused, and by which rules, unless it is stored.

        The id of the event and the name of the peer can hold the secret themselves, so they are
        written as a reader of them would see them.
        """
        from . import redact, redact_gates

        def shown(key: str, value: str) -> str:
            try:
                with redact.reading():
                    return redact_gates.redact_value({key: value})[key]
            except redact.SecretRedactionFailed as exc:
                if exc.passing:
                    raise
                return redact.UNREADABLE_PLACEHOLDER

        values = (
            origin,
            origin_seq,
            shown("id", _sanitize_routing(event_id, "id")),
            shown("peer", peer),
            ", ".join(sorted(kinds)),
            redact_gates.rules_fingerprint(),
            _utc_now_iso(),
        )
        with self._lock:
            conn = self._conn()
            with conn:
                conn.execute(
                    "INSERT OR REPLACE INTO refused_ops"
                    " (origin, origin_seq, event_id, peer, kinds, rules, refused_at)"
                    " SELECT ?, ?, ?, ?, ?, ?, ? WHERE NOT EXISTS"
                    " (SELECT 1 FROM events WHERE origin_replica = ? AND origin_seq = ?)",
                    (*values, origin, origin_seq),
                )

    def refused_ops(self) -> list[dict]:
        """The events of peers that were refused and are not stored since, in author order."""
        with self._lock:
            rows = self._conn().execute("SELECT * FROM refused_ops ORDER BY origin, origin_seq")
            return [dict(row) for row in rows]

    def list_ops(self, origin: str, after_seq: int = 0, limit: int = 500) -> list[dict]:
        """Events authored by ``origin`` with origin_seq > after_seq, in
        author order. The anti-entropy pull unit."""
        origin, limit = _sanitize_page(origin, after_seq, limit)
        with self._lock:
            conn = self._conn()
            rows = conn.execute(
                "SELECT rowid, * FROM events WHERE origin_replica = ? AND origin_seq > ? "
                "ORDER BY origin_seq ASC LIMIT ?",
                (origin, after_seq, limit),
            ).fetchall()
            events = [self._event_dict(row) for row in rows]
            return self._attach_artifact_ids(conn, events)

    # What a peer is given. A row from before the detector, or one written while it was off, can hold
    # a secret. It is withheld and not rewritten, as one that a peer sends is refused and not
    # rewritten. A peer takes a sequence number for "I have all up to here", so what it is given of
    # another replica ends before the first event that was refused or is withheld here: it gets the
    # rest from the author, and would not look for the missing one if we gave it the next.

    def served_ops(self, origin: str, after_seq: int = 0, limit: int = 500) -> list[dict]:
        """The events of :meth:`served_page`."""
        return self.served_page(origin, after_seq, limit)[0]

    def served_page(self, origin: str, after_seq: int = 0, limit: int = 500) -> tuple:
        """The page of :meth:`list_ops` that a peer is given, and whether it ended for want of time,
        so that the same question later gives more.

        Events that are withheld are left out, and those behind them take their place. The page
        ends before the first event that there was no time to judge.
        """
        origin, limit = _sanitize_page(origin, after_seq, limit)
        page: list = []
        with self._judging() as judge:
            while len(page) < limit:
                with self._lock:
                    conn = self._conn()
                    rows = conn.execute(
                        f"SELECT e.rowid AS rowid, e.*, v.withheld {_SERVED}"
                        " AND e.origin_seq > :after ORDER BY e.origin_seq LIMIT :limit",
                        {
                            "origin": origin,
                            "own": self.replica_id,
                            "rules": judge.rules,
                            "after": after_seq,
                            "limit": limit - len(page),
                        },
                    ).fetchall()
                    events = self._attach_artifact_ids(conn, [self._event_dict(r) for r in rows])
                if not events:
                    break
                for row, event in zip(rows, events):
                    verdict = judge.event(event, row["withheld"])
                    if verdict is None:
                        return page, True
                    if verdict == _GIVEN:
                        page.append(event)
                    elif origin != self.replica_id:
                        return page, False
                after_seq = events[-1]["origin_seq"]
        return page, False

    def served_artifact(self, artifact_id: str) -> Optional[dict]:
        """:meth:`get_artifact` for a peer: None also for one that is withheld."""
        with self._judging() as judge:
            if judge.artifact(artifact_id) != _GIVEN:
                return None
        return self.get_artifact(artifact_id)

    def served_vector(self) -> dict:
        """The :meth:`version_vector` that a peer is given: for each origin the last event that
        :meth:`served_ops` would give, or a peer would ask for the others in every round.

        An event that nobody has judged yet counts as given: it is judged when it is asked for.
        """
        from .redact_gates import Unreadable, holds_secret

        vector = {}
        with self._judging() as judge:
            for origin in self.version_vector():
                try:
                    if judge.rules and holds_secret({"origin_replica": origin}):
                        continue
                except Unreadable:
                    continue
                values = {"origin": origin, "own": self.replica_id, "rules": judge.rules}
                with self._lock:
                    top = (
                        self._conn()
                        .execute(
                            f"SELECT e.origin_seq {_SERVED} ORDER BY e.origin_seq DESC LIMIT 1",
                            values,
                        )
                        .fetchone()
                    )
                if top:
                    vector[origin] = top["origin_seq"]
        return vector

    @contextlib.contextmanager
    def _judging(self):
        """A :class:`_Judge` for one request, whose verdicts are kept. Raises when the detector
        does not work."""
        from . import redact_gates

        redact_gates.check_output()
        config = paths.config_signature()
        rules = redact_gates.rules_fingerprint() if redact_gates.output_enabled() else None
        judge = _Judge(self, rules)
        try:
            yield judge
        finally:
            # With the settings changed meanwhile, nobody knows which rules a verdict is of.
            if judge.new and paths.config_signature() == config:
                self._keep_verdicts(judge)

    def _keep_verdicts(self, judge: "_Judge") -> None:
        rows = [(what, id_, verdict, judge.rules) for (what, id_), verdict in judge.new.items()]
        try:
            with self._lock:
                conn = self._conn()
                with conn:
                    # An event that names one would be given, and its artifact answered with 404.
                    conn.executemany(
                        "DELETE FROM verdicts WHERE what = 'event' AND withheld = 0 AND id IN"
                        " (SELECT event_id FROM event_artifacts WHERE artifact_id = ?)",
                        [(id_,) for id_ in judge.turned],
                    )
                    conn.executemany(
                        "INSERT OR REPLACE INTO verdicts (what, id, withheld, rules)"
                        " VALUES (?, ?, ?, ?)",
                        rows,
                    )
        except sqlite3.OperationalError as exc:  # a full disk, or a long write of another process
            logger.warning("logstream: verdicts for peers not kept, to be made again: %s", exc)

    def _kept_verdict(self, what: str, id_: str, rules: Optional[str]) -> Optional[int]:
        """The verdict on an event or an artifact by ``rules``; None when nobody judged it."""
        with self._lock:
            row = (
                self._conn()
                .execute(
                    "SELECT withheld FROM verdicts WHERE what = ? AND id = ? AND rules = ?",
                    (what, id_, rules),
                )
                .fetchone()
            )
        return None if row is None else row["withheld"]

    def apply_remote_event(self, event: dict, expected_origin: Optional[str] = None) -> bool:
        """Fold one remote op into the local log, idempotently: :meth:`check_remote_event`, then
        :meth:`store_remote_event`."""
        return self.store_remote_event(self.check_remote_event(event, expected_origin))

    def check_remote_event(self, event: dict, expected_origin: Optional[str] = None) -> dict:
        """What :meth:`store_remote_event` takes for one remote op, before its artifacts are asked
        for.

        Verbatim rule: the event is stored exactly as authored (id,
        created_at, hlc, origin stamps untouched); only the local rowid —
        the arrival cursor — is ours. So an event that holds a secret, in any
        string a peer chooses, is refused whole and not rewritten: it raises
        :class:`HoldsSecret`, and one that the detector cannot read
        :class:`RefusedOp`. Raises ValueError on malformed input.

        A peer is trusted for what it relays, not for its shape: every field
        passes the same checks ``append_event`` applies to a local author
        (types, lengths, the body cap, no control characters in an id, an
        ``origin_seq`` that is a positive integer), so a peer cannot plant
        an unbounded body, a non-numeric sequence number that stops every
        other replica's pull, or an id that breaks the SSE stream. With
        ``expected_origin`` (the replica whose ops were asked for) an event
        stamped by any other replica is refused, so a page served for one
        origin cannot move another origin's cursor.
        """
        if not isinstance(event, dict):
            raise ValueError("remote event must be an object")
        for key in (
            "id",
            "type",
            "stream",
            "room",
            "from_agent",
            "created_at",
            "origin_replica",
            "origin_seq",
            "hlc",
        ):
            if not event.get(key):
                raise ValueError(f"remote event is missing required field {key!r}")
        # What append_event redacts for a local author, and what it makes itself.
        authored = {
            "stream": _sanitize_routing(event["stream"], "stream"),
            "room": _sanitize_routing(event["room"], "room"),
            "topic": _sanitize_routing(event.get("topic"), "topic", required=False),
            "from_agent": _sanitize_routing(event["from_agent"], "from_agent"),
            "to_agent": _sanitize_routing(event.get("to_agent"), "to_agent", required=False),
            "correlation_id": _sanitize_routing(
                event.get("correlation_id"), "correlation_id", required=False
            ),
            "branch": _sanitize_routing(event.get("branch"), "branch", required=False),
            "base_commit": _sanitize_routing(
                event.get("base_commit"), "base_commit", required=False
            ),
            "status": _sanitize_status(event.get("status"), remote=True),
            "body": _sanitize_body(event.get("body"), self.max_body_bytes),
        }
        made = {
            "id": _sanitize_routing(event["id"], "id"),
            "type": _sanitize_event_type(event["type"], remote=True),
            "created_at": _sanitize_routing(event["created_at"], "created_at"),
            "origin_replica": _sanitize_routing(event["origin_replica"], "origin_replica"),
            "hlc": _sanitize_hlc(event["hlc"]),
        }
        origin_seq = _sanitize_origin_seq(event["origin_seq"])
        metadata_json = _sanitize_metadata(event.get("metadata"))
        if expected_origin is not None and made["origin_replica"] != expected_origin:
            raise ValueError(
                "origin_replica of the remote event is not the origin it was served for"
            )
        artifact_ids = event.get("artifact_ids") or []
        if not isinstance(artifact_ids, list):
            raise ValueError("artifact_ids must be a list of artifact id strings")
        made["artifact_ids"] = list(
            dict.fromkeys(_sanitize_routing(a, "artifact_id") for a in artifact_ids)
        )
        if made["origin_replica"] != self.replica_id:  # ours is here already
            read = {**authored, **made, "metadata": event.get("metadata")}
            _refuse_secrets("remote event", _texts(_EVENT_FIELDS, read))
        return {**authored, **made, "origin_seq": origin_seq, "metadata_json": metadata_json}

    def store_remote_event(self, checked: dict) -> bool:
        """Insert what :meth:`check_remote_event` returned. Referenced artifacts must already be
        applied (sync pulls artifacts first) so readers never see a dangling
        id, same invariant as append_event. Returns True if inserted, False
        if we already had it. Raises ValueError for a missing artifact, and
        :class:`RefusedOp` when its id is that of another event here.

        The same event can come under two origins: machines that began with a
        copy of one old log each stamped the events in it as their own.
        """
        if checked["origin_replica"] == self.replica_id:
            return False  # our own op echoed back — by definition already present
        with self._lock:
            conn = self._conn()
            with conn:
                if conn.execute(
                    "SELECT 1 FROM events"
                    " WHERE origin_replica = :origin_replica AND origin_seq = :origin_seq",
                    checked,
                ).fetchone():
                    return False
                here = conn.execute("SELECT * FROM events WHERE id = :id", checked).fetchone()
                if here:
                    rows = conn.execute(
                        "SELECT artifact_id FROM event_artifacts WHERE event_id = :id", checked
                    )
                    names = {row["artifact_id"] for row in rows}
                    if names == set(checked["artifact_ids"]) and all(
                        here[column] == checked[column] for column in _OF_THE_AUTHOR
                    ):
                        return False
                    raise RefusedOp("the remote event has the id of another here", {ID_TAKEN})
                for artifact_id in checked["artifact_ids"]:
                    found = conn.execute(
                        "SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)
                    ).fetchone()
                    if not found:
                        raise ValueError(
                            "remote event references an artifact that is not yet applied locally"
                        )
                conn.execute(
                    "INSERT INTO events (id, type, stream, room, topic, from_agent, to_agent,"
                    " correlation_id, branch, base_commit, status, body, created_at,"
                    " metadata_json, origin_replica, origin_seq, hlc)"
                    " VALUES (:id, :type, :stream, :room, :topic, :from_agent, :to_agent,"
                    " :correlation_id, :branch, :base_commit, :status, :body, :created_at,"
                    " :metadata_json, :origin_replica, :origin_seq, :hlc)",
                    checked,
                )
                for artifact_id in checked["artifact_ids"]:
                    conn.execute(
                        "INSERT OR IGNORE INTO event_artifacts (event_id, artifact_id)"
                        " VALUES (?, ?)",
                        (checked["id"], artifact_id),
                    )
                conn.execute(
                    "DELETE FROM refused_ops WHERE origin = ? AND origin_seq = ?",
                    (checked["origin_replica"], checked["origin_seq"]),
                )
        # Absorb the remote instant so our next local op sorts after it.
        self._clock.observe(checked["hlc"])
        return True

    def has_artifact(self, artifact_id: str) -> bool:
        """Cheap existence probe (no content transfer) for the sync engine."""
        artifact_id = _sanitize_routing(artifact_id, "artifact_id")
        with self._lock:
            conn = self._conn()
            row = conn.execute("SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
        return row is not None

    def apply_remote_artifact(self, artifact: dict) -> bool:
        """Fold one remote artifact in, idempotently, verifying its hash.

        Content is verbatim; the sha256 must match or the artifact is
        rejected — a corrupt transfer must never enter the store. One that
        holds a secret, in any string a peer chooses, is refused whole too:
        :class:`HoldsSecret`, or :class:`RefusedOp` when nobody can tell.
        """
        if not isinstance(artifact, dict):
            raise ValueError("remote artifact must be an object")
        for key in ("id", "kind", "sha256", "content", "created_by", "created_at"):
            if not artifact.get(key):
                raise ValueError(f"remote artifact is missing required field {key!r}")
        # The same shape checks put_artifact applies to a local author: a
        # peer is trusted for what it relays, not for its sizes and types.
        artifact_id = _sanitize_routing(artifact["id"], "id")
        kind = artifact["kind"]
        if not isinstance(kind, str) or kind not in ARTIFACT_KINDS:
            raise ValueError(f"kind is not one of: {', '.join(sorted(ARTIFACT_KINDS))}")
        claimed = artifact["sha256"]
        if not isinstance(claimed, str) or not _SHA256_HEX_RE.match(claimed):
            raise ValueError("sha256 must be 64 lowercase hex characters")
        content = artifact["content"]
        if not isinstance(content, str):
            raise ValueError("content must be a non-empty string")
        if "\x00" in content:
            raise ValueError("content contains null bytes")
        try:
            raw = content.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("content is not valid UTF-8 text") from None
        if len(raw) > self.max_artifact_bytes:
            raise ValueError(
                f"content is {len(raw)} bytes; maximum is {self.max_artifact_bytes} bytes"
            )
        created_by = _sanitize_routing(artifact["created_by"], "created_by")
        created_at = _sanitize_routing(artifact["created_at"], "created_at")
        origin_replica = _sanitize_routing(
            artifact.get("origin_replica"), "origin_replica", required=False
        )
        if sha256(raw).hexdigest() != claimed:
            raise ValueError("remote artifact failed hash verification")
        metadata = artifact.get("metadata")
        metadata_json = _sanitize_metadata(metadata)
        read = {
            "id": artifact_id,
            "created_by": created_by,
            "created_at": created_at,
            "origin_replica": origin_replica,
            "content": content,
            "metadata": metadata,
        }
        _refuse_secrets("remote artifact", _texts(_ARTIFACT_FIELDS, read))
        with self._lock:
            conn = self._conn()
            with conn:
                dup = conn.execute(
                    "SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)
                ).fetchone()
                if dup:
                    return False
                conn.execute(
                    "INSERT INTO artifacts (id, kind, sha256, size_bytes, content,"
                    " created_by, created_at, metadata_json, origin_replica)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        artifact_id,
                        kind,
                        claimed,
                        len(raw),
                        content,
                        created_by,
                        created_at,
                        metadata_json,
                        origin_replica,
                    ),
                )
        return True
