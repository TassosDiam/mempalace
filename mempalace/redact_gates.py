"""Where the secret detector runs: every door content comes in by, and every store it lands in.

:mod:`mempalace.redact` decides what a secret looks like; this module decides where it is
applied. Two layers use the same detector:

* Entry gates run on whole text before anything cuts it into chunks, hashes it, embeds it,
  derives entities or closet lines from it, or forwards it to another process. A chunk
  boundary can split a key in two, and a piece of a key matches no rule.
* Store gates run inside each store, so a caller added later cannot skip them. Every
  backend collection's ``add``, ``upsert`` and ``update`` redact their documents and the
  string values of their metadata before the backend sees them
  (:func:`wrap_collection_writes`).

The entry gates are the ``<private>`` functions in :mod:`mempalace.privacy`, which every ingest
path already calls on whole text and which run the detector too; the readers of a conversation,
which know a shell command from what was said (:func:`redact_command`) and shorten what a tool was
given or gave back, or write it as JSON (:func:`redact_then_cut`); ``validate_tool_arguments``,
which every door that runs an MCP tool goes through (:func:`redact_tool_arguments`); and
``HubClient.post``, before a tool call leaves for a hub. The store gates beside the collections are
the knowledge graph's writes, the WAL, the revision journal, the logstream, the daemon's job queue
and tunnel labels, each calling :func:`redact_text` or :func:`redact_value`.

Text that is sent and never stored needs a gate of its own, since no store gate sees it: the
excerpts ``init`` gives its model, the terminal ``search`` query, and every text the
OpenAI-compatible embedding function sends to its endpoint, whoever passed it.

Values are judged by the key they sit under (:data:`LOOKUP_KEYS`, :data:`PATH_KEYS`), one table
for drawer metadata, tool arguments, WAL lines, logstream metadata and the daemon's queue, so a
filter redacted on the way in matches what was stored. A key that the caller chose is text too, and
is redacted as an id is (:func:`_key_names`).

A placeholder is never matched again, so text that passes both layers is redacted once.

A palace can hold text from before these gates, or from while they were off. So stored text is read
again when it leaves: :mod:`mempalace.output_filter` puts every answer of a server through
:func:`output_value`, and a tool that shows only a part of a stored text takes the part with
:func:`output_preview` or :func:`output_tail`, since half a value matches no rule. The filter has a
switch of its own, ``redact_output`` and ``MEMPALACE_REDACT_OUTPUT``, with the rules of the one
below, and works also while the gates are off. It changes what is shown, never what is stored.

``redact_secrets`` in ``config.json`` turns every gate off when it is the JSON value ``false``; any
other value leaves them on, with a warning. ``MEMPALACE_REDACT_SECRETS`` in the environment wins
over it and takes the usual flag words (``0``, ``false``, ``no``, ``off``); a word it does not know
leaves them on. ``mempalace status``, every mine, the MCP status tool and the hook log say when
they are off (:func:`off_notice`). When they are on and the patterns cannot be loaded (an
unreadable config, a configured pattern that does not compile), the write raises
:class:`~mempalace.redact.SecretPatternsUnavailable` rather than store text unscanned; so it does
while ``redaction.key`` is there and cannot be used, whatever the text holds. A caller names the
cause with :func:`~mempalace.redact.why_unavailable`, and ``mempalace status`` says it too
(:func:`problem_notice`). Any other error the detector raises leaves a gate as
:class:`~mempalace.redact.SecretRedactionFailed`, a subclass, so the callers that stop a write on
the first stop it on this one too; its message names the error's type and nothing of the text.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import json
import re
import threading
from typing import Any, Callable, Iterator, Optional, Tuple

from . import redact as _redact
from ._env import env_flag, env_str
from .privacy import hide_private_text
from .tool_capabilities import READ_TOOLS

# ── On or off ────────────────────────────────────────────────────────────


class _Switch:
    """A setting that is on unless the variable or ``config.json`` turns it off.

    The variable takes the usual flag words; one it does not know leaves the setting on, with
    the warning every flag gives, and the config is not read. The config takes only a JSON
    boolean (:func:`~mempalace.redact.config_switch`)."""

    def __init__(self, variable: str, key: str):
        self.variable, self.key = variable, key
        self._lock = threading.Lock()
        self._cached: Tuple[Any, bool] = (None, True)

    def read(self) -> Tuple[bool, str]:
        """Whether it is on, and what turned it off (empty while it is on). Read again whenever
        the config file or the variable changes."""
        env = env_str(self.variable)
        if env is not None:
            if env_flag(self.variable) is False:
                return False, f"{self.variable}={env}"
            return True, ""
        signature = _redact._config_signature()
        with self._lock:
            cached, on = self._cached
        if cached != signature:
            from .config import MempalaceConfig

            on = _redact.config_switch(MempalaceConfig()._file_config, self.key)
            with self._lock:
                self._cached = signature, on
        return on, "" if on else f"{self.key} is false in config.json"


_SECRETS = _Switch("MEMPALACE_REDACT_SECRETS", "redact_secrets")
_OUTPUT = _Switch("MEMPALACE_REDACT_OUTPUT", "redact_output")


def enabled() -> bool:
    """Whether the gates redact; a trial run (:func:`mempalace.redact.trial`) redacts whatever the
    settings say."""
    return _redact.in_trial() or _SECRETS.read()[0]


def output_enabled() -> bool:
    """Whether stored text is redacted when it is shown."""
    return _OUTPUT.read()[0]


def off_notice() -> Optional[str]:
    """One line for the user when the gates are off, naming what turned them off; else ``None``.

    ``mempalace status`` prints it, each mine prints it in its header, the MCP status tool returns
    it as ``redaction``, and each hook run that writes puts it in the hook log. A mine says it in
    the process that stores the text, so one run by the daemon or a hub reports their setting."""
    on, why = _SECRETS.read()
    if on:
        return None
    return f"Secret redaction is off ({why}): secrets in new text are stored as they are."


def output_off_notice() -> Optional[str]:
    """:func:`off_notice` for what is shown."""
    on, why = _OUTPUT.read()
    if on:
        return None
    return f"Output redaction is off ({why}): secrets in stored text are shown as they are."


def print_off_notice() -> None:
    """Print :func:`off_notice` as a line of a mine's header; nothing while the gates are on."""
    notice = off_notice()
    if notice:
        print(f"  Note:    {notice}")


def problem_notice() -> Optional[str]:
    """One line for ``mempalace status`` when the gates are on and refuse writes, saying why;
    else ``None``. A hook that saved nothing has only its log to say so in."""
    if not enabled():
        return None
    refused = "nothing new is saved"
    try:
        _redact.patterns()
        refused = "text with a secret in it is not saved"
        _redact.check_new_key()
    except _redact.SecretPatternsUnavailable as exc:
        why = _redact.why_unavailable(exc)
        return f"{why[0].upper()}{why[1:]}: {refused} until that is fixed."
    return None


def _fail_closed(gate):
    """``gate``, raising :class:`~mempalace.redact.SecretRedactionFailed` for any error from the
    detector other than its own. An interrupt or an exit is not an error of the detector's and
    passes as it is."""

    @functools.wraps(gate)
    def run(*args, **kwargs):
        try:
            return gate(*args, **kwargs)
        except _redact.SecretPatternsUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - any bug in a rule must stop the write
            failed = type(exc).__name__
        # Raised outside the handler, so the error is not even kept as hidden context: its
        # message, or a UnicodeEncodeError's ``object``, can hold the text not yet redacted.
        raise _redact.SecretRedactionFailed(f"the secret detector raised {failed}")

    return run


# ── Text ─────────────────────────────────────────────────────────────────


@_fail_closed
def redact_text(text):
    """``text`` with every secret replaced; anything that is not a string comes back as it is.

    When the gates are on, the patterns load even for an empty or non-string value, so a
    broken config fails every write, not only the ones with something to scan."""
    if not enabled():
        return text
    _redact.patterns()
    if not isinstance(text, str) or not text:
        return text
    return _redact.redact(text)


@_fail_closed
def redact_command(command, shown: Optional[int] = None):
    """:func:`redact_text` for a shell command, where a long random run needs no word beside it
    (:func:`~mempalace.redact.redact_command`). With ``shown``, only what the first ``shown``
    characters of it become."""
    if enabled():
        _redact.patterns()
        if isinstance(command, str) and command:
            return _redact.redact_command(command, shown)
    return command[:shown] if isinstance(command, str) else command


@_fail_closed
def redact_then_cut(
    text: str, cut: Optional[Callable[[str], str]] = None, *, holds_json: bool = False
) -> str:
    """:func:`redact_text` for what a tool was given or gave back: before ``cut`` shortens it, and
    with ``holds_json`` also inside the strings of the JSON in it."""
    if enabled():
        _redact.patterns()
        return _redact.redact_then_cut(text, cut, holds_json=holds_json)
    return text if cut is None else cut(text)


# ── The key table ────────────────────────────────────────────────────────

# One table for drawer metadata, MCP tool arguments, WAL lines, logstream metadata and the
# daemon's queue: a value is judged by the name of the key it sits under.
#
# Keys a lookup filters on or an identity is read from. A value under one of them that is a
# single identifier (no whitespace) skips only the prefix-free shapes (token, hex, quoted,
# encoded, letters): a directory segment, a session id or a wing slug can look like a token,
# and rewriting it breaks every later lookup by it. Provider keys, PEM blocks, URL passwords,
# named assignments and configured patterns are still replaced there: a real secret in an
# identity field is a leak, and the identity loses to it. A value with whitespace in it gets
# every rule, except under ``PATH_KEYS``. Any key not listed gets every rule. Values that are a digest or an id by name
# keep their hex (see ``mempalace.redact``).
LOOKUP_KEYS = frozenset(
    {
        # drawer metadata
        "added_by",
        "agent",
        "agent_name",
        "drawer_id",
        "drawer_ids",
        "entry_id",
        "extract_mode",
        "hall",
        "id",
        "ids",
        "ingest_mode",
        "parent_drawer_id",
        "parent_entry_id",
        "room",
        "session_id",
        "source_dir",
        "source_file",
        "source_path",
        "topic",
        "wing",
        # logstream metadata it writes itself
        "ack_of",
        # daemon jobs (the worker runs them as stored)
        "backend",
        "dir",
        "explicit_palace",
        "files",
        "idempotency_key",
        "name",
        "palace_path",
        "related_drawer_id",
        "root",
        "source_adapter",
        "target",
        # tool arguments that name or address something
        "artifact_id",
        "artifact_ids",
        "as_of",
        "at",
        "base_commit",
        "before",
        "before_event_id",
        "branch",
        "candidate_strategy",
        "confirm",
        "correlation_id",
        "created_by",
        "direction",
        "ended",
        "event_id",
        "extract",
        "from_agent",
        "hallway_id",
        "include_ignored",
        "kind",
        "mode",
        "order",
        "project",
        "project_dir",
        "query_task",
        "since",
        "since_created_at",
        "since_event_id",
        "sort",
        "source",
        "source_drawer_id",
        "source_of_drawer",
        "source_room",
        "source_wing",
        "start_room",
        "status",
        "stream",
        "target_drawer_id",
        "target_room",
        "target_wing",
        "to_agent",
        "tunnel_id",
        "type",
        "valid_from",
        "valid_to",
        "wing_a",
        "wing_b",
        "writer",
    }
)

# Lookup keys whose value is a file system path: it skips the prefix-free shapes even with
# whitespace in it, which is part of a directory name, not free text. Mining, sweeping and
# syncing open these paths, so a rewritten one would point at nothing.
PATH_KEYS = frozenset(
    {
        "dir",
        "explicit_palace",
        "files",
        "palace_path",
        "project_dir",
        "root",
        "source",
        "source_dir",
        "source_file",
        "source_path",
        "target",
    }
)

# Tool arguments that carry content or free text: every rule, at any depth. Listed so that a
# test can prove every argument of every tool was decided; an argument missing from all three
# sets is treated as content.
CONTENT_ARGUMENTS = frozenset(
    {
        "body",
        "content",
        "context",
        "diary",
        "done",
        "entity",
        "entry",
        "goal",
        "items",
        "label",
        "metadata",
        "new_object",
        "object",
        "old_object",
        "predicate",
        "query",
        "source_closet",
        "subject",
    }
)

# Tool arguments that are numbers or flags: nothing to redact.
SCALAR_ARGUMENTS = frozenset(
    {
        "apply",
        "cli_compatible",
        "dedup_threshold",
        "desktop_toast",
        "dry_run",
        "include_content",
        "include_media",
        "include_source_bytes",
        "include_subagents",
        "keep_wing",
        "last_n",
        "limit",
        "max_distance",
        "max_hops",
        "offset",
        "preview",
        "silent_save",
        "threshold",
        "timeout_ms",
    }
)

# The tools that hide ``<private>`` spans in the text they are given. The arguments of a call are
# redacted before it runs, and a value takes a tag that it touches with it: with both tags of a span
# gone, the tool found none, and what was between them was stored. So the gate hides the spans
# first, which also keeps them from the daemon's queue and from a hub. The other tools store a tag
# as it is: a patch without its lines does not apply.
HIDES_PRIVATE_SPANS = frozenset(
    {
        "mempalace_add_drawer",
        "mempalace_checkpoint",
        "mempalace_diary_write",
        "mempalace_kg_add",
        "mempalace_kg_invalidate",
        "mempalace_kg_query",
        "mempalace_kg_supersede",
        "mempalace_kg_timeline",
        "mempalace_update_drawer",
    }
)
# The names of this code's own arguments and metadata: schema, not text.
_OWN_NAMES = LOOKUP_KEYS | CONTENT_ARGUMENTS | SCALAR_ARGUMENTS
_ONE_IDENTIFIER = re.compile(r"\S+")


def _lookup_string(key: str, value: str) -> str:
    if key in PATH_KEYS or _ONE_IDENTIFIER.fullmatch(value):
        return _redact.redact(value, skip_shapes=True)
    return _redact.redact(value)


# A key that names a secret decides that its value is one, as the same pair written as text
# ("password": "…") would: the value becomes [redacted assignment] whatever its shape, unless it
# is empty, a reference or a placeholder, or another rule already replaced it whole (which keeps
# its kind). A PIN name takes 4 or more digits only, as in text. The items of a list under such a
# key go the same way. Lookup keys keep their own rule; none of them names a secret.
def _key_rules(key: str) -> Tuple[bool, bool, bool]:
    """What a key's name says of the strings under it: whether it names an id or a digest, a
    secret, a PIN. Worked out once for all the items of a list under the key: reading a long name
    again for each item cost its length times their number."""
    id_field = bool(_redact._ID_FIELD.search(key))
    if not key:
        return id_field, False, False
    words = _redact._FIELD_NAME_SEP.sub("_", key).strip("_")
    return id_field, bool(_redact._SECRET_NAME.search(words)), bool(_redact._PIN_NAME.search(words))


def _secret_key_value(rules: Tuple[bool, bool, bool], value: str, out: str) -> bool:
    if not value.strip():
        return False
    _, secret, pin = rules
    if secret:
        out = out.strip()
        # A reference is kept, unless it holds a default: "${PG_PW:-x}" stores x as the password.
        return (
            not _redact._placeholder_value(out)
            or _redact._reference_default(out, 0, len(out)) is not None
        )
    return bool(pin and _redact._PIN_DIGITS.fullmatch(value.strip()))


def _key_names(value: dict) -> dict:
    """The keys of ``value`` that hold a secret, each with the text that replaces it.

    A key is read as a lookup value is: ids, digests and paths are keys too, so a single
    identifier keeps the prefix-free shapes, and one this code names itself is not read at all.
    Two keys can read the same once redacted, since not every placeholder carries a hash; the
    second gets " (2)", so no value is lost."""
    names = {}
    for key in value:
        if isinstance(key, str) and key not in _OWN_NAMES:
            clean = _lookup_string("", key)
            if clean != key:
                names[key] = clean
    taken = set(value) if names else ()
    counts: dict = {}
    for key, clean in names.items():
        name = clean
        while name in taken:
            counts[clean] = counts.get(clean, 1) + 1
            name = f"{clean} ({counts[clean]})"
        taken.add(name)
        names[key] = name
    return names


def _keyed(key, value, rules: Optional[Tuple[bool, bool, bool]] = None, spans: bool = False):
    """``value`` found under ``key``, redacted by that key's rule, at any depth. ``rules`` is
    ``_key_rules(key)`` when the caller has it already. ``spans`` hides ``<private>`` spans first,
    in what is no lookup value."""
    if isinstance(value, str):
        if key in LOOKUP_KEYS:
            return _lookup_string(key, value)
        if spans:
            value = hide_private_text(value)
        if rules is None:
            rules = _key_rules(key)
        # A digest or an id by name keeps its hex (a content hash for dedup).
        skip_hex = bool(rules[0] and _redact._WHOLE_HEX.fullmatch(value))
        out = _redact.redact(value, skip_hex=skip_hex)
        return _redact.ASSIGNMENT_PLACEHOLDER if _secret_key_value(rules, value, out) else out
    if isinstance(value, dict):
        out = {k: _keyed(k if isinstance(k, str) else "", v, spans=spans) for k, v in value.items()}
        names = _key_names(value)
        if names:
            return {names.get(k, k): v for k, v in out.items()}
        return value if all(out[k] is value[k] for k in value) else out
    if isinstance(value, (list, tuple)):
        # Items of a list keep the key they sit under ("ids": [...] is a list of identifiers).
        if rules is None:
            rules = _key_rules(key)
        out = [_keyed(key, v, rules, spans) for v in value]
        if all(a is b for a, b in zip(out, value)):
            return value
        # A changed tuple comes back as a plain one: a subclass may not rebuild from one iterable.
        return tuple(out) if isinstance(value, tuple) else out
    return value


@_fail_closed
def redact_value(value):
    """``value`` with its strings redacted at any depth, each by the rule of the key it sits
    under (``LOOKUP_KEYS``); the same object when nothing changed."""
    if not enabled():
        return value
    _redact.patterns()
    return _keyed("", value)


@_fail_closed
def redact_tool_arguments(tool_name: str, arguments):
    """An MCP tool's arguments with secrets redacted, each by its key's rule, at any depth, and
    ``<private>`` spans before them for a tool that hides those (:data:`HIDES_PRIVATE_SPANS`).

    Run on every call before the tool, the WAL, the daemon's queue or a hub sees the arguments,
    so a query or a filter holding a secret matches the placeholder it was stored as.

    A call with no arguments passes also when the detector does not work: it has nothing to redact,
    and one of them is the status, which says what is wrong. A tool that only reads needs no
    ``redaction.key`` (:func:`~mempalace.redact.reading`)."""
    if not arguments or not enabled():
        return arguments
    with _redact.reading() if tool_name in READ_TOOLS else contextlib.nullcontext():
        _redact.patterns()
        return _keyed("", arguments, spans=tool_name in HIDES_PRIVATE_SPANS)


def _redact_metadata(meta):
    if not isinstance(meta, dict):
        return meta
    return _keyed("", meta)


@_fail_closed
def redact_documents(documents):
    """Documents as a write passes them (a list, one string, or None), redacted."""
    if not enabled():
        return documents
    _redact.patterns()
    if documents is None:
        return None
    if isinstance(documents, str):
        return _redact.redact(documents)
    return [_redact.redact(d) if isinstance(d, str) and d else d for d in documents]


@_fail_closed
def redact_metadatas(metadatas):
    """Metadata as a write passes it (a list of dicts, one dict, or None), its string values
    redacted. The caller's dicts are never changed in place."""
    if not enabled():
        return metadatas
    _redact.patterns()
    if metadatas is None:
        return None
    if isinstance(metadatas, dict):
        return _redact_metadata(metadatas)
    return [_redact_metadata(m) for m in metadatas]


def redact_row(document, metadata) -> Tuple[Any, Any]:
    """One drawer row as the store gate will write it, for comparing with what is stored."""
    return redact_documents(document), redact_metadatas(metadata)


# ── What is shown ────────────────────────────────────────────────────────


class Hidden:
    """How many values were hidden from one answer."""

    count = 0


_HIDDEN: contextvars.ContextVar[Optional[Hidden]] = contextvars.ContextVar("hidden", default=None)


@contextlib.contextmanager
def counting_hidden() -> Iterator[Hidden]:
    """Count the values that the functions below hide inside this block, less those that a block
    inside it counted."""
    hidden = Hidden()
    token = _HIDDEN.set(hidden)
    try:
        yield hidden
    finally:
        _HIDDEN.reset(token)


def _count_hidden(before, after) -> None:
    """Add the placeholders that ``after`` has more than ``before``, and one at least: a rule can
    take a value and a placeholder beside it together."""
    hidden = _HIDDEN.get()
    if hidden is not None:
        had, has = (
            _redact.count_placeholders(
                v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
            )
            for v in (before, after)
        )
        hidden.count += max(1, has - had)


@_fail_closed
def check_output() -> None:
    """Raise now if :func:`output_value` could not read anything, for a caller that must know
    before it starts to answer."""
    if output_enabled():
        with _redact.reading():
            _redact.patterns()


@_fail_closed
def output_value(value):
    """Stored text on its way out, or what an answer is made of: the strings of ``value`` redacted
    as :func:`redact_value` does; the same object when nothing changed. It needs no
    ``redaction.key`` (:func:`~mempalace.redact.reading`)."""
    if not output_enabled():
        return value
    with _redact.reading():
        _redact.patterns()
        out = _keyed("", value)
    if out is value or out == value:
        return value
    _count_hidden(value, out)
    return out


# How much is read past the part of a text that is shown: enough for a word after a value that says
# what it is, and then on to a blank, as far as the longest value worth following.
_AHEAD = 2_000
_LONGEST = 100_000
_BLANK = re.compile(r"\s")
# And before the end of one, where a value can begin many lines above.
_BEHIND = 20_000


@_fail_closed
def output_preview(text: str, shown: int) -> str:
    """What the first ``shown`` characters of a stored ``text`` become, for an answer that has only
    those. A value that the cut falls in is there as its whole placeholder, and so is a placeholder
    that was stored: half of one would be hidden again with the rest of the answer. Little more than
    the part that is shown is read, however long the text."""
    if len(text) <= shown or not output_enabled():
        return text[:shown]  # a whole text is read with the rest of the answer
    end = shown + _AHEAD
    if len(text) > end:
        blank = _BLANK.search(text, end, end + _LONGEST)
        end = blank.start() if blank else end + _LONGEST
    window = text[:end]
    with _redact.reading():
        clean = _redact.redact(window)
    stored = _redact.first_characters(window, shown)
    if clean == window:
        return stored
    out = _redact._cut(window, clean, shown)
    if out != stored:
        _count_hidden(stored, out)
    return out


def output_excerpt(text: str, limit: int, end: str = "...") -> str:
    """A stored ``text`` for a place that has room for ``limit`` characters: whole when it fits,
    else cut to them with ``end`` as the last. What a placeholder is longer than its value comes
    on top."""
    if len(text) <= limit:
        return output_value(text)
    return output_preview(text, limit - len(end)) + end


def output_unavailable(why: str) -> str:
    """The line in place of stored text that could not be read for secrets, with the cause
    :func:`~mempalace.redact.why_unavailable` gives."""
    return f"{why[0].upper()}{why[1:]}: no stored text is shown until that is fixed."


@_fail_closed
def output_tail(text: str, shown: int) -> str:
    """:func:`output_preview` for the last ``shown`` characters."""
    if len(text) <= shown or not output_enabled():
        return text[-shown:]
    start = max(0, len(text) - shown - _BEHIND)
    window = text[start:]
    with _redact.reading():
        clean = _redact.redact(window)
    stored = _redact.last_characters(window, shown)
    if clean == window:
        return stored
    # What was read can begin inside a value, so its first part is never shown.
    unsafe = _AHEAD if start else 0
    out = _redact.last_characters(clean, max(0, min(shown, len(clean) - unsafe)))
    if out != stored:
        _count_hidden(stored, out)
    return out


# ── Store gate: collections ──────────────────────────────────────────────

# The writes every collection redacts. The two guarded writes are Chroma's: the embedding
# wrapper hands them the batch directly when it has to compare metadata before publishing.
COLLECTION_WRITES = (
    "add",
    "upsert",
    "update",
    "_upsert_with_metadata_guard",
    "_update_with_metadata_guard",
)


def _redacting_write(fn):
    """Wrap a collection write so its documents and metadata strings are redacted first."""
    if getattr(fn, "__redacts_secrets__", False):
        return fn

    signature = inspect.signature(fn)
    var_keyword = next(
        (p.name for p in signature.parameters.values() if p.kind is p.VAR_KEYWORD), None
    )
    # Named parameters only: a "**documents" catch-all is not the documents argument.
    explicit = {
        p.name
        for p in signature.parameters.values()
        if p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)
    }

    @functools.wraps(fn)
    def write(self, *args, **kwargs):
        # Bound against the real signature, so a positional document is redacted too. Both
        # calls load the patterns even with nothing to scan: a broken config fails every write.
        bound = signature.bind(self, *args, **kwargs)
        bound.apply_defaults()  # a default argument is written too
        for name, scrub in (("documents", redact_documents), ("metadatas", redact_metadatas)):
            if name in explicit:
                bound.arguments[name] = scrub(bound.arguments[name])
            elif var_keyword and name in bound.arguments.get(var_keyword, {}):
                # Passed through the method's **kwargs rather than a named parameter.
                bound.arguments[var_keyword] = {
                    **bound.arguments[var_keyword],
                    name: scrub(bound.arguments[var_keyword][name]),
                }
            else:
                scrub(None)
        return fn(*bound.args, **bound.kwargs)

    write.__redacts_secrets__ = True
    return write


def wrap_collection_writes(cls) -> None:
    """Make every write of a collection class redact first. Called for each subclass of
    ``BaseCollection``; resolved through the MRO, so a write a mixin or the base supplies is
    wrapped too. A wrapping collection redacts again, which leaves its placeholders alone."""
    for name in COLLECTION_WRITES:
        fn = getattr(cls, name, None)
        if callable(fn) and not getattr(fn, "__isabstractmethod__", False):
            setattr(cls, name, _redacting_write(fn))
