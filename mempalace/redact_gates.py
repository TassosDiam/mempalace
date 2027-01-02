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

What a peer of the logstream sends is judged by the same rules and refused, not rewritten
(:func:`secret_kinds`), since its hashes and its copies elsewhere have to match.

A placeholder is never matched again, so text that passes both layers is redacted once.

A palace can hold text from before these gates, or from while they were off. So stored text is read
again when it leaves: :mod:`mempalace.output_filter` puts every answer of a server through
:func:`output_value`, and a tool that shows only a part of a stored text takes the part with
:func:`output_preview` or :func:`output_tail`, since half a value matches no rule. The filter has a
switch of its own, ``redact_output`` and ``MEMPALACE_REDACT_OUTPUT``, with the rules of the one
below, and works also while the gates are off. It changes what is shown, never what is stored.

The user's own data is stored as it is and hidden in the same functions when it is shown: the names
in their list, their home folder, and what its form says is personal, as an e-mail address
(:mod:`mempalace.personal.rules`). That is so unless ``redact_personal``,
``MEMPALACE_REDACT_PERSONAL`` or the filter is off (:func:`personal_enabled`,
:mod:`mempalace.personal.mask`). A stand-in that an agent was shown is not what the user said, so in
the arguments of a tool the real words are put back in its place (:func:`reveal_arguments`,
:mod:`mempalace.personal.reveal`). Where nothing does that, a write that holds one is refused
(:func:`why_not_stored`). An embedding endpoint and a model get stand-ins (:func:`without_names`).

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
import hashlib
import inspect
import json
import re
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, NamedTuple, Optional, Tuple

from . import redact as _redact
from ._env import env_flag, env_str
from .paths import config_signature
from .privacy import hide_private_text
from .tool_capabilities import READ_TOOLS
from .version import __version__

# ── On or off ────────────────────────────────────────────────────────────


class _Switch:
    """A setting that is on unless the variable or ``config.json`` turns it off; with ``default``
    false, one that is off until either turns it on.

    The variable takes the usual flag words; with one it does not know the setting is on, with
    the warning every flag gives, and the config is not read. The config takes only a JSON
    boolean (:func:`~mempalace.redact.config_switch`)."""

    def __init__(self, variable: str, key: str, default: bool = True):
        self.variable, self.key, self.default = variable, key, default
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
        signature = config_signature()
        with self._lock:
            cached, on = self._cached
        if cached != signature:
            from .config import MempalaceConfig

            on = _redact.config_switch(MempalaceConfig()._file_config, self.key, self.default)
            with self._lock:
                self._cached = signature, on
        why = f"{self.key} is {'false' if self.default else 'not true'} in config.json"
        return on, "" if on else why


_SECRETS = _Switch("MEMPALACE_REDACT_SECRETS", "redact_secrets")
_OUTPUT = _Switch("MEMPALACE_REDACT_OUTPUT", "redact_output")
_PERSONAL = _Switch("MEMPALACE_REDACT_PERSONAL", "redact_personal", default=True)


def enabled() -> bool:
    """Whether the gates redact; a trial run (:func:`mempalace.redact.trial`) redacts whatever the
    settings say."""
    return _redact.in_trial() or _SECRETS.read()[0]


def output_enabled() -> bool:
    """Whether stored text is redacted when it is shown."""
    return _OUTPUT.read()[0]


def personal_enabled() -> bool:
    """Whether the names in the personal list and the home folder are hidden in what is shown
    (:mod:`mempalace.personal`). With the output filter off, stored text is shown as it is, names
    too."""
    return output_enabled() and _PERSONAL.read()[0]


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
            failed, passing = type(exc).__name__, isinstance(exc, (MemoryError, OSError))
        # Raised outside the handler, so the error is not even kept as hidden context: its
        # message, or a UnicodeEncodeError's ``object``, can hold the text not yet redacted.
        failure = _redact.SecretRedactionFailed(f"the secret detector raised {failed}")
        failure.passing = passing
        raise failure

    return run


class Unreadable(_redact.SecretRedactionFailed):
    """The detector fails on this one value and works on others. That does not pass, so whoever goes
    through rows of other machines has to go on without the row, or stops at it for ever."""


def _tells_unreadable(judge):
    """``judge``, raising :class:`Unreadable` when it is the value that it fails on."""

    @functools.wraps(judge)
    def run(value):
        try:
            return judge(value)
        except _redact.SecretRedactionFailed as exc:
            if exc.passing:
                raise
            why = str(exc)
        judge({"body": "a word"})  # raises when it is not the value
        raise Unreadable(why)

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
class _KeyRules(NamedTuple):
    """What a key's name says of the strings under it."""

    digest: bool  # it names an id or a digest
    secret: bool
    pin: bool
    word: bool  # a word of it stands beside secrets, so a random-looking run under it is one


def _key_rules(key: str) -> _KeyRules:
    """Worked out once for all the items of a list under the key: reading a long name again for each
    item cost its length times their number."""
    if not key:
        return _KeyRules(False, False, False, False)
    words = _redact._FIELD_NAME_SEP.sub("_", key).strip("_")
    return _KeyRules(
        bool(_redact._ID_FIELD.search(key)),
        bool(_redact._SECRET_NAME.search(words)),
        bool(_redact._PIN_NAME.search(words)),
        _redact.names_secret(key),
    )


def _secret_key_value(rules: _KeyRules, value: str, out: str) -> bool:
    if not value.strip():
        return False
    if rules.secret:
        out = out.strip()
        # A reference is kept, unless it holds a default: "${PG_PW:-x}" stores x as the password.
        return (
            not _redact._placeholder_value(out)
            or _redact._reference_default(out, 0, len(out)) is not None
        )
    return bool(rules.pin and _redact._PIN_DIGITS.fullmatch(value.strip()))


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
    return keys_apart(value, names) if names else names


def keys_apart(value: dict, names: dict) -> dict:
    """``names``, new names for keys of ``value``, with a number behind one that is there already:
    two keys can look the same once something in them is hidden, and no value is to be lost."""
    taken, counts, apart = set(value), {}, {}
    for key, clean in names.items():
        name = clean
        while name in taken:
            counts[clean] = counts.get(clean, 1) + 1
            name = f"{clean} ({counts[clean]})"
        taken.add(name)
        apart[key] = name
    return apart


_LONGEST_NAME = 200  # of a string that can say what the one beside it is


def _says_secret(name) -> bool:
    return isinstance(name, str) and len(name) <= _LONGEST_NAME and _redact.names_secret(name)


def _keyed(key, value, rules: Optional[_KeyRules] = None, spans: bool = False, named: bool = False):
    """``value`` found under ``key``, redacted by that key's rule, at any depth. ``rules`` is
    ``_key_rules(key)`` when the caller has it already. ``spans`` hides ``<private>`` spans first,
    in what is no lookup value. ``named`` says that a key above, or the string beside ``value``,
    has a word for a secret: a run in it that looks random is taken then, as one is in text."""
    if isinstance(value, str):
        if key in LOOKUP_KEYS:
            return _lookup_string(key, value)
        if spans:
            value = hide_private_text(value)
        if rules is None:
            rules = _key_rules(key)
        # A digest or an id by name keeps its hex (a content hash for dedup).
        hexes = _redact._WHOLE_HEX.fullmatch(value) is not None
        skip_hex = rules.digest and hexes
        named = (named or rules.word) and not (hexes and _redact._hex_name_says(key))
        # Under "password" all of it goes, as in text, so no run in it is looked for before that.
        out = _redact.redact(value, skip_hex=skip_hex, named=named and not rules.secret)
        if _secret_key_value(rules, value, out):
            return _redact.ASSIGNMENT_PLACEHOLDER
        if named and rules.secret:  # a reference, or a command that gives the value
            return _redact.redact(out, skip_hex=skip_hex, named=True)
        return out
    if isinstance(value, dict):
        named = named or (rules or _key_rules(key)).word
        out = {}
        for k, v in value.items():
            name = k if isinstance(k, str) else ""
            # {"key": "API_SECRET", "value": "…"}: what the other fields say, "value" is.
            beside = name.lower() == "value" and any(
                _says_secret(other) for at, other in value.items() if at != k
            )
            out[k] = _keyed(name, v, spans=spans, named=named or beside)
        names = _key_names(value)
        if names:
            return {names.get(k, k): v for k, v in out.items()}
        return value if all(out[k] is value[k] for k in value) else out
    if isinstance(value, (list, tuple)):
        # Items of a list keep the key they sit under ("ids": [...] is a list of identifiers).
        if rules is None:
            rules = _key_rules(key)
        out, beside = [], False
        for v in value:
            out.append(_keyed(key, v, rules, spans, named or beside))
            # ["API_SECRET", "…"]: a name says what the next item is, a sentence does not.
            beside = _says_secret(v) and _ONE_IDENTIFIER.fullmatch(v) is not None
        if all(a is b for a, b in zip(out, value)):
            return value
        # A changed tuple comes back as a plain one: a subclass may not rebuild from one iterable.
        return tuple(out) if isinstance(value, tuple) else out
    return value


# ── Fields that say what the one beside them is ──────────────────────────

# Some rules need more than one string: {"name": "DB_PASSWORD", "value": "…"}, a list of arguments
# (["--password", "…"]), a header, a Kubernetes Secret, a recovery phrase of one word to an item.
# They read text. So after each string was read alone, a record is written as JSON, one string to a
# line, and read as text; what that hides is hidden in the record. The shapes are left out of it:
# they go by the words on a line, which _keyed looks for in the names around a value.
# A string of more characters, or with a line break, is there as a stand-in, which goes whole like any
# value. Of a header only a part goes, so it is read as it is, up to what a browser sends.
_SHEET_LONGEST, _SHEET_LONGEST_HEADER = 200, 8_000
_SHEET_HEADER = re.compile(r"(?i)authorization|cookie")
_SHEET_BREAK = re.compile(r"[\n\r]")
# A placeholder that took a value with no quotes around it (a list of numbers).
_SHEET_BARE = re.compile(rf'(?m)^( *(?:"(?:[^"\\]|\\.)*": )?)({_redact._PLACEHOLDER})(?=,?$)')


_sheet_text = json.JSONEncoder(ensure_ascii=False, indent=1).encode


class _Pairs(list):
    """An object of a sheet that was read back: its members in order, two of one name too."""


def _on_sheet(value, stand_ins: dict, longest: int = _SHEET_LONGEST):
    """``value`` as its sheet holds it. A record in a list has a sheet of its own, so no name in it
    speaks for the next one."""
    if isinstance(value, str):
        if len(value) <= longest and not _SHEET_BREAK.search(value):
            return value
        return stand_ins.setdefault(value, f"text-{len(stand_ins) + 1}")
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            name = k if isinstance(k, str) else str(k)
            header = isinstance(v, str) and _SHEET_HEADER.search(name)
            out[name] = _on_sheet(v, stand_ins, _SHEET_LONGEST_HEADER if header else _SHEET_LONGEST)
            if isinstance(v, str) and v.startswith("-"):
                # A flag takes what comes after it, which is the next name here and not its value.
                out[name] = stand_ins.setdefault(v, v.lstrip("-"))
        return out
    if isinstance(value, (list, tuple)):
        return [None if isinstance(v, dict) else _on_sheet(v, stand_ins) for v in value]
    return value if value is None or isinstance(value, (bool, int, float)) else None


def _read_together(value):
    """``value``, whose strings were read one by one, less those that the fields beside them give
    away; the same object when there is none."""
    if not isinstance(value, (dict, list, tuple)) or not value:
        return value
    stand_ins: dict = {}
    sheet = _sheet_text(_on_sheet(value, stand_ins))
    clean = _redact.redact_fields(sheet)
    if clean == sheet:
        return _each_within(value)
    try:
        read = json.loads(_SHEET_BARE.sub(r'\1"\2"', clean), object_pairs_hook=_Pairs)
    except ValueError:
        read = None  # a quote or a bracket went with a value, as after a string that ends in ":"

    def gone(text: str) -> bool:
        forms = {_sheet_text(text), _sheet_text(stand_ins.get(text, text))}
        return any(clean.count(form) < sheet.count(form) for form in forms)

    def merged(key, was, now):
        if isinstance(was, str):
            if key in LOOKUP_KEYS or not was.strip():
                return was
            if not isinstance(now, str):
                return _redact.ASSIGNMENT_PLACEHOLDER if gone(was) else was
            return was if now in (was, stand_ins.get(was)) else now
        if isinstance(was, (dict, list, tuple)) and isinstance(now, str):
            return now  # one placeholder for all of a list
        if isinstance(was, dict):
            same = isinstance(now, _Pairs) and len(now) == len(was)
            items = [n for _, n in now] if same else [None] * len(was)
            out = {
                k: merged(k if isinstance(k, str) else "", v, n)
                for (k, v), n in zip(was.items(), items)
            }
            return was if all(out[k] is was[k] for k in was) else out
        if isinstance(was, (list, tuple)):
            same = isinstance(now, list) and len(now) == len(was)
            out = [
                _read_together(v) if isinstance(v, dict) else merged(key, v, n)
                for v, n in zip(was, now if same else [None] * len(was))
            ]
            if all(a is b for a, b in zip(out, was)):
                return was
            return tuple(out) if isinstance(was, tuple) else out
        return was

    out = merged("", value, read)
    return _each_within(out, _read_together) if read is None else out


def _each_within(value, read=None):
    """:func:`_read_together` for each record in a list of ``value``, or for all that is in it."""
    read = read or _each_within
    if isinstance(value, dict):
        out = {k: read(v) for k, v in value.items()}
        return value if all(out[k] is value[k] for k in value) else out
    if isinstance(value, (list, tuple)):
        out = [_read_together(v) if isinstance(v, dict) else read(v) for v in value]
        if all(a is b for a, b in zip(out, value)):
            return value
        return tuple(out) if isinstance(value, tuple) else out
    return value


def _structured(value, spans: bool = False):
    return _read_together(_keyed("", value, spans=spans))


@_fail_closed
def redact_value(value):
    """``value`` with its strings redacted at any depth, each by the rule of the key it sits
    under (``LOOKUP_KEYS``) and by what the fields beside it say; the same object when nothing
    changed."""
    if not enabled():
        return value
    _redact.patterns()
    return _structured(value)


@_tells_unreadable
@_fail_closed
def secret_kinds(value) -> FrozenSet[str]:
    """The rules that would change ``value`` in a write, by the names ``secret_rules_off`` takes; none
    when it would be stored as it is, or while the gates are off.

    For what another machine wrote, which is refused and not rewritten: its hashes and its copies
    elsewhere would no longer match. The answer needs no ``redaction.key`` and makes none, but one
    that is there and cannot be used raises, as in a write. A value that the detector cannot read
    raises :class:`Unreadable`."""
    if not enabled():
        return frozenset()
    with _redact.trial() as hidden:
        clean = _structured(value)
    if clean is value or clean == value:
        return frozenset()
    # A value that only the name of its key gives away is counted by no rule.
    return frozenset(hidden) or frozenset({"assignment"})


@_tells_unreadable
@_fail_closed
def holds_secret(value) -> bool:
    """Whether the detector would hide something in ``value``, whatever the switches say: for a
    verdict that is kept, and must not say "nothing" because a switch was off for a moment. It
    needs no ``redaction.key``, as any reading. A value that the detector cannot read raises
    :class:`Unreadable`."""
    with _redact.reading():
        _redact.patterns()
        clean = _structured(value)
    return clean != value


@_fail_closed
def mentions(value, exported: Tuple[str, ...]) -> bool:
    """Whether one of the ``exported`` values (:func:`~mempalace.redact.exported_values`) is in a
    string of ``value``, at any depth. For a verdict that was kept: the environment is no part of the rules it is kept
    with. Where this says yes the detector has to read the value again, since a placeholder can hold
    such a text too."""
    left = [value]
    while left:
        item = left.pop()
        if isinstance(item, dict):
            left += item.keys()
            left += item.values()
        elif isinstance(item, (list, tuple)):
            left += item
        elif isinstance(item, str) and _redact.mentions(item, exported):
            return True
    return False


@functools.lru_cache(maxsize=None)
def _source_digest(path) -> bytes:
    """Of a source of this process, read once: a copy that is installed over it later has rules
    that this process does not have."""
    try:
        return hashlib.sha256(Path(path).read_bytes()).digest()
    except (OSError, TypeError):
        return b""  # no source beside the package: its version has to do


def rules_fingerprint() -> str:
    """A name for the rules and the settings that decide what is hidden. It changes with them, so
    a verdict that was kept with it can be told from one of today's rules."""
    from .config import MempalaceConfig

    found = hashlib.sha256(__version__.encode())
    for source in (_redact.__file__, __file__):
        found.update(_source_digest(source))
    settings = MempalaceConfig()._file_config
    secret = {key: settings[key] for key in sorted(settings) if str(key).startswith("secret_")}
    found.update(json.dumps(secret, sort_keys=True, default=str).encode())
    return found.hexdigest()[:8]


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
        return _structured(arguments, spans=tool_name in HIDES_PRIVATE_SPANS)


def _redact_metadata(meta):
    if not isinstance(meta, dict):
        return meta
    return _structured(meta)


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
    """How many values were hidden from one answer: secrets, and personal data apart from them, which
    almost every answer has."""

    count = 0
    personal = 0

    def what(self) -> str:
        """What kind of thing was hidden, as the subject of a sentence with its verb."""
        if not self.personal:
            return "secrets in the content are"
        return f"{'secrets and ' if self.count else ''}personal data in the content {'are' if self.count else 'is'}"


_HIDDEN: contextvars.ContextVar[Optional[Hidden]] = contextvars.ContextVar("hidden", default=None)


@contextlib.contextmanager
def counting_hidden(outside_too: bool = False) -> Iterator[Hidden]:
    """Count the values that the functions below hide inside this block, less those that a block
    inside it counted, unless that one counts them ``outside_too``."""
    hidden = Hidden()
    token = _HIDDEN.set(hidden)
    try:
        yield hidden
    finally:
        _HIDDEN.reset(token)
        around = _HIDDEN.get() if outside_too else None
        if around is not None:
            around.count += hidden.count
            around.personal += hidden.personal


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


class Call:
    """What one call of a tool did with the stand-ins in its arguments: ``opened`` is what its answer
    must not say, and ``kept`` the stand-ins that were taken as they are written. ``put_back`` says
    that its texts hold real words in the place of some, also where another process put them there."""

    def __init__(self) -> None:
        self.opened: Any = None  # mempalace.personal.opened.Opened
        self.kept: Dict[str, None] = {}
        self.put_back = False


_CALL: contextvars.ContextVar[Optional[Call]] = contextvars.ContextVar("call", default=None)


@contextlib.contextmanager
def one_call() -> Iterator[Call]:
    """What happens in this block is one call of a tool, with every block like it inside."""
    call = _CALL.get()
    if call is not None:
        yield call
        return
    call = Call()
    token = _CALL.set(call)
    try:
        yield call
    finally:
        _CALL.reset(token)


def say_put_back() -> None:
    """Of the call that runs: who sent it put real words in its texts (:class:`Call`)."""
    call = _CALL.get()
    if call is not None:
        call.put_back = True


def is_put_back() -> bool:
    """Whether the call that runs has such words in its texts."""
    call = _CALL.get()
    return call is not None and call.put_back


def _mask():
    """What hides personal data in what is shown, and ``None`` where nobody asked for that."""
    if not personal_enabled():
        return None
    from .personal import mask

    call = _CALL.get()
    return mask.current(call.opened if call is not None else None)


def personal_line(text: str) -> str:
    """``text``, which this package said of what it does, without personal data. A secret in it stays:
    that is for who wrote it."""
    mask = _mask()
    return text if mask is None else mask.text(text, said=True)


def _count_personal(mask) -> None:
    hidden = _HIDDEN.get()
    if hidden is not None:
        hidden.personal += mask.hidden


@_fail_closed
def check_output() -> None:
    """Raise now if :func:`output_value` could not read anything, for a caller that must know
    before it starts to answer."""
    if output_enabled():
        with _redact.reading():
            _redact.patterns()
        _mask()


@_fail_closed
def output_value(value, personal: bool = True, marks: bool = True):
    """Stored text on its way out, or what an answer is made of: the strings of ``value`` redacted
    as :func:`redact_value` does, and then the personal data in them; the same object when nothing
    changed. It needs no ``redaction.key`` (:func:`~mempalace.redact.reading`).

    ``personal`` is false for what another machine of the user reads, as a peer that is to find this
    one by its address. ``marks`` is false for a model, which gives no name of what it reads to a
    tool (:mod:`mempalace.personal.names`)."""
    if not output_enabled():
        return value
    mask = _mask() if personal else None
    with _redact.reading():
        _redact.patterns()
        out = _structured(value)
    if out is value or out == value:
        out = value
    else:
        _count_hidden(value, out)
    if mask is not None:
        mask.marks = marks
        out = mask.value(out)
        _count_personal(mask)
    return out


# How much is read past the part of a text that is shown: enough for a word after a value that says
# what it is, and then on to a blank, as far as the longest value worth following.
_AHEAD = 2_000
_LONGEST = 100_000
_BLANK = re.compile(r"\s")
# And before the end of one, where a value can begin many lines above.
_BEHIND = 20_000


@_fail_closed
def output_piece(text: str) -> str:
    """All of a stored ``text`` that can have been cut from a longer one, as a drawer is: a part of a
    name at one of its ends is hidden too (:mod:`mempalace.personal.edges`). For a text that is put
    together with others. It changes nothing where personal data is shown."""
    mask = _mask() if text else None
    if mask is None:
        return text
    with _redact.reading():
        clean = _redact.redact(text)
    if clean != text:
        _count_hidden(text, clean)
    out = mask.text(clean, piece=True)
    _count_personal(mask)
    return out


@_fail_closed
def output_preview(text: str, shown: int, piece: bool = False) -> str:
    """What the first ``shown`` characters of a stored ``text`` become, for an answer that has only
    those. A value that the cut falls in is there as its whole placeholder, and so is a placeholder
    that was stored: half of one would be hidden again with the rest of the answer. Little more than
    the part that is shown is read, however long the text. ``piece`` is as in :func:`output_piece`."""
    if len(text) <= shown or not output_enabled():
        # A whole text is read with the rest of the answer, where nothing says that it is a piece.
        return output_piece(text[:shown]) if piece else text[:shown]
    mask = _mask()
    end = shown + _AHEAD
    if len(text) > end:
        blank = _BLANK.search(text, end, end + _LONGEST)
        end = blank.start() if blank else end + _LONGEST
    window = text[:end]
    with _redact.reading():
        clean = _redact.redact(window)
    out = stored = _redact.first_characters(window, shown)
    if clean != window:
        out = _redact._cut(window, clean, shown)
        if out != stored:
            _count_hidden(stored, out)
    if mask is not None:
        # The cut is made once, in the text without its secrets: a part of one matches no rule.
        out = mask.first(clean, len(out), piece)
        _count_personal(mask)
    return out


@_fail_closed
def without_names(text: str, length: Optional[int] = None, piece: bool = False) -> str:
    """``text``, or its first ``length`` characters, as a model may read it: with the personal data
    in it hidden, and nothing else. For a text whose secrets a gate at the entry took out, and for a
    sender that has a switch of its own for those. ``piece`` is as in :func:`output_piece`."""
    mask = _mask()
    if mask is None:
        return text[:length]
    return mask.first(text, len(text) if length is None else length, piece)


@_fail_closed
def model_answers(*read: str) -> Callable[..., Optional[str]]:
    """What opens the answers of a model that was given ``read``, stored texts, with the names in them
    hidden (:mod:`mempalace.personal.answers`). It takes what was said, and how many characters of it
    are kept at most. What it gives is to be stored; None is for an answer that cannot be."""
    mask = _mask()
    if mask is None:
        return lambda said, length=None: said[:length]
    from .personal.answers import Answers

    return _fail_closed(Answers(mask, read))


@_fail_closed
def called_by_stand_in(name: str, read: str) -> Optional[str]:
    """The stand-in in ``read``, what a model was given, that it called something ``name`` by, with
    its brackets or without them; ``None`` where there is none, or names are not hidden."""
    if not personal_enabled():
        return None
    from .personal import answers, entries

    known = entries.current().entries
    return answers.called_by(name, [found[0] for found in entries.stand_ins(read, known)])


@_fail_closed
def names_as_shown(record: dict) -> dict:
    """``record``, names and ids under the keys of an answer, with the personal data in them hidden
    and nothing else. For a line that is given to an agent and not shown: it can give a stand-in
    back, and a secret only as it is."""
    mask = _mask()
    return record if mask is None else mask.value(record)


def output_excerpt(text: str, limit: int, end: str = "...", piece: bool = False) -> str:
    """A stored ``text`` for a place that has room for ``limit`` characters: whole when it fits,
    else cut to them with ``end`` as the last. What a placeholder is longer than its value comes
    on top. ``piece`` is as in :func:`output_piece`."""
    if len(text) <= limit:
        return output_value(output_piece(text) if piece else text)
    return output_preview(text, limit - len(end), piece) + end


def output_unavailable(why: str) -> str:
    """The line in place of stored text that could not be read for secrets, with the cause
    :func:`~mempalace.redact.why_unavailable` gives."""
    return f"{why[0].upper()}{why[1:]}: no stored text is shown until that is fixed."


@_fail_closed
def output_tail(text: str, shown: int) -> str:
    """:func:`output_preview` for the last ``shown`` characters of what a command printed."""
    if len(text) <= shown or not output_enabled():
        return text[-shown:]
    mask = _mask()
    start = max(0, len(text) - shown - _BEHIND)
    window = text[start:]
    with _redact.reading():
        clean = _redact.redact(window)
    out = stored = _redact.last_characters(window, shown)
    if clean != window:
        # What was read can begin inside a value, so its first part is never shown.
        unsafe = _AHEAD if start else 0
        out = _redact.last_characters(clean, max(0, min(shown, len(clean) - unsafe)))
        if out != stored:
            _count_hidden(stored, out)
    if mask is not None:
        out = mask.last(clean, len(out), said=True)
        _count_personal(mask)
    return out


# ── What an agent writes back ────────────────────────────────────────────

# The tools that store a long text in pieces, which are read one by one.
STORE_IN_PIECES = frozenset(
    ("mempalace_add_drawer", "mempalace_update_drawer", "mempalace_diary_write")
    + ("mempalace_checkpoint",)
)


def _size_of_a_piece(tool_name: str) -> int:
    """How long a piece is that ``tool_name`` stores; 0 where it stores a text as a whole."""
    if tool_name not in STORE_IN_PIECES:
        return 0
    from .config import MempalaceConfig

    return max(1, MempalaceConfig().chunk_size)


@_fail_closed
def in_pieces(text: str, size: int, stored: bool = False) -> List[str]:
    """``text`` in the pieces of ``size`` characters that a drawer is stored in. Where this call put
    real words in the place of stand-ins, no cut falls in what is hidden from agents: it is a few
    characters earlier then (:mod:`mempalace.personal.cutting`), or each half would be shown. So it
    is for a text that was ``stored`` and is cut anew. Any other is cut at the same places always."""
    size = max(1, size)
    plain = [text[at : at + size] for at in range(0, len(text), size)] or [text]
    if len(plain) == 1 or not (stored or is_put_back()) or not personal_enabled():
        return plain
    from .personal import cutting, mask

    try:
        known = mask.current()
    except _redact.PersonalListUnavailable:
        known = mask.without_a_list()  # a drawer can be moved without the list
    with _redact.reading():
        return cutting.pieces(known, text, size)


@_fail_closed
def reveal_arguments(
    tool_name: str, arguments, holds: Dict[str, str], stored=None, writes: Optional[bool] = None
) -> Tuple[Any, Optional[str]]:
    """The arguments of an MCP tool with the real words in the place of stand-ins, and why the call
    is not to be run, else ``None`` (:mod:`mempalace.personal.reveal`). ``holds`` is what the tool
    says of its arguments, and ``stored`` gives the names and ids of its palace
    (:class:`mempalace.personal.stored.Stored`). ``writes`` is for what is no tool.

    Comes before :func:`redact_tool_arguments`, so that the detector reads what will be stored."""
    if not arguments or not personal_enabled():
        return arguments, None
    from .personal import reveal

    if writes is None:
        writes = tool_name not in READ_TOOLS
    size = _size_of_a_piece(tool_name) if writes else 0
    way = reveal.Arguments(holds, writes=writes, stored=stored, piece=size)
    try:
        opened = way.of(arguments)
    except reveal.NotOpened as exc:
        return arguments, f"{exc}. The call was not run"
    _remember(way)
    return opened, None


@_fail_closed
def reveal_query(query: str) -> str:
    """What is looked for when an agent asks ``query``. For the search itself, after everything that
    cuts a question or says how long it is."""
    if not query or not personal_enabled():
        return query
    from .personal import reveal

    way = reveal.Arguments({}, writes=False)
    opened = way.question(query)
    _remember(way)
    if opened == query:
        return query
    return redact_tool_arguments("mempalace_search", {"query": opened})["query"]


@_fail_closed
def reveal_for_a_hub(tool_name: str, arguments):
    """The arguments of a tool that a hub is to run, with the real values in the place of the
    stand-ins that only this process can open: it gave them by a rule, when it answered a call itself
    (:func:`mempalace.personal.reveal.for_a_hub`). The hub opens the others.

    Only a process that loaded the tools has run one. A thin proxy has not, and does not load them for
    this: what it cannot open goes as it is."""
    server = sys.modules.get("mempalace.mcp_server")
    tool = getattr(server, "TOOLS", {}).get(tool_name)
    if not arguments or tool is None or not personal_enabled():
        return arguments
    from .personal import given, reveal

    if given.nothing():
        return arguments
    opened, way = reveal.for_a_hub(arguments, tool.get("holds", {}), _size_of_a_piece(tool_name))
    _remember(way)
    return opened if way.opened else arguments


def _remember(way) -> None:
    call = _CALL.get()
    if call is None:
        return
    if way.opened and call.opened is None:
        from .personal.opened import Opened

        call.opened = Opened()
    for shown, words in way.opened:
        call.opened.add(shown, words, shown in way.names)
    call.kept.update(way.kept)
    call.put_back = call.put_back or way.put_back


@_fail_closed
def stand_in_in(value) -> Optional[str]:
    """A stand-in for personal data in ``value``, at any depth, which an agent took from an answer;
    ``None`` when there is none, or names are not hidden.

    To store it would put ``[PERSON_1]`` in the place of a name for good: nothing here turns it back.
    So a write that holds one is refused. With a list that cannot be used, everything that is written
    as one counts."""
    if not personal_enabled():
        return None
    from .personal import entries

    try:
        known = entries.current().entries or None
    except entries.PersonalListUnusable:
        known = None
    left = [value]
    while left:
        item = left.pop()
        if isinstance(item, str):
            found = next(entries.stand_ins(item, known), None) if "[" in item else None
            if found is not None:
                return found.group()
        elif isinstance(item, dict):
            left += [*item.keys(), *item.values()]
        elif isinstance(item, (list, tuple)):
            left += item
    return None


def why_not_stored(value) -> Optional[str]:
    """Why what an agent gave is not stored, as a clause, when it holds a stand-in
    (:func:`stand_in_in`); else ``None``."""
    found = stand_in_in(value)
    if found is None:
        return None
    return (
        f"{found} stands for a value that is hidden from agents, and nothing puts the value back "
        "here, so nothing was stored. Leave it out, or let the user write it"
    )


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
