"""What the arguments of each command hold, and the way back for the stand-ins in them.

An agent runs the commands of the terminal too, with what an answer showed it, and a user copies that.
So an argument is opened as the one of a tool is (:mod:`mempalace.personal.reveal`), once for every
command, before any of them reads it. The kinds are those of ``holds`` in the tools.

What an argument is that is not said here takes no name: a command that writes stops at a stand-in in
it.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

Holds = Dict[str, str]

# A hook is given the words of a session, and ``personal`` is how the user writes the list.
NEVER = frozenset(["hook", "personal"])

_LLM = {"path": "llm_endpoint", "exact": "llm_api_key"}
_ASKS_A_MODEL = "llm_provider llm_model llm_timeout"
_EVENTS = "stream room topic to_agent from_agent"

# An address is opened as a path is: all of it, or the command stops.
HOLDS: Dict[str, Holds] = {
    "": {"plain": "palace global_backend backend"},
    "init": {
        **_LLM,
        "path": "dir llm_endpoint",
        "plain": "lang embedding_model llm_provider llm_model",
    },
    "mine": {
        "path": "dir include_ignored",
        "name": "wing agent",
        "id": "related_drawer_id",
        "plain": "mode source limit extract max_chunks_per_file",
    },
    "sweep": {"path": "target"},
    "sync": {"path": "dir root", "name": "wing"},
    "search": {
        "query": "query",
        "name": "wing room",
        "plain": "results max_distance query_task since before",
    },
    "compress": {"name": "wing", "path": "config"},
    "wake-up": {"name": "wing"},
    "split": {"path": "dir output_dir", "plain": "min_sessions"},
    "rules": {"name": "project", "plain": "host harness mcp coordination"},
    "repair": {
        "path": "source from_sidecar",
        "plain": "repair_action mode salvage_timeout segment",
    },
    "daemon jobs": {"plain": "limit"},
    "daemon wait": {"plain": "job_id"},
    "serve": {"plain": "host port tls_cert tls_key", "exact": "token"},
    "hallways": {"name": "wing", "plain": "limit"},
    "audit": {"plain": "fail_under"},
    "privacy check": {"path": "dir samples known_secrets", "plain": "jobs"},
    "privacy scan": {"path": "known_secrets", "plain": "jobs"},
    "rooms propose": {**_LLM, "name": "wing", "plain": f"sample seed max_rooms {_ASKS_A_MODEL}"},
    "rooms apply": {"name": "wing from_rooms", "plain": "threshold show"},
    "wings split": {"name": "wing"},
    "kg normalize": {**_LLM, "plain": f"vocabulary {_ASKS_A_MODEL}"},
    "kg import-legacy": {"path": "source"},
    "tunnels propose": {"plain": "max"},
    "export": {"path": "output_dir"},
    "update configure": {"plain": "interval_days installer"},
    "update plan": {"plain": "installer"},
    "logstream append": {
        "name": _EVENTS,
        "id": "correlation_id artifact_id",
        "text": "body metadata",
        "path": "body_file",
        "plain": "type branch base_commit status",
    },
    "logstream list": {
        "name": _EVENTS,
        "id": "correlation_id since_event_id before_event_id",
        "plain": "type status since_created_at order limit",
    },
    "logstream wait": {
        "name": _EVENTS,
        "id": "correlation_id since_event_id",
        "plain": "type status since_created_at timeout_ms limit",
    },
    "logstream watch": {
        "name": f"agent {_EVENTS} exclude_from_agent",
        "id": "correlation_id since_event_id",
        "path": "state_file",
        "plain": "type status idle_exit_ms poll_timeout_ms limit",
    },
    "logstream ack": {
        "id": "event_id",
        "name": "from_agent topic",
        "text": "body",
        "plain": "status",
    },
    "logstream sync": {"path": "peer", "exact": "token"},
    "task create": {
        "name": "project from_agent to_agent",
        "text": "goal done",
        "path": "goal_file done_file",
        "plain": "branch base_commit",
    },
    "task launch": {
        "id": "correlation_id",
        "path": "task_file workspace",
        "name": "agent",
        "plain": "runner",
    },
    "artifact put": {
        "exact": "content",
        "name": "created_by",
        "text": "metadata",
        "path": "file",
        "plain": "kind",
    },
    "artifact get": {"id": "artifact_id", "path": "out"},
    "palace set-embedder": {"plain": "model"},
    # Modules with a command line of their own.
    "python -m closet_llm": {"name": "wing"},
    "python -m diary_ingest": {"name": "wing"},
    "python -m fact_checker": {"text": "text"},
    "python -m layers": {"name": "wing room"},
    "python -m repair": {"name": "wing"},
}

# These store nothing. Any other is taken for one that does.
READS = frozenset(
    ("search", "wake-up", "logstream list", "logstream wait", "logstream watch", "artifact get")
)
# A "query" stays closed here: the search opens it, after it cut the question.
_OPENED = frozenset(("text", "query", "name", "id", "path"))


def called(command: str, action: Optional[str]) -> str:
    """The name of a command here. An ``action`` can also be a word that the command takes."""
    both = f"{command} {action}"
    return both if both in HOLDS else command


def is_opened(command: str) -> bool:
    """Whether it has an argument in which a stand-in is a name."""
    return not _OPENED.isdisjoint(HOLDS.get(command, ()))


def put_back(
    command: str, given: Dict[str, Any], backend: Optional[str] = None
) -> Tuple[Dict[str, Any], Optional[str]]:
    """The arguments of ``command`` with the real words in the place of stand-ins, and why it is not
    to run, else None. ``backend`` is the one that the command names."""
    asked = {name: value for name, value in given.items() if _can_hold_one(value)}
    if not asked:
        return given, None
    from ..redact_gates import reveal_arguments

    palace = given.get("palace")
    if "palace" in asked:
        # Which list is to be used depends on the palace, and a new one would be made.
        _, why = reveal_arguments(command, {"palace": palace}, HOLDS[""], writes=True)
        if why:
            return given, why
    rooms, metadata = asked.get("from_rooms"), asked.get("metadata")
    if rooms:
        asked["from_rooms"] = [room.strip() for room in rooms.split(",")]
    if metadata:
        asked["metadata"] = _json(metadata)
    holds = HOLDS.get(command, {})
    for name in holds.get("path", "").split():
        # A folder can be called so, and who typed it sees its name.
        if isinstance(asked.get(name), str) and os.path.lexists(os.path.expanduser(asked[name])):
            del asked[name]
    opened, why = reveal_arguments(
        command, asked, holds, lambda: _stored(palace, backend), writes=command not in READS
    )
    if why:
        return given, why
    if rooms:
        opened = {**opened, "from_rooms": ",".join(opened["from_rooms"])}
    if metadata and not isinstance(opened["metadata"], str):
        opened = {**opened, "metadata": json.dumps(opened["metadata"], ensure_ascii=False)}
    return {**given, **opened}, None


def _can_hold_one(value: Any) -> bool:
    if isinstance(value, str):
        return "[" in value or "~" in value  # a mark is enough, where the home folder is hidden
    return isinstance(value, list) and any(map(_can_hold_one, value))


def _json(text: str) -> Any:
    """What ``text`` holds: a name can have a quote in it. The command says what is wrong with it."""
    try:
        return json.loads(text)
    except ValueError:
        return text


def _stored(palace: Optional[str], backend: Optional[str]):
    """The names and the ids in the palace of the command."""
    from .. import paths
    from ..config import MempalaceConfig
    from ..palace import get_closets_collection, get_collection, resolve_backend_name
    from .stored import Stored

    folder = os.path.expanduser(palace) if palace else MempalaceConfig().palace_path

    def collections() -> List[Any]:
        found = [get_collection(folder, create=False, read_only=True)]
        try:
            found.append(get_closets_collection(folder, create=False, read_only=True))
        except Exception:  # noqa: BLE001 - a palace can have none
            pass
        return found

    is_chroma = resolve_backend_name(folder, explicit=backend) == "chroma"
    graph = paths.knowledge_graph_path(folder, explicit=bool(palace))
    return Stored(folder, graph, collections=None if is_chroma else collections)
