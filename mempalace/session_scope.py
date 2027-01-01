"""
session_scope.py — A call of a session that names no wing looks in the wings of its project.

One palace holds every project, and a tool that is given no wing reads all of it. Each session over
stdio has a server of its own (see :mod:`mempalace.mcp_session`), so that server decides: a missing,
null or blank wing is the wings of the project the session is in, and ``wing="*"`` is every wing. The
hub behind it is sent one wing a call, or none, as any hub has always been. A project with several
wings costs a call for each, and the answers are made into one here.

What a tool returns keeps its shape. What this module has to say is a block of its own after it, in
JSON: the wings that were searched and how to search all, or that something was filed where such a
search does not look.

Imported by the thin MCP proxies, so nothing here loads the storage.

Public:
    Scope(wings).run(request, send) -> dict | None
    described(response, texts) -> dict | None
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from .config import (
    DEFAULT_HYBRID_RANK_FUSION,
    InvalidHybridRankFusionError,
    MempalaceConfig,
    normalize_wing_name,
)
from .output_filter import COUNT_KEY
from .session_wings import SessionWings
from .timeutil import recency_key

_SEARCH = "mempalace_search"
_FIND_TUNNELS = "mempalace_find_tunnels"
_DIARY_READ = "mempalace_diary_read"
_DIARY_WRITE = "mempalace_diary_write"
_CHECKPOINT = "mempalace_checkpoint"
_FILES = ("mempalace_add_drawer", _DIARY_WRITE, _CHECKPOINT, "mempalace_mine")

# These open the older spellings of a wing's name, and so know the "=" that leaves out a shared one.
_BY_ALIAS = frozenset({_SEARCH, "mempalace_list_drawers", "mempalace_list_rooms", _DIARY_READ})

# What a hub that does not know the "=" says of it.
_WING_REFUSED = tuple(f"{name} contains invalid characters" for name in ("wing", "name"))

# A message names no more wings than this; mempalace_list_wings has them all.
_NAMED = 50

_HERE = "the wings of the project this session is in"
_READ = f'Wing to look in. Without one: {_HERE}. "*" is every wing.'
_WRITE = "Wing of the entry. Without one: that of the project this session is in"
# What the parameters of the tools are called in tools/list, where a hub can be older than this.
_DESCRIPTIONS = {
    _SEARCH: (("wing",), _READ),
    "mempalace_list_drawers": (("wing",), _READ),
    "mempalace_list_rooms": (("wing",), _READ),
    "mempalace_list_hallways": (("wing",), _READ),
    "mempalace_list_tunnels": (("wing",), _READ),
    _FIND_TUNNELS: (("wing_a",), f'First wing. With neither: {_HERE}. "*" is every wing.'),
    _DIARY_READ: (("wing",), _READ),
    _DIARY_WRITE: (("wing",), _WRITE),
    _CHECKPOINT: (("diary", "wing"), _WRITE),
    "palace_query": (  # of the light server
        ("wing",),
        "Wing to look in. Without one, a search, the drawers, rooms, hallways and tunnels, and the "
        f'diary are those of {_HERE}. "*" is every wing.',
    ),
}


class _Stop(Exception):
    """One of several calls did not give a result. ``response`` is what to answer instead."""

    def __init__(self, response):
        super().__init__()
        self.response = response


class Scope:
    """Where one session looks."""

    def __init__(self, wings: SessionWings):
        self.wings = wings
        # Whether a drawer of the project was ever seen. It is asked for only when it matters.
        self._stored = False
        # What the last look at the wings of the palace gave: their names and what to say of the
        # rest, or the answer that did not have them.
        self._listed: Optional[tuple] = None
        self._unlisted = None

    def run(self, request, send: Callable[[dict], Optional[dict]]) -> Optional[dict]:
        """What ``send`` answers to ``request``, or to the calls that stand for it."""
        name, arguments = _call(request)
        if name in _MERGE:
            return self._read(request, name, arguments, send)
        if name in (*_FILES, "mempalace_check_duplicate"):
            return self._write(request, name, arguments, send) if _by_project() else send(request)
        response = send(request)
        listed = isinstance(request, dict) and request.get("method") == "tools/list"
        return described(response, _DESCRIPTIONS) if listed and _by_project() else response

    # ── reading ─────────────────────────────────────────────────────────

    def _read(self, request, name, arguments, send):
        keys = ("wing_a", "wing_b") if name == _FIND_TUNNELS else ("wing",)
        given = [arguments.get(key) for key in keys]
        if not all(wing is None or isinstance(wing, str) for wing in given):
            return send(request)
        given = [(wing or "").strip() for wing in given]
        named = {key for key, wing in zip(keys, given) if wing not in ("", "*")}
        rest = {k: v for k, v in arguments.items() if k not in keys or k in named}
        drawer = arguments.get("source_of_drawer") if name == _SEARCH else None
        if (
            named
            or "*" in given
            or (isinstance(drawer, str) and drawer.strip())  # one file, wherever it is
            or not _by_project()
        ):
            return send(request if rest == arguments else _with(request, rest))

        names, filters = self.wings.names, self.wings.filters()
        in_project = self._in_project(request, send)
        if not in_project:
            agent = arguments.get("agent_name")
            if name != _DIARY_READ:
                return self._ask_for_a_wing(request, keys[0], send)
            agent = _as_stored(agent) if isinstance(agent, str) else None
            if agent is None:
                return send(request)
            names = filters = (f"wing_{normalize_wing_name(agent)}",)
        if name not in _BY_ALIAS:
            filters = names

        calls = _Calls(request, rest, keys[0], send, several=len(filters) > 1)
        try:
            found = _MERGE[name](calls, filters)
        except _Stop as stop:
            return stop.response
        if filters != names:
            found = _shown(found, dict(zip(filters, names)))
        said = {
            "searched_wings": list(names),
            "note": f'Only these wings were searched. {keys[0]}="*" searches every wing.',
        }
        if in_project and not self._has_drawers(request, found, send):
            wings, more = self._listed
            said["note"] = (
                f'Nothing is stored for this project yet. {keys[0]}="*" searches every wing.{more}'
            )
            said["wings"] = wings
        return calls.answer(found, said)

    def _in_project(self, request, send) -> bool:
        """Whether the session is in a project: something marks its folder, or a wing has its name."""
        if not self.wings.names:
            return False
        return self.wings.known or self._stored or self._look(request, send)

    def _has_drawers(self, request, found, send) -> bool:
        self._stored = self._stored or _any(found)
        # When the wings cannot be told, neither can that there are none.
        return self._stored or self._look(request, send) or self._listed is None

    def _look(self, request, send) -> bool:
        """Look for the wings of the project among those of the palace."""
        self._listed, self._unlisted = None, None
        response = send(_with(request, {}, "mempalace_list_wings"))
        _, listing = _payload(response)
        wings = listing.get("wings") if isinstance(listing, dict) else None
        if not isinstance(wings, dict) or listing.get("error"):
            self._unlisted = response
            return False
        self._stored = any(map(self.wings.holds, wings))
        names = sorted(wings, key=lambda w: (-_number(wings[w]), w))
        rest = len(names) - _NAMED
        more = f" {rest} more wings are in mempalace_list_wings." if rest > 0 else ""
        self._listed = (names[:_NAMED], more)
        return self._stored

    def _ask_for_a_wing(self, request, key, send):
        if not self.wings.names:
            self._look(request, send)
        if self._listed is None:
            return self._unlisted
        wings, more = self._listed
        where = ", ".join(self.wings.names)
        where = f"has nothing stored ({where})" if where else "is in no project"
        error = (
            f"This session {where} and {key} is missing, so nothing was searched. Name a wing, "
            f'or {key}="*" for every wing.{more}'
        )
        return _result(request, [_block({"error": error, "wings": wings})], True)

    # ── writing ─────────────────────────────────────────────────────────

    def _write(self, request, name, arguments, send):
        diary = arguments
        if name == _CHECKPOINT:
            diary = _object(arguments.get("diary"))
        if (
            name in (_DIARY_WRITE, _CHECKPOINT)
            and _blank(diary)
            and self._in_project(request, send)
        ):
            diary = {**diary, "wing": self.wings.names[0]}
            arguments = diary if name == _DIARY_WRITE else {**arguments, "diary": diary}
            request = _with(request, arguments)
        response = send(request)
        at, result = _payload(response)
        if not isinstance(result, dict):
            return response
        said, notes = {}, []
        outside = [w for w in _filed(name, result, diary) if not self.wings.holds(w)]
        if outside and self._in_project(request, send):
            said["outside_this_project"] = list(dict.fromkeys(outside))
            notes.append('A search with no wing does not look there; name the wing, or wing="*".')
        if self._cut(result):
            notes.append(
                "The text of a duplicate outside this project is left out. mempalace_get_drawer "
                "shows it."
            )
            response = _with_block(response, at, _block(result))
        if notes:
            said["note"] = " ".join(notes)
            response = _with_block(response, at + 1, _block(said), insert=True)
        return response

    def _cut(self, result) -> bool:
        """Take the text out of the duplicates of other projects; whether there were any."""
        found = result.get("duplicates")
        groups = [result, *(found if isinstance(found, list) else ())]
        cut = False
        for group in groups:
            matches = group.get("matches") if isinstance(group, dict) else None
            for match in matches if isinstance(matches, list) else ():
                if isinstance(match, dict) and "content" in match:
                    if not self.wings.holds(match.get("wing")):
                        del match["content"]
                        cut = True
        return cut


def _as_stored(agent: str) -> Optional[str]:
    """The name of an agent that is given as an answer showed it; ``None`` when only the palace can
    say which one it is. Its diary is then read in every wing that it wrote in."""
    from .redact_gates import reveal_arguments

    opened, why = reveal_arguments(_DIARY_READ, {"agent_name": agent}, {"name": "agent_name"})
    return opened["agent_name"] if why is None else None


def described(response, texts: dict):
    """A ``tools/list`` answer that says what a parameter means in this session: ``texts`` has, for a
    tool, where the parameter is and its description. Only words change."""
    result = response.get("result") if isinstance(response, dict) else None
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return response
    return {**response, "result": {**result, "tools": [_described(tool, texts) for tool in tools]}}


def _described(tool, texts):
    path, text = texts.get(tool.get("name") if isinstance(tool, dict) else None, ((), ""))
    if not path:
        return tool
    out = json.loads(json.dumps(tool))
    at = out.get("inputSchema")
    for key in path:
        properties = at.get("properties") if isinstance(at, dict) else None
        at = properties.get(key) if isinstance(properties, dict) else None
    if not isinstance(at, dict):
        return tool
    at["description"] = text
    return out


# ── one answer from several ─────────────────────────────────────────────


class _Calls:
    """The calls that stand for one, and what came back beside their results."""

    def __init__(self, request, arguments, key, send, several):
        self.arguments, self._several = arguments, several
        self._request, self._key, self._send = request, key, send
        self._notices, self._counts = [], []

    def ask(self, wing: str, **changes):
        """The result for one wing. Any failure ends the whole: half of an answer looks like all."""
        response = self._send(_with(self._request, {**self.arguments, **changes, self._key: wing}))
        at, result = _payload(response)
        error = result.get("error") if isinstance(result, dict) else None
        name = wing.removeprefix("=")
        if at is None:
            raise _Stop(_named(response, name) if self._several else response)
        if error:
            old_hub = str(error) in _WING_REFUSED
            if not old_hub and not self._several:
                raise _Stop(response)
            if old_hub:
                error = (
                    f"The hub is older than this server and cannot search the wing {name} without "
                    "another that every project shares, so nothing was searched. Update "
                    f'MemPalace where the hub runs and restart the hub, or name wing="{name}" to '
                    "search both."
                )
            else:
                error = f"wing {name}: {error}"
            content = _content(response)
            content = [*content[:at], _block({**result, "error": error}), *content[at + 1 :]]
            raise _Stop(_result(self._request, content, True))
        content = _content(response)
        for block in content[:at]:
            if block not in self._notices:
                self._notices.append(block)
        self._counts += content[at + 1 :]
        return result

    def answer(self, found, said):
        """The answer with ``found`` as its result."""
        blocks = [*self._notices, _block(found), _block(said), *self._counts]
        return _result(self._request, blocks)


def _together(parts) -> dict:
    """The keys of all the results, each as the first has it."""
    out = dict(parts[0])
    for part in parts[1:]:
        for key, value in part.items():
            out.setdefault(key, value)
    return out


def _search(calls: _Calls, wings):
    parts = [calls.ask(wing) for wing in wings]
    if len(parts) == 1 or not all(isinstance(part, dict) for part in parts):
        return parts[0]
    out = _together(parts)
    if "cli_output" in out:
        for key in ("cli_output", "cli_error_output"):
            texts = [(w, part[key]) for w, part in zip(wings, parts) if part.get(key)]
            if texts:
                out[key] = "\n".join(f"  Wing: {w}\n{text}" for w, text in texts)
        return out
    for key in ("total_before_filter", "filtered_by_max_distance"):
        if key in out:
            out[key] = sum(_number(part.get(key)) for part in parts)
    if isinstance(out.get("filters"), dict):
        out["filters"] = {**out["filters"], "wing": list(wings)}
    hits, seen = [], set()
    for hit in (hit for part in parts for hit in part.get("results") or ()):
        drawer = hit.get("drawer_id")
        if drawer is None or drawer not in seen:
            seen.add(drawer)
            hits.append(hit)
    # As many as one call gives: the largest of the parts is no more than what was asked for.
    limit = _whole(calls.arguments, "limit", 5)
    out["results"] = _ranked(hits, out)[: max(1, min(limit, 100))]
    return out


def _ranked(hits: list, result: dict) -> list:
    """The hits in the order one search gives them, by the same formula.

    The score is not in an answer, and the scores of two searches do not compare: BM25 is measured
    among the candidates of each."""
    if result.get("ranking") == "shared_cosine":
        return sorted(hits, key=lambda hit: _number(hit.get("distance")))
    from .search_util import hybrid_rank

    config = MempalaceConfig()
    try:
        weights = float(config.hybrid_rank_vector_weight), float(config.hybrid_rank_bm25_weight)
    except Exception:
        weights = 0.6, 0.4
    try:
        fusion = config.hybrid_rank_fusion
    except InvalidHybridRankFusionError:
        # Each search has already answered with an error that names the setting.
        fusion = DEFAULT_HYBRID_RANK_FUSION
    return hybrid_rank(
        hits,
        str(result.get("query") or ""),
        *weights,
        fusion=fusion,
        metric=result.get("distance_metric") or "cosine",
        stop_words=_stop_words(config.lang_explicit),
    )


def _stop_words(lang: Optional[str]) -> frozenset:
    if not lang:
        return frozenset()
    from .i18n import _canonical_lang, get_stopwords

    return frozenset(get_stopwords(_canonical_lang(lang) or lang.lower()))


def _list_drawers(calls: _Calls, wings):
    if len(wings) == 1:
        return calls.ask(wings[0])
    limit, offset = _whole(calls.arguments, "limit", 20), _whole(calls.arguments, "offset", 0)
    if str(calls.arguments.get("sort") or "").strip().lower() == "recent":
        return _in_order(calls, wings, "drawers", limit, offset, 100, _filed_at)
    if limit is None or offset is None:
        return calls.ask(wings[0])
    limit, offset = max(1, min(limit, 100)), max(0, offset)
    parts, drawers, before = [], [], 0
    for wing in wings:
        missing = limit - len(drawers)
        # At least one, for the total.
        part = calls.ask(wing, limit=max(1, missing), offset=max(0, offset - before))
        parts.append(part)
        drawers += part["drawers"][:missing]
        before += _number(part.get("total"))
    return _page(parts, "drawers", drawers, limit, offset)


def _list_hallways(calls: _Calls, wings):
    if len(wings) == 1:
        return calls.ask(wings[0])
    limit, offset = _whole(calls.arguments, "limit", 100), _whole(calls.arguments, "offset", 0)
    return _in_order(calls, wings, "hallways", limit, offset, 500, _strength)


def _in_order(calls, wings, key, limit, offset, most, order):
    """A page of the lists of several wings, each in ``order``, as if they were one."""
    if limit is None or offset is None:
        return calls.ask(wings[0])
    limit, offset = max(1, min(limit, most)), max(0, offset)
    parts, rows = [], []
    for wing in wings:
        got, last = 0, None
        while got < offset + limit:
            last = calls.ask(wing, limit=min(most, offset + limit - got), offset=got)
            rows += last[key]
            got += len(last[key])
            if not last[key] or got >= _number(last.get("total")):
                break
        parts.append(last)
    rows.sort(key=order, reverse=True)
    return _page(parts, key, rows[offset : offset + limit], limit, offset)


def _page(parts, key, rows, limit, offset) -> dict:
    total = sum(_number(part.get("total")) for part in parts)
    paged = {"total": total, "count": len(rows), "offset": offset, "limit": limit}
    return {**_together(parts), key: rows, **paged}


def _filed_at(drawer):
    return recency_key((drawer.get("metadata") or {}).get("filed_at") or "")


def _strength(hallway):
    return _number(hallway.get("co_occurrence_count"))


def _list_rooms(calls: _Calls, wings):
    parts = [calls.ask(wing) for wing in wings]
    if len(parts) == 1:
        return parts[0]
    rooms = {}
    for part in parts:
        for room, count in part["rooms"].items():
            rooms[room] = rooms.get(room, 0) + count
    return {**_together(parts), "wing": list(wings), "rooms": rooms}


def _tunnels(key):
    def merge(calls: _Calls, wings):
        parts = [calls.ask(wing) for wing in wings]
        if len(parts) == 1:
            return parts[0]
        return list({tunnel.get(key): tunnel for part in parts for tunnel in part}.values())

    return merge


def _diary_read(calls: _Calls, wings):
    parts = [calls.ask(wing) for wing in wings]
    if len(parts) == 1:
        return parts[0]
    # An empty diary answers with a message and no numbers.
    parts = [part for part in parts if part["entries"]] or parts[:1]
    if len(parts) == 1:
        return parts[0]
    entries = [entry for part in parts for entry in part["entries"]]
    entries.sort(key=lambda entry: recency_key(entry.get("timestamp")), reverse=True)
    entries = entries[: max(1, min(_whole(calls.arguments, "last_n", 10), 100))]
    total = sum(_number(part.get("total")) for part in parts)
    return {**_together(parts), "entries": entries, "total": total, "showing": len(entries)}


# The tools that look in a wing, or in all, and how the results of several wings become one.
_MERGE = {
    _SEARCH: _search,
    "mempalace_list_drawers": _list_drawers,
    "mempalace_list_rooms": _list_rooms,
    "mempalace_list_hallways": _list_hallways,
    "mempalace_list_tunnels": _tunnels("id"),
    _FIND_TUNNELS: _tunnels("room"),
    _DIARY_READ: _diary_read,
}


# ── the parts of a request and of an answer ─────────────────────────────


def _by_project() -> bool:
    """Read each time, so a change of the setting counts from the next call."""
    return MempalaceConfig().search_scope == "project"


def _call(request) -> tuple:
    """The tool a request calls and its arguments; ``(None, None)`` for one that is not such."""
    params = request.get("params") if isinstance(request, dict) else None
    if not isinstance(params, dict) or request.get("method") != "tools/call":
        return None, None
    name, arguments = params.get("name"), params.get("arguments")
    arguments = {} if arguments is None else arguments
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return None, None
    return name, arguments


def _with(request: dict, arguments: dict, name: Optional[str] = None) -> dict:
    params = {**request["params"], "arguments": arguments}
    return {**request, "params": {**params, "name": name} if name else params}


def _content(response) -> list:
    result = response.get("result") if isinstance(response, dict) else None
    content = result.get("content") if isinstance(result, dict) else None
    return content if isinstance(content, list) else []


def _payload(response) -> tuple:
    """Where the result of the tool is among the blocks, and what it is. A notice before it is not
    JSON, and what the filter of the answers says of itself comes after."""
    for at, block in enumerate(_content(response)):
        text = block.get("text") if isinstance(block, dict) else None
        try:
            value = json.loads(text) if isinstance(text, str) else None
        except (ValueError, RecursionError):
            continue
        if isinstance(value, list) or (isinstance(value, dict) and set(value) != {COUNT_KEY}):
            return at, value
    return None, None


def _block(value: Any) -> dict:
    return {"type": "text", "text": json.dumps(value, indent=2, ensure_ascii=False)}


def _with_block(response: dict, at: int, block: dict, insert: bool = False) -> dict:
    content = _content(response)
    content = [*content[:at], block, *content[at if insert else at + 1 :]]
    return {**response, "result": {**response["result"], "content": content}}


def _result(request, content: list, is_error: bool = False) -> dict:
    result = {"content": content, **({"isError": True} if is_error else {})}
    return {"jsonrpc": "2.0", "id": request.get("id"), "result": result}


def _named(response, wing: str):
    """An error of the server itself, with the wing it was for."""
    error = response.get("error") if isinstance(response, dict) else None
    if not isinstance(error, dict) or error.get("code") == -32602:  # the arguments are at fault
        return response
    return {**response, "error": {**error, "message": f"wing {wing}: {error.get('message')}"}}


def _shown(found, names: dict):
    """The result with the wings by their names, without the "=" they were asked with."""
    if not isinstance(found, dict):
        return found
    found = dict(found)
    plain = lambda w: [names.get(n, n) for n in w] if isinstance(w, list) else names.get(w, w)  # noqa: E731
    if "wing" in found:
        found["wing"] = plain(found["wing"])
    if isinstance(found.get("filters"), dict):
        found["filters"] = {**found["filters"], "wing": plain(found["filters"].get("wing"))}
    for key in ("cli_output", "cli_error_output"):
        for asked, name in names.items():
            if asked != name and isinstance(found.get(key), str):
                found[key] = found[key].replace(f"Wing: {asked}\n", f"Wing: {name}\n")
    return found


def _any(found) -> bool:
    """Whether a result has anything in it. Output for a terminal does not tell."""
    if not isinstance(found, dict):
        return bool(found)
    return any(found.get(key) for key in ("results", "drawers", "rooms", "hallways", "entries"))


def _filed(name, result, diary) -> list:
    """The wings that a call filed something in, of those the agent chose."""
    if name == _CHECKPOINT:
        added = result.get("added")
        wings = (
            [a.get("wing") for a in added if isinstance(a, dict)] if isinstance(added, list) else []
        )
        entry = result.get("diary")
        if isinstance(entry, dict) and entry.get("success"):
            wings.append((diary or {}).get("wing"))
    else:
        filed = result.get("success") and not result.get("dry_run")
        wings = [diary.get("wing")] if filed else []
    return [wing for wing in wings if isinstance(wing, str) and wing.strip()]


def _object(value) -> Optional[dict]:
    """An argument that is an object. The tools take one as JSON text too."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    return value if isinstance(value, dict) else None


def _blank(arguments: Optional[dict]) -> bool:
    """Whether they name no wing."""
    wing = "?" if arguments is None else arguments.get("wing")
    return wing is None or (isinstance(wing, str) and not wing.strip())


def _number(value):
    return value if isinstance(value, (int, float)) else 0


def _whole(arguments: dict, key: str, default: int) -> Optional[int]:
    """A number as the tools read one, or None for what they refuse. Null is one not given."""
    value = arguments.get(key)
    value = default if value is None else value
    try:
        whole = int(value.strip()) if isinstance(value, str) else int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return whole if isinstance(value, str) or whole == value else None
