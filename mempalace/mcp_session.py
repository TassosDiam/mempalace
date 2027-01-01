"""
mcp_session.py — The agent session an MCP server over stdio belongs to.

Each session starts a server of its own, in the folder of its project. The storage behind it can be
one hub or daemon for all of them, which cannot tell them apart, so what depends on the session is
decided here, before a hub hears of the call:

* in a session of a project in ``exclude_projects`` every tool that writes is refused. The tools
  that read work.
* a tool that reads and is given no wing looks in the wings of the session's project
  (:mod:`mempalace.session_scope`).
* a mine reads the folder of the session and nothing beside it (:mod:`mempalace.mine_scope`), and
  the path in a call is made a full one here: a hub was started in some other folder. With no wing
  it is filed in that of the project, since a mine takes any folder it is given for a project.
* a sync with ``apply`` deletes the drawers of that folder and no other. Without it, a sync says
  which drawers have lost their file, and can be about any folder.

A client connected straight to the URL of a hub has no such server, and is not checked.

Public:
    refusal(request) -> dict | None
    refuse_tool(req_id, name) -> dict | None
    scoped(request, send) -> dict | None
    of_this_session(wing) -> bool
"""

from __future__ import annotations

import os
from typing import Callable, Optional, Tuple

from ._env import env_str
from .config import MempalaceConfig
from .exclusion import ExcludeProjectsInvalid
from .git_worktree import in_main_checkout
from .paths import home_as_tilde
from .session_scope import (
    Scope,
    _blank,
    _block,
    _call,
    _payload,
    _result,
    _with,
    _with_block,
    described,
)
from .session_wings import of_this_process
from .tool_capabilities import MUTATING_TOOLS, TOOL_CAPABILITIES

EXCLUDED_PROJECT_ERROR_CODE = -32006

# Any other tool is refused, also one only a newer hub has: it may be one that writes.
_STORES_NOTHING = frozenset(TOOL_CAPABILITIES) - MUTATING_TOOLS

# The argument of a tool that is a path on this machine.
_PATH_OF = {"mempalace_mine": "source", "mempalace_sync": "project_dir"}

_SOURCE = (
    "For mine: a directory, or one conversation file with mode='convos'. It has to be the folder of "
    "this session or in it, and a relative path starts there. A session in no project mines only "
    "what the user lists in mine_allowed_roots."
)
_WING = (
    "that of the project this session is in, also for a folder in it, or the one that a "
    "mempalace.yaml nearer to the source names."
)
_PROJECT_DIR = (
    "For sync: the folder whose files are looked for; a relative path starts at that of this session. "
    "With apply it has to be the folder of this session or in it, and is that one when it is not given."
)
# In tools/list, one parameter of a tool at a time.
_DESCRIPTIONS = (
    {
        "mempalace_mine": (("source",), _SOURCE),
        "palace_exec": (("source",), f"{_SOURCE} With no wing it is filed in {_WING}"),  # light
        "mempalace_sync": (("project_dir",), _PROJECT_DIR),
    },
    {
        "mempalace_mine": (("wing",), f"Target wing. Without one: {_WING}"),
        "palace_exec": (("project",), f"Project directory for mine/sync. {_PROJECT_DIR}"),
    },
)

# The start of what a hub says of a mine with an argument it does not know. It has done nothing then.
_NO_KEEP_WING = "Unknown parameter 'keep_wing'"
# As the tools read a boolean. Anything else is taken for true, or is refused by the tool.
_FALSE = ("false", "no", "off", "0")


def _session_folders(confirmed: bool = True) -> Tuple[Tuple[str, ...], ...]:
    """Where the session is: the project Claude Code names, and the folder it started this server
    in, which is all that other clients tell. The first that is there is the folder of the session.

    Each comes with the same folder of the main checkout when it is in a worktree. That is looked up
    now, since the worktree can be gone before the session ends. See :mod:`mempalace.git_worktree`
    for ``confirmed``."""
    folders = [env_str("CLAUDE_PROJECT_DIR")]
    try:
        folders.append(os.getcwd())
    except OSError:
        pass
    return tuple(tuple(filter(None, (f, in_main_checkout(f, confirmed)))) for f in folders if f)


# Taken once, when the session begins: its folder can be renamed under it.
_FOLDERS = _session_folders()
_CLAIMED = _session_folders(confirmed=False)  # for exclude_projects alone
_SCOPE = Scope(of_this_process())


def _why_not_stored() -> Optional[str]:
    """Why nothing of this session is stored, or None. The setting is read each time, so a project
    added to it while the session runs counts from the next call."""
    try:
        excluded = MempalaceConfig().exclude_projects
    except ExcludeProjectsInvalid as exc:
        return f"{exc}, so nothing is stored until that is fixed"
    if not excluded:
        return None
    if not _CLAIMED:
        return "nobody can tell whether this session is of a project in exclude_projects"
    if any(excluded.holds(folder) for folders in _CLAIMED for folder in folders):
        return "this project is in exclude_projects in config.json, so nothing of it is stored"
    return None


def refuse_tool(req_id, name: str, arguments=None) -> Optional[dict]:
    """The answer to a call of the tool ``name`` when it writes and nothing of this session is
    stored, or its ``arguments`` hold the stand-in of a hidden name; else None. A hub can have that
    switch off, or be older."""
    why = None if name in _STORES_NOTHING else _why_not_stored()
    if why is None:
        return _refuse_stand_in(req_id, name, arguments)
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": EXCLUDED_PROJECT_ERROR_CODE,
            "message": f"Not stored: {why}. The tools that read work.",
            "data": {"tool": name},
        },
    }


def _refuse_stand_in(req_id, name: str, arguments) -> Optional[dict]:
    from .output_filter import Clean
    from .redact_gates import why_call_refused

    why = why_call_refused(name, arguments)
    if why is None:
        return None
    # With a list that cannot be used all else that is answered is held back.
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": Clean(why)}}


def refusal(request) -> Optional[dict]:
    """:func:`refuse_tool` for a JSON-RPC request; None for one that calls no tool."""
    if not isinstance(request, dict) or request.get("method") != "tools/call":
        return None
    params = request.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    if not isinstance(name, str):
        return None
    return refuse_tool(request.get("id"), name, params.get("arguments"))


def _with_full_path(request) -> tuple:
    """``(request, None)`` with the path in it as this session means it, and the wing of a mine that
    names none, or ``(None, answer)`` when it is not a path that the session may give."""
    name, arguments = _call(request)
    key = _PATH_OF.get(name)
    given = arguments.get(key) if key else None
    if type(given) is int:  # as the tools read one
        given = str(given)
    deletes = name == "mempalace_sync" and _is_true(arguments.get("apply"))
    if deletes and given is None:
        given = ""
    if not isinstance(given, str) or not (given or deletes):
        return request, None  # it has none, or one that the tool refuses

    from . import mine_scope

    folders = _FOLDERS[0] if _FOLDERS else ()
    try:
        given = given or mine_scope.session_folder(folders)
        path = mine_scope.full_path(given, folders[0] if folders else None)
        why = None
        if name == "mempalace_mine" or deletes:
            why = mine_scope.session_refusal(path, folders, MempalaceConfig(), sync=deletes)
    except ValueError as exc:
        why = str(exc)
    if why is None:
        arguments = {**arguments, key: path}
        if name == "mempalace_mine" and _blank(arguments):
            mode = arguments.get("mode") or "projects"
            # Only this mode goes by the ``exclude_patterns`` of a project.
            wing = mine_scope.session_wing(path, folders, excludes=mode == "projects")
            if wing:
                arguments["wing"] = wing
                if mode == "convos":
                    # As in a mine with no wing: a conversation filed in another one stays there.
                    arguments["keep_wing"] = True
        return _with(request, arguments), None
    refused = {"success": False, "error": why, "error_class": "PermissionError"}
    return None, _result(request, [_block(refused)], True)


def _is_true(value) -> bool:
    return value is not None and str(value).strip().lower() not in _FALSE


def _run(request, asked, send) -> Optional[dict]:
    """The answer to ``request``, made of what the agent ``asked``, with what it should know of that."""
    name, arguments = _call(request)
    given = _call(asked)[1]
    answer = _SCOPE.run(request, send)
    if name == "mempalace_mine" and "keep_wing" in arguments and "keep_wing" not in given:
        error = answer.get("error") if isinstance(answer, dict) else None
        message = error.get("message") if isinstance(error, dict) else None
        if error and error.get("code") == -32602 and str(message).startswith(_NO_KEEP_WING):
            rest = {key: value for key, value in arguments.items() if key != "keep_wing"}
            return _noted(
                _SCOPE.run(_with(request, rest), send),
                "The hub is older than this server and files every conversation in the wing it is "
                "given: one that was already filed in another wing may have got a second copy in "
                f"{arguments['wing']!r}. Update MemPalace where the hub runs and restart the hub.",
            )
    if name == "mempalace_sync" and not given.get("project_dir") and arguments.get("project_dir"):
        others = "For another project"
        if len(_FOLDERS[0]) > 1:
            others = "For files of the main checkout name that folder, and for another project"
        return _noted(
            answer,
            f"Only files of {home_as_tilde(arguments['project_dir'])!r} were looked for, the folder "
            f"of this session. {others} the user can run `mempalace sync --apply` in a terminal.",
        )
    return answer


def _noted(answer, note: str):
    """``answer`` with a block after its result that says ``note``."""
    at, result = _payload(answer)
    if not isinstance(result, dict):
        return answer
    return _with_block(answer, at + 1, _block({"note": note}), insert=True)


def of_this_session(wing: str) -> bool:
    """Whether a wing is one of those of the project this session is in, in any spelling."""
    return _SCOPE.wings.holds(wing)


def scoped(request, send: Callable[[dict], Optional[dict]]) -> Optional[dict]:
    """What ``send`` answers to a request that was not refused, where one with no wing is about the
    wings of this session's project, and a mine is of its folder. ``send`` can be called more than
    once, or not at all."""
    asked = request
    request, refused = _with_full_path(request)
    if refused is not None:
        return refused
    answer = _run(request, asked, send)
    if isinstance(request, dict) and request.get("method") == "tools/list":
        for texts in _DESCRIPTIONS:
            answer = described(answer, texts)
    return answer
