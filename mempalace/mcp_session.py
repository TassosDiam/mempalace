"""
mcp_session.py — The agent session an MCP server over stdio belongs to.

Each session starts a server of its own, in the folder of its project. The storage behind it can be
one hub or daemon for all of them, which cannot tell them apart, so what depends on the session is
decided here, before a hub hears of the call:

* in a session of a project in ``exclude_projects`` every tool that writes is refused. The tools
  that read work.
* a tool that reads and is given no wing looks in the wings of the session's project
  (:mod:`mempalace.session_scope`).

A client connected straight to the URL of a hub has no such server, and is not checked.

Public:
    refusal(request) -> dict | None
    refuse_tool(req_id, name) -> dict | None
    scoped(request, send) -> dict | None
"""

from __future__ import annotations

import os
from typing import Callable, Optional, Tuple

from ._env import env_str
from .config import MempalaceConfig
from .exclusion import ExcludeProjectsInvalid
from .git_worktree import in_main_checkout
from .session_scope import Scope
from .session_wings import of_this_process
from .tool_capabilities import MUTATING_TOOLS, TOOL_CAPABILITIES

EXCLUDED_PROJECT_ERROR_CODE = -32006

# Any other tool is refused, also one only a newer hub has: it may be one that writes.
_STORES_NOTHING = frozenset(TOOL_CAPABILITIES) - MUTATING_TOOLS


def _session_folders() -> Tuple[str, ...]:
    """Where the session is: the project Claude Code names, and the folder it started this server
    in, which is all that other clients tell. The project of a worktree is looked up now, since the
    worktree can be gone before the session ends."""
    folders = [env_str("CLAUDE_PROJECT_DIR")]
    try:
        folders.append(os.getcwd())
    except OSError:
        pass
    return tuple(f for folder in folders if folder for f in (folder, in_main_checkout(folder)) if f)


# Taken once, when the session begins: its folder can be renamed under it.
_FOLDERS = _session_folders()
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
    if not _FOLDERS:
        return "nobody can tell whether this session is of a project in exclude_projects"
    if any(map(excluded.holds, _FOLDERS)):
        return "this project is in exclude_projects in config.json, so nothing of it is stored"
    return None


def refuse_tool(req_id, name: str) -> Optional[dict]:
    """The answer to a call of the tool ``name`` when nothing of this session is stored and the
    tool writes, else None."""
    why = None if name in _STORES_NOTHING else _why_not_stored()
    if why is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": EXCLUDED_PROJECT_ERROR_CODE,
            "message": f"Not stored: {why}. The tools that read work.",
            "data": {"tool": name},
        },
    }


def refusal(request) -> Optional[dict]:
    """:func:`refuse_tool` for a JSON-RPC request; None for one that calls no tool."""
    if not isinstance(request, dict) or request.get("method") != "tools/call":
        return None
    params = request.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    return refuse_tool(request.get("id"), name) if isinstance(name, str) else None


def scoped(request, send: Callable[[dict], Optional[dict]]) -> Optional[dict]:
    """What ``send`` answers to a request that was not refused, where one with no wing is about the
    wings of this session's project. ``send`` can be called more than once, or not at all."""
    return _SCOPE.run(request, send)
