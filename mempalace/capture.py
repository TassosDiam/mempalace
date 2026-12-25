"""
capture.py — Which files are AI session transcripts, and where Claude Code keeps them.

A session transcript is not a document: each line is a record, and next to the
conversation it holds every tool output whole, the files the agent read and the
harness's own bookkeeping. Only the conversation reader (``normalize.py``) knows
which parts are the conversation, so a file recognized here is never read as
plain text by the project miner or by ``init``.

A transcript of Claude Code or Codex is recognized by the shape of its records,
not by its name or folder, so a copy saved in a project is recognized too.

Public:
    transcript_platform(text) -> str | None
    file_platform(path) -> str | None
    is_transcript_text(text) -> bool
    is_transcript_file(path) -> bool
    is_claude_projects_folder(path) -> bool
    in_claude_projects(path) -> bool
    is_session_folder(path) -> bool
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from .fsio import decode_source, open_source_file

CLAUDE_CODE, CODEX = "Claude Code (Anthropic)", "Codex (OpenAI)"

# How much of a file ``file_platform`` reads. A session names itself in its
# first few records; a mine looks at the whole text again before it stores any.
HEAD_BYTES = 1024 * 1024

# The types of file the conversation miner takes, so also where a transcript is looked for.
TRANSCRIPT_EXTENSIONS = {".jsonl", ".json", ".txt", ".md"}

# A field every record of a Claude Code transcript has at least one of.
_ID_KEYS = ("sessionId", "agentId", "uuid", "parentUuid")
# The records of a Codex rollout the conversation reader knows (normalize._try_codex_jsonl).
_CODEX_TYPES = ("session_meta", "event_msg", "response_item")
# What a line of either has to hold; the line is parsed only then.
_MARK = re.compile(
    rf'"(?:{"|".join(_ID_KEYS)})"\s*:\s*"[^"]|"type"\s*:\s*"(?:{"|".join(_CODEX_TYPES)})"'
)

# A JSON object alone on the first line, and more after it.
_STARTS_WITH_RECORD = re.compile(r"\s*\{[^\n]*\}[ \t\r]*\n\s*\S")

_SESSION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
_SESSION_SUBFOLDERS = {"tool-results", "subagents"}


class TranscriptsFolderError(ValueError):
    """The project miner was pointed at the folder where session transcripts are kept."""


def _record_platform(line: str) -> Optional[str]:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("type"), str):
        return None
    if any(isinstance(record.get(key), str) and record[key] for key in _ID_KEYS):
        return CLAUDE_CODE
    if record["type"] in _CODEX_TYPES and isinstance(record.get("payload"), dict):
        return CODEX
    return None


def transcript_platform(text: str, *, jsonl: bool = False) -> Optional[str]:
    """Whose session transcript ``text`` is, or None: JSON lines, one of them a
    typed record with an id of Claude Code or a record of a Codex rollout.

    ``jsonl`` says the file's name promises JSON lines. Any other text has to
    begin with a JSON object on a line of its own, so a JSON document or a page
    that quotes a record is not taken for one.
    """
    if not jsonl and not _STARTS_WITH_RECORD.match(text):
        return None
    end = 0
    while mark := _MARK.search(text, end):
        start = text.rfind("\n", end, mark.start()) + 1 or end
        end = text.find("\n", mark.end())
        end = len(text) if end < 0 else end
        if platform := _record_platform(text[start:end]):
            return platform
    return None


def is_transcript_text(text: str, *, jsonl: bool = False) -> bool:
    return transcript_platform(text, jsonl=jsonl) is not None


def file_platform(path) -> Optional[str]:
    """``transcript_platform`` for the first ``HEAD_BYTES`` of a file.

    A file that cannot be read, or is no regular file, is not a transcript here;
    whoever reads it next reports it.
    """
    jsonl = Path(path).suffix.lower() == ".jsonl"
    try:
        fd, _st = open_source_file(path)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(1024)
            if not jsonl and raw.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] not in (b"{", b""):
                return None
            raw += handle.read(HEAD_BYTES - len(raw))
    except OSError:
        return None
    return transcript_platform(decode_source(raw, universal_newlines=True)[0], jsonl=jsonl)


def is_transcript_file(path) -> bool:
    return file_platform(path) is not None


def _is_named_projects(path: Path) -> bool:
    return path.name == "projects" and path.parent.name == ".claude"


def _is_project_slug(path: Path) -> bool:
    """A folder named as Claude Code names a project's (``/w/app`` is ``-w-app``)
    that holds a transcript of its own."""
    if not path.name.startswith("-"):
        return False
    try:
        return any(p.suffix == ".jsonl" and file_platform(p) == CLAUDE_CODE for p in path.iterdir())
    except OSError:
        return False


def is_claude_projects_folder(path) -> bool:
    """Whether ``path`` is the folder that holds Claude Code's sessions.

    ``~/.claude/projects`` by its name, since a project's folder starts with a
    drive letter on Windows. Anywhere else (``CLAUDE_CONFIG_DIR``, a backup) by
    what is in it: folders of projects and no other folder.
    """
    path = Path(path).expanduser().resolve()
    try:
        folders = [p for p in path.iterdir() if p.is_dir() and not p.name.startswith(".")]
    except OSError:
        return False
    if _is_named_projects(path):
        return True
    return all(p.name.startswith("-") for p in folders) and any(map(_is_project_slug, folders))


def in_claude_projects(path) -> bool:
    """Whether ``path`` is that folder or lies in it."""
    path = Path(path).expanduser().resolve()
    return is_claude_projects_folder(path) or any(
        _is_named_projects(p.parent) or _is_project_slug(p) for p in (path, *path.parents)
    )


def is_session_folder(path) -> bool:
    """Whether ``path`` is a folder Claude Code keeps for a session beside its
    transcript: tool outputs too long for it, transcripts of subagents, the state
    of workflows. None of it is a document of the user's.
    """
    path = Path(path)
    if _SESSION_ID.fullmatch(path.name):
        return path.with_name(f"{path.name}.jsonl").is_file() or in_claude_projects(path)
    return path.name.lower() in _SESSION_SUBFOLDERS and in_claude_projects(path)


def refuse_transcripts_folder(path) -> None:
    """Raise :class:`TranscriptsFolderError` when all there is to mine in ``path``
    is Claude Code's sessions."""
    path = Path(path).expanduser().resolve()
    if is_claude_projects_folder(path) or any(map(is_session_folder, (path, *path.parents))):
        raise TranscriptsFolderError(
            f"{path} holds Claude Code sessions, which a mine of project files does not "
            "read: use --mode convos"
        )


def belongs_to_convos(path, files, transcripts) -> bool:
    """Whether a mine of ``path`` is one for ``--mode convos``: it is Claude Code's
    folder, or transcripts are all it has. ``files`` and ``transcripts`` are what
    ``miner.scan_project`` took and left out."""
    return in_claude_projects(path) or bool(transcripts and not files)
