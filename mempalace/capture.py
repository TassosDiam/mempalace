"""
capture.py — Which files are AI session transcripts, and where Claude Code keeps them.

A session transcript is not a document: each line is a record, and next to the
conversation it holds every tool output whole, the files the agent read and the
harness's own bookkeeping. Only the conversation reader (``normalize.py``) knows
which parts are the conversation, so a file recognized here is never read as
plain text by the project miner or by ``init``.

A transcript of Claude Code, Codex, Gemini CLI, Antigravity or Pi is recognized by
the shape of its records, not by its name or folder, so a copy saved in a project is
recognized too.

Public:
    transcript_platform(text) -> str | None
    file_platform(path) -> str | None
    is_transcript_text(text) -> bool
    is_transcript_file(path) -> bool
    is_claude_projects_folder(path) -> bool
    in_claude_projects(path) -> bool
    is_session_folder(path) -> bool
    is_antigravity_logs(path) -> bool
    is_beside_antigravity_logs(path) -> bool
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from .fsio import decode_source, open_source_file

CLAUDE_CODE, CODEX = "Claude Code (Anthropic)", "Codex (OpenAI)"
GEMINI, PI = "Gemini CLI (Google)", "Pi"
ANTIGRAVITY = "Antigravity (Google)"

# How much of a file ``file_platform`` reads. A session names itself in its
# first few records; a mine looks at the whole text again before it stores any.
HEAD_BYTES = 1024 * 1024

# The types of file the conversation miner takes, so also where a transcript is looked for.
TRANSCRIPT_EXTENSIONS = {".jsonl", ".json", ".txt", ".md"}

# A field every record of a Claude Code transcript has at least one of.
_ID_KEYS = ("sessionId", "agentId", "uuid", "parentUuid")
# The records of a Codex rollout the conversation reader knows (normalize._try_codex_jsonl).
_CODEX_TYPES = ("session_meta", "event_msg", "response_item")
# The first record of a Gemini CLI session as the conversation reader expects it. Gemini CLI itself
# writes one with no type, known by _GEMINI_KEYS.
_GEMINI_TYPE = "session_metadata"
_GEMINI_KEYS = ("sessionId", "projectHash")
# What every step in the log of Antigravity has, and who can be the source of one.
_STEP_KEYS = ("source", "type", "status")
ANTIGRAVITY_USERS = ("USER_EXPLICIT", "USER_IMPLICIT")
_STEP_SOURCES = (*ANTIGRAVITY_USERS, "MODEL", "SYSTEM", "SYSTEM_SDK")
_TYPES = "|".join((*_CODEX_TYPES, _GEMINI_TYPE, "session"))
# What a line of any of them has to hold; the line is parsed only then.
_MARK = re.compile(
    rf'"(?:{"|".join(_ID_KEYS)})"\s*:\s*"[^"]|"type"\s*:\s*"(?:{_TYPES})"|"step_index"\s*:\s*\d'
)

# The fields at the start of a JSON object, up to its first list or inner object. Older versions of
# Gemini CLI wrote a session as one document, with both keys there.
_FIRST_FIELDS = re.compile(r"\s*\{[^\[{]*")
_GEMINI_FIELDS = [re.compile(rf'"{key}"\s*:\s*"[^"]') for key in _GEMINI_KEYS]

# A JSON object alone on the first line, and more after it.
_STARTS_WITH_RECORD = re.compile(r"\s*\{[^\n]*\}[ \t\r]*\n\s*\S")

_SESSION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
_SESSION_SUBFOLDERS = {"tool-results", "subagents"}
# The folder Antigravity keeps for itself in the one of a conversation. Its ``logs/`` has the transcript.
_ANTIGRAVITY_FOLDER = ".system_generated"


class TranscriptsFolderError(ValueError):
    """The project miner was pointed at the folder where session transcripts are kept."""


def _record_platform(line: str) -> Optional[str]:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict):
        return None

    def named(key):
        return isinstance(record.get(key), str) and record[key] != ""

    kind = record.get("type")
    if kind == _GEMINI_TYPE or all(map(named, _GEMINI_KEYS)):
        return GEMINI
    if not isinstance(kind, str):
        return None
    if "step_index" in record and all(map(named, _STEP_KEYS)):
        return ANTIGRAVITY if record["source"] in _STEP_SOURCES else None
    if any(map(named, _ID_KEYS)):
        return CLAUDE_CODE
    if kind in _CODEX_TYPES and isinstance(record.get("payload"), dict):
        return CODEX
    # The first record of a Pi session. Its version is missing from the oldest ones.
    if kind == "session" and named("id") and named("cwd"):
        return PI
    return None


def _is_gemini_document(text: str) -> bool:
    fields = _FIRST_FIELDS.match(text)
    return fields is not None and all(key.search(fields.group()) for key in _GEMINI_FIELDS)


def transcript_platform(text: str, *, jsonl: bool = False) -> Optional[str]:
    """Whose session transcript ``text`` is, or None: JSON lines, one of them a
    record that only this agent writes, or a session of Gemini CLI in one document.

    ``jsonl`` says the file's name promises JSON lines. Any other text has to
    begin with a JSON object on a line of its own, so a JSON document or a page
    that quotes a record is not taken for one.
    """
    if _is_gemini_document(text):
        return GEMINI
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


def _is_gemini_project(path: Path) -> bool:
    """The folder Gemini CLI keeps for a project: ``~/.gemini/tmp/<name>``, or a copy
    of it with a session in ``chats/``."""
    if path.parent.name == "tmp" and path.parent.parent.name == ".gemini":
        return True
    try:
        return any(
            p.suffix in (".json", ".jsonl") and file_platform(p) == GEMINI
            for p in (path / "chats").iterdir()
        )
    except OSError:
        return False


def is_antigravity_logs(path) -> bool:
    """Whether ``path`` is the folder where Antigravity logs a conversation
    (``brain/<id>/.system_generated/logs``). ``transcript.jsonl`` there has long
    texts cut and names them in ``truncated_fields``; ``transcript_full.jsonl`` is
    the same log uncut."""
    path = Path(path)
    return path.name == "logs" and path.parent.name == _ANTIGRAVITY_FOLDER


def is_beside_antigravity_logs(path) -> bool:
    """Whether ``path`` is one of the other folders kept with those logs: the outputs of
    the tools, notices, logs of tasks, and in ``logs/chunks`` a second copy of the logs."""
    path = Path(path)
    if path.parent.name == _ANTIGRAVITY_FOLDER:
        return not is_antigravity_logs(path)
    return path.name == "chunks" and is_antigravity_logs(path.parent)


def is_session_folder(path) -> bool:
    """Whether ``path`` is a folder an agent keeps beside its transcripts. Claude Code
    has one per session: tool outputs too long for it, transcripts of subagents, the
    state of workflows. Gemini CLI has ``tool-outputs/`` for all sessions of a project,
    Antigravity a few in ``.system_generated/``. None of it is a document of the user's.
    """
    path = Path(path)
    if is_beside_antigravity_logs(path):
        return True
    if path.name == "tool-outputs":
        return _is_gemini_project(path.parent)
    if _SESSION_ID.fullmatch(path.name):
        return path.with_name(f"{path.name}.jsonl").is_file() or in_claude_projects(path)
    return path.name.lower() in _SESSION_SUBFOLDERS and in_claude_projects(path)


def refuse_transcripts_folder(path) -> None:
    """Raise :class:`TranscriptsFolderError` for the folder of Claude Code's sessions
    and for a session folder: there is nothing else to mine in them."""
    path = Path(path).expanduser().resolve()
    if is_claude_projects_folder(path) or any(map(is_session_folder, (path, *path.parents))):
        raise TranscriptsFolderError(
            f"{path} holds files of AI sessions, which a mine of project files does not "
            "read: use --mode convos"
        )


def belongs_to_convos(path, files, transcripts) -> bool:
    """Whether a mine of ``path`` is one for ``--mode convos``: it is Claude Code's
    folder, or transcripts are all it has. ``files`` and ``transcripts`` are what
    ``miner.scan_project`` took and left out."""
    return in_claude_projects(path) or bool(transcripts and not files)
