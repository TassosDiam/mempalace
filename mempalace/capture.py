"""
capture.py — Which files are AI session transcripts, and what of one is stored.

A session transcript is not a document: each line is a record, and next to the
conversation it holds every tool output whole, the files the agent read and the
harness's own bookkeeping. Only the conversation reader (``normalize.py``) knows
which parts are the conversation, so a file recognized here is never read as
plain text by the project miner or by ``init``.

A transcript of Claude Code, Codex, Gemini CLI, Antigravity, Cursor or Pi is recognized
by the shape of its records, not by its name or folder, so a copy saved in a project is
recognized too. Aider writes markdown, in the folder of the project itself, and that file is
known by its name.

What is stored of a conversation is the setting ``convo.capture`` (:class:`Capture`):
"messages", what the user wrote and the assistant answered, or "all", with the output
of tools too. :class:`TypedRecords` tells what a user typed from what a harness wrote
in a record of the user's, and finds the prompts that waited for the assistant to finish.
A mine, ``mempalace sweep`` and the Stop hook all ask it.

A shell command is redacted here, where it is still known for one: in it a long random value
needs no word beside it (:func:`~mempalace.redact_gates.redact_command`).

Public:
    Capture(mode, keep_tool_output)
        .line -> str
    TypedRecords(capture, left_out).take(record) -> dict | None
    left_out_line(left_out) -> str
    command_line(command) -> str
    is_typed_command(text) -> bool
    redact_typed_command(text) -> str
    is_subagent_file(path) -> bool
    transcript_platform(text) -> str | None
    file_platform(path) -> str | None
    is_transcript_text(text) -> bool
    is_transcript_file(path) -> bool
    is_aider_history(path) -> bool
    is_claude_projects_folder(path) -> bool
    in_claude_projects(path) -> bool
    claude_project_name(path) -> str | None
    is_session_folder(path) -> bool
    is_gemini_tool_outputs(path) -> bool
    is_antigravity_logs(path) -> bool
    is_beside_antigravity_logs(path) -> bool
    is_cursor_projects_folder(path) -> bool
    is_cursor_project(path) -> bool
    is_beside_cursor_transcripts(path) -> bool
    in_cursor_transcripts(path) -> bool
    cursor_project_name(path) -> str | None
    claude_code_sessions() -> str
    session_folders() -> list[Path]
"""

from __future__ import annotations

import json
import os
import re
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from ._env import env_str
from .fsio import decode_source, open_source_file

CLAUDE_CODE, CODEX = "Claude Code (Anthropic)", "Codex (OpenAI)"
GEMINI, PI = "Gemini CLI (Google)", "Pi"
ANTIGRAVITY, CURSOR = "Antigravity (Google)", "Cursor"
AIDER = "Aider"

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
# Who says a message of Cursor.
CURSOR_ROLES = ("user", "assistant")
_TYPES = "|".join((*_CODEX_TYPES, _GEMINI_TYPE, "session"))
# What a line of any of them has to hold; the line is parsed only then.
_MARK = re.compile(
    rf'"(?:{"|".join(_ID_KEYS)})"\s*:\s*"[^"]|"type"\s*:\s*"(?:{_TYPES})"|"step_index"\s*:\s*\d'
    rf'|"role"\s*:\s*"(?:{"|".join(CURSOR_ROLES)})"'
)

# The fields at the start of a JSON object, up to its first list or inner object. Older versions of
# Gemini CLI wrote a session as one document, with both keys there.
_FIRST_FIELDS = re.compile(r"\s*\{[^\[{]*")
_GEMINI_FIELDS = [re.compile(rf'"{key}"\s*:\s*"[^"]') for key in _GEMINI_KEYS]

# A JSON object alone on the first line, and more after it.
_STARTS_WITH_RECORD = re.compile(r"\s*\{[^\n]*\}[ \t\r]*\n\s*\S")

SESSION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
SESSION_SUBFOLDERS = {"tool-results", "subagents"}
# The folder Antigravity keeps for itself in the one of a conversation. Its ``logs/`` has the transcript.
_ANTIGRAVITY_FOLDER = ".system_generated"
# Where Cursor keeps a folder for each project: its editor, and its Agents Window.
_CURSOR_PROJECTS = ("~/.cursor/projects", "~/.grok/agent-host-daemon/projects")
# The folder of the transcripts in the one Cursor keeps for a project, and some of those beside it.
# They hold what the tools gave back and what the servers of tools say of themselves.
_CURSOR_TRANSCRIPTS = "agent-transcripts"
_CURSOR_FOLDERS = ("agent-tools", "terminals", "mcps")

MESSAGES, ALL = "messages", "all"
# Tools whose result is what the user answered.
_ANSWERS = ("AskUserQuestion", "ExitPlanMode")
# How a result begins when the user turned the call down; what they wrote then follows.
_REFUSED = "The user doesn't want to proceed with this tool use"
# The tool that starts a subagent, by its name today and its older one.
SUBAGENT_TOOLS = frozenset({"Agent", "Task"})

# A text of a user record that begins with one of these is all the harness's: the output of a
# command typed with "!" or "/", or news of a background task.
_NOT_TYPED = re.compile(
    r"\s*<(bash-stdout|bash-stderr|local-command-stdout|local-command-stderr|task-notification)[\s>]"
)
_NOTIFICATION = "task-notification"
_PASTED = "pasted_content"
# Blocks the harness or an IDE puts before or after what was typed, and the one for pasted text.
_BLOCKS = f"system-reminder|ide_selection|ide_opened_file|{_PASTED}"
_OPENING = re.compile(rf"<({_BLOCKS})((?:\s[^<>\n]*)?)>")
_CLOSING = re.compile(rf"</({_BLOCKS})((?:\s[^<>\n]*)?)>")
_REST_OF_LINE = re.compile(r"(?:[ \t]*\n)?")
_KIND_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")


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
    if "type" not in record and record.get("role") in CURSOR_ROLES:
        message = record.get("message")
        return CURSOR if isinstance(message, dict) and "content" in message else None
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


def is_aider_history(path) -> bool:
    """Whether ``path`` is the file in which Aider keeps the chats about a project."""
    return Path(path).name == ".aider.chat.history.md"


def file_platform(path) -> Optional[str]:
    """``transcript_platform`` for the first ``HEAD_BYTES`` of a file.

    A file that cannot be read, or is no regular file, is not a transcript here;
    whoever reads it next reports it.
    """
    if is_aider_history(path):
        return AIDER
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


def claude_project_name(path) -> Optional[str]:
    """The name of the folder in Claude Code's that ``path`` is or lies in (``-w-app``)."""
    path = Path(path).expanduser()
    for p in (path, *path.parents):
        if _is_named_projects(p.parent) or _is_project_slug(p):
            return p.name
    return None


def is_subagent_file(path) -> bool:
    """Whether ``path`` is a transcript Claude Code or Cursor keeps for a subagent of a session."""
    return any(
        p.name.lower() == "subagents"
        and (in_cursor_transcripts(p) or in_claude_projects(p) or is_session_folder(p.parent))
        for p in Path(path).parents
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


def is_gemini_tool_outputs(path) -> bool:
    """Whether ``path`` is the folder where Gemini CLI keeps the long outputs of all sessions of a
    project."""
    path = Path(path)
    return path.name == "tool-outputs" and _is_gemini_project(path.parent)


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


def is_cursor_projects_folder(path) -> bool:
    """Whether ``path`` is one of the folders where Cursor keeps one for each project."""
    path = Path(path).as_posix()
    return any(f"/{path}".endswith(folder.removeprefix("~")) for folder in _CURSOR_PROJECTS)


def is_cursor_project(path) -> bool:
    """Whether ``path`` is the folder Cursor keeps for a project (``~/.cursor/projects/<name>``)."""
    return is_cursor_projects_folder(Path(path).parent)


def in_cursor_transcripts(path) -> bool:
    """Whether ``path`` lies in the folder where Cursor writes the transcripts of a project."""
    return any(p.name == _CURSOR_TRANSCRIPTS for p in Path(path).parents)


def is_beside_cursor_transcripts(path) -> bool:
    """Whether ``path`` is one of the other folders of that project. In a copy of it, which a
    folder of the user's can look like, only those known to hold the outputs of tools."""
    path = Path(path)
    if is_cursor_project(path.parent):
        return path.name != _CURSOR_TRANSCRIPTS
    return path.name in _CURSOR_FOLDERS and path.with_name(_CURSOR_TRANSCRIPTS).is_dir()


def cursor_project_name(path) -> Optional[str]:
    """The name of the folder Cursor keeps for a project that ``path`` is or lies in (``w-app``)."""
    path = Path(path).expanduser()
    for p in (path, *path.parents):
        if is_cursor_project(p):
            return p.name
        if p.name == _CURSOR_TRANSCRIPTS:
            return p.parent.name
    return None


def _holds_session_subfolder(path: Path) -> bool:
    try:
        return any(p.name.lower() in SESSION_SUBFOLDERS and p.is_dir() for p in path.iterdir())
    except OSError:
        return False


def is_session_folder(path) -> bool:
    """Whether ``path`` is a folder an agent keeps beside its transcripts. Claude Code
    has one per session: tool outputs too long for it, transcripts of subagents, the
    state of workflows. Gemini CLI has ``tool-outputs/`` for all sessions of a project,
    Antigravity a few in ``.system_generated/``, and Cursor one for each project, with the
    transcripts in it. None of it is a document of the user's.

    The folder of a session is known also in a backup: beside the transcript of the same name,
    whatever that name is, or by its own name and what it holds when the transcript is gone.
    """
    path = Path(path)
    if is_beside_antigravity_logs(path):
        return True
    if is_cursor_project(path) or is_beside_cursor_transcripts(path):
        return True
    if is_gemini_tool_outputs(path):
        return True
    transcript = Path(f"{path}.jsonl")
    if SESSION_ID.fullmatch(path.name) and (
        transcript.is_file() or _holds_session_subfolder(path) or in_claude_projects(path)
    ):
        return True
    if path.name.lower() in SESSION_SUBFOLDERS and in_claude_projects(path):
        return True
    return file_platform(transcript) == CLAUDE_CODE


def claude_code_sessions() -> str:
    """Where Claude Code keeps its sessions: under CLAUDE_CONFIG_DIR, or ~/.claude."""
    root = env_str("CLAUDE_CONFIG_DIR") or os.path.join("~", ".claude")
    return os.path.join(os.path.expanduser(root), "projects")


def session_folders() -> List[Path]:
    """The folders on this machine where the agents a mine can read keep their sessions."""
    codex = env_str("CODEX_HOME") or "~/.codex"
    folders = (
        claude_code_sessions(),
        os.path.join(codex, "sessions"),
        os.path.join(codex, "archived_sessions"),
        "~/.gemini/tmp",
        "~/.gemini/antigravity-cli/brain",
        "~/.gemini/antigravity/brain",
        *_CURSOR_PROJECTS,
        "~/.pi/agent/sessions",
        "~/.config/pi/agent/sessions",
        "~/.continue/sessions",
    )
    return [folder for f in folders if (folder := Path(f).expanduser()).is_dir()]


def refuse_transcripts_folder(path) -> None:
    """Raise :class:`TranscriptsFolderError` for the folder of Claude Code's or Cursor's
    sessions and for a session folder: there is nothing else to mine in them."""
    path = Path(path).expanduser().resolve()
    folders = is_cursor_projects_folder(path) or is_claude_projects_folder(path)
    if folders or any(map(is_session_folder, (path, *path.parents))):
        raise TranscriptsFolderError(
            f"{path} holds files of AI sessions, which a mine of project files does not "
            "read: use --mode convos"
        )


def belongs_to_convos(path, files, transcripts) -> bool:
    """Whether a mine of ``path`` is one for ``--mode convos``: it is Claude Code's
    folder, or transcripts are all it has. ``files`` and ``transcripts`` are what
    ``miner.scan_project`` took and left out."""
    return in_claude_projects(path) or bool(transcripts and not files)


@dataclass(frozen=True)
class Capture:
    """What of a conversation is stored: ``convo.capture`` and ``convo.keep_tool_output``."""

    mode: str = MESSAGES
    keep_tool_output: frozenset = frozenset()

    @property
    def messages_only(self) -> bool:
        return self.mode != ALL

    @property
    def described(self) -> str:
        """The setting for the user. It does not say that no output is stored: a command, an answer
        and what an agent stores itself can hold some."""
        if not self.messages_only:
            return ALL
        kept = (
            f", except {', '.join(sorted(self.keep_tool_output))}" if self.keep_tool_output else ""
        )
        return f"messages only (tool output left out of transcripts{kept})"

    @property
    def line(self) -> str:
        return f"Capture: {self.described}"

    def keeps_output(self, tool: str) -> bool:
        """Whether the output of ``tool`` is stored, shortened as in "all"."""
        if not self.messages_only or tool in self.keep_tool_output:
            return True
        return tool in SUBAGENT_TOOLS and self.keeps_subagents

    @property
    def keeps_subagents(self) -> bool:
        """What a subagent said is the output of the tool that started it."""
        return not self.messages_only or not SUBAGENT_TOOLS.isdisjoint(self.keep_tool_output)


def is_users_answer(tool: str, text: str, is_error: bool) -> bool:
    """Whether the result of a tool holds the user's own words: the answer to a question or to a
    plan, or a refusal. Only a result marked as an error is one; the output of a command can
    quote the same words."""
    return tool in _ANSWERS or (is_error and text.startswith(_REFUSED))


def _cut_blocks(text: str) -> Tuple[str, List[str]]:
    """``text`` without the blocks a harness put in it, and the name of each one cut.

    A block begins at the start of the text or of a line, and ends at its closing tag, also past
    blank lines. A tag that is never closed cuts nothing. Text the user pasted is left as it is.
    """
    closing: dict = {}
    for tag in _CLOSING.finditer(text):
        closing.setdefault(tag.groups(), []).append(tag.span())
    kept, names = [], []
    done = pos = 0
    line_start = len(text) - len(text.lstrip())
    while closing and (tag := _OPENING.search(text, pos)):
        name, attributes = tag.groups()
        pos = tag.end()
        # The closing tag of pasted text repeats the attributes, so a quoted one is not taken for it.
        spans = closing.get((name, attributes if name == _PASTED else ""), [])
        nearest = bisect_left(spans, (pos, pos))
        if nearest == len(spans):
            continue
        end = spans[nearest][1]
        if name == _PASTED:
            pos = end
        elif tag.start() == line_start or text[tag.start() - 1] == "\n":
            kept.append(text[done : tag.start()])
            names.append(name)
            done = pos = line_start = _REST_OF_LINE.match(text, end).end()
    return "".join((*kept, text[done:])), names


class TypedRecords:
    """Tells the messages in the records of a Claude Code session from what the harness wrote.

    ``take`` gives a record with the user's text only, or None when nothing of it is a message.
    Records go in in the order of the file: a prompt typed while the assistant was working can be
    there twice, as an attachment and as a message, and counts once. What was left out is counted
    in ``left_out`` by reason. ``subagent`` says that the whole file is one of a subagent.

    With "all" nothing is left out but that second copy: every other record comes back as it was,
    and such a prompt as a message.
    """

    def __init__(self, capture: Capture, left_out: Counter, *, subagent: bool = False):
        self._capture, self._subagent = capture, subagent
        self._left_out = left_out if capture.messages_only else Counter()
        self._queued: List[str] = []  # since the last message, and not yet seen as one
        self._last = ""  # the last message, until a queued prompt repeats it

    def take(self, record: dict) -> Optional[dict]:
        whole = not self._capture.messages_only
        kind, queued = record.get("type"), False
        if kind == "attachment" and (prompt := _queued_prompt(record)) is not None:
            record, kind, queued = prompt, "user", True
        message = record.get("message")
        if kind not in ("user", "human", "assistant") or not isinstance(message, dict):
            return record if whole else None
        if (self._subagent or record.get("isSidechain")) and not self._capture.keeps_subagents:
            self._left_out["subagent"] += 1
            return None
        if kind == "assistant":
            self._last = ""  # the copy of a message comes right after it
            return record
        content = message.get("content")
        every = content if isinstance(content, list) else [content]
        blocks = self._typed(every, _harness_reason(record))
        twice = self._said_twice("\n".join(filter(None, map(_text_of, blocks))).strip(), queued)
        if whole and not twice:
            return record
        if twice:
            blocks = [b for b in (every if whole else blocks) if _text_of(b) is None]
        if not blocks:
            return None
        content = blocks if isinstance(content, list) else blocks[0]
        return {**record, "message": {**message, "content": content}}

    def _typed(self, blocks: list, reason: Optional[str]) -> list:
        """``blocks`` with only what was typed in their text. The results of tools stay: whether
        one is stored depends on the tool, not on who wrote the record."""
        if reason is not None:
            results = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_result"]
            if len(results) < len(blocks):
                self._left_out[reason] += 1
            return results
        typed = []
        for block in blocks:
            text = _text_of(block)
            if text is not None:
                text = self._typed_text(text)
                if not text.strip():
                    continue
                block = {**block, "text": text} if isinstance(block, dict) else text
            typed.append(block)
        return typed

    def _typed_text(self, text: str) -> str:
        harness = _NOT_TYPED.match(text)
        if harness is None:
            text, names = _cut_blocks(text)
            self._left_out.update(f"<{name}>" for name in names)
            harness = _NOT_TYPED.match(text)
        if harness is None:
            return text
        notification = harness.group(1) == _NOTIFICATION
        self._left_out[_NOTIFICATION if notification else "shell output"] += 1
        return ""

    def _said_twice(self, text: str, queued: bool) -> bool:
        """Whether ``text`` is the other copy of a message already taken. Only the same words with
        no other message between are: a short answer can be given twice."""
        if not text:
            return False
        if queued:
            if text == self._last:
                self._last = ""
                return True
            self._queued.append(text)
            return False
        if text in self._queued:
            self._queued.remove(text)
            self._last = ""
            return True
        self._queued, self._last = [], text
        return False


# How much of the command of a tool call is stored.
COMMAND_SHOWN = 200
_COMMAND_OPEN, _COMMAND_CLOSE = "<bash-input>", "</bash-input>"


def _redact_command(command: str, shown: Optional[int] = None) -> str:
    # Lazy: ``config`` imports this module, and the detector takes time to load.
    from .redact_gates import redact_command

    return redact_command(command, shown)


def command_line(command: str, *, redacted: bool = True) -> str:
    """The command of a tool call as it is stored: its first ``COMMAND_SHOWN`` characters without
    their secrets, and "..." when there was more. ``redacted`` off leaves it as it was written,
    for ``mempalace privacy check``, which compares the two."""
    shown = _redact_command(command, COMMAND_SHOWN) if redacted else command[:COMMAND_SHOWN]
    return shown if len(command) <= COMMAND_SHOWN else f"{shown}..."


def is_typed_command(text: str) -> bool:
    """Whether a message of the user's is a command typed with "!"."""
    return text.lstrip().startswith(_COMMAND_OPEN)


def redact_typed_command(text: str) -> str:
    """A message that is a command typed with "!", redacted as one between its tags. Where
    ``<private>`` took a tag, the text is a command from its start, or to its end."""
    start = text.find(_COMMAND_OPEN) + len(_COMMAND_OPEN) if is_typed_command(text) else 0
    end = text.rfind(_COMMAND_CLOSE)
    end = end if end >= start else len(text)
    return text[:start] + _redact_command(text[start:end]) + text[end:]


def left_out_line(left_out: Counter) -> str:
    """How the summary of a run tells what :class:`TypedRecords` left out."""
    reasons = sorted(left_out.items(), key=lambda x: (-x[1], x[0]))
    return f"Left out, not typed by you: {', '.join(f'{r} {n}' for r, n in reasons)}"


def _text_of(block) -> Optional[str]:
    """The text of a block of a message, or None for a block of another kind."""
    if isinstance(block, dict):
        block = block.get("text") if block.get("type", "text") == "text" else None
    return block if isinstance(block, str) else None


def _queued_prompt(record: dict) -> Optional[dict]:
    """A prompt that waited for the assistant to finish, as the record of a message. None for any
    other attachment."""
    attachment = record.get("attachment")
    if not isinstance(attachment, dict) or attachment.get("type") != "queued_command":
        return None
    prompt = attachment.get("prompt")
    if attachment.get("commandMode") != "prompt" or not isinstance(prompt, (str, list)):
        return None
    message = {"role": "user", "content": prompt}
    marks = {key: attachment.get(key) or record.get(key) for key in ("isMeta", "origin")}
    return {**record, **marks, "type": "user", "message": message}


def _harness_reason(record: dict) -> Optional[str]:
    """Why the text of a user record is not the user's, or None when it is."""
    if record.get("isCompactSummary"):
        return "compact summary"
    origin = record.get("origin")
    kind = origin.get("kind") if isinstance(origin, dict) else origin
    if kind and kind != "human":
        # Named, so that a kind this version has not met shows the first time.
        named = isinstance(kind, str) and _KIND_NAME.fullmatch(kind)
        return f"origin {kind if named else 'unknown'}"
    return "isMeta" if record.get("isMeta") else None
