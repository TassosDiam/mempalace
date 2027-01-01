#!/usr/bin/env python3
"""
normalize.py — Convert any chat export format to MemPalace transcript format.

Supported:
    - Plain text with > markers (pass through)
    - Claude.ai JSON export
    - ChatGPT conversations.json (a single conversation, or the top-level
      array of them that a real data export ships)
    - Claude Code JSONL (with tool_use/tool_result block capture)
    - OpenAI Codex CLI JSONL
    - Gemini CLI JSONL (~/.gemini/tmp/<project_hash>/chats/session-*.jsonl)
    - Antigravity JSONL (~/.gemini/antigravity-cli/brain/<id>/.system_generated/logs/)
    - Cursor JSONL (~/.cursor/projects/<name>/agent-transcripts/)
    - Pi agent JSONL
    - Gemini CLI / Google AI Studio JSON sessions (contents / messages / flat list)
    - Continue.dev session JSON (~/.continue/sessions/*.json)
    - Slack JSON export
    - Plain text (pass through for paragraph chunking)

No API key. No internet. Everything local.
"""

import json
import os
import re
import secrets
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
from pathlib import Path
from typing import Callable, Optional, Tuple

from ._source_state import SourceChangedDuringReadError
from .capture import (
    ALL,
    ANTIGRAVITY,
    ANTIGRAVITY_USERS,
    CLAUDE_CODE,
    CODEX,
    COMMAND_SHOWN,
    CURSOR,
    CURSOR_ROLES,
    PI,
    Capture,
    TypedRecords,
    command_line,
    in_cursor_transcripts,
    is_aider_history,
    is_subagent_file,
    is_typed_command,
    is_users_answer,
    redact_typed_command,
    transcript_platform,
)
from .fsio import read_source_text
from .privacy import hide_private_unit
from .timeutil import later_timestamp


class UnparsedCodexTranscriptError(ValueError):
    """A Codex rollout may hold a conversation in a form its reader does not know."""


# Provenance footer appended to Slack transcript output so downstream consumers
# know the speaker roles are positionally assigned, not verified.
_SLACK_PROVENANCE_FOOTER = (
    "\n[source: slack-export | multi-party chat — speaker roles are positional, not verified]"
)

# What is stored of a conversation when nobody says: what the parser reads.
_EVERYTHING = Capture(ALL)

# The ``NormalizeRun`` of an open ``recording_transforms`` block; None (the
# default) records nothing and keeps user turns as written.
_NORMALIZE_RUN = ContextVar("_NORMALIZE_RUN", default=None)


def _record(transform: str) -> None:
    """Note that the parse in progress applied an RFC 002 transformation."""
    run = _NORMALIZE_RUN.get()
    if run is not None:
        run.applied.add(transform)


def _messages_only() -> Optional[Capture]:
    """The ``convo.capture`` of the open ``recording_transforms`` block when it stores messages
    only, else None."""
    run = _NORMALIZE_RUN.get()
    return run.capture if run is not None and run.capture.messages_only else None


def _redacts_as_read() -> bool:
    """Whether a shell command, the input of a tool, and what is cut, is redacted as it is read. Not
    so only in a second reading by ``mempalace privacy check``, which compares the two."""
    run = _NORMALIZE_RUN.get()
    return run is None or run.redact_as_read


def _redact_then_cut(text: str, cut: Callable[[str], str], *, holds_json: bool = False) -> str:
    """``cut`` of what a tool was given or gave back, after its secrets are gone."""
    if not _redacts_as_read():
        return cut(text)
    # Lazy, as in ``privacy``: the detector takes time to load.
    from .redact_gates import redact_then_cut

    return redact_then_cut(text, cut, holds_json=holds_json)


def _first_characters(text: str, shown: int) -> str:
    from .redact import first_characters

    return first_characters(text, shown)


def _hide_private_unit(text, kind):
    """``<private>`` spans of one message, tool call or tool output become the marker, when the
    open ``recording_transforms`` block asks for it. Returns the text and what goes before and
    after it: a mark for tags that found no partner in it, for ``_hide_between``, or "".

    Only the parser knows where a message or a tool block ends: once the conversation is joined, a
    line of content can look like a user turn or a tool call. So an unpaired tag hides to the end
    of its own unit (or from its start), and a pair is hidden before a long tool output or input
    is cut, which would otherwise leave half of it unpaired. ``kind`` is "m" for a message and
    "t" for a tool block, whose caller cuts the text before it adds the marks.
    """
    run = _NORMALIZE_RUN.get()
    if run is None or not run.redact_private or not text:
        return text, "", ""
    text, closers, openers = hide_private_unit(text)
    return text, run.half_pair(kind, "c", closers), run.half_pair(kind, "o", openers)


def _hide_private(text, *, command: bool = False):
    """``_hide_private_unit`` for a whole message, which nothing cuts. ``command`` says it is a
    command typed with "!", which is redacted as one once its spans are hidden and before the
    marks, which are random, stand beside it."""
    text, before, after = _hide_private_unit(text, "m")
    if command and _redacts_as_read():
        text = redact_typed_command(text)
    return f"{before}{text}{after}" if before or after else text


def hide_split_private(messages: list) -> list:
    """[(key, text, ...), ...] of one session, read in the open ``recording_transforms`` block, without
    what lies between the halves of a ``<private>`` pair left in two of them."""
    run = _NORMALIZE_RUN.get()
    marks = run.half_pair_marks if run is not None else None
    return messages if marks is None else _hide_between(messages, marks)


def _hide_between(messages, mark):
    """Drop what lies between the halves of a ``<private>`` pair left in different units.

    Each half has hidden its own unit up to the pair, so only the text between the two ``mark``
    matches is left. Tags of messages pair first, then tags of tool blocks, so a stray tag in a
    tool output does not end the user's pair; then any two that are left. A tag with no partner in
    the whole session has hidden its own unit and hides no more. The marks go in every case.
    """
    halves = [
        [m.group("kind"), m.group("side"), int(m.group("count")), (i, m.start()), (i, m.end())]
        for i, (_role, text, *_sent) in enumerate(messages)
        for m in mark.finditer(text)
    ]
    cuts = []
    for kinds in ("m", "t", "mt"):
        openers = []
        for half in halves:
            if half[0] not in kinds:
                continue
            if half[1] == "o":
                openers.append(half)
                continue
            while half[2] and openers:
                paired = min(half[2], openers[-1][2])
                half[2] -= paired
                openers[-1][2] -= paired
                if paired:
                    cuts.append((openers[-1][3], half[4]))
                if not openers[-1][2]:
                    openers.pop()
    merged = []
    for start, end in sorted(cuts):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    texts, dropped = [text for _role, text, *_sent in messages], set()
    for (i, start), (j, end) in reversed(merged):  # last first, so earlier offsets still hold
        if i == j:
            texts[i] = texts[i][:start] + "\n" + texts[i][end:]
        else:
            texts[i], texts[j] = texts[i][:start], texts[j][end:]
            dropped.update(range(i + 1, j))
    return [
        (role, mark.sub("", texts[i]), *sent)
        for i, (role, _text, *sent) in enumerate(messages)
        if i not in dropped
    ]


# ─── Noise stripping ─────────────────────────────────────────────────────
# Claude Code and other tools inject system tags, hook output, and UI chrome
# into transcripts. These waste drawer space and pollute search results.
#
# Verbatim is sacred — every pattern here is anchored to line boundaries and
# refuses to cross blank lines, so a stray unclosed tag in one message can
# never eat content from neighboring messages. When in doubt, leave text
# alone.

_NOISE_TAGS = (
    "system-reminder",
    "command-message",
    "command-name",
    "task-notification",
    "user-prompt-submit-hook",
    "hook_output",
)


def _tag_pattern(name: str) -> "re.Pattern[str]":
    # Opening tag must begin a line (optionally after a `> ` blockquote marker,
    # since _messages_to_transcript prefixes lines with `> `). Body is lazy but
    # forbidden from crossing a blank line, so a dangling open tag can't span
    # multiple messages. Closing tag eats optional trailing whitespace + newline.
    return re.compile(
        rf"(?m)^(?:> )?<{name}(?:\s[^>]*)?>" rf"(?:(?!\n\s*\n)[\s\S])*?" rf"</{name}>[ \t]*\n?"
    )


_NOISE_TAG_PATTERNS = [_tag_pattern(t) for t in _NOISE_TAGS]

# Strings that identify an entire noise line when found at its start.
# Matched case-sensitively and anchored to line-start so user prose mentioning
# e.g. "current time:" in a sentence is untouched.
_NOISE_LINE_PREFIXES = (
    "CURRENT TIME:",
    "VERIFIED FACTS (do not contradict)",
    "AGENT SPECIALIZATION:",
    "Checking verified facts...",
    "Injecting timestamp...",
    "Starting background pipeline...",
    "Checking emotional weights...",
    "Auto-save reminder...",
    "Checking pipeline...",
    "MemPalace auto-save checkpoint.",
)

_NOISE_LINE_PATTERNS = [
    re.compile(rf"(?m)^(?:> )?{re.escape(p)}.*\n?") for p in _NOISE_LINE_PREFIXES
]

# Claude Code TUI hook-run chrome, e.g. "Ran 2 Stop hook", "Ran 1 PreCompact hook".
# Line-anchored, case-sensitive, explicit hook names — prose like
# "our CI has a stop hook" stays intact.
_HOOK_LINE_RE = re.compile(
    r"(?m)^(?:> )?Ran \d+ (?:Stop|PreCompact|PreToolUse|PostToolUse|UserPromptSubmit|Notification|SessionStart|SessionEnd) hook[s]?.*\n?"
)

# "… +N lines" collapsed-output marker, line-anchored.
_COLLAPSED_LINES_RE = re.compile(r"(?m)^(?:> )?…\s*\+\d+ lines.*\n?")

# Claude Code collapsed-output chrome "[N tokens] (ctrl+o to expand)". Narrow
# shape — a bare "(ctrl+o to expand)" in user prose stays intact.
_CTRL_O_RE = re.compile(r"\s*\[\d+\s+tokens?\]\s*\(ctrl\+o to expand\)")


def strip_noise(text: str) -> str:
    """Remove system tags, hook output, and Claude Code UI chrome from text.

    All patterns are line-anchored. User prose that happens to mention these
    strings inline (e.g., documenting them) is preserved verbatim.
    """
    removed = 0
    for pat in (
        *_NOISE_TAG_PATTERNS,
        *_NOISE_LINE_PATTERNS,
        _HOOK_LINE_RE,
        _COLLAPSED_LINES_RE,
        _CTRL_O_RE,
    ):
        text, n = pat.subn("", text)
        removed += n
    if not removed:
        # Nothing was stripped, so the message keeps its own blank lines.
        return text
    _record("strip_tool_chrome")
    # Collapse the runs of blank lines the removals left behind; one the
    # writer typed is collapsed too, so say so when it happens.
    collapsed = re.sub(r"\n{4,}", "\n\n\n", text)
    if collapsed != text:
        _record("whitespace_collapse_internal")
    return collapsed.strip()


_MAX_TRANSCRIPT_BYTES = 500 * 1024 * 1024  # 500 MB safety limit


def _read_transcript_file(filepath: str, *, source_metadata: Optional[dict] = None) -> str:
    """Read a transcript source file with the same safety checks normalize()
    and normalize_conversations() both need: no symlinks, regular files only,
    size-capped, BOM-tolerant.
    """
    return _read_transcript_file_with_mtime(filepath, source_metadata=source_metadata)[0]


def _read_transcript_file_with_mtime(
    filepath: str, *, source_metadata: Optional[dict] = None
) -> Tuple[str, float]:
    """``_read_transcript_file`` plus the mtime from the ``fstat`` taken
    before the read. A stat after the read can record an mtime for bytes
    the read never saw, and the next mine then skips the appended tail.

    Inside ``recording_transforms`` the codec the bytes decoded with is kept
    on the run as ``encoding``.
    """
    try:
        text, encoding, mtime = read_source_text(
            filepath, max_bytes=_MAX_TRANSCRIPT_BYTES, source_metadata=source_metadata
        )
    except SourceChangedDuringReadError:
        raise
    except OSError as e:
        raise IOError(f"Could not read {filepath}: {e}") from e
    run = _NORMALIZE_RUN.get()
    if run is not None:
        run.encoding = encoding
    return text, mtime


def normalize(filepath: str) -> str:
    """
    Load a file and normalize to transcript format if it's a chat export.
    Plain text files pass through unchanged.
    """
    content = _read_transcript_file(filepath)

    if not content.strip():
        return content
    return "\n\n".join(_split_conversations(content, filepath))


def normalize_conversations(filepath: str, *, source_metadata: Optional[dict] = None) -> list:
    """Like normalize(), but keeps each conversation in a bundle export (a
    Claude.ai privacy export, a ChatGPT ``conversations.json``) as a separate
    string instead of joining them into one. Non-bundle formats normalize to a
    one-element list.

    When supplied, source_metadata receives the source state verified before
    and after reading. Persist it with the content rather than statting again.
    """
    return normalize_conversations_with_mtime(filepath, source_metadata=source_metadata)[0]


def normalize_conversations_with_mtime(
    filepath: str, *, source_metadata: Optional[dict] = None
) -> Tuple[list, float]:
    """``normalize_conversations`` plus the mtime of the bytes it read."""
    content, mtime = _read_transcript_file_with_mtime(filepath, source_metadata=source_metadata)
    return _split_conversations(content, filepath), mtime


def _split_conversations(content: str, filepath: str) -> list:
    if not content.strip():
        return []

    ext = Path(filepath).suffix.lower()

    # Known by its records, before any parser runs: the session that would be
    # filed as JSON, with every tool output in it, is the one that yields no
    # conversation.
    platform = transcript_platform(content, jsonl=ext == ".jsonl")
    if platform in _SESSION_READERS:
        normalized = _attempt(_SESSION_READERS[platform], content)
        return [normalized] if normalized else []
    if platform == CURSOR:
        return _read_cursor_jsonl(content, subagent=is_subagent_file(filepath))
    session = platform == CLAUDE_CODE
    # Which part of a record in an unknown format is the output of a tool, nobody can tell.
    records = _messages_only() is not None and (
        platform or ext in (".json", ".jsonl") or in_cursor_transcripts(filepath)
    )

    # Aider markdown is known by its filename, to avoid false positives. It
    # holds one conversation. Before the > check: Aider logs its own output as
    # > lines.
    if is_aider_history(filepath):
        normalized = _try_aider_md(content)
        if normalized:
            return [normalized]
        if _messages_only():
            return []

    # Already has > markers — pass through unchanged.
    lines = content.split("\n")
    quoted = sum(1 for line in lines if line.strip().startswith(">"))
    if not session and not records and quoted >= 3:
        return [content]

    # strip_noise is applied inside the Claude Code JSONL parser (the only
    # format that injects system tags/hook chrome); other formats pass through
    # verbatim.
    if ext in (".json", ".jsonl") or content.strip()[:1] in ("{", "["):
        subagent = session and _messages_only() is not None and is_subagent_file(filepath)
        split = _try_normalize_json_split(content, session=session, subagent=subagent)
        if split:
            return split

    if session:
        return []
    if records:
        _NORMALIZE_RUN.get().unknown_format = True
        return []
    return [content]


# The first line of every chat in the file.
_AIDER_STARTED = "# aider chat started at "
# What it writes after every reply. The costs can be on a second line.
_AIDER_TOKENS = "> Tokens: "
_AIDER_BREAK = re.compile(r"\S  $")
# Commands that print whole texts, and never ask the model.
_AIDER_NO_ANSWER = ("/git ", "/map")


def _aider_output_ends(lines: list, prompts: list) -> list:
    """For each line, where output of Aider that began there ends, or None when none can have.

    The two spaces end the whole text, but a line in it can end in two of its own. After the text
    comes an empty line, or more output.
    """
    ends, end = [None] * len(lines), None
    for at in range(len(lines) - 1, -1, -1):
        if prompts[at] or lines[at].startswith(_AIDER_STARTED):
            end = None
        elif _AIDER_BREAK.search(lines[at]):
            after = lines[at + 1] if at + 1 < len(lines) else ""
            end = at if not after or after.startswith("> ") else end
        ends[at] = end
    return ends


def _try_aider_md(content: str) -> Optional[str]:
    """Aider chat history markdown (.aider.chat.history.md).

    Aider logs its own output (startup banner, token counts, applied edits, what
    ``/git diff`` printed) as ``> ``, the text and two spaces, once for a text of
    many lines. Its lines get the ``→ `` prefix tool output has in other formats,
    so they do not read as user turns; with ``convo.capture`` at "messages" they
    are left out. A ``> `` line without the two spaces is a quote in the reply
    and stays as written, except where only output can stand: right after a
    prompt, since a reply begins with an empty line, and right after such output.

    Prompt lines end in two spaces as well, so where any does, a ``#### `` line
    without them is a heading in the reply.
    """
    lines = content.split("\n")
    hard_breaks = any(line.startswith("#### ") and line.endswith("  ") for line in lines)
    prompts = [
        (line.startswith("#### ") or line == "####") and (line.endswith("  ") or not hard_breaks)
        for line in lines
    ]
    ends = _aider_output_ends(lines, prompts)
    messages_only = _messages_only() is not None
    left_out = 0
    messages = []
    preamble = []
    prompt_lines = None
    assistant_lines = []
    answered = False  # something came after the last line of the prompt
    only_output = False  # nothing else can stand on this line

    def flush():
        prompt = "\n".join(prompt_lines).strip()
        if prompt:
            messages.append(("user", prompt))
        # A reply to an empty prompt is still kept.
        assistant_text = "\n".join(assistant_lines).strip()
        if assistant_text:
            messages.append(("assistant", assistant_text))

    at = 0
    while at < len(lines):
        line = lines[at]
        if prompts[at]:
            # Aider writes each line of a multi-line prompt as its own
            # "#### " line. Lines with no reply between them are one prompt.
            if prompt_lines is not None and not answered:
                prompt_lines.append(line[5:])
            else:
                if prompt_lines is not None:
                    flush()
                prompt_lines = [line[5:]]
            assistant_lines = []
            answered, only_output = False, True
            at += 1
            continue

        end = ends[at] if line.startswith("> ") else None
        command = prompt_lines[-1] if prompt_lines and only_output else ""
        if end is not None and command.startswith(_AIDER_NO_ANSWER):
            # Two blanks and an empty line can also be in a file that was shown.
            while end + 1 < len(lines) and ends[end + 1] is not None:
                end = ends[end + 1]
        count = line.startswith(_AIDER_TOKENS) and end is not None and end <= at + 1
        sure = only_output or count
        if end is not None and (sure or end == at):
            shown = [f"→ {line[2:]}", *(f"→ {more}" for more in lines[at + 1 : end + 1])]
            only_output = sure
        elif line.startswith(_AIDER_STARTED):
            end, shown, only_output = at, [line], False
        else:
            end, shown, only_output = None, [line], False
        at = at + 1 if end is None else end + 1
        answered = answered or bool(line.strip())
        if messages_only and end is not None:
            left_out += 1
        elif prompt_lines is not None:
            assistant_lines += shown
        else:
            preamble += shown

    if prompt_lines is not None:
        flush()

    if messages_only:
        run = _NORMALIZE_RUN.get()
        if left_out:
            run.left_out["output of Aider"] += left_out
        run.unknown_format = prompt_lines is None and bool("\n".join(preamble).strip())
        # The name of the file says whose it is, so one message is enough.
        if messages and prompt_lines is not None:
            return _messages_to_transcript(messages)
        return None
    if len(messages) >= 2:
        opening = "\n".join(preamble).strip()
        if opening:
            messages.insert(0, ("assistant", opening))
        return _messages_to_transcript(messages)
    return None


def _attempt(parser, source):
    """Run one parser, keeping the transformations it recorded only when it
    parsed ``source``: a parser that gives up leaves the text unchanged."""
    run = _NORMALIZE_RUN.get()
    if run is None:
        return parser(source)
    kept, run.applied = run.applied, set()
    try:
        result = parser(source)
    finally:
        tried, run.applied = run.applied, kept
    if result:
        kept |= tried
    return result


def _try_normalize_json_split(
    content: str, *, session: bool = False, subagent: bool = False
) -> Optional[list]:
    """Try all known JSON chat schemas, returning each conversation found as
    a separate list entry (bundle formats) or a single-element list.

    ``session`` says that ``content`` is a session of Claude Code, so one turn
    is enough: nothing has to tell it from another format any more. ``subagent``
    says that it is one of a subagent.
    """

    claude_code = partial(_try_claude_code_jsonl, fewest=1 if session else 2, subagent=subagent)
    normalized = _attempt(claude_code, content)
    if normalized:
        return [normalized]

    normalized = _attempt(_try_codex_jsonl, content)
    if normalized:
        return [normalized]

    # A recognized rollout must never become raw JSON text just because its
    # conversation schema changed (or its first turn is still incomplete).
    # Keep this outside the parser so additional supported schemas can return
    # normally without changing the fallback boundary.
    for line in content.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict) and entry.get("type") == "session_meta":
            raise UnparsedCodexTranscriptError(
                "Codex rollout contains no complete supported conversation; "
                "refusing raw JSON fallback"
            )

    normalized = _attempt(_try_gemini_jsonl, content)
    if normalized:
        return [normalized]

    normalized = _attempt(_try_pi_jsonl, content)
    if normalized:
        return [normalized]

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return None

    normalized = _attempt(_try_gemini_json, data)
    if normalized:
        return [normalized]

    split = _attempt(_try_claude_ai_json_split, data)
    if split:
        return split

    split = _attempt(_try_chatgpt_export_json_split, data)
    if split:
        return split

    for parser in (_try_chatgpt_json, _try_continue_json, _try_slack_json):
        normalized = _attempt(parser, data)
        if normalized:
            return [normalized]

    return None


class ClaudeCodeReader:
    """Reads the records of a Claude Code session, one at a time and in the order of the file,
    inside a ``recording_transforms`` block.

    ``TypedRecords`` first takes out of a record what the user did not type, with
    ``convo.capture`` at "messages"; ``left_out`` and ``subagent`` are for it.
    """

    def __init__(self, left_out: Counter, *, subagent: bool = False):
        self._typed = TypedRecords(_messages_only() or Capture(ALL), left_out, subagent=subagent)
        self._left_out = left_out
        self._tools = {}  # tool_use_id → tool_name

    def read(self, entry: dict) -> Optional[Tuple[str, str, bool]]:
        """The role and the text of a record, and whether it holds results of tools only.

        None for a record that is no message, or has no text to store.
        """
        entry = self._typed.take(entry)
        if self._left_out:
            _record("conversations.content_block_drop")
        if entry is None:
            return None
        # system, summary and other entries carry session bookkeeping and UI
        # chrome rather than conversation, so skipping them is not recorded.
        kind, message = entry.get("type", ""), entry.get("message", {})
        if kind not in ("human", "user", "assistant") or not isinstance(message, dict):
            return None
        content = message.get("content", "")
        blocks = content if isinstance(content, list) else []
        if kind == "assistant":
            for block in blocks:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    tool_id = block.get("id", "")
                    if tool_id:
                        self._tools[tool_id] = block.get("name", "Unknown")

        is_tool_only = (
            kind != "assistant"
            and isinstance(content, list)
            and all(isinstance(b, dict) and b.get("type") == "tool_result" for b in blocks)
        )
        text = _extract_content(content, tool_use_map=self._tools)
        # Strip Claude Code system-injected noise per message, never across
        # message boundaries — prevents span-eating.
        text = strip_noise(text) if text else ""
        if not is_tool_only:
            # Each tool output was read for tags on its own, before any cut.
            text = _hide_private(text, command=kind != "assistant" and is_typed_command(text))
        if not text:
            return None
        return ("assistant" if kind == "assistant" else "user"), text, is_tool_only


def _try_claude_code_jsonl(
    content: str, *, fewest: int = 2, subagent: bool = False
) -> Optional[str]:
    """Claude Code JSONL sessions of at least ``fewest`` turns."""
    lines = [line.strip() for line in content.strip().split("\n") if line.strip()]
    messages = []
    queued = False  # whether the last message is a prompt that waited
    left_out = Counter()
    reader = ClaudeCodeReader(left_out, subagent=subagent)

    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        message = reader.read(entry) if isinstance(entry, dict) else None
        if message is None:
            continue
        role, text, is_tool_only = message
        sent = entry.get("timestamp")
        if role == "user" and not is_tool_only:
            messages.append(("user", text, sent))
            queued = entry.get("type") == "attachment"
        elif messages and messages[-1][0] == "assistant":
            # Results of tools, and the texts of a multi-turn tool loop, are one reply.
            _role, reply, reply_sent = messages[-1]
            messages[-1] = ("assistant", reply + "\n" + text, later_timestamp(reply_sent, sent))
        elif role == "assistant" or queued or _messages_only():
            # What is left of a result with "messages" was asked for, so no reply open to
            # add it to is no reason to lose it: a queued prompt can stand between.
            messages.append(("assistant", text, sent))
        else:
            _record("tool_result_omitted")

    if left_out and (len(messages) >= fewest or fewest == 1):
        _NORMALIZE_RUN.get().left_out.update(left_out)
    if len(messages) >= fewest:
        return _messages_to_transcript(messages, hidden=True)
    return None


def _try_codex_jsonl(content: str, *, session: bool = False) -> Optional[str]:
    """OpenAI Codex CLI sessions (~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl).

    Prefers event_msg entries (user_message / agent_message), which represent
    the canonical conversation turns. Newer Codex CLI rollouts (0.166+) can
    carry the conversation only as response_item messages; those are used
    when no event_msg turn is present, with synthetic context skipped.

    A sub-agent rollout (``session_meta.source.subagent``) gets no such
    fallback: its role=user messages are written by the parent agent or by
    Codex's reviewer, which is handed whole transcripts of other sessions,
    so none of them are the user's words.

    ``session`` says that ``content`` is known to be a rollout. One turn is
    then enough, and events are read without a ``session_meta`` too; items are
    not, since only that record tells a sub-agent. A rollout of a sub-agent
    gives None: what it found is in the session that started it. One with no
    turn gives None too, or raises ``UnparsedCodexTranscriptError`` when it
    holds a record that may be a turn in a form unknown here.
    """
    lines = [line.strip() for line in content.strip().split("\n") if line.strip()]
    messages = []
    response_messages = []
    has_session_meta = False
    is_subagent = False
    unread = False
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue

        sent = entry.get("timestamp")
        entry_type = entry.get("type", "")
        if entry_type == "session_meta":
            has_session_meta = True
            meta = entry.get("payload")
            source = meta.get("source") if isinstance(meta, dict) else None
            if isinstance(source, dict) and "subagent" in source:
                is_subagent = True
            continue

        unread = unread or _codex_unread(entry)
        payload = entry.get("payload", {})
        if not isinstance(payload, dict):
            continue

        if entry_type == "response_item":
            # Messages repeat the event_msg turns; tool calls, their output
            # and reasoning appear only here and are not filed.
            item_type = payload.get("type", "")
            if item_type.endswith("_output"):
                _record("tool_result_omitted")
            elif item_type != "message":
                _record("conversations.content_block_drop")
            else:
                turn = codex_response_message(payload)
                if turn:
                    response_messages.append((*turn, sent))
            continue

        if entry_type != "event_msg":
            continue

        payload_type = payload.get("type", "")
        msg = payload.get("message")
        if not isinstance(msg, str):
            continue
        text = msg.strip()
        if not text:
            continue

        if payload_type == "user_message":
            messages.append(("user", text, sent))
        elif payload_type == "agent_message":
            messages.append(("assistant", text, sent))

    if session and is_subagent:
        return None
    if not messages and has_session_meta and not is_subagent:
        messages = response_messages
    if len(messages) >= (1 if session else 2) and (has_session_meta or session):
        return _messages_to_transcript(messages)
    if session and (unread or response_messages):
        raise UnparsedCodexTranscriptError(
            "Codex rollout holds no conversation this version can read; refusing raw JSON fallback"
        )
    return None


# What a rollout holds next to the conversation. Only looked at when no turn was found, to tell
# a rollout without one from a rollout in a newer form.
_CODEX_NOTES = ("turn_context", "world_state", "token_usage_record", "compacted")
_CODEX_EVENTS = (
    "agent_reasoning",
    "context_compacted",
    "error",
    "task_complete",
    "task_started",
    "thread_settings_applied",
    "token_count",
    "turn_aborted",
)
_CODEX_ITEMS = (
    "CommandExecution",
    "ContextCompaction",
    "EnteredReviewMode",
    "ExitedReviewMode",
    "FileChange",
    "McpToolCall",
    "Reasoning",
    "WebSearch",
)


def _codex_unread(entry: dict) -> bool:
    """Whether a record of a rollout may hold a turn that ``_try_codex_jsonl`` does not read."""
    kind, payload = entry.get("type"), entry.get("payload")
    if kind in _CODEX_NOTES:
        return False
    if not isinstance(payload, dict):
        return True
    inner = payload.get("type")
    if kind == "event_msg":
        if inner in ("user_message", "agent_message"):
            return not isinstance(payload.get("message"), str)
        if inner == "item_completed":
            item = payload.get("item")
            return not isinstance(item, dict) or item.get("type") not in _CODEX_ITEMS
        return inner not in _CODEX_EVENTS
    if kind == "response_item" and isinstance(inner, str):
        if inner == "message":
            return payload.get("role") in ("user", "assistant") and not _has_text_blocks(payload)
        return inner not in ("reasoning", "additional_tools") and not inner.endswith(
            ("_call", "_output")
        )
    return True


def _has_text_blocks(payload: dict) -> bool:
    """Whether the content of a message is a list with text in it, or an empty one."""
    blocks = payload.get("content")
    return isinstance(blocks, list) and (
        not blocks or any(isinstance(b, dict) and isinstance(b.get("text"), str) for b in blocks)
    )


# Codex injects these as role=user messages; they are context, not turns.
# Used only for rollouts that carry no per-block content kinds.
_CODEX_SYNTHETIC_USER_PREFIXES = (
    "<environment_context>",
    "<user_instructions>",
    "<user_shell_command>",
    "<turn_aborted>",
    "# AGENTS.md instructions for ",
)


# The text blocks Codex wraps around a pasted image: ``<image name=[Image #1]>``
# and ``</image>``. They carry no words of the user's.
_CODEX_IMAGE_TAG = re.compile(r"</?image\b[^>]*>")


def _codex_user_kinds(payload: dict, blocks: list) -> Optional[list]:
    """Per-block content kinds of a role=user message, or None when absent.

    Codex records one kind per content block (``user.text``, ``user.image``,
    ``environments.environment_context``, ``agents_md.instructions``, ...) in
    ``internal_chat_message_metadata_passthrough``. A list that does not line
    up with the blocks cannot be trusted and counts as absent.
    """
    meta = payload.get("internal_chat_message_metadata_passthrough")
    kinds = meta.get("content_item_kinds") if isinstance(meta, dict) else None
    if not isinstance(kinds, list) or len(kinds) != len(blocks):
        return None
    return kinds


def codex_response_message(payload: dict) -> Optional[tuple]:
    """Return (role, text) for a Codex response_item message payload.

    Only user and assistant messages count; developer/system messages and
    synthetic context that Codex sends as role=user are skipped.

    A role=user message keeps only the blocks Codex marks ``user.text``, so
    injected context (environment, AGENTS.md, app pages, heartbeats) never
    reads as something the user said. Rollouts without that metadata fall
    back to skipping messages that open with a known context tag.
    """
    if payload.get("type") != "message":
        return None
    role = payload.get("role")
    if role not in ("user", "assistant"):
        return None
    blocks = payload.get("content")
    if not isinstance(blocks, list):
        return None
    want = "input_text" if role == "user" else "output_text"
    kinds = _codex_user_kinds(payload, blocks) if role == "user" else None
    parts = []
    for i, b in enumerate(blocks):
        if not (isinstance(b, dict) and b.get("type") == want and isinstance(b.get("text"), str)):
            continue
        if kinds is not None:
            if kinds[i] != "user.text" or _CODEX_IMAGE_TAG.fullmatch(b["text"].strip()):
                continue
        parts.append(b["text"])
    text = "\n".join(parts).strip()
    if not text:
        return None
    if kinds is None and role == "user" and text.startswith(_CODEX_SYNTHETIC_USER_PREFIXES):
        return None
    return role, text


def _try_gemini_jsonl(content: str) -> Optional[str]:
    """Gemini CLI sessions (~/.gemini/tmp/<project_hash>/chats/session-*.jsonl).

    Schema (per google-gemini/gemini-cli#15292): a session_metadata record
    on the first line, then a stream of ``{"type": "user", "content":
    [{"text": "..."}]}`` and ``{"type": "gemini", "content": [...]}``
    records, with optional ``message_update`` records carrying token
    counts only.

    Detection requires a ``session_metadata`` record so this parser does
    not false-positive against Claude Code or Codex JSONL passed through
    the dispatch chain. Any ``user``/``gemini`` lines that appear before
    ``session_metadata`` are discarded — they are treated as preamble
    noise, not conversational turns. ``message_update`` entries are
    skipped — they have no message text. Multiple text blocks within a
    single message's content array are concatenated in order with nothing
    between them, as Gemini's own clients read a message.
    """
    lines = [line.strip() for line in content.strip().split("\n") if line.strip()]
    messages = []
    has_session_metadata = False
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue

        entry_type = entry.get("type", "")
        if entry_type == "session_metadata":
            has_session_metadata = True
            continue

        # Discard everything (including user/gemini turns) until the
        # session_metadata sentinel has been seen.
        if not has_session_metadata:
            continue

        if entry_type not in ("user", "gemini"):
            # Skips message_update, system events, anything else.
            continue

        content_blocks = entry.get("content", [])
        if not isinstance(content_blocks, list):
            continue

        parts = []
        for block in content_blocks:
            if not isinstance(block, dict):
                continue
            text = block.get("text", "")
            if isinstance(text, str) and text:
                parts.append(text)
            elif any(key != "text" for key in block):
                # functionCall, functionResponse, inlineData and the like.
                _record("conversations.content_block_drop")
        joined = "".join(parts)
        if not joined.strip():
            continue

        role = "user" if entry_type == "user" else "assistant"  # "gemini"
        messages.append((role, joined, entry.get("timestamp")))

    if len(messages) >= 2 and has_session_metadata:
        return _messages_to_transcript(messages)
    return None


def _antigravity_request(content: str) -> str:
    """What the user typed, out of the text of a USER_INPUT step.

    Antigravity puts it in ``<USER_REQUEST>`` and its own notes (the time, open
    files, changed settings) in other tags after that. What was typed may hold the
    same tags, so it goes from the first opening tag to the last closing one.
    """
    before, _tag, rest = content.partition("<USER_REQUEST>")
    typed, closed, _notes = rest.rpartition("</USER_REQUEST>")
    if before.strip() or not closed:
        return content.strip()
    return typed.strip()


def _try_antigravity_jsonl(content: str) -> Optional[str]:
    """Antigravity sessions (``brain/<id>/.system_generated/logs/transcript_full.jsonl``).

    Each line is one step. A turn is a USER_INPUT step of the user or the text of
    a PLANNER_RESPONSE. Any other step of the MODEL is the output of a tool,
    whatever its type is called; those of the SYSTEM are notices and summaries.
    Tool calls and thinking are fields of a PLANNER_RESPONSE and are not filed.

    After a rewind the log goes on with the step numbers it goes back to. What was
    said before it was still said, so it is kept, as in a Claude Code session.
    """
    messages = []
    for line in content.split("\n"):
        try:
            step = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(step, dict):
            continue

        kind, source, text = step.get("type"), step.get("source"), step.get("content")
        text = text if isinstance(text, str) else ""
        if kind == "USER_INPUT":
            text = _antigravity_request(text)
            if text and source in ANTIGRAVITY_USERS:
                messages.append(("user", text, step.get("created_at")))
        elif kind == "PLANNER_RESPONSE":
            if step.get("tool_calls") or step.get("thinking"):
                _record("conversations.content_block_drop")
            if text.strip():
                messages.append(("assistant", text.strip(), step.get("created_at")))
        elif source == "MODEL":
            _record("tool_result_omitted")

    return _messages_to_transcript(messages) if messages else None


def _try_pi_jsonl(content: str, *, session: bool = False) -> Optional[str]:
    """Pi agent sessions (~/.config/pi/agent/sessions/{cwd}/{timestamp}_{uuid}.jsonl).

    Pi stores sessions as JSONL with a tree-structured message history.
    User messages have role "user" with content as string or [{type, text}] blocks.
    Assistant messages have role "assistant" with content as [{type, text}] blocks
    (may also include "thinking" blocks which are skipped by _extract_content).
    Tool results (role "toolResult") are skipped — operational, not conversation.

    Format documented at github.com/badlogic/pi-mono session.md.

    ``session`` says that ``content`` is known to be one, so one turn is enough
    and its first record may lack the version, as in the oldest ones.
    """
    lines = [line.strip() for line in content.strip().split("\n") if line.strip()]
    messages = []
    has_session_header = False
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue

        entry_type = entry.get("type", "")
        if entry_type == "session" and "version" in entry:
            has_session_header = True
            continue

        if entry_type != "message":
            continue

        message = entry.get("message", {})
        if not isinstance(message, dict):
            continue

        role = message.get("role", "")
        if role == "toolResult":
            if message.get("content"):
                _record("tool_result_omitted")
            continue
        text = _extract_content(message.get("content", ""))

        if role in ("user", "assistant") and text:
            messages.append((role, text, entry.get("timestamp")))

    if len(messages) >= (1 if session else 2) and (has_session_header or session):
        return _messages_to_transcript(messages)
    return None


# The time Cursor puts before what was typed.
_CURSOR_TIME = re.compile(r"\A\s*<timestamp>[^<>\n]*</timestamp>\s*")
# What stands in an answer where its thinking was.
_CURSOR_THINKING = "[REDACTED]"
# How the message our own stop hook sends to the agent begins (hooks/cursor).
_CURSOR_CHECKPOINT = "MemPalace save checkpoint. Call mempalace_checkpoint ONCE with: "
# The tools of Cursor that Claude Code has too: its name for each, and for the fields it shows.
_FILE = {"path": "file_path"}
_CURSOR_TOOLS = {
    "Shell": ("Bash", {}),
    "Read": ("Read", _FILE),
    "Write": ("Write", _FILE),
    "StrReplace": ("Edit", _FILE),
    "Delete": ("Delete", _FILE),
    "Grep": ("Grep", {}),
    "Glob": ("Glob", {"glob_pattern": "pattern"}),
}


def _is_cursor_record(record) -> bool:
    """Whether ``record`` has a form a line of Cursor is known to have: a message made of blocks,
    or the note that a turn ended."""
    if not isinstance(record, dict):
        return False
    if "type" in record:
        return record["type"] == "turn_ended" and "role" not in record
    message = record.get("message")
    blocks = message.get("content") if isinstance(message, dict) else None
    return (
        record.get("role") in CURSOR_ROLES
        and isinstance(blocks, list)
        and all(isinstance(b, dict) and isinstance(b.get("type"), str) for b in blocks)
        and all(isinstance(b.get("text"), str) for b in blocks if b["type"] == "text")
    )


def _cursor_records(content: str) -> Optional[list]:
    """The records of a transcript of Cursor, or None when one line is of another form. Its last
    line may be half there: Cursor can still be writing it."""
    records = []
    *whole, last = content.split("\n")
    for line in filter(str.strip, (*whole, last)):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            if line is last and line.lstrip().startswith("{"):
                break
            return None
        if not _is_cursor_record(record):
            return None
        records.append(record)
    return records


def _cursor_request(text: str) -> Tuple[Optional[str], str]:
    """What the user typed, out of a text of theirs, and what else is in it but the time.

    Cursor puts it in ``<user_query>``, and open files, rules and notes of its own around that.
    What was typed may hold the same tags, so it goes from the first opening tag to the last
    closing one. None when there are no tags.
    """
    text = _CURSOR_TIME.sub("", text)
    before, _tag, rest = text.partition("<user_query>")
    typed, closed, after = rest.rpartition("</user_query>")
    return (typed.strip(), before + after) if closed else (None, text)


def _cursor_block(block: dict) -> dict:
    """A block of an answer, a call in the names of Claude Code and a text without the mark for
    hidden thinking."""
    if block["type"] == "text":
        text = block["text"].rstrip()
        shown = text.removesuffix(_CURSOR_THINKING)
        if shown == text or shown.rpartition("\n")[2].strip():
            return block
        _record("conversations.content_block_drop")
        return {**block, "text": shown.rstrip()}
    if block["type"] != "tool_use":
        return block
    name, given = block.get("name"), block.get("input")
    name, given = name if isinstance(name, str) else "Unknown", given or {}
    given = given if isinstance(given, dict) else {}
    if name in _CURSOR_TOOLS:
        name, fields = _CURSOR_TOOLS[name]
        given = {fields.get(k, k): v for k, v in given.items() if isinstance(v, (str, int))}
    return {**block, "name": name, "input": given}


def cursor_conversation(records: list, *, subagent: bool = False) -> Optional[str]:
    """The conversation in the records of a session of Cursor, or None when nothing was said.

    From the first message with a ``<user_query>`` on, one without it is of the editor. An older
    transcript has no such tags, and there the message is all the user's. ``subagent`` says that
    the session is one of a subagent.
    """
    run, capture = _NORMALIZE_RUN.get(), _messages_only()
    left_out = run.left_out if run is not None else Counter()
    records = [record for record in records if "role" in record]
    if subagent and capture is not None and not capture.keeps_subagents:
        left_out["subagent"] += len(records)
        return None
    messages, tools, tagged = [], {}, False
    for record in records:
        role, blocks = record["role"], record["message"]["content"]
        if role == "user":
            asked = [_cursor_request(b["text"]) for b in blocks if b["type"] == "text"]
            typed = [text for text, _rest in asked if text is not None]
            tagged = tagged or bool(typed)
            if tagged and any(rest.strip() for _text, rest in asked):
                left_out["outside <user_query>"] += 1
            text = "\n".join(typed if tagged else (rest for _text, rest in asked)).strip()
            if text.startswith(_CURSOR_CHECKPOINT):
                left_out["save checkpoint"] += 1
                text = ""
            if len(asked) < len(blocks):
                _record("conversations.content_block_drop")
        else:
            blocks = list(map(_cursor_block, blocks))
            tools.update((b.get("id"), b["name"]) for b in blocks if b["type"] == "tool_use")
            text = _extract_content(blocks, tool_use_map=tools)
        text = _hide_private(text)
        if text and role == "assistant" and messages and messages[-1][0] == "assistant":
            messages[-1] = ("assistant", f"{messages[-1][1]}\n{text}")
        elif text:
            messages.append((role, text))
    return _messages_to_transcript(messages, hidden=True) if messages else None


def _read_cursor_jsonl(content: str, *, subagent: bool) -> list:
    """Cursor sessions (``~/.cursor/projects/<name>/agent-transcripts/<id>/<id>.jsonl``).

    Its form is documented nowhere, so nothing is guessed: with one line of another form, none
    of the file is read."""
    records = _cursor_records(content)
    if records is None:
        if (run := _NORMALIZE_RUN.get()) is not None:
            run.unknown_format = True
        return []
    normalized = _attempt(partial(cursor_conversation, subagent=subagent), records)
    return [normalized] if normalized else []


# Formats known by their records that one reader covers: no other is tried, one turn is enough,
# and without any nothing is filed.
_SESSION_READERS = {
    ANTIGRAVITY: _try_antigravity_jsonl,
    CODEX: partial(_try_codex_jsonl, session=True),
    PI: partial(_try_pi_jsonl, session=True),
}


def _try_gemini_json(data) -> Optional[str]:
    """Gemini CLI / Google AI Studio JSON sessions.

    Handles three layouts:

    1. **Gemini API contents format** — used by Gemini CLI session files
       (``~/.gemini/sessions/*.json``):
       ``{"contents": [{"role": "user", "parts": [{"text": "..."}]}, ...]}``

    2. **Messages wrapper** — exports that wrap the conversation under a
       ``messages`` key:
       ``{"messages": [{"role": "user", "content": "..."}, {"role": "model", "content": "..."}]}``

    3. **Flat messages list** — top-level array form:
       ``[{"role": "user", "content": "..."}, {"role": "model", "content": "..."}]``

    Gemini uses ``"model"`` as the assistant role (not ``"assistant"``).
    Detection requires at least one ``role="model"`` entry to disambiguate
    from Claude/ChatGPT exports that use ``"assistant"``. This parser is
    placed *before* ``_try_claude_ai_json`` in the dispatch chain so that
    the layout-2 ``{"messages": [...]}`` wrapper does not get silently
    claimed by the Claude parser, which would drop the model turns.
    """
    contents = None

    # Layout 1: {"contents": [...]}
    if isinstance(data, dict) and "contents" in data:
        contents = data["contents"]
    # Layout 2a: {"messages": [...]}
    elif isinstance(data, dict) and "messages" in data:
        contents = data["messages"]
    # Layout 2b: top-level list
    elif isinstance(data, list):
        contents = data

    if not isinstance(contents, list) or len(contents) < 2:
        return None

    messages = []
    has_model_role = False
    for item in contents:
        if not isinstance(item, dict):
            continue
        role = item.get("role", "")

        # Extract text — try "parts" first (Gemini API), then "content" (flat).
        text = ""
        parts = item.get("parts")
        if isinstance(parts, list):
            text_parts = []
            for p in parts:
                if isinstance(p, str):
                    text_parts.append(p)
                elif isinstance(p, dict) and isinstance(p.get("text"), str):
                    text_parts.append(p["text"])
                elif p:
                    # inlineData, functionCall, functionResponse and the like.
                    _record("conversations.content_block_drop")
            # Gemini's own clients read a message as its text parts
            # concatenated, so that is the message as written.
            text = "".join(text_parts).strip()
        else:
            text = _extract_content(item.get("content", ""))

        if not text:
            continue

        if role == "user":
            messages.append(("user", text))
        elif role == "model":
            messages.append(("assistant", text))
            has_model_role = True
        elif role == "assistant":
            # Defensive: some hand-crafted exports use "assistant" even
            # for Gemini sessions. Accept but don't flip has_model_role.
            messages.append(("assistant", text))
        else:
            # System and other roles are not filed.
            _record("conversations.content_block_drop")

    # Disambiguator: must have seen at least one role="model" entry.
    # This prevents the Gemini parser from claiming Claude/ChatGPT data.
    if not has_model_role:
        return None

    if len(messages) >= 2:
        return _messages_to_transcript(messages)
    return None


def _try_claude_ai_json(data) -> Optional[str]:
    """Claude.ai JSON export: flat messages list or privacy export with chat_messages."""
    split = _try_claude_ai_json_split(data)
    if split is None:
        return None
    return "\n\n".join(split)


def _try_claude_ai_json_split(data) -> Optional[list]:
    """Same as ``_try_claude_ai_json`` but keeps each conversation in a
    privacy export as its own list entry instead of joining them.
    """
    if isinstance(data, dict):
        data = data.get("messages", data.get("chat_messages", []))
    if not isinstance(data, list):
        return None

    # Privacy export: array of conversation objects, each containing its own
    # message list under "chat_messages" or "messages" (both variants seen in the wild).
    if data and isinstance(data[0], dict) and ("chat_messages" in data[0] or "messages" in data[0]):
        transcripts = []
        for convo in data:
            if not isinstance(convo, dict):
                continue
            chat_msgs = convo.get("chat_messages") or convo.get("messages", [])
            transcript = _attempt(_claude_conversation, chat_msgs)
            if transcript:
                transcripts.append(transcript)
        if transcripts:
            return transcripts
        return None

    # Flat messages list
    transcript = _claude_conversation(data)
    return [transcript] if transcript else None


def _claude_conversation(chat_msgs) -> Optional[str]:
    """The transcript of one Claude.ai message list, or None below two turns."""
    messages = _collect_claude_messages(chat_msgs)
    if len(messages) >= 2:
        return _messages_to_transcript(messages)
    return None


def _has_tool_result(content) -> bool:
    return isinstance(content, list) and any(
        isinstance(block, dict) and block.get("type") == "tool_result" for block in content
    )


def _collect_claude_messages(items) -> list:
    """Extract (role, text) pairs from a Claude.ai message list.

    Accepts both ``role`` (API format) and ``sender`` (privacy export) as the
    author field, and falls back to a top-level ``text`` key when the
    ``content`` blocks are empty or absent.
    """
    messages = []
    for item in items:
        if not isinstance(item, dict):
            continue
        role = item.get("role") or item.get("sender", "")
        content = item.get("content", "")
        text = _extract_content(content)
        if not text and not (_messages_only() and _has_tool_result(content)):
            text = (item.get("text") or "").strip()
        if not text:
            continue
        if role in ("user", "human"):
            messages.append(("user", text))
        elif role in ("assistant", "ai"):
            messages.append(("assistant", text))
        else:
            # System and other roles are not filed.
            _record("conversations.content_block_drop")
    return messages


def _try_chatgpt_json(data) -> Optional[str]:
    """ChatGPT conversations.json with mapping tree.

    Every nested shape is type-checked rather than assumed: this parser is
    reached from ``_try_chatgpt_export_json_split`` for each element of any
    top-level JSON array, so it must return None on unrelated payloads that
    merely carry a ``mapping`` key instead of raising.
    """
    if not isinstance(data, dict) or not isinstance(data.get("mapping"), dict):
        return None
    mapping = data["mapping"]
    # The branch the conversation ended on, so drafts and regenerations the
    # user moved away from are not filed. Without a usable current_node, the
    # first-child walk from the root.
    messages = _attempt(
        _chatgpt_conversation, _chatgpt_active_path(mapping, data.get("current_node"))
    ) or _attempt(_chatgpt_conversation, _chatgpt_root_path(mapping))
    if messages:
        return _messages_to_transcript(messages)
    return None


def _chatgpt_conversation(path: list) -> Optional[list]:
    """The messages along ``path``, or None when there are fewer than two."""
    messages = _chatgpt_messages(path)
    return messages if len(messages) >= 2 else None


# Node ids index a dict and a visited set, so anything unhashable (a nested
# object rather than an id) ends a ChatGPT tree walk.


def _chatgpt_active_path(mapping: dict, current_id) -> list:
    path = []
    visited = set()
    while isinstance(current_id, str) and current_id not in visited:
        visited.add(current_id)
        node = mapping.get(current_id)
        if not isinstance(node, dict):
            break
        path.append(node)
        current_id = node.get("parent")
    path.reverse()
    return path


def _chatgpt_root_path(mapping: dict) -> list:
    # Prefer a root with parent=None AND no message (synthetic root).
    root_id = None
    fallback_root = None
    for node_id, node in mapping.items():
        if not isinstance(node, dict):
            continue
        if node.get("parent") is None:
            if node.get("message") is None:
                root_id = node_id
                break
            if fallback_root is None:
                fallback_root = node_id
    path = []
    visited = set()
    current_id = root_id or fallback_root
    while current_id and current_id not in visited:
        visited.add(current_id)
        node = mapping.get(current_id)
        if not isinstance(node, dict):
            break
        path.append(node)
        children = node.get("children")
        next_id = children[0] if isinstance(children, list) and children else None
        current_id = next_id if isinstance(next_id, str) else None
    return path


def _chatgpt_messages(path: list) -> list:
    messages = []
    for node in path:
        msg = node.get("message")
        if not isinstance(msg, dict):
            continue
        author = msg.get("author")
        role = author.get("role", "") if isinstance(author, dict) else ""
        content = msg.get("content", {})
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            parts = []
        texts = [p for p in parts if isinstance(p, str) and p]
        if len(texts) < len([p for p in parts if p]):
            # Image pointers and other non-text parts.
            _record("conversations.content_block_drop")
        text = " ".join(texts).strip()
        if not text:
            continue
        if role in ("user", "assistant"):
            if len(texts) > 1:
                _record("line_join_spaces")
            messages.append((role, text))
        elif role == "tool":
            _record("tool_result_omitted")
        else:
            _record("conversations.content_block_drop")
    return messages


def _try_chatgpt_export_json_split(data) -> Optional[list]:
    """ChatGPT data export: top-level array of conversation objects.

    The ``conversations.json`` OpenAI ships is an *array*, while
    ``_try_chatgpt_json`` handles the single conversation object inside it.
    Without this the whole export falls through to the plain-text path and is
    chunked as raw JSON: the drawers hold serialized structure sliced at
    arbitrary offsets, and every speaker turn is gone.

    Each conversation is kept as its own segment rather than concatenated (see
    ``normalize_conversations``); ``normalize`` joins them.

    Runs after ``_try_gemini_json`` and ``_try_claude_ai_json_split`` and before
    the ``_try_chatgpt_json``/``_try_continue_json``/``_try_slack_json`` loop.
    That position is safe in both directions: Gemini requires a ``role="model"``
    entry and Claude.ai requires ``chat_messages``/``messages`` on the first
    element, neither of which a ChatGPT conversation object has, while Slack
    entries carry no ``mapping`` and Continue.dev sessions are not arrays at
    all, so this parser declines them and they fall through unchanged.
    """
    if not isinstance(data, list):
        return None

    transcripts = []
    for convo in data:
        transcript = _attempt(_try_chatgpt_json, convo)
        if transcript:
            transcripts.append(transcript)
    # None, not [], so an array of other JSON still reaches the later parsers.
    return transcripts or None


def _try_slack_json(data) -> Optional[str]:
    """
    Slack channel export: [{"type": "message", "user": "...", "text": "..."}]

    Slack exports are multi-party chats where no speaker is inherently the
    "user" or "assistant".  To preserve exchange-pair chunking (which relies
    on ``>`` markers from the ``user`` role), we still alternate roles, but
    prefix each message with the speaker ID so downstream consumers can
    distinguish the original author.  A provenance header marks the
    transcript as a Slack import.
    """
    if not isinstance(data, list):
        return None
    messages = []
    seen_users = {}
    last_role = None
    for item in data:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        # Exports carry "user": null for bots and deleted accounts; file
        # those turns under "unknown" rather than dropping or crashing on them.
        raw_user_id = str(item.get("user") or item.get("username") or "")
        # Sanitize speaker ID: strip brackets, newlines, and control chars
        # to prevent chunk-boundary injection via crafted exports
        user_id = re.sub(r"[\[\]\n\r\x00-\x1f]", "_", raw_user_id).strip() or "unknown"
        if item.get("files") or item.get("attachments"):
            # Uploaded files and link attachments are not filed.
            _record("conversations.content_block_drop")
        text = item.get("text")
        text = text.strip() if isinstance(text, str) else ""
        if not text:
            continue
        if user_id not in seen_users:
            # Alternate roles so exchange chunking works with any number of speakers
            if not seen_users:
                seen_users[user_id] = "user"
            elif last_role == "user":
                seen_users[user_id] = "assistant"
            else:
                seen_users[user_id] = "user"
        last_role = seen_users[user_id]
        # Prefix with speaker ID so the original author is preserved
        messages.append((seen_users[user_id], f"[{user_id}] {text}"))
    if len(messages) >= 2:
        _record("speaker_role_assignment")
        _record("synthesized_marker")
        return _messages_to_transcript(messages) + _SLACK_PROVENANCE_FOOTER
    return None


def _try_continue_json(data) -> Optional[str]:
    """Continue.dev session JSON (~/.continue/sessions/*.json).

    Sessions contain a ``history`` array of ``{role, content}`` message objects,
    plus optional metadata (``title``, ``sessionId``, ``dateCreated``).
    System messages are skipped.  Tool-call messages (role ``tool``) are
    formatted inline when they contain text content, and left out when only
    messages are stored.
    """
    if not isinstance(data, dict) or "history" not in data:
        return None
    history = data["history"]
    if not isinstance(history, list):
        return None

    messages = []
    for item in history:
        if not isinstance(item, dict):
            continue
        role = item.get("role", "")
        content = item.get("content", "")

        # Extract text from string or list-of-blocks content
        if isinstance(content, list):
            parts = []
            for block in content:
                if isinstance(block, dict):
                    if block.get("type") == "text":
                        parts.append(block.get("text", ""))
                    else:
                        _record("conversations.content_block_drop")
                elif isinstance(block, str):
                    parts.append(block)
            text = "\n".join(p for p in parts if p).strip()
        elif isinstance(content, str):
            text = content.strip()
        else:
            continue

        if not text:
            continue
        if role == "tool" and _messages_only():
            _record("tool_result_omitted")
            continue
        # Before a tool message joins the assistant turn.
        text, before, after = _hide_private_unit(text, "t" if role == "tool" else "m")
        text = f"{before}{text}{after}"

        if role == "user":
            messages.append(("user", text))
        elif role == "assistant":
            messages.append(("assistant", text))
        elif role == "tool":
            # Append tool output to the previous assistant turn if possible
            if messages and messages[-1][0] == "assistant":
                prev_role, prev_text = messages[-1]
                messages[-1] = (prev_role, prev_text + "\n" + f"[tool] {text}")
                _record("synthesized_marker")
            else:
                _record("tool_result_omitted")
        else:
            # System and other roles are not filed.
            _record("conversations.content_block_drop")

    if len(messages) >= 2:
        return _messages_to_transcript(messages, hidden=True)
    return None


def _extract_content(content, tool_use_map: dict = None) -> str:
    """Pull text from content — handles str, list of blocks, or dict.

    Args:
        content: Message content — string, list of content blocks, or dict.
        tool_use_map: Optional mapping of tool_use_id → tool_name, used to
                      select the right formatting strategy for tool_result blocks.
    """
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                block_type = item.get("type")
                if block_type == "text":
                    parts.append(item.get("text", ""))
                elif block_type == "tool_use":
                    parts.append(_format_tool_use(item))
                elif block_type == "tool_result":
                    tid = item.get("tool_use_id", "")
                    tname = (tool_use_map or {}).get(tid, "Unknown")
                    result_content = item.get("content", "")
                    is_error = item.get("is_error") is True
                    formatted = _format_tool_result(result_content, tname, is_error)
                    if formatted:
                        parts.append(formatted)
                else:
                    # Thinking, image, document and other blocks are not filed.
                    _record("conversations.content_block_drop")
        return "\n".join(p for p in parts if p).strip()
    if isinstance(content, dict):
        return content.get("text", "").strip()
    return ""


def _format_tool_use(block: dict) -> str:
    """Format a tool_use block into a human-readable one-liner."""
    name = block.get("name", "Unknown")
    inp = block.get("input", {})
    if isinstance(inp, list):
        inp = {}

    if name == "Bash":
        command = inp.get("command") or ""
        if not isinstance(command, str):
            command = str(command)
        command, before, after = _hide_private_unit(command, "t")
        _note_input_left_out(inp, ("command",))
        if len(command) > COMMAND_SHOWN:
            _record("conversations.tool_input_summarize")
        return f"{before}[Bash] {command_line(command, redacted=_redacts_as_read())}{after}"

    if name == "Read":
        path = inp.get("file_path", "?")
        offset = inp.get("offset")
        limit = inp.get("limit")
        if offset is not None and limit is not None:
            _note_input_left_out(inp, ("file_path", "offset", "limit"))
            try:
                return f"[Read {path}:{offset}-{int(offset) + int(limit)}]"
            except (ValueError, TypeError):
                return f"[Read {path}:{offset}+{limit}]"
        _note_input_left_out(inp, ("file_path",))
        return f"[Read {path}]"

    if name == "Grep":
        pattern = inp.get("pattern", "")
        target_key = "path" if inp.get("path") else "glob"
        _note_input_left_out(inp, ("pattern", target_key))
        return f"[Grep] {pattern} in {inp.get(target_key) or ''}"

    if name == "Glob":
        pattern = inp.get("pattern", "")
        _note_input_left_out(inp, ("pattern",))
        return f"[Glob] {pattern}"

    if name in ("Edit", "Write") or (name == "Delete" and "file_path" in inp):
        path = inp.get("file_path", "?")
        _note_input_left_out(inp, ("file_path",))
        return f"[{name} {path}]"

    # Unknown tool — what it was given can hold anything, a file or the answer of another tool
    if _messages_only():
        if inp:
            _record("conversations.tool_input_summarize")
        return f"[{name}]"

    # Serialize input, truncate
    summary, before, after = _hide_private_unit(json.dumps(inp, separators=(",", ":")), "t")
    summary = _redact_then_cut(summary, _cut_tool_input, holds_json=True)
    return f"{before}[{name}] {summary}{after}"


def _cut_tool_input(summary: str) -> str:
    if len(summary) <= _TOOL_INPUT_MAX:  # a placeholder is shorter than what it stands for
        return summary
    _record("conversations.tool_input_summarize")
    return _first_characters(summary, _TOOL_INPUT_MAX) + "..."


def _note_input_left_out(inp: dict, shown: tuple) -> None:
    """Record a tool call whose one-liner leaves out part of its input."""
    if any(value not in (None, "", [], {}) for key, value in inp.items() if key not in shown):
        _record("conversations.tool_input_summarize")


_TOOL_INPUT_MAX = 200  # the input of an unknown tool, as JSON
_TOOL_RESULT_MAX_LINES_BASH = 20  # head and tail line count
_TOOL_RESULT_MAX_MATCHES = 20  # Grep/Glob cap
_TOOL_RESULT_MAX_BYTES = 2048  # fallback cap for unknown tools


def _record_truncation() -> None:
    """A tool result was cut, with a marker string where the rest was."""
    _record("tool_result_truncate")
    _record("synthesized_marker")


def _format_tool_result(content, tool_name: str, is_error: bool = False) -> str:
    """Format a tool_result based on the originating tool's type.

    Args:
        content: Result text (str) or list of content blocks (list of dicts).
        tool_name: Name of the tool that produced this result.
        is_error: Whether the result is marked as an error.

    Returns:
        Formatted string prefixed with ``→ ``, or empty string if omitted.
    """
    # Normalize list-of-blocks to plain text
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(item.get("text", ""))
            elif isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                # Images and other non-text blocks of a tool result.
                _record("conversations.content_block_drop")
        text = "\n".join(parts)
    else:
        text = str(content) if content else ""

    text = text.strip()
    if not text:
        return ""

    # Only messages are stored: a result is one when the user gave it, and then it stays whole.
    capture = _messages_only()
    if capture is not None:
        if is_users_answer(tool_name, text, is_error):
            text, before, after = _hide_private_unit(text, "t")
            return f"{before}→ {text}{after}"
        if not capture.keeps_output(tool_name):
            _record("tool_result_omitted")
            return ""

    # Read/Edit/Write — omit result (content is in palace or git)
    if tool_name in ("Read", "Edit", "Write"):
        _record("tool_result_omitted")
        return ""

    # Before a cut can take one half of a pair away.
    text, before, after = _hide_private_unit(text, "t")
    cut = partial(_cut_tool_result, tool_name=tool_name)
    text = cut(text) if _is_stored_whole(text, tool_name) else _redact_then_cut(text, cut)
    return f"{before}{text}{after}"


def _is_stored_whole(text: str, tool_name: str) -> bool:
    if tool_name == "Bash":
        return text.count("\n") < _TOOL_RESULT_MAX_LINES_BASH * 2
    if tool_name in ("Grep", "Glob"):
        return text.count("\n") < _TOOL_RESULT_MAX_MATCHES
    return len(text) <= _TOOL_RESULT_MAX_BYTES


def _cut_tool_result(text: str, tool_name: str) -> str:
    """A tool's output with its arrow, shortened by what the tool is."""
    lines = text.split("\n")

    # Bash — head + tail
    if tool_name == "Bash":
        if _is_stored_whole(text, tool_name):
            return "→ " + "\n→ ".join(lines)
        n = _TOOL_RESULT_MAX_LINES_BASH
        _record_truncation()
        head = lines[:n]
        tail = lines[-n:]
        omitted = len(lines) - 2 * n
        return (
            "→ "
            + "\n→ ".join(head)
            + f"\n→ ... [{omitted} lines omitted] ..."
            + "\n→ "
            + "\n→ ".join(tail)
        )

    # Grep/Glob — cap matches
    if tool_name in ("Grep", "Glob"):
        if _is_stored_whole(text, tool_name):
            return "→ " + "\n→ ".join(lines)
        cap = _TOOL_RESULT_MAX_MATCHES
        _record_truncation()
        kept = lines[:cap]
        remaining = len(lines) - cap
        return "→ " + "\n→ ".join(kept) + f"\n→ ... [{remaining} more matches]"

    # Unknown — byte cap
    if _is_stored_whole(text, tool_name):
        return "→ " + text
    _record_truncation()
    shown = _first_characters(text, _TOOL_RESULT_MAX_BYTES)
    return f"→ {shown}... [truncated, {len(text)} chars]"


class NormalizeRun:
    """What one file's parse inside ``recording_transforms`` did: the RFC 002
    transformations it applied (``applied``), the codec its bytes decoded
    with (``encoding``), and when each exchange was written
    (``exchange_times``). Also how many records or blocks were left out as not
    typed by the user, by reason (``left_out``), and whether the file was, as
    one of a format no parser knows (``unknown_format``).

    ``exchange_times`` holds one ``(start, timestamp)`` per exchange of a
    JSONL session, in order. ``start`` is the :func:`ink_length` of the
    transcript before the exchange. ``timestamp`` is the latest one among its
    messages, as written in the source, or None when none is valid. The list
    is empty for a source whose messages carry no usable timestamp.
    """

    def __init__(
        self,
        spellcheck: bool,
        redact_private: bool = False,
        capture: Capture = _EVERYTHING,
        redact_as_read: bool = True,
    ):
        self.spellcheck = spellcheck
        self.redact_as_read = redact_as_read
        self.redact_private = redact_private
        self.capture = capture
        self.applied: set = set()
        self.left_out: Counter = Counter()
        self.unknown_format = False
        self.encoding = "utf-8"
        self.exchange_times: list = []
        self._half_pair = ""  # what every mark of this run starts with, once there is one

    def half_pair(self, kind: str, side: str, count: int) -> str:
        """The mark for ``count`` ``<private>`` tags of one unit that found no partner in it: "o"
        for openers, "c" for closers. It is random, so no text of the session can hold one."""
        if not count:
            return ""
        self._half_pair = self._half_pair or f"\ue000{secrets.token_hex(8)}"
        return f"{self._half_pair}{kind}{side}{count}\ue001"

    @property
    def half_pair_marks(self) -> Optional["re.Pattern[str]"]:
        """The pattern of the marks this run made, or None when it made none."""
        if not self._half_pair:
            return None
        return re.compile(self._half_pair + "(?P<kind>[mt])(?P<side>[oc])(?P<count>[0-9]+)\ue001")

    @property
    def transforms(self) -> str:
        """The ``transforms`` drawer metadata value for ``applied``."""
        # Lazy: importing the sources package loads its adapter registry.
        from mempalace.sources.transforms import format_transforms

        return format_transforms(self.applied)


@contextmanager
def recording_transforms(
    spellcheck: bool = False,
    redact_private: bool = False,
    capture: Capture = _EVERYTHING,
    *,
    redact_as_read: bool = True,
):
    """Record the transformations applied to conversations parsed inside this
    block, and spell-correct their user messages when ``spellcheck`` is on.

    With ``redact_private`` on, ``<private>`` spans are replaced one message,
    tool call or tool output at a time, where each one's end is still known,
    and a pair left in two of them hides what lies between.

    ``capture`` is what to keep of a conversation (``MempalaceConfig.convo_capture``).

    Shell commands, what a tool was given, and what it gave back when it is too long to be stored
    whole, are redacted as they are read; ``redact_as_read`` off is for a reading that stores
    nothing.

    Yields a ``NormalizeRun``. Turns are kept as written otherwise.
    """
    run = NormalizeRun(spellcheck, redact_private, capture, redact_as_read)
    token = _NORMALIZE_RUN.set(run)
    try:
        yield run
    finally:
        _NORMALIZE_RUN.reset(token)


def ink_length(text: str) -> int:
    """How many characters of ``text`` are not whitespace.

    Chunking may trim or join whitespace but keeps every other character, in
    order, so this count is a position that a transcript and its chunks share.
    """
    return sum(map(len, text.split()))


def _messages_to_transcript(messages: list, *, hidden: bool = False) -> str:
    """Convert [(role, text), ...] to transcript format with > markers.

    A message may carry the timestamp of its source line as a third item. The
    running ``recording_transforms`` block then gets each exchange's time.

    Turns are kept as written unless the caller opted in to spell correction
    with ``recording_transforms(spellcheck=True)``, which only touches user
    messages, or to ``<private>`` redaction, which reads each message on its
    own. ``hidden`` says the parser already did that for each of its parts.
    """
    run = _NORMALIZE_RUN.get()
    if not hidden:
        messages = [(role, _hide_private(text), *sent) for role, text, *sent in messages]
    messages = hide_split_private(messages)
    lines = []
    exchange_times = []
    ink = 0

    def add(role, text, sent=None):
        nonlocal ink
        # An exchange is a user message and all that follows it up to the next.
        if role == "user" or not exchange_times:
            exchange_times.append((ink, None))
        start, latest = exchange_times[-1]
        exchange_times[-1] = (start, later_timestamp(latest, sent))
        ink += ink_length(text)
        lines.append(text)

    i = 0
    while i < len(messages):
        role, text, *sent = messages[i]
        if role == "user":
            if run is not None and run.spellcheck:
                from mempalace.spellcheck import spellcheck_user_text

                corrected = spellcheck_user_text(text)
                if corrected != text:
                    run.applied.add("spellcheck_user")
                text = corrected
            add(role, f"> {text}", *sent)
            if i + 1 < len(messages) and messages[i + 1][0] == "assistant":
                add(*messages[i + 1])
                i += 2
            else:
                i += 1
        else:
            add(role, text, *sent)
            i += 1
        lines.append("")
    if run is not None and any(latest for _, latest in exchange_times):
        run.exchange_times = exchange_times
    return "\n".join(lines)


if __name__ == "__main__":
    import sys

    from .egress import install_guard
    from .personal.terminal import hide_alone

    install_guard()
    hide_alone()
    if len(sys.argv) < 2:
        print("Usage: python normalize.py <filepath>")
        sys.exit(1)
    filepath = sys.argv[1]
    result = normalize(filepath)
    quote_count = sum(1 for line in result.split("\n") if line.strip().startswith(">"))
    print(f"\nFile: {os.path.basename(filepath)}")
    print(f"Normalized: {len(result)} chars | {quote_count} user turns detected")
    print("\n--- Preview (first 20 lines) ---")
    print("\n".join(result.split("\n")[:20]))
