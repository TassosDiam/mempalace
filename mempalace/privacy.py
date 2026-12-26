"""Redaction of ``<private>…</private>`` spans across MemPalace ingestion paths.

Users sometimes mark parts of a prompt or note with ``<private>…</private>``
to indicate that the enclosed text is for the current turn only and must never
be stored in palace drawers, diary entries, or knowledge-graph triples.

This module is intentionally import-light (stdlib only at module import time)
so hooks and miners can call it on every read without adding startup overhead.
"""

from __future__ import annotations

import bisect
import re
from typing import Optional

PRIVATE_MARKER = "[private]"

# Matches opening ``<private>`` (including optional attributes like
# ``<private reason="secret">``) and closing ``</private>`` tags
# case-insensitively without matching unrelated tags such as ``<private_key>``.
# The angle brackets may also be written as HTML entities (``&lt;``, ``&#60;``,
# ``&#x3c;``) or as JSON's ``\u003c``, and the slash as JSON's ``\/``: a tag
# copied from a web page or a JSON log is still the user's tag. Attributes are
# bounded so a run of ``<private `` with no ``>`` costs linear time.
_LT = r"(?:<|&lt;|&#0*60;|&#x0*3c;|\\u003c)"
_GT = r"(?:>|&gt;|&#0*62;|&#x0*3e;|\\u003e)"
_PRIVATE_TAG_RE = re.compile(
    rf"{_LT}(?:(?P<close>\\?/)private\s*|private(?:\s[^<>]{{0,256}}?)?){_GT}", re.IGNORECASE
)

# A tag whose other half is missing (never written, or cut away when a long
# tool output was shortened) still marks text as private, so it fails closed:
# an opener hides to the end of its unit of text, a closer from its start. In
# plain text (a note, a file, one message) the unit is the whole text. The
# conversation miner's normalizer calls this on each message, tool call and
# tool output of a parsed session before joining them, so there the unit is
# the real one; it then looks for the other half in the rest of the session
# (``hide_private_unit``), and a pair across messages hides all between. A
# transcript that arrives already joined (plain text with "> "
# turns) has only the shape of its lines to go by, so with ``transcript`` the
# unit is narrower, and a session that names the tag does not lose the rest of
# itself: a tool output whose lines all carry the "→ " arrow (a shortened one
# included), else up to the next tool call or the next user turn ("\n\n> ")
# and back to the previous one. A line of content can look like either, so
# this is a fallback. A tag in backticks or quotes with no partner names the
# tag rather than using it.
_TURN = "\n\n> "
_TOOL_CALL_RE = re.compile(r"\n\[[A-Za-z][\w.:-]*(?:\] |\]$|[ \t][^\]\n]*\]$)", re.MULTILINE)
_ARROW = "→"
_QUOTES = "`\"'"


def _has_private_tag(text: str) -> bool:
    """Cheap substring check first, then the tag pattern."""
    return "private" in text.lower() and _PRIVATE_TAG_RE.search(text) is not None


def _quoted(text: str, match: "re.Match[str]") -> bool:
    """Whether a tag sits in backticks or quotes, as when a text names it."""
    start, end = match.span()
    if start == 0 or text[start - 1] not in _QUOTES:
        return False
    q = text[start - 1]
    return text.startswith(q, end) or text.startswith("\\" + q, end)


def _line_start(text: str, pos: int) -> int:
    return text.rfind("\n", 0, pos) + 1


def _arrow_run(text: str, pos: int) -> Optional[tuple[int, int]]:
    """The run of arrow lines around ``pos``, when it has two lines or more."""
    first = _line_start(text, pos)
    if not text.startswith(_ARROW, first):
        return None
    end = text.find("\n", pos)
    above = first > 0 and text.startswith(_ARROW, _line_start(text, first - 1))
    below = end != -1 and text.startswith(_ARROW, end + 1)
    if not (above or below):
        return None  # one arrow line: most tools arrow only the first line of their output
    while first > 0:
        prev = _line_start(text, first - 1)
        if not text.startswith(_ARROW, prev):
            break
        first = prev
    while end != -1 and text.startswith(_ARROW, end + 1):
        end = text.find("\n", end + 1)
    return first + len(_ARROW + " ") if text.startswith(_ARROW + " ", first) else first, (
        len(text) if end == -1 else end
    )


class _Units:
    """Where the unit of text around a position ends and starts in a transcript."""

    def __init__(self, text: str) -> None:
        self.text = text
        ends, starts = [], []  # where a unit ends; where the next one starts
        for m in _TOOL_CALL_RE.finditer(text):
            ends.append(m.start())
            starts.append(m.start() + 1)
        at = text.find(_TURN)
        while at != -1:
            ends.append(at)
            starts.append(at + len(_TURN))
            at = text.find(_TURN, at + 1)
        if text.startswith("> "):
            starts.append(2)
        self.ends, self.starts = sorted(ends), sorted(starts)

    def end(self, pos: int) -> int:
        run = _arrow_run(self.text, pos)
        if run:
            return run[1]
        i = bisect.bisect_right(self.ends, pos)
        return self.ends[i] if i < len(self.ends) else len(self.text)

    def start(self, pos: int) -> int:
        run = _arrow_run(self.text, pos)
        if run:
            return run[0]
        i = bisect.bisect_right(self.starts, pos)
        return self.starts[i - 1] if i else 0


def redact_private_spans(
    text: str,
    *,
    enabled: bool = True,
    marker: str = PRIVATE_MARKER,
    transcript: bool = False,
) -> str:
    """Replace ``<private>…</private>`` spans in ``text`` with ``marker``.

    Matching is case-insensitive and spans multiple lines. Nested spans are
    collapsed to a single ``marker`` so inner closing tags cannot leave outer
    private text exposed. An opening tag with no closer hides to the end of its
    unit of text, a closing tag with no opener from its start, unless the tag
    is quoted; ``transcript`` narrows the unit from the whole text to a tool
    output, a tool call or a turn of a joined conversation.
    """
    if not enabled or not isinstance(text, str) or not text:
        return text
    return _hide_spans(text, marker, transcript)[0]


def hide_private_unit(text: str) -> tuple[str, int, int]:
    """``text``, one message or tool block, with its spans hidden, and how many closing and opening
    tags in it had no partner. Each of those hid up to an end of the text, so what lies between an
    opener here and a closer in a later unit is the units between them."""
    return _hide_spans(text, PRIVATE_MARKER, False)


def _hide_spans(text: str, marker: str, transcript: bool) -> tuple[str, int, int]:
    if not _has_private_tag(text):
        return text, 0, 0

    open_stack: list["re.Match[str]"] = []
    spans: list[tuple[int, int]] = []
    closers: list["re.Match[str]"] = []
    for match in _PRIVATE_TAG_RE.finditer(text):
        if match.group("close") is not None:
            if open_stack:
                spans.append((open_stack.pop().start(), match.end()))
            else:
                closers.append(match)
        else:
            open_stack.append(match)

    loose = [m for m in open_stack if not _quoted(text, m)]
    loose_closers = [m for m in closers if not _quoted(text, m)]
    if loose or loose_closers:
        units = _Units(text) if transcript else None
        covered = -1
        for m in loose:  # in order: one that an earlier opener already covers is skipped
            if m.start() < covered:
                continue
            covered = units.end(m.end()) if units else len(text)
            spans.append((m.start(), max(covered, m.end())))
        covered = len(text) + 1
        for m in reversed(loose_closers):
            if m.end() > covered:
                continue
            covered = units.start(m.start()) if units else 0
            spans.append((min(covered, m.start()), m.end()))

    if not spans:
        return text, 0, 0

    # Sort and merge nested or touching spans so nested <private> blocks
    # collapse cleanly into a single marker.
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(marker)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts), len(loose_closers), len(loose)


def redact_private_text(
    text: str,
    *,
    config=None,
    enabled: Optional[bool] = None,
    marker: str = PRIVATE_MARKER,
) -> str:
    """Redact ``<private>…</private>`` spans using the configured toggle.

    Fast-paths inputs without a ``<private>`` or ``</private>`` tag so callers
    in hot loops (miners, hooks, KG writes) pay no config-loading overhead on
    ordinary text.
    """
    if not isinstance(text, str) or not text:
        return text
    if enabled is False:
        return text
    if not _has_private_tag(text):
        return text
    if enabled is None:
        if config is None:
            from .config import MempalaceConfig

            config = MempalaceConfig()
        enabled = bool(getattr(config, "redact_private_spans", True))
    # By this name: the other one also redacts secrets, once this module is loaded.
    return _redact_private_spans_only(text, enabled=enabled, marker=marker)


# Secrets go the same way as private spans. Every ingest path calls one of the two functions
# above on whole text, before it is chunked, hashed, embedded or forwarded, so the secret
# detector runs there too (mempalace.redact_gates): a chunk boundary can split a key from its
# name, and a piece of a key matches no rule. The names stay, so a call site added the same way
# is covered without a change here. The secret toggle is its own (redact_secrets), so turning
# off <private> redaction leaves secrets redacted.
_redact_private_spans_only = redact_private_spans
_redact_private_text_only = redact_private_text


def redact_private_spans(
    text: str,
    *,
    enabled: bool = True,
    marker: str = PRIVATE_MARKER,
    transcript: bool = False,
) -> str:
    """``<private>`` spans become ``marker``, then secrets their placeholders."""
    from .redact_gates import redact_text

    return redact_text(
        _redact_private_spans_only(text, enabled=enabled, marker=marker, transcript=transcript)
    )


def redact_private_text(
    text: str,
    *,
    config=None,
    enabled: Optional[bool] = None,
    marker: str = PRIVATE_MARKER,
) -> str:
    """``<private>`` spans become ``marker`` per the configured toggle, then secrets their
    placeholders."""
    from .redact_gates import redact_text

    return redact_text(
        _redact_private_text_only(text, config=config, enabled=enabled, marker=marker)
    )


def hide_private_text(text: str) -> str:
    """The first half of :func:`redact_private_text`, for a gate that redacts secrets after it."""
    return _redact_private_text_only(text)


def redact_private_json(text: str) -> str:
    """:func:`redact_private_text` for a message that holds what a tool was given or gave back as
    JSON. The spans go first there too: a value would take a tag that it touches with it, and with
    both tags of a span gone, what is between them would stay."""
    from .redact_gates import redact_then_cut

    return redact_then_cut(_redact_private_text_only(text), holds_json=True)
