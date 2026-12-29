"""Lines of the transcripts for the user to judge, in a file only the user can read.

A count does not say whether a rule was right; a line does. The file holds the line of each
sample and nothing around it, a few per kind, and it is written to be read safely: long random
runs are masked, a key over several lines is only measured, other secrets of the line keep their
placeholders, and the values of exported variables and of known secrets never appear. A short
password does appear, since the user has to recognise it, so the file is for its owner's eyes.
"""

from __future__ import annotations

import os
import re
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, TextIO, Tuple

from .. import redact
from ..privacy import PRIVATE_MARKER
from .suspects import Suspect

SAMPLES_PER_KIND = 15
_BEFORE, _VALUE, _AFTER = 100, 80, 60  # characters shown of a line and of the value in it
_REPLACED = re.compile(redact._PLACEHOLDER + "|" + re.escape(PRIVATE_MARKER))
_HASH = re.compile(r" hmac:[0-9a-f]{8}\]")
_LONG = 12
_RUN = re.compile(rf"[A-Za-z0-9_+/=.\-]{{{_LONG},}}")
_PART = re.compile(r"[^./=]+")
_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_TOGETHER = re.compile(r"([A-Za-z_\-]+)[0-9]{0,4}")
_VOWEL = re.compile(r"[aeiouyAEIOUY]")
_MIXED = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])").match
_UNSAID = re.compile(r"[^aeiouyAEIOUY]{5}")
_DIGITS = re.compile(r"[0-9]{6,}")
_LONGEST_SPAN = 5000  # lines one placeholder may stand for

HEADER = """\
Samples of your own transcripts, from `mempalace privacy check`.

Each line is one place, with the value between ⟦ and ⟧. "hidden" is what redaction replaces:
look for text that is no secret. "left" is what it leaves in a secret's place: look for a secret.
Long random values are masked, short ones are not, so this file may hold real passwords. Read it
yourself, do not let an agent read it, and delete it when you are done.
"""


class Section(NamedTuple):
    """The samples of one kind from one file, and how many there were to take from."""

    count: int
    lines: List[str]


class Change(NamedTuple):
    """One value and the placeholder that took its place, in the line that now holds it. ``at`` is
    where the value stood in the text before."""

    kind: str
    value: str
    line: str
    start: int
    end: int
    at: int


def _spans(before: str, start: int, end: int, line: str) -> Optional[List[Tuple[int, int]]]:
    """The spans of ``before[start:end]`` that the placeholders of ``line`` stand for, or None
    when it is not the text ``line`` was made from."""
    marks = list(_REPLACED.finditer(line))
    literals = [
        line[a:b] for a, b in zip([0, *[m.end() for m in marks]], [m.start() for m in marks])
    ]
    tail = line[marks[-1].end() :]
    if not before.startswith(literals[0], start) or not before.startswith(tail, end - len(tail)):
        return None
    spans, at = [], start + len(literals[0])
    for literal in literals[1:]:
        found = before.find(literal, at + 1, end)
        if found == -1:
            return None
        spans.append((at, found))
        at = found + len(literal)
    if at > end - len(tail):
        return None
    return [*spans, (at, end - len(tail))]


def changes(before: str, after: str) -> Iterator[Change]:
    """Each value of ``before`` that is a placeholder in ``after``, taken line by line."""
    ends = [m.start() for m in re.finditer(r"\n|\Z", before)]
    lines = after.split("\n")
    i = start = 0
    for j, line in enumerate(lines):
        if i >= len(ends):
            return
        if before[start : ends[i]] == line:
            start, i = ends[i] + 1, i + 1
            continue
        if _REPLACED.search(line) is None:
            return  # not made from this text
        following = lines[j + 1] if j + 1 < len(lines) else None
        mark = _REPLACED.search(following) if following is not None else None
        lead = following[: mark.start()] if mark else following
        for k in range(i, min(len(ends), i + _LONGEST_SPAN)):
            spans = _spans(before, start, ends[k], line)
            if spans is None:
                continue
            if following is None:
                fits = k == len(ends) - 1
            else:
                fits = k + 1 < len(ends) and before.startswith(lead or "", ends[k] + 1)
            if fits:
                break
        else:
            return
        for m, (s, e) in zip(_REPLACED.finditer(line), spans):
            if before[s:e] != m.group(0):
                word = "private" if m.group(0) == PRIVATE_MARKER else m.group(0)[10:-1].split()[0]
                yield Change(word, before[s:e], line, *m.span(), s)
        start, i = ends[k] + 1, k + 1


def _reads_as_words(part: str) -> bool:
    """Whether ``part`` is words written together, as in "PlayerScreen2" or "my_long_name": digits
    only at its end, and nearly every letter in a word of 3 or more that can be pronounced. Of
    random keys of 20 characters fewer than 1 in 100 read so, whatever their alphabet."""
    m = _TOGETHER.fullmatch(part)
    if m is None:
        return False
    words = _WORDS.findall(m.group(1))
    said = [w for w in words if len(w) >= 3 and _VOWEL.search(w) and not _UNSAID.search(w)]
    return sum(map(len, said)) * 10 >= sum(map(len, words)) * 8


def mask(text: str) -> str:
    """``text`` with each long part that is no name or word, and each long number, replaced by its
    length. A run that reads as base64 goes whole: its "/" would cut it into short parts."""

    def part(m: re.Match) -> str:
        if len(m.group(0)) < _LONG or _reads_as_words(m.group(0)):
            return m.group(0)
        return f"<{len(m.group(0))} random>"

    def run(m: re.Match) -> str:
        s = m.group(0)
        cut = "/" in s and any(_MIXED(p) and not _reads_as_words(p) for p in s.split("/"))
        if cut or redact._is_encoded(s):
            return f"<{len(s)} random>"
        return _PART.sub(part, s)

    return _DIGITS.sub(lambda m: f"<{len(m.group(0))} digits>", _RUN.sub(run, text))


def _shown(change: Change) -> str:
    if change.kind == "env":
        return change.line[change.start : change.end]
    if change.kind == "private" or "\n" in change.value:
        lines = change.value.count("\n") + 1
        return f"<{len(change.value)} characters in {lines} line{'s' if lines > 1 else ''}>"
    return change.value


def _line(text: str, start: int, end: int, value: str, hide: Callable[[str], str]) -> str:
    """The line of ``text[start:end]``, masked, with ``value`` in the span's place."""

    def safe(part: str) -> str:
        return mask(_HASH.sub("]", hide(part)))

    line_end = text.find("\n", end)
    # Masked first and cut after: a cut could leave half of a secret that no mask reads.
    before = safe(text[text.rfind("\n", 0, start) + 1 : start])[-_BEFORE:]
    after = safe(text[end : line_end if line_end != -1 else len(text)])[:_AFTER]
    value = safe(value)
    if len(value) > _VALUE:
        value = value[:_VALUE] + "…"
    return f"{before}⟦{value}⟧{after}"


def collect(
    source: str,
    text: str,
    drawers: Sequence[Tuple[str, str]],
    left: Sequence[Suspect],
    hide: Callable[[str], str],
) -> Dict[str, Section]:
    """The samples of one file: ``source`` and ``text`` are its conversation before and after
    redaction, ``drawers`` the pieces a second look changed, ``left`` the suspects in ``text``."""
    sections: Dict[str, Section] = {}

    def add(name: str, line: str, start: int, end: int, value: str) -> None:
        count, lines = sections.get(name, Section(0, []))
        if len(lines) < SAMPLES_PER_KIND:
            lines.append(_line(line, start, end, value, hide))
        sections[name] = Section(count + 1, lines)

    def add_changes(title: str, before: str, after: str) -> None:
        for c in changes(before, after):
            add(f"{title}: {c.kind}", c.line, c.start, c.end, _shown(c))

    add_changes("hidden", source, text)
    for before, after in drawers:
        add_changes("hidden in a drawer", before, after)
    for s in left:
        add(f"left: {s.shape}", text, s.start, s.end, text[s.start : s.end])
    return sections


def create(path: str) -> TextIO:
    """A new file at ``path`` for its owner only; never one that is there."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    return open(os.open(path, flags, 0o600), "w", encoding="utf-8", errors="replace")


def write(out: TextIO, files: Sequence[Dict[str, Section]]) -> None:
    """The samples of every file, a line of each file in turn, up to SAMPLES_PER_KIND a kind."""
    out.write(HEADER)
    for name in sorted({name for sections in files for name in sections}):
        of_kind = [sections[name] for sections in files if name in sections]
        count = sum(section.count for section in of_kind)
        out.write(f"\n== {name} ({count} value{'s' if count != 1 else ''}) ==\n")
        turns = ((n, i) for n in range(SAMPLES_PER_KIND) for i in range(len(of_kind)))
        lines = (of_kind[i].lines[n] for n, i in turns if n < len(of_kind[i].lines))
        for _, line in zip(range(SAMPLES_PER_KIND), lines):
            out.write(line.replace("\r", "\\r") + "\n")
