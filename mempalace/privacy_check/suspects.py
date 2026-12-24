"""Values the detector left that sit where a secret would (``mempalace privacy check``).

Nobody labels their transcripts, so what the detector missed cannot be counted. What can be
counted is what stands in a secret's place: a visible value after a secret's name, in a table
cell beside one, after a flag. Beside those, the long random-looking runs that stay because no
word near them says secret. Most of it is code, prose and references the detector keeps on
purpose, which is why each value also says whether it mixes letters with digits or symbols, as
a password does and a word does not. The numbers point at the shape to look at; they are not a
count of leaks.

The rules here share the detector's lists of names and none of its judgement of values, so that
they also count what it decides to keep.
"""

from __future__ import annotations

import re
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

from .. import redact

SHAPES: Dict[str, str] = {
    "named": "after a secret's name and = or :",
    "code-default": "a default written in code",
    "markup": "after a bold or quoted label",
    "call": "shaped like a call, word(123)",
    "table": "in a table, beside or under a secret's name",
    "prose": 'in a sentence, "the password is ..."',
    "flag": "after a command's password flag",
    "other-name": "under a name no rule knows, like DBPASS",
    "url-user": "as the user of a URL",
    "hex-context": "0x and 64 digits, a key word in the lines above",
    "random-run": "a long random-looking run, no secret's word near it",
}


class Suspect(NamedTuple):
    """A visible value: the shape of its place, its span, and whether it reads as a password."""

    shape: str
    start: int
    end: int
    mixed: bool


_REACH = 300  # how far after a name its value is looked for, always on the same line
_HIDDEN = re.compile(
    r"\[(?:redacted|REDACTED|private)\b|\\?\$|<|\{\{|%[A-Z(]|\*{3}|[xX]{3}|\.{3}|…|/|~/|\.{1,2}/"
)
_TYPES = frozenset(
    {"str", "string", "text", "bytes", "bool", "boolean", "int", "integer", "number", "float"}
    | {"any", "object", "dict", "list", "array", "varchar", "optional", "required", "unknown"}
)
# Names a password is written under and no rule reads: glued ("DBPASS", "dbpassword"), or short.
_OTHER_NAME = re.compile(
    r"(?i:(?<!by)(?<!com)(?<!sur)(?<!tres)(?<!over)(?<!_)(?<!^)pass(?:word|wd)?[0-9]{0,2}$"
    r"|(?:^|[_.\-])(?:pw|psw|pswd|passw|creds?)[0-9]{0,2}$)|[a-z]Pw$"
)
_MARKS = r"(?:\*{1,3}|_{1,2}|`|</(?:b|strong|em|i|code)>)"
_AFTER_LABEL = re.compile(rf"{_MARKS}{{1,2}}[ \t]*")
_MARKED_KEY = re.compile(
    rf"(?<![\w.])(?P<name>[^\W\d][\w.\-]{{0,80}}?)(?!\*\*){_MARKS}{{1,2}}[ \t]*[:=][ \t]*"
)
_BARE = re.compile(r"[^\s\"'\\,;(){}\[\]<>|`]+")
_CALL = re.compile(r"[A-Za-z][\w!@#%^&]{1,30}(?:\([0-9]{1,8}\)|\[[0-9]{1,8}\])")
_STRING = r"(?:\"(?P<a>[^\"\\\n]{1,200})\"|'(?P<b>[^'\\\n]{1,200})')"
_STRINGS = re.compile(_STRING)
_DEFAULTS = (
    # password: str = "x", password: Optional[str] = "x", password: str | None = "x"
    re.compile(
        r"[A-Za-z_][\w.]{0,40}(?:\[[^\]\n]{0,60}\])?(?:[ \t]*\|[ \t]*\w{1,20}){0,3}[ \t]*=[ \t]*"
        + _STRING
    ),
    # process.env.X || "x", args.x or "x"
    re.compile(r"[^\"'\n,;]{1,120}?(?:\|\||\?\?|\bor\b|\belse\b)[ \t]*" + _STRING),
    # a template's default filter
    re.compile(r"[\"']?\{\{[^{}\n\"']{0,100}?\bdefault\([ \t]*" + _STRING),
)
_CALL_ARGUMENTS = re.compile(r"(?:await[ \t]+)?[A-Za-z_][\w.]{0,80}\((?P<args>[^()\n]{0,200})\)")
_VARIABLE = re.compile(r"[A-Z][A-Z0-9_]*")
_PROSE = re.compile(
    r"(?i)(?<!\w)(?:password|passphrase|passcode|pin|secret|token|api[ _-]?key"
    r"|κωδικ[όο]ς(?:[ \t]πρ[όο]σβασης)?|συνθηματικ[όο])[ \t]+"
    r"(?:is|was|to|είναι|ήταν)[ \t]+[\"'`]?(?P<v>[^\s\"'`,;]{1,200})"
)
_COMMANDS = re.compile(
    r"(?:(?<!\w)login\b[^\n]{0,120}?[ \t]-p[ \t]+|[ \t]-storepass[ \t]+"
    r"|(?i:identified[ \t]+by|password)[ \t]+(?='))(?P<q>[\"']?)(?P<v>[^\s\"']{1,200})"
)
_URL_USER = re.compile(r"(?<![a-z])https?://(?P<v>[^\s:/@\"'<>$\[{%]{16,200})@")
_ROW = re.compile(r"^[ \t>→]*\|(?P<cells>[^\n]*)", re.MULTILINE)
_CELL_TRIM = " \t*`_\"'"
_KEY_WORD = re.compile(r"(?i)priv|secret|mnemonic|seed|(?<![a-z])key(?![a-z])")
_LINES_ABOVE = 400


def _is_mixed(value: str) -> bool:
    return (
        len(value) >= 6
        and any(c.isalpha() for c in value)
        and any(c.isdigit() or c in "!@#$%^&*?+~" for c in value)
    )


def _secret(name: str) -> bool:
    return redact._SECRET_NAME.search(name) is not None


def _visible(text: str, start: int, end: int) -> Optional[Tuple[int, int]]:
    """The span without the marks around it; None when it holds no value of its own."""
    while start < end and text[start] in "*`":
        start += 1
    while start < end and text[end - 1] in "*`.:!?" and end - start > 1:
        end -= 1
    value = text[start:end]
    if not value.strip() or _HIDDEN.match(value) or value.lower() in _TYPES:
        return None
    if redact._placeholder_value(value) or redact._PLACEHOLDER_RE.search(value):
        return None  # a reference or a mask, or already judged: a URL without its password
    return start, end


def _default(text: str, at: int, line_end: int) -> Optional[Tuple[int, int]]:
    """The string a line of code falls back to, for a value that starts with code at ``at``."""
    for pattern in _DEFAULTS:
        m = pattern.match(text, at, line_end)
        if m:
            return m.span("a" if m.group("a") is not None else "b")
    call = _CALL_ARGUMENTS.match(text, at, line_end)
    if call is None:
        return None
    last = None
    for m in _STRINGS.finditer(text, *call.span("args")):
        last = m.span("a" if m.group("a") is not None else "b")
    if last is None:
        return None
    value = text[slice(*last)]
    # The name of a variable or a field to read, not a value to fall back to.
    return None if _VARIABLE.fullmatch(value) or _secret(value) else last


def _value_after(text: str, at: int, shape: str) -> Iterator[Tuple[str, int, int]]:
    """The visible value at ``at``, just past a name and its separator, and its shape."""
    line_end = text.find("\n", at, at + _REACH)
    if line_end == -1:
        line_end = min(len(text), at + _REACH)
    marks = _AFTER_LABEL.match(text, at, line_end)
    if marks:
        at, shape = marks.end(), "markup"
    default = _default(text, at, line_end)
    if default:
        yield ("code-default", *default)
        return
    quoted = redact._quoted(text, at)
    if quoted:
        start, end = quoted
        if "\n" not in text[start:end]:
            yield shape, start, end
        return
    call = _CALL.match(text, at, line_end)
    if call:
        yield ("call", *call.span())
        return
    bare = _BARE.match(text, at, line_end)
    if bare and text[bare.end() : bare.end() + 1] not in ("(", "["):  # code otherwise
        yield (shape, *bare.span())


def _named(text: str) -> Iterator[Tuple[str, int, int]]:
    for pattern, shape in ((redact._KEY, "named"), (_MARKED_KEY, "markup")):
        for key in pattern.finditer(text):
            name = key.group("name")
            if _secret(name):
                yield from _value_after(text, key.end(), shape)
            elif _OTHER_NAME.search(name):
                for _, start, end in _value_after(text, key.end(), "other-name"):
                    if _is_mixed(text[start:end]):
                        yield "other-name", start, end


def _tables(text: str) -> Iterator[Tuple[str, int, int]]:
    if "|" not in text:
        return
    rows = list(_ROW.finditer(text))
    columns: List[int] = []  # under a secret's name in the table being read
    for i, row in enumerate(rows):
        if i == 0 or rows[i - 1].end() + 1 != row.start():
            columns = []
        cells, at = [], row.start("cells")
        for cell in row.group("cells").split("|"):
            cells.append((at, at + len(cell)))
            at += len(cell) + 1
        named = [n for n, (start, end) in enumerate(cells) if _names_secret(text[start:end])]
        following = rows[i + 1] if i + 1 < len(rows) else None
        if following and following.start() == row.end() + 1 and _rules_off(following):
            columns = named
            continue
        if _rules_off(row):
            continue
        for n in columns or [n + 1 for n in named]:
            if n < len(cells):
                start, end = cells[n]
                while start < end and text[start] in _CELL_TRIM:
                    start += 1
                while start < end and text[end - 1] in _CELL_TRIM:
                    end -= 1
                if not re.search(r"\s", text[start:end]):  # more than a word is a description
                    yield "table", start, end


def _rules_off(row: re.Match) -> bool:
    """Whether a row is the line under a table's header."""
    cells = row.group("cells")
    return "-" in cells and not cells.strip(" \t|:-")


def _names_secret(cell: str) -> bool:
    name = cell.strip(_CELL_TRIM)
    return 0 < len(name) <= 60 and _secret(name.replace(" ", "_"))


def _elsewhere(text: str) -> Iterator[Tuple[str, int, int]]:
    for m in redact._FLAG.finditer(text):
        if _secret(m.group("name")):
            word = redact._BARE_TIGHT.match(text, m.end())
            if word and not text.startswith("-", m.end()):
                yield ("flag", *word.span())
    for m in _COMMANDS.finditer(text):
        yield ("flag", *m.span("v"))
    for m in _PROSE.finditer(text):
        if _is_mixed(m.group("v")):
            yield ("prose", *m.span("v"))
    for m in _URL_USER.finditer(text):
        yield ("url-user", *m.span("v"))
    for m in redact._HEX_KEY.finditer(text):
        above = text[max(0, m.start() - _LINES_ABOVE) : m.start()].split("\n")[:-1][-2:]
        if any(_KEY_WORD.search(line) for line in above):
            yield ("hex-context", *m.span())


def _bare_runs(text: str) -> Iterator[Tuple[str, int, int]]:
    for start, end in redact.unhinted_runs(text):
        yield "random-run", start, end


def suspects(text: str) -> List[Suspect]:
    """The visible values of ``text``, already redacted, that stand in a secret's place. A value
    counts once, under the first shape that finds it."""
    found: Dict[int, Suspect] = {}
    for rule in (_named, _tables, _elsewhere, _bare_runs):
        for shape, start, end in rule(text):
            span = _visible(text, start, end)
            if span and span[0] not in found:
                found[span[0]] = Suspect(shape, *span, _is_mixed(text[slice(*span)]))
    return [found[start] for start in sorted(found)]
