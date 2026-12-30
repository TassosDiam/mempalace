"""Secrets the user already knows, counted in the transcripts before and after redaction.

This is the only measure of a leak with something true to compare against: the user names files
that hold secrets (``.env``, ``~/.netrc``), and the check counts where their values stand in the
transcripts and where they still stand once redacted. The values are held in memory while the
check runs, as the transcripts are; they are not written or printed.
"""

from __future__ import annotations

import collections
import json
import re
from typing import Any, Counter, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from .. import fsio, redact

_MIN_LENGTH, _MIN_DISTINCT = redact._ENV_MIN_LENGTH, redact._ENV_MIN_DISTINCT
_HALF_FROM = 16  # a shorter value has halves too short to tell from other text
_PAIR = re.compile(
    r"[ \t]*(?:export[ \t]+|-[ \t]+)?[\"']?(?P<name>[A-Za-z_][\w.\-]{0,80})[\"']?[ \t]*[=:][ \t]*"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s=].*?|)[ \t]*,?(?:[ \t]+#.*)?"
)
_NETRC = re.compile(r"(?:^|\s)password\s+(\S+)")
_NETRC_LINE = re.compile(r"(?:machine|default|login|password|account|macdef)\b.*")
_BASE64 = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?:[A-Za-z0-9]{4})+[A-Za-z0-9]{3}=")
_KEY_MARKER = re.compile(r"-----(?:BEGIN|END) [^-]+-----")
_PGPASS = re.compile(r"[^:\s]+:(?:\d+|\*):[^:]*:[^:]*:(?P<value>.+)")
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/]*:(?P<value>[^\s]+)@", re.IGNORECASE)
_PLAIN = re.compile(
    r"[a-z]{1,15}|[A-Z]{1,15}|[A-Z]?[a-z]{1,15}|[0-9.,:\- ]*|(?:~|\.{1,2})?/.*|[A-Za-z]:\\.*"
)
_NO_SECRET = re.compile(r"\w+://.*|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+(?::[0-9]+)?|[A-Za-z_\- ]*")


def _json_pairs(value: Any, name: str = "") -> Iterator[Tuple[str, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _json_pairs(item, str(key))
    elif isinstance(value, list):
        for item in value:
            yield from _json_pairs(item, name)
    elif isinstance(value, str):
        yield name, value


def _pairs(text: str) -> Tuple[List[Tuple[Optional[str], str]], int]:
    """The values in a file of secrets, each with its name, None for one that has none, and how
    many lines were not understood. A line with blanks is a value in a list of values; beside
    names it can as well be the rest of something else, and then it is only counted."""
    if text.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if data is not None:
            return list(_json_pairs(data)), 0
    pairs: List[Tuple[Optional[str], str]] = [(None, m.group(1)) for m in _NETRC.finditer(text)]
    named, with_blanks = bool(pairs), []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        pgpass, pair = _PGPASS.fullmatch(line), _PAIR.fullmatch(line)
        if pgpass:
            named = True
            pairs.append((None, pgpass.group("value")))
        elif pair:
            name, value = pair.group("name"), pair.group("value")
            if value[:1] in ("'", '"') and value[-1] == value[0]:
                value = value[1:-1]
            if not value and (len(name) >= 20 or _BASE64.fullmatch(line)):
                name, value = None, line  # a line of base64 that ends in one "="
            named = named or name is not None
            pairs.append((name, value))
        elif _KEY_MARKER.fullmatch(line) or (named and _NETRC_LINE.fullmatch(line)):
            continue  # a line of the format, with no value of its own
        elif re.search(r"\s", line):
            with_blanks.append(line)
        elif not line.endswith(":"):
            pairs.append((None, line))
    if named:
        return pairs, len(with_blanks)
    return [*pairs, *((None, line) for line in with_blanks)], 0


def _worth_finding(name: Optional[str], value: str) -> bool:
    """Whether a value is long and particular enough that finding it says something. One whose
    name says nothing must also not read as an address or as words."""
    if len(value) < _MIN_LENGTH or len(set(value)) < _MIN_DISTINCT or _PLAIN.fullmatch(value):
        return False
    if name is None or redact._SECRET_NAME.search(name) or redact._env_secret_name(name):
        return True
    return _NO_SECRET.fullmatch(value) is None


class KnownSecrets(NamedTuple):
    """The values to look for, how many of the files' values were too plain to look for, and how
    many of their lines were not understood."""

    values: Tuple[str, ...]
    skipped: int
    not_understood: int

    @classmethod
    def read(cls, paths: Sequence[str]) -> KnownSecrets:
        values: Dict[str, None] = {}
        skipped = not_understood = 0
        for path in paths:
            text, _, _ = fsio.read_source_text(path, max_bytes=50_000_000)
            pairs, lines = _pairs(text)
            not_understood += lines
            for name, value in pairs:
                url = _URL_PASSWORD.match(value)
                if url:
                    value = url.group("value")
                if not value:
                    continue
                if _worth_finding(name, value):
                    values[value] = None
                else:
                    skipped += 1
        return cls(tuple(sorted(values, key=len, reverse=True)), skipped, not_understood)

    def numbers(self) -> Dict[str, Any]:
        """What was made of the files, for a report."""
        return {
            "values": len(self.values),
            "skipped": self.skipped,
            "not_understood": self.not_understood,
        }

    def _forms(self, text: str, halves: bool = False) -> Dict[str, int]:
        """What of the values stands in ``text``, as written and as JSON writes it, each with its
        value's number; the longest first, so a value inside another is not counted for it."""
        forms: Dict[str, int] = {}
        for i, value in enumerate(self.values):
            parts = [value]
            if halves:
                middle = len(value) // 2
                parts = [value[:middle], value[middle:]] if len(value) >= _HALF_FROM else []
            for part in parts:
                for form in (
                    part,
                    json.dumps(part)[1:-1],
                    json.dumps(part, ensure_ascii=False)[1:-1],
                ):
                    if form in text:
                        forms.setdefault(form, i)
        return dict(sorted(forms.items(), key=lambda item: -len(item[0])))

    def _sub(self, forms: Dict[str, int], replace, text: str) -> str:
        if not forms:
            return text
        return re.sub("|".join(map(re.escape, forms)), replace, text)

    def count(self, text: str, halves: bool = False) -> Counter[int]:
        """How often each value stands in ``text`` whole, or with ``halves`` how often one half of
        it stands there without the other."""
        times: Counter[int] = collections.Counter()
        if halves:
            text = self._sub(self._forms(text), lambda m: "\n", text)
        forms = self._forms(text, halves)

        def note(m: re.Match) -> str:
            times[forms[m.group(0)]] += 1
            return m.group(0)

        self._sub(forms, note, text)
        return times

    def hide(self, text: str) -> str:
        """``text`` without any of the values, for a sample line."""
        text = self._sub(self._forms(text), lambda m: "<known secret>", text)
        return self._sub(self._forms(text, True), lambda m: "<half a known secret>", text)


def compare(known: KnownSecrets, before: str, after: str) -> Dict[str, Counter[int]]:
    """The values found in one text, left whole in it once redacted, and left there by half."""
    found = known.count(before)
    if not found:
        return {}
    half = known.count(after, halves=True)
    half.subtract(known.count(before, halves=True))  # a half that stood alone from the start
    return {"found": found, "whole": known.count(after), "half": +half}


def rows(known: KnownSecrets, results: List[Dict[str, Counter[int]]]) -> Dict[str, Any]:
    report = known.numbers()
    for name in ("found", "whole", "half"):
        times: Counter[int] = collections.Counter()
        files = 0
        for result in results:
            counted = result.get(name)
            if counted:
                times.update(counted)
                files += 1
        report[name] = {"values": len(times), "times": sum(times.values()), "files": files}
    return report
