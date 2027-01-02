"""The user's own list: names, accounts, machines and whatever else has no form of its own.

An entry holds the forms that one person or thing is written in. A form is found by its words, in
any case and with or without accents. What stands between two of its words is also an underscore, a
hyphen or a dot, as in the name of a file or a folder. A Greek name is found in its other cases too.
A form with "=" before it is found only as it is spelled, for a name that is also a word.

The stand-in says which form it stands for, ``PERSON_1`` the first and ``PERSON_1.2`` the second, so
that what comes back is what was there.
"""

from __future__ import annotations

import re
import unicodedata
from typing import (
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Pattern,
    Sequence,
)

from .reading import WORD, WORD_ENDS, WORD_STARTS, Reading, fold, readings
from .spans import Hit

EXACT = "="
ACCOUNT = "ACCOUNT"
STAND_IN = re.compile(r"\[([A-Z]+_[0-9a-f]+)(?:\.[0-9]+)?\]")

_APOSTROPHE = re.compile("['’]")
IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
# A blank of a form in a text: a break can be followed by any number of blanks.
_BLANK = r"(?:\s+|[\s_.-]{1,3})"
_JOINT = r"[_.-]{1,3}"  # what a tool puts in the place of any other mark
# What stands between two words of a form in the name of a wing, a room or an entity.
_IN_A_NAME = r"[\W_]{1,3}"

# The endings of a Greek name, by the one that the form has, without accents.
_ENDINGS = (
    ("οσ", "(?:οσ|ου|ο|ε)"),
    ("ησ", "ησ?"),
    ("ασ", "ασ?"),
    ("η", "ησ?"),
    ("α", "ασ?"),
    ("ω", "ωσ?"),
)
_CUT = ("οσ", "ου", "ησ", "ασ", "ωσ", "ο", "ε", "η", "α", "ω")
_GREEK = re.compile("[α-ω]+")

_FORGE = re.compile(r"(?<![\w-])(?:(?:github|gitlab)\.com|(?:codeberg|bitbucket)\.org)[:/]\Z")
# A text can be read twice on its way out. An owner that is still there before a stand-in was seen to be
# one the first time, when the name behind it could be read.
_REPOSITORY = re.compile(rf"/(?:{STAND_IN.pattern}|[\w.-]+(?![\w/.-]))")


class _Row(NamedTuple):
    name: str
    form: str
    folded: str
    first: str  # its first word
    first_folded: str
    lead: str  # the marks before the first word
    exact: bool
    account: bool
    in_text: Pattern
    in_name: Pattern


_Table = Dict[str, List[_Row]]


def stand_in(entry: str, number: int) -> str:
    """The stand-in of form ``number`` of ``entry``, counted from 1, without brackets."""
    return entry if number == 1 else f"{entry}.{number}"


def spelled(form: str) -> str:
    """``form`` without the "=" that says how it is found."""
    return form[len(EXACT) :] if form.startswith(EXACT) else form


def stem(word: str) -> str:
    """What the cases of a Greek name share; any other word is itself."""
    if len(word) > 2 and _GREEK.fullmatch(word):
        for ending in _CUT:
            if word.endswith(ending):
                return word[: -len(ending)] + "*"
    return word


def _same(word: str) -> str:
    return word


def _word(word: str, exact: bool) -> str:
    if not exact and len(word) > 3 and _GREEK.fullmatch(word):
        for ending, others in _ENDINGS:
            if word.endswith(ending):
                return re.escape(word[: -len(ending)]) + others
    return re.escape(word)


def _mark(mark: str) -> str:
    if _APOSTROPHE.match(mark):
        return "['’]"
    return r"\s*" if mark.isspace() else re.escape(mark)


def _between(marks: str, address: bool, exact: bool) -> str:
    if address:
        return "[._-]"
    if marks.isspace():
        return _BLANK
    there = "".join(map(_mark, marks))
    return there if exact else f"(?:{there}|{_JOINT})"


def _pattern(text: str, exact: bool, name: bool) -> Pattern:
    """``text``, a form from its first word on."""
    address = bool(IPV4.fullmatch(text))
    out: List[str] = []
    at = 0
    for m in WORD.finditer(text):
        if out:
            out.append(_IN_A_NAME if name else _between(text[at : m.start()], address, exact))
        out.append(_word(m.group(), exact))
        at = m.end()
    out.append(WORD_ENDS)
    if text[at:] and not name:
        last = "".join(map(_mark, text[at:]))
        out.append(last if exact else f"(?:{last})?")
    return re.compile("".join(out))


def _row(name: str, form: str, account: bool) -> Optional[_Row]:
    exact = form.startswith(EXACT)
    form = unicodedata.normalize("NFC", spelled(form))
    first = WORD.search(form)
    if first is None:
        return None
    folded = fold(form)
    begins, ends = first.span()
    return _Row(
        name=name,
        form=form,
        folded=folded,
        first=form[begins:ends],
        first_folded=folded[begins:ends],
        lead=form[:begins] if exact else folded[:begins],
        exact=exact,
        account=account,
        in_text=_pattern((form if exact else folded)[begins:], exact, name=False),
        in_name=_pattern(folded[begins:], exact, name=True),
    )


class Listed:
    """The forms of a list, by the first word of each: a pattern with all of them in it takes
    seconds where this takes milliseconds."""

    def __init__(self, entries: Mapping[str, Sequence[str]]):
        self._forms: Dict[str, str] = {}
        self._in_any_case: _Table = {}
        self._as_spelled: _Table = {}
        self._as_spelled_folded: _Table = {}
        for entry, forms in entries.items():
            for number, form in enumerate(forms, 1):
                name = stand_in(entry, number)
                row = _row(name, form, account=entry.partition("_")[0] == ACCOUNT)
                if row is None:
                    continue
                self._forms[name] = spelled(form)
                if row.exact:
                    self._as_spelled.setdefault(row.first, []).append(row)
                    self._as_spelled_folded.setdefault(row.first_folded, []).append(row)
                else:
                    self._in_any_case.setdefault(stem(row.first_folded), []).append(row)
                # The knowledge graph gave "O'Brien" the id "obrien", and keeps the ids it gave.
                without = _APOSTROPHE.sub("", form)
                row = _row(name, without, row.account) if without != form else None
                if row is not None:
                    self._as_spelled_folded.setdefault(row.first_folded, []).append(row)

    def form(self, name: str) -> Optional[str]:
        """What the stand-in ``name``, without brackets, stands for, as it was written in the list."""
        return self._forms.get(name)

    def hits(
        self, text: str, names: bool = False, reads: Optional[Iterable[Reading]] = None
    ) -> Iterator[Hit]:
        """Every form in ``text``, also where two overlap (:func:`mempalace.personal.spans.widest`).
        ``reads`` are its :func:`~mempalace.personal.reading.readings`, where the caller has them.

        With ``names`` the text is the name of a wing, a room, an agent or an entity, where the tools
        change case and marks: a form with "=" is found in every case, and any mark can stand
        between two words."""
        if not self._forms:
            return
        for read, back in reads or readings(text):
            low = fold(read)
            # The words of each table, with what its keys are made of them by.
            exact = (low, self._as_spelled_folded) if names else (read, self._as_spelled)
            tables = (low, self._in_any_case, stem), (*exact, _same)
            for source, table, key in tables:
                for start, end, row in _found(source, table, key, names):
                    if row.account and not names and _names_a_repository(read, start, end):
                        continue
                    there = read[start:end]
                    rank = 0 if there == row.form else 1 if fold(there) == row.folded else 2
                    yield Hit(back(start), back(end), row.name, rank)


def _found(source: str, table: _Table, key: Callable[[str], str], names: bool):
    """(start, end, row) for every row of ``table`` that stands in ``source``."""
    if not table:
        return
    first = {word for word in set(WORD.findall(source)) if key(word) in table}
    if not first:
        return
    words = "|".join(map(re.escape, first))
    for m in re.finditer(f"{WORD_STARTS}(?:{words}){WORD_ENDS}", source):
        for row in table[key(m.group())]:
            hit = (row.in_name if names else row.in_text).match(source, m.start())
            if hit is None:
                continue
            # The marks before the first word are taken with it where they stand.
            led = source.endswith(row.lead, 0, m.start())
            if not led and row.exact and not names:
                continue
            start = m.start() - len(row.lead) if led else m.start()
            yield start, hit.end(), row


def _names_a_repository(text: str, start: int, end: int) -> bool:
    """Whether the account at this place is the owner in ``owner/name``, or follows the address of
    a forge: an agent needs it there, and can read it there anyway."""
    if _FORGE.search(text[max(0, start - 20) : start]):
        return True
    before = text[start - 1 : start] if start else ""
    alone = not before or not (before.isalnum() or before in "/_@.~-")
    return alone and _REPOSITORY.match(text, end) is not None
