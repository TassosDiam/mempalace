"""Personal data that is known only with a word beside it: a row of digits or a date is most often
something else, and "ΑΦΜ" or "born" before it says what it is.

A :class:`Form` is one such kind. What has the form of one country is in
:mod:`mempalace.personal.countries`; here are a date of birth and a place on the map, which have none,
and how a form is looked for. The value is found first and its word then, because few values have one.
"""

from __future__ import annotations

import bisect
import re
from typing import Callable, List, NamedTuple, Pattern, Tuple

from .contact import BLANK, Places
from .reading import Reading, fold

AWAY = 40  # as far before a value its word can be, on the same line
MARK = rf"[{BLANK}._\-/()]"  # between two digits of a number
NOT_IN_A_WORD = r"(?<![^\W_])"
ENDS = r"(?![^\W_]|\.[0-9])"


class Form(NamedTuple):
    """``find`` gives what can be one, with no look at the words. ``words`` are in small letters
    without accents. ``digits`` is how many a whole one has, and ``part`` is what the beginning of one
    begins with. One that ``is_rare`` matches looks like few other things: where a piece of a drawer
    begins with it, it is taken without its word, which can be in the piece before."""

    country: str  # as in ``personal_countries``; "" when it is of none
    kind: str
    words: Pattern[str]
    find: Callable[[str], Places]
    digits: int
    is_rare: Pattern[str] = re.compile("")
    part: Pattern[str] = re.compile("")


def words(*some: str) -> Pattern[str]:
    """One of ``some`` by itself. A letter of another alphabet beside it is of something else."""
    greek = "|".join(word for word in some if "α" <= word[0] <= "ω")
    latin = "|".join(word for word in some if not "α" <= word[0] <= "ω")
    own = [rf"(?<![a-z])(?:{latin})(?![a-z])"] if latin else []
    own += [rf"(?<![α-ω])(?:{greek})(?![α-ω])"] if greek else []
    return re.compile("|".join(own))


_NUMBER = re.compile(r"[0-9](?:[^\n0-9]{0,2}[0-9]){2,}")  # each value has one
_AROUND = 2 * AWAY  # its word and the day before a year, or what is behind a latitude


def around_numbers(reading: Reading) -> Reading:
    """What is near a number in ``reading``, each part on a line of its own. Most of a text is not,
    and so no form has to go over all of it."""
    text, back = reading
    parts: List[List[int]] = []
    for m in _NUMBER.finditer(text):
        begins, ends = max(0, m.start() - _AROUND), m.end() + _AROUND
        if parts and begins <= parts[-1][1]:
            parts[-1][1] = ends
        else:
            parts.append([begins, ends])
    here, length = [], 0  # where each part begins in what is given
    for begins, ends in parts:
        here.append(length)
        length += min(ends, len(text)) - begins + 1

    def back_from_part(place: int) -> int:
        i = bisect.bisect_right(here, place) - 1
        return back(parts[i][0] + place - here[i])

    return "\n".join(text[begins:ends] for begins, ends in parts), back_from_part


def places(form: Form, text: str, alone: bool = False) -> Places:
    """Each value of ``form`` that has its word, and the same value wherever else it is in ``text``.
    Not that one with ``alone``, for a text that is cut: its word can be in another piece."""
    found = list(form.find(text))
    with_word = [(a, b) for a, b in found if _has_its_word(form, text, a)]
    if alone:
        yield from with_word
        return
    known = {_plain(text[a:b]) for a, b in with_word}
    for start, end in found if known else ():
        if _plain(text[start:end]) in known:
            yield start, end


def _plain(value: str) -> str:
    return re.sub(r"[\W_]", "", value).upper()


_BIG_LETTER = re.compile(r"(?<=[a-zα-ω])(?=[A-ZΑ-Ω])")  # "customerPhone"
_REST_OF_A_WORD = re.compile(r"[^\W_]+")
# "[PHONE_3f9ac001]" says nothing of the next number. Its bracket can be just before the 40.
_STAND_IN = re.compile(r"[A-Z]+(?=_[0-9a-f]{8}\])")


def _has_its_word(form: Form, text: str, start: int) -> bool:
    return any(form.words.search(before) for before in _before(text, start))


def _before(text: str, start: int) -> Tuple[str, str]:
    """Where the word of a value at ``start`` can be, in small letters without accents: as it is, and
    with what a big letter begins as a word of its own."""
    begins = max(0, start - AWAY)
    line = text.rfind("\n", begins, start) + 1
    before = text[line or begins : start]
    if not line and begins and text[begins - 1].isalnum():
        before = _REST_OF_A_WORD.sub("", before, count=1) if before[:1].isalnum() else before
    before = _STAND_IN.sub("", before)
    return fold(before), fold(_BIG_LETTER.sub("_", before))


# ── What was cut ─────────────────────────────────────────────────────────

_LEAST = 4  # digits
_BETWEEN = rf"[{BLANK}.,_\-/()]{{0,2}}"
_TAIL = re.compile(rf"{NOT_IN_A_WORD}[0-9](?:{_BETWEEN}[0-9])*{_BETWEEN}\Z")
_APART = re.compile(rf"(?:\A\w*[^\w]{{0,4}}|[{BLANK}_])\Z")  # also behind the rest of its word
_STANDS_APART = re.compile(rf"[^\w\s]{{0,2}}(?:[{BLANK}]|\Z)")
_LETTERS = re.compile(rf"{NOT_IN_A_WORD}[A-ZΑ-Ω]{{1,3}}[ \-]?\Z")


def _is_next_to_its_word(form: Form, text: str, start: int) -> bool:
    """Whether no other value is between the two: a year behind a number is no part of another."""
    for before in _before(text, start):
        ends = max((m.end() for m in form.words.finditer(before)), default=None)
        if ends is not None and re.search(r"[0-9\]]", before[ends:]) is None:
            return True
    return False


def cut_places(form: Form, text: str) -> Places:
    """The beginning of one that ``text`` ends with, behind its word, and a whole one that is so near
    the beginning that its word can be missing. The end of one has no word, and no form."""
    m = _TAIL.search(text, max(0, len(text) - AWAY))
    if m is not None and _LEAST <= len(re.findall("[0-9]", m.group())) < form.digits:
        # The letters before it are of a paper, or are the word itself.
        letters = _LETTERS.search(text, max(0, m.start() - 4), m.start())
        for start in (letters.start() if letters else m.start(), m.start()):
            if form.part.match(m.group()) and _is_next_to_its_word(form, text, start):
                yield start, len(text)
                break
    line = text[: 2 * AWAY].partition("\n")[0]
    for start, end in form.find(line):
        apart = _APART.search(line[:start]) and _STANDS_APART.match(line, end)
        if start < AWAY and apart and form.is_rare.search(line, start, end):
            yield start, end


# ── A date of birth ──────────────────────────────────────────────────────

_MONTHS = (
    r"(?:(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?"
    r"|(?:ιαν|φεβ|μαρ|απρ|μαι|ιουν|ιουλ|αυγ|σεπ|οκτ|νοε|δεκ)[α-ω]*\.?)"
)
_DAY, _MONTH = r"(?:0?[1-9]|[12][0-9]|3[01])", r"(?:0?[1-9]|1[0-2])"
_YEAR = re.compile(r"(?:19|20)[0-9]{2}(?<![0-9].{4})(?![0-9])")
_AFTER_A_YEAR = re.compile(
    rf"([/._\-]){_MONTH}\1{_DAY}(?!(?!T[0-9]{{2}}:)[^\W_]|[/.\-][0-9])"  # with its time in JSON
)
_BEFORE_A_YEAR = re.compile(
    rf"(?<![^\W_])(?<![0-9][/.\-])(?:(?:{_DAY}([/._\-]){_MONTH}\1|{_MONTH}([/._\-]){_DAY}\2)"
    rf"|{_DAY}(?:st|nd|rd|th|η|ης)?[ _]{_MONTHS},?[ _]|{_MONTHS}[ _]{_DAY}(?:st|nd|rd|th)?,?[ _])\Z"
)


_SHORT_YEAR = re.compile(
    rf"[0-9](?<![^\W_].)(?<![0-9][/.\-].)(?:(?<=0)[1-9]|(?<=[12])[0-9]|(?<=3)[01])?([/.\-]){_MONTH}\1[0-9]{{2}}(?![^\W_]|[/.\-][0-9])"
)


def _dates(text: str) -> Places:
    for m in _SHORT_YEAR.finditer(text):
        yield m.span()
    for m in _YEAR.finditer(text):
        start, end = m.span()
        behind = _AFTER_A_YEAR.match(text, end)
        if behind is not None:
            if not (start and (text[start - 1].isalnum() or text[start - 1] in "/.-")):
                yield start, behind.end()
            continue
        if text[start - 1 : start] not in (*"/._- ",) or text[end : end + 1].isalpha():
            continue
        before = _BEFORE_A_YEAR.search(fold(text[max(0, start - 20) : start]))
        if before is not None:
            yield start - len(before.group()), end


# ── A place on the map ───────────────────────────────────────────────────

_SECOND = re.compile(
    rf"\.[0-9]{{4,15}}(?:[{BLANK}_]{{0,2}},[{BLANK}_]{{0,2}}|__|[{BLANK}])-?[0-9]{{1,3}}\.[0-9]{{4,15}}{ENDS}"
)
_FIRST = re.compile(r"(?<![^\W_])(?<![.\-])-?[0-9]{1,2}\Z")
_LAT, _LON = r"lat(?:itude)?", r"(?:lng|lon(?:g(?:itude)?)?)"
_IS = r"[\"']?(?:\s{0,2}[:=]\s{0,2}|\s)[\"']?(-?[0-9]{1,3}\.[0-9]{3,15})" + ENDS
_A_NAME = re.compile(r"[lL](?<![A-Za-z].)(?:[aA][tT]|[oO][nN]|[nN][gG])")
_BY_NAME = re.compile(
    rf"(?:{_LAT}{_IS}[^0-9]{{1,40}}?(?<![a-z]){_LON}{_IS}"
    rf"|{_LON}{_IS}[^0-9]{{1,40}}?(?<![a-z]){_LAT}{_IS})",
    re.I,
)


def _points(text: str) -> Places:
    for m in _SECOND.finditer(text):
        first = _FIRST.search(text, max(0, m.start() - 4), m.start())
        if first is not None:
            lat, lon = re.findall(r"-?[0-9.]+", text[first.start() : m.end()])
            if abs(float(lat)) <= 90 and abs(float(lon)) <= 180:
                yield first.start(), m.end()
    last = 0
    for name in _A_NAME.finditer(text):
        m = _BY_NAME.match(text, name.start()) if name.start() >= last else None
        if m is None:
            continue
        last = m.end()
        for group in (1, 2, 3, 4):
            if m[group] and abs(float(m[group])) <= 180:
                yield m.span(group)


FORMS: Tuple[Form, ...] = (
    Form(
        *("", "birth"),
        words(
            *(r"γεννηθ\w*", r"γεννησ\w*", r"γεννημεν\w*", r"γενεθλ\w*", r"γεν\.?"),
            *("dob", r"d\.o\.b", r"birth(?:_?days?|_?date|s|_?year)?", "born", "dateofbirth"),
        ),
        _dates,
        digits=8,
        # A later one is most often of something else.
        is_rare=re.compile(r"(?:19[2-9]|200|201(?=[0-2]))[0-9](?![0-9])"),
    ),
    Form(
        *("", "place"),
        re.compile(
            words(
                *(r"συντεταγμ\w*", r"γεωγραφικ\w*", "στιγμα", r"θεσ(?:η|εισ)", r"τοποθεσι\w*"),
                *("gps", "geo", r"geo_?location"),
                *("location", r"coords?", r"coordinates?", r"maps?", r"lat(?:itude)?", "lng"),
                r"lon(?:g|gitude)?",
            ).pattern
            + r"|(?:/@|[?&](?:q|ll)=)\Z"  # so the address of a map has it
        ),
        _points,
        digits=99,
        is_rare=re.compile(","),
        part=re.compile(r"[0-9]{1,3}\.[0-9]{3}"),
    ),
)
