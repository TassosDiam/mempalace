"""The numbers that a country gives its people, in the form that they have there.

Each is known with a word beside it (:mod:`mempalace.personal.worded`), in the language of the country
and in English. ``COUNTRIES`` has the forms of each by its code of two letters, and
``personal_countries`` in ``config.json`` says which are looked for; without it all are. Another
country is another entry, and needs nothing else.
"""

from __future__ import annotations

import datetime
import re
from typing import Callable, Dict, Tuple

from .contact import BLANK, Places
from .numbers import luhn
from .phones import is_a_decimal, is_made_up
from .worded import ENDS, MARK, NOT_IN_A_WORD, Form, words

# ── Greece ───────────────────────────────────────────────────────────────

# Every pattern here begins with a digit, which is looked for fast, and looks back from there.
_PHONE = re.compile(
    rf"[236](?<![^\W_].)(?:(?<=3)0{MARK}?(?:69|2[1-8])|(?<=6)9|(?<=2)[1-8])(?:{MARK}{{0,2}}[0-9]){{8}}{ENDS}"
)
_IN_A_DECIMAL = re.compile(r"[0-9][.,]\Z")


def _phones(text: str) -> Places:
    for m in _PHONE.finditer(text):
        start, end = m.span()
        written = m.group()
        if _IN_A_DECIMAL.search(text, max(0, start - 2), start) or is_a_decimal(written):
            continue
        if is_made_up(re.sub("[^0-9]", "", written)):
            continue
        if ")" in written and "(" not in written and text[start - 1 : start] == "(":
            start -= 1
        yield start, end


# The last nine are the number. With three characters before them it is a personal number.
_NINE = re.compile(rf"[0-9](?<![0-9].)[0-9]{{8,11}}{ENDS}")
_BEFORE_NINE = re.compile(r"(?<![^\W_])(?<![0-9][.,])([A-ZΑ-Ω0-9]{3}|EL|GR|)\Z", re.I)


_THREES = re.compile(
    rf"[0-9](?<![^\W_].)(?<![0-9][.,\- ].)[0-9]{{2}}([{BLANK}.\-])[0-9]{{3}}\1[0-9]{{3}}{ENDS}"
)


def _afms(text: str) -> Places:
    """A tax number, and the personal number that is made of it."""
    for m in _NINE.finditer(text):
        start = m.end() - 9
        before = _BEFORE_NINE.search(text, max(0, start - 5), start)
        if before is not None and is_afm(text[start : m.end()]):
            yield start - (3 if len(before[1]) == 3 else 0), m.end()
    for m in _THREES.finditer(text):
        if is_afm(re.sub("[^0-9]", "", m.group())):
            yield m.span()


def is_afm(digits: str) -> bool:
    total = sum(int(digit) << (8 - place) for place, digit in enumerate(digits[:8]))
    return total > 0 and total % 11 % 10 == int(digits[8])


_ELEVEN = re.compile(
    rf"[0-3](?<![^\W_].)[0-9][01][0-9]{{3}}[{BLANK}\-_]?[0-9]{{5}}{ENDS}",
)


def _amkas(text: str) -> Places:
    """A number of social security: the day of birth, and five digits of which the last is a check."""
    for m in _ELEVEN.finditer(text):
        digits = re.sub("[^0-9]", "", m.group())
        if luhn(digits) and _is_a_day(digits):
            yield m.span()


def _is_a_day(digits: str) -> bool:
    day, month, year = int(digits[:2]), int(digits[2:4]), int(digits[4:6])
    for century in (1900, 2000):
        try:
            datetime.date(century + year, month, day)
            return True
        except ValueError:
            pass
    return False


# The letters of a plate are those that Greek and Latin share. The others have any, in either.
_SHARED = "ABEZHIKMNOPTYXΑΒΕΖΗΙΚΜΝΟΡΤΥΧ"


def _papers(letters: str, how_many: str, digits: str) -> Callable[[str], Places]:
    """What finds so many ``letters`` and then ``digits``. The letters can be small ones, but not with
    a blank behind them: "the plate is 4821"."""
    any_case = letters + letters.lower()
    number = re.compile(
        rf"[0-9](?:(?<=[{any_case}].)|(?<=[{any_case}][_\-].)|(?<=[{letters}][{BLANK}].)){digits}{ENDS}"
    )
    before = re.compile(
        rf"{NOT_IN_A_WORD}(?:[{letters}]{{{how_many}}}[{BLANK}]|[{any_case}]{{{how_many}}}[_\-]?)\Z"
    )

    def find(text: str) -> Places:
        for m in number.finditer(text):
            begins = before.search(text, max(0, m.start() - 5), m.start())
            if begins is not None:
                yield begins.start(), m.end()

    return find


_cards = _papers("A-ZΑ-Ω", "1,2", "[0-9]{5}")
_passports = _papers("A-ZΑ-Ω", "2", "[0-9]{6}")
_plates = _papers(_SHARED, "3", "(?<!0)[0-9]{2,3}")


COUNTRIES: Dict[str, Tuple[Form, ...]] = {
    "GR": (
        Form(
            *("GR", "phone"),
            words(
                *(r"τηλ(?:εφων\w*)?", r"κιν(?:ητ\w*)?", "φαξ", r"σταθ(?:ερ\w*)?", r"τ\s?[.:]"),
                *(r"(?:tele)?phones?(?:_?(?:no|numbers?))?", r"mobile(?:_?(?:no|number|phone))?"),
                *(
                    r"cell(?:_?phone)?",
                    "mob",
                    r"contact[ _]?(?:no|number)",
                    r"t\s?[.:]",
                    "tel",
                    "fax",
                ),
                *("whatsapp", "viber", "sms", "msisdn"),
            ),
            _phones,
            digits=10,
            part=re.compile("69|2[1-8]|30"),
        ),
        Form(
            *("GR", "afm"),
            words(
                *(r"α\.?\s?φ\.?\s?μ", r"φορολογικ\w*\s+μητρω\w*", r"προσωπικ\w*\s+αριθμ\w*"),
                *(r"π\.\s?α", "afm", "vat", "tin", "vies"),
                *(r"(?:vat|tax|taxpayer)[ _\-]?(?:id|no|number)", r"personal[ _\-]number"),
            ),
            _afms,
            digits=9,
        ),
        Form(
            *("GR", "amka"),
            words(r"α\.?μ\.?κ\.?α", "amka", "ssn", r"social[ _\-]?security"),
            _amkas,
            digits=11,
            part=re.compile("[0-3][0-9][01]"),
        ),
        Form(
            *("GR", "idcard"),
            words(
                *(r"ταυτ(?:οτητ\w*)?", r"α\.?δ\.?τ", "adt"),
                r"(?:identity|id)[ _\-]?(?:card|number|no)",
            ),
            _cards,
            digits=6,
        ),
        Form(
            *("GR", "passport"),
            words(r"διαβ(?:ατηρι\w*)?", r"passport(?:_?(?:no|number))?"),
            _passports,
            digits=7,
        ),
        Form(
            *("GR", "plate"),
            words(
                *(r"πινακιδ\w*", r"κυκλ(?:οφοριασ)?", r"οχημα\w*", r"αυτοκινητ\w*"),
                r"(?:license_?|licence_?|number_?)?plates?",
                *("registration", r"(?:car|vehicle)_?(?:reg)?"),
            ),
            _plates,
            digits=4,
        ),
    ),
}

FORMS = tuple(form for forms in COUNTRIES.values() for form in forms)
