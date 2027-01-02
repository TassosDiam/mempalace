"""Numbers of a bank, which say by their check digits that they are one: an IBAN and a card.

As in :mod:`mempalace.personal.contact`, each function gives where in a text they stand, and ``names``
says that the tools can have written it.
"""

from __future__ import annotations

import functools
import re
from typing import Iterator, Match, Optional, Pattern

from .contact import BLANK, Places

_IN_TEXT = rf"[{BLANK}_\-]"
_IN_A_NAME = rf"[{BLANK}._\-]"

# ── IBAN ─────────────────────────────────────────────────────────────────

LENGTHS = {
    **{"AD": 24, "AE": 23, "AL": 28, "AT": 20, "BA": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28},
    **{"CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GE": 22},
    **{"GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "LI": 21, "LT": 20},
    **{"LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MT": 31, "NL": 18, "NO": 15},
    **{"PL": 28, "PT": 25, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27},
    **{"TR": 26, "UA": 29, "XK": 20},
}
# The two digits behind a country: a pattern that begins with a digit is looked for fast.
_COUNTRY = re.compile(r"[0-9](?<=[A-Z]{2}.|[a-z]{2}.)(?<![A-Za-z0-9]...)(?<![A-Za-z0-9]-...)[0-9]")
_HEX = re.compile(r"[0-9a-f\-]+")


@functools.lru_cache(maxsize=None)
def _rest(country: str, names: bool) -> Pattern[str]:
    """What follows the first four characters of an IBAN of ``country``, in groups of four or none."""
    fours, last = divmod(LENGTHS[country] - 4, 4)
    mark, one = _IN_A_NAME if names else _IN_TEXT, "[A-Za-z0-9]"
    ends = rf"{mark}?{one}{{{last}}}" if last else ""
    return re.compile(rf"(?:{mark}?{one}{{4}}){{{fours}}}{ends}(?!-?[^\W_])")


def ibans(text: str, names: bool) -> Places:
    for m in _COUNTRY.finditer(text):
        start = m.start() - 2
        country = text[start : m.start()].upper()
        rest = _rest(country, names).match(text, m.end()) if country in LENGTHS else None
        if rest is None:
            continue
        written = text[start : rest.end()]
        if _is_in_one_case(written) and mod97(written):
            yield start, rest.end()


def _is_in_one_case(written: str) -> bool:
    """One in 97 of anything that long has the right check digits. What is most often that long is a
    hash or a UUID, in the small letters of one, and a secret, which has letters of both sizes."""
    return written == written.upper() or (
        written == written.lower() and not _HEX.fullmatch(written)
    )


_IBAN_ENDS = re.compile(
    rf"(?<![\w./+\-])([A-Za-z]{{2}})[0-9]{{2}}(?:{_IN_TEXT}?[A-Za-z0-9]{{4}}){{1,7}}"
    rf"(?:{_IN_TEXT}?[A-Za-z0-9]{{0,3}})\Z"
)


def cut_ibans(text: str) -> Places:
    """The beginning of one that ``text`` ends with, four digits of the account and more, and the end
    of one that it begins with (:func:`_rest_of_a_number`)."""
    m = _IBAN_ENDS.search(text, max(0, len(text) - 45))
    if m is not None and _is_in_one_case(m.group()):
        written = re.sub(r"[^A-Za-z0-9]", "", m.group())
        if len(written) < LENGTHS.get(m[1].upper(), 0) and len(re.findall("[0-9]", written)) >= 6:
            yield m.span()
    m = _rest_of_a_number(text)
    if m is not None and not _is_of_a_card(m.group()):
        yield m.span()


def mod97(iban: str) -> bool:
    written = re.sub(r"[^A-Z0-9]", "", iban.upper())
    return int("".join(str(int(c, 36)) for c in written[4:] + written[:4])) % 97 == 1


# ── Card ─────────────────────────────────────────────────────────────────


def _cards(mark: str) -> Pattern[str]:
    """A row of digits, or the groups on a card, with the same ``mark`` between them."""
    return re.compile(
        rf"[0-9](?<![0-9].)(?:[0-9]{{12,18}}"
        rf"|(?<=[2-6])[0-9]{{3}}({mark})[0-9]{{4}}\1[0-9]{{4}}\1[0-9]{{4}}"
        rf"|(?<=3)[47][0-9]{{2}}({mark})[0-9]{{6}}\2[0-9]{{5}})(?![0-9])"
    )


_CARD, _CARD_IN_A_NAME = _cards(_IN_TEXT), _cards(_IN_A_NAME)
# What touches a number that is a part of something else: an id, a path, a decimal.
_GLUED_BEFORE, _GLUED_AFTER = re.compile(r"[\w./\-]\Z"), re.compile(r"[\w/\-]|\.\w")
_IN_A_WORD_BEFORE, _IN_A_WORD_AFTER = re.compile(r"[^\W_]\Z"), re.compile(r"[^\W_]")


def cards(text: str, names: bool) -> Places:
    before = _IN_A_WORD_BEFORE if names else _GLUED_BEFORE
    after = _IN_A_WORD_AFTER if names else _GLUED_AFTER
    last = 0
    for m in _also_in_each_other(_CARD_IN_A_NAME if names else _CARD, text, 0):
        start, end = m.span()
        if before.search(text, max(0, start - 1), start) or after.match(text, end):
            continue
        digits = re.sub(r"[^0-9]", "", m.group())
        if start >= last and issuer(digits) and luhn(digits):
            yield start, end
            last = end


def _also_in_each_other(pattern: Pattern[str], text: str, at: int) -> Iterator[Match[str]]:
    """Every match from ``at`` on: a year before a card is a group of four digits too."""
    while (m := pattern.search(text, at)) is not None:
        yield m
        at = m.start() + 1


def issuer(digits: str) -> Optional[str]:
    """Whose card begins with these digits and is as long as they are."""
    size, two, four = len(digits), digits[:2], int(digits[:4])
    if digits[0] == "4" and size in (13, 16, 19):
        return "Visa"
    if size == 16 and ("51" <= two <= "55" or 2221 <= four <= 2720):
        return "Mastercard"
    if size == 15 and two in ("34", "37"):
        return "American Express"
    if size == 14 and (two in ("36", "38", "39") or 3000 <= four <= 3059):
        return "Diners"
    if size in (16, 19) and (four == 6011 or two == "65" or 6440 <= four <= 6499):
        return "Discover"
    if size in (16, 19) and 3528 <= four <= 3589:
        return "JCB"
    if 13 <= size <= 19 and (two in ("50", "67") or four in (5018, 5020, 5038, 6304, 6759)):
        return "Maestro"
    return None


def luhn(digits: str) -> bool:
    total = 0
    for place, digit in enumerate(map(int, reversed(digits))):
        twice = digit * 2
        total += digit if place % 2 == 0 else twice - 9 if twice > 9 else twice
    return total % 10 == 0


# ── What was cut ─────────────────────────────────────────────────────────

_LEAST = 10  # digits in groups of four, and two more in a row: an hour or a phone has as many
_CARD_ENDS = re.compile(
    rf"(?<![\w./\-])(?:[0-9]{{{_LEAST + 2},18}}"
    rf"|[2-6][0-9]{{3}}({_IN_TEXT})[0-9]{{4}}(?:\1[0-9]{{4}})?(?:\1[0-9]{{0,3}})?)\Z"
)
_BEGINS = re.compile(
    rf"(?:[0-9]{{{_LEAST + 2},}}"
    rf"|(?:[A-Z0-9]{{0,4}}|[a-z]?[0-9]{{1,2}})({_IN_TEXT})[0-9]{{4}}(?:\1[0-9]{{4}})*"
    rf"(?:\1[0-9]{{1,4}})?)(?![\w/\-]|\.\w)"
)
# A row that is a time: since 1970 in seconds or a part of one, or a day and an hour. And groups that
# are all years.
_A_TIME = re.compile(
    r"(?:1[5-9][0-9]{8}(?:[0-9]{3}){0,3}"
    r"|(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])(?:[0-9]{4}|[0-9]{6}|[0-9]{9})"
    rf"|(?:{_IN_TEXT}?(?:19|20)[0-9]{{2}})+)\Z"
)


def cut_cards(text: str) -> Places:
    """The beginning of one that ``text`` ends with, and the end of one that it begins with."""
    for m in _also_in_each_other(_CARD_ENDS, text, max(0, len(text) - 24)):
        digits = re.sub(r"[^0-9]", "", m.group())
        sizes = range(max(len(digits) + 1, 14), 17)
        if len(digits) >= _LEAST and any(issuer(digits.ljust(size, "0")) for size in sizes):
            yield m.span()
            break
    m = _rest_of_a_number(text)
    if m is not None and _is_of_a_card(m.group()):
        yield m.span()


def _rest_of_a_number(text: str) -> Optional[Match[str]]:
    """The end of a number of a bank, which ``text`` begins with. No check digits say so here, only
    how many there are."""
    m = _BEGINS.match(text)
    if m is None or len(re.findall("[0-9]", m.group())) < _LEAST or _A_TIME.match(m.group()):
        return None
    return m


def _is_of_a_card(rest: str) -> bool:
    """Which of the two it is: the last group of a card has four digits, and an IBAN is longer."""
    groups = re.split(_IN_TEXT, rest)
    is_short = len("".join(groups)) < 16 and re.search("[A-Za-z]", rest) is None
    return is_short and (len(groups) == 1 or len(groups[-1]) == 4)
