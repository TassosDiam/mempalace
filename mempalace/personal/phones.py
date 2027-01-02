"""A phone number that is written with its country code, of any country: ``+49 30 901820``.

Without the code each country has its own form, and a row of digits that looks so is most often
something else. So that needs a word beside it (:mod:`mempalace.personal.countries`). What has the
code and no "+" is looked for in a name, where a tool can have taken it away, and for the countries
in ``_FORMS``.

As in :mod:`mempalace.personal.contact`, each function gives where in a text they stand, and ``names``
says that the tools can have written it.
"""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, Iterator, Tuple

from .contact import BLANK, Places

# ── Countries ────────────────────────────────────────────────────────────

# How many digits come behind each code of E.164, the plan for the numbers of the world. It tells a
# number from a version or an exponent, and where it ends when another one follows. Where a country
# changed its numbers both lengths are here. No code is the beginning of another one.
_LENGTHS: Dict[Tuple[int, ...], str] = {
    (5,): "500 682",
    (6,): "298 299 376 508 672 681 687",
    (7,): "220 238 239 246 248 269 291 297 501 592 673 674 679 680 691 692 960",
    (8,): (
        "45 47 53 65 216 222 223 226 227 228 232 235 236 253 257 266 268 350 356 357 370 "
        "371 373 374 382 386 389 502 503 504 505 506 509 591 598 689 852 853 965 968 973 "
        "974 976 993"
    ),
    (9,): (
        "27 31 33 34 40 41 48 56 61 93 94 211 212 221 233 240 242 243 244 249 250 251 254 "
        "255 256 260 261 262 351 375 380 420 421 590 594 595 596 870 992 994 995 996 998"
    ),
    (10,): "1 7 30 52 58 90 91 225 880",
    (4, 5): "247 290 690",
    (4, 7): "683",
    (5, 6): "688",
    (5, 7): "676 677 678",
    (5, 8): "686",
    (6, 7): "597",
    (7, 8): "230 241 267 372 507 599 670 675 961 975",
    (7, 9): "245 265 354 423",
    (8, 9): (
        "32 36 51 66 213 218 224 237 258 264 355 359 377 381 383 385 387 593 855 881 886 "
        "962 963 966 970 971 972"
    ),
    (8, 10): "57 229 234 850",
    (9, 10): "44 81 84 92",
    (10, 11): "54 55 86",
    (5, 6, 7): "685",
    (7, 8, 9): "46 231 252 353 967",
    (8, 9, 10): "20 60 63 64 82 95 98 263 856 964 977",
    (6, 7, 8, 9): "352",
    (6, 7, 8, 9, 10): "358 378",
    (8, 9, 10, 11, 12): "62",
    (6, 7, 8, 9, 10, 11): "39 49",
    (7, 8, 9, 10, 11, 12, 13): "43",
}
_USUAL: Dict[str, FrozenSet[int]] = {
    code: frozenset(lengths) for lengths, codes in _LENGTHS.items() for code in codes.split()
}
_CODE = "|".join(sorted(_USUAL))

# ── With the code ────────────────────────────────────────────────────────

_MARKS = rf"[{BLANK}._\-/()]{{0,3}}"
_NUMBER = re.compile(rf"(?:\(\+(?=[0-9]+\))|\+\(?|00)({_CODE})((?:{_MARKS}[0-9]){{4,14}})(?![0-9])")
_ENDS = re.compile(rf"(?:\(\+(?=[0-9]+\))|\+\(?)({_CODE})((?:{_MARKS}[0-9]){{4,14}}){_MARKS}\Z")
_GROUP = re.compile("[0-9]+")
_LEAST = 8  # digits with the code: a few islands have shorter numbers, and so has much else
# A sum, a version and an exponent: "1.5+49", "x[1]+49", "1e+49". But "Tel.+49" is a phone.
_NO_BEGINNING = re.compile(r"(?:[0-9+]|[0-9][.)\]A-Za-z])\Z")
# "00" is also the beginning of other numbers, and of a part of a UUID, so right behind a mark it has
# to have the word for a phone before that: "Tel.0044".
_ZEROS = re.compile(
    r"00(?:(?<![\w.\-/#]00)|(?<=[.\-]00)(?<=(?:tel|mob|fax|τηλ|κιν|φαξ).00)(?<![^\W_]....00))[1-9]",
    re.I,
)
_NO_END = re.compile(r"[\w\-/]")


def phones(text: str, names: bool) -> Places:
    """One number can be here with more than one end (:func:`_ends`), from which the caller chooses."""
    for start, zeros in _beginnings(text):
        for end in _ends(text, start, zeros):
            yield start, end
    for form in _FORMS.values() if names else ():
        for m in form.finditer(text):
            if not is_made_up(re.sub(r"[^0-9]", "", m.group())):
                yield m.span()


def _beginnings(text: str) -> Iterator[Tuple[int, bool]]:
    at = text.find("+")
    while at >= 0:
        if at and text[at - 1] == "(":
            yield at - 1, False
        yield at, False
        at = text.find("+", at + 1)
    for m in _ZEROS.finditer(text):
        yield m.start(), True


def _ends(text: str, start: int, zeros: bool) -> Iterator[int]:
    """Where the number that begins at ``start`` can end, if it is one: behind each group with which
    it is as long as the numbers of its country. Where they have many lengths, as in Germany, the
    digits behind it can be a part of it or of something else."""
    m = _NUMBER.match(text, start)
    if m is None or _NO_BEGINNING.search(text, max(0, start - 2), start):
        return
    for group in _GROUP.finditer(m[2]):
        written, end = m[2][: group.end()], m.start(2) + group.end()
        digits = _digits(written)
        if len(digits) not in _USUAL[m[1]] or len(m[1]) + len(digits) < _LEAST:
            continue
        if is_a_decimal(written) or is_made_up(digits) or _is_an_example(m[1], digits):
            continue
        if not (zeros and _NO_END.match(text, end)):
            yield end


def _digits(written: str) -> str:
    if "(0)" in written:  # "+44 (0)20 ...": dialled at home, and no digit of the number
        written = written.replace("(0)", "")
    return "".join(filter(str.isdigit, written))


def is_a_decimal(written: str) -> bool:
    """Whether one "." is all that is between the digits: "+49.1234567", "+12.3456789"."""
    return "." in written and written.replace(".", "", 1).isdigit()


def is_made_up(digits: str) -> bool:
    """Digits that stand for any number: the same one or two again and again, or counting up or down."""
    last = digits[-8:]
    if last[2:] == last[:-2] or len(set(last[-7:])) == 1:
        return True
    return last in "01234567890123456789" or last in "98765432109876543210"


def _is_an_example(code: str, digits: str) -> bool:
    """One of those that North America keeps for films and manuals: 555-0100 to 555-0199."""
    return code == "1" and digits[3:8] == "55501"


# ── Without it ───────────────────────────────────────────────────────────


def _in_groups(mark: str, *rows: Tuple[int, ...]) -> str:
    groups = (mark.join(f"[0-9]{{{size}}}" for size in row) for row in rows)
    return f"{mark}(?:{'|'.join(groups)})(?![0-9])"


# The form of the numbers of a country, by its code: how they begin, and the groups that people write.
_FORMS = {
    "30": re.compile(
        rf"(?<![^\W_])\+?30(?=[{BLANK}._\-]?(?:69|2[1-8]))"
        + _in_groups(rf"[{BLANK}._\-]?", (3, 3, 4), (4, 3, 3), (4, 6), (5, 5))
    ),
}

# ── What was cut ─────────────────────────────────────────────────────────


def cut_phones(text: str) -> Places:
    """The beginning of one that ``text`` ends with, four digits behind the code and more, and one
    that was cut right behind its "+", of a country in ``_FORMS``. Any other end has no code."""
    for start, _ in _beginnings(text[-40:]):
        start += max(0, len(text) - 40)
        m = _ENDS.match(text, start)
        if m is None or _NO_BEGINNING.search(text, max(0, start - 2), start):
            continue
        if len(_digits(m[2])) < max(_USUAL[m[1]]) and not is_a_decimal(m[2]):
            yield start, len(text)
            break
    for form in _FORMS.values():
        m = form.match(text)
        if m is not None:
            yield m.span()
