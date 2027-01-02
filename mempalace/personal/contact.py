"""How a person or a machine is reached, where the form says it: an e-mail address, a public IP and
the MAC of a real device. Phone numbers are in :mod:`mempalace.personal.phones`.

Each function gives where in a text they stand, as (start, end). What is nobody's stays: an address
that only sends, one of a documentation, the version of a program. ``names`` says that the text is the
name of a wing, a room, an agent or an entity, or an id, where the tools put "_" in the place of
other marks.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from typing import Iterator, Sequence, Tuple

from . import names as _names

Places = Iterator[Tuple[int, int]]

BLANK = " \xa0"

# ── E-mail ───────────────────────────────────────────────────────────────

_LONGEST_LOCAL = 64
_LOCAL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._%+\-]*\Z")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.){{1,6}}[A-Za-z]{{2,24}}(?![A-Za-z0-9])")
_CUT_DOMAIN = re.compile(r"[A-Za-z0-9.\-]{0,253}\Z")

_EXAMPLES = re.compile(r"(?:^|\.)example\.[a-z.]*\Z")
# What the last part of a domain is where the whole is no address on the internet: a name that is set
# aside, a machine at home, a unit of systemd ("user@1000.service") and a file ("icon@2x.png"). An
# ending that is also a country, as .md and .rs, is not here.
_NO_DOMAIN = frozenset(
    """
    test example invalid
    local localhost internal lan home localdomain
    service socket timer mount target slice scope path swap
    js ts jsx tsx mjs cjs json txt css scss html htm svg png jpg jpeg gif webp yaml yml toml lock zip
    tar gz tgz log map wasm vue go java kt rb php sol sql conf cfg ini xml csv
    """.split()
)
_USUAL = r"(?:[A-Za-z]{2}|(?i:com|net|org|info|biz|edu|gov|dev|app))"
# The name of a file can begin with an address: "maria@firm.gr.zip".
_AND_A_FILE = re.compile(rf"(?![0-9]+\.)(.+\.{_USUAL})\.[^.]+\Z")
# What is left of one that was cut before its "@" or at a mark. With nothing before the "@" it can be
# a decorator, "@pytest.fixture", so there the ending has to be a usual one.
_REST_OF_EMAIL = re.compile(
    rf"(?:[.%+\-][A-Za-z0-9._%+\-]{{0,63}}@(?:{_LABEL}\.){{1,6}}[A-Za-z]{{2,24}}"
    rf"|@(?:{_LABEL}\.){{1,6}}{_USUAL})(?![A-Za-z0-9(]|\.[A-Za-z0-9])"
)
_A_VERSION = re.compile(r"[0-9.]+\Z")


def emails(text: str, names: bool) -> Places:
    at, last = text.find("@"), _name_in_an_id(text) if names else 0
    while at >= 0:
        local = _LOCAL.search(text, max(last, at - _LONGEST_LOCAL), at)
        domain = _DOMAIN.match(text, at + 1) if local else None
        if local and domain:
            end = domain.end()
            if _is_nobodys(local.group(), domain.group()):
                behind = _AND_A_FILE.match(domain.group())
                is_one = behind and not _is_nobodys(local.group(), behind[1])
                end = at + 1 + behind.end(1) if is_one else 0
            if end:
                yield local.start(), end
                last = end
        at = text.find("@", at + 1)


def cut_emails(text: str) -> Places:
    """The beginning of one that ``text`` ends with, from its "@" on, and the end of one that it
    begins with, up to its "@". A name or a domain alone could be any word."""
    at = text.rfind("@", max(0, len(text) - 254))
    local = _LOCAL.search(text, max(0, at - _LONGEST_LOCAL), at) if at > 0 else None
    domain = _CUT_DOMAIN.match(text, at + 1) if local else None
    if local and domain and not _A_VERSION.match(domain.group()):
        if not _is_nobodys(local.group(), domain.group()):
            yield local.start(), len(text)
    m = _REST_OF_EMAIL.match(text)
    if m is not None and not _is_nobodys(*m.group().split("@")):
        yield m.span()


def _is_nobodys(local: str, domain: str) -> bool:
    local, domain = local.lower(), domain.lower()
    if local == "git":  # how every user of a forge calls it
        return True
    if any("noreply" in part or "no-reply" in part for part in (local, domain)):
        return True
    return bool(_EXAMPLES.search(domain)) or domain.rpartition(".")[2] in _NO_DOMAIN


def _name_in_an_id(text: str) -> int:
    """Where the first name in an id that this package made begins: ``t_`` is no part of it."""
    made = _names.ID_BEGINS.match(text) if _names.own_digits(text) else None
    return made.end() if made else 0


# ── IP ───────────────────────────────────────────────────────────────────

_NUMBER = r"[0-9]{1,3}"
# A pattern that begins with a digit is looked for six times as fast as one that looks back first.
_FIRST_NUMBER = r"[0-9](?<![0-9].)(?<![0-9]\..)[0-9]{0,2}"
_IPV4 = re.compile(rf"{_FIRST_NUMBER}(?:\.{_NUMBER}){{3}}(?!\.?[0-9])")
# At no letter, or behind a word that is no group of one: "addr:", "IPv6:", "ip6:". "AAAA:", as the
# name of a record, could be one.
_IPV6_FROM = (
    r"(?:(?<![0-9A-Za-z:.])|(?<=[G-Zg-z]:)|(?<=[G-Zg-z]6:)"
    r"|(?<=[Aa]{4}:)(?<![0-9A-Za-z:.][Aa]{4}:))"
)
_IPV6 = re.compile(rf"{_IPV6_FROM}(?:[0-9A-Fa-f]{{0,4}}:){{2,7}}[0-9A-Fa-f]{{0,4}}(?![0-9A-Za-z:])")
_TWO_MARKS = re.compile(r":[0-9A-Fa-f]{0,4}:")
# What says that four numbers are a version: the word, "v", what a package manager compares with, and
# the name of a program as a browser says it ("Chrome/120.0.0.0").
_VERSION = re.compile(
    r"(?:(?i:version|release)[ \"':=]{0,4}|(?<![A-Za-z])v(?:=[\"']?|\.)?|==|>=|<=|~=|\^"
    r"|(?<![\w/.\-])[A-Z][A-Za-z]*/)\Z"
)
_PROGRAM = re.compile(r"\.(?:so|dll|dylib|exe|whl|jar|gem|deb|rpm|zip|tar|tgz)\b")
# And what says that they are an address, however small they are.
_TO_A_HOST = re.compile(r"(?:@|//)\Z")
_A_PORT = re.compile(r":[0-9]{2,5}(?![0-9])|/[0-9]{1,2}(?![0-9.])")
_SMALL = 30  # a part of a version is less than this, as a rule

# Of no one, as the ranges for documentation: servers that answer everybody, and what is written
# where an address has to stand.
_EVERYBODYS = frozenset(
    "8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 "
    "1.2.3.4 5.6.7.8 4.4.4.4 2.2.2.2 3.3.3.3".split()
)
_NOT_PUBLIC = [
    ipaddress.ip_network(net)
    for net in (
        *("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "2001:db8::/32"),
        *("100.64.0.0/10", "fd7a:115c:a1e0::/48"),  # Tailscale's
    )
]


@functools.lru_cache(maxsize=10_000)
def _is_public(written: str) -> bool:
    try:
        ip = ipaddress.ip_address(written)
    except ValueError:
        return False
    if written in _EVERYBODYS or written.endswith(".0.0.0"):
        return False
    if any(ip.version == net.version and ip in net for net in _NOT_PUBLIC):
        return False
    no_host = ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
    return not (no_host or ip.is_private or ip.is_reserved)


def addresses(text: str, names: bool) -> Places:
    for m in _IPV4.finditer(text):
        if _is_public(m.group()) and not _is_a_version(text, *m.span(), m.group().split(".")):
            yield m.span()
    last = 0
    for marks in _TWO_MARKS.finditer(text):
        if marks.start() < last:
            continue
        # Its first group is before the first of these, or the word for it, "addr:".
        places = range(max(last, marks.start() - 4), marks.start() + 2)
        for m in filter(None, (_IPV6.match(text, at) for at in places)):
            last = m.end()
            # Two groups are as often code, "a::b".
            if sum(map(bool, m.group().split(":"))) >= 3 and _is_public(m.group()):
                yield m.span()
                break


def _is_a_version(text: str, start: int, end: int, parts: Sequence[str]) -> bool:
    if _VERSION.search(text, max(0, start - 24), start) or _PROGRAM.match(text, end):
        return True
    if _TO_A_HOST.search(text, max(0, start - 2), start) or _A_PORT.match(text, end):
        return False
    return all(int(part) < _SMALL for part in parts)


_IP_ENDS = re.compile(rf"{_FIRST_NUMBER}(?:\.{_NUMBER}){{2}}\.?\Z")
_IP_BEGINS = re.compile(
    rf"(?:{_NUMBER}(?:\.{_NUMBER}){{2}}|(?:\.{_NUMBER}){{2,3}})(?!\.?[0-9])(?!\w)"
)


_GROUP = "[0-9A-Fa-f]{0,4}"
_IPV6_ENDS = re.compile(rf"{_IPV6_FROM}[23][0-9A-Fa-f]{{3}}(?::{_GROUP}){{2,7}}\Z")
_IPV6_BEGINS = re.compile(rf"{_GROUP}(?::{_GROUP}){{2,7}}(?![0-9A-Za-z:])")
# No clock and no number of a line looks so.
_A_LETTER_AND_A_DIGIT = re.compile(r"[0-9][A-Fa-f]|[A-Fa-f][0-9]")


def cut_addresses(text: str) -> Places:
    """A part of one at the end of ``text`` and at its start. Of the older kind three numbers, or two
    behind the "." that it was cut at: two alone are as often a price or an hour, and say no more of
    an address than whose network it is in. Of the newer one three groups."""
    m = _IP_ENDS.search(text, max(0, len(text) - 12))
    if m is not None:
        parts = m.group().rstrip(".").split(".")
        # The first numbers say what a whole one would be, and a version begins with a small one.
        likely = int(parts[0]) >= _SMALL and not _is_a_version(text, *m.span(), parts)
        if _is_public(".".join([*parts, "1"])) and (
            likely or _TO_A_HOST.search(text, max(0, m.start() - 2), m.start())
        ):
            yield m.span()
    m = _IP_BEGINS.match(text)
    if m is not None:
        parts = m.group().strip(".").split(".")
        if (
            all(part == str(int(part)) and int(part) < 256 for part in parts)
            and any(int(part) >= _SMALL for part in parts)
            and not _is_a_date(parts)
        ):
            yield m.span()

    m = _IPV6_ENDS.search(text, max(0, len(text) - 40))
    if m is not None:
        whole = m.group().rstrip(":") + ("" if "::" in m.group().rstrip(":") else "::1")
        if sum(map(bool, m.group().split(":"))) >= 3 and _is_public(whole):
            yield m.span()
    m = _IPV6_BEGINS.match(text)
    if m is not None:
        groups = m.group().split(":")
        if (
            sum(map(bool, groups)) >= 3
            and m.group().count("::") <= 1
            and any(len(group) != 2 for group in groups[1:-1])  # those of a MAC
            and ("::" in m.group() or any(map(_A_LETTER_AND_A_DIGIT.search, groups)))
        ):
            yield m.span()


def _is_a_date(parts: Sequence[str]) -> bool:
    return len(parts) == 3 and int(parts[0]) <= 31 and int(parts[1]) <= 12


# ── MAC ──────────────────────────────────────────────────────────────────


def _pairs(marks: str, letters: str, ends: str) -> "re.Pattern[str]":
    rows = "|".join(rf"(?:{mark}[0-9A-Fa-f]{{2}}){{5}}" for mark in marks)
    marks = re.escape(marks)
    # Not in a longer row, but beside a word: "mac:d8:bb:...".
    word = rf"(?<=[G-Zg-z][{marks}])|(?<=[G-Zg-z].[{marks}])|(?<=[0-9A-Za-z]{{3}}[{marks}])"
    begins = rf"(?:(?<![0-9{letters}{marks}])|{word})"
    return re.compile(rf"{begins}[0-9A-Fa-f]{{2}}(?:{rows})(?![0-9A-Fa-f]){ends}")


_MAC = _pairs(":-", "A-Fa-f", r"(?![:\-][0-9A-Fa-f]{2}(?![^\W_]))")
# In an id the name of a room is behind it, which can be two letters. So there the "ac" of "mac_d8_bb"
# has to be known for no pair by what is before it.
_MAC_IN_A_NAME = _pairs(":-_", "A-Za-z", "")
_TWO_PAIRS = re.compile(r"[:\-_][0-9A-Fa-f]{2}[:\-_][0-9A-Fa-f]{2}[:\-_]")


def hardware(text: str, names: bool) -> Places:
    """The MAC of a device. One that software made up says so in its first byte, and is of no one."""
    pattern, last = _MAC_IN_A_NAME if names else _MAC, 0
    for marks in _TWO_PAIRS.finditer(text):
        if marks.start() < last:
            continue
        # Its first pair is before the first of these marks, or a word is.
        places = (marks.start() - 2, marks.start() + 1)
        m = next((m for at in places if at >= last and (m := pattern.match(text, at))), None)
        if m is None:
            continue
        pairs = m.group().lower().replace(m.group()[2], ":").split(":")
        if int(pairs[0], 16) & 3 == 0 and len(set(pairs)) > 2:
            yield m.span()
            last = m.end()


_MAC_ENDS = re.compile(
    r"(?<![0-9A-Fa-f:\-])[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){1,3}"
    r"(?:\1[0-9A-Fa-f]?)?\Z"
)
_MAC_BEGINS = re.compile(
    r"(?:[0-9A-Fa-f]?[:\-])?[0-9A-Fa-f]{2}([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){1,3}"
    r"(?![0-9A-Fa-f:\-]|[^\W_])"
)


def cut_hardware(text: str) -> Places:
    """Three pairs and more of one. Three of digits alone are an hour or a day."""
    for m in (_MAC_ENDS.search(text, max(0, len(text) - 18)), _MAC_BEGINS.match(text)):
        if m is None or (re.search("[A-Fa-f]", m.group()) is None and m.group().count(m[1]) < 4):
            continue
        if m.start() == 0 or int(m.group()[:2], 16) & 3 == 0:
            yield m.span()
