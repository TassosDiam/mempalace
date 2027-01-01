"""Secrets never reach the palace: every write replaces them with a placeholder first.

A session transcript can print a credential: a shell expansion, an ``env``
dump, a config file read for debugging. Mined as is, the value lands in a
drawer that any agent can search. So every write path passes its text through
:func:`redact` before anything stores, hashes, embeds or forwards it, and every
backend collection's ``add``, ``upsert`` and ``update`` pass their documents and
the string values of their metadata through it again (see
``mempalace.redact_gates``). A secret becomes
``[redacted <kind> hmac:<first 8 hex>]``, an HMAC-SHA-256 of the value under a
random key kept in the config directory (``redaction.key``, mode 0600). The
short hash lets someone on this machine who already holds a candidate check it
against the drawer (a leak report); without the key it confirms no guess, and
for a provider token, a long random string, it recovers nothing. A match of a
configured pattern, which may be a guessable value, is ``[redacted custom]``
with no hash, and so is a one-time code (``[redacted code]``), six digits
being easy to guess. Existing placeholders are never matched again, so a write
is redacted the same way however many layers pass it through.

Patterns are regular expressions: :data:`DEFAULT_PATTERNS`, keyed by kind,
plus any listed under ``secret_patterns`` in the palace config (kind
``custom``). They match a credential's shape, never a value, so the config
never holds one. Every write checks the patterns, even one with nothing to
scan: a config that cannot be read, a pattern that does not compile, or a
``redaction.key`` that cannot be used raises :class:`SecretPatternsUnavailable`
and the write fails rather than store text unscanned.

Prefix-free shapes: ``token`` (20+ of [A-Za-z0-9_-] with upper, lower and
digit), ``hex`` (32+ hex digits EXCEPT exactly 40, which is a git sha: a 40-hex
secret passes, and sha256 digests are redacted unless their algorithm label is
right before them), and ``quoted`` (a quoted 17+
run from the secret alphabet [A-Za-z0-9+/=_-] with three classes, or two plus
"+" or "="; not starting "/"; quoted paths, URLs, dotted names and timestamps
are left, so a quoted secret holding "." or ":" passes this rule). A bare
lower-case password matches no shape. A shape cannot tell a key from a name in code, a digest or
an id, so a run that has one goes only when its line says it may be a secret (a word such as
``key``, ``token`` or ``password`` near it, or the line above that announces it) and it does not
read as a name or a path. An id of the Claude API (``toolu_01…``) always stays. ``secret_shapes``
in the palace config set to ``"all"`` takes every other run, whatever stands beside it.

Known limits. Vendor shapes catch tokens with a recognisable prefix. A bare
password or a provider token without one is caught only beside a secret-ish
name (``NEXTAUTH_SECRET=…``, ``"password": "…"``) or as a URL's password
(``postgres://user:…@``), by :func:`_redact_assignments`, which keeps the
name and writes ``[redacted assignment]``, or as a shape near a secret's word;
one printed alone passes through (``mempalace privacy check`` counts such runs).
A secret written as a URL's user with no password (``https://…@host``) goes only
when it has a shape.
A quoted value, or one after a tight ``=``, is replaced whatever it looks
like; a bare value after ``: `` or `` = `` (YAML, prose, code) only when it is
8+ characters of two or more kinds, so ``password: hunter2`` stays readable.
A PIN name takes only a run of 4+ digits (grouped or spelled out). A Bitwarden
custom field is redacted by a secret-ish sibling ``name`` or a hidden
``"type": 1`` in its own object, in any key order, and an item's ``notes``
only near ``"object": "item"`` (proximity: an adjacent ``notes`` may be
over-redacted). A one-time code is caught only beside the words that say what
it is ("is your Google verification code", "sign-in code is"), and only its
digits are replaced. A JWT is caught only with a compact ``eyJ`` header. A short ``sk-`` key (LiteLLM's) is
caught only when it holds two of upper case, lower case and digits, so a mixed-case name after
``sk-`` (``sk-ManagementDashboardOverview``) is over-redacted and a key of letters in one case passes.
A quote that never closes leaves only its first word redacted. A flat list after a secret name and ":" or a
spaced "=" (``'aesKey': ['…']``) loses each item's value; a nested one, or one holding an unclosed quote, is
left to the shapes. Embeddings passed in by
the caller were computed from the text before redaction. Configured patterns
are trusted like the rest of the config: one with nested quantifiers can
backtrack badly on long text, so keep them to a prefix and a character class.
A second ``redact()`` changes nothing under the built-in rules; a configured
pattern that matches a placeholder breaks that, as it would on any rule's output.
Metadata keys are not scanned, only values. A configured pattern is scanned
inside a group, in one alternation with other patterns, so it must not use
numbered group references and must scope any inline flag (``(?i:…)``, not
``(?i)``); one that breaks these fails closed.

A webhook id beside its label is replaced. Its limits:

- An assignment (the label, then ``:`` or ``=``): a quoted value is replaced up to its closing quote, an
  unquoted one up to the next blank, comma, quote, bracket or brace, together with further comma-separated
  values that hold a digit. A value that opens a list or an object (``[`` or ``{``), or starts on the next
  line, is not read by this rule; the long-id shapes above may still catch the ids in it.
- Inside a JSON string (the quote written ``\\"``), a quoted value ends at its first escaped quote.
- In prose (the label, then blanks): the next token, and any comma-separated tokens after it, that hold a
  digit. ``webhook id(s) are not registered`` passes.
- A YAML ``!secret <name>`` value is left; it names an entry in a secret store.

Rules added after the port, each beside the text that showed the gap (comments below):

- ``Authorization`` header values, a bare ``Bearer`` token and cookie values, the header and
  cookie names kept (``[redacted assignment]``);
- a PEM key behind the Bash output arrow, and the tail of one whose BEGIN line was cut off
  (``pem``);
- a provider token cut short by a length limit, with the ellipsis after it (``cut``);
- tokens of more vendors, keyed on their prefix, each its own kind: DigitalOcean ``do?_v1_``,
  Shopify, Mailgun, age (``agekey``), GitLab, Stripe, npm, SendGrid, Telegram, Hugging Face,
  Supabase, Databricks, Pulumi, New Relic, LangSmith, Sentry, Tailscale, HashiCorp Vault
  (``hashicorp``), PyPI and Docker Hub;
- the values under ``data:`` and ``stringData:`` of a Kubernetes Secret, a ``.netrc``
  password or account, the password of a ``.pgpass`` line, a URL password with no user
  (``redis://:…@``), and the password of a login with no scheme (``admin:…@db.example.com``)
  where the user, the host and the password together say it is one (``[redacted assignment]``);
- an array of exactly 64 integers from 0 to 255, a keypair's bytes (``keypair``);
- every rule reads a diff and coloured text as they are shown too, without the marks and the
  colour codes, and leaves both as they are outside a value;
- twelve or more words of the BIP-39 list in a row, in any case and in list or table form
  (``mnemonic``);
- ``0x`` and 64 hex digits, unless the words beside it say it is a hash and none says key
  (``ethkey``);
- the exact value of an exported variable whose name says secret (``[redacted env NAME]``);
  the name in such a placeholder is redacted as it would be bare, so no value hides in one.

Values the shapes keep since the port, because they are public: an address in checksum case
(``0x`` and exactly 40 hex digits), and a hex digest of its algorithm's length right after its
label: 64 digits after ``sha256:``, 96 after ``sha384:``, 128 after ``sha512:`` (also with a blank
after the colon, in any case). Hex of another length after a label is redacted like any other.

Settings in the palace config, beside ``secret_patterns``: ``secret_rules_off`` lists rules to
turn off (:func:`rule_names`); ``secret_shapes`` is ``"hinted"`` (the default) or ``"all"``; ``secret_env`` (on unless it is the JSON value ``false``; see
:func:`config_switch`), ``secret_env_names`` and ``secret_env_ignore`` tune the exported-value
rule. A list of the wrong type, or an unknown rule name, fails closed like a pattern that does
not compile.

Ported from techempower-org/mempalace at 37ad9a2 (Jeffrey Hein), MIT licensed
like this project, without its password-vault lookups. The dated notes in the
comments below record what each rule was written for in that fork.
"""

from __future__ import annotations

import bisect
import collections
import contextlib
import contextvars
import fnmatch
import functools
import hashlib
import hmac
import itertools
import json
import logging
import os
import re
import stat
import threading
import time
from typing import (
    Any,
    Callable,
    Counter,
    Dict,
    FrozenSet,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Tuple,
    Union,
)

from .bip39_words import BIP39_ENGLISH
from .paths import (
    REDACTION_KEY_FILENAME as KEY_FILE,
    config_signature,
    file_signature,
    home_as_tilde,
)

logger = logging.getLogger(__name__)

# Kind -> pattern. Each matches a credential's shape only.
# A PEM private key, taken line by line (2026-11-17: four OpenSSH private keys sat in drawers and no
# rule took them): OpenSSH, RSA, EC, DSA, PKCS#8 (encrypted or not) and a PGP private key block. Line
# breaks may be raw, CRLF, or JSON-escaped once or twice, with blanks around lines; each line may carry a
# line-number prefix ("  12\t" or "12→", as a numbered file view prints it). Header lines after
# BEGIN ("Name: value", e.g. Proc-Type, DEK-Info, Version, Comment) and blank lines go with the key.
# The body is lines of base64 ending at a line break, a quote, an ellipsis, the END line or the end
# of the text, at any width (64, 76, 128 columns, or not wrapped). The first holds 16+ characters and
# may follow the header on its line (so a header alone, as prose, stays). Each later line holds 16+,
# or is the short last line right before END
# (or before a PGP checksum line and END): a key cut off before its END line is taken without short
# prose lines after it.
# Every blank has one owner, so no input can make the matcher try the ways of splitting a run of
# blanks between neighbours (2026-11-17 review: an ambiguous split was exponential on blank lines):
# a separator is a line break only, a line's lead owns the blanks (and line number) before its
# content, and a body line owns the blanks after it.
# A line break is LF, CRLF or a lone CR; raw, JSON-escaped (once or twice) or URL-escaped (%0A, %0D%0A,
# %0D). A CR is a separator of its own only when no LF follows, so "\r\n" has exactly one reading.
_PEM_SEP = (
    r"(?:\r\n|\r(?!\n)|\n|\\{1,3}r\\{1,3}n|\\{1,3}r(?!\\{1,3}n)|\\{1,3}n"
    r"|%0[Dd]%0[Aa]|%0[Dd](?!%0[Aa])|%0[Aa])"
)
# A blank is a space or a tab, raw or URL-escaped (%20, %09): one token each, so blanks split one way.
_PEM_BL = r"(?:[ \t]|%20|%09)"
# A line number (from a numbered listing) belongs to the lead, never to a short body line. So does
# the bare arrow that a mined transcript puts before each line of a Bash tool's output.
_PEM_LINE_NO = r"\d{1,6}(?:\t|→|\\{1,3}t)"
_PEM_LEAD = rf"{_PEM_BL}*(?:>{_PEM_BL}*){{0,4}}(?:(?:{_PEM_LINE_NO}|→){_PEM_BL}*)?"
# The armour may be URL-escaped too: a dash as %2D, a space as %20 or "+".
_PEM_DASH5 = r"(?:-|%2[Dd]){5}"
_PEM_SP = r"(?: |%20|\+)"
_PEM_EOL = rf"(?=[\r\n]|\\{{1,3}}[rn]|%0[AaDd]|{_PEM_DASH5}END|$|[\"'`&]|\.\.\.|…)"
# One base64 character, or a URL-escaped "+", "/" or "=".
_PEM_B64 = r"(?:[A-Za-z0-9+/=]|%2[BbFf]|%3[Dd])"
# A run that reads as base64 with no line end after it: 40+ holding a "+" or "/" (prose words hold neither).
_PEM_STRONG = rf"(?={_PEM_B64}{{0,200}}(?:[+/]|%2[BbFf])){_PEM_B64}{{40,}}"
# A body line: 16+ ending at a line end (its trailing blanks with it), or a strong run (prose after it stays).
_PEM_LINE = rf"(?:{_PEM_B64}{{16,}}{_PEM_BL}*{_PEM_EOL}|{_PEM_STRONG})"
_PEM_LABEL = rf"(?:[A-Z]|{_PEM_SP}){{0,40}}PRIVATE{_PEM_SP}KEY(?:{_PEM_SP}BLOCK)?{_PEM_DASH5}"
_PEM_BEGIN = rf"{_PEM_DASH5}BEGIN{_PEM_SP}{_PEM_LABEL}"
_PEM_END = rf"{_PEM_DASH5}END{_PEM_SP}{_PEM_LABEL}"
_PEM_GAP = rf"(?:{_PEM_SEP}{_PEM_LEAD})"
# A short line counts as key only as the last data line: right before END, or before a PGP checksum
# line ("=" and 4 characters) and END.
_PEM_LAST = rf"(?={_PEM_GAP}*(?:=[A-Za-z0-9+/]{{4}}{_PEM_BL}*{_PEM_GAP}*)?{_PEM_END})"
_PEM_HEADER_MAX = 20
_PEM = (
    # The BEGIN line owns its trailing blanks. A header line's value is taken whole and never given
    # back (a lookahead captures it, a backreference consumes it: an atomic group that works on Python
    # 3.10), so a run of long header lines cannot be retried at every shorter length. A key has a few
    # header lines (Proc-Type and DEK-Info, or an armour's Version and Comment): 20 at most are read,
    # since a header line may hold the BEGIN line a later match starts from, and with no bound each
    # of those starts read every line after it (2026-12-18 review: quadratic).
    # The body starts on the BEGIN line (glued or after blanks): runs of 16+ separated by blanks and
    # ending at a line end or END (a key flattened onto one line), or one strong run. Or it starts after
    # header lines and line breaks with a body line. A body wrapped at a short width (lines under 16)
    # is a key only when its END line closes it. A flattened body's last run may be short when END
    # closes it, on the same line or a later one: a short word there cannot be told from a key's
    # tail, so it goes with the key (without END it stays).
    rf"{_PEM_BEGIN}{_PEM_BL}*"
    rf"(?:{_PEM_B64}{{16,}}(?:{_PEM_BL}+{_PEM_B64}{{16,}})*"
    rf"(?:{_PEM_BL}+{_PEM_B64}{{1,15}}(?={_PEM_BL}*{_PEM_LAST}))?{_PEM_BL}*{_PEM_EOL}"
    rf"|{_PEM_STRONG}"
    rf"|(?:{_PEM_GAP}+(?!{_PEM_LINE_NO}){_PEM_B64}{{1,76}}{_PEM_BL}*){{2,}}(?={_PEM_GAP}*{_PEM_END})"
    rf"|(?:{_PEM_GAP}[A-Za-z][A-Za-z0-9-]{{0,40}}:"
    rf"(?=(?P<pemhv>(?:(?!{_PEM_SEP})[^\r\n])*))(?P=pemhv)){{0,{_PEM_HEADER_MAX}}}"
    rf"{_PEM_GAP}+{_PEM_LINE})"
    rf"(?:{_PEM_GAP}+(?:{_PEM_B64}{{16,}}{_PEM_BL}*{_PEM_EOL}|(?!{_PEM_LINE_NO}){_PEM_B64}{{1,15}}{_PEM_BL}*{_PEM_LAST}))*"
    rf"(?:{_PEM_GAP}*{_PEM_END})?"
)
# A key whose BEGIN line was cut off: a Bash output keeps its first and last 20 lines, so a long one
# leaves the end of a key with its END line and no BEGIN. Each END line is walked back from, one line
# at a time, over body lines (16+ characters; the last one, or the two around a PGP checksum, may be
# shorter), and the run becomes one pem placeholder; the line that stops the walk stays. Walking back
# from END, never forward from every line start, keeps the work linear: a run is walked once, by the
# END that closes it, and a long base64 blob with no END under it costs nothing.
_PEM_SEP_RE = re.compile(_PEM_SEP)
_PEM_LEAD_RE = re.compile(_PEM_LEAD)
_PEM_END_RE = re.compile(_PEM_END)
_PEM_TAIL_LINE = re.compile(rf"{_PEM_LEAD}(?P<b>{_PEM_B64}+){_PEM_BL}*")
_PEM_CHECKSUM = re.compile(r"=[A-Za-z0-9+/]{4}")
# The first line of a JSON or code string: the walk stops at it, but a long run right after the
# quote that opens the string is the key's.
_PEM_TAIL_OPENED = re.compile(rf"[\"'`](?P<b>{_PEM_B64}{{16,}}){_PEM_BL}*\Z")
# Longer than any wrapped body line (64, 76 or 128 columns) with its lead.
_PEM_TAIL_MAX_LINE = 200


def _line_before(text: str, end: int) -> Optional[Tuple[int, int]]:
    """The line that ends at ``end``: where it starts and where the line break before it starts
    (-1 at the start of the text). None for a line longer than any body line."""
    lo = max(0, end - _PEM_TAIL_MAX_LINE)
    breaks = list(_PEM_SEP_RE.finditer(text, lo, end))
    if breaks:
        return breaks[-1].end(), breaks[-1].start()
    return (0, -1) if lo == 0 else None


def _redact_pem_tails(text: str) -> str:
    if "END" not in text:
        return text
    spans = []
    for end in _PEM_END_RE.finditer(text):
        line = _line_before(text, end.start())
        # Only a lead may share the END line: a body glued to it is the PEM rule's to take.
        if line is None or not _PEM_LEAD_RE.fullmatch(text, line[0], end.start()):
            continue
        brk, first, walked, long_seen, checksum = line[1], None, 0, False, False
        while brk >= 0:
            prev = _line_before(text, brk)
            body = prev and _PEM_TAIL_LINE.fullmatch(text, prev[0], brk)
            if not body:
                opened = prev and walked and _PEM_TAIL_OPENED.search(text, prev[0], brk)
                if opened:
                    first, long_seen = opened.start("b"), True
                break
            # A short line only as the last data line, or the one before a PGP checksum line.
            data = body.group("b")
            if walked == 0:
                checksum = _PEM_CHECKSUM.fullmatch(data) is not None
            elif len(data) < 16 and not (walked == 1 and checksum):
                break
            long_seen = long_seen or len(data) >= 16
            first, walked, brk = body.start("b"), walked + 1, prev[1]
        if first is not None and long_seen:
            spans.append((first, end.end()))
    return _replace_spans(text, spans, lambda value: _placeholder("pem", value))


# A PuTTY private key file's private lines: the count line and the base64 lines after it, each of
# 16+ characters or the short last one right before Private-MAC (prose after it stays). The first
# line may sit on the count line, and is a body line as in the PEM body.
_PPK_SHORT = rf"(?!{_PEM_LINE_NO}){_PEM_B64}{{1,15}}{_PEM_BL}*(?={_PEM_GAP}Private-MAC:)"
# On the count line the body may be flattened: runs of 16+ separated by blanks, ending at a line end
# or right before Private-MAC (which closes a PuTTY key as END closes a PEM); before Private-MAC, on
# the same line or the next, the last run may be short, as in the PEM flattened body before END.
_PPK_FLAT = (
    rf"{_PEM_B64}{{16,}}(?:{_PEM_BL}+{_PEM_B64}{{16,}})*"
    rf"(?:{_PEM_BL}+{_PEM_B64}{{1,15}}{_PEM_BL}*(?={_PEM_GAP}Private-MAC:)"
    rf"|{_PEM_BL}*{_PEM_EOL}|(?:{_PEM_BL}+{_PEM_B64}{{1,15}})?(?={_PEM_BL}+Private-MAC:))"
)
_PPK = (
    rf"Private-Lines:{_PEM_BL}*\d{{1,3}}{_PEM_BL}*"
    rf"(?:{_PEM_GAP}(?:{_PEM_LINE}|{_PPK_SHORT})|{_PPK_FLAT}|{_PEM_STRONG})"
    rf"(?:{_PEM_GAP}(?:{_PEM_B64}{{16,}}{_PEM_BL}*{_PEM_EOL}|{_PPK_SHORT}))*"
)


# Where a vendor token below starts and ends: not inside a run of [A-Za-z0-9_-], but right after a
# raw JSONL escape (\n, \r, \t) or a URL escape (%XX). A literal "%" is no start: several prefixes
# begin with a hex digit ("dop_", "dapi", "dckr_", "AGE-"), which right after "%" is an escape's.
# The prefix's first character is matched BEFORE the start is checked, by lookbehinds that take it
# in, so at nearly every position of a text the branch fails on one comparison. Checked first, the
# start cost three lookbehinds per branch at every character, and doubled the cost of this pass.
def _vendor(first: str, rest: str, before: str = r"[A-Za-z0-9_%-]") -> str:
    """``first`` (one character or a class), then ``rest``, starting a token."""
    return (
        rf"{first}(?:(?<!{before}{first})|(?<=\\[nrt]{first})|(?<=%[0-9A-Fa-f]{{2}}{first})){rest}"
    )


_VENDOR_END = r"(?![A-Za-z0-9_-])"

DEFAULT_PATTERNS: Dict[str, str] = {
    "anthropic": r"sk-ant-[A-Za-z0-9_-]{30,}",
    # A bare legacy key: 40+ letters and digits, then the rest of its token whatever follows, so a
    # key holding "_" or "-" past that point is never redacted only up to it.
    "openai": r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{40,}[A-Za-z0-9_-]*",
    # A LiteLLM key (2026-11-14: a virtual key was printed into a transcript): "sk-" and
    # token_urlsafe(16), 22 characters, too short for the openai shape; a master key is any
    # "sk-" string, caught here only in this shape: an "sk-" run of 20-1000 that starts a token
    # (or follows a raw JSONL escape), ends one, and holds two of upper case, lower case and
    # digits, so a lower-case kebab name ("sk-learn-…") and a word holding "sk-" ("task-…") are
    # left, and so is a key of letters in one case. The two OpenSSH security-key types
    # ("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ssh-ed25519@openssh.com") are names, not
    # keys. Kinds above win at a tie.
    # Each kind is looked for with its complement class, so each scan has one way to match.
    # A literal "%" is a boundary for the sk- and e[wy] heads here: "%s", "%ew" and "%ey" are never a
    # "%XX" escape, so no key starts inside one. Kinds whose head can be a hex digit (canvas, token, hex)
    # keep "%" in their left exclusion class, so an escape's digits are never taken as a key's first character.
    # A DigitalOcean GenAI / model-access key: "sk-do-" and a token. Its own kind, ahead of litellm, so
    # it is named for what it is and a body of letters in one case (which litellm leaves) is caught too.
    # Its API tokens (2026-12-18 review: left in clear, a hex body after "_"): personal access
    # (dop_v1_), OAuth (doo_v1_) and refresh (dor_v1_), each 64 hex.
    "digitalocean": r"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))sk-do-[A-Za-z0-9_-]{20,1000}(?![A-Za-z0-9_-])"
    r"|" + _vendor("d", r"o[opr]_v1_[a-f0-9]{64}") + _VENDOR_END,
    # A Canvas LMS access token: a numeric id (shard or global id: 1 to 20 decimal digits, enough for a
    # 64-bit id; the range itself is not checked), "~", exactly 64 alphanumerics, in any mix of letters
    # and digits (2026-12-11: one was pasted into a session). It also starts after a JSON escape (\n,
    # \r, \t) or any URL escape (%0A, %20, %3D, %22, and also an encoded letter such as %41: taken as a
    # boundary on purpose, over-redaction is the safe side), never inside one, so an encoded query or
    # quoted value is taken. Accepted false positive: an id-~-64-hex shape in a path (a checksum) looks
    # the same and is taken. The same text is the claude-config guard's VENDOR["canvas"] (a drift test).
    "canvas": r"(?:(?<![A-Za-z0-9~%])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))[0-9]{1,20}~[A-Za-z0-9]{64}(?![A-Za-z0-9])",
    "litellm": r"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))sk-"
    r"(?!(?:ecdsa-sha2-nistp256|ssh-ed25519)(?:-cert-v01)?@openssh\.com(?![A-Za-z0-9_.-]))"
    r"(?:(?=[a-z0-9_-]{0,1000}[A-Z])(?=[A-Z0-9_-]{0,1000}[a-z])"
    r"|(?=[a-z0-9_-]{0,1000}[A-Z])(?=[A-Za-z_-]{0,1000}[0-9])"
    r"|(?=[A-Z0-9_-]{0,1000}[a-z])(?=[A-Za-z_-]{0,1000}[0-9]))"
    r"[A-Za-z0-9_-]{20,1000}(?![A-Za-z0-9_-])",
    "github": r"(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}",
    # A "pat_" personal access token with a base64 or base64url body (2026-12-12: one, about 90
    # characters, was pasted into plan-chat and printed into a lead's transcript). The body may hold
    # "+", "/" and "=", which end every other run here, so it is its own kind. It starts a token, or
    # follows a raw JSONL escape or a URL escape, as the sk- kinds do.
    # The body is unbounded: it is taken whole however long it is. An upper and a lower case letter
    # must appear in its first 200 units, so a snake_case name ("pat_token_validation_check") is
    # left. That window is bounded on purpose: unbounded, the two lookaheads rescanned the rest of
    # the run from every "pat_" start, quadratic on "pat_/pat_/…" (review round 2).
    # The body's units are the encoded kind's (_ENC_UNIT), so a JSON "\/" or a URL "%2F" does not end it.
    "pat": r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))pat_"
    r"(?=(?:[A-Za-z0-9+/=_-]|\\/|%2[BbFf]|%3[Dd]){0,200}?[A-Z])"
    r"(?=(?:[A-Za-z0-9+/=_-]|\\/|%2[BbFf]|%3[Dd]){0,200}?[a-z])"
    r"(?:[A-Za-z0-9+/=_-]|\\/|%2[BbFf]|%3[Dd]){20,}",
    # Bot, user, app-level, refresh and rotated tokens: xoxb-, xoxp-, xapp-, xoxe-, xoxe.xoxp-.
    "slack": r"(?:xox[abposre](?:\.xox[abposre])?|xapp)-[0-9]+-[A-Za-z0-9-]{20,}",
    "aws": r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    # An API key, and an OAuth client secret (2026-11-07: one read off the GCP console was mined).
    # The secret's tail is 28 characters today; a 29-character one was leaked too, so any 24+.
    "google": r"AIza[0-9A-Za-z_-]{35}|GOCSPX-[0-9A-Za-z_-]{24,}",
    # No word boundary: a raw JSONL line holds a literal "\n" escape right before the token.
    "notion": r"ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43}(?![A-Za-z0-9])",
    # Vendor tokens keyed on their prefix (2026-12-18 review). Some were left in clear: a hex body
    # after "_" or "-" (the hex shape refuses one there) in lower case (too few kinds for the token
    # shape), an age key in upper case and digits. The others were caught only by the prefix-free
    # shapes, so turning "token" off let them through. Each starts a token (see _vendor).
    # DigitalOcean's kind is above. Shopify: access token, custom-app, private-app and shared secret.
    "shopify": _vendor("s", r"hp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}") + _VENDOR_END,
    # A Mailgun API key: "key-" and 32 of lower case and digits, holding a digit, so a word-slug
    # ("key-rotation-…") is left. Accepted false positive: a cache key "key-<md5>" that starts a token.
    "mailgun": _vendor("k", r"ey-(?=[a-z]{0,31}[0-9])[0-9a-z]{32}") + _VENDOR_END,
    # An age identity: "AGE-SECRET-KEY-", an optional type ("PQ-"), "1" and bech32, in either case.
    "agekey": _vendor("[Aa]", r"(?i:GE-SECRET-KEY-(?:[A-Z0-9]{1,10}-)?1[02-9AC-HJ-NP-Z]{40,})"),
    # GitLab: personal, deploy, runner, trigger, CI job, OAuth, SCIM, feature-flag, incoming-mail,
    # feed and agent tokens, and a runner registration token; a routable one carries ".<part>"s.
    "gitlab": _vendor(
        "g",
        r"l(?:pat|dt|rt|ptt|cbt|oas|soat|ffct|imt|ft|agent)-[A-Za-z0-9_-]{20,}"
        r"(?:\.[A-Za-z0-9_-]{1,64}){0,3}",
    )
    + "|"
    + _vendor("G", r"R1348941[A-Za-z0-9_-]{20,}"),
    # Stripe secret and restricted keys, live or test, and a webhook signing secret.
    "stripe": _vendor("[sr]", r"k_(?:live|test)_[A-Za-z0-9]{20,}")
    + "|"
    + _vendor("w", r"hsec_[A-Za-z0-9+/=]{20,}"),
    "npm": _vendor("n", r"pm_[A-Za-z0-9]{36}") + _VENDOR_END,
    "sendgrid": _vendor("S", r"G\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}") + _VENDOR_END,
    # A Telegram bot token: the bot's id, ":", "A" and 34 more. Not right after ":", so a
    # "file:line:Name" reference is left.
    "telegram": _vendor("[0-9]", r"[0-9]{4,15}:A[A-Za-z0-9_-]{34}", before=r"[A-Za-z0-9_:%-]")
    + _VENDOR_END,
    # Hugging Face user and organisation tokens: letters only, which the token shape does not take.
    "huggingface": _vendor("h", r"f_[A-Za-z0-9]{30,}")
    + _VENDOR_END
    + "|"
    + _vendor("a", r"pi_org_[A-Za-z0-9]{30,}")
    + _VENDOR_END,
    "supabase": _vendor("s", r"b(?:p_[a-f0-9]{40}|_secret_[A-Za-z0-9_-]{20,})") + _VENDOR_END,
    "databricks": _vendor("d", r"api[a-f0-9]{32}(?:-[0-9]{1,2})?") + _VENDOR_END,
    "pulumi": _vendor("p", r"ul-[a-f0-9]{40}") + _VENDOR_END,
    "newrelic": _vendor("N", r"RAK-[A-Z0-9]{27}") + _VENDOR_END,
    "langsmith": _vendor("l", r"sv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}") + _VENDOR_END,
    # Sentry user tokens (hex) and organisation tokens (base64 and a secret).
    "sentry": _vendor("s", r"ntry(?:u_[a-f0-9]{64}" + _VENDOR_END + r"|s_[A-Za-z0-9+/=_]{30,})"),
    "tailscale": _vendor("t", r"skey-[A-Za-z0-9-]{20,}"),
    # HashiCorp Vault service, batch and recovery tokens.
    "hashicorp": _vendor("h", r"v[sbr]\.[A-Za-z0-9_-]{24,}"),
    "pypi": _vendor("p", r"ypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    "docker": _vendor("d", r"ckr_pat_[A-Za-z0-9_-]{20,}"),
    # A token a length limit cut short: a mined transcript cuts a Bash command at 200 characters and
    # adds "...", and an unknown tool's output at 2048 bytes. The rest of the token is gone, so no
    # rule above matches, and what is left still narrows the key down: a provider prefix, 4 or more
    # characters of its alphabet, and the ellipsis right after them. The prefix alone stays. The
    # vendor prefixes above are here too, but for the short or word-like ones ("key-", "hf_", "npm_",
    # "dapi", "pul-"), which prose cut short by "..." could start; Tailscale's takes its type word
    # too, so prose naming the format ("tskey-client-...") stays.
    "cut": r"(?<![A-Za-z0-9_-])(?:sk-ant-|sk-(?:proj|svcacct|admin|do)-|sk-(?!(?:ant|proj|svcacct|admin|do)-)"
    r"|gh[pousr]_|github_pat_"
    r"|xox[abposre]-|xapp-|AKIA|ASIA|AIza|GOCSPX-|ntn_"
    r"|do[opr]_v1_|shp(?:at|ca|pa|ss)_|gl(?:pat|dt|rt|ptt|cbt|oas|soat|ffct|imt|ft|agent)-"
    r"|(?:sk|rk)_(?:live|test)_|whsec_|SG\.|AGE-SECRET-KEY-|sbp_|sb_secret_|NRAK-|lsv2_|sntry[us]_"
    r"|tskey-(?:auth|client|api|scim|webhook)-|hv[sbr]\.|pypi-AgE|dckr_pat_)[A-Za-z0-9_-]{4,}(?=\.\.\.|…)",
    # A signed JWT (2026-11-09: Home Assistant long-lived tokens, printed bare, were mined). The
    # header is compact JSON from a library, so it starts "eyJ"; the payload is any base64url JSON
    # object, so it starts "e" ("eyJ", "e30" for {}, "ewo" for pretty JSON). Each part is bounded,
    # so a long run of "eyJ-eyJ-…" with no dot is scanned in linear time.
    "jwt": r"eyJ[A-Za-z0-9_-]{8,400}\.e[A-Za-z0-9_-]{2,16000}\.[A-Za-z0-9_-]{16,1000}",
    # A long base64 JSON object: ``bw encode`` output passed to ``bw edit`` carries the whole vault
    # item, password and all (2026-11-07). Compact JSON encodes to "eyJ", pretty JSON to "ewo",
    # "ew0" or "eyA". It must start a run (or follow a raw JSONL escape), so a long path holding
    # "…news/…" is not taken from its middle. A short one ("eyJ" + a cursor) is left alone.
    "blob": r"(?:(?<![A-Za-z0-9+])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))e[wy][A-Za-z0-9+/]{98,}={0,2}",
    # A TOTP or HOTP provisioning URI: its secret= is the second factor's seed.
    "otpauth": r"otpauth://[A-Za-z]{4}/[^\s\"'\\<>]+",
    # A bcrypt password hash. 2026-11-24: Caddy basic_auth lines and an app's admin user row reached 14
    # drawers; a hash of a person's password can be attacked offline, and no other rule took it. Every
    # variant ($2$, $2a$, $2b$, $2x$, $2y$), an ASCII cost of 04-31, then 53 characters of salt and digest.
    # A separator may be spelled "$", "%24" (URL) or "$" (JSON), and a "/" in the body "\/" (JSON) or
    # "%2F" (URL). The end only refuses a following letter or digit, so a hash closing a sentence
    # ("…W.") is still taken;
    # over-redacting a bcrypt-shaped non-hash is the accepted error.
    "bcrypt": r"(?:\$|%24|\\u0024)2[abxy]?(?:\$|%24|\\u0024)(?:0[4-9]|[12][0-9]|3[01])(?:\$|%24|\\u0024)"
    r"(?:[./A-Za-z0-9]|\\/|%2[Ff]){53}(?![A-Za-z0-9])",
    # A PEM private key (OpenSSH, RSA, EC, DSA, PKCS#8, encrypted or not): see _PEM.
    "pem": _PEM,
    # A PuTTY (.ppk) key's private lines: see _PPK.
    "ppk": _PPK,
}

# Not a hex run that is a digest of its label's length right after the label ("sha256:", or with a
# blank after the colon, in any case): 64 hex after sha256, 96 after sha384, 128 after sha512. The
# run must end there, as the hex shape's does. It is tried only where a run starts and reads at most
# 128 characters ahead, so the check stays linear.
_LABELLED_DIGEST = "".join(
    rf"(?!(?:(?<=(?i:{alg}):)|(?<=(?i:{alg}): ))[0-9a-fA-F]{{{n}}}(?![A-Za-z0-9_-]))"
    for alg, n in (("sha256", 64), ("sha384", 96), ("sha512", 128))
)

# Prefix-free shapes. They run as their OWN pass after the assignment rule, so a value beside a
# secret-ish name keeps "[redacted assignment]" and only a bare one reaches these kinds; and a value
# with fewer than 8 distinct characters (a mask like "Ab1Ab1Ab1...", a repeated filler) is left,
# since a random 20+ token or a 32-hex key has far more.
SHAPE_PATTERNS: Dict[str, str] = {
    # (2026-11-15: a judge's free-text "why" quoted a bare 32-character key; no vendor prefix).
    # A token of 20+ from [A-Za-z0-9_-] holding upper case AND lower case AND a digit. It must be a
    # whole run: not started right after a backslash (so in raw JSONL "\n<token>" the "n" of the
    # escape is never taken; the second branch starts the match after the escape instead).
    "token": r"(?:(?<![A-Za-z0-9_\\%-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))"
    r"(?![0-9a-fA-F]{40}(?![A-Za-z0-9_-]))"  # a git sha in any case is never a token
    r"(?!0x[0-9a-fA-F]{40}(?![A-Za-z0-9_-]))"  # nor an address in checksum case: it is public
    r"(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[0-9])"
    r"[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    # A hex run of 32+ (64-hex master keys, 32-hex API keys), EXCEPT exactly 40: a git commit sha,
    # one of the palace's most-searched strings. Cost, accepted by the lead 2026-11-15: a 40-hex
    # secret (a legacy GitHub OAuth token) passes. A digest right after its algorithm label
    # ("@sha256:<hex>", "SHA256: <hex>") stays too: the label says what it is, and on real
    # transcripts these were over a third of the hex placeholders. Unlabelled digests are redacted.
    # The label vouches for its own length only (2026-12-18 review: a key of any length written
    # after "sha256:" stayed); on local transcripts 423 sha256 digests had their own length and 4
    # another, cut ones.
    "hex": r"(?:(?<![A-Za-z0-9_\\%-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))(?![0-9a-fA-F]{40}(?![A-Za-z0-9_-]))"
    + _LABELLED_DIGEST
    # at least one letter: an all-digit run is a number, not hex (32 random hex digits hold no
    # letter about 3 times in ten million)
    + r"(?=[0-9]*[a-fA-F])"
    r"[0-9a-fA-F]{32,}(?![A-Za-z0-9_-])",
    # A quoted string of 17+ with no spaces, ONLY from the secret alphabet [A-Za-z0-9+/=_-], holding
    # upper+lower+digit, or two of them plus "+" or "=" (base64), and not starting "/". So quoted
    # paths, URLs, dotted names, timestamps ("2026-11-15T13:21:02Z") and snake_case names stay:
    # they hold a character outside the alphabet or a single class. Cost: a quoted secret that
    # holds "." or ":" passes here (the assignment rule may still take it).
    "quoted": r"(?<=[\"'`])(?!/)(?![0-9a-fA-F]{40}[\"'`])(?!0x[0-9a-fA-F]{40}[\"'`])"
    r"(?:(?=[A-Za-z0-9+/=_-]*[A-Z])(?=[A-Za-z0-9+/=_-]*[a-z])(?=[A-Za-z0-9+/=_-]*[0-9])"
    r"|(?=[A-Za-z0-9+/=_-]*[+=])"
    r"(?:(?=[A-Za-z0-9+/=_-]*[A-Z])(?=[A-Za-z0-9+/=_-]*[a-z])"
    r"|(?=[A-Za-z0-9+/=_-]*[A-Z])(?=[A-Za-z0-9+/=_-]*[0-9])"
    r"|(?=[A-Za-z0-9+/=_-]*[a-z])(?=[A-Za-z0-9+/=_-]*[0-9])))"
    r"[A-Za-z0-9+/=_-]{17,}(?=[\"'`])",
}
_SHAPE_MIN_DISTINCT = 8

# Kinds whose value may be short or guessable: an unkeyed hash of one would let any reader test
# guesses, so the placeholder carries none.
_UNHASHED = {"custom": "[redacted custom]", "code": "[redacted code]"}


class SecretPatternsUnavailable(RuntimeError):
    """The configured secret patterns could not be read or compiled. Writing without them could
    store a credential they would have caught, so the write stops instead. ``setting`` is the one in
    ``config.json`` that is wrong, when it is known."""

    def __init__(self, message: str = "", setting: Optional[str] = None):
        super().__init__(message)
        self.setting = setting


class SecretRedactionFailed(SecretPatternsUnavailable):
    """The detector raised on some text: a bug, not a config problem. The gates turn any such
    error into this one, so a caller that stops a write when the patterns cannot load stops this
    one too. It names the error's type only, and does not keep the error: an error's message can
    quote the text it failed on, and a UnicodeEncodeError holds the whole value. ``passing`` says
    that the text need not be the cause, as when there was no memory left."""

    passing = False


class RedactionKeyUnusable(SecretPatternsUnavailable):
    """``redaction.key`` could not be made, read or parsed. The message names the file, the reason
    and what to do, never the file's contents."""


class PersonalListUnavailable(SecretPatternsUnavailable):
    """The list of names to hide (:mod:`mempalace.personal`) cannot be used, or is not the one that
    the palace was used with. It stops what shows stored text, as an error of the detector does. The
    message says why, and holds no name."""


def why_unavailable(exc: SecretPatternsUnavailable) -> str:
    """Why the detector stopped a call, as a clause a caller may print, log or send to a client.

    A config error is named by its file and setting only: its own message can quote a configured
    pattern, and one written as a literal password is that password."""
    if isinstance(exc, SecretRedactionFailed):
        return str(exc)
    if isinstance(exc, PersonalListUnavailable):
        return home_as_tilde(exc)
    if isinstance(exc, RedactionKeyUnusable):
        fix = home_as_tilde(exc)
    else:
        fix = f"fix {exc.setting} in config.json" if exc.setting else "fix config.json"
    return f"secret redaction is unavailable ({fix})"


def error_text(exc: BaseException) -> str:
    """What ``exc`` says, for a line that is printed, logged or kept: an error of the detector's own
    by its cause (:func:`why_unavailable`), any other as it is."""
    return why_unavailable(exc) if isinstance(exc, SecretPatternsUnavailable) else str(exc)


@contextlib.contextmanager
def naming_the_cause() -> Iterator[None]:
    """For a module that is run alone: when the detector cannot work, the cause and exit code 1 in
    place of a traceback, whose last line can quote a configured pattern."""
    try:
        yield
    except SecretPatternsUnavailable as exc:
        why = why_unavailable(exc)
    else:
        return
    raise SystemExit(f"mempalace: {why}; the command stopped there")


# A placeholder this module wrote. Every pass matches it first and keeps it as it is, so a later
# pass never rewrites an earlier one's work, and redaction is idempotent even when a configured
# pattern would match its hex. An env placeholder's name is scanned before that (_redact_env_names).
# One that was made where there was no key for the hash (reading) names its kind alone. "unreadable"
# stands for a text that the detector failed on, where one had to be written all the same.
_HASHED_KINDS = "|".join(
    sorted({*DEFAULT_PATTERNS, *SHAPE_PATTERNS, "encoded", "ethkey", "keypair", "mnemonic"})
)
_PLACEHOLDER = (
    rf"\[redacted (?:[a-z]+ hmac:[0-9a-f]{{8}}|{_HASHED_KINDS}|custom|code|assignment|unreadable"
    r"|env [A-Za-z_][A-Za-z0-9_]{0,80})\]"
)

UNREADABLE_PLACEHOLDER = "[redacted unreadable]"

_KEEP = re.compile(_PLACEHOLDER)
# The same in an id of the knowledge graph, which writes a blank as an underscore, and an underscore
# as %5F. The blank after it counts too: a value that goes on after a placeholder is no placeholder.
_KEEP_IN_ID = re.compile(
    _PLACEHOLDER.replace(" ", "_").replace("[A-Za-z_][A-Za-z0-9_]{0,80}", "(?:%5F|[a-z0-9]){1,81}")
    + "_?"
)


def could_be_of(clean: str, text: str) -> bool:
    """Whether ``clean`` can be what the rules of some time made of ``text``: it has what stands
    around the placeholders, in the same order. What one of them stands for is not compared."""
    first, *between = _KEEP.split(clean)
    if not between:
        return text == clean
    last = between.pop()
    at, end = len(first), len(text) - len(last)
    if at > end or not text.startswith(first) or not text.endswith(last):
        return False
    for piece in between:
        found = text.find(piece, at, end)
        if found < 0:
            return False
        at = found + len(piece)
    return True


def placeholders_as_written(stored_id: str) -> str:
    """An id of the knowledge graph with its placeholders as :func:`redact` writes them, so that it
    knows them again. The name in one of an exported variable is read for secrets as always."""

    def written(m: re.Match) -> str:
        return m.group(0).replace("_", " ")

    return _KEEP_IN_ID.sub(written, stored_id)


class Pass(NamedTuple):
    """One scan: a placeholder this module wrote, then every kind's pattern, as one alternation with no
    capture group around them; and each kind's pattern alone, to name a match's kind (``_kind_at``).

    A named group per kind made the regex engine open a group at every branch, at every character:
    it skips a branch on its first character only when no group opens it. Measured on mixed text
    (2026-12-19), the built-in scan cost 0.47 s per MB with its 18 kinds in groups and 0.23 s
    without; with the 37 kinds of the vendor rules, 1.14 s and 0.30 s."""

    combined: re.Pattern
    kinds: List[str]
    singles: List[re.Pattern]


def _kind_at(scan: Pass, m: re.Match) -> Optional[str]:
    """The kind of ``m``, a match of ``scan.combined``; None for a placeholder, which stays as written.
    At a match's start the alternation takes the first branch that matches there, and nothing follows
    the branch, so the first pattern that matches alone at that start is the one it took."""
    text, start = m.string, m.start()
    if _KEEP.match(text, start):
        return None
    return next(k for k, single in zip(scan.kinds, scan.singles) if single.match(text, start))


# "\1".."\99" not itself escaped, or a numbered conditional "(?(1)…)" in any spelling an older
# Python accepts ("(?(+1)", "(?( 1)", a non-ASCII digit; ``\d`` is Unicode here).
# "(?i)", "(?ms)" and the like: a flag group closed with ")" rather than scoped with ":".
_GLOBAL_INLINE_FLAG = re.compile(r"(?<!\\)(?:\\\\)*\(\?[aiLmsux]+\)")

_NUMBERED_GROUP_REF = re.compile(r"(?<!\\)(?:\\\\)*\\[1-9]|\(\?\(\s*[+-]?\d")


def _pass(pairs: List[Tuple[str, str]]) -> Pass:
    body = "|".join(f"(?:{pattern})" for _kind, pattern in pairs)
    try:
        combined = re.compile(f"(?:{_PLACEHOLDER})|{body}")
        singles = [re.compile(pattern) for _kind, pattern in pairs]
    except re.error as exc:
        # A pattern with a global inline flag ("(?i)…") compiles alone but not inside a group;
        # scope it instead ("(?i:…)").
        raise SecretPatternsUnavailable(
            f"secret pattern does not combine: {exc}", "secret_patterns"
        ) from exc
    return Pass(combined, [k for k, _p in pairs], singles)


def _compile(extra: Tuple[str, ...], off: FrozenSet[str] = frozenset()) -> List[Pass]:
    """The passes, in order: every built-in shape in one, then one per configured pattern.
    Built-ins go first so a configured pattern that overlaps a provider token cannot take only
    part of it; one pass per configured pattern keeps their group names apart."""
    for pattern in list(DEFAULT_PATTERNS.values()) + list(extra):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise SecretPatternsUnavailable(
                f"invalid secret pattern {pattern!r}: {exc}", "secret_patterns"
            ) from exc
        if _GLOBAL_INLINE_FLAG.search(pattern):
            # Python 3.10 only warns about one inside a group; 3.11+ refuses it. Refuse it on all.
            raise SecretPatternsUnavailable(
                f"secret pattern {pattern!r} uses a global inline flag; scope it as (?i:...)",
                "secret_patterns",
            )
        if _NUMBERED_GROUP_REF.search(pattern):
            # Numbers count every group of the alternation, so "\2" would point at another
            # pattern's group as soon as one with groups shares the scan, and quietly stop matching.
            raise SecretPatternsUnavailable(
                f"secret pattern {pattern!r} uses a numbered group reference; name the group",
                "secret_patterns",
            )
    defaults = [(kind, p) for kind, p in DEFAULT_PATTERNS.items() if kind not in off]
    return ([_pass(defaults)] if defaults else []) + [_pass([("custom", p)]) for p in extra]


_SHAPE_PASSES: Dict[FrozenSet[str], Optional[Pass]] = {}


def _shape_pass(off: FrozenSet[str] = frozenset()) -> Optional[Pass]:
    """The shape kinds that are on, as one pass; None when every one is off."""
    if off not in _SHAPE_PASSES:
        kinds = [(kind, p) for kind, p in SHAPE_PATTERNS.items() if kind not in off]
        _SHAPE_PASSES[off] = _pass(kinds) if kinds else None
    return _SHAPE_PASSES[off]


# Every prefix-free shape needs a run of 17+ characters of the secret alphabet (quoted 17+, token 20+, hex 32+):
# one single-class scan decides whether the combined pass can match at all. Text with no such run (most
# prose, and adversarial runs of short keys) skips it (test_adversarial_runs_of_keys_scan_in_linear_time).
# A JSON "\/" or URL "%2F"/"%2B"/"%3D" counts as one character of the run, so an escaped key is not
# skipped here because its escapes break the run into pieces shorter than 17.
_SHAPE_HINT = re.compile(r"(?:[A-Za-z0-9_+/=-]|\\/|%2[BbFf]|%3[Dd]){17}")


# A base64 secret with no vendor prefix (2026-12-12). The token kind's alphabet stops at "+" and "/",
# so a bare base64 key was cut into pieces there and every piece under 20 characters was stored as it
# was: 637 of 1600 probes leaked a run of 8+, the longest 72. This kind takes the WHOLE run of the
# base64 alphabet (both variants: "+/" and "-_", "=" padding), 20 characters or more, holding at least
# one "+", "/" or "=". A run without any of them is the token kind's, which already takes it whole.
# A "/" may be spelled "\/" (JSON) and "+", "/", "=" as "%2B", "%2F", "%3D" (URL): they are part of
# the run, so an escaped key is not cut into pieces either. It starts a run (or follows a raw JSONL or
# URL escape), so it is never taken from the middle of one. Unbounded, and still linear: a run can
# start only where the previous character is outside the alphabet, and no unit is ambiguous.
_ENC_UNIT = r"(?:[A-Za-z0-9_+/=-]|\\/|%2[BbFf]|%3[Dd])"
_ENCODED = re.compile(
    r"(?:(?<![A-Za-z0-9_+/=\\%-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))"
    r"(?=[A-Za-z0-9_-]*(?:[+/=]|\\/|%2[BbFf]|%3[Dd]))"
    rf"{_ENC_UNIT}{{20,}}(?!{_ENC_UNIT})"
)
_ENC_ESCAPES = (
    ("\\/", "/"),
    ("%2B", "+"),
    ("%2b", "+"),
    ("%2F", "/"),
    ("%2f", "/"),
    ("%3D", "="),
    ("%3d", "="),
)


# An address in any case: 0x and exactly 40 hex digits. It is public, so no shape takes it.
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")

# An id of the Claude API: a prefix, "01" and 22 characters of base58. A transcript is full of
# them and each is an identifier, no key. Measured 2026-12-24 on one machine: all 107,388 distinct
# ids in Claude Code's own fields have this form. Only the whole form counts; `mempalace privacy
# check` says when the ids of a transcript no longer have it.
CLAUDE_ID = re.compile(r"(?:toolu|srvtoolu|msg|req)_01[1-9A-HJ-NP-Za-km-z]{22}")


def _looks_encoded(s: str) -> bool:
    """Whether a proposed run is a key rather than a path, a URL or a date.

    A run holding "+", or ending in "=" padding, and both cases is taken: paths, URLs and dates do not
    hold them in a 20+ run of this alphabet with mixed case. An "=" inside the run is an assignment
    ("SECRET_FILE=/run/…", "key=REDACTED-…", "line%3D<token>"), not padding, so it is no marker: such a
    run is judged by its "/" alone, or left to the other kinds. A run whose only marker is "/" has the
    shape of a path, so it
    must also be at least 15% upper case and 15% lower case, and the class (upper, lower, digit) must
    change between adjacent characters at least once per 4 characters. Random base64 averages 41% /
    41% upper / lower and about two class changes per 3 characters; a path ("-home-jp-Projects-x/
    2ca17ab7-9efe-…", "src/main/java/…/PlayerScreen2") has almost no upper case, and slash-joined words
    ("Claude/OpenAI/Gemini") change class at word starts only. The price is measured in the tests.
    """
    for esc, ch in _ENC_ESCAPES:
        s = s.replace(esc, ch)
    n = len(s)
    upper = sum(1 for c in s if "A" <= c <= "Z")
    lower = sum(1 for c in s if "a" <= c <= "z")
    if not upper or not lower:
        return False
    if "+" in s or s.endswith("="):
        return True
    if "/" not in s:
        return False
    if "0x" in s or "_01" in s:
        parts = s.split("/")
        rest = [p for p in parts if not _ADDRESS.fullmatch(p) and not CLAUDE_ID.fullmatch(p)]
        if len(rest) < len(parts):
            # A public address as a whole segment ("…/address/0x<40 hex>/…", an explorer URL) is
            # no key, nor is an id of the Claude API ("tool-results/toolu_…"), so the rest of the
            # run is judged without it. When the rest is no key either, the token kind sees the
            # segment and keeps it; when it is, the run goes whole.
            return _looks_encoded("/".join(rest))
    if upper * 100 < 15 * n or lower * 100 < 15 * n:
        return False
    return _class_changes(s) * 4 >= n


def _char_class(c: str) -> int:
    if "A" <= c <= "Z":
        return 1
    if "a" <= c <= "z":
        return 2
    if "0" <= c <= "9":
        return 3
    return 0


def _class_changes(s: str) -> int:
    """Adjacent pairs of letters or digits whose class differs (a separator pair counts as neither)."""
    return sum(1 for a, b in zip(s, s[1:]) if 0 != _char_class(a) != _char_class(b) != 0)


_ENC_EQ = re.compile(r"=|%3[Dd]")


def _assignment_end(s: str) -> int:
    """End of the first "=" (or "%3D") before any trailing padding, or -1: the end of a name.

    The padding is stripped once, then one forward search: a lookahead per "=" rescanned the padding
    from every one of them, quadratic on a long run of "=" (review round 2)."""
    end = len(s)
    while end:
        if s[end - 1] == "=":
            end -= 1
        elif end >= 3 and s[end - 3 : end] in ("%3D", "%3d"):
            end -= 3
        else:
            break
    m = _ENC_EQ.search(s, 0, end)
    return m.end() if m else -1


def _is_encoded(s: str) -> bool:
    return len(s) >= 20 and len(set(s)) >= _SHAPE_MIN_DISTINCT and _looks_encoded(s)


def _shape_spans(s: str, skip_hex: bool) -> List[Tuple[int, int]]:
    """The spans of ``s`` the combined shape pass (token, hex, quoted) replaces when run on ``s`` alone.

    An approximation of what that pass does in the surrounding text, not a simulation of it: without its
    context a quoted run loses the quotes the quoted kind needs. It decides only whether a run is cut,
    so a run it calls cut is taken as "encoded" even where in context the quoted kind would have taken
    it whole: the label can differ, the bytes taken never fall short."""
    shapes = _shape_pass()
    spans = []
    for m in shapes.combined.finditer(s):
        kind = _kind_at(shapes, m)
        if kind is None or len(set(m.group(0))) < _SHAPE_MIN_DISTINCT:
            continue
        if not (skip_hex and kind == "hex") and not CLAUDE_ID.fullmatch(m.group(0)):
            spans.append(m.span())
    return spans


# One part of an identifier between "_", "." or "-": a word ("token", "sha256"), UPPER ("SESSION",
# "ID2") or camelCase whose every capital starts a hump of 2+ lower case ("s3Bucket", "oauth2Token");
# digits only at the end of a word. Each piece starts on a class the one before cannot take, so a
# failing match cannot backtrack. Measured on random alphanumerics, with _is_name's mix test: 1.5% of
# 8-character heads pass as a name, 0.06% of 12, 0.015% of 17.
_NAME_PART = re.compile(r"[A-Za-z][a-z]*[0-9]*(?:[A-Z][a-z]{2,}[0-9]*)*|[A-Z]+[0-9]*")
_NAME_SEP = re.compile(r"[_.-]")


def _is_name(s: str) -> bool:
    """An assignment's left side ("token", "SECRET_FILE", "apiKey", "x-goog-auth"), as opposed to
    random text that merely precedes an "=" ("88osxydhKY", "CAHk2abc"): an identifier starts with a
    letter and has no "+" or "/", and it is not mixed at the rate random base64 is (both cases 15%+,
    a class change per 4 characters). When in doubt the whole run is taken: a name lost to a
    placeholder costs readability, a value byte kept in clear is a leak."""
    if not s[:1].isalpha():
        return False
    if not all(not p or _NAME_PART.fullmatch(p) for p in _NAME_SEP.split(s)):
        return False
    n = len(s)
    upper = sum(1 for c in s if "A" <= c <= "Z")
    lower = sum(1 for c in s if "a" <= c <= "z")
    return not (upper * 100 >= 15 * n and lower * 100 >= 15 * n and _class_changes(s) * 4 >= n)


def _name_of(s: str, eq: int) -> str:
    """The left side of an assignment that ends at ``eq`` (just past its "=" or "%3D")."""
    return s[: eq - (3 if s[eq - 3 : eq] in ("%3D", "%3d") else 1)]


def _keeps_name(s: str, eq: int) -> bool:
    """Whether the left side ``s[:eq]`` of an assignment may stay in clear when its value is taken.

    Only a name's shape stays, and only when what stays ("name=", "name%3D"), met alone on the next
    redact(), is not itself taken as padded base64: a name like "abcdefghijklmnopqRst" goes with its
    value, so redaction is idempotent (review round 1). Judged from the text alone, never from
    what follows it: a literal "[redacted " typed after a run must not keep it (review round 2)."""
    return _is_name(_name_of(s, eq)) and not _is_encoded(s[:eq])


def _keeps_option(s: str, eq: int) -> bool:
    """``_keeps_name`` for an option of a shell command ("--zone=")."""
    name = _name_of(s, eq)
    bare = name.lstrip("-")
    return len(name) - len(bare) in (1, 2) and _is_name(bare) and not _is_encoded(s[:eq])


# --- Which of those runs go -----------------------------------------------------------------------
# A shape cannot tell a key from a name in code, a digest or an id. Counted on local transcripts
# (2026-12-24, 348 files as a mine stores them), the four shapes took 1,567 distinct runs: 314 read
# as a name or a path, 375 were hex, and few had a secret's word near them. So a run goes when a
# word near it on its line says it may be a secret and it does not read as a name or a path, which
# leaves 102 of them; `"secret_shapes": "all"` takes every run. What that costs: a bare key
# printed with nothing beside it stays (`mempalace privacy check` counts such runs,
# ``unhinted_runs``).
SHAPE_MODES = ("hinted", "all")
_HINT_REACH = 250  # characters before the run in which a word counts, on its line
_HINT_AFTER = 80  # and after it: "<key> is the new password"
_HINT = re.compile(
    # Long words need no left end ("dbpassword", "accessToken"); short ones start a word, a part
    # after "_" or a camelCase hump. Every one ends its part: not "tokenizer", "author", "keyboard".
    # "login" is not one: on local transcripts it stood on the lines of 92 runs, in file listings.
    r"(?:(?i:secret|token|pass(?:word|wd|phrase|code)|credential|webhook|mnemonic"
    r"|passwort|kennwort|contrase[ñn]a)"
    r"|(?:(?<![^\W\d_])|(?<=[a-z0-9])(?=[A-Z])|(?=[A-Z][a-z]))"
    r"(?i:(?:api|priv|private|auth|access|secret|master|ssh|aes|rsa|enc|sign|signing)?key"
    r"|pwd|creds?|bearer|auth(?:orization|entication)?|oauth|session|cookie|seed|jwt"
    r"|t?otp|hmac|dsn|clave))"
    r"(?i:s)?(?![a-zà-ÿ])(?!(?<=[A-Z])[A-Z])"
    r"|(?i:κωδικ|κλειδ|συνθηματικ|μυστικ)"
    # A name no list knows, right before its value: DBPASS=, dbpw:, and a signed URL's sig=.
    r"|(?<!by)(?<!BY)(?<!com)(?<!COM)(?i:pass|pw)[0-9]{0,2}(?=\\?[\"']?[ \t]*[=:])|(?<=[?&])sig(?==)"
)
_HINT_SCAN = re.compile(rf"(?P<gone>{_PLACEHOLDER})|(?P<hint>{_HINT.pattern})")
# What counts as one character of the distance: a placeholder and a long run, so that replacing a
# value brings no word nearer to the next one and a second redact() judges the same.
_HINT_FILLER = re.compile(rf"{_PLACEHOLDER}|{_ENC_UNIT}{{17,}}")
_ANNOUNCES = re.compile(r"[:：][ \t*_`]*\Z")
_ABOVE_REACH = 300


class _Judge:
    """Whether a run that has a shape is taken, for the runs of one text.

    ``anywhere`` takes every run (``"secret_shapes": "all"``); None takes none and collects every
    one in ``left``; ``_COMMAND`` takes those that are no name and no public id, as in a shell
    command (``redact_command``); ``_NAMED`` reads the text as if a word for a secret stood right
    before it. The words of a line are read once,
    when its first run is met, whatever the number of runs in it. ``left`` collects the runs that
    stay only because no word stands near them."""

    def __init__(
        self,
        text: str,
        anywhere: Union[bool, str, None],
        left: Optional[List[Tuple[int, int]]] = None,
    ):
        self.text, self.anywhere, self.left = text, anywhere, left
        self._lo, self._hi = 0, -1  # the line read last
        self._starts: List[int] = []  # of its words, and their ends
        self._ends: List[int] = []
        self._fillers: List[int] = []  # ends of its fillers, and the characters saved up to each
        self._saved: List[int] = []
        self._announced: Optional[bool] = None

    def takes(self, start: int, end: int) -> bool:
        if self.anywhere is None:
            if self.left is not None:
                self.left.append((start, end))
            return False
        value = self.text[start:end]
        if CLAUDE_ID.fullmatch(value):
            return False
        if self.anywhere is True:
            return True
        if _reads_as_name(value):
            return False
        if self.anywhere == _COMMAND and _has_random_part(value):
            return True
        if self._hinted(start, end):
            return True
        if self.anywhere == _NAMED and self._lo == 0 and self._place(start) <= _HINT_REACH:
            return True
        if self.left is not None:
            self.left.append((start, end))
        return False

    def _read(self, start: int, end: int) -> None:
        text = self.text
        self._lo = text.rfind("\n", 0, start) + 1
        self._hi = text.find("\n", end)
        if self._hi == -1:
            self._hi = len(text)
        words = [
            m.span()
            for m in _HINT_SCAN.finditer(text, self._lo, self._hi)
            if m.group("gone") is None
        ]
        self._starts, self._ends = [a for a, _ in words], [b for _, b in words]
        self._fillers, self._saved, saved = [], [], 0
        if words or self.anywhere == _NAMED:
            for m in _HINT_FILLER.finditer(text, self._lo, self._hi):
                saved += len(m.group(0)) - 1
                self._fillers.append(m.end())
                self._saved.append(saved)
        self._announced = None

    def _place(self, at: int) -> int:
        """``at``, with each filler before it counted as one character."""
        i = bisect.bisect_right(self._fillers, at)
        return at - (self._saved[i - 1] if i else 0)

    def _hinted(self, start: int, end: int) -> bool:
        text = self.text
        if not (self._lo <= start and end <= self._hi):
            self._read(start, end)
        i = bisect.bisect_left(self._starts, end)
        if i:  # the last word before the run's end: in it ("acme_token_<random>"), or before it
            if self._place(start) - self._place(self._ends[i - 1]) <= _HINT_REACH:
                return True
        if i < len(self._starts):
            if self._place(self._starts[i]) - self._place(end) <= _HINT_AFTER:
                return True
        user = start  # https://<key>@host: the run may have taken the slashes
        while user < end and text[user] == "/":
            user += 1
        if text.startswith("@", end) and text[max(0, user - 3) : user] == "://":
            return True
        return self._under_a_label(start)

    def _under_a_label(self, start: int) -> bool:
        """Whether the run opens its line and the line above it ends in ":" and names a secret
        ("Here is the API key:"), a blank line or a code fence between them or not."""
        if start - self._lo > 40 or re.search(r"\w", self.text[self._lo : start]):
            return False
        if self._announced is None:
            above = self.text[max(0, self._lo - _ABOVE_REACH) : self._lo].split("\n")
            above = [line for line in above if line.strip() and not line.lstrip().startswith("```")]
            label = above[-1] if above else ""
            self._announced = bool(_ANNOUNCES.search(label)) and any(
                m.group("gone") is None for m in _HINT_SCAN.finditer(label)
            )
        return self._announced


_WORD_RUN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_VOWEL = re.compile(r"[aeiouyAEIOUY]")
_UNSAID = re.compile(r"[^aeiouyAEIOUY]{5}")
_RUN_PART = re.compile(r"[^_/.=%\\+-]+")


def _said(s: str) -> Tuple[int, int]:
    """The letters of ``s`` that stand in words one can say, and all its letters."""
    words = _WORD_RUN.findall(s)
    said = [w for w in words if len(w) >= 3 and _VOWEL.search(w) and not _UNSAID.search(w)]
    return sum(map(len, said)), sum(map(len, words))


def _reads_as_name(s: str) -> bool:
    """Whether a run is words written together, as a name in code or a path is
    ("parseHttp2RequestHeaders", "src/Components/OAuth2Screen"): four letters in five in a word
    one can say, and every part of 8 or more made of words too, so that "acme_live_<random>" is no
    name. Measured 2026-12-24: of invented random keys of 20 characters 0.2% read so, of 32 0.03%;
    of 770 names of that shape in source code 87%."""
    said, letters = _said(s)
    if not letters or said * 10 < letters * 8:
        return False
    for part in _RUN_PART.findall(s):
        if len(part) >= 8:
            said, letters = _said(part)
            if not letters or said * 10 < letters * 7 or _class_changes(part) * 10 >= len(part) * 4:
                return False
    return True


def _redact_encoded(
    text: str,
    skip_hex: bool = False,
    anywhere: Union[bool, str, None] = True,
    left: Optional[List[Tuple[int, int]]] = None,
) -> str:
    judge = _Judge(text, anywhere, left)

    def keeps(s: str, eq: int) -> bool:
        return _keeps_name(s, eq) or (anywhere == _COMMAND and _keeps_option(s, eq))

    def replace(m: re.Match) -> str:
        s = m.group(0)
        at = m.start()
        # "name=value" ("code=<key>" in a URL query, "token=<key>"): a lower-case name dilutes the
        # run's mix, so the value is judged alone first, and only it is replaced; the name stays when
        # it has a name's shape, else it is value bytes too and the whole run goes (review round 1).
        eq = _assignment_end(s)
        if eq > 0 and _is_encoded(s[eq:]):
            start = eq if keeps(s, eq) else 0
            if not judge.takes(at + start, m.end()):
                return s
            return s[:start] + _placeholder("encoded", s[start:])
        if _is_encoded(s):
            return _placeholder("encoded", s) if judge.takes(at, m.end()) else s
        # A run with an inner "=" that the later pass would cut a piece from (2026-12-13): it took
        # only the tail after the last "=", so "<17 random>=<5>=<27 random>" kept 24 characters of
        # the value in clear, and that kept head, ending in "=", read as padded base64 on the next
        # redact() (not idempotent; CHECK palace-secret-drawers failed on it). Take the whole value
        # span: after the name when the left side is a name, else the whole run. A value the later
        # pass takes whole ("line%3D<hex>") is left to it, so its kind stays.
        if eq > 0:
            spans = _shape_spans(s, skip_hex)
            if spans:
                start = eq if keeps(s, eq) else 0
                if spans != [(start, len(s))] and judge.takes(at + start, m.end()):
                    return s[:start] + _placeholder("encoded", s[start:])
        return s

    return _ENCODED.sub(replace, text)


# A bare key with no digit and no "+", "/" or "=" (Flow a249396b): the token kind
# needs a digit and the encoded kind a marker, so such a key stayed in clear: (54/64)^n of random
# base64 keys, 3.4% at 20 characters, 0.4% at 32. This kind takes a whole run of 20+ letters, "_"
# and "-" (no digit, no marker; ended like the encoded kind's run, and started like it or right
# after "="), holding both cases, 8+ distinct characters, and "breaks" of identifier case at least 3
# times and at least once per 12 characters: an upper-case run of 2+ letters ("HTTPRequest" has
# one), or one lower-case letter between two capitals ("IdFrom" has one). Random letters break that
# way about once per 4 characters; a long PascalCase name with a few acronyms or one-letter words
# ("TestSSHReusesAMasterOnlyFromAnAnchoredPrivateDir": 3 in 47) does not. Measured (2026-12-13, the
# a249396b harness, scripts/measure_letters_kind.py: 3000 random digitless keys per length against
# 12,014 distinct such runs from five repos' source): it misses 14% of 20-character keys, 6% of 24,
# 0.8% of 32, 0.4% of 43 and 0.2% of 48, and takes 0.57% of the source runs (69: most base64 data
# such as font and protobuf blobs, the rest acronym-dense names such as "CILinearToSRGBToneCurve"
# and C API names such as "Py_BEGIN_ALLOW_THREADS").
_LETTERS = re.compile(
    # it may start after "=" (a value: "key=<run>", "?code=<run>&"), as the token kind's run may
    r"(?:(?<![A-Za-z0-9_+/\\%-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2}))"
    r"(?=[A-Za-z_-]*[A-Z])(?=[A-Za-z_-]*[a-z])"
    r"[A-Za-z_-]{20,}(?![A-Za-z0-9_+/=\\%-])"
)
_LETTERS_MIN_BREAKS = 3
_LETTERS_PER_BREAK = 12


def _case_breaks(s: str) -> int:
    """Upper-case runs of 2+ letters, plus single lower-case letters between two capitals."""
    runs = [(c, len(list(g))) for c, g in itertools.groupby(s, key=_char_class)]
    n = 0
    for i, (c, k) in enumerate(runs):
        if c == 1 and k >= 2:
            n += 1
        elif (
            c == 2
            and k == 1
            and 0 < i < len(runs) - 1
            and runs[i - 1][0] == 1
            and runs[i + 1][0] == 1
        ):
            n += 1
    return n


def _redact_letters(
    text: str,
    anywhere: Union[bool, str, None] = True,
    left: Optional[List[Tuple[int, int]]] = None,
) -> str:
    judge = _Judge(text, anywhere, left)

    def replace(m: re.Match) -> str:
        s = m.group(0)
        b = _case_breaks(s)
        if (
            len(set(s)) < _SHAPE_MIN_DISTINCT
            or b < _LETTERS_MIN_BREAKS
            or b * _LETTERS_PER_BREAK < len(s)
            or not judge.takes(*m.span())
        ):
            return s
        return _placeholder("token", s)

    return _LETTERS.sub(replace, text)


def _redact_shapes(
    text: str,
    skip_hex: bool = False,
    off: FrozenSet[str] = frozenset(),
    anywhere: Union[bool, str, None] = True,
    left: Optional[List[Tuple[int, int]]] = None,
) -> str:
    """``text`` without the runs that have a shape, those ``_Judge`` takes: every one, or, not
    ``anywhere``, those a secret's word stands beside."""
    if not _SHAPE_HINT.search(text):
        return text
    if "encoded" not in off:
        text = _redact_encoded(text, skip_hex, anywhere, left)
    shapes = _shape_pass(off)
    if shapes is not None:
        judge = _Judge(text, anywhere, left)

        def replace(m: re.Match) -> str:
            kind = _kind_at(shapes, m)
            if kind is None or len(set(m.group(0))) < _SHAPE_MIN_DISTINCT:
                return m.group(0)
            if (skip_hex and kind == "hex") or not judge.takes(*m.span()):
                return m.group(0)
            return _placeholder(kind, m.group(0))

        text = shapes.combined.sub(replace, text)
    # The letters rule writes token placeholders, so "token" turns it off too.
    return text if "token" in off else _redact_letters(text, anywhere, left)


def _shape_runs(text: str) -> List[Tuple[int, int]]:
    """Every run of ``text`` that has a shape, one in another too; ids of the Claude API as well."""
    runs: List[Tuple[int, int]] = []
    _redact_shapes(text, anywhere=None, left=runs)
    return runs


def has_shape(value: str) -> bool:
    """Whether a shape would take the whole of ``value`` alone, were no word needed beside it."""
    return (0, len(value)) in _shape_spans(value, False)


def unhinted_runs(text: str) -> List[Tuple[int, int]]:
    """The runs of ``text``, already redacted, that have a secret's shape and stay because no word
    near them says they are one; names, paths and ids of the Claude API are not among them."""
    settings = _state()[1]
    left: List[Tuple[int, int]] = []
    if not settings.shapes_anywhere:
        _redact_shapes(text, False, settings.off, False, left)
    out: List[Tuple[int, int]] = []
    for start, end in sorted(left, key=lambda span: (span[0], -span[1])):
        if not out or start >= out[-1][1]:  # not a part of the run before it
            out.append((start, end))
    return out


# --- Random runs in a shell command ---------------------------------------------------------------
# An argument has no word beside it: ``./deploy.sh <key>``. So in a command every run that has a
# shape goes, unless it reads as a name or is a public id, and so does a random run of letters of
# one case with digits, which no shape takes below 32 hex digits. Measured 2026-12-26 on 54,263
# commands of local transcripts: 108 have more hidden than by the rules for text, and none of it is
# a path or a name with a date. "0x" and 64 hex digits goes too, also beside a word for a hash: a
# private key looks the same.
_COMMAND = "command"  # a value of ``anywhere``
_FIELDS = "fields"  # one more: the strings of a record, each of them read before
_NAMED = "named"  # and another: the name that text stands under, or beside, says it is a secret
# Ids that say what they are, alone or in a longer run ("pod-<uuid>"): a UUID, a git commit, an
# address and an id of the Claude API.
_PUBLIC_ID = re.compile(
    r"(?<![A-Za-z0-9])(?:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
    rf"|(?:0[xX])?[0-9a-fA-F]{{40}}|{CLAUDE_ID.pattern})(?![A-Za-z0-9])"
)
_ONE_CASE = re.compile(
    # The ends of the token shape, whose alphabet it has, and what the hex shape leaves.
    rf"{_PLACEHOLDER}|(?:(?<![A-Za-z0-9_\\%-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{{2}}))"
    + _LABELLED_DIGEST
    + r"(?:[a-z0-9_-]{20,}|[A-Z0-9_-]{20,})(?![A-Za-z0-9_-])"
)
_ONLY_HEX = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")
_RANDOM_LEAST = 16  # characters left once names and public ids are out
_RANDOM_LEAST_SHAPED = 10  # and in a run that has a shape
_RANDOM_LETTERS = 3  # "2026-12-25t13-21-02z" has two
_RANDOM_PER_CHANGE = 8


def _is_word(part: str) -> bool:
    """Whether a part of a run is a word, with a number or not ("http2"). A short one of capitals
    and digits is none: it is a group of a key written in groups ("24DOH-QNV78-…")."""
    if len(part) < 8 and part.isupper() and _class_changes(part):
        return False
    return _reads_as_name(part) and _class_changes(part) * 4 < len(part)


def _is_random(run: str, least: int = _RANDOM_LEAST) -> bool:
    """Whether what is left of ``run`` without its words and public ids is random: letters and
    digits that change places at least once in 8 characters. On invented values of 24 characters
    this takes 98% of small letters with digits and 99.6% of hex; of 8,172 runs with a digit in
    Python source it takes 57."""
    parts = [p for p in _RUN_PART.findall(_PUBLIC_ID.sub("", run)) if not _is_word(p)]
    plain = "".join(parts)
    return (
        len(plain) >= least
        and len(set(plain)) >= _SHAPE_MIN_DISTINCT
        and sum(map(str.isalpha, plain)) >= _RANDOM_LETTERS
        and sum(map(_class_changes, parts)) * _RANDOM_PER_CHANGE >= len(plain)
    )


def _has_random_part(run: str) -> bool:
    """Whether a run that has a shape has it from something random, not from a public id, a date
    or the short names of many folders: each part between slashes is judged alone."""
    return any(_is_random(part, _RANDOM_LEAST_SHAPED) for part in run.split("/"))


def _redact_one_case(text: str, off: FrozenSet[str]) -> str:
    def replace(m: re.Match) -> str:
        run = m.group(0)
        kind = "hex" if _ONLY_HEX.fullmatch(run) else "token"
        if run[0] == "[" or kind in off or not _is_random(run):
            return run
        return _placeholder(kind, run)

    return _ONE_CASE.sub(replace, text)


_lock = threading.Lock()
_cache: Dict[str, Any] = {"key": None, "patterns": None, "settings": None}

# The passes that write [redacted assignment] or [redacted code] go by their own names here, so one can
# be turned off without the others; "assignment" is the named-value pass (NAME=value, URL passwords,
# "key value" pairs). Every placeholder kind is a rule name too ("token" also turns off the letters
# rule, which writes token placeholders).
_PASS_RULES = frozenset(
    {
        "assignment",
        "code",
        "encoded",
        "env",
        "ethkey",
        "http",
        "k8s",
        "keypair",
        "mnemonic",
        "netrc",
        "pgpass",
        "webhook",
    }
)


def rule_names() -> FrozenSet[str]:
    """Every name ``secret_rules_off`` accepts."""
    return frozenset(DEFAULT_PATTERNS) | frozenset(SHAPE_PATTERNS) | _PASS_RULES


class _Settings(NamedTuple):
    """What config.json says beside secret_patterns (see ``_load``)."""

    off: FrozenSet[str] = frozenset()
    env: bool = True
    env_names: Tuple[str, ...] = ()
    env_ignore: Tuple[str, ...] = ()
    shapes_anywhere: bool = False


def config_switch(config: Dict[str, Any], key: str, default: bool = True) -> bool:
    """A protective switch in ``config.json``: on unless it holds the JSON value ``false``.

    The words the environment accepts do not count here: ``"off"``, ``0`` or ``"false"``
    leave it on, with one warning, so only a deliberate ``false`` turns redaction off.
    A missing key or ``null`` is the default, without a warning."""
    value = config.get(key)
    if isinstance(value, bool):
        return value
    if value is not None:
        from ._once import first_time

        shown = repr(value)
        if first_time("config_switch", key, shown):
            logger.warning(
                "%s in config.json is %s, not true or false; it %s on",
                key,
                shown[:40],
                "stays" if default else "counts as",
            )
        return True
    return default


def _string_list(config: Dict[str, Any], key: str) -> Tuple[str, ...]:
    raw = config.get(key, [])
    if not isinstance(raw, list) or not all(isinstance(v, str) and v for v in raw):
        raise SecretPatternsUnavailable(f"{key} must be a list of non-empty strings", key)
    return tuple(raw)


def _shapes_anywhere(config: Dict[str, Any]) -> bool:
    mode = config.get("secret_shapes")
    if mode is None:
        return False
    if not isinstance(mode, str) or mode not in SHAPE_MODES:
        raise SecretPatternsUnavailable(
            f"secret_shapes must be one of {list(SHAPE_MODES)}", "secret_shapes"
        )
    return mode == "all"


def _load() -> Tuple[List[Pass], _Settings]:
    from .config import MempalaceConfig

    config = MempalaceConfig()
    if getattr(config, "_file_config_state", "read") in ("unread", "unparsed"):
        raise SecretPatternsUnavailable("palace config unreadable; secret_patterns unknown")
    file_config = config._file_config
    extra = _string_list(file_config, "secret_patterns")
    off = frozenset(_string_list(file_config, "secret_rules_off"))
    unknown = sorted(off - rule_names())
    if unknown:
        raise SecretPatternsUnavailable(
            f"secret_rules_off names unknown rules {unknown}; known: {sorted(rule_names())}",
            "secret_rules_off",
        )
    settings = _Settings(
        off=off,
        env=config_switch(file_config, "secret_env"),
        env_names=_string_list(file_config, "secret_env_names"),
        env_ignore=_string_list(file_config, "secret_env_ignore"),
        shapes_anywhere=_shapes_anywhere(file_config),
    )
    return _compile(extra, off), settings


def _state() -> Tuple[List[Pass], _Settings]:
    key = config_signature()
    with _lock:
        if _cache["key"] != key:
            _cache["key"] = None  # a failed reload leaves no compiled patterns
            _cache["patterns"], _cache["settings"] = _load()
            _cache["key"] = key
        state = _cache["patterns"], _cache["settings"]
    # A key that is there and cannot be used stops every text, not only one with a hash to write:
    # otherwise a write would fail or not by what it holds. A missing key is made when needed.
    if _READING.get() is None:
        _key_in(os.path.dirname(key[0]), make=False)
    return state


def patterns() -> List[Pass]:
    """The compiled patterns, re-read when the config file changes. A config that cannot be read,
    a pattern that does not compile, a setting of the wrong type or a damaged ``redaction.key``
    fails closed: every call raises until it is fixed."""
    return _state()[0]


def rules_off() -> List[str]:
    """The rules ``secret_rules_off`` turns off, in order."""
    return sorted(_state()[1].off)


# --- The placeholder's hash ----------------------------------------------------------------------
# The 8 hex were the start of a plain SHA-256 of the value, so anyone holding a drawer or a search
# result could test guesses at a weak value that a shape caught (a quoted password) offline, one
# false match in about four billion (2026-12-18 review). They are an HMAC-SHA-256 under a random
# key that the first hashed placeholder makes in the config directory, readable by its owner only:
# the same value gives the same placeholder on this machine, and the hash confirms nothing without
# the key. Deleting the key starts a new one, and placeholders written after that differ from
# those already stored. A key that cannot be read or parsed stops every write, as a broken config
# does, and one that cannot be made stops a write that needs it; its contents are never quoted.
_KEY_HEX = re.compile(rb"[ \t\r\n]*([0-9a-fA-F]{64})[ \t\r\n]*")
_KEY_WAITS = 20
_key_lock = threading.Lock()
# "waited" is the file that was waited for and stayed empty (see _read_key).
_key_cache: Dict[str, Any] = {"sig": None, "key": None, "waited": None}


def _key_unusable(path: str, why: str) -> RedactionKeyUnusable:
    return RedactionKeyUnusable(
        f"redaction key {path} {why}; restore it, or delete it to start a new key: "
        "placeholders already stored keep the old key's hashes"
    )


def _key_not_made(path: str, why: str) -> RedactionKeyUnusable:
    return RedactionKeyUnusable(
        f"redaction key {path} cannot be made ({why}); check that its folder can be written to"
    )


def _make_key(path: str) -> None:
    """Put a new random key at ``path`` unless one is there: a key another process made first
    wins, so every process on the machine hashes with the same key."""
    from . import fsio

    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        fsio.make_private_dir(directory)
    line = (os.urandom(32).hex() + "\n").encode("ascii")
    fd, tmp = fsio.open_new_temp_file(directory, prefix=f".{KEY_FILE}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            # A link never replaces a file, and the key is whole before its name appears.
            os.link(tmp, path)
        except FileExistsError:
            return
        except OSError:
            # A filesystem with no hard links: create the name itself, never over a key.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                out = os.open(path, flags, 0o600)
            except FileExistsError:
                return
            with os.fdopen(out, "wb") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        fsio.fsync_directory(directory)
    finally:
        fsio.unlink_quietly(tmp)


def _open_key(path: str) -> Tuple[int, os.stat_result]:
    """``path`` open for reading, with its ``fstat``. Only a regular file is a key: a pipe there
    would hold every text until something wrote to it."""
    from . import fsio

    linked = os.path.islink(path)
    try:
        fd, st = fsio.open_source_file(os.path.realpath(path) if linked else path)
    except OSError as exc:
        why = f"cannot be read ({type(exc).__name__})"
        if os.path.exists(path) and not os.path.isfile(path):
            why = "is not a regular file"
        raise _key_unusable(path, why) from None
    # A key others can read lets them test guesses again, so it is closed to them: the open file,
    # not the name, which could lead elsewhere by now. A key kept behind a link is read, but the
    # file it leads to is not this module's to change.
    if os.name != "nt" and not linked and stat.S_IMODE(st.st_mode) & 0o077:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
    return fd, st


def _read_key(path: str) -> bytes:
    try:
        for _ in range(_KEY_WAITS):
            fd, st = _open_key(path)
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(4096)
            fresh = 0 <= time.time() - st.st_mtime <= 1
            if raw or not fresh or _key_cache["waited"] == (path, st.st_ino):
                break
            # Empty and new: with no hard links the name is there before the key is in it
            # (_make_key), so the process that is making it gets a moment to write it. Once: an
            # empty file that keeps a new date would hold every text for that moment.
            time.sleep(0.01)
        else:
            _key_cache["waited"] = (path, st.st_ino)
    except OSError as exc:
        raise _key_unusable(path, f"cannot be read ({type(exc).__name__})") from None
    m = _KEY_HEX.fullmatch(raw)
    if m is None:
        raise _key_unusable(path, "is not 64 hex digits")
    return bytes.fromhex(m.group(1).decode("ascii"))


def _key_in(directory: str, make: bool) -> Optional[bytes]:
    """The key in ``directory``, re-read when the file changes. A missing one is made there, or is
    ``None`` without ``make``."""
    path = os.path.join(directory, KEY_FILE)
    with _key_lock:
        sig = (path, file_signature(path))
        if sig[1] is not None and _key_cache["sig"] == sig:
            return _key_cache["key"]
        _key_cache["sig"] = None
        # A link to nowhere has no stat, but the name is taken: reading it says so.
        if sig[1] is None and not os.path.islink(path):
            if not make:
                return None
            try:
                _make_key(path)
            except OSError as exc:
                raise _key_not_made(path, type(exc).__name__) from None
        key = _read_key(path)
        _key_cache.update(sig=(path, file_signature(path)), key=key, waited=None)
        return key


def _hash_key() -> bytes:
    """This machine's key for placeholder hashes: read from the config directory, or made there
    on first use. A trial has its own."""
    trial = _TRIAL.get()
    if trial is not None:
        return trial.key
    from .config import _default_config_dir

    return _key_in(str(_default_config_dir()), make=True)


def check_new_key() -> None:
    """Raise when there is no key and its folder looks closed to a new one. Makes nothing."""
    from .config import _default_config_dir

    directory = str(_default_config_dir())
    if _key_in(directory, make=False) is not None:
        return
    folder = directory
    while not os.path.lexists(folder) and os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
    if not (os.path.isdir(folder) and os.access(folder, os.W_OK | os.X_OK)):
        raise _key_not_made(os.path.join(directory, KEY_FILE), "folder not writable")


# --- A trial run ---------------------------------------------------------------------------------
_KIND = re.compile(r"[a-z]+")


class _Trial(NamedTuple):
    """What a trial run keeps: a hash key of its own, and how many values each rule replaced."""

    key: bytes
    hidden: Counter[str]


def _count_added(tally: Counter[str], rule: str, before: str, after: str) -> None:
    """Add to ``tally`` the placeholders ``rule`` wrote, less those it wrote over. A placeholder's
    kind is its rule's name, except "assignment", which several rules write."""
    if after == before:
        return
    for text, sign in ((after, 1), (before, -1)):
        for m in _KEEP.finditer(text):
            kind = _KIND.match(text, m.start() + len("[redacted ")).group()
            tally[rule if kind == "assignment" else kind] += sign


_TRIAL: contextvars.ContextVar[Optional[_Trial]] = contextvars.ContextVar("trial", default=None)


@contextlib.contextmanager
def trial() -> Iterator[Counter[str]]:
    """Run the detector to see what it would do: ``redact()`` inside the block works as in a write,
    but hashes with a key made in memory, so no ``redaction.key`` is made, and the counter this
    yields says how many values each rule replaced, by the names ``secret_rules_off`` takes. The
    gates redact inside it even when they are switched off. A config or a ``redaction.key`` that
    would stop a write raises here too."""
    run = _Trial(os.urandom(32), collections.Counter())
    token = _TRIAL.set(run)
    try:
        yield run.hidden
    finally:
        _TRIAL.reset(token)


def in_trial() -> bool:
    return _TRIAL.get() is not None


class _Reading:
    """One text or answer that is read: whether the key for its hashes was found missing."""

    keyless = False


_READING: contextvars.ContextVar[Optional[_Reading]] = contextvars.ContextVar(
    "reading", default=None
)


@contextlib.contextmanager
def reading() -> Iterator[None]:
    """For text that is shown and not stored. What is hidden does not depend on ``redaction.key``,
    so where the key cannot be made or read a placeholder inside this block has no hash
    (``[redacted github]``), and the text is still read. A write needs the key: its placeholder
    stays, and without the hash nobody could check a value against it."""
    token = _READING.set(_Reading())
    try:
        yield
    finally:
        _READING.reset(token)


def _placeholder(kind: str, value: str) -> str:
    if kind in _UNHASHED:
        # A configured pattern may catch a guessable value (a password), and a one-time code is
        # six digits: a million guesses, which a reader on this machine, who has the key, can try.
        return _UNHASHED[kind]
    # Parsed JSON can hold half of a surrogate pair ("\udc80"), which plain UTF-8 refuses, inside
    # a value that may hold any character (an otpauth URI, a PEM header line). Any other string
    # encodes to the same bytes either way, so its placeholder is unchanged.
    data = value.encode("utf-8", "surrogatepass")
    read = _READING.get()
    if read is not None and read.keyless:
        return f"[redacted {kind}]"
    try:
        key = _hash_key()
    except RedactionKeyUnusable:
        if read is None:
            raise
        read.keyless = True  # and it is not looked for again in the same text
        return f"[redacted {kind}]"
    digest = hmac.new(key, data, hashlib.sha256).hexdigest()[:8]
    return f"[redacted {kind} hmac:{digest}]"


def names_secret(name: str) -> bool:
    """Whether a word of ``name`` says that a random-looking run beside it may be a secret."""
    return _HINT.search(f"{name}:") is not None


def redact(
    text: str, skip_hex: bool = False, skip_shapes: bool = False, named: bool = False
) -> str:
    """``text`` with every secret-shaped run replaced by its placeholder. ``skip_hex=True`` skips
    only the prefix-free ``hex`` shape, and is used only for a whole-hex value under a metadata key that
    names a digest or an id (a content hash for dedup); every other rule still applies.
    ``skip_shapes=True`` skips the broad prefix-free shapes (token, hex, quoted) and nothing else; it is
    used only for one identifier in an identity metadata field (``_redact_metadata``).
    ``named=True`` says that the name ``text`` stands under holds such a word (``names_secret``)."""
    return _tallied(text, skip_hex, skip_shapes, _NAMED if named else False)


def redact_fields(text: str) -> str:
    """The JSON of a record whose strings were read one by one, less what only a name or a field
    beside a string gives away. The shapes and the configured patterns know a value by itself, so
    they are left out: a pattern could match what stands for a long string here, and take all of it."""
    return _tallied(text, False, True, _FIELDS)


def _tallied(text: str, skip_hex: bool, skip_shapes: bool, anywhere: Union[bool, str]) -> str:
    trial = _TRIAL.get()
    if trial is None:
        return _redact(text, skip_hex, skip_shapes, None, anywhere)
    tally: Counter[str] = collections.Counter()
    clean = _redact(text, skip_hex, skip_shapes, tally, anywhere)
    trial.hidden.update(+tally)  # below zero: a placeholder the text already held went away
    return clean


# How much of a command is read past the part that is shown: enough for the end of a value the cut
# falls in, and for a word after it that says what it is.
_COMMAND_AHEAD = 1800


def redact_command(command: str, shown: Optional[int] = None) -> str:
    """A shell command without its secrets: what ``redact`` takes, and every long random run that
    is no name and no public id, with no word needed beside it.

    With ``shown`` the result is what the first ``shown`` characters of ``command`` become. A value
    the cut falls in is one placeholder, whole. No more than 1,800 characters past the cut are read,
    so a file written in a heredoc costs nothing."""
    if shown is not None:
        command = command[: shown + _COMMAND_AHEAD]
    trial, tally = _TRIAL.get(), collections.Counter()
    whole = _redact(command, False, False, None if trial is None else tally, _COMMAND)
    clean = whole if shown is None or len(command) <= shown else _cut(command, whole, shown)
    if trial is not None:
        _count_cut(tally, command, whole, clean)
        trial.hidden.update(+tally)
    return clean


def redact_then_cut(
    text: str, cut: Optional[Callable[[str], str]] = None, *, holds_json: bool = False
) -> str:
    """``cut`` of ``text`` without its secrets, for text that is stored only in part. Cut first, a
    value could lose its other half, or the word that says what it is. A trial counts what is in
    the part that is stored. ``holds_json`` says that ``json.dumps`` wrote strings of it, which are
    read as the text they stand for."""
    trial, tally = _TRIAL.get(), collections.Counter()
    counted = None if trial is None else tally
    whole = _redact_json_strings(text, counted) if holds_json else text
    whole = _redact(whole, False, False, counted)
    clean = whole if cut is None else cut(whole)
    if trial is not None:
        _count_cut(tally, text, whole, clean)
        trial.hidden.update(+tally)
    return clean


# A string of JSON, and the key before it when it is a shell command's. One with no end is taken as
# far as its line goes, so no quote in it is tried again.
_JSON_STRING = re.compile(
    r'(?P<command>"command": ?)?(?P<string>"[^"\\\n]*(?:\\.[^"\\\n]*)*(?P<end>")?)'
)


def _redact_json_strings(text: str, tally: Optional[Counter[str]]) -> str:
    """``text`` with the strings ``json.dumps`` wrote in it redacted as the text they stand for: a
    shell command as one, and any of more than one line, where a line ends in a "\\n" that the
    rules for lines do not know. A string on one line is left to the pass over the whole text, which
    knows its key, and so is one that ``json.dumps`` would write in another way."""

    def read(m: re.Match) -> str:
        written = m["string"]
        if not m["end"] or not (m["command"] or "\\n" in written):
            return m[0]
        try:
            value = json.loads(written)
        except ValueError:
            return m[0]
        if json.dumps(value) != written:
            return m[0]
        clean = _redact(value, False, False, tally, _COMMAND if m["command"] else False)
        return (m["command"] or "") + json.dumps(clean)

    return _JSON_STRING.sub(read, text)


def first_characters(text: str, shown: int) -> str:
    """The first ``shown`` characters of a redacted ``text``, and the rest of the placeholder that
    the last of them is in."""
    for mark in _KEEP.finditer(text):
        if mark.end() > shown:
            return text[: mark.end() if mark.start() < shown else shown]
    return text[:shown]


def last_characters(text: str, shown: int) -> str:
    """The last ``shown`` characters of a redacted ``text``, and the start of the placeholder that
    the first of them is in."""
    start = max(0, len(text) - shown)
    for mark in _KEEP.finditer(text):
        if mark.end() > start:
            return text[min(start, mark.start()) :]
    return text[start:]


def count_placeholders(text: str) -> int:
    return sum(1 for _ in _KEEP.finditer(text))


def _cut(command: str, clean: str, shown: int) -> str:
    """The start of ``clean``, a redacted ``command``, that the first ``shown`` characters of
    ``command`` became; a value the cut falls in is there as its placeholder. The text after each
    placeholder is looked for from the last one back, so where a value holds the same text it is
    found too late and less is shown, never more."""
    stop, last, after = len(clean), len(command), len(clean)
    for mark in reversed(list(_KEEP.finditer(clean))):
        text = clean[mark.end() : stop]
        at = command.rfind(text, 0, last)
        if at < 0:  # a rule left a part of another's placeholder
            at = max(0, last - len(text))
        if at < shown:
            break
        stop, after = mark.start(), mark.end()
        # A placeholder that was in the command stands for itself, any other for one character
        # or more.
        last = at - (len(mark.group(0)) if command.endswith(mark.group(0), 0, at) else 1)
    else:
        text, at = clean[:stop], 0
    start = stop - len(text)
    return clean[: start + shown - at] if at + len(text) >= shown else clean[:after]


# The rules other than "assignment" that write its placeholder.
_ASSIGNMENT_WRITERS = ("http", "k8s", "netrc", "pgpass", "webhook")


def _count_cut(tally: Counter[str], text: str, whole: str, clean: str) -> None:
    """Take off ``tally`` the placeholders that a cut left out: those of ``whole``, which ``text``
    became, that are not in ``clean``. One that ``text`` held before was never counted."""
    held, there, kept = (collections.Counter(_KEEP.findall(t)) for t in (text, whole, clean))
    for mark, n in (there - kept - held).items():
        rule = _KIND.match(mark, len("[redacted ")).group()
        for _ in range(n):
            if rule == "assignment" and tally[rule] <= 0:  # another rule wrote it
                rule = next((r for r in _ASSIGNMENT_WRITERS if tally[r] > 0), rule)
            tally[rule] -= 1


# --- Diffs and coloured text ---------------------------------------------------------------------
# A changed line of a diff has its mark right before the text ("-mysql -p…", "-MIIE…" in a private
# key that a commit takes out), and a coloured one an escape code that ends in a letter
# ("\x1b[32mDB_…"). A rule that reads the start of a line or of a word missed what it finds in the
# same text without them. So a text that has them is read twice: first as it is shown, with each
# mark a blank and no colour codes, then as it is written. What the first reading replaces is put
# into the text itself, where every mark and code outside the values stays.
#
# A colour code: any control sequence of a terminal, or one that code or JSON writes ("\033[0;31m",
# "\e[0m", "\u001b[39m").
_COLOUR = re.compile(r"\x1b\[[0-9;?]{0,40}[A-Za-z]|\\(?:u001[bB]|x1[bB]|033|e)\[[0-9;]{0,40}[mK]")
# What may stand before the mark: a line break, raw or JSON-escaped, then the arrow of a mined Bash
# output, a line number, a tab (a Makefile's "-" is no part of the command either), or the blank of
# a merge's first column.
_MARK_LEAD = r"(?P<br>\n|\\n)(?:[ \t]{0,8}(?:\d{1,6}(?:\t|→|\\t)|→)[ \t]?|[ \t])?"
# One mark, or the two of a merge. The dashes of a key's BEGIN and END lines and of a flag that
# names a secret ("--password X", see _blank_mark) are not marks. Nor is a "+" that base64 has at
# the start of a line: the line above it is 40 or more of its characters. In an added key the same
# "+" is a mark, and there a line reads alike with it.
_B64_ABOVE = "".join(rf"(?<![A-Za-z0-9+/=]{{40}}{end})" for end in (r"\n", r"\r\n", r"\\n"))
_MARK = re.compile(
    rf"{_MARK_LEAD}(?P<mark>"
    rf"(?:(?=\+{{1,2}}(?![A-Za-z0-9+/]))|{_B64_ABOVE})\+{{1,2}}"
    r"|-{1,2}(?=-----[^-])|-(?=--[A-Za-z])|(?!-----[^-])-{1,2})"
)
# A text with a changed line: a hunk's header, or a mark that is no bullet ("- item") and no rule.
_CHANGED = re.compile(rf"@@ -\d|{_MARK_LEAD}(?:\+|-(?:[ \t]{{2}}|-{{0,3}}[^\s-]))")
_SHOWN_ROUNDS = 4


def _blank_mark(m: re.Match) -> str:
    if m["mark"] == "--":
        flag = _FLAG.match(m.string, m.start("mark"))
        if flag and _SECRET_NAME.search(flag["name"]):
            return m[0]
    return m["br"] + " " * (m.end() - m.end("br"))


def _as_shown(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """``text`` as a reader sees it, and its colour codes, which are left out. Each mark of a diff
    is a blank, and so is the arrow or the line number before it."""
    codes = [m.span() for m in _COLOUR.finditer(text)] if "[" in text else []
    shown = text
    if codes:
        starts, ends = zip(*codes)
        shown = "".join(text[a:b] for a, b in zip((0, *ends), (*starts, len(text))))
    lines = "\n" + shown
    if _CHANGED.search(lines):
        shown = _MARK.sub(_blank_mark, lines)[1:]
    return shown, codes


def _as_written(text: str, shown: str, clean: str, codes: List[Tuple[int, int]]) -> str:
    """``clean``, which the rules made of ``shown``, with the marks and the codes that ``text`` has
    outside the values they replaced."""
    at, lengths = [], [0]  # each code's place in ``shown``, and the length of all up to it
    for start, end in codes:
        at.append(start - lengths[-1])
        lengths.append(lengths[-1] + end - start)
    pieces, marks = _KEEP.split(clean), _KEEP.findall(clean)
    out, pos = [], 0
    for i, piece in enumerate(pieces):
        start = shown.find(piece, pos) if i < len(marks) else len(shown) - len(piece)
        if i == 0 or not piece and i < len(marks):
            start = pos
        end = start + len(piece)
        if start < pos or not shown.startswith(piece, start):
            out.append(piece)  # a rule rewrote more than a value: its text stands
        elif piece or i in (0, len(marks)):
            out.append(
                text[
                    start + lengths[bisect.bisect_left(at, start)] : end
                    + lengths[bisect.bisect_right(at, end)]
                ]
            )
            pos = end
        if i < len(marks):
            out.append(marks[i])
            if shown.startswith(marks[i], pos):  # it was there: what follows is after it
                pos += len(marks[i])
    return "".join(out)


def _redact(
    text: str,
    skip_hex: bool,
    skip_shapes: bool,
    tally: Optional[Counter[str]] = None,
    anywhere: Union[bool, str] = False,
) -> str:
    """``redact``, with what each rule replaced counted in ``tally``. ``anywhere`` takes a run that
    has a shape without a word beside it, whatever ``secret_shapes`` says; ``_COMMAND`` reads
    ``text`` as a shell command."""
    for _ in range(_SHOWN_ROUNDS):
        shown, codes = _as_shown(text)
        before = text
        if shown != text:
            clean = _redact_as_it_is(shown, skip_hex, skip_shapes, tally, anywhere)
            if clean != shown:
                text = _as_written(text, shown, clean, codes)
        text = _redact_as_it_is(text, skip_hex, skip_shapes, tally, anywhere)
        if shown == before or text == before:
            break  # nothing to read twice, or neither reading finds more
    return text


def _redact_as_it_is(
    text: str,
    skip_hex: bool,
    skip_shapes: bool,
    tally: Optional[Counter[str]],
    anywhere: Union[bool, str],
) -> str:
    passes, settings = _state()
    command, fields = anywhere == _COMMAND, anywhere == _FIELDS
    anywhere = settings.shapes_anywhere or anywhere
    if not text:
        return text
    off = settings.off
    clean = text

    def done(rule: str, after: str) -> str:
        if tally is not None:
            _count_added(tally, rule, clean, after)
        return after

    if settings.env and "env" not in off:
        clean = done("env", _redact_env(clean, settings.env_names, settings.env_ignore))
    # Before the passes that keep a placeholder whole.
    clean = done("env", _redact_env_names(clean, settings, skip_hex, skip_shapes))
    for scan in passes:

        def replace(m: re.Match, scan=scan) -> str:
            kind = _kind_at(scan, m)
            if kind is None or (fields and kind == "custom"):
                return m.group(0)
            return _placeholder(kind, m.group(0))

        clean = done("custom", scan.combined.sub(replace, clean))
    for rule, rewrite in (
        ("pem", _redact_pem_tails),
        ("code", _redact_codes),
        ("http", _redact_http_credentials),
        ("k8s", _redact_k8s_secrets),
        ("netrc", _redact_netrc),
        ("pgpass", _redact_pgpass),
        ("mnemonic", _redact_mnemonics),
        ("keypair", _redact_keypairs),
    ):
        if rule not in off:
            clean = done(rule, rewrite(clean))
    # Named values are judged partly by distance (a field's braces, a vault item's marker), and
    # replacing one value moves its neighbours closer. Each pass only adds placeholders (one is
    # never replaced), so passes repeat until nothing changes. A cascade that has not settled by
    # the cap fails closed: one wide pass judges by presence anywhere in the text, not distance,
    # which redacts a superset and is itself a fixed point. Either way a second redact() changes
    # nothing.
    # The passes after the assignments (bare key values, webhook ids, shapes) can make a list the assignments
    # rejected readable: a long reference shortened to a placeholder fits the reference form, an encoded run that
    # broke a list item becomes a placeholder item (review round 8). So when one of them changes the text, the
    # assignments run again on the result, until a round in which the later passes change nothing: then the
    # assignments are settled and so are they. Their placeholders hold no long run, no digit after a webhook label
    # and no 28-character id, so a later round finds nothing new for them; two rounds settle it, and the cap is a
    # backstop: were it reached, every rule has still run on the text, but a second redact() could take more.
    # The fixed point is for the built-in rules. A configured pattern is matched first, once, and one written to
    # match a placeholder (``password=\[redacted assignment\]``) takes it on a second call; that holds on the scalar
    # rule as much as on lists (review round 9), and is why configured patterns are kept to a credential's shape.
    for _ in range(_LATE_ROUNDS):
        if "assignment" not in off:
            for _ in range(_ASSIGNMENT_PASSES):
                again = _redact_assignments(clean)
                if again == clean:
                    break
                clean = done("assignment", again)
            else:
                clean = done("assignment", _redact_assignments(clean, wide=True))
        settled = clean
        if "assignment" not in off:
            clean = done("assignment", _redact_bare_key_values(clean))
            clean = done("assignment", _redact_logins(clean))
        if "webhook" not in off:
            clean = done("webhook", _redact_webhook_ids(clean))
        if not skip_shapes:
            clean = done("token", _redact_shapes(clean, skip_hex, off, anywhere))
        if command:
            clean = done("token", _redact_one_case(clean, off))
        if "ethkey" not in off:
            # Last: a 0x value is judged by the words around it, which the passes above may
            # have replaced (see _redact_hex_keys).
            clean = done("ethkey", _redact_hex_keys(clean))
        if clean == settled:
            break
    return text if clean == text else clean


_ASSIGNMENT_PASSES = 8
_LATE_ROUNDS = 4

# A bare ``key`` or ``access`` name is too common to be a secret name (``sort(key=…)``, ``key: value``
# in prose), so _SECRET_NAME leaves it; but a long random-looking value right after one is a
# credential: ``spire key=<word-slug-and-digits>``, a share link's ``?access=<uuid>`` (W9, 2026-12-03:
# three such values in a live transcript were redacted by PATCH and re-filed by the next mine). Only
# a whole run of 28-40 from [A-Za-z0-9-] holding a letter AND a digit, with 8+ distinct characters,
# and not a 40-hex git sha, is taken; the name must stand alone (not "monkey", "api.key", "my-key").
_BARE_KEY_VALUE = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?i:key|access)(?:\\?[\"'])?[ \t]*[=:][ \t]*(?:\\?[\"'])?"
    r"(?P<v>(?![0-9a-fA-F]{40}(?![A-Za-z0-9_-]))"
    r"(?=[A-Za-z0-9-]*[A-Za-z])(?=[A-Za-z0-9-]*[0-9])[A-Za-z0-9-]{28,40})(?![A-Za-z0-9_\-])"
)


def _redact_bare_key_values(text: str) -> str:
    if "=" not in text and ":" not in text:
        return text

    def replace(m: re.Match) -> str:
        v = m.group("v")
        if len(set(v)) < _SHAPE_MIN_DISTINCT:
            return m.group(0)
        return m.group(0)[: m.start("v") - m.start()] + ASSIGNMENT_PLACEHOLDER

    return _BARE_KEY_VALUE.sub(replace, text)


# A webhook id beside the words that name it (2026-12-13: Home Assistant's "Device(s) with webhook id(s) <id>"
# error reached a transcript cut to a 22-hex fragment by a probe's `cut -c`; the whole 64-hex id is caught by the
# hex shape, the fragment was not, and a webhook id is a bearer credential: whoever holds it can call the hook).
# Two rules (narrowed after nine review rounds; values nested in lists, objects or escaped JSON are
# design work on branch feat/redact-webhook-json-scan, Flow d9e1df03):
# (A) An assignment: the label (quoted or not), then ":" or "=". A quoted value goes up to its closing quote; a
#     backslash-escaped quote inside it does not close it, a newline does. An unquoted scalar goes up to the next
#     blank, comma, semicolon, quote, backslash, bracket or brace, and so does each further scalar after ", " that
#     holds a digit. A quoted key with an unquoted value gets the placeholder in its own quotes, so JSON stays valid.
#     A value that opens "[" or "{" is not read here; a YAML "!secret <name>" reference is left.
# (B) Prose: the label, then blanks only. The next blank-delimited token goes if it holds a digit, and so does each
#     further token after one that ends in "," (HA lists several ids that way); "webhook id(s) are not registered"
#     passes through.
_WEBHOOK_LABEL = re.compile(
    # the left boundary also refuses "-" and ".", so "not-webhook_id" and "x.webhook_id" are not labels (r10)
    r"(?<![A-Za-z0-9_.-])(?i:webhook[ _-]?ids?(?:\(s\))?|local[ \t]+webhook)(?![A-Za-z0-9_])"
    # one separator that cannot split a run of blanks two ways (review round 1: "[ \t]*[=:]?[ \t]*" backtracked
    # quadratically, 6 s on "webhook id" + 10,000 spaces + "!")
    r"(?P<q1>\\?[\"'])?(?:(?P<asg>[ \t]*[=:][ \t]*)|[ \t]+)(?P<q2>\\?[\"'])?"
)
# A quoted value's body: no alternative can match the same text two ways, so the scan is linear. Inside a JSON string
# (the quote written \"), the body ends at the next \" or at a bare " (the outer string's end).
_WEBHOOK_QUOTED_BODY = {
    '"': re.compile(r'(?:[^"\\\n]|\\[^\n])*'),
    "'": re.compile(r"(?:[^'\\\n]|\\[^\n])*"),
    '\\"': re.compile(r'(?:[^"\\\n]|\\[^"\n])*'),
    "\\'": re.compile(r"(?:[^'\\\n]|\\[^'\n])*"),
}
_WEBHOOK_SCALAR = re.compile(r"[^\s,;\"'\\\[\]{}]+")
_WEBHOOK_LIST_SEP = re.compile(r",[ \t]*")
# A prose id token: id and base64 characters only, so it stops at a quote, backslash, bracket, brace, comma, semicolon
# or paren and leaves the structure around it (review round 10: {"message":"webhook id 4217"} lost its quote).
_WEBHOOK_TOKEN = re.compile(r"[A-Za-z0-9_+/=.-]+")


def _webhook_scalar_end(text: str, i: int) -> int:
    """End of an unquoted assigned value at i (rule A); == i when there is none to redact."""
    if text.startswith("!secret", i):
        return i
    m = _WEBHOOK_SCALAR.match(text, i)
    if m is None:
        return i
    end = m.end()
    while (sep := _WEBHOOK_LIST_SEP.match(text, end)) is not None:
        nxt = _WEBHOOK_SCALAR.match(text, sep.end())
        if nxt is None or not any(c.isdigit() for c in nxt.group(0)):
            break
        end = nxt.end()
    return end


def _webhook_prose_end(text: str, i: int) -> int:
    """End of the id token(s) starting at i (rule B); == i when the next token holds no digit."""
    end, j = i, i
    while (tok := _WEBHOOK_TOKEN.match(text, j)) is not None and any(
        c.isdigit() for c in tok.group(0)
    ):
        end = tok.end()
        sep = _WEBHOOK_LIST_SEP.match(text, end)
        if sep is None:
            break
        j = sep.end()
    while end > i and text[end - 1] == ".":
        end -= 1  # a full stop after the last id stays; , ; ! ? ) never enter a token
    return end


def _redact_webhook_ids(text: str) -> str:
    if "webhook" not in text.lower():
        return text
    out, pos = [], 0
    while (m := _WEBHOOK_LABEL.search(text, pos)) is not None:
        q1, q2, i = m.group("q1"), m.group("q2"), m.end()
        if q2:
            end = _WEBHOOK_QUOTED_BODY[q2].match(text, i).end()
            if m.group("asg") is None and not any(c.isdigit() for c in text[i:end]):
                end = i  # prose quotes a word: the digit rule holds there too ('webhook id "disabled"', r10)
        elif m.group("asg") is not None:
            end = _webhook_scalar_end(text, i)
        else:
            end = _webhook_prose_end(text, i)
        if end <= i:
            out.append(text[pos:i])
            pos = i
            continue
        value = q1 + ASSIGNMENT_PLACEHOLDER + q1 if (q1 and not q2) else ASSIGNMENT_PLACEHOLDER
        out.append(text[pos:i] + value)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# A one-time code beside the words that say what it is, either way round: "G-482913 is your Google
# verification code", "Your sign-in code is 482913", "Security code: 4829" (2026-11-08: a Google
# sign-in code was mined). Only the digits are replaced, with no hash: six digits are easy to
# guess. A code in other prose passes through.
_CODE_WORD = r"(?:verification|sign-?in|log-?in|security|confirmation|one-time|access|auth|2fa|otp)"
_CODE = re.compile(
    r"(?i:(?:(?<=G-)|(?<![0-9\-]))(?P<a>[0-9]{4,8})[ \t]+is[ \t]+your[ \t]+(?:[a-z0-9]+[ \t]+){0,3}"
    + _CODE_WORD
    + r"[ \t]+code"
    + r"|"
    + _CODE_WORD
    + r"[ \t]+code(?:[ \t]+is)?[ \t]*(?:[:=][ \t]*)?(?:G-)?(?P<b>[0-9]{4,8})(?![0-9]))"
)
CODE_PLACEHOLDER = "[redacted code]"


def _redact_codes(text: str) -> str:
    if "code" not in text.lower():
        return text
    out, pos = [], 0
    for m in _CODE.finditer(text):
        start, end = m.span("a") if m.group("a") is not None else m.span("b")
        out.append(text[pos:start])
        out.append(CODE_PLACEHOLDER)
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


# --- Values of this process's environment ------------------------------------------------------
# A secret exported to the session (GH_TOKEN, an API key, a database password) has its exact value
# known here, whatever its shape: wherever that value appears, it becomes [redacted env NAME]. The
# name stays, so the text still says which secret stood there, and no hash of the value is given,
# since it may be guessable. Only variables whose name says secret are read (KEY, TOKEN, SECRET,
# PASSWORD, PWD, DSN and the like, as a word of the name), and only values of 8+ characters with
# 5+ different ones, so a short or repetitive value cannot take unrelated text. Names that only
# look like it (SSH_AUTH_SOCK, XAUTHORITY, PWD itself, *_PATH, *_DIR, *_FILE, XDG_*, DBUS_*) are
# skipped. The secret names are found again whenever the set of names changes, and their values
# are read on every call, so a variable set or changed later counts too. Only exported values are
# seen: one that sits only in a .env file is left to the named-value pass. A JSON-escaped copy of a
# value is taken too.
_ENV_SECRET_WORD = re.compile(
    r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASS|PASSWD|PASSWORD|PASSPHRASE|PWD|CREDENTIALS?|AUTH|PAT"
    r"|DSN)(?:_|$)|PASSWORD|SECRET|TOKEN",
    re.IGNORECASE,
)
_ENV_NOT_SECRET = re.compile(
    r"PWD|OLDPWD|SSH_AUTH_SOCK|XAUTHORITY|SESSION_MANAGER|(?:XDG|DBUS)_\w*|\w*_(?:PATH|DIR|FILE|SOCK)",
    re.IGNORECASE,
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,80}")
_ENV_MIN_LENGTH, _ENV_MIN_DISTINCT = 8, 5
_env_lock = threading.Lock()
_env_cache: Dict[str, Any] = {"all": None, "names": (), "items": None, "pass": None}


@functools.lru_cache(maxsize=4096)
def _env_secret_name(name: str, extra: Tuple[str, ...] = (), ignore: Tuple[str, ...] = ()) -> bool:
    """Whether ``name`` holds a secret: by its words, or because ``secret_env_names`` lists it
    (a name or a glob); ``secret_env_ignore`` wins over both."""
    if _ENV_NAME.fullmatch(name) is None:
        return False  # it could not be named in a placeholder
    if any(fnmatch.fnmatchcase(name, glob) for glob in ignore):
        return False
    if any(fnmatch.fnmatchcase(name, glob) for glob in extra):
        return True
    return _ENV_NOT_SECRET.fullmatch(name) is None and _ENV_SECRET_WORD.search(name) is not None


def _env_pass(
    extra: Tuple[str, ...] = (), ignore: Tuple[str, ...] = ()
) -> Optional[Tuple[re.Pattern, Dict[str, str]]]:
    """The exported secrets' values as one pattern, and each value's variable name."""
    every_name = (tuple(os.environ), extra, ignore)
    with _env_lock:
        known = _env_cache["all"] == every_name
        secret_names = _env_cache["names"]
    if not known:
        secret_names = tuple(
            sorted(name for name in every_name[0] if _env_secret_name(name, extra, ignore))
        )
        with _env_lock:
            _env_cache["all"], _env_cache["names"] = every_name, secret_names
    items = []
    for name in secret_names:
        value = os.environ.get(name)
        if value and len(value) >= _ENV_MIN_LENGTH and len(set(value)) >= _ENV_MIN_DISTINCT:
            items.append((name, value))
    items = tuple(items)
    with _env_lock:
        if _env_cache["items"] == items:
            return _env_cache["pass"]
    names: Dict[str, str] = {}
    for name, value in items:
        for form in (value, json.dumps(value)[1:-1]):
            names.setdefault(form, name)
    built = None
    if names:
        # Longest first, so a value that holds another is taken whole.
        values = "|".join(re.escape(v) for v in sorted(names, key=len, reverse=True))
        built = re.compile(f"(?P<keep>{_PLACEHOLDER})|{values}"), names
    with _env_lock:
        _env_cache["items"], _env_cache["pass"] = items, built
    return built


def _redact_env(text: str, extra: Tuple[str, ...] = (), ignore: Tuple[str, ...] = ()) -> str:
    built = _env_pass(extra, ignore)
    if built is None:
        return text
    combined, names = built

    def replace(m: re.Match) -> str:
        if m.group("keep") is not None:
            return m.group(0)
        return f"[redacted env {names[m.group(0)]}]"

    return combined.sub(replace, text)


def exported_values() -> Tuple[str, ...]:
    """What the environment pass would hide now: the value of each exported secret, in every form it
    looks for; none while it is off. For :func:`mentions`, not to be shown."""
    with reading():
        settings = _state()[1]
    if not settings.env or "env" in settings.off:
        return ()
    built = _env_pass(settings.env_names, settings.env_ignore)
    return tuple(built[1]) if built else ()


def mentions(text: str, values: Tuple[str, ...]) -> bool:
    """Whether one of ``values`` is in ``text``, as it is written or as a reader sees it. Much
    cheaper than to redact it."""
    if any(value in text for value in values):
        return True
    shown = _as_shown(text)[0]
    return shown != text and any(value in shown for value in values)


def redact_exported(text: str) -> str:
    """``text`` with the values of exported secrets replaced and nothing else, whatever
    ``secret_env`` and ``secret_rules_off`` say: for text shown to a person, not stored."""
    settings = _state()[1]
    return _redact_env(text, settings.env_names, settings.env_ignore)


_ENV_PLACEHOLDER = re.compile(r"\[redacted env (?P<name>[A-Za-z_][A-Za-z0-9_]{0,80})\]")


def _redact_env_names(text: str, settings: _Settings, skip_hex: bool, skip_shapes: bool) -> str:
    """Each env placeholder's name, redacted as it would be bare.

    Every pass keeps a placeholder as written, and the name may be any identifier of up to 81
    characters, so a value written as one ("[redacted env <token>]") was never scanned (2026-12-18
    review: tokens, hex keys, vendor tokens, an exported secret, a configured pattern). A name that
    redact() changes alone is replaced by what it gives, so the placeholder no longer reads as one,
    and the placeholders inside it are kept. The name of a variable the env pass reads stays as it
    is, whatever its shape: a name is no secret, and the env pass writes only such names, so the
    redact() of a name meets no placeholder it must judge again, even when one variable's value is
    another's name. A value judged by its neighbours ("PASSWORD=" before a weak one) is judged
    alone here, so written as a name it stays; only a deliberate act writes one."""
    if "[redacted env " not in text:
        return text
    built = None
    if settings.env and "env" not in settings.off:
        built = _env_pass(settings.env_names, settings.env_ignore)
    seen: Dict[str, str] = {name: name for name in built[1].values()} if built else {}

    def replace(m: re.Match) -> str:
        name = m.group("name")
        if name not in seen:
            # Alone, a name has no word beside it: any run that has a shape goes.
            seen[name] = _redact(name, skip_hex, skip_shapes, anywhere=True)
        return m.group(0) if seen[name] == name else f"[redacted env {seen[name]}]"

    return _ENV_PLACEHOLDER.sub(replace, text)


# --- HTTP credentials ---------------------------------------------------------------------------
# A header line, as curl -H, a verbose curl, an HTTP log or a request dump prints it:
# "Authorization: Bearer <token>", "Authorization: Basic <base64>", a "Bearer <token>" alone (a
# headers dict), and the values of "Cookie:", "Set-Cookie:" and curl's --cookie. The header name,
# the scheme and each cookie's name and attributes stay; each value becomes [redacted assignment],
# with no hash because a cookie or a Basic password may be guessable. A reference ($TOKEN,
# ${TOKEN}, <token>, {token}) or a placeholder stays, and so does prose: a value has 8+ token
# characters, and one with no scheme before it, or after a bare "Bearer", holds a digit.
_HTTP_HEAD_END = r"(?:\\?[\"'])?[ \t]*:[ \t]*(?:\\?[\"'])?"
_HTTP_VALUE = r"(?![\[$<{%])[A-Za-z0-9._~+/-]{8,}=*(?![A-Za-z0-9._~+/=-])"
_HTTP_DIGIT = r"(?=[A-Za-z0-9._~+/=-]*[0-9])"
_AUTH = re.compile(
    r"(?<![A-Za-z0-9_-])(?i:(?:proxy-)?authorization)"
    + _HTTP_HEAD_END
    + r"(?:(?i:bearer|basic|token|bot|apikey)[ \t]+(?P<v>"
    + _HTTP_VALUE
    + r")|(?P<w>"
    + _HTTP_DIGIT
    + _HTTP_VALUE
    + r"))"
    + r"|(?<![A-Za-z0-9_-])(?i:bearer)[ \t]+(?P<x>"
    + _HTTP_DIGIT
    + r"(?=[A-Za-z0-9._~+/-]{12})"
    + _HTTP_VALUE
    + r")"
)
_COOKIE_HEAD = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(?i:(?:set-)?cookie)" + _HTTP_HEAD_END + r"|--cookie[ \t]+[\"']?)"
)
_COOKIE_PAIR = re.compile(
    r"(?P<name>[A-Za-z0-9!#$%&*+.^_`|~-]{1,80})=(?P<v>[^;\s\"'\\,]*)(?P<sep>;[ \t]*)?"
)
_COOKIE_NAME = re.compile(r"[A-Za-z0-9!#$%&*+.^_`|~-]{1,80}=")
# Set-Cookie attributes: what the server says about the cookie, not the cookie.
_COOKIE_ATTRIBUTES = frozenset(
    {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority"}
    | {"partitioned", "version", "comment"}
)


def _redact_http_credentials(text: str) -> str:
    low = text.lower()
    if "authorization" not in low and "bearer" not in low and "cookie" not in low:
        return text
    spans = []
    for m in _AUTH.finditer(text):
        group = next(g for g in ("v", "w", "x") if m.group(g) is not None)
        spans.append(m.span(group))
    # A head may sit inside a value ("a=Cookie:b=c; "), and walking the rest again from each such
    # head took quadratic time (2026-12-18 review). It need not be walked: a head that ends inside
    # the walk before it ends after a ":", which only a value holds, so its first pair ends where
    # that value ends, and after it the walks are one. That pair matters only inside a value the
    # walk kept (an attribute's, or a reference); its name is read up to its "=", never further.
    reached = -1  # where the last walk ended
    values: List[List] = []  # the last walk's values: [start, end, hidden]
    at = 0  # the first of them a later head can end in
    for head in _COOKIE_HEAD.finditer(text):
        pos = head.end()
        if pos <= reached:
            while at < len(values) and values[at][1] < pos:
                at += 1
            if at == len(values) or values[at][2] or pos <= values[at][0]:
                continue
            pair = _COOKIE_NAME.match(text, pos, values[at][1])
            if pair is not None:
                start, end = pair.end(), values[at][1]
                hidden = _cookie_hidden(text[pos : start - 1], text[start:end])
                values[at] = [start, end, hidden]
                if hidden:
                    spans.append((start, end))
            continue
        values, at, reached = [], 0, pos
        while True:
            pair = _COOKIE_PAIR.match(text, pos)
            if pair is None:
                break
            hidden = _cookie_hidden(pair.group("name"), pair.group("v"))
            values.append([pair.start("v"), pair.end("v"), hidden])
            if hidden:
                spans.append(pair.span("v"))
            reached = pair.end()
            if pair.group("sep") is None:
                break
            pos = pair.end()
    return _replace_spans(text, spans, ASSIGNMENT_PLACEHOLDER)


def _cookie_hidden(name: str, value: str) -> bool:
    """Whether a cookie pair's value is a secret: not empty, not an attribute, not a reference."""
    return (
        bool(value)
        and name.lower() not in _COOKIE_ATTRIBUTES
        and not value.startswith(("[", "$", "<", "{"))
    )


def _replace_spans(text: str, spans, placeholder) -> str:
    """``text`` with each span replaced by ``placeholder`` (a string, or a function of the value).
    Spans may come in any order; one inside or overlapping an earlier kept span is dropped."""
    if not spans:
        return text
    out, pos = [], 0
    for start, end in sorted(spans):
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(placeholder(text[start:end]) if callable(placeholder) else placeholder)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# --- Kubernetes Secrets -------------------------------------------------------------------------
# kubectl get secret -o yaml (or -o json) prints a Secret's values under data: (base64) and
# stringData: (plain). Their keys name files and fields (tls.key, username, config.json), not
# secrets, and a short value has no shape, so neither the named-value pass nor the shapes take
# them. In a text that says "kind: Secret" or holds a "get secret" command, every value under a
# data: or stringData: key, and the lines of a block scalar there, becomes [redacted assignment].
# A line may start with the Bash output arrow or a line number. Everything else in the manifest
# (metadata, type) stays.
# The conversation miner keeps the first and last 20 lines of a Bash result, with an omission line
# between (2026-12-18 review): that line does not end a data: block, and as kubectl prints "kind:"
# after "data:", a long Secret can lose its kind line to the cut. So a top-level data: block whose
# values are all base64 (each a multiple of 4 characters, one of them 12 or more) is taken too,
# with no kind and no command; the test reads only the values before a cut. Lines after a cut and
# deeper than data: are taken as the block's: the cut may have hidden where it ended (a long
# metadata block then loses values it did not need to), and a leak costs more. A value another
# rule already replaced makes a block fail the test, so a second pass decides as the first did.
_K8S_KIND = re.compile(
    r"(?<![A-Za-z0-9_])[\"']?kind[\"']?[ \t]*:[ \t]*[\"']?Secret(?![A-Za-z0-9_])"
)
_K8S_GET = re.compile(r"(?<![\w-])(?i:get)[ \t]+(?i:secrets?)(?![\w-])")
_K8S_LEAD = re.compile(r"(?:[ \t]*(?:\d{1,6}(?:\t|→)|→|>))?(?P<indent> *)")
# The value is read greedily and _k8s_value takes its trailing blanks off: a lazy value with "[ \t]*$"
# after it read the blanks again at each longer reading, so a value, a long run of blanks and one
# more character took quadratic time (2026-12-18 review).
_K8S_KEY = re.compile(
    r"(?P<key>[\"']?[A-Za-z0-9._/-]+[\"']?)[ \t]*:(?:[ \t]+(?P<value>[^\r\n]*))?\r?$"
)
_K8S_BLOCK = re.compile(r"[|>][-+]?[0-9]?")
_K8S_JSON = re.compile(r"[\"'](?:data|stringData)[\"'][ \t]*:[ \t]*\{(?P<body>[^{}]*)\}")
_K8S_JSON_PAIR = re.compile(r"\"[^\"\\]*\"[ \t\r\n]*:[ \t\r\n]*\"(?P<v>[^\"\\]*)\"")
# The line normalize.py writes where it cut a Bash result.
_OMITTED_LINE = re.compile(r"\.\.\. \[[0-9]+ lines omitted\] \.\.\.")
_K8S_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_K8S_BASE64_LONG = 12


def _k8s_value(kv: Optional[re.Match]) -> Optional[str]:
    """The value of a key line, without its trailing blanks: None for no line or no value."""
    if kv is None or kv.group("value") is None:
        return None
    return kv.group("value").rstrip(" \t")


def _k8s_base64_data(values: List[str]) -> bool:
    """Whether a data: block's values read as a Secret's: all base64, one of them long."""
    return (
        bool(values)
        and all(len(v) % 4 == 0 and _K8S_BASE64.fullmatch(v) for v in values)
        and any(len(v) >= _K8S_BASE64_LONG for v in values)
    )


def _redact_k8s_secrets(text: str) -> str:
    if "ata:" not in text and 'ata"' not in text and "ata'" not in text:
        return text
    trusted = bool(
        ("Secret" in text and _K8S_KIND.search(text))
        or (("secret" in text or "SECRET" in text or "Secret" in text) and _K8S_GET.search(text))
    )
    spans = []
    if trusted:
        for data in _K8S_JSON.finditer(text):
            for pair in _K8S_JSON_PAIR.finditer(text, data.start("body"), data.end("body")):
                if pair.group("v") and not pair.group("v").startswith("[redacted"):
                    spans.append(pair.span("v"))
    block = scalar = None  # the indent of the data: key, and of a block scalar's key under it
    found: List[Tuple[int, int]] = []  # the value spans of the open block
    values: Optional[List[str]] = None  # its values, for the base64 test; None once it fails
    cut = False  # the open block has passed an omission line: its values no longer count

    def close():
        if found and (trusted or (values is not None and _k8s_base64_data(values))):
            spans.extend(found)

    start = 0
    for line in text.split("\n"):
        lead = _K8S_LEAD.match(line)
        indent, at = len(lead.group("indent")), lead.end()
        content = line[at:].rstrip("\r \t")
        if block is not None and _OMITTED_LINE.fullmatch(content):
            cut = True
            start += len(line) + 1
            continue  # the block goes on after the cut
        if block is not None and (not content or indent > block):
            if scalar is not None and indent > scalar:
                if content:
                    found.append((start + at, start + at + len(content)))
                    if not cut:
                        values = None  # a block scalar holds text, not base64
            elif content:
                scalar = None
                kv = _K8S_KEY.match(line, at)
                value = _k8s_value(kv)
                if value and _K8S_BLOCK.fullmatch(value):
                    scalar = indent
                    if not cut:
                        values = None
                elif value and not value.startswith("[redacted"):
                    begin = start + kv.start("value")
                    found.append((begin, begin + len(value)))
                    if values is not None and not cut:
                        values.append(value)
                elif value and not cut:
                    values = None  # another rule took it: the test fails, as it will next time
        else:
            close()
            block = scalar = None
            found, values, cut = [], None, False
            kv = _K8S_KEY.match(line, at)
            name = kv.group("key").strip("\"'") if kv else None
            if kv and not _k8s_value(kv) and name in ("data", "stringData"):
                block = indent
                # Top level: no indent, or the one blank the Bash output arrow is followed by.
                arrow = line[: lead.start("indent")].endswith("→")
                top = indent == 0 or (arrow and indent == 1)
                values = [] if top and name == "data" else None
        start += len(line) + 1
    close()
    return _replace_spans(text, spans, ASSIGNMENT_PLACEHOLDER)


# --- .netrc -------------------------------------------------------------------------------------
# A .netrc entry names its password with a word and a blank, not "=" or ":", so the named-value
# pass never sees it: "machine api.github.com login alice password <value>", on one line or
# several. In an entry for a host (a name with a dot or a port) or the default entry, the values
# of password and account become [redacted assignment]; machine and login stay. Tokens may be
# separated by line breaks (raw or JSON-escaped), the Bash output arrow or a line number.
# The host holds no arrow, so a run of separators can end in one place only: when the host could
# take the arrows too, each shorter run of them was tried, and the dot the host needs was looked for
# to the end of the run each time (2026-12-18 review: quadratic on runs of arrows).
_NETRC_WS = r"(?:[ \t\r\n]|\\[nrt]|\d{1,6}→|→)+"
_NETRC = re.compile(
    r"(?:(?<![A-Za-z0-9_.-])|(?<=\\[nrt]))(?:machine"
    + _NETRC_WS
    + r"(?=[^\s\\→]*[.:])[^\s\\→]+|default)(?P<rest>(?:"
    + _NETRC_WS
    + r"(?:login|account|password|port)"
    + _NETRC_WS
    + r"[^\s\\]+){1,8})"
)
_NETRC_SECRET = re.compile(
    r"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))(?:password|account)" + _NETRC_WS + r"(?P<v>[^\s\\]+)"
)


def _redact_netrc(text: str) -> str:
    if "password" not in text and "account" not in text:
        return text
    spans = []
    for entry in _NETRC.finditer(text):
        for secret in _NETRC_SECRET.finditer(text, entry.start("rest"), entry.end("rest")):
            if not secret.group("v").startswith("[redacted"):
                spans.append(secret.span("v"))
    return _replace_spans(text, spans, ASSIGNMENT_PLACEHOLDER)


# --- .pgpass ------------------------------------------------------------------------------------
# A PostgreSQL password file holds host:port:database:user:password, one entry per line, with ":" and
# "\" escaped by "\" inside a field. No name stands before the password, so the named-value pass never
# saw it (2026-12-18 review: "cat ~/.pgpass" kept every one). A line of exactly five fields loses its
# last to [redacted assignment]; host, port, database and user stay. It may start behind blanks, the
# Bash output arrow or a line number, and lines may be split by raw or JSON-escaped line breaks.
# Other colon-separated lines (times, compiler messages, grep output of a log) are kept out: the host
# holds something other than digits (a name, an IPv4 address, "*" or a socket directory), the port
# is 1-5 digits or "*", the database and user are names (letters, digits, "_.$*@+-", an escaped
# ":") and neither is a log level, and the password runs to the end of its line with no unescaped
# ":" (it may hold blanks). Each blank, and each lead, has one owner, so a long run cannot backtrack.
# An entry may start after every escaped break, so nothing looks past the host from there: a command
# kept as JSON is one long run with thousands of them.
_PGPASS_NAME = r"(?:[A-Za-z0-9_.$*@+-]|\\[:\\])+"
_PGPASS_WORD = r"(?:[^\s:\\]|\\[:\\])+"
_PGPASS_NOT_LEVEL = r"(?!(?i:debug|info|notice|warn|warning|error|critical|fatal|trace):)"
_PGPASS = re.compile(
    r"(?:^|(?<=[\r\n])|(?<=\\[nr]))[ \t]*(?:(?:\d{1,6}(?:\t|→)|→)[ \t]*)?"
    r"(?![0-9]+:)(?:[A-Za-z0-9._*-]+|/[A-Za-z0-9._/-]*):(?:[0-9]{1,5}|\*):"
    + _PGPASS_NOT_LEVEL
    + _PGPASS_NAME
    + ":"
    + _PGPASS_NOT_LEVEL
    + _PGPASS_NAME
    + ":(?P<v>"
    + _PGPASS_WORD
    + r"(?:[ \t]+"
    + _PGPASS_WORD
    + r")*)[ \t]*(?=[\r\n]|\\[nr]|$)"
)


def _redact_pgpass(text: str) -> str:
    if ":" not in text:
        return text
    spans = [
        m.span("v") for m in _PGPASS.finditer(text) if not m.group("v").startswith("[redacted")
    ]
    return _replace_spans(text, spans, ASSIGNMENT_PLACEHOLDER)


# --- Keypair byte arrays ------------------------------------------------------------------------
# A Solana keypair file (id.json) is a JSON array of the key's 64 bytes, and Python, Rust and Node
# print a key's bytes the same way: numbers only, so no shape takes them (2026-12-18 review: "cat
# id.json" kept one). An array of exactly 64 integers from 0 to 255 becomes one keypair placeholder,
# brackets and all. Between items: a comma, and blanks, line breaks (raw or JSON-escaped) or the Bash
# output arrow, as a print over several lines has. Random bytes hold about 57 different values in
# 64, so an array with fewer than 32 (zeros, flags, small counts) is left. Each item is read one way
# and a match holds at most 64, so the work is linear. Not caught: a print of one item per line
# (jq), which the transcript miner cuts to its first and last 20 lines.
_KEYPAIR_BYTE = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![0-9])"
_KEYPAIR_GAP = r"(?:[ \t\r\n]|\\[nrt]|→)*"
_KEYPAIR = re.compile(
    r"\["
    + _KEYPAIR_GAP
    + r"(?:"
    + _KEYPAIR_BYTE
    + _KEYPAIR_GAP
    + ","
    + _KEYPAIR_GAP
    + r"){63}"
    + _KEYPAIR_BYTE
    + _KEYPAIR_GAP
    + r"\]"
)
_KEYPAIR_MIN_DISTINCT = 32
_DIGITS = re.compile(r"[0-9]+")


def _redact_keypairs(text: str) -> str:
    if "[" not in text:
        return text

    def replace(m: re.Match) -> str:
        if len(set(_DIGITS.findall(m.group(0)))) < _KEYPAIR_MIN_DISTINCT:
            return m.group(0)
        return _placeholder("keypair", m.group(0))

    return _KEYPAIR.sub(replace, text)


# --- Wallet recovery phrases --------------------------------------------------------------------
# A BIP-39 recovery phrase (12 to 24 words of its 2048-word list) is a wallet's whole key, and is all
# letters, so no shape takes it. Twelve or more listed words in a row, in any case (a phone
# capitalises the first, a note may use capitals), with only blanks, commas, quotes, hyphens, line
# breaks (raw or JSON-escaped), the Bash output arrow, list marks ("-", "*", "•", "#"), table bars
# ("|") or list numbers ("1.", "2)", "(3)", "#4") between them, become one mnemonic placeholder.
# Prose does not run that long on the list: its commonest words (the, of, to, and, a, is) are not
# on it. A phrase is drawn at random, so its words are nearly all different: a run needs 9
# different ones, which keeps a phrase with a repeated word or two and leaves filler ("long text
# long text ...", "ERROR WARNING ...", a table of a few repeated words) alone. A word glued to a
# digit ("word0") is an identifier, not a word.
_MNEMONIC_MIN = 12
_MNEMONIC_MIN_DISTINCT = 9
# Every gap character is outside [A-Za-z0-9], and a number takes its 1-3 digits whole, so a run of
# gaps can be split one way only.
_MNEMONIC_GAP = r"(?:[ \t\r\n,\"'|*•#(-]|\\[nrt]|→|[0-9]{1,3}(?![0-9])[.):]?)+"
# A run of 12+ short words with such gaps: the only places the list is looked up.
_MNEMONIC_RUN = re.compile(
    r"(?:(?<![A-Za-z\\])|(?<=\\[nrt]))(?:[A-Za-z]{3,8}(?![0-9])"
    + _MNEMONIC_GAP
    + r"){%d,}[A-Za-z]{3,8}(?![A-Za-z0-9])" % (_MNEMONIC_MIN - 1)
)
_MNEMONIC_WORD = re.compile(r"(?:(?<![A-Za-z\\])|(?<=\\[nrt]))[A-Za-z]{3,8}(?![A-Za-z0-9])")


def _redact_mnemonics(text: str) -> str:
    spans = []

    def close(run):
        if len(run) >= _MNEMONIC_MIN and len({w for w, _ in run}) >= _MNEMONIC_MIN_DISTINCT:
            spans.append((run[0][1][0], run[-1][1][1]))

    for found in _MNEMONIC_RUN.finditer(text):
        run = []
        for word in _MNEMONIC_WORD.finditer(text, found.start(), found.end()):
            if word.group().lower() in BIP39_ENGLISH:
                run.append((word.group().lower(), word.span()))
            else:
                close(run)
                run = []
        close(run)
    return _replace_spans(text, spans, lambda value: _placeholder("mnemonic", value))


# --- 0x private keys ----------------------------------------------------------------------------
# An Ethereum-style private key is "0x" and 64 hex digits, the same shape as a transaction or block
# hash, which must stay searchable. A key need not be named for what it is (DEPLOYER_PK=0x...,
# --pk 0x..., a Hardhat accounts array on several lines, the key list anvil prints under a header),
# so the rule asks what the value's context says it is, in this order:
#   1. a key word on its line (priv, secret, key, mnemonic, seed, accounts: [, or pk, sk, signer,
#      deployer, wallet as a whole identifier part), or on the nearest label line above it: redact;
#   2. its own name (the key right before it), by its last word (2026-12-19 review, N21: a hash
#      word anywhere on the line kept "OPERATOR=0x…  # do not commit" and "VOTING_ACCOUNT=0x…"):
#      a hash word (txHash, merkleRoot) or r, s, id, ids: keep; a word that says only the value's
#      form (attestationType, messageIntegrityCode, data): the name says nothing, go on; any other
#      word (OPERATOR, account): redact, whatever the rest of the line says;
#   3. a hash word on its line (hash, tx, block, root, topics, nonce, ...), or, for a value with no
#      name, the list it is an item of naming hashes (by the list's own name, as in 2): keep. On the
#      line, "root" in a path or user@host ("root@node1:~#", "/root/app"), and "commit", "logs" or
#      "storage" in a path or a trailing "#" or "//" comment ("# do not commit"), say nothing;
#   4. anything else: redact. A key with no word beside it costs more than a hash with none.
# A label line ends with ":", "=", "[", "{" or "(", or is a header underlined with "===" or "---";
# it reaches down at most _HEX_LABEL_REACH lines, or, when it holds a key word and opens a bracket,
# while that bracket is open (N21: item 40 of a Hardhat "accounts: [" list), and not past a blank
# line or a line that closes a bracket. Only the nearest label counts. A line ends at a line break, raw or JSON-escaped;
# "\r\n" is one. Words are read with placeholders and hex runs left out, so this pass, which runs after
# the others, decides the same on a second redact(): a placeholder it wrote holds "key", and a hash
# word inside a token another rule took is gone by then. Each line is read once, however many
# values it holds or how many lines below it look up (the nearest label of each line is kept), so
# the pass is linear.
_HEX_KEY = re.compile(r"(?<![A-Za-z0-9_])0[xX][0-9a-fA-F]{64}(?![0-9A-Za-z_])")
_HEX_KEY_HINT = re.compile(r"(?i:priv|secret|key|mnemonic|seed|accounts[\"']?[ \t]*[:=][ \t]*\[)")
_HEX_NAME_HINTS = frozenset({"pk", "sk", "signer", "deployer", "wallet"})
# Measured on local transcripts (2026-12-18): 352 such values, 304 with one of these on their line.
_HASH_WORDS = frozenset(
    {
        "hash", "hashes", "tx", "txs", "txn", "txid", "transaction", "transactions", "block",
        "blocks", "root", "roots", "topic", "topics", "digest", "digests", "commit", "receipt",
        "receipts", "logs", "proof", "proofs", "merkle", "leaf", "leaves", "salt", "nonce", "slot",
        "slots", "storage", "selector", "checksum", "keccak", "keccak256", "sha3", "round", "epoch",
        "voting", "attestation", "bloom",
    }
)  # fmt: skip
_HASH_SUFFIXES = ("hash", "hashes", "root", "roots")  # TYPEHASH, codehash, stateroot
# Too short or too common to count anywhere on a line, but a hash's own key: a signature's r and s.
_HASH_OWN_NAMES = frozenset({"r", "s", "id", "ids"})
# The last word of a name that says only a value's form, not what it is (on local transcripts:
# Flare's attestationType and messageIntegrityCode, 11 values, on lines that name attestations; an
# API description's "example", beside the words that say what it is an example of).
_HEX_FORM_WORDS = frozenset(
    {"type", "code", "data", "value", "hex", "bytes", "bytes32", "example", "examples", "default"}
)
# Hash words that a path, a user@host or a trailing comment holds for other reasons.
_HEX_WEAK_IN_PATH = frozenset({"root", "roots", "commit", "logs", "storage"})
_HEX_WEAK_IN_COMMENT = frozenset({"commit", "logs", "storage"})
_HEX_PATH = re.compile(r"(?<![\w.~@+-])[\w.~@+-]*(?:/[\w.@+-]*)+")
_HEX_USER_HOST = re.compile(r"(?<![\w.-])roots?@")
_HEX_COMMENT = re.compile(r"[ \t](?:#|//)(?=[ \t]|\Z)")
_HEX_LIST_NAME = re.compile(
    r"(?<![A-Za-z0-9_])(?P<name>[A-Za-z_][A-Za-z0-9_]{0,80})(?:\\?[\"'])?[ \t]*[:=][ \t]*\[\Z"
)
_LINE_BREAK = re.compile(r"\r\n?|\n|\\r(?:\\n)?|\\n")
_LINE_LEAD = re.compile(r"(?:[ \t]*(?:\d{1,6}(?:\t|→)|→|>))?[ \t]*")
_HEX_WORD_PART = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*")
_HEX_RUN = re.compile(r"0[xX][0-9a-fA-F]+|[0-9a-fA-F]{16,}")
_HEX_UNDERLINE = re.compile(r"(?:={3,}|-{3,})[ \t]*\Z")
_HEX_CLOSER = re.compile(r"[\]})]")
_HEX_OWN_NAME = re.compile(
    r"(?<![A-Za-z0-9_])(?P<name>[A-Za-z_][A-Za-z0-9_]{0,80})(?:\\?[\"'])?[ \t]*[:=][ \t]*"
    r"(?:\\?[\"'])?\Z"
)
_HEX_LABEL_REACH = 32
_PLACEHOLDER_RE = re.compile(_PLACEHOLDER)


class _HexLine(NamedTuple):
    blank: bool
    underline: bool
    closer: bool
    label: bool
    opens: bool  # it ends with "[", "{" or "(": a key label reaches while that bracket is open
    hint: bool
    hash: bool
    hash_list: bool  # it opens a list whose own name (or, with none, whose line) names hashes


def _hex_parts(words: str) -> set:
    return {p.lower() for p in _HEX_WORD_PART.findall(_HEX_RUN.sub(" ", words))}


def _hex_hash_words(words: str) -> set:
    return {p for p in _hex_parts(words) if p in _HASH_WORDS or p.endswith(_HASH_SUFFIXES)}


def _hex_line_names_hash(words: str) -> bool:
    """Whether a line's words name a hash, leaving out what a path, a user@host or a trailing
    comment holds for other reasons (see _HEX_WEAK_IN_PATH)."""
    words = _HEX_RUN.sub(" ", words)
    c = _HEX_COMMENT.search(words)
    code, comment = (words[: c.start()], words[c.end() :]) if c else (words, "")
    paths = []
    code = _HEX_PATH.sub(lambda m: paths.append(m.group()) or " ", _HEX_USER_HOST.sub(" ", code))
    return bool(
        _hex_hash_words(code)
        or _hex_hash_words(" ".join(paths)) - _HEX_WEAK_IN_PATH
        or _hex_hash_words(comment) - _HEX_WEAK_IN_COMMENT
    )


def _hex_name_says(name: str) -> Optional[bool]:
    """What a value's own name says it is, by its last word: a hash (True), something else
    (False), or only the value's form ("attestationType": None, so its line decides)."""
    parts = _HEX_WORD_PART.findall(name)
    if not parts:
        return None
    last = parts[-1].lower()
    if last in _HASH_WORDS or last in _HASH_OWN_NAMES or last.endswith(_HASH_SUFFIXES):
        return True
    return None if last in _HEX_FORM_WORDS else False


def _blank_runs(text: str) -> str:
    """``text`` with a blank for each character of a run that has a secret's shape."""
    out, at = [], 0
    for start, end in sorted(_shape_runs(text)):
        if end > at:
            start = max(start, at)
            out += [text[at:start], " " * (end - start)]
            at = end
    return "".join(out) + text[at:]


def _hex_line(text: str, lo: int, hi: int) -> _HexLine:
    """What one line says about a 0x value on it or below it."""
    at = _LINE_LEAD.match(text, lo, hi).end()
    content = text[at:hi].rstrip(" \t")
    if not content:
        return _HexLine(True, False, False, False, False, False, False, False)
    # Without the runs that have a secret's shape: "Tx" in a random token that stays says nothing.
    words = _PLACEHOLDER_RE.sub(" ", _blank_runs(content))
    parts = _hex_parts(words)
    hint = bool(_HEX_KEY_HINT.search(words)) or not _HEX_NAME_HINTS.isdisjoint(parts)
    hashed = _hex_line_names_hash(words)
    hash_list = False
    if content[-1] == "[":
        m = _HEX_LIST_NAME.search(content)
        says = _hex_name_says(m.group("name")) if m else None
        hash_list = hashed if says is None else says
    return _HexLine(
        blank=False,
        underline=bool(_HEX_UNDERLINE.match(content)),
        closer=bool(_HEX_CLOSER.match(content)),
        label=content[-1] in ":=[{(",
        opens=content[-1] in "[{(",
        hint=hint,
        hash=hashed,
        hash_list=hash_list,
    )


def _hex_own_name(text: str, lo: int, start: int) -> Optional[str]:
    """The key right before a value on its line ("r": "0x…", txHash=0x…), or None. The end of a
    random run ("<random>Tx=0x…") is no name."""
    lo = max(lo, start - 200)
    m = _HEX_OWN_NAME.search(text, max(lo, start - 100), start)
    if m is None:
        return None
    before = text[lo:start]
    for a, b in _shape_runs(before):
        if a < m.end("name") - lo and m.start("name") - lo < b and not _reads_as_name(before[a:b]):
            return None
    return m.group("name")


def _redact_hex_keys(text: str) -> str:
    if "0x" not in text and "0X" not in text:
        return text
    keys = list(_HEX_KEY.finditer(text))
    if not keys:
        return text
    breaks = [(b.start(), b.end()) for b in _LINE_BREAK.finditer(text)]
    starts = [b[0] for b in breaks]
    lines: Dict[int, _HexLine] = {}

    def bounds(i: int) -> Tuple[int, int]:
        return (breaks[i - 1][1] if i else 0, breaks[i][0] if i < len(breaks) else len(text))

    def line(i: int) -> _HexLine:
        if i not in lines:
            lines[i] = _hex_line(text, *bounds(i))
        return lines[i]

    # For each line read upward: (the nearest label line, the line where the walk stopped), so a
    # line is walked once however many values below it look up.
    nearest: Dict[int, Tuple[Optional[int], int]] = {}

    def label_from(j: int) -> Tuple[Optional[int], int]:
        walked = []
        found: Tuple[Optional[int], int] = (None, -1)
        while j >= 0:
            if j in nearest:
                found = nearest[j]
                break
            info = line(j)
            if info.blank:
                # A header, its rule, then a blank line before the list (anvil).
                header = j >= 2 and line(j - 1).underline and not line(j - 2).blank
                found = (j - 2 if header else None, j)
            elif info.underline:
                found = (j - 1 if j >= 1 and not line(j - 1).blank else None, j)
            elif info.closer:
                found = (None, j)
            elif info.label:
                found = (j, j)
            else:
                walked.append(j)
                j -= 1
                continue
            walked.append(j)
            break
        for w in walked:
            nearest[w] = found
        return found

    def label_above(i: int) -> Optional[_HexLine]:
        """The nearest label line within reach above line ``i``, or None."""
        j, stop = label_from(i - 1)
        if j is None or (i - stop > _HEX_LABEL_REACH and not (line(j).opens and line(j).hint)):
            return None
        return line(j)

    spans = []
    for key in keys:
        i = bisect.bisect_left(starts, key.start())
        own = line(i)
        if own.hint:
            spans.append(key.span())
            continue
        label = label_above(i)
        if label is not None and label.hint:
            spans.append(key.span())
            continue
        name = _hex_own_name(text, bounds(i)[0], key.start())
        says = _hex_name_says(name) if name is not None else None
        if says is not None:
            if not says:
                spans.append(key.span())  # OPERATOR=0x…, VOTING_ACCOUNT=0x…: a key's holder
            continue
        if own.hash:
            continue
        if name is None and label is not None and label.hash_list:
            continue  # an item of a list whose key names hashes ("topics": [, "proof": [)
        spans.append(key.span())
    return _replace_spans(text, spans, lambda value: _placeholder("ethkey", value))


# --- Values named as secrets -------------------------------------------------------------------
# A bare password or a random key has no shape to match, but it is usually printed beside its
# name: an ``env`` dump, a ``.env`` file, a JS or JSON config, a connection URL (2026-11-07: a
# session printed an attacker's dump of a calcom env, a database URL password and NEXTAUTH_SECRET,
# and no shape above matched either). This pass keeps the name and replaces only the value with
# ``[redacted assignment]``, with no hash because a password may be guessable.

# The key's last word names a secret: PASSWORD, NEXTAUTH_SECRET, apiKey, client_secret, DB_PASS,
# GOOGLE_API_CREDENTIALS, CALENDSO_ENCRYPTION_KEY. The word starts the key, follows "_", "." or
# "-", or starts a camelCase hump (case-sensitive), and ends it; so "bypass", "max_tokens" and
# "SECRET_FILE" are not secret names. An ``aesKey`` (2026-12-14: a smart-bulb library printed its
# devices with ``'aesKey': ['<16 characters>']``, a local device key too short for the shapes; Flow
# 8a2589a5) is one too.
# Since the port (2026-12-18 review): a short qualifier may follow the word (DB_PASSWORD_1,
# API_KEY_PROD, SECRET_KEY_BASE); in an all-caps name PASSWORD, PASSWD, PASSPHRASE, SECRET or
# TOKEN may be glued to what comes before (PGPASSWORD, DBPASSWORD; not BYPASS, which ends in a bare
# PASS); and more words count: sk, mnemonic, seed phrase, a jwt, hmac, license, webhook, session or
# deploy key, a PAT after "_" in an all-caps name (GITHUB_PAT), and the word for password in Greek,
# German, Spanish and French. Each was counted on local transcripts first. Left out: "seed" (npm
# scripts, seed=42), "pk" (a public key as often as a private one; a 0x key is the ethkey rule's)
# and a bare "pat" (a regex in code).
# A password's hash is one too (password_hash, pwHash, passwd_hashed, password_digest), as
# hashed_password already was: an unsalted hash of a password is cracked offline, and its algorithm
# label ("sha256:<hex>") would keep it from the hex shape (2026-12-18 review). No such key was
# found on local transcripts. Names that only talk about hashing (password_hash_algorithm,
# PASSWORD_HASHERS, password_hashing) do not end in the word, so they stay.
_SECRET_QUALIFIER = (
    r"(?:[_.\-]?[0-9]{1,3}|[_.\-](?:prod|production|dev|staging|stage|test|old|new|base))?"
)
_SECRET_NAME = re.compile(
    r"(?:^|(?<=[_.\-])|(?<=[a-z0-9])(?=[A-Z]))"
    r"(?i:(?:pass(?:word|wd|phrase)?|pwd|secret|token|credentials?|t?otp|sk|mnemonic"
    r"|seed[_\-]?phrase|pass(?:word|wd|phrase)?[_\-]?(?:hash(?:ed)?|digest)|pwd?[_\-]?hash(?:ed)?|"
    r"(?:api|access|private|secret|encryption|signing|auth|master|client|aes|jwt|hmac|licen[cs]e"
    r"|webhook|session|deploy)[_\-]?key"
    r"|κωδικ[όο]ς(?:[_\-]?πρ[όο]σβασης)?|συνθηματικ[όο]|passwort|kennwort|contrase[ñn]a|clave"
    r"|mot[_\-]?de[_\-]?passe)" + _SECRET_QUALIFIER + r")$"
    # All caps, the word glued on; anchored at the start, so one attempt per name.
    r"|^(?=[A-Z0-9_.\-]+$)[A-Z0-9_.\-]*?[A-Z0-9](?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN)"
    r"(?:[_.\-]?[0-9]{1,3}|[_.\-](?:PROD|PRODUCTION|DEV|STAGING|STAGE|TEST|OLD|NEW|BASE))?$"
    r"|(?<=_)PAT$"
)

# A key and its "=" or ":": KEY=, KEY: , "key": , key=', a JSON-escaped \"key\": in a raw JSONL
# line, --password=. Only the key is matched here, never its value, so a key that names no secret
# cannot swallow one that follows it ("user: password=..."). A name may hold letters of any script
# (κωδικός=...), as \w does.
# The separator may be full-width (＝, ：) and the blanks around it any Unicode space.
_SEP_BLANK = "[ \\t\u00a0\u2000-\u200a\u202f\u205f\u3000]"
_KEY = re.compile(
    r"(?<![\w.])(?P<name>[^\W\d][\w.\-]{0,80})(?:\\?[\"']|\*\*)?"
    rf"(?P<sep>{_SEP_BLANK}*[=:＝：]{_SEP_BLANK}*)"
)
_TIGHT_SEPS = ("=", "＝")
# Bare after a tight "=" (KEY=value: env files, CLI flags, kwargs): everything to whitespace.
# A quote mid-value is part of it ("ab''cd", "ab'\\xcd"); one followed by whitespace, , ; ) } ],
# the end or a raw JSONL escape closes an enclosing string. A backslash is part of it too, except
# one starting a raw JSONL escape (\n, \r, \t, \"), which ends the line or the string; \\ is a
# literal backslash.
_BARE_TIGHT = re.compile(r"(?:[^\s\"'\\]|\\\\|\\(?![nrt\"\\])|[\"'](?![\s,;)}\]]|$|\\[nrt\"]))+")
# Bare after ": " or " = " (YAML, prose, code): stops at punctuation that ends an expression.
_BARE_LOOSE = re.compile(r"(?P<v>[^\s\"'\\,;)}\]\[<>(]+)(?P<after>[(\[]?)")
# YAML block scalar: "password: |" then lines indented deeper than the key.
_BLOCK = re.compile(r"[|>][-+]?[ \t]*(?=\n|$)")

# The start of scheme://user: , where the password follows. Of the scheme only the last character is
# read, a letter or a digit: what the scheme touches says nothing about the password, and it may be
# the mark of a diff's line ("+postgres://app:…@db"), the "m" that ends a colour code or the "-" that
# opens a reference's default ("${DB_URL:-postgres://app:…@db}"). A scheme that is a reference or a
# pattern is code ("{scheme}://{user}:{password}@{host}", "[a-z]+://[^:]+:[^@]+@"). The user may hold
# "@" and "'" (smtp://jp@example.org:…), or be empty, as a password-only Redis or AMQP URL has it
# (redis://:…@host; 2026-12-18 review). The password itself runs to the LAST "@" in its
# whitespace-delimited run, so one holding "@" or "/" is replaced whole. A path or query holding "@"
# is replaced with it: over-redaction, never a leak (see _redact_url_passwords).
# A backslash is part of the user and the run, as in _BARE_TIGHT ("pa\ss", "DOMAIN\user", "\\" in a
# raw JSONL line), unless it starts a raw JSONL escape. The two backslash forms are disjoint, so a
# long run of them cannot backtrack exponentially.
_URL_BACKSLASH = r"\\\\|\\(?![nrt\"\\])"
_URL_HEAD = re.compile(r"(?<=[A-Za-z0-9])://(?:[^\s:/\"\\]|" + _URL_BACKSLASH + r")*:")
_URL_RUN = re.compile(r"(?:[^\s\"\\]|" + _URL_BACKSLASH + r")*")
# A URL password kept as written: a reference or a placeholder, never a word.
_URL_REFERENCE = re.compile(
    r"\$\{[^{}\n]{1,200}\}|\$[A-Z_][A-Z0-9_]{0,80}|\{\{[^{}\n]{1,200}\}\}|"
    + _PLACEHOLDER
    + r"|\[(?:REDACTED|redacted)\]"
)

# A whole value that is a reference or a mask, not a secret: $VAR (upper case: "$ecr3t" is a
# value), ${VAR}, ${{ expr }} (a GitHub Actions expression), $(cmd), %(name)s, {{ x }}, <your key>,
# a placeholder this module wrote or a bare [REDACTED], ***, xxxx, ..., and a few words. Every part
# is bounded, so checking stays linear. A default inside ${VAR:-x} is a value: see _reference_default.
_NOT_A_VALUE = re.compile(
    r"(?:\$[A-Z_][A-Z0-9_]{0,80}|\$\{[^{}\n]{1,200}\}|\$\{\{[^{}\n]{1,200}\}\}"
    r"|\$\([^()\n]{1,200}\)"
    r"|%\([A-Za-z_][A-Za-z0-9_]{0,80}\)s|\{\{[^{}\n]{1,200}\}\}|<[^<>\n]{1,100}>"
    # With the marks of a text that was cut after it, once or more: a preview that was copied and
    # then cut inside its dots holds four of them, or five.
    r"|" + _PLACEHOLDER + r"[.\u2026]{0,64}"
    r"|\[(?:REDACTED|redacted)\]|\[REDACTED-[A-Z0-9\-]{1,40}\]\**"
    r"|\*{1,64}|[xX]{3,64}|\.{3,8}|\u2026"
    r"|(?i:changeme|example|redacted|none|null|nil|true|false|undefined|placeholder|dummy"
    r"|your[_\-](?:api[_\-]?key|key|token|secret|password)))"
)
# The same, at the start of a tight bare value, for a reference that holds spaces
# ("$(bw get password db)", "<your key>", "{{ vault_db }}", "[redacted github hmac:…]"). It is
# kept only when the value ends right after it; "${VAR}secret" is redacted, reference and all.
_LEADING_REFERENCE = re.compile(
    r"\$\{[^{}\n]{1,200}\}|\$\{\{[^{}\n]{1,200}\}\}|\$\([^()\n]{1,200}\)|\{\{[^{}\n]{1,200}\}\}"
    r"|<[^<>\n]{1,100}>|" + _PLACEHOLDER + r"|\[(?:REDACTED|redacted)\]"
)
_CUT_MARKS = re.compile(r"[.\u2026]{1,64}")
_DOTTED_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")

ASSIGNMENT_PLACEHOLDER = "[redacted assignment]"

# A reference with a default holds a value (2026-12-19 review, N19): a compose file's
# "${POSTGRES_PASSWORD:-mysecretpassword}" uses the text after ":-" as the password whenever the
# variable is unset. The shell forms ${NAME:-x}, ${NAME-x}, ${NAME:=x} and ${NAME=x}, and Spring's
# ${name:x} (a single ":", so not "${AWS::Region}"), give the default; ":?" (an error message) and
# ":+" do not. Only the default is replaced, so the reference keeps its name. The shell's substring
# ("${TOKEN:0:8}", "${TOKEN: -4}") is no default; Spring's "${pin:1234}" is one.
_BRACE_REFERENCE = re.compile(r"\$\{[^{}\n]{1,200}\}")
_REFERENCE_DEFAULT = re.compile(
    r"\$\{(?:[A-Za-z_]\w{0,80}|\d{1,3}):?[-=]"
    r"|\$\{(?!\w{1,81}:(?:[0-9]{1,4}:-?[0-9]{1,4}|[ \t]-[0-9]{1,4}(?::-?[0-9]{1,4})?)\})"
    r"[A-Za-z_][\w.\-]{0,80}:(?![:\-=?+])"
)


def _placeholder_value(value: str) -> bool:
    return _NOT_A_VALUE.fullmatch(value) is not None


def _reference_default(text: str, start: int, end: int):
    """For a ${…} reference at [start, end): the span of the default it holds, inside its quotes
    when quoted, or None when it holds none, an empty one, a placeholder or another reference."""
    m = _REFERENCE_DEFAULT.match(text, start, end)
    if m is None:
        return None
    s, e = m.end(), end - 1
    if e - s >= 2 and text[s] == text[e - 1] and text[s] in "\"'":
        s, e = s + 1, e - 1
    value = text[s:e]
    if not value or value.startswith("$") or _placeholder_value(value):
        return None  # "$x" in a default is expanded, so it names a variable
    return s, e


def _reference_verdict(text: str, start: int, end: int):
    """For a whole value at [start, end): None when it is not a reference or placeholder; False to
    keep it; or the span of the default a ${…} reference holds."""
    if not _placeholder_value(text[start:end]):
        return None
    return _reference_default(text, start, end) or False


def _mixed(value: str) -> bool:
    """For a bare value after ": " or " = ", where prose and code live: at least 8 characters of
    at least two kinds (lower, upper, digit, symbol), so "rotated", "compromised",
    "authenticationrequired" and "default_credentials_provider" stay readable."""
    kinds = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() and c not in "_.-" for c in value),
    )
    return len(value) >= 8 and sum(kinds) >= 2


# Random lower-case letters ("the password: xkqzvbnmtrwqplhd for now"; an app password is 16 of
# them) are of one kind, so _mixed leaves them with the words. The pairs of letters tell them apart:
# after each first letter, those that fewer than 1 word in 500 holds next to it, counted in 65,269
# English words and 12,996 names in Python source. A value goes when it has two such pairs and one
# in every six. Of invented values that takes 92% of 8 letters, 98.8% of 12 and 99.2% of 16; of the
# words of 8 letters and more 0.7%, of two words written together 2.9%. No word has 24 letters, so
# as many in one piece go however they read ("correcthorsebatterystaple").
_RARE_PAIRS = frozenset(
    group[0] + letter
    for group in (
        "aahjoq bcdfghjkmnpqtvwxz cbdfgjmnpqvwxz dbcfhjkmnpqtvwxz ejkz fbcdghjkmnpqvwxz"
        " gbcdfjkmpqtvwxz hbcdfghjkmnpqvwxz ihijquwy jbcdfghijklmnpqrstvwxyz"
        " kbcdfghjkmopqrtuvwxyz lbghjnqrwxz mcdfghjklnqrtvwxyz njmqwxz ohjqz pbcdfgjkmnqvwxz"
        " qabcdefghijklmnopqrstvwxyz rjqwxz sbdfgjrvxz tbdgjknpqvxz uhjkquvwxyz"
        " vbcdfghjklmnpqrstuvwxyz wbcdfgjkmpqtuvwxyz xabdfghjklmnoqrsuvwxyz ybdfghjkoqruvwxyz"
        " zbcdfghjklmnopqrstuvwxy"
    ).split()
    for letter in group[1:]
)
_LOWER_CASE = re.compile(r"[a-z]+(?:[_.\-]+[a-z]+)*\.*")
_LOWER_CASE_MIN = 8  # letters, as many as _mixed asks for
_LONGER_THAN_A_WORD = re.compile(r"[a-z]{24,}\.*")


def _random_letters(value: str) -> bool:
    """Whether a value of lower-case letters, whole or in groups ("wqzr-kfjx-bvnp-tkdc"), holds
    more pairs of letters than words do that words almost never hold (see _RARE_PAIRS), or is
    longer than a word."""
    if len(value) < _LOWER_CASE_MIN or not _LOWER_CASE.fullmatch(value):
        return False
    if _LONGER_THAN_A_WORD.fullmatch(value):
        return True
    pairs = [a + b for a, b in itertools.pairwise(value) if a.isalpha() and b.isalpha()]
    letters = sum(map(str.isalpha, value))
    rare = sum(pair in _RARE_PAIRS for pair in pairs)
    return letters >= _LOWER_CASE_MIN and rare >= 2 and rare * 6 >= len(pairs)


def _no_word(value: str) -> bool:
    return _mixed(value) or _random_letters(value)


def _plain_quote_end(text: str, i: int, quote: str):
    """Index of the quote closing a value that starts at ``i``, honouring backslash escapes and
    spanning lines; None when the text ends first."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == quote:
            return i
        else:
            i += 1
    return None


def _escaped_quote_end(text: str, i: int):
    """For a value inside a JSON string that is itself inside a JSON string (a raw JSONL line:
    {\"password\":\"…\"}), the index of the \" closing it. Each raw escape is decoded first, then
    the inner string's own escapes are honoured, so \\\" inside the value does not close it."""
    n, inner_escaped = len(text), False
    while i < n:
        c = text[i]
        if c == '"':
            return None  # the outer string ended: not the shape we thought
        if c != "\\":
            inner_escaped, i = False, i + 1
            continue
        if i + 1 >= n:
            return None
        u = text[i + 1]
        if inner_escaped:
            inner_escaped = False
        elif u == "\\":
            inner_escaped = True
        elif u == '"':
            return i
        i += 2
    return None


def _block_span(text: str, key_start: int, at: int):
    """The lines of a YAML block scalar after "key: |": those indented deeper than the key. A
    line's indent is counted after its lead (the Bash output arrow, a line number), and the
    miner's omission line inside the block does not end it."""
    line_start = text.rfind("\n", 0, key_start) + 1
    indent = len(_K8S_LEAD.match(text, line_start, key_start).group("indent"))
    end = text.find("\n", at)
    if end == -1:
        return None
    first = pos = end + 1
    last = None
    while pos < len(text):
        nl = text.find("\n", pos)
        line = text[pos : nl if nl != -1 else len(text)]
        lead = _K8S_LEAD.match(line)
        content = line[lead.end() :].strip()
        if content and not _OMITTED_LINE.fullmatch(content):
            if len(lead.group("indent")) <= indent:
                break
            last = pos + len(line)
        if nl == -1:
            break
        pos = nl + 1
    return (first, last) if last else None


def _quoted(text: str, at: int):
    """(start, end) of a quoted value at ``at``; None when no quote opens there; False when one
    opens and never closes. A failed search is not repeated for a later key: that key's own
    opening quote would have closed it, so at most one search per quote kind runs to the end."""
    if text.startswith('\\"', at):
        start = at + 2
        end = _escaped_quote_end(text, start)
    elif at < len(text) and text[at] in "\"'":
        start = at + 1
        end = _plain_quote_end(text, start, text[at])
    else:
        return None
    if end is None:
        return False
    return (start, end) if end > start else None


# A config line (2026-12-18 review: "POSTGRES_PASSWORD: mysecretpassword" in a compose file was
# kept, one kind of character): the secret-named key starts its line, after indentation, a list
# mark, the Bash output arrow or a line number, and its value after ": " or " = " runs to the end
# of the line. Such a line is not prose, so the value goes whatever it looks like: a short or
# single-kind password, one with "(" or dots, several words. Kept: a reference or placeholder, a
# comment, YAML structure, and code (a type, a call, a subscript, a member followed by "," or ";",
# the key's own name), which cannot be a password and fills code transcripts.
# Accepted cost: "password: required" on a line of its own. A line ends at a line break (raw or
# JSON-escaped) or at a JSON-escaped quote, the end of a raw JSONL string. A line that holds
# another pair after a blank ("password: x  token = y") is not one value: each is judged as before.
# What is kept is judged on the whole value, not on how it starts (2026-12-19 review, N19:
# "$tr0ngPass1", "#Summer2026x", "${PREFIX}Sup3rS3cret9" and "str!ngPassw0rd" were kept):
# - a reference only when it is the whole value, and a default inside it goes (_reference_default);
# - a comment: the value is "#" or "//" alone or before a blank; a value kept for what it is may
#   have one after a blank ("${DB_PASSWORD}  # set in .env"), and one that goes takes it along;
# - YAML structure in its real forms: a bracket alone, empty, or closed around a pair or a comma;
#   an alias "*name" whose anchor "&name" is in the text; an anchor or tag before the value, which
#   is then judged on its own and goes with it (alone, it is kept only above a deeper-indented
#   line, the nested node it names); a tag that
#   names a secret held elsewhere (!secret, !Ref, ...) with its argument. A block header after a tag
#   ("!vault |") reads the block as "password: |" does;
# - a type word alone, or followed by "|" or "=" (a union or a default), not by "!ngPassw0rd".
# More shapes of the same line (2026-12-19 review, N23), each of which kept its value:
# - the lead may hold a diff's "+" or "-", a comment mark ("#", ";", "//", and "--" as a diff mark
#   before a list mark), a numbered item ("1.", "12)"), a bullet ("•", "+") and a bold label in
#   Markdown, with the colon inside or outside the stars;
# - a trailing comment is not a second pair: "password: x  # TODO: rotate" and "# see https://…"
#   are read up to the comment, and the comment goes with a value that goes;
# - a pair inside a YAML flow mapping after a key or a list mark ("db: {user: app, password: x}",
#   "- {password: x}") is read up to its "," or "}" (_flow_pair_value); a line that starts with
#   "{" is an object of code;
# - code is what code writes: a member before "," or ";" only when code would write it
#   (_code_member), so "My.Secret.Pass1," goes and "process.env.DB_PASSWORD," stays; and a call of
#   one capitalised word on a number ("Summer(2026)") is not a call;
# - on a comment line or after a bold label, a value that starts with two words of letters is
#   prose ("# password: see the vault", "**Credentials:** use the admin account"), judged as a
#   bare value after a key is: one word goes ("# password: x"), and so does a value with a digit,
#   a symbol or a shell tail among its first two words ("x (old)", "x && echo ok"); a passphrase
#   of plain words in a comment stays. After a bold label the same holds inside quotes
#   ('**Credentials:** "use the admin account"'); a quoted value after a plain key or on a
#   comment line is judged as before. On the local transcripts, every value these two shapes
#   newly hid was prose.
_LINE_PREFIX = (
    r"(?:[ \t]*(?:\d{1,6}(?:\t|→)|→|>))?"  # a line number of the Read tool, the Bash arrow, a quote
    r"[ \t]*(?:[+\-][ \t]*)?"  # a line of a diff
    r"(?P<comment>(?:#+|;+|//+)[ \t]*)?"  # a comment
)
_LIST_MARK = r"(?:(?:[-*+•◦▪‣]|\d{1,3}[.)])[ \t]+)"  # a list or numbered item
_LINE_MARKS = _LINE_PREFIX + _LIST_MARK + "?"
_CONFIG_LEAD = re.compile(_LINE_MARKS + r"(?P<bold>\*\*)?[\"']?")
_CONFIG_END = re.compile(r"[\r\n]|\\[nr\"]")
_CONFIG_REACH = 64  # how far back a line may start: the lead is short
_CONFIG_VALUE_REACH = 400
_CONFIG_PAIR = re.compile(r"\s[^\W\d][\w.\-]{0,80}(?:\\?[\"'])?" + rf"{_SEP_BLANK}*[=:＝：]")
_CONFIG_CODE = re.compile(
    r"(?:Optional|Union|List|Dict|Tuple|Sequence|Mapping|list|dict|tuple|set)\[.*"
    r"|(?:str|string|bytes|int|bool|boolean|number|float|any|Any|object|unknown|SecretStr"
    r"|SecretBytes)(?:[ \t]*[|=].*)?"
    r"|[A-Za-z_][\w.]*(?:\(.*\)|\[.*\])"  # a call or a subscript
)
_WORD_ON_NUMBER = re.compile(r"[A-Z][a-z]+[0-9]*(?:\([0-9]+\)|\[[0-9]+\])")  # "Summer(2026)"
_CONFIG_COMMENT = re.compile(r"(?:#|//)(?:[ \t]|$)")
_CONFIG_TAIL_COMMENT = re.compile(r"[ \t]+(?:#|//)")
_BOLD_GAP = re.compile(rf"{_SEP_BLANK}*")
_PROSE_WORD = r"[^\W\d_]+(?:['’\-][^\W\d_]+)*"  # "see", "per-audience", "don't"
# The first word may be this module's placeholder: the bare-value rule hides only a prose value's
# first word ("CorrectHorse battery"), and a second pass must read the result as prose again.
_PROSE_START = re.compile(
    rf"(?:{_PROSE_WORD}|{_PLACEHOLDER})[.,:;!?]?{_SEP_BLANK}+{_PROSE_WORD}(?:[.,:;!?]|(?!\S))"
)
# A member is code when it starts with an object code reads from (a known name or one letter), or
# when its last name is written the way code writes names (with "_", in camelCase, in capitals) or
# is a whole secret word in lower case ("result.token", "u1.password"). Dotted words are not
# ("My.Secret.Pass1", "my.secret.pass", "My.Secret"). The same test keeps a member that ends its
# line (N24). On the local transcripts, 8 of 13 newly hidden members before "," were of the two
# shapes added after the first draft (a receiver outside the list, a whole secret word), and the
# last one was "session.id,".
_CODE_RECEIVERS = frozenset(
    "self this cls super cfg conf config configs settings options opts args argv kwargs params"
    " env environ process os sys request req res response ctx context app props state data body"
    " form payload input values user auth credentials creds secrets vault session module exports"
    " window global globalThis import".split()
)
_CAMEL_NAME = re.compile(r"[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+")
_CONSTANT_NAME = re.compile(r"[A-Z]{2,}")
_LETTERS_NAME = re.compile(r"[A-Za-z_]+")
_SECRET_WORD = re.compile(r"[a-z]{5,}")  # and _SECRET_NAME: "token", "password", not "pass"
# A value that names a variable, or is code, is not a password (2026-12-19 review, N24). Code lines
# read as config lines ("self.api_key = api_key", "token = auth_token", 'api_key = ""', "token = (")
# lost their right-hand side. Code is, on a whole bare value:
# - an empty string, or a bracket that opens ("(", "()"; "[" and "{" are YAML structure);
# - the key's own name ("self._api_key = api_key"), or any name after a "self.", "this." or "cls."
#   key, which only code writes ("self.embedding_api_key = key");
# - a name in capitals with "_" that ends with a secret word ("OPENAI_API_KEY"); in snake or camel
#   case only on a line of code (" = ", a "," or ";" after the value, a keyword argument), when it
#   ends with a secret word or with the key's last word ("auth_token", "authToken", for api_key
#   "resolved_key"). Letters only: "admin_pass_1" is a password. On a YAML line ("password:
#   super_secret") such a name goes, as a dev password would;
# - a member that code reads (_code_member), also at the end of its line, and with TypeScript's "!".
#   There its last name decides: "cfg.embedding_api_key" stays, "user.Summer2026" is a password;
# - a chain of names, calls and subscripts with one call or subscript at least
#   ("resp.json()['access']"); not "Tr0ub[4]dor(3)", where a word follows a bracket;
# - an expression of such parts joined by or, and, if, else, ??, ||, && that holds a ".", a bracket
#   or an empty string ('(args.token or "").strip()', '"" if skip else api_key'); words alone
#   ("cats or dogs") and a string after "??" ('x ?? "dev-secret"', the default of a reference) go.
_IDENTIFIER = re.compile(r"[A-Za-z_]\w{0,80}")
_CONSTANT_STYLE = re.compile(r"_*[A-Z]+(?:_+[A-Z]+)+_*")
_CODE_STYLE = re.compile(r"_*(?:[a-z]+(?:_+[a-z]+)+|[a-z]{2,}(?:[A-Z][a-z]{2,})+)_*")
_NAME_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+")
_SELF_KEY = re.compile(r"(?:self|this|cls)\.")
_CODE_ARGS = r"(?:\([^()\n]{0,200}\)|\[[^\[\]\n]{0,200}\])"
_CODE_ATOM = rf"[A-Za-z_]\w{{0,80}}(?:\.[A-Za-z_]\w{{0,80}}|{_CODE_ARGS})*"
_CODE_CHAIN = re.compile(
    rf"[A-Za-z_]\w{{0,80}}(?:\.[A-Za-z_]\w{{0,80}})*{_CODE_ARGS}(?:\.[A-Za-z_]\w{{0,80}}|{_CODE_ARGS})*"
)
_CODE_OPERAND = rf"(?:{_CODE_ATOM}|\"\"|'')"
_CODE_TERMS = rf"{_CODE_OPERAND}(?:[ \t]+(?:or|and|if|else|\?\?|\|\||&&)[ \t]+{_CODE_OPERAND})+"
_CODE_EXPRESSION = re.compile(
    rf"{_CODE_TERMS}|\({_CODE_TERMS}\)(?:\.[A-Za-z_]\w{{0,80}}{_CODE_ARGS}?)+"
)
_CODE_MARK = re.compile(r"[.(\[]|\"\"|''")
# A pair inside a flow mapping of a config line: the head from the line's start to the key holds
# the lead, then an outer key ("db: {") or a YAML list item ("- {"), "{" and items closed by ",";
# an item holds no bracket, comma or backslash, except whole quoted strings and ${…} references.
# The value runs to its "," or "}". A line that starts with "{" is an object of code (on the local
# transcripts, "{ testPassword: PASSWORD }," in JavaScript), not YAML, so it is not read.
_FLOW_REACH = 400
_FLOW_ITEM = r"(?:[^{}\[\],\n\r\"'\\$]|\$\{[^{}\n\r]{0,200}\}|\$|\"[^\"\n\r\\]*\"|'[^'\n\r\\]*')*"
_FLOW_HEAD = re.compile(
    _LINE_PREFIX
    + r"(?:"
    + _LIST_MARK
    + r"?[^\W\d][\w.\-]{0,80}[\"']?"
    + rf"{_SEP_BLANK}*:{_SEP_BLANK}*|-[ \t]+)"
    + r"\{(?:"
    + _FLOW_ITEM
    + r",)*[ \t]*"
)
_FLOW_VALUE = re.compile(r"(?:[^,{}\[\]\n\r\"'\\$]|\$\{[^{}\n\r]{0,200}\}|\$)*(?=[,}])")
_YAML_PROPERTY = r"(?:&[^\s,\[\]{}]+|![^\s,\[\]{}]*)"
_YAML_PROPERTIES = re.compile(rf"(?:{_YAML_PROPERTY}(?:[ \t]+|$))+")
_YAML_ALIAS = re.compile(r"\*([^\s,\[\]{}]+)")
_YAML_ANCHOR = re.compile(r"(?<!\S)&([^\s,\[\]{}]+)")
_YAML_REFERENCE_TAG = re.compile(
    r"!(?:secret|Ref|GetAtt|ImportValue|Sub|FindInMap|include|env_var|env)[ \t]+\S"
)


class _Anchors:
    """The YAML anchor names in one text, found once and only when an alias needs them."""

    __slots__ = ("_text", "_names")

    def __init__(self, text: str):
        self._text, self._names = text, None

    def __contains__(self, name: str) -> bool:
        if self._names is None:
            self._names = set(_YAML_ANCHOR.findall(self._text))
        return name in self._names


class _LooseRuns:
    """The bare runs that loose values are read from (_BARE_LOOSE), the last one kept. Every key in
    one unbroken run has the run's own end, and a "(" or "[" there keeps the value of each of them
    ("token:token:x("), so the run is read once, not once per key (2026-12-22 review, T1)."""

    __slots__ = ("_text", "_start", "_end", "_bracket")

    def __init__(self, text: str):
        self._text, self._start, self._end, self._bracket = text, 0, 0, False

    def at(self, start: int) -> Optional[Tuple[int, bool]]:
        """Where the run that holds ``start`` ends and whether a bracket opens there; None when no
        value starts at ``start``."""
        if not self._start <= start < self._end:
            v = _BARE_LOOSE.match(self._text, start)
            if v is None:
                return None
            self._start, self._end = v.span("v")
            self._bracket = bool(v.group("after"))
        return self._end, self._bracket


def _nested_below(text: str, line_start: int, key_start: int, stop: int) -> bool:
    """Whether the line after the one that ends at ``stop`` is indented deeper than the key."""
    if text.startswith("\r\n", stop) or text.startswith("\\r\\n", stop):
        nxt = stop + (2 if text[stop] == "\r" else 4)
    elif text.startswith(("\n", "\r"), stop):
        nxt = stop + 1
    elif text.startswith(("\\n", "\\r"), stop):
        nxt = stop + 2
    else:
        return False
    own = _K8S_LEAD.match(text, line_start, key_start).group("indent")
    lead = _K8S_LEAD.match(text, nxt)
    after = lead.end()
    if after >= len(text) or text[after] in "\r\n" or text.startswith(("\\n", "\\r"), after):
        return False
    return len(lead.group("indent")) > len(own)


def _config_judge(text, key, line_start, at, bare, value, stop, anchors, code):
    """The verdict on a config-line value: its span (or the span of what goes), or False to keep
    it. ``bare`` starts at ``at``; ``value`` is the same with any trailing "," or ";"; ``code``
    says whether the line reads as code (see _is_code)."""
    if _CONFIG_COMMENT.match(bare):
        return False  # "token: # set in CI": no value on this line
    end = at + len(bare)
    tail = _CONFIG_TAIL_COMMENT.search(bare)
    head = bare[: tail.start()].rstrip(",;") if tail else bare
    if not head:  # "apiKey: , // note": no value either, unless the mark is glued to one (", #x")
        note = _CONFIG_COMMENT.match(bare[tail.start() :].lstrip(" \t"))
        return False if note else (at, end)
    if _YAML_REFERENCE_TAG.match(head):
        return False  # "password: !secret db_password", "MasterUserPassword: !Ref DbPassword"
    start = at
    props = _YAML_PROPERTIES.match(head)
    if props:
        if props.end() == len(head):
            if _nested_below(text, line_start, key.start(), stop):
                return False  # "credentials: &creds" above its own keys
            return start, end
        # What follows an anchor or a tag is judged on its own, but only to keep the value: when
        # it goes, the property goes with it, so "!S3cretP4ssw0rd | tee log" is not read as a tag.
        at += props.end()
        head = head[props.end() :]
        q = _quoted(text, at)
        if q:
            verdict = _reference_verdict(text, *q)
            return q if verdict is None else verdict
        if q is False:
            return start, end
        if q is None and text.startswith(("''", '""'), at):
            return False
        if _BLOCK.match(text, at):
            return _block_span(text, key.start(), at) or False
    verdict = _reference_verdict(text, at, at + len(head))
    if verdict is not None:
        return verdict
    alias = _YAML_ALIAS.fullmatch(head)
    if (
        (alias and alias.group(1) in anchors)
        or head in ("[", "{", "[]", "{}")
        # A closed bracket is a flow collection only when it holds a pair or an item separator:
        # "{get: vault}", not "{Summer2026xy}".
        or (head[0] + head[-1] in ("[]", "{}") and (":" in head or "," in head))
        or (_CONFIG_CODE.fullmatch(head) and not _WORD_ON_NUMBER.fullmatch(head))
        or _is_code(head, key.group("name"), code, strict=bare == value)
        or head.lower() == key.group("name").lower()
        # A GitHub Actions permission: "id-token: write" lets a job mint an OIDC token.
        or (key.group("name").lower() == "id-token" and head in ("read", "write"))
    ):
        return False
    return start, end


def _code_member(value: str, strict: bool = False, name: str = "", code: bool = True) -> bool:
    """Whether a dotted name reads as a member that code reads (see _CODE_RECEIVERS). ``strict``,
    for a member that ends its line or a keyword argument (N24), where no "," or ";" says code:
    the last name must say what it holds, a secret word ("db.authToken", "args.token") or, after
    an object code reads from, the last word of the key ``name`` ("args.key"). A password with a
    dot in it does not ("user.Summer2026", "mysecr.etpasswordkAse"). A lower-case secret word after
    any other name ("admin.password") counts only on a line of ``code``."""
    if not _DOTTED_IDENTIFIER.match(value):
        return False
    first, last = value.split(".", 1)[0], value.rsplit(".", 1)[1]
    receiver = first in _CODE_RECEIVERS or len(first) == 1
    if (receiver and not strict) or _SELF_KEY.match(value):
        return True
    secret = _SECRET_NAME.search(last) is not None
    if receiver and _LETTERS_NAME.fullmatch(last):
        if secret or _last_word(last) == _last_word(name):
            return True
    if "_" in last or _CAMEL_NAME.fullmatch(last) or _CONSTANT_NAME.fullmatch(last):
        return secret or not strict
    return secret and bool(_SECRET_WORD.fullmatch(last)) and (code or not strict)


def _last_word(name: str) -> str:
    words = _NAME_WORDS.findall(name.rsplit(".", 1)[-1])
    return words[-1].lower() if words else ""


def _names_a_variable(value: str, name: str, code: bool) -> bool:
    """Whether a bare value is a name of code rather than a password (see _CODE_STYLE)."""
    if not _IDENTIFIER.fullmatch(value):
        return False
    if value.lstrip("_").lower() == name.rsplit(".", 1)[-1].lstrip("_").lower():
        return True
    if _SELF_KEY.match(name):
        return True
    secret = _SECRET_NAME.search(value) is not None
    if secret and _CONSTANT_STYLE.fullmatch(value):
        return True
    return (
        code
        and _CODE_STYLE.fullmatch(value) is not None
        and (secret or _last_word(value) == _last_word(name))
    )


def _is_code(value: str, name: str, code: bool, strict: bool = True) -> bool:
    """Whether a whole bare value after the secret-named key ``name`` is code (N24); ``code`` says
    whether its line reads as code (" = ", a "," or ";" after it, a keyword argument), and
    ``strict`` whether a member is judged strictly (see _code_member)."""
    if value in ('""', "''", "(", "()"):
        return True
    member = value[:-1] if value.endswith("!") else value  # a password may end with "!" too
    strict = strict or member != value
    return (
        _names_a_variable(value, name, code)
        or _code_member(member, strict, name, code)
        or (_CODE_CHAIN.fullmatch(value) is not None and not _WORD_ON_NUMBER.fullmatch(value))
        or (_CODE_EXPRESSION.fullmatch(value) is not None and _CODE_MARK.search(value) is not None)
    )


def _reads_as_prose(value: str) -> bool:
    """Whether a value starts with two words of letters, as prose does ("see the vault")."""
    return _PROSE_START.match(value) is not None


def _line_start(text: str, start: int, reach: int):
    """Where the line holding ``start`` begins (after a raw or JSON-escaped line break), or None
    when it begins more than ``reach`` characters back."""
    lo = max(0, start - reach)
    head = text[lo:start]
    brk = max(head.rfind("\n"), head.rfind("\r"))
    esc = max(head.rfind("\\n"), head.rfind("\\r"))
    if brk == -1 and esc == -1:
        return None if lo else 0
    return lo + max(brk + 1, esc + 2 if esc != -1 else 0)


def _config_line_value(text: str, key: re.Match, anchors: "_Anchors"):
    """For a key that starts its line, with its value running to the line's end: the value's span,
    or False to keep it. None when the line is not such a line."""
    start = key.start()
    line_start = _line_start(text, start, _CONFIG_REACH)
    if line_start is None:
        return None
    lead = _CONFIG_LEAD.fullmatch(text, line_start, start)
    if not lead:
        return None
    at = key.end()
    if lead.group("bold") and text.startswith("**", at):
        at = _BOLD_GAP.match(text, at + 2).end()  # "**Password:** x"
        q = _quoted(text, at)
        if q:
            if _reads_as_prose(text[q[0] : q[1]]):
                return None  # a quoted phrase: '**Credentials:** "use the admin account"'
            verdict = _reference_verdict(text, *q)
            return q if verdict is None else verdict
        if q is False:
            return None
    end = _CONFIG_END.search(text, at, at + _CONFIG_VALUE_REACH + 1)
    if end is None:
        if len(text) - at > _CONFIG_VALUE_REACH:
            return None
        stop = len(text)
    else:
        stop = end.start()
    value = text[at:stop].rstrip(" \t\u00a0")
    bare = value.rstrip(",;")
    if not bare:
        return None
    tail = _CONFIG_TAIL_COMMENT.search(bare)
    head_end = tail.start() if tail else len(bare)
    if _CONFIG_PAIR.search(bare, 0, head_end):
        return None  # another pair before any comment: "password: x  token = y"
    if (lead.group("comment") or lead.group("bold")) and _reads_as_prose(bare):
        return None  # prose: "# password: see the vault", "**Credentials:** use the admin account"
    sep = key.group("sep")
    code = "=" in sep or "＝" in sep or bare != value
    return _config_judge(text, key, line_start, at, bare, value, stop, anchors, code)


def _flow_pair_value(text: str, key: re.Match, anchors: "_Anchors"):
    """For a key inside a YAML flow mapping on a config line ("db: {user: app, password: x}"):
    the value's span up to its "," or "}", or False to keep it. None when it is not such a pair."""
    start = key.start()
    if key.group("sep") in _TIGHT_SEPS or not (":" in key.group("sep") or "：" in key.group("sep")):
        return None
    line_start = _line_start(text, start, _FLOW_REACH)
    if line_start is None or "{" not in text[line_start:start]:
        return None
    head = _FLOW_HEAD.fullmatch(text, line_start, start)
    if not head:
        return None
    at = key.end()
    v = _FLOW_VALUE.match(text, at, min(len(text), at + _CONFIG_VALUE_REACH + 1))
    if v is None:
        return None
    bare = v.group(0).rstrip(" \t\u00a0")
    if not bare or (head.group("comment") and _reads_as_prose(bare)):
        return None
    # A flow mapping is YAML, not code: a name in snake or camel case goes, as on a YAML line.
    return _config_judge(text, key, line_start, at, bare, bare + ",", v.end(), anchors, False)


# After a tight "=" (N24): an empty string, a reference before a shell operator or a closing
# backtick ("TOKEN=$(gh api user); echo", "`API_KEY=$OPENAI_API_KEY`"), a command substitution that
# goes on past a blank or a line ('TOKEN=$(python3 -c "…")', "TOKEN=$(curl … \\"), and a keyword
# argument of code ("token=None,", "OpenAI(api_key=api_key)", "token=config.token,") are kept. A
# value glued to a reference still goes with it ("TOKEN=$(cat t)hunter2pass").
_EMPTY_STRING = re.compile(r"(?:\"\"|'')(?![^\s,;)}\]])")
# An operator ends a value only before a blank ("$(gh api user); echo"), and the backtick that
# closes a span of Markdown code also before the end or punctuation: "$X;secret" and "<X>," at the
# end of a line are one value, as they were.
_SHELL_OPERATOR = re.compile(r"`(?![^\s.,;:!?)\]}\"'])|(?:[;,]|&&|\|\|?)(?=[ \t])")
_CODE_CONSTANTS = frozenset("None True False null true false nil undefined NULL".split())
# "$(word": a command substitution whose first word ends at a blank, so it goes on after it.
_OPEN_SUBSTITUTION = re.compile(r"\$\([^()\s]{0,200}")
# The shell's working directory, as "env" prints it: "PWD=/home/u/project" (N24, left from N19).
_PATH_VALUE = re.compile(r"(?:\\?[\"'])?[~/]")
# Where a whole reference ends outside a config line: "see password: ${DB_PASSWORD} here".
_REFERENCE_END = re.compile(r"[\s,;)\]}\"'`]|(?:[.:!?]|\.{3}|\u2026)(?:\s|$)|$")


def _tight_code(text: str, start: int, end: int, name: str) -> bool:
    """Whether the bare value at [start, end) after a tight "=" is to be kept (see
    _SHELL_OPERATOR). A kept value cannot run on over the next keys: an open "$(" reaches 200
    characters at most, a call's brackets hold no others, and anything else is hidden whole."""
    value = text[start:end]
    if _placeholder_value(value):
        return True
    for op in ("&&", "||", ";", ",", "|", "`"):
        if value.endswith(op) and len(value) > len(op):
            if _SHELL_OPERATOR.match(text, end - len(op)):
                if _placeholder_value(value[: -len(op)]):
                    return True  # "$TOKEN; echo", "`API_KEY=$OPENAI_API_KEY`"
            break
    if _OPEN_SUBSTITUTION.fullmatch(value):
        return True
    # The ")" of the calls around it, taken off in one cut.
    extra = max(0, value.count(")") - value.count("("))
    core = value[: max(len(value.rstrip(")")), len(value) - extra)]
    if core.endswith(","):
        core = core[:-1]
    return core != value and bool(core) and (core in _CODE_CONSTANTS or _is_code(core, name, True))


# The words that the browser's fetch() takes after "credentials": which cookies to send.
_FETCH_CREDENTIALS = frozenset({"include", "omit", "same-origin"})


def _value_span(text: str, key: re.Match, anchors: "_Anchors", runs: "_LooseRuns"):
    """Where the secret value after a secret-named key sits, or None to leave it."""
    if key.group("name") == "PWD" and _PATH_VALUE.match(text, key.end()):
        return None  # "PWD=/home/u/project": the shell's working directory
    if key.start() >= 2 and text.startswith("${", key.start() - 2):
        # The name of a reference with a default: "${ADMIN_PASSWORD:-x}" holds a password. The
        # shell's own PWD is the working directory, not a password ("${PWD:-/}").
        ref = _BRACE_REFERENCE.match(text, key.start() - 2)
        if ref:
            return None if key.group("name") == "PWD" else _reference_default(text, *ref.span())
    at = key.end()
    q = _quoted(text, at)
    if q:
        if "**" in key.group(0) and _reads_as_prose(text[q[0] : q[1]]):
            return None  # a quoted phrase after a bold label: '**Password**: "see the vault"'
        verdict = _reference_verdict(text, *q)
        return q if verdict is None else verdict or None
    if q is False:
        at += 2 if text.startswith('\\"', at) else 1  # an unclosed quote: the rest is bare
    if key.group("sep") in _TIGHT_SEPS or q is False:
        if q is None and _EMPTY_STRING.match(text, at):
            return None  # 'PASSWORD=""'
        lead = _LEADING_REFERENCE.match(text, at)
        if lead:
            rest = _BARE_TIGHT.match(text, lead.end())
            if (
                not rest
                or _CUT_MARKS.fullmatch(rest.group(0))
                or _SHELL_OPERATOR.match(text, lead.end())
            ):
                # The value ends with the reference: same terminators as below, a shell operator, or
                # the mark of a text that was cut there.
                return _reference_default(text, *lead.span())
            return at, rest.end()
        v = _BARE_TIGHT.match(text, at)
        if v is None or _tight_code(text, *v.span(), key.group("name")):
            return None
        return v.span()
    if (":" in key.group("sep") or "：" in key.group("sep")) and _BLOCK.match(text, at):
        return _block_span(text, key.start(), at)
    line = _config_line_value(text, key, anchors)
    if line is None:
        line = _flow_pair_value(text, key, anchors)
    if line is not None:
        return line or None
    lead = _LEADING_REFERENCE.match(text, at)
    if lead:
        # A whole reference is not cut at its "}" (N24); a value glued to it goes with it.
        if _REFERENCE_END.match(text, lead.end()):
            return _reference_default(text, *lead.span())
        rest = _BARE_LOOSE.match(text, lead.end())
        if rest:
            return at, rest.end("v")
    run = runs.at(at)
    if run is None or run[1]:
        return None  # "password = getpass()", "token = os.environ[...]": code, not a value
    end = run[0]
    value = text[at:end]
    if _DOTTED_IDENTIFIER.match(value) or _placeholder_value(value):
        return None  # "secret = self.secret"
    sep = key.group("sep")
    code = "=" in sep or "＝" in sep or text.startswith((",", ";", ")"), end)
    if _is_code(value, key.group("name"), code):
        return None  # "x = 1; token = authToken"
    return (at, end) if _no_word(value) else None


# A flat list after a secret-named key and ":" or a spaced "=": ``'aesKey': ['…', '…']``,
# ``"api_key": ["…"]``, ``aes_key = [a, b]`` (Flow 8a2589a5). Each item is a quoted string (plain or
# JSON-escaped once) or a bare scalar, separated by commas and blanks (line breaks included). Each item's value
# goes, a quoted one inside its own quotes; a placeholder, a reference or an ellipsis stays. The list is read
# only when it is flat and well formed: an item that opens a list or an object, a quote that never closes, or
# anything else where a comma or the closing bracket belongs, leaves the value to the scalar rules (which leave
# a list after ":"; the long-id shapes may still catch its items). A list cut off by the end of the text is
# taken as far as it goes. After a tight "=" (``KEY=[…]``) the old rule stands: everything to the next blank.
# One scan moves forward every turn, so it is linear in its list. Scans of different keys can overlap where a key
# sits inside a kept item of an earlier list (review rounds 2-4): they then meet the same turn starts (a turn
# starts after a comma and its blanks, wherever the scan began). What a scan does from a turn start depends only on
# the text, so every scan in one assignment pass shares a memo of each turn start's outcome (its spans to the end
# of the list, or None), and a scan that reaches a known start stops there. Every turn start is then scanned once
# per pass, and each turn reads its own stretch plus a bounded look-ahead (a failed reference attempt, about 200
# characters), so all the list scans of a pass are linear in the text. The outcome is the one an unshared scan
# gets: unlike a budget (rounds 2-6), it does not depend on the text's length, so a later pass that shortens the
# text cannot change a list's outcome on a second redact() (review round 7).
_LIST_BLANK = re.compile(r"(?:[ \t\r\n]|\\[nrt])*")
_LIST_SCALAR = re.compile(r"[^\s,\"'\\\[\]{}]+")
# A bare item kept as is: a reference or placeholder, including the bracketed forms _NOT_A_VALUE knows that
# _LEADING_REFERENCE does not ("[REDACTED-API-KEY]", with optional stars), so such an item does not make the list
# fall back and leave its neighbours (found in review).
_LIST_REFERENCE = re.compile(_LEADING_REFERENCE.pattern + r"|\[REDACTED-[A-Z0-9\-]{1,40}\]\**")


def _list_spans(
    text: str, key: re.Match, memo: Dict[int, Tuple[Optional[List[Tuple[int, int]]], int]]
):
    """Spans of the items of a flat list right after ``key``; None when no flat list starts there. ``memo`` is
    shared by every key of one assignment pass over ``text``: turn start -> (the outcome of the scan that passed
    it, how many of its spans came before that start)."""
    at = key.end()
    if key.group("sep") in _TIGHT_SEPS or not text.startswith("[", at):
        return None
    i = _LIST_BLANK.match(text, at + 1).end()
    if text.startswith("]", i):
        return []
    spans: List[Tuple[int, int]] = []
    path: List[Tuple[int, int]] = []
    while True:  # each turn moves i forward, so one scan is linear in its list
        known = memo.get(i)
        if known is not None:
            tail, before = known
            result = None if tail is None else spans + tail[before:]
            break
        path.append((i, len(spans)))
        if i >= len(text):
            result = spans  # cut off by the end of the text
            break
        q = _quoted(text, i)
        if q is False:
            result = None
            break
        if q is not None:
            s, e = q
            close = e + (2 if text.startswith('\\"', e) else 1)
        elif text[i] in "\"'" or text.startswith('\\"', i):
            s = e = close = i + (2 if text[i] == "\\" else 1)  # an empty string: nothing to take
            close += 2 if text[i] == "\\" else 1
        else:
            # A bare placeholder or reference ("[redacted …]") is an item, kept.
            ref = _LIST_REFERENCE.match(text, i)
            v = ref or _LIST_SCALAR.match(text, i)
            if v is None:
                result = None
                break
            s, e = v.span()
            close = e
        if e > s and not _placeholder_value(text[s:e]):
            spans.append((s, e))
        i = _LIST_BLANK.match(text, close).end()
        comma = text.startswith(",", i)
        if comma:
            i = _LIST_BLANK.match(text, i + 1).end()
        if i >= len(text):
            result = spans
            break
        if comma and text[i] != "]":
            continue  # a trailing comma closes the list like the last item
        result = spans if text[i] == "]" else None
        break
    for pos, before in path:
        memo[pos] = (result, before)
    return result


def _redact_url_passwords(text: str) -> str:
    """Every scheme://user:password@ password, read to the last "@" of its run. A run is scanned for
    its last "@" once, however many URLs it holds, so a long run of heads stays linear."""
    out, pos, run_end, last_at = [], 0, -1, -1
    for h in _URL_HEAD.finditer(text):
        start = h.end()
        if h.start() < pos:
            continue
        if start > run_end:
            run_end = _URL_RUN.match(text, start).end()
            last_at = text.rfind("@", start, run_end)
        if last_at <= start:
            continue
        pw = text[start:last_at]
        end = last_at
        if _URL_REFERENCE.fullmatch(pw):
            default = _reference_default(text, start, last_at)
            if default is None:
                continue
            start, end = default  # "postgres://app:${PGPASS:-x}@db": the default is the password
        out.append(text[pos:start])
        out.append(ASSIGNMENT_PLACEHOLDER)
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


# --- A login with no scheme ---------------------------------------------------------------------
# "admin:<password>@db.example.com", as people type a login or keep it in a note (2026-12-27: the Stop
# hook's mine stored one whole). Behind a scheme the URL rule takes whatever stands there. Without one
# the same form is a mail address after a label ("Author:bob@example.com"), a login of ssh, a package
# at a version ("npm:string-width@4.2.3") or a function in a file ("load@orders.tsx:9"). So the user,
# the password and the host are weighed, and the password goes at two points:
#   host      2 an IP address, localhost, or a domain with a port: mail and packages have none;
#             1 a domain of three names or more, or one name with a port; 0 any other;
#             -1 a mail provider, or a file's name;
#   user      1 an account of a server ("admin", "svc_backup"); -2 a label ("Author", "ssh", "npm");
#   password  2 a symbol inside it, or random; 1 letters with digits, or random letters; 0 a word or
#             a number; -1 words with ":" or "/" between them ("shop:12:load"), and an account's name
#             unless the user is one too ("prod:root@10.0.0.5").
# A number after the "@" is a version ("pkg:pypi/rich@14.2.0"), never a host.
# The password runs from the first user of its run (a run ends at a blank or a quote) to the "@" of
# the host, so one with ":" or "@" goes whole. The text is read once and a password has at most 200
# characters, so the work is linear.
# Measured 2026-12-28: in 611 local transcripts it takes nothing outside this project, in 23,800 files
# of source code two format strings of a numpy test. Of invented passwords of 10 to 20 letters and
# digits it leaves none for "admin" at a domain of three names and 8% for an unknown user at a plain
# one; with symbols 5% and 15%. Not caught: a word as the password of an unknown user at a plain
# domain ("bob:letmein@example.com" may be a mail address), one that starts with a single quote, and
# one that holds a blank or a double quote.
_LOGIN_HOST = re.compile(
    r"@(?P<host>\[[0-9A-Fa-f:.]{2,45}\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
    r"|(?!v?[0-9]+(?:\.[0-9]|(?![\w.-]))|(?i:rev|sha[0-9]+|md5):)"  # a version or a digest
    r"[A-Za-z0-9](?:[A-Za-z0-9_-]|\.(?=[A-Za-z0-9])){0,252})"
    r"(?P<port>:(?:[0-9]{3,5}|2[125]|53|8[0-8])(?![\w.]|:\w))?(?![\w@%-]|\.[A-Za-z0-9])"
)
_LOGIN_REACH = 265  # a user of 64 characters, ":" and a password of 200
# What ends a run, and the users in it. A quote ends one where it opens or closes a string; one inside
# a password does not.
_LOGIN_SCAN = re.compile(
    r"(?P<end>[\s\"]|\\[nrt]|(?<=[,(\[{=:])['`]|['`](?=[,)\]}:;]))"
    # A user: after a blank, a mark or a folder, an escaped break, or a search result's line number.
    r"|(?:(?<![\w.%+\-:@\\])|(?<=\\[nrt])|(?<=[0-9]:))"
    r"(?![0-9]+:)(?P<user>(?:[\w.%+-]|" + _URL_BACKSLASH + r"){1,64}):(?!//)"
)
# What code writes for a password: "{password}", "$pass", "%s", "<password>".
_LOGIN_TEMPLATE = re.compile(r"[#$%]?\{[^{}]*\}|\$[A-Za-z_]+|%\w|<[^<>]*>")
_LOGIN_IP = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[.*\]|(?i:localhost)")
_LOGIN_NAME = re.compile(r"(?!(?i:localhost)$)[A-Za-z0-9_-]+")
_LOGIN_DOMAIN = re.compile(r".*\.[A-Za-z]{2,24}")
_LOGIN_MAIL = re.compile(
    r"(?i)(?:.*\.)?(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|proton|protonmail|gmx|aol)"
    r"\.[a-z.]{2,6}|.*\.(?:noreply\.github|gserviceaccount)\.com"
)
_LOGIN_FILE = re.compile(
    r"(?i).*\.(?:pyi?|[cm]?[jt]sx?|go|rs|rb|java|kt|swift|cc?|cpp|hh?|hpp|cs|php|sh|sol|vue|svelte"
    r"|md|txt|log|s?css|html?|json|ya?ml|toml|lock|png|jpe?g|svg|gif|webp|ico|pdf)"
)
# One name after "@" that is no host: a rule of a style sheet, the digest of an image, a version.
_LOGIN_NO_HOST = re.compile(
    r"(?i)-?(?:media|import|keyframes|font-face|supports|layer|container|charset|namespace|page"
    r"|property|include|mixin|extend|apply|tailwind|theme|utility|variant|sha[0-9]+|md5|rev"
    r"|head|main|master|latest|next|beta|canary|stable)"
)
_LOGIN_ACCOUNT = re.compile(
    r"(?i)(?:.*[_.-])?(?:admin|administrator|root|sa|sys|sysdba|dba?|postgres|pg|mysql|mariadb"
    r"|mongo|redis|rabbitmq|oracle|elastic|ftp|sftp|smtp|svc|deploy|deployer|backup|jenkins|guest"
    r"|ubuntu|debian|centos|ec2-user|pi|app|operator|monitor|repl|replica|readonly)"
    r"(?:[_.-]?(?:user|rw|ro|[0-9]{1,4}))?"
)
_LOGIN_LABEL = re.compile(
    r"(?i)mailto|e?-?mail|from|to|cc|bcc|reply-to|sender|recipient|author|committer|co-authored-by"
    r"|signed-off-by|contact|by|acct|jid|sips?|xmpp|ssh|scp|sftp|rsync|git|url|server|host|machine"
    r"|vps|login|remote|npm|jsr|pip|patch|workspace|package|image|uses|tag|member|group"
    r"|serviceaccount|principal"
)
# The marks that part lists, code and paths too. What stands between them says something from five
# characters on.
_LOGIN_PART = re.compile(r"[^/:,;|()\[\]{}=&?<>]{5,}")
_LOGIN_MARK = re.compile(r"[/:,;|()\[\]{}=&?<>]")
_LOGIN_SYMBOL = re.compile(r"[^\w.%+'/:,;|()\[\]{}=&?<>-]")  # and none of them, nor of an address
_LOGIN_BETWEEN = re.compile(r"[\W_]+")
_LOGIN_DIGIT = re.compile(r"[0-9]")
_LOGIN_LETTER = re.compile(r"[^\W\d_]")
_LOGIN_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+)+(?:[.+-].*)?|[0-9]{4}-[0-9]{2}-[0-9]{2}.*")


def _login_host_points(host: str, port: bool) -> int:
    if _LOGIN_IP.fullmatch(host):
        return 2
    if not _LOGIN_DOMAIN.fullmatch(host):
        return int(port)
    if _LOGIN_FILE.fullmatch(host) or _LOGIN_MAIL.fullmatch(host):
        return -1
    names = host.split(".")
    if len(names[-1]) == 2 and names[-2] in ("co", "com", "org", "net", "ac", "edu", "gov"):
        names.pop()  # "example.co.uk" is a plain domain
    return 2 if port else int(len(names) > 2)


def _login_password_points(value: str) -> int:
    best = 0
    for part in _LOGIN_PART.findall(value):
        if not _LOGIN_LETTER.search(part):
            continue
        # Not the first character ("#fff", "$name", "@scope"), nor a mark that ends a sentence.
        if _LOGIN_SYMBOL.search(part[1:].rstrip("!~*")):
            return 2
        digit = _LOGIN_DIGIT.search(part) and not _LOGIN_VERSION.fullmatch(part)
        if digit and len(part) >= 8 and not _is_word(part):
            return 2
        if digit and len(part) >= 6 or len(part) >= 8 and _class_changes(part) * 3 >= len(part):
            best = 1
    # What the marks part may be random as a whole ("m3FtMM>x}HSva", "aB3;xY(9!k").
    plain = _LOGIN_BETWEEN.sub("", value)
    marks = set("".join(_LOGIN_BETWEEN.findall(value)))
    symbol = _LOGIN_SYMBOL.search(value) is not None
    if symbol and len(value) >= 8 and len(marks) >= 3:
        return 2
    if plain != plain.lower() and plain != plain.upper():  # letters of both cases
        if len(plain) >= 6 and (len(value) - len(plain)) * 3 <= len(plain) * 2:
            dense = _LOGIN_DIGIT.search(plain) and _class_changes(plain) * 2 >= len(plain)
            if dense and len(plain) >= 8:
                return 2
            if dense or symbol:
                best = 1
        if len(value) >= 8 and len(marks) >= 3:
            best = 1
    if best or _random_letters(value):
        return 1
    return -1 if _LOGIN_MARK.search(value) else 0


def _is_login(user: str, value: str, host: str, port: bool) -> bool:
    if len(value) < 4 or "://" in value:
        return False
    user = user.rsplit("\\", 1)[-1].lstrip("+-.%")
    account = _LOGIN_ACCOUNT.fullmatch(user) is not None
    points = _login_host_points(host, port) + _login_password_points(value) + account
    if _LOGIN_LABEL.fullmatch(user):
        points -= 2
    elif not account and _LOGIN_ACCOUNT.fullmatch(value):
        points -= 1
    return points >= 2


def _login_password(text: str, m: re.Match, users) -> Optional[Tuple[int, int]]:
    """The span of the password between one of ``users`` and the host ``m``; None for none."""
    at = m.start()
    # The first user of the run, so that a password with ",x:" in it goes whole; then the nearest.
    for user in (users[0], users[-1]) if len(users) > 1 else users:
        start = user.end()
        value = text[start:at]
        bare = value.lstrip("\\")  # "\\${PGPASS}" is escaped for an inner shell
        if _URL_REFERENCE.fullmatch(bare):
            return _reference_default(text, at - len(bare), at)
        if _placeholder_value(bare) or _LOGIN_TEMPLATE.fullmatch(bare):
            return None
        if _is_login(user.group("user"), value, m.group("host"), m.group("port") is not None):
            return start, at
    return None


def _login_spans(text: str) -> List[Tuple[int, int]]:
    """The password of every ``user:password@host`` with no scheme before it."""
    if "@" not in text or ":" not in text:
        return []
    spans, pos = [], 0
    users: collections.deque = collections.deque()  # of the run that reaches the "@"
    for m in _LOGIN_HOST.finditer(text):
        at = m.start()
        for found in _LOGIN_SCAN.finditer(text, max(pos, at - _LOGIN_REACH), at):
            if found.group("user"):
                users.append(found)
            else:
                users.clear()
        pos = at
        while users and users[0].start() < at - _LOGIN_REACH:
            users.popleft()
        host = m.group("host")
        plain = m.group("port") is None and _LOGIN_NAME.fullmatch(host) is not None
        if not users or plain and (_LOGIN_NO_HOST.fullmatch(host) or text[at - 1] in "/[({,;"):
            continue  # "[@id]" and "x/@name" are code
        span = _login_password(text, m, users)
        if span:
            while spans and spans[-1][1] > span[0]:
                spans.pop()  # what read as a host was a piece of a password with "@" in it
            spans.append(span)
        if span and not plain or _LOGIN_DOMAIN.fullmatch(host):
            pos = m.end()  # an address ends here, so the next one of a list starts after it
            users.clear()
    return spans


def _redact_logins(text: str) -> str:
    return _replace_spans(text, _login_spans(text), ASSIGNMENT_PLACEHOLDER)


# --- Secrets after a command-line flag ----------------------------------------------------------
# A shell command names its secret with a flag and a blank, not "=" (2026-12-18 review): "mysql
# --password X", "vault login --token X", "sshpass -p X", "curl -u user:X". Two rules write
# [redacted assignment] for the value and keep the flag:
#   1. --<name> <word>, where the name is a secret name (above) and the word is not another flag, a
#      reference ($VAR, $(cmd), <your-key>), a placeholder, a path ("--private-key ~/.ssh/id"), a
#      word of prose ("use the --token flag", "--api-key says which key") or the flag's own name in
#      capitals, as usage text writes it ("--api-key API_KEY", "--client-secret SECRET"); a quoted
#      word is taken inside its quotes. In a list (['mysql', '--password', 'X'], one item to a
#      line or not) the next item is the value when it is a string that is not a flag, or a bare
#      item that is not code (judged as N24 judges a line of code: ["--token", args.token] and
#      ["--password", get_password()] stay). A negated flag (--no-token) takes no value;
#   2. flags that mean a password only after their own command: sshpass -p, mysql/mariadb/
#      mysqldump/mysqladmin -p<value> (glued: "-p db" prompts), docker or podman login -p,
#      ssh-keygen -N/-P, openssl -k, redis-cli -a, the mongo tools -p, ldapsearch and its siblings
#      -w (ldappasswd also -a/-s), zip/unzip -P, 7z -p<value>, rabbitmqctl add_user/change_password
#      user <value>, and user:<value> after curl -u/-U/--user/--proxy-user and HTTPie's -a/--auth,
#      user%<value> after smbclient or rpcclient -U; htpasswd -b [file] user <value>.
# A word ends as a tight value does (_BARE_TIGHT): at a blank, a closing quote or a raw JSONL escape;
# a backtick that closes inline code is not part of it. A word that starts with "$" is judged as a
# config line judges it (2026-12-19 review, N22): a whole reference stays ($DB_PASSWORD, ${X},
# "$(cat f)"), the default inside ${X:-default} goes, and "$tr0ngPass1" or "${PREFIX}Sup3rS3cret9"
# goes whole. A reference escaped once for an inner shell ("sh -c \"mysql -p\$MYSQL_PWD\"") stays.
_FLAG = re.compile(r"(?<![\w-])--(?P<name>[A-Za-z][\w-]{0,60})[ \t]+")
# A flag as an item of a list, and the blanks and line breaks (raw or JSON-escaped) to the next item.
_ARGV_FLAG = re.compile(
    r"(?=[\"'\\])(?<![\w\\])(?P<q>\\?[\"'])--(?P<name>[A-Za-z][\w-]{0,60})(?P=q)"
    r"[ \t]*,(?:[ \t]|\r?\n|\\[rn]){0,80}"
)
# A bare item of a list, to the punctuation that ends it, and a keyword argument ("default=None",
# "defaultValue = null"): a lower-case or camelCase name, as code writes one.
_ARGV_ITEM = re.compile(r"(?:\\\$|[^\s\"'\\,;()\[\]])+")
_ARGV_KEYWORD = re.compile(
    r"(?:[a-z_][a-z0-9_]{0,80}|[a-z]{2,}(?:[A-Z][a-z]{2,}){1,8})[ \t]*=(?!=)"
)
_FLAG_PROSE = frozenset(
    {"a", "an", "the", "and", "or", "to", "of", "for", "with", "is", "are", "if", "when", "then"}
    | {"flag", "flags", "option", "options", "argument", "arguments", "parameter", "value"}
    | {"instead", "together", "too", "also", "only", "here", "there"}
    | {"on", "in", "at", "by", "as", "from", "into", "via", "per", "not", "but", "so", "it", "its"}
    | {"this", "that", "which", "who", "what", "where", "was", "were", "be", "been", "has", "have"}
    | {"does", "do", "did", "will", "would", "can", "could", "should", "must", "may", "might"}
    | {"says", "means", "takes", "accepts", "expects", "sets", "needs", "works", "explicitly"}
)  # fmt: skip
_FLAG_PROSE_TRIM = ".,:;!?)"
# A path a flag names: from the home, the working folder or a variable that holds a folder, or
# under a system folder ("/etc/rsync.pw"). One segment under "/" is not enough ("/Sup3rS3cret").
_FLAG_PATH = re.compile(
    r"(?:~|\.{1,2}|\$[A-Z_][A-Z0-9_]{0,80}|\$\{[A-Z_][A-Z0-9_]{0,80}\})(?:/[\w.@-]+)+/?"
    r"|/(?:etc|home|root|tmp|var|usr|opt|run|srv|mnt|media|dev|Users|Volumes|private)"
    r"(?:/[\w.@-]+)+/?"
)
# Each command's own flags, read in the rest of its command. A command reads to its end (2026-12-19
# review, N22: the "&" of "curl \"…?a=1&b=2\" -u admin:X" ended it): a line break, raw or
# JSON-escaped, that no "\" continues, or "|", ";", "&" outside quotes; a quoted string closed on its
# line is skipped whole, plain or as a raw JSONL line writes it (\"…\"), and an unclosed quote is an
# ordinary character. It also ends after _COMMAND_REACH characters, and at the next use of the same
# command outside quotes, which reads its own flags: so "curl curl curl …" is read once, not once per
# word, and "curl -o mysql.tar.gz -u admin:X" still reads curl's -u. Most take the first such flag
# only, so "sshpass -p X ssh -p 2222 host" keeps ssh's port; ssh-keygen (-P old, -N new), ldappasswd
# and curl (-u, -U) take each of theirs. The fourth field says how the value is read: the word, or
# the part of a user:password (user%password) word after its separator, quoted or not.
_COMMAND_REACH = 2000
_COMMAND_RULES = (
    (r"sshpass", r"[ \t]-p[ \t]*", True, None),
    (r"(?:mysql|mariadb|mysqldump|mysqladmin)", r"[ \t]-p(?=[^\s-])", True, None),
    (r"(?:docker|podman)[ \t]+login", r"[ \t]-p[ \t]*", True, None),
    (r"ssh-keygen", r"[ \t]-[NP][ \t]+", False, None),
    (r"openssl", r"[ \t]-k[ \t]+", True, None),
    (r"redis-cli", r"[ \t]-a[ \t]+", True, None),
    (r"mongo(?:sh|dump|restore|export|import|stat|top|files)?", r"[ \t]-p[ \t]*", True, None),
    (r"ldappasswd", r"[ \t]-[asw][ \t]+", False, None),
    (r"ldap(?:search|add|modify|delete|modrdn|compare|whoami|exop)", r"[ \t]-w[ \t]*", True, None),
    (r"(?:unzip|zip|zipcloak)", r"[ \t]-P[ \t]*", True, None),
    (r"7z[arz]?", r"[ \t]-p(?=[^\s-])", True, None),
    (r"rabbitmqctl", r"[ \t](?:add_user|change_password)[ \t]+[^\s]+[ \t]+", True, None),
    (r"curl", r"[ \t](?:-[uU][ \t]*|--(?:proxy-)?user(?:[ \t]+|=))", False, ":"),
    (r"https?(?=[ \t])", r"[ \t](?:-a[ \t]*|--auth(?:[ \t]+|=))", True, ":"),
    (r"(?:smbclient|rpcclient)", r"[ \t](?:-U[ \t]*|--user(?:[ \t]+|=))", True, "%"),
)
# A command word starts a word and is not a file's extension ("x.zip", "archive.7z"). The search
# looks at the first letters of the words above before the lookbehind, which makes it ~4x faster.
_COMMAND_LEAD = r"(?<![\w.-])"
_COMMANDS = re.compile(
    r"(?=[cdhlmoprsuz7])"
    + _COMMAND_LEAD
    + "(?:"
    + "|".join(f"(?P<c{i}>{c})" for i, (c, _, _, _) in enumerate(_COMMAND_RULES))
    + r")\b"
)
_COMMAND_FLAG = [re.compile(f) for _, f, _, _ in _COMMAND_RULES]


def _command_body(word: str) -> re.Pattern:
    """The rest of a command, from after its word: see _COMMAND_RULES. Each alternative starts with
    its own character or escape, and the quoted ones are bounded, so a match is linear."""
    return re.compile(
        r"(?:(?!" + _COMMAND_LEAD + word + r"\b)[^\n|;&'\"\\]"
        r"|\\\r?\n|\\\\\\(?:r\\)?n"  # a line a "\" continues, raw or in a raw JSONL line
        r"|\\\\"  # an escaped backslash
        r"|\\(?![nr\"])"  # any other backslash; a raw JSONL \n or \r ends the line
        r"|'(?:[^'\n\\]|\\(?!n)){0,2000}'"
        r"|\"(?:[^\"\\\n]|\\[^\n]){0,2000}\""
        r"|\\\"(?:[^\"\\\n]|\\\\|\\(?![n\"])){0,2000}\\\""
        r"|['\"]|\\\")*"
    )


_COMMAND_BODY = [_command_body(c) for c, _, _, _ in _COMMAND_RULES]
# htpasswd takes its flags in any order, in one group or several ("-b -c", "-cb", "-bBC 12"); -C
# and -r take a number. With -b the password is its last word: file, user, password, or with -n (no
# file) user, password. Every step is bounded, so each htpasswd costs the same however long the
# text after it.
_HTPASSWD = re.compile(r"(?<![\w.-])htpasswd(?=[ \t]+-)")
_HTPASSWD_FLAGS = re.compile(r"[ \t]+-([A-Za-z0-9]{1,20})(?=[ \t])")
_HTPASSWD_NUMBER = re.compile(r"[ \t]+[0-9]{1,9}(?=[ \t])")
_HTPASSWD_GROUPS = 12
_SHELL_BLANK = re.compile(r"[ \t]+")
_COMMAND_WORDS = (
    ("sshpass", "mysql", "mariadb", "login", "ssh-keygen", "openssl", "redis", "curl", "mongo")
    + ("ldap", "zip", "7z", "rabbitmqctl", "smbclient", "rpcclient", "http")
)  # fmt: skip
_RAW_ESCAPE = re.compile(r"\\[nrt\"]")


def _flag_word(text: str, at: int, limit: int | None = None):
    """(start, end) of the shell word at ``at`` to replace, inside its quotes when quoted, or of the
    default a whole ${…} reference holds; None when there is no word, or it is a flag, an operator,
    a reference, a placeholder, a path or a word of prose. A bare word ends by ``limit``."""
    q = _quoted(text, at)
    if q:
        start, end = q
    elif q is None and (text.startswith(("''", '""'), at) or text.startswith('\\"\\"', at)):
        return None  # an empty word ("-N ''": no passphrase)
    else:
        if q is False:
            at += 2 if text.startswith('\\"', at) else 1  # an unclosed quote: the rest is bare
        if at >= len(text) or text[at] in "-|&;<>()" or _RAW_ESCAPE.match(text, at):
            return None
        limit = len(text) if limit is None else limit
        lead = _LEADING_REFERENCE.match(text, at, limit)
        v = _BARE_TIGHT.match(text, lead.end() if lead else at, limit)
        if v is None and lead is None:
            return None
        start, end = at, (v or lead).end()
        core = start + len(text[start:end].rstrip(_FLAG_PROSE_TRIM + "]}>"))
        if core - start > 1 and text[core - 1] == "`":
            end = core - 1  # the backtick closing inline code ("`--peer URL --token T`,")
        if lead and lead.end() >= end:
            return _reference_default(text, at, lead.end())  # "${API_X:-x}": the default goes
    # A reference escaped for an inner shell ("sh -c \"mysql -p\$MYSQL_PWD\"") is that shell's.
    verdict = _reference_verdict(text, start + text.startswith("\\$", start), end)
    if verdict is not None:
        return verdict or None
    word = text[start:end]
    if not word.strip("`,.:;") or _FLAG_PATH.fullmatch(word):
        return None  # nothing but the punctuation after a flag that prose names ("`zip -P`,")
    if word.rstrip(_FLAG_PROSE_TRIM).lower() in _FLAG_PROSE:
        return None
    return start, end


def _metavar(name: str, word: str) -> bool:
    """Whether ``word`` is the flag's name in capitals, as usage text writes its value
    ("--api-key API_KEY", "[--password PASSWORD]"), or a single capital ("--token T")."""
    word = word.rstrip(".,:;!?)]}>")
    return (
        word.isupper()
        and not any(c.isdigit() for c in word)
        and (len(word) == 1 or name.lower().endswith(word.lower().replace("_", "-")))
    )


def _pair_password(text: str, at: int, sep: str):
    """The password of the user<sep>password word after a flag ("curl -u admin:X", "smbclient -U
    me%X"), judged as _flag_word judges a word; None when the word has none (the command prompts)."""
    span = _flag_word(text, at)
    if span is None:
        return None
    cut = text.find(sep, span[0], span[1])
    if cut == -1:
        return None
    start, end = cut + 1, span[1]
    q = _quoted(text, start)  # admin:"X", or admin:\"X\" in a raw JSONL line
    if q:
        start, end = q
    elif start == end or text.startswith(('""', "''", '\\"\\"'), start):
        return None
    judged = start + text.startswith("\\$", start)
    lead = _LEADING_REFERENCE.match(text, judged)
    if lead and lead.end() >= end:
        return _reference_default(text, judged, lead.end())  # "admin:${PASS:-x}"
    if lead:
        return start, end  # "admin:${PREFIX}Sup3rS3cret9": the reference goes too
    verdict = _reference_verdict(text, judged, end)
    if verdict is not None:
        return verdict or None
    return start, end


def _shell_word_end(text: str, at: int):
    """The end of the shell word at ``at``, past its closing quote when quoted; None if none."""
    q = _quoted(text, at)
    if q:
        return q[1] + (2 if text.startswith('\\"', at) else 1)
    v = _BARE_TIGHT.match(text, at)
    return v.end() if v else None


def _htpasswd_password(text: str, at: int):
    """For htpasswd ending at ``at``: the span of the password its flags put on the command line."""
    letters = ""
    for _ in range(_HTPASSWD_GROUPS):
        f = _HTPASSWD_FLAGS.match(text, at)
        if f is None:
            break
        letters, at = letters + f.group(1), f.end()
        if f.group(1)[-1] in "Cr":
            n = _HTPASSWD_NUMBER.match(text, at)
            at = n.end() if n else at
    if "b" not in letters:
        return None
    for _ in range(1 if "n" in letters else 2):  # the file, unless -n; then the user
        blank = _SHELL_BLANK.match(text, at)
        at = _shell_word_end(text, blank.end()) if blank else None
        if at is None:
            return None
    blank = _SHELL_BLANK.match(text, at)
    return _flag_word(text, blank.end()) if blank else None


def _redact_flag_values(text: str) -> str:
    spans = []
    if "--" in text:
        for m in itertools.chain(_FLAG.finditer(text), _ARGV_FLAG.finditer(text)):
            name = m.group("name")
            if name.startswith(("no-", "no_")) or not _SECRET_NAME.search(name):
                continue  # a negated flag ("--no-token") takes no value
            limit = None
            if m.re is _ARGV_FLAG:
                # The next item is the value when it is a string that is not a flag, or a bare item
                # that is not code: add_argument("--token", "-t", default=None), ["--token",
                # args.token] and ["--password", get_password()] name no value.
                q = _quoted(text, m.end())
                if q and text.startswith("-", q[0]):
                    continue
                if not q:
                    item = _ARGV_ITEM.match(text, m.end())
                    if (
                        item is None
                        or _ARGV_KEYWORD.match(text, m.end())
                        or text.startswith(("(", "["), item.end())  # a call or a subscript
                        or _is_code(item.group(), name.replace("-", "_"), True)
                    ):
                        continue
                    limit = item.end()
            span = _flag_word(text, m.end(), limit)
            if span and not _metavar(name, text[span[0] : span[1]]):
                spans.append(span)
    if any(w in text for w in _COMMAND_WORDS):
        for c in _COMMANDS.finditer(text):
            i = int(c.lastgroup[1:])
            _, _, first_only, sep = _COMMAND_RULES[i]
            reach = _COMMAND_BODY[i].match(text, c.end(), c.end() + _COMMAND_REACH).end()
            for f in _COMMAND_FLAG[i].finditer(text, c.end(), reach):
                if sep is None:
                    span = _flag_word(text, f.end())
                else:
                    span = _pair_password(text, f.end(), sep)
                if span:
                    spans.append(span)
                if first_only:
                    break
    if "htpasswd" in text:
        for m in _HTPASSWD.finditer(text):
            span = _htpasswd_password(text, m.end())
            if span:
                spans.append(span)
    # Two rules may take the same word; _replace_spans keeps the first of overlapping spans.
    return _replace_spans(text, spans, ASSIGNMENT_PLACEHOLDER)


# A PIN is short and all digits, which the prose rule above would leave ("PIN: 4821", 2026-11-08: a
# registrar's support PIN was mined). So a PIN name takes a value of 4-12 digits, in any form, and
# nothing else: "pin: true" and "pin=numpy" are left.
_PIN_NAME = re.compile(
    r"(?:^|(?<=[_.\-])|(?<=[a-z0-9])(?=[A-Z]))(?i:pin(?:[_\-]?(?:code|number))?|passcode)$"
)
# 4 or more digits, each optionally after one space or "-" ("4821", "1234 5678", "4 8 2 1"),
# taken whole: a longer run after a PIN name (a card number?) is replaced too, never cut short.
_PIN_DIGITS = re.compile(r"[0-9](?:[ \-]?[0-9]){3,}(?![0-9A-Za-z])")

# A Bitwarden custom field, {"name": "…", "value": "…", "type": N}: the value's own key says
# nothing, its sibling "name" does ("API Key", "Recovery PIN"), and type 1 is a hidden field, a
# secret by the vault's own account. The siblings are looked for in the object around each "value",
# in any order, compact or pretty-printed (`bw get item --pretty`, jq), and inside a raw JSONL line,
# where every quote is \". Whitespace runs are two disjoint forms, so they cannot backtrack.
_WS = r"(?:[ \t\r\n]|\\[nrt])*"
_VALUE_KEY = re.compile(r'(?P<q>\\?)"value(?P=q)"' + _WS + ":" + _WS)
_FIELD_NAME = re.compile(
    r'(?P<q>\\?)"name(?P=q)"'
    + _WS
    + ":"
    + _WS
    + r'(?P=q)"(?P<fname>(?:[^"\\\n]|\\[^\n]){1,200}?)(?P=q)"'
)
_FIELD_HIDDEN = re.compile(r'\\?"type\\?"' + _WS + ":" + _WS + r"1(?![0-9])")
# How far from a "value" its object's braces are looked for: a field object is small.
_FIELD_REACH = 1000
_FIELD_FALLBACK = 300
_FIELD_NAME_SEP = re.compile(r"[\W_]+")
# A vault item's free-text notes often hold what its other fields do not (recovery codes, a PIN,
# a second password). "notes" is redacted only near "object": "item", before it as `bw get item`
# prints it or after it as `jq -S` sorts it. Proximity, not containment: a "notes" just after a
# closed item is redacted too, which over-redacts and never leaks.
_BW_ITEM = re.compile(r'\\?"object\\?"' + _WS + ":" + _WS + r'\\?"item\\?"')
_BW_ITEM_WINDOW = 4000


def _pin_span(text: str, key: re.Match):
    at = key.end()
    q = _quoted(text, at)
    if q:
        return q if _PIN_DIGITS.fullmatch(text, q[0], q[1]) else None
    v = _PIN_DIGITS.match(text, at)
    return v.span() if v else None


def _secret_field(name: str) -> bool:
    words = _FIELD_NAME_SEP.sub("_", name).strip("_")
    return bool(_SECRET_NAME.search(words) or _PIN_NAME.search(words))


def _structural_quote(text: str, i: int, escaped: bool) -> bool:
    """Whether the quote at ``i`` opens or closes a string. In JSON a quote after an even run of
    backslashes does. In a raw JSONL line the object is itself inside a string, so its quotes are
    written \" and its escaped backslashes \\\\: one there sits after a run of 1, 5, 9 … backslashes
    (an escaped quote inside it after 3, 7 …, the outer string's own quotes after none)."""
    j = i
    while j > 0 and text[j - 1] == "\\":
        j -= 1
    run = i - j
    return run % 4 == 1 if escaped else run % 2 == 0


_STRUCTURE = re.compile(r'["{}]')


def _plain_quotes(text: str, lo: int, hi: int, escaped: bool):
    """The structural quotes in text[lo:hi] counted in C, or None when a backslash run there could
    hide one. Without a doubled backslash every run is 0 or 1 long, so in plain JSON a structural
    quote is one with no backslash before it, and in a raw JSONL line one with exactly one."""
    if escaped:
        if "\\\\" in text[lo:hi]:
            return None
        return text.count('\\"', lo, hi)
    if "\\" in text[lo:hi]:
        return None
    return text.count('"', lo, hi)


def _brace_left(text: str, at: int, floor: int, escaped: bool) -> int:
    """The nearest "{" before ``at`` that is outside every string; -1 if none within ``floor``.
    The usual window is counted in C between brace candidates; one with long backslash runs is
    walked quote by quote, each run read once. Either way linear in the reach."""
    # A quote or backslash at the very edge may belong to a run that starts outside the window; it
    # lies before every brace candidate, so it never counts, and stepping past it keeps C counting
    # exact.
    while floor < at and text[floor] in '"\\':
        floor += 1
    if _plain_quotes(text, floor, at, escaped) is not None:
        quotes, end = 0, at
        lo = text.rfind("{", floor, end)
        while lo != -1:
            quotes += _plain_quotes(text, lo, end, escaped)
            if quotes % 2 == 0:
                return lo
            end, lo = lo, text.rfind("{", floor, lo)
        return -1
    quotes = 0
    for i in reversed([m.start() for m in _STRUCTURE.finditer(text, floor, at)]):
        c = text[i]
        if c == '"':
            quotes += _structural_quote(text, i, escaped)
        elif c == "{" and quotes % 2 == 0:
            return i
    return -1


def _brace_right(text: str, at: int, ceiling: int, escaped: bool) -> int:
    if _plain_quotes(text, at, ceiling, escaped) is not None:
        quotes, start = 0, at
        hi = text.find("}", start, ceiling)
        while hi != -1:
            quotes += _plain_quotes(text, start, hi, escaped)
            if quotes % 2 == 0:
                return hi
            start, hi = hi, text.find("}", hi + 1, ceiling)
        return -1
    quotes = 0
    for m in _STRUCTURE.finditer(text, at, ceiling):
        i, c = m.start(), m.group()
        if c == '"':
            quotes += _structural_quote(text, i, escaped)
        elif c == "}" and quotes % 2 == 0:
            return i
    return -1


def _field_siblings(text: str, key_start: int, value_end: int, escaped: bool):
    """The text of the object around a "value", less the value itself. A brace inside a string is
    skipped. When no brace closes it within reach, the text within reach on each side stands in:
    a neighbour's name may then count, which over-redacts and never leaks."""
    lo = _brace_left(text, key_start, max(0, key_start - _FIELD_REACH), escaped)
    hi = _brace_right(text, value_end, value_end + _FIELD_REACH, escaped)
    if lo == -1:
        lo = max(0, key_start - _FIELD_FALLBACK)
    if hi == -1:
        hi = value_end + _FIELD_FALLBACK
    return text[lo:key_start] + text[value_end:hi]


def _secret_names(siblings: str):
    """None when no "name" sits among the siblings (not a field), else whether any is secret-ish."""
    names = [m.group("fname") for m in _FIELD_NAME.finditer(siblings)]
    if not names:
        return None
    return any(_secret_field(n) for n in names)


def _redact_fields(text: str, wide: bool = False) -> str:
    if '"value' not in text and 'value\\"' not in text:
        return text
    if wide:
        # Distance aside: any secret-ish name or hidden field anywhere makes every field secret.
        anywhere = _secret_names(text) or bool(_FIELD_HIDDEN.search(text))
        if not anywhere:
            return text
    # Where a secret-ish name or a hidden type sits, found once: a value with neither within reach
    # is skipped before any brace walk, so text full of ordinary {"value": …} stays cheap.
    marks = sorted(
        [m.start() for m in _FIELD_NAME.finditer(text) if _secret_field(m.group("fname"))]
        + [m.start() for m in _FIELD_HIDDEN.finditer(text)]
    )
    if not marks:
        return text
    out, pos = [], 0
    for m in _VALUE_KEY.finditer(text):
        if m.start() < pos:
            continue
        span = _quoted(text, m.end())
        if not span:
            continue  # null, a number, or an unclosed string
        if not wide:
            near = bisect.bisect_left(marks, m.start() - _FIELD_REACH)
            if near == len(marks) or marks[near] > span[1] + _FIELD_REACH:
                continue
            close = span[1] + (2 if m.group("q") else 1)
            siblings = _field_siblings(text, m.start(), close, bool(m.group("q")))
            secret = _secret_names(siblings)
            if secret is None:
                continue  # not a field: {"value": …} alone says nothing
            if not (secret or _FIELD_HIDDEN.search(siblings)):
                continue
        if _placeholder_value(text[span[0] : span[1]]):
            continue
        out.append(text[pos : span[0]])
        out.append(ASSIGNMENT_PLACEHOLDER)
        pos = span[1]
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _bw_notes(text: str, key: re.Match, items: List[int], wide: bool) -> bool:
    """Whether a quoted "notes" key sits in a vault item: an "object": "item" marker (``items``,
    their offsets, found once per pass) near it, or, in the wide pass, anywhere."""
    after = key.end("name")
    quoted = text.startswith('"', after) or text.startswith('\\"', after)
    if key.group("name") != "notes" or not quoted or not items:
        return False
    if wide:
        return True
    near = bisect.bisect_left(items, key.start() - _BW_ITEM_WINDOW)
    return near < len(items) and items[near] <= key.end() + _BW_ITEM_WINDOW


# A label with markup around it (2026-12-22 review, F4). Assistant text writes a label in bold, in
# code marks or in HTML, often of two words ("**Admin password:** x", "`password`: x",
# "<b>Password:</b> x"). The closing marks sit between the name, the ":" and the value, where _KEY
# and the bare rules read none, so only a bold label of one word at the start of its line was read
# (_CONFIG_LEAD). This pass runs after those rules and only adds to what they hide:
# - the marks close before the ":" or "=", or right after the ":". Three stars are a mask
#   ("password:*** x"), and "_" before the separator counts only when the label opens with it too,
#   since code writes names that end with one ("token_ = x");
# - the label's last words are read as one name ("API key", "Password (prod)", "κωδικός πρόσβασης"),
#   but "pass" after another word is a verb or a round ("**All tests pass:** 120/120");
# - the value is judged as a bare one after ": " is: mixed, and neither prose nor code. Its own
#   quotes and marks stay. A path, a place in a file ("auth.ts:45-60"), a link and, in code marks, a
#   constant ("`MY_APP_NAME_2`") stay too.
# On the local transcripts (650 files) it hides 4 more values, 3 of them shaped like a weak password;
# on 14,000 Markdown and text files of public packages, none.
_TAG_END = r"</(?:b|strong|em|i|code)>"
_CLOSING_MARKS = rf"(?!\*{{3}})(?:[*_`]{{1,3}}|{_TAG_END}){{1,3}}"
_AFTER_COLON = rf"{_CLOSING_MARKS}(?={_SEP_BLANK}|[`\"'])"
_LABEL_END = re.compile(
    rf"(?P<marks>{_CLOSING_MARKS}){_SEP_BLANK}*[=:＝：](?:{_AFTER_COLON})?"
    rf"|[:：]{_AFTER_COLON}"
)
_LABEL_REACH = 60
_LABEL_WORDS = re.compile(r"(?<![\w.\-])[\w.\-]+(?:[ \t]\(?[\w.\-]+){0,3}\)?\Z")
_LABEL_BLANKS = re.compile(r"[ \t(]+")
_VERB_PASS = re.compile(r"(?i)[ \t(]pass(?:[ \t(]|\)?\Z)")
_OPENING_MARKS = re.compile(r"[*_]{0,3}")
_CODE_SPAN = re.compile(r"`(?P<v>[^`\s\\]{1,200})`")
_CONSTANT_SPAN = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_LINK = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,30}://")
_FILE_LINES = re.compile(r":[0-9]+(?:-[0-9]+)?\Z")
_FILE_NAME = re.compile(r"[\w\-]+(?:\.[\w\-]+)*\.[a-z]{1,5}")


def _label_name(text: str, m: re.Match) -> Optional[str]:
    """The secret's name that the label ending at ``m`` (_LABEL_END) says, or None."""
    words = _LABEL_WORDS.search(text, max(0, m.start() - _LABEL_REACH), m.start())
    if words is None or _VERB_PASS.search(words.group(0)):
        return None
    marks = m.group("marks") or ""
    if marks and not marks.strip("_") and not words.group(0).startswith(marks):
        return None
    name = _LABEL_BLANKS.sub("_", words.group(0).rstrip(")")).strip("_")
    return name if _SECRET_NAME.search(name) else None


def _reads_as_place(value: str) -> bool:
    """Whether a value is a path of names or a place in a file ("~/.config/app", "auth.ts:45-60")."""
    lines = _FILE_LINES.search(value)
    head = value[: lines.start()] if lines else value
    if "/" not in head:
        return lines is not None and _FILE_NAME.fullmatch(head) is not None
    parts = [part.strip(".~@") for part in head.split("/")]
    return all(not part or _is_name(part) for part in parts)


def _inside_marks(text: str, opening: re.Match, end: int) -> Tuple[int, int]:
    """The span of a run that ends at ``end``, without the marks that close ``opening`` and what
    follows them ("**x**."); the whole run when they do not close."""
    start, marks = opening.end(), opening.group(0)[::-1]
    close = text.rfind(marks, start, end) if marks else -1
    if close <= start or text[close + len(marks) : end].strip(".:!?"):
        return start, end
    return start, close


def _closes_string(text: str, label: int, at: int, start: int) -> bool:
    """Whether the quote at ``at`` closes the string that the label ending at ``label`` stands in
    (``"**Token:** " + token``), not opens a value: the same quote comes before the label, on its
    line, and what follows (at ``start``) goes on as code does."""
    if text[start] not in " \t,;:)]}+.%&|":
        return False
    before = text[max(0, label - _LABEL_REACH) : label]
    return text[at:start] in before[before.rfind("\n") + 1 :]


def _marked_value(text: str, m: re.Match, name: str, runs: "_LooseRuns"):
    """The span of the secret after the label with markup that ends at ``m``, or None."""
    at = _BOLD_GAP.match(text, m.end()).end()
    q = _quoted(text, at)
    if q is not None:
        if not q or "\n" in text[slice(*q)] or _reads_as_prose(text[slice(*q)]):
            return None
        if _closes_string(text, m.start(), at, q[0]):
            return None
        verdict = _reference_verdict(text, *q)
        return q if verdict is None else verdict or None
    opening = _OPENING_MARKS.match(text, at)
    at = opening.end()
    span = _CODE_SPAN.match(text, at)
    if span:
        start, end = inner = span.span("v")
        if _CONSTANT_SPAN.fullmatch(text, start, end):
            return None
    else:
        run = runs.at(at)
        if run is None or run[1] or text[at] == "`":
            return None  # code, or a span of several words ("`curl -H x`")
        if _LEADING_REFERENCE.match(text, at):
            return None
        if _reads_as_prose(text[at : at + _LABEL_REACH]) and not _random_letters(text[at : run[0]]):
            return None
        start, end = inner = _inside_marks(text, opening, run[0])
        if start == at and end == run[0]:
            start = opening.start()  # the marks do not close: they may be the value's own
    value = text[slice(*inner)]
    if (
        not _no_word(value)
        or _placeholder_value(value)
        or _DOTTED_IDENTIFIER.match(value)
        or _is_code(value, name, True)
        or _LINK.match(value)
        or _reads_as_place(value)
    ):
        return None
    return start, end


def _redact_marked_labels(text: str) -> str:
    out, pos, runs = [], 0, _LooseRuns(text)
    for m in _LABEL_END.finditer(text):
        if m.start() < pos:
            continue
        name = _label_name(text, m)
        span = _marked_value(text, m, name, runs) if name else None
        if span:
            out += [text[pos : span[0]], ASSIGNMENT_PLACEHOLDER]
            pos = span[1]
    return "".join([*out, text[pos:]]) if out else text


def _redact_assignments(text: str, wide: bool = False) -> str:
    text = _redact_flag_values(text)  # a flag names its value with a blank, not "=" or ":"
    if "=" not in text and ":" not in text and "＝" not in text and "：" not in text:
        return text
    text = _redact_url_passwords(text)
    text = _redact_fields(text, wide)
    items = (
        [m.start() for m in _BW_ITEM.finditer(text)]
        if '"notes' in text or 'notes\\"' in text
        else []
    )
    out, pos = [], 0
    memo: Dict[int, Tuple[Optional[List[Tuple[int, int]]], int]] = {}
    anchors, runs = _Anchors(text), _LooseRuns(text)
    for k in _KEY.finditer(text):
        if k.start() < pos:
            continue
        name = k.group("name")
        secret = _SECRET_NAME.search(name) is not None
        if secret or _bw_notes(text, k, items, wide):
            spans = _list_spans(text, k, memo) if secret else None
            if spans is None:
                span = _value_span(text, k, anchors, runs)
                if span and name == "credentials" and text[slice(*span)] in _FETCH_CREDENTIALS:
                    continue
                spans = [span] if span else []
        elif _PIN_NAME.search(name):
            span = _pin_span(text, k)
            spans = [span] if span else []
        else:
            continue
        for start, end in spans:
            out.append(text[pos:start])
            out.append(ASSIGNMENT_PLACEHOLDER)
            pos = end
    if out:
        text = "".join([*out, text[pos:]])
    return _redact_marked_labels(text)


def redact_documents(documents):
    """Documents as a write passes them (a list, a single string, or None), redacted."""
    patterns()  # a write with nothing to scan still fails on a broken config
    if documents is None:
        return None
    if isinstance(documents, str):
        return redact(documents)
    return [redact(d) if isinstance(d, str) else d for d in documents]


# A metadata field named for a digest or an id holds one by design (a content hash for dedup): the
# prefix-free hex shape would replace it and break lookups (test_convo_miner dedup). Only that: a direct value
# that is ENTIRELY hex, under a key whose whole "_"-suffix names a digest or an id, skips the hex shape.
# A token-shaped value there (mixed case: no digest is) is still redacted, and so is anything nested.
_WHOLE_HEX = re.compile(
    r"[0-9a-fA-F]+(?:[,;][0-9a-fA-F]+)*"
)  # one digest, or a "," / ";" list of them
# (a bundle's content_hash joins its conversations' digests with ",": convo_miner)
_ID_FIELD = re.compile(
    r"(?i)(?:^|_)(?:hash|sha\d*|digest|ids?|ino|checksum|etag|fingerprint|recipe)\Z"
)  # \Z, not $: "$" also matches before a final newline ("content_hash\n" is not this key)


def _redact_value(value, skip_hex: bool = False):
    """``value`` with its strings redacted, at any depth; the same object when nothing changed."""
    if isinstance(value, str):
        clean = redact(value, skip_hex=skip_hex)
        return value if clean == value else clean
    if isinstance(value, dict):
        out = {
            k: _redact_value(
                v,
                isinstance(k, str)
                and bool(_ID_FIELD.search(k))
                and isinstance(v, str)
                and bool(_WHOLE_HEX.fullmatch(v)),
            )
            for k, v in value.items()
        }
        return value if all(out[k] is value[k] for k in value) else out
    if isinstance(value, (list, tuple)):
        out = [_redact_value(v) for v in value]
        if all(a is b for a, b in zip(out, value)):
            return value
        # A changed tuple comes back as a plain one: a subclass (a namedtuple) may not rebuild
        # from a single iterable.
        return tuple(out) if isinstance(value, tuple) else out
    return value


# Identity fields (2026-11-17): a drawer is found again by its source file and its ids. The broad
# token shape rewrote a project directory segment ("-home-<user>-Projects-<name>") inside source_file,
# so a re-mine looked for the real path, saw none of the file's stored drawers, and its failed write
# deleted them. A top-level identity field holding one identifier (no whitespace) skips only the
# broad shapes: provider keys, configured patterns, codes and named assignments are
# still replaced (a real secret there is a leak, and identity loses to it). Free text under an
# id-named key is redacted in full, and so is any other key (an explicit list, never a suffix rule).
# CHECK palace-secrets scans every value.
_IDENTITY_FIELD = re.compile(r"source_file|source_path|drawer_id|ids?")
_ONE_IDENTIFIER = re.compile(r"\S+")


def _redact_metadata(meta):
    if not isinstance(meta, dict):
        return meta
    out = {}
    for k, v in meta.items():
        if (
            isinstance(k, str)
            and _IDENTITY_FIELD.fullmatch(k)
            and isinstance(v, str)
            and _ONE_IDENTIFIER.fullmatch(v)
        ):
            out[k] = redact(v, skip_shapes=True)
        else:
            out[k] = _redact_value({k: v})[k]
    return meta if all(out[k] is meta[k] for k in meta) else out


def redact_metadatas(metadatas):
    """Metadata as a write passes it (a list of dicts, one dict, or None), its string values
    redacted. The caller's dicts are never changed in place."""
    patterns()
    if metadatas is None:
        return None
    if isinstance(metadatas, dict):
        return _redact_metadata(metadatas)
    return [_redact_metadata(m) for m in metadatas]
