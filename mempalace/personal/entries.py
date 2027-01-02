"""``personal.json``: the names, accounts and machines that the user wants hidden.

It is beside ``config.json`` and not in it, since that file is opened for other reasons too. Each
entry is a list of forms under its stand-in::

    {
      "PERSON_1": ["Μαρία Λανάρη", "Μαρία"],
      "USER_1": ["=zoe"],
      "HOST_1": ["85.72.14.9", "harbour-box"],
      "PERSON_2": []
    }

The place of a form is part of its stand-in (``PERSON_1.2``), so a form that leaves keeps its place
as an empty text. The number of an entry is not given again, so one that leaves stays as an empty
list: an old ``[PERSON_2]`` would else be somebody else.

A file that cannot be used raises :class:`PersonalListUnusable` every time. It names the file and
the place in it, and never what stands there.
"""

from __future__ import annotations

import json
import os
import re
import stat
import threading
from pathlib import Path
from typing import (
    Any,
    Container,
    Dict,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from .. import fsio, paths
from . import rules
from .listed import STAND_IN, Listed, spelled
from .reading import WORD

Entries = Dict[str, Tuple[str, ...]]

ENTRY = re.compile(r"([A-Z]{2,16})_([1-9][0-9]{0,3})")
# One of a rule can be its kind alone (:func:`mempalace.personal.rules.is_one`).
_WRITTEN = re.compile(r"\[([A-Z]+(?:_[0-9a-f]+)?)(?:\.[0-9]+)?\]")
FORM_LIMIT = 200


class PersonalListUnusable(RuntimeError):
    """``personal.json`` is there and cannot be used, or cannot be reached."""


class PersonalList(NamedTuple):
    entries: Entries
    listed: Listed


def file() -> Path:
    return paths.config_dir() / paths.PERSONAL_LIST_FILENAME


def stand_ins(text: str, entries: Optional[Container[str]]) -> Iterator["re.Match[str]"]:
    """The stand-ins in ``text`` of these ``entries``, also of one that holds no form any more, and of
    the rules; with ``None`` everything that is written as one."""
    for m in _WRITTEN.finditer(text):
        known = "_" in m[1] if entries is None else m[1] in entries
        if known or rules.is_one(m[1]):
            yield m


# ── What an entry may hold ───────────────────────────────────────────────


def why_not(form: Any, entries: Container[str]) -> str:
    """Why ``form`` cannot stand in a list with these ``entries``; empty when it can."""
    if not isinstance(form, str):
        return "is not a text"
    if len(form) > FORM_LIMIT:
        return f"is longer than {FORM_LIMIT} characters"
    if any(c != " " and not c.isprintable() for c in form):
        return "has a line break or another control character"
    written = spelled(form)
    if sum(map(len, WORD.findall(written))) < 2:
        return "has fewer than two letters or digits"
    if STAND_IN.fullmatch(written) or written in entries:
        return "is a stand-in"
    return ""


def _checked(raw: Any) -> str:
    """Why ``raw`` is no list of entries; empty when it is one."""
    if not isinstance(raw, dict):
        return "is not a JSON object"
    for number, (name, forms) in enumerate(raw.items(), 1):
        if not ENTRY.fullmatch(name):
            # Not the name itself: in a list that was written the other way round it is a person's.
            return f"has no stand-in such as PERSON_1 before the forms of entry {number}"
        if not isinstance(forms, (list, tuple)):
            return f"has no list of forms under {name}"
        for place, form in enumerate(forms, 1):
            why = "" if form == "" else why_not(form, raw)
            if why:
                return f"has something that is no form: form {place} of {name} {why}"
    return ""


# ── Reading ──────────────────────────────────────────────────────────────


def _bytes(path: str) -> Tuple[Optional[bytes], str]:
    """What the file holds, or why not; neither when there is none."""
    linked = os.path.islink(path)
    try:
        fd, st = fsio.open_source_file(os.path.realpath(path) if linked else path)
    except FileNotFoundError:
        lost = paths.is_behind_a_broken_link(path)
        return None, "cannot be reached: a link on the way leads nowhere" if lost else ""
    except OSError as exc:
        if os.path.exists(path) and not os.path.isfile(path):
            return None, "is not a regular file"
        return None, f"cannot be read ({type(exc).__name__})"
    with os.fdopen(fd, "rb") as handle:
        # Who can read the list knows whom the stand-ins stand for. A file behind a link is not
        # this module's to change.
        if os.name != "nt" and not linked and stat.S_IMODE(st.st_mode) & 0o077:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        try:
            return handle.read(), ""
        except OSError as exc:
            return None, f"cannot be read ({type(exc).__name__})"


class _Twice(ValueError):
    pass


def _once(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """JSON takes the last of two equal names, and what the first one held would be shown."""
    found: Dict[str, Any] = {}
    for name, value in pairs:
        if name in found:
            raise _Twice(name if ENTRY.fullmatch(name) else "a name")
        found[name] = value
    return found


def _parsed(raw: bytes) -> Tuple[Any, str]:
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_once), ""
    except UnicodeDecodeError:
        return None, "is not UTF-8"
    except json.JSONDecodeError as exc:
        return None, f"is not JSON (line {exc.lineno})"
    except _Twice as exc:
        return None, f"holds {exc} twice"
    except (RecursionError, ValueError):
        return None, "is not JSON"


def read(path: str) -> Entries:
    """The entries of the file at ``path``, none when there is no file."""
    raw, why = _bytes(path)
    if raw is None and not why:
        return {}
    found: Any = None
    if raw is not None:
        found, why = _parsed(raw)
    why = why or _checked(found)
    # Raised out here, so that no error that holds the text comes with it.
    if why:
        raise PersonalListUnusable(f"personal list {path} {why}")
    return {name: tuple(forms) for name, forms in found.items()}


_lock = threading.Lock()
_cached: Tuple[Any, Optional[PersonalList]] = (None, None)


def current() -> PersonalList:
    """The list of this installation, read again when the file changes."""
    global _cached
    path = str(file())
    signature = (path, paths.file_signature(path))
    with _lock:
        known, personal = _cached
        if personal is None or known != signature or signature[1] is None:
            entries = read(path)
            personal = PersonalList(entries, Listed(entries))
            _cached = (signature, personal)
        return personal


# ── Writing ──────────────────────────────────────────────────────────────


def save(entries: Mapping[str, Sequence[str]]) -> Path:
    """Write the list for its owner alone. Raises ``OSError``."""
    path = file()
    why = _checked(dict(entries))
    if why:
        raise PersonalListUnusable(f"personal list {path} would not be usable: it {why}")
    if not path.parent.is_dir():
        fsio.make_private_dir(path.parent)
    fsio.atomic_write_json(path, {name: list(forms) for name, forms in entries.items()})
    return path
