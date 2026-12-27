"""
exclusion.py — The projects nothing is stored of: ``exclude_projects`` in config.json.

The setting is a list of folders. A file is left out whole when any folder it has to do
with is one of them or lies in one:

- where the file is;
- every folder its session worked in. A session that went on in another folder writes to
  the same file, so all of its records are read, not the first;
- the folders of the session a subagent belongs to, and of the subagents of a session;
- what the session touched: a tool that was given a path in the folder, a command that
  writes that path or goes up to it from a folder of the session (``../infra``), also one the
  user typed with "!". A command like ``cd ~/work/infra && cat .env`` leaves the working
  directory of the session as it was;
- for a file that names no folder, the project that the name of its folder under
  ``~/.claude/projects/``, or in a copy of it, stands for. A transcript of Cursor never says
  where it was written, so the name of its folder under ``~/.cursor/projects/`` always counts.

Folders are compared by their parts, both as written, since one may be gone, and with
their links followed. A linked worktree counts as its project. In doubt the file stays out.

What the user or the assistant only says about a project does not count, nor what a tool
answered, nor a record that a page of text quotes.

Public:
    ExcludedProjects(folders)
        .holds(path) -> bool         a folder or file is in one
        .covers(path) -> bool        or is what Claude Code or Cursor keeps for one
        .prune(root, folders)        the same for the folders of a walk
        .leaves_out(path) -> bool    a session or another file that would be stored
        .leaves_out_records(records) -> bool    the same for one that is in no file
        .touched_by(records, folders) -> bool
        .refuse(folder)
        .folders                     the folders as they were written
    excluded_line(count) -> str
    files_by_folder(folders, files, jobs) -> list[int]
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys
import unicodedata
from io import BytesIO
from pathlib import Path
from typing import BinaryIO, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from .capture import (
    SESSION_ID,
    SESSION_SUBFOLDERS,
    SUBAGENT_TOOLS,
    claude_project_name,
    cursor_project_name,
    is_typed_command,
)
from .fsio import open_source_file
from .git_worktree import in_main_checkout

_SETTING = "exclude_projects"


class ExcludeProjectsInvalid(ValueError):
    """``exclude_projects`` cannot be read or is not a list of folders. Storing without it could
    store a project it was to keep out, so whatever stores stops instead. The message never
    holds a value of the list."""


class ExcludedFolderError(ValueError):
    """The folder to mine is in ``exclude_projects``."""


def excluded_line(count: int) -> str:
    """The line of a summary for the files :meth:`ExcludedProjects.leaves_out` left out."""
    return f"Files of excluded projects, not stored: {count}"


# ── paths ───────────────────────────────────────────────────────────────

_MAX_PATH = 4096
_DRIVE = re.compile(r"[A-Za-z]:(?=[\\/]|$)")
_ABSOLUTE = re.compile(r"[\\/~]|file://|[A-Za-z]:[\\/]", re.IGNORECASE)


def _ignores_case(path: str) -> bool:
    return sys.platform in ("darwin", "win32", "cygwin") or bool(_DRIVE.match(path))


def _local(path: str) -> str:
    """``path`` without ``file://``, the long form of Windows and ``~``."""
    if path[:7].lower() == "file://":
        path = unquote(path[7:])
        path = path[1:] if _DRIVE.match(path[1:]) else path
    if path[:4] in ("\\\\?\\", "//?/"):
        path = path[4:]
    return os.path.expanduser(path)


def _key(path: str) -> str:
    """``path`` in the one form paths are compared in, with ``/`` at the end."""
    path = posixpath.normpath(unicodedata.normalize("NFC", path).replace("\\", "/"))
    return (path.casefold() if _ignores_case(path) else path).rstrip("/") + "/"


def _absolute(path: str) -> str:
    # A path of Windows read on another system: nothing on this disk to compare it with.
    return path if _DRIVE.match(path) and os.name != "nt" else os.path.abspath(path)


def _real(path: str) -> Optional[str]:
    if _DRIVE.match(path) and os.name != "nt":
        return None
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return None


def _project_name(path: str) -> str:
    """The name Claude Code gives the folder of a project's sessions. It works in UTF-16."""
    return "".join(
        c if c.isascii() and c.isalnum() else "-" * (1 + (ord(c) > 0xFFFF)) for c in path
    )


# Claude Code cuts a longer name here and adds a hash.
_NAME_LENGTH = 200
_DASHES = re.compile("-+")
_ODD = re.compile("[^a-zA-Z0-9]+")
# How many folders are looked into for one name of Cursor's.
_MOST_FOLDERS = 5000


def _cursor_names(path: str) -> Set[str]:
    """The names Cursor can have given the folder of a project: a dash for every separator, and
    none at its ends. Version 3.36 makes a dash of any other character than a letter or a number
    too. What others do is written nowhere, so it is also tried as kept and as left out."""
    name = path.replace("\\", "/").replace("/", "-")
    odd = {c for c in name if c != "-" and not (c.isascii() and c.isalnum())}
    ways = ({}, dict.fromkeys(odd, "-"), dict.fromkeys(odd, ""))
    return {_cursor_name(name.translate(str.maketrans(way))) for way in ways}


def _cursor_name(name: str) -> str:
    return _DASHES.sub("-", unicodedata.normalize("NFC", name)).strip("-")


def _after(name: str, folder: str, fold) -> Optional[str]:
    """What follows a folder called ``folder`` in ``name``, or None when another one is there. A
    folder without any character that is kept leaves nothing in the name."""
    own = fold(_ODD.sub("-", folder).strip("-"))
    if not own:
        return name
    return name[len(own) + 1 :] if f"{name}-".startswith(f"{own}-") else None


def _folders_named(name: str, root: str, fold) -> Optional[List[str]]:
    """The folders under ``root`` that Cursor would give ``name``. None when one on the way to
    them cannot be read, or there are too many to look into."""
    found, looked_into = [], 0
    ahead = [(root, _after(name, root, fold))]
    while ahead:
        folder, rest = ahead.pop()
        if not rest:
            found.append(folder)
        looked_into += 1
        if looked_into > _MOST_FOLDERS:
            return None
        try:
            with os.scandir(folder) as inside:
                for entry in inside:
                    after = _after(rest, entry.name, fold)
                    if after is not None and entry.is_dir():
                        ahead.append((entry.path, after))
        except OSError:
            return None
    return found


# ── what a session writes ───────────────────────────────────────────────

# A field that names a folder or a file, wherever it is in a record. In a text that holds JSON the
# quotes are escaped, so a field that is only quoted in a message does not match. The look ahead
# finds the same fields in half the time.
_NAMED = re.compile(
    rb'"(?=\w{3,49}"\s*:\s*")(\w{0,40}(?:cwd|path|dir|directory|file|filename|folder|root))"\s*:\s*'
    rb'"((?:[^"\\]|\\.){0,%d})"' % _MAX_PATH,
    re.IGNORECASE,
)
# Fields whose text is a command, or a pattern to look for files with.
_COMMANDS = frozenset(
    "command cmd cmdline commandline script shell code input arguments args pattern glob".split()
)
# Fields that hold what somebody said, what a tool answered or what was written into a file.
_PROSE = frozenset(
    "text thinking content output stdout stderr result message summary prompt lastprompt "
    "last_agent_message aggregated_output formatted_output tooluseresult old_string new_string "
    "oldstring newstring originalfile new_source description title question".split()
)
# Fields that hold what a tool was called with, and those of them that are prose there: a tool can
# take a path under any other name (``output``).
_INPUTS = frozenset("input arguments args".split())
_WRITTEN = frozenset("content old_string new_string oldstring newstring new_source prompt".split())

# A path starts here: it is not the rest of a longer one (``src/app`` for ``/app``). It can follow
# an option of one letter (``-I/w/app``), or a line that ends with an escaped one.
_START = r"(?:(?<![\w.~}*\-])|(?<=(?<![\w-])-\w)|(?<=\\[nt]))"
_HOME = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|\$\{env:USERPROFILE\})"
_SEPARATOR = r"[\"']*[\\/]+(?:\.[\\/]+)*[\"']*"
# The name ends here: it does not go on, not even with an ending (``infra.bak``) or an escaped blank
# (``infra\ old``).
_END = r"(?![\w@%+~-]|\.\w|\\ )"


def _as_typed(name: str) -> str:
    """A pattern for ``name`` as a shell takes it, with a backslash before any odd character."""
    return "".join(c if c.isalnum() or c == "_" else r"\\*" + re.escape(c) for c in name)


def _command_pattern(folder: str) -> Optional[re.Pattern]:
    """Finds ``folder`` in a command, also as ``~/…`` and ``$HOME/…``."""
    folder = unicodedata.normalize("NFC", folder).replace("\\", "/").rstrip("/")
    flags = re.IGNORECASE if _ignores_case(folder) else 0
    parts = [_as_typed(part) for part in folder.split("/") if part]
    if not parts:
        return None
    first = r"(?<![\\/])[\\/]+"
    if _DRIVE.match(folder):
        drive = parts.pop(0)[0]
        # As Git Bash and WSL write it too.
        first = rf"(?:{drive}:|[\\/]{drive}|[\\/]mnt[\\/]{drive})" + (_SEPARATOR if parts else "")
    ways = [first + _SEPARATOR.join(parts)]
    home, key = _key(os.path.expanduser("~")), _key(folder)
    if key.startswith(home):
        inside = [_as_typed(part) for part in key[len(home) :].split("/") if part]
        ways.append(_SEPARATOR.join([_HOME, *inside]))
    elif home.startswith(key):
        ways.append(_HOME)
    return re.compile(rf"{_START}(?:{'|'.join(ways)}){_END}", flags)


# A word of a command: quoted parts, escaped characters and plain ones. What is not here ends it.
_WORD = re.compile(
    r"""(?:(?<!\w)[A-Za-z]:(?=[\\/])|"[^"]*"|'[^']*'|\\.|[^\s"'`;|&<>(){}\[\],=:\\]+)+"""
)
_QUOTED = re.compile(r""""([^"]*)"|'([^']*)'""")


def _ways_up(command: str) -> Iterator[str]:
    """The paths with ``..`` in a command, each as it is written and from where a ``cd`` before it
    went: nobody can tell whether that ``cd`` still holds. A text in quotes can be a command too."""
    base = before = ""
    for typed in _WORD.findall(command):
        goes, before = before in ("cd", "pushd"), typed
        if not goes and ".." not in typed:
            continue
        word = re.sub(r"\\(?=[\w.])", "/", re.sub(r"[\"']", "", typed))
        word = word.replace("\\", "").lstrip("@")
        if ".." in word:
            yield word
            yield posixpath.join(base, word)
        if goes:
            base = word if _ABSOLUTE.match(word) else posixpath.join(base, word)
        for quoted in _QUOTED.finditer(typed):
            yield from _ways_up(quoted[1] or quoted[2] or "")


def _marks(folder: str) -> Optional[List[bytes]]:
    """Bytes, some of which a line of JSON has to hold for a command in it to name ``folder``, or
    None when there are none to go by."""
    folder = unicodedata.normalize("NFC", folder).replace("\\", "/").rstrip("/")
    if _key(os.path.expanduser("~")).startswith(_key(folder)):
        return None
    name = folder.rsplit("/", 1)[-1]
    run = max(re.findall(r"[A-Za-z0-9_]+", name), key=len, default="")
    if len(run) >= 3 or (run and name.isascii()):
        return [run.encode()]
    run = max(re.findall(r"\w+", name), key=len, default="")
    if not run or _ignores_case(folder):
        return None
    if run.isascii():
        return [run.encode()]
    forms = {unicodedata.normalize(form, run) for form in ("NFC", "NFD")}
    # Or its first letter that JSON may write as a number, with any backslashes before.
    letters = {json.dumps(next(c for c in form if not c.isascii()))[2:7] for form in forms}
    return [m.encode() for m in (*forms, *letters, *(f"u{c[1:].upper()}" for c in letters))]


def _unescaped(raw: bytes) -> str:
    """The text of a JSON string that may be cut."""
    text = re.sub(
        r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), raw.decode("utf-8", "replace")
    )
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), text)


def _json_text(raw: bytes) -> str:
    try:
        return json.loads(b'"' + raw + b'"')
    except ValueError:
        return _unescaped(raw)


def _session_files(path: Path) -> Tuple[Optional[Path], List[Path]]:
    """The transcript of the session ``path`` belongs to, and every file that tells its folders.

    ``<id>/subagents/`` and the other folders beside ``<id>.jsonl`` belong to that session. Cursor
    has the transcript in the folder too. It is None when it is not there any more."""
    main: Optional[Path] = path
    child = path.name
    for parent in path.parents:
        if child.lower() in SESSION_SUBFOLDERS or SESSION_ID.fullmatch(parent.name):
            name = f"{parent.name}.jsonl"
            main = next(filter(Path.is_file, (parent.with_name(name), parent / name)), None)
            break
        child = parent.name
    files = [path] if main in (None, path) else [main, path]
    if main is not None:
        folder = main.parent if main.parent.name == main.stem else main.with_suffix("")
        files += sorted((folder / "subagents").rglob("*.jsonl"))
    return main, list(dict.fromkeys(files))


# ── the setting ─────────────────────────────────────────────────────────


class ExcludedProjects:
    """The folders of ``exclude_projects``. False when there are none, and then nothing is read.

    It remembers what it answered, so one is made for each run and not kept for longer."""

    def __init__(self, folders: Iterable[str] = ()):
        self.folders = tuple(folders)
        written = [_absolute(_local(folder)) for folder in self.folders]
        forms = list(dict.fromkeys(f for w in written for f in (w, _real(w)) if f))
        self._keys = {_key(form) for form in forms}
        self._names = {
            _project_name(unicodedata.normalize(form, folder.rstrip("\\/")))
            for folder in forms
            for form in ("NFC", "NFD")
        }
        self._cursor_names: Set[str] = set()
        # Names in which nothing is left of the last folder, as of /w/Έργα, and where to look.
        self._cut_names: Dict[str, str] = {}
        for folder in forms:
            above = os.path.dirname(folder)
            for form in ("NFC", "NFD"):
                names = _cursor_names(unicodedata.normalize(form, folder)) - {""}
                cut = names & _cursor_names(unicodedata.normalize(form, above))
                self._cursor_names |= names - cut
                self._cut_names.update(dict.fromkeys(cut, Path(folder).anchor))
        self._commands = [p for p in map(_command_pattern, forms) if p]
        marks = [_marks(form) for form in forms]
        self._any_case = any(map(_ignores_case, forms))
        self._marks = None if None in marks else {m for ms in marks for m in ms}
        if self._any_case and self._marks:
            self._marks = {m.lower() for m in self._marks}
        self._held: Dict[str, bool] = {}
        self._elsewhere: Dict[str, bool] = {}
        self._projects: Dict[str, Optional[str]] = {}
        self._sessions: Dict[Path, Tuple[bool, bool]] = {}

    @classmethod
    def from_setting(cls, value) -> "ExcludedProjects":
        """Raises :class:`ExcludeProjectsInvalid` for anything but a list of absolute folders."""
        if not isinstance(value, list):
            raise ExcludeProjectsInvalid(f"{_SETTING} in config.json is not a list of folders")
        for n, folder in enumerate(value, 1):
            wrong = _what_is_wrong(folder)
            if wrong:
                raise ExcludeProjectsInvalid(f"entry {n} of {_SETTING} in config.json {wrong}")
        return cls(value)

    def __bool__(self) -> bool:
        return bool(self._keys)

    # A folder.

    def holds(self, path) -> bool:
        """Whether ``path`` is one of the folders or lies in one."""
        if not self._keys or not isinstance(path, (str, os.PathLike)):
            return False
        path = os.fspath(path)
        if not isinstance(path, str) or not path or len(path) > _MAX_PATH:
            return False
        if path not in self._held:
            self._held[path] = self._look_up(_absolute(_local(path)))
        return self._held[path]

    def _look_up(self, path: str) -> bool:
        if self._has(path):
            return True
        real = _real(path)
        if real is None:
            return False
        return self._has(real) or self._has(self._in_project(real))

    def _has(self, path: Optional[str]) -> bool:
        if path is None:
            return False
        key = _key(path)
        return any(key.startswith(folder) for folder in self._keys)

    def _in_project(self, path: str) -> Optional[str]:
        """Where ``path``, in a linked worktree, is in the main checkout."""
        folder = path if os.path.isdir(path) else os.path.dirname(path)
        while not os.path.isdir(folder) and folder != os.path.dirname(folder):
            folder = os.path.dirname(folder)
        if folder not in self._projects:
            self._projects[folder] = in_main_checkout(folder)
        project = self._projects[folder]
        return project and os.path.join(project, os.path.relpath(path, folder))

    def covers(self, path) -> bool:
        """Whether ``path`` is in one of the folders, or in what Claude Code or Cursor keeps for
        one."""
        return self.holds(path) or (
            bool(self) and (self._is_named(path) or self._is_named_by_cursor(path))
        )

    def prune(self, root, folders: List[str], left_out: Optional[list] = None) -> None:
        """Take out of ``folders``, the names ``os.walk`` found in ``root``, those a mine is not
        to go into. ``left_out`` receives their paths."""
        if not self:
            return
        ours = [name for name in folders if self.covers(os.path.join(root, name))]
        if left_out is not None:
            left_out.extend(os.path.join(root, name) for name in ours)
        folders[:] = [name for name in folders if name not in ours]

    def _is_named(self, path) -> bool:
        """Whether the folder of ``path`` under ``~/.claude/projects/`` is named after one of the
        folders. The name does not say where it ends: with ``/w/foo`` it takes ``/w/foo-bar`` too.
        Elsewhere, as in a backup with no transcript left in it, any folder of such a name does."""
        name = claude_project_name(path)
        fold = str.casefold if _ignores_case(str(path)) else str
        names = [fold(n) for n in (Path(path).parts if name is None else (name,))]
        return any(
            name.startswith(ours[:_NAME_LENGTH])
            if len(ours) > _NAME_LENGTH
            else name == ours or name.startswith(f"{ours}-")
            for ours in map(fold, self._names)
            for name in names
        )

    def _is_named_by_cursor(self, path) -> bool:
        """The same for the folder of ``path`` under ``~/.cursor/projects/``, or in a copy of it.

        With ``/w/Έργα`` only ``w`` is left of the name, which every project in ``/w`` begins with.
        There it is not taken when the disk has such a folder elsewhere, and none in ours."""
        name = cursor_project_name(path)
        if name is None:
            return False
        fold = str.casefold if self._any_case else str
        name = fold(_cursor_name(name))

        def goes_on_from(ours: str) -> bool:
            return name == fold(ours) or name.startswith(f"{fold(ours)}-")

        if any(map(goes_on_from, self._cursor_names)):
            return True
        root = next((r for ours, r in self._cut_names.items() if goes_on_from(ours)), None)
        return root is not None and not self._is_elsewhere(name, root, fold)

    def _is_elsewhere(self, name: str, root: str, fold) -> bool:
        """Whether ``name`` is the one of a folder that is there, and of none in the projects."""
        if name not in self._elsewhere:
            folders = _folders_named(name, root, fold)
            self._elsewhere[name] = bool(folders) and not any(map(self.holds, folders))
        return self._elsewhere[name]

    def refuse(self, folder) -> None:
        """Raise :class:`ExcludedFolderError` for a folder nothing is to be stored of."""
        if self.covers(folder):
            raise ExcludedFolderError(
                f"this folder is in {_SETTING} in config.json, so nothing of it is stored"
            )

    # A session.

    def leaves_out(self, path) -> bool:
        """Whether the file at ``path`` is of one of the projects. Raises ``OSError`` for one that
        is there and cannot be read."""
        if not self:
            return False
        path = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
        if self.holds(path) or self._is_named_by_cursor(path):
            return True
        main, files = _session_files(path)
        told = False
        for file in files:
            if file not in self._sessions:
                self._sessions[file] = self._read(file)
            left_out, names_folder = self._sessions[file]
            if left_out:
                return True
            told = told or (names_folder and file == main)
        # A subagent can work in a folder that does not say the project, so without the transcript
        # of its session it goes by the name, like a file with no folder in it.
        return not told and self._is_named(path)

    def leaves_out_records(self, records: Iterable[dict]) -> bool:
        """Whether a session that is not in a file of its own is of one of the projects."""
        if not self:
            return False
        lines = b"\n".join(json.dumps(record).encode() for record in records)
        return self._read_lines(BytesIO(lines), jsonl=True)[0]

    def _read(self, path: Path) -> Tuple[bool, bool]:
        """Whether the records in ``path`` lead to one of the folders, and whether any names the
        folder it was written in."""
        try:
            fd, _st = open_source_file(os.path.realpath(path))
        except (FileNotFoundError, NotADirectoryError):
            return False, False
        with os.fdopen(fd, "rb") as lines:
            return self._read_lines(lines, jsonl=path.suffix.lower() == ".jsonl")

    def _read_lines(self, lines: BinaryIO, *, jsonl: bool) -> Tuple[bool, bool]:
        folders: Set[str] = set()
        relative: Set[str] = set()
        seen: Set[Tuple[bool, bytes]] = set()
        unread: List[bytes] = []
        if not jsonl:
            first = next(filter(None, (line.strip(b"\xef\xbb\xbf \t\r\n") for line in lines)), b"")
            if first[:1] not in (b"{", b"["):
                return False, False
            lines.seek(0)
        for line in lines:
            for field, raw in _NAMED.findall(line):
                # The second is what Cursor names it in a command.
                is_cwd = field[-3:].lower() == b"cwd" or field == b"working_directory"
                if (is_cwd, raw) in seen:
                    continue
                seen.add((is_cwd, raw))
                value = _json_text(raw)
                if not _ABSOLUTE.match(value):
                    relative.add(value)
                elif self.holds(value):
                    return True, True
                elif is_cwd:
                    folders.add(value)
            if self._may_name(line):
                try:
                    record = json.loads(line.decode("utf-8", "replace").lstrip("\ufeff"))
                except (ValueError, RecursionError):
                    unread.append(line)
                    continue
                if self._touched(record, relative):
                    return True, True
        if unread:
            lines.seek(0)
            if self._touched_unread(lines.read(), unread if jsonl else [], relative):
                return True, True
        return self._reached_from(folders, relative), bool(folders)

    def _may_name(self, line: bytes) -> bool:
        """Whether ``line`` is worth parsing. Most are not, and parsing them all takes seconds."""
        if self._marks is None:
            return True
        line = line.lower() if self._any_case else line
        return any(mark in line for mark in self._marks)

    def _touched_unread(self, text: bytes, lines: List[bytes], relative: Set[str]) -> bool:
        """The same for a session kept as one document, and for a line that is cut."""
        try:
            document = json.loads(text.decode("utf-8", "replace").lstrip("\ufeff"))
        except (ValueError, RecursionError):
            cut = [line for line in lines if line.lstrip()[:1] == b"{"]
            return any(self._is_in_command(_unescaped(line), relative) for line in cut)
        return self._touched(document, relative)

    def _reached_from(self, folders: Set[str], relative: Set[str]) -> bool:
        """Whether a path that is not absolute leads there from a folder of the session."""
        above = [
            f for f in folders if any(k.startswith(_key(_absolute(_local(f)))) for k in self._keys)
        ]
        return any(
            self.holds(os.path.join(folder, path))
            for path in relative
            for folder in (folders if ".." in path else above)
        )

    def touched_by(self, records, folders: Iterable[str] = ()) -> bool:
        """Whether a call of a tool in ``records`` leads to one of the folders. ``folders`` are
        those the calls were made in."""
        relative: Set[str] = set()
        return bool(self) and (
            self._touched(records, relative) or self._reached_from(set(folders), relative)
        )

    def _touched(self, record, relative: Set[str]) -> bool:
        """Whether a call in ``record`` leads there. ``relative`` receives the paths of its
        commands that depend on where they ran."""
        rest = [("", record, _PROSE)]
        while rest:
            field, value, prose = rest.pop()
            if isinstance(value, dict):
                name, inputs = value.get("name"), value.get("input")
                if isinstance(name, str) and name in SUBAGENT_TOOLS and isinstance(inputs, dict):
                    # What a subagent is sent to do is where it goes.
                    rest.append(("command", inputs.get("prompt"), prose))
                if field in _INPUTS:
                    prose = _WRITTEN
                rest.extend((str(name).lower(), v, prose) for name, v in value.items())
            elif isinstance(value, (list, tuple)):
                rest.extend((field, v, prose) for v in value)
            elif isinstance(value, str) and field in prose:
                if is_typed_command(value) and self._is_in_command(value, relative):
                    return True
            elif isinstance(value, str):
                if _ABSOLUTE.match(value) and self.holds(value):
                    return True
                if field in _COMMANDS:
                    if self._is_in_command(value, relative):
                        return True
                    if value[:1] in ("{", "["):
                        try:
                            rest.append((field, json.loads(value), prose))
                        except (ValueError, RecursionError):
                            pass
        return False

    def _is_in_command(self, text: str, relative: Set[str]) -> bool:
        text = unicodedata.normalize("NFC", text)
        if any(pattern.search(text) for pattern in self._commands):
            return True
        for path in _ways_up(re.sub(_HOME, "~", text)) if ".." in text else ():
            if not _ABSOLUTE.match(path):
                relative.add(path)
            elif self.holds(path):
                return True
        return False


def _what_is_wrong(folder) -> Optional[str]:
    """Why an entry would not do what it says, or None."""
    if not isinstance(folder, str) or not folder.strip():
        return "is not a folder"
    if folder != folder.strip():
        return "has a blank at one end"
    local = _local(folder)
    if not (os.path.isabs(local) or _DRIVE.match(local)):
        return 'is not an absolute folder ("/…" or "~/…")'
    if re.search(r"[*?]", folder) and not os.path.isdir(local):
        return "has a pattern; it takes folders, and all that is in them goes with them"
    return None


def _count(part: Tuple[Sequence[str], Sequence]) -> List[int]:
    folders, files = part
    every, each = ExcludedProjects(folders), [ExcludedProjects([folder]) for folder in folders]
    counts = [0] * len(each)
    for file in files:
        try:
            # Most files are of none, which one look tells.
            if every.leaves_out(file):
                counts = [n + one.leaves_out(file) for n, one in zip(counts, each)]
        except OSError:
            pass
    return counts


def files_by_folder(folders: Sequence[str], files: Sequence, jobs: int = 1) -> List[int]:
    """How many of ``files`` each of ``folders`` leaves out, were it alone in the list. It reads all
    of them, so it takes ``jobs`` processes. A file that cannot be read counts for none."""
    jobs = max(1, min(jobs, len(files)))
    # Neighbours are of one project and about as slow to read, so each process gets every n-th.
    parts = [(folders, files[n::jobs]) for n in range(jobs)]
    if jobs == 1:
        return _count(parts[0])
    from concurrent.futures import ProcessPoolExecutor

    try:
        with ProcessPoolExecutor(jobs) as pool:
            return [sum(counts) for counts in zip(*pool.map(_count, parts))]
    except (ImportError, OSError, RuntimeError):  # none can be started here, or one was killed
        return _count((folders, files))
