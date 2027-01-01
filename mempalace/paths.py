"""Where MemPalace keeps its own files.

Two roots, kept apart on purpose:

* The **config directory** follows the XDG Base Directory Specification with
  back-compat for existing installs:

    1. ``$MEMPALACE_CONFIG_DIR`` if set (explicit override, used by tests and CI)
    2. ``~/.mempalace`` if it holds settings, or if it holds a palace and the
       XDG directory below holds neither settings nor a redaction key nor a
       personal list
    3. ``$XDG_CONFIG_HOME/mempalace`` if ``XDG_CONFIG_HOME`` is set and absolute
    4. ``~/.config/mempalace``

  Settings behind a symlink that leads nowhere, as to a disk that is not
  connected, count as held: they are there, and cannot be read now.

  ``hooks/antigravity/lib/common.sh``, ``hooks/cursor/lib/common.sh`` and
  ``plugins/mempalace/scripts/hook-common.mjs`` resolve it the same way.

* The **state home** is always ``~/.mempalace``: hook state, locks, hub and
  daemon state, watch cursors, the entity registries and the legacy defaults
  live there whatever the config directory resolves to.

``DIRNAME`` is also the name of the metadata directory MemPalace writes inside
a project or palace (``<palace>/.mempalace/origin.json``).

Keep this module import-light: hooks import it on their startup budget.
"""

import functools
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Optional, Tuple

DIRNAME = ".mempalace"

# Files that mark a directory as the one an install keeps its settings in,
# rather than an empty or leftover directory. Any one is enough.
_SETTINGS_FILES = ("config.json", "people_map.json")

# The key of the placeholder hashes (redact.py), made in the config directory
# by the first text that needs it, which can be before any settings file.
REDACTION_KEY_FILENAME = "redaction.key"

# The user's list of names to hide (personal/entries.py), which can be there
# before any settings file too.
PERSONAL_LIST_FILENAME = "personal.json"

# Files of the XDG directory that no palace elsewhere may take it away from.
_KEPT_FILES = (REDACTION_KEY_FILENAME, PERSONAL_LIST_FILENAME)


def state_home(home: Optional[str] = None) -> Path:
    """``~/.mempalace`` (or ``<home>/.mempalace`` when ``home`` is given)."""
    base = Path(home) if home is not None else Path.home()
    return base / DIRNAME


def state_path(*parts: str, home: Optional[str] = None) -> Path:
    """A path under the state home."""
    return state_home(home).joinpath(*parts)


def state_str(*parts: str) -> str:
    """``~/.mempalace/<parts>`` expanded exactly as ``os.path.expanduser`` does.

    Some long-standing defaults were built that way (forward slashes kept on
    Windows); this keeps their strings identical.
    """
    return os.path.expanduser("/".join(("~", DIRNAME) + parts))


def display_state_path(*parts: str) -> str:
    """``~/.mempalace/<parts>`` unexpanded, for defaults shown to users."""
    return "/".join(("~", DIRNAME) + parts)


def home_folders() -> Tuple[str, ...]:
    """The home folder by each name it has: where ``/home`` leads to ``/var/home`` it has two. None
    of them where it is the root, in which a service account can live."""
    home = os.path.expanduser("~")
    found = (folder.rstrip("/\\") for folder in dict.fromkeys((home, os.path.realpath(home))))
    return tuple(folder for folder in found if len(Path(folder).parts) > 1)


@functools.lru_cache(maxsize=8)
def whole_folder(folder: str) -> "re.Pattern[str]":
    """What finds ``folder`` in a text. A longer name that begins or ends the same is another one."""
    ignore_case = re.IGNORECASE if os.name == "nt" else 0
    return re.compile(rf"(?<![\w.~-]){re.escape(folder)}(?![\w-]|\.\w)", ignore_case)


def home_as_tilde(text) -> str:
    """``text``, a path or a message with paths in it, with ``~`` for the home folder.

    Its name is often that of a person, and what an agent reads leaves the machine.
    """
    text = str(text or "")
    for folder in home_folders():
        text = whole_folder(folder).sub("~", text)
    return text


def file_name(source) -> str:
    """The name of a file without its folders, which can name a person. A palace can hold paths of
    another system, and ``Path`` cuts one of Windows only there."""
    return re.split(r"[/\\]", str(source or "").rstrip("/\\"))[-1]


def is_home(folder: str) -> bool:
    """Whether ``folder`` is the home folder. Where that is a link, as when ``/home`` leads to
    ``/var/home``, it has two names."""
    home = str(Path.home())
    if _compared(folder) == _compared(home):
        return True
    try:
        return os.path.isabs(folder) and (
            _compared(os.path.realpath(folder)) == _compared(os.path.realpath(home))
        )
    except (OSError, ValueError):
        return False


def _compared(folder: str) -> str:
    return folder.replace("\\", "/").lower()


def is_full_path(text: str) -> bool:
    """Whether ``text`` is an absolute path, on this system or on another one: a palace can be moved."""
    return PurePosixPath(text).is_absolute() or PureWindowsPath(text).is_absolute()


def default_palace_path() -> str:
    """The legacy default palace location, ``~/.mempalace/palace``."""
    return state_str("palace")


KNOWLEDGE_GRAPH_FILENAME = "knowledge_graph.sqlite3"


def legacy_knowledge_graph_path() -> str:
    """``~/.mempalace/knowledge_graph.sqlite3``, the legacy default palace's graph."""
    return state_str(KNOWLEDGE_GRAPH_FILENAME)


def historical_knowledge_graph_path(
    palace_path: str, legacy: Optional[str] = None, explicit: bool = False
) -> Optional[str]:
    """The graph earlier releases used for ``palace_path``, when not its own file.

    A caller's own older layout (``legacy``) first. Otherwise
    ``~/.mempalace/knowledge_graph.sqlite3``, which served the legacy default
    palace and every palace selected through ``MEMPALACE_PALACE_PATH`` or
    ``config.json``; a palace named with ``--palace`` (``explicit``) always
    kept its graph inside itself.
    """
    if legacy is not None:
        return legacy
    if not explicit or same_path(palace_path, default_palace_path()):
        return legacy_knowledge_graph_path()
    return None


def knowledge_graph_has_rows(path: str) -> bool:
    """True when the graph at ``path`` holds an entity or a triple.

    A file that exists but cannot be read counts as holding rows, so it is
    never passed over for another graph.
    """
    if not os.path.isfile(path):
        return False
    import sqlite3

    try:
        conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error:
        return True
    try:
        for table in ("triples", "entities"):
            try:
                if conn.execute(f"SELECT EXISTS (SELECT 1 FROM {table})").fetchone()[0]:
                    return True
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc):
                    return True
        return False
    except sqlite3.Error:
        return True
    finally:
        conn.close()


def knowledge_graph_path(
    palace_path: str, legacy: Optional[str] = None, explicit: bool = False
) -> str:
    """The knowledge graph that belongs to ``palace_path``, for reads and writes.

    The palace-local ``knowledge_graph.sqlite3`` when it holds facts. Otherwise
    the graph this palace used before (see
    :func:`historical_knowledge_graph_path`) when that one holds facts, so its
    facts never split across two files. Otherwise the palace-local path.
    Graphs are never merged, and no file is created here.
    """
    local = os.path.join(palace_path, KNOWLEDGE_GRAPH_FILENAME)
    other = historical_knowledge_graph_path(palace_path, legacy=legacy, explicit=explicit)
    if (
        other is not None
        and os.path.isfile(other)
        and not same_path(other, local)
        and not knowledge_graph_has_rows(local)
        and knowledge_graph_has_rows(other)
    ):
        return other
    return local


def same_path(a: str, b: str) -> bool:
    """True when ``a`` and ``b`` name the same location."""
    return os.path.normcase(canonical_palace_path(a)) == os.path.normcase(canonical_palace_path(b))


def lock_dir() -> str:
    """Directory holding the per-file and per-palace mine locks."""
    return str(state_path("locks"))


def _holds_settings(directory: Path) -> bool:
    files = [directory / name for name in _SETTINGS_FILES]
    return any(file.is_file() for file in files) or any(map(is_behind_a_broken_link, files))


def is_behind_a_broken_link(path) -> bool:
    """Whether ``path`` is missing because it, or a folder on the way to it, is a symlink that
    leads nowhere. What it holds is then unknown; a file that was never made holds nothing."""
    for part in (path, *Path(path).parents):
        if os.path.lexists(part):
            return not os.path.exists(part)
    return False


def _legacy_palace_has_store() -> bool:
    """True if ``~/.mempalace/palace`` is a palace, not an empty directory.

    A bare ``palace`` directory created by another tool must not hijack the
    XDG path, so the palace only counts when it holds a ChromaDB store.
    """
    return state_path("palace", "chroma.sqlite3").is_file()


def _config_dir_override() -> Optional[Path]:
    env_dir = os.environ.get("MEMPALACE_CONFIG_DIR")
    if env_dir and env_dir.strip():
        return Path(env_dir).expanduser()
    return None


def _xdg_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg and xdg.strip():
        xdg_path = Path(xdg).expanduser()
        # Per the XDG spec, relative paths are invalid and ignored.
        if xdg_path.is_absolute():
            return xdg_path / "mempalace"

    return Path.home() / ".config" / "mempalace"


def config_dir() -> Path:
    """The config directory; see the module docstring for the order."""
    override = _config_dir_override()
    if override is not None:
        return override

    legacy = state_home()
    if _holds_settings(legacy):
        return legacy

    # A store alone does not say whose it is: an install that keeps its
    # settings in the XDG directory can have its palace here, and its first
    # write must not switch it to a directory without those settings, to a
    # second redaction key, or to no list of the names to hide.
    xdg = _xdg_config_dir()
    if _holds_settings(xdg) or any((xdg / name).is_file() for name in _KEPT_FILES):
        return xdg
    return legacy if _legacy_palace_has_store() else xdg


def file_signature(path: str) -> Optional[Tuple[int, ...]]:
    """What changes when the file at ``path`` does; ``None`` when there is no file."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return (-1,)
    # ctime moves on a chmod or a rename over the file, which mtime and size do not.
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def config_signature() -> Tuple[str, Optional[Tuple[int, ...]]]:
    """The path of ``config.json`` and its :func:`file_signature`, for settings that a running
    server reads again when they change. One behind a broken link is not one that is missing."""
    path = str(config_dir() / "config.json")
    signature = file_signature(path)
    if signature is None and is_behind_a_broken_link(path):
        signature = (-1,)
    return path, signature


def config_palace_path(directory: Path) -> Path:
    """The palace of an install whose settings, in ``directory``, name none.

    ``<directory>/palace``, except that a store in ``~/.mempalace/palace``
    makes that one the default whichever directory holds the settings.
    """
    if _config_dir_override() is None and _legacy_palace_has_store():
        return state_path("palace")
    return directory / "palace"


def canonical_palace_path(palace_path: str) -> str:
    """Absolute, symlink-resolved form of ``palace_path``."""
    return os.path.abspath(os.path.realpath(os.path.expanduser(palace_path)))


def palace_key(palace_path: str, length: int = 24) -> str:
    """Stable per-palace key used to name hub, daemon and lock state."""
    import hashlib

    normalized = os.path.normcase(canonical_palace_path(palace_path))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:length]
