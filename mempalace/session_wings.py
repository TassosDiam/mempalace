"""
session_wings.py — The wings of the project a session is in.

The tools do not file a project under one name. The hooks of Claude Code, Codex and DSH go by the main
checkout, also from a worktree; Cursor and Antigravity by the folder that is open; a mine by the
``wing:`` of a ``mempalace.yaml``, else by the folder. So a session has a set of wings, and a search
that names none looks in all of them.

Imported by the thin MCP proxies and the hooks, so nothing here loads the storage.

Public:
    of_folder(folder, named=False) -> SessionWings
    of_this_process() -> SessionWings
    of_the_nearest_folder(stored) -> SessionWings
    wing_here(given, scoped=True) -> str | SessionWings | None
    project_folder(folder) -> str
    config_folder(folder, wing) -> Path
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Tuple, Union

from ._env import env_str
from .config import SHARED_WINGS, MempalaceConfig, normalize_wing_name, wing_aliases
from .git_worktree import in_main_checkout, linked_worktree
from .project_config import configured_wing

# Git worktree parents that belong to the enclosing project, not to the ephemeral worktree: Claude
# Code's own ``.claude/worktrees/`` plus the common hand-rolled ``<project>/.worktrees/`` layout.
_WORKTREE_MARKERS = ("/.claude/worktrees/", "/.worktrees/")


@dataclass(frozen=True)
class SessionWings:
    """The wings of one session. The first is where its hooks file, so what the session writes goes
    there too. ``known`` is False when nothing says that the folder is a project's: only a stored
    wing with one of the names can then tell."""

    names: Tuple[str, ...] = ()
    known: bool = False

    def filters(self) -> Tuple[str, ...]:
        """The names as a wing filter asks for them, so that none opens a wing all projects share."""
        return tuple(
            f"={n}" if f"wing_{normalize_wing_name(n)}" in SHARED_WINGS else n for n in self.names
        )

    def holds(self, stored) -> bool:
        """Whether a wing of the palace is one that :meth:`filters` finds."""
        return isinstance(stored, str) and stored in wing_aliases(self, (stored,))

    def among(self, stored) -> SessionWings:
        """Those that the palace has, whose wings are ``stored``."""
        found = zip(self.names, self.filters())
        names = [n for n, wing in found if not set(stored).isdisjoint(wing_aliases(wing, stored))]
        return SessionWings(tuple(names), self.known)


def is_home(folder: str) -> bool:
    return _slashes(folder).lower() == _slashes(str(Path.home())).lower()


def workstation_wing() -> str:
    """Wing for sessions started in the home directory, per machine."""
    if sys.platform == "darwin":
        return "mac_workstation"
    if sys.platform.startswith("win"):
        return "windows_workstation"
    return "linux_workstation"


def project_folder(folder: str) -> str:
    """``folder``, or for one in a linked worktree the main checkout's folder.

    A worktree belongs to the main checkout's project, wherever it lives (T3 Code, Herdr, Conductor,
    ``git worktree add ../repo-branch``), or every worktree would spawn a wing of its own. Once its
    folder is gone, ``<project>/.claude/worktrees/<name>`` and ``<project>/.worktrees/<name>`` still
    say the project by name.
    """
    found = linked_worktree(folder)
    if found:
        return found[1]
    for marker in _WORKTREE_MARKERS:
        if marker in folder:
            return folder.split(marker, 1)[0]
    return folder


def of_folder(folder: str, named: bool = False) -> SessionWings:
    """The wings of a session in ``folder``. ``named`` says that the client named the folder as its
    project, and it is not merely the one the server was started in."""
    folder = _slashes(folder)
    if not folder or (is_home(folder) and not named):
        return SessionWings()
    project = project_folder(folder)
    names = [workstation_wing()] if is_home(project) else [_leaf(project)]
    names.append(_leaf(folder))
    marked = named
    for start in (folder, in_main_checkout(folder)):
        for at in up_to_the_checkout(start) if start else ():
            configured, wing = configured_wing(at)
            names.append(wing or "")
            marked = marked or configured or os.path.exists(os.path.join(at, ".git"))
    unique = {}
    for name in names:
        slug = _slug(name)
        if slug:
            unique.setdefault(slug, slug if f"wing_{slug}" in SHARED_WINGS else name)
    return SessionWings(tuple(unique.values()), marked and bool(unique))


def _this_folder() -> Tuple[str, bool]:
    """Where this process is, and whether its client named the folder as the project."""
    project = env_str("CLAUDE_PROJECT_DIR")
    try:
        return project or os.getcwd(), bool(project)
    except OSError:
        return "", False


def of_this_process() -> SessionWings:
    return of_folder(*_this_folder())


def of_the_nearest_folder(stored) -> SessionWings:
    """The wings of this process that are ``stored``, or of the nearest folder above it, below the
    home folder, that has any. For the shell of an agent, which goes into the folders of a project
    and does not say where the session began."""
    folder, named = _this_folder()
    found = of_folder(folder, named).among(stored)
    here = Path(os.path.normpath(folder)) if folder else Path(os.sep)
    for at in (here, *here.parents):
        if found.names or at.parent == at or is_home(str(at)):
            break
        found = of_folder(str(at)).among(stored)
    return found


def wing_here(given: Optional[str], scoped: bool = True) -> Union[str, SessionWings, None]:
    """The wing filter of a command that was given ``--wing`` or not. None is every wing: ``*``, or
    no wing where the command or the setting does not look in the project alone."""
    given = (given or "").strip()
    if given and given != "*":
        return given
    if given or not scoped or MempalaceConfig().search_scope != "project":
        return None
    return of_this_process()


def config_folder(folder: Path, wing: Optional[str]) -> Path:
    """The folder whose project config a mine of ``folder``, a full path, into ``wing`` goes by: its
    own, or without one there the nearest folder above it that is the project of that wing."""
    slug = _slug(wing or "")
    if slug and not configured_wing(folder)[0]:
        for at in _below_home(folder.parent):
            configured, name = configured_wing(at)
            if configured and _slug(name or at.name) == slug:
                return at
    return folder


def _slug(wing: str) -> str:
    return normalize_wing_name(wing).removeprefix("wing_")


def _slashes(folder: str) -> str:
    return folder.replace("\\", "/").rstrip("/")


def _leaf(folder: str) -> str:
    return normalize_wing_name(folder.rsplit("/", 1)[-1])


def up_to_the_checkout(folder: str) -> Iterator[str]:
    """``folder`` and its parents, as far as the root of the checkout it is in, if it is in one."""
    for at in _below_home(Path(os.path.normpath(folder))):
        yield str(at)
        if (at / ".git").exists():
            return


def _below_home(folder: Path) -> Iterator[Path]:
    """``folder`` and its parents, below the home folder or the root of the disk: a config there would
    speak for every project."""
    for at in (folder, *folder.parents):
        if at.parent == at or is_home(str(at)):
            return
        yield at
