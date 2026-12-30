"""
git_worktree.py — The project a linked git worktree belongs to.

An agent often runs in a worktree of its own, in a folder that does not say the
project (``~/trees/one``). The hooks name the wing after the project, and
``exclude_projects`` has to know a worktree of an excluded one.

The pointer files can come with a folder from elsewhere, as in an unpacked archive, and name any
project. So the worktree is that of a project only when the project names it too, in the files that
git keeps there. ``exclude_projects`` takes the word of the folder (``confirmed=False``): there a
wrong answer only stores less.

Public:
    linked_worktree(folder, confirmed=True) -> (worktree, project) | None
    in_main_checkout(folder, confirmed=True) -> str | None
"""

from __future__ import annotations

import os
from typing import Optional, Tuple

from .paths import is_home

# Bounds for the lookup: how far up from the folder to look for ``.git``, and
# how much of each pointer file to read. Both keep the Stop hook to a handful of
# small reads, with no ``git`` subprocess.
_MAX_DEPTH = 64
_POINTER_MAX_BYTES = 4096


def _read_git_pointer(path: str) -> Optional[str]:
    """The first line of a small git pointer file, stripped, or ``None``."""
    with open(path, "r", encoding="utf-8", errors="strict") as f:
        line = f.read(_POINTER_MAX_BYTES).splitlines()
    return line[0].strip() if line and line[0].strip() else None


def _is_named_by_git(worktree: str, gitdir: str, common: str) -> bool:
    """Whether ``gitdir`` is one of the folders git keeps for the worktrees of ``common``, and the one
    of ``worktree``: its file ``gitdir`` has the path of the ``.git`` there."""
    if not os.path.samefile(os.path.dirname(gitdir), os.path.join(common, "worktrees")):
        return False
    named = (_read_git_pointer(os.path.join(gitdir, "gitdir")) or "").replace("\\", "/")
    at, name = os.path.split(os.path.join(gitdir, named))
    return name == ".git" and os.path.samefile(at, worktree)


def linked_worktree(folder: str, confirmed: bool = True) -> Optional[Tuple[str, str]]:
    """The worktree ``folder`` is in and the main checkout's directory, or ``None``.

    Walks up from ``folder`` to the nearest ``.git``. A ``.git`` *file* marks
    a linked worktree: its ``gitdir:`` line names ``<common>/worktrees/<name>``,
    whose ``commondir`` file points back at the main repository's git dir. The
    project is that dir's parent when it is a dot folder (``<project>/.git``,
    or a bare ``<project>/.bare``), or else the dir itself minus a trailing
    ``.git`` (a bare ``<project>.git``). Returns ``None`` for a normal checkout
    (``.git`` is a directory), a non-git or deleted folder, a submodule (no
    ``commondir``), the home directory, or any read error -- so no hook ever
    fails because of this.

    With ``confirmed`` also ``None`` when the main repository does not name this
    worktree: a folder that came with pointer files in it, or a worktree that was
    moved by hand (``git worktree repair`` puts that right).
    """
    try:
        if not os.path.isdir(folder):
            return None
        current = os.path.normpath(folder)
        for _ in range(_MAX_DEPTH):
            if is_home(current):
                return None
            dot_git = os.path.join(current, ".git")
            if os.path.isdir(dot_git):
                return None
            if os.path.isfile(dot_git):
                pointer = _read_git_pointer(dot_git)
                if not pointer or not pointer.startswith("gitdir:"):
                    return None
                gitdir = pointer[len("gitdir:") :].strip().replace("\\", "/")
                gitdir = os.path.normpath(os.path.join(current, gitdir))
                commondir = _read_git_pointer(os.path.join(gitdir, "commondir"))
                if not commondir:
                    return None
                common = os.path.normpath(os.path.join(gitdir, commondir.replace("\\", "/")))
                if not os.path.isdir(common):
                    return None
                if confirmed and not _is_named_by_git(current, gitdir, common):
                    return None
                name = os.path.basename(common)
                if name.startswith("."):
                    # "<project>/.git", or a bare repo kept in a dot folder
                    # such as "<project>/.bare".
                    project = os.path.dirname(common)
                elif name.lower().endswith(".git"):
                    project = os.path.join(os.path.dirname(common), name[: -len(".git")])
                else:
                    project = common
                project = project.replace("\\", "/").rstrip("/")
                return (current, project) if project else None
            parent = os.path.dirname(current)
            if parent == current:
                return None
            current = parent
    except (OSError, ValueError):
        pass
    return None


def in_main_checkout(folder: str, confirmed: bool = True) -> Optional[str]:
    """Where ``folder``, in a linked worktree, is in the main checkout, or ``None``."""
    found = linked_worktree(folder, confirmed)
    return found and os.path.join(found[1], os.path.relpath(folder, found[0]))
