"""
git_worktree.py — The project a linked git worktree belongs to.

An agent often runs in a worktree of its own, in a folder that does not say the
project (``~/trees/one``). The hooks name the wing after the project, and
``exclude_projects`` has to know a worktree of an excluded one.

Public:
    linked_worktree(folder) -> (worktree, project) | None
    in_main_checkout(folder) -> str | None
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Tuple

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


def linked_worktree(folder: str) -> Optional[Tuple[str, str]]:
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
    """
    try:
        if not os.path.isdir(folder):
            return None
        home = os.path.normcase(os.path.normpath(str(Path.home())))
        current = os.path.normpath(folder)
        for _ in range(_MAX_DEPTH):
            if os.path.normcase(current) == home:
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


def in_main_checkout(folder: str) -> Optional[str]:
    """Where ``folder``, in a linked worktree, is in the main checkout, or ``None``."""
    found = linked_worktree(folder)
    return found and os.path.join(found[1], os.path.relpath(folder, found[0]))
