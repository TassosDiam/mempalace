"""The copy of MemPalace that runs, and others on this machine, for ``mempalace status``.

They all read one ``config.json``. A copy of a version that has no ``egress_policy`` ignores it,
and a hook or an MCP client can start that one. So the status names each copy that it finds where
the hooks look for one: on ``PATH``, in ``MEMPALACE_PYTHON``, and in the folders of uv and pipx.

Nothing of another copy is run: what it is is read from its files.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterator, List, Optional, Tuple
from urllib.parse import urlsplit
from urllib.request import url2pathname

from .paths import home_as_tilde
from .version import __version__

_SCRIPTS = ("mempalace", "mempalace-mcp", "mempalace.exe", "mempalace-mcp.exe")
_VARIABLES = ("MEMPALACE_PYTHON", "MEMPAL_PYTHON")
# In the first line of a script, in the second when the path is too long for the first, and near
# the end of a program that starts one on Windows.
_PYTHON = re.compile(rb"""(?:\#!|'''exec'[ ])"?([^\r\n"]*?python[\w.]*)"?(?=[\s"])""", re.I)
_LARGEST_SCRIPT = 1 << 20
_VERSION = re.compile(r"^__version__\s*=\s*[\"']([^\"']+)[\"']", re.MULTILINE)


def lines(agent: bool = False) -> List[str]:
    """The copy that runs, and one line for each other that is of another version or without the
    network settings. An ``agent`` is told only that there is one: what it reads goes to its
    provider, and a copy without the settings is a way around them."""
    own = Path(__file__).resolve().parent
    others = _others(own)
    if agent:
        there_is_one = "Note: another MemPalace is on this machine. In a terminal this says where."
        return [f"MemPalace {__version__}.", *([there_is_one] if others else [])]
    said = [f"MemPalace {__version__} runs from {home_as_tilde(own)}."]
    for folder, version, has_the_settings in others:
        said.append(
            f"Note: another MemPalace, version {version}, is in {home_as_tilde(folder)}."
            + ("" if has_the_settings else " It ignores egress_policy and egress_hosts.")
        )
    return said


def _others(own: Path) -> List[Tuple[Path, str, bool]]:
    """The folder of each such copy, its version, and whether it has the network settings."""
    found, seen = [], {own}
    for package in _packages():
        folder = package.resolve()
        version = _version(folder)
        if folder in seen or version is None:
            continue
        seen.add(folder)
        has_the_settings = (folder / "egress.py").is_file()
        if version != __version__ or not has_the_settings:
            found.append((folder, version, has_the_settings))
    return found


def _version(package: Path) -> Optional[str]:
    try:
        found = _VERSION.search((package / "version.py").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return found[1] if found else None


def _packages() -> Iterator[Path]:
    """The folder of each package named ``mempalace`` in the environments where one may be."""
    for packages in _site_packages():
        yield packages / "mempalace"
        for info in _glob(packages, "mempalace-*.dist-info/direct_url.json"):
            checkout = _checkout(info)
            if checkout is not None:
                yield checkout / "mempalace"


def _checkout(info: Path) -> Optional[Path]:
    """The folder that an editable install leads to."""
    try:
        parts = urlsplit(json.loads(info.read_text(encoding="utf-8"))["url"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return Path(url2pathname(parts.path)) if parts.scheme == "file" else None


def _site_packages() -> Iterator[Path]:
    for environment in _environments():
        yield from _glob(environment, "lib/python*/site-packages")
        yield from _glob(environment, "lib/python*/dist-packages")
        yield from _glob(environment, "Lib/site-packages")


def _environments() -> Iterator[Path]:
    for python in _pythons():
        yield python.parent.parent  # not resolved: the link in an environment leads out of it
    home = Path.home()
    data = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    yield Path(os.environ.get("UV_TOOL_DIR") or data / "uv" / "tools") / "mempalace"
    for pipx in (os.environ.get("PIPX_HOME"), data / "pipx", home / ".local" / "pipx"):
        if pipx:
            yield Path(pipx) / "venvs" / "mempalace"
    yield home / ".local"  # pip install --user


def _pythons() -> Iterator[Path]:
    for name in _VARIABLES:
        if os.environ.get(name, "").strip():
            yield Path(os.environ[name].strip())
    for folder in filter(None, os.environ.get("PATH", "").split(os.pathsep)):
        for name in _SCRIPTS:
            python = _python_of(Path(folder) / name)
            if python is not None:
                yield python


def _python_of(script: Path) -> Optional[Path]:
    """The Python that ``script`` starts."""
    try:
        if script.stat().st_size > _LARGEST_SCRIPT:
            return None
        found = _PYTHON.search(script.read_bytes())
    except OSError:
        return None
    return Path(os.fsdecode(found[1].strip())) if found else None


def _glob(folder: Path, pattern: str) -> List[Path]:
    try:
        return sorted(folder.glob(pattern))
    except (OSError, ValueError):
        return []
