"""``mempalace status`` names the copy that runs, and another one that would not keep its settings.

A second MemPalace on the machine reads the same ``config.json``. One of a version that has no
``egress_policy`` ignores it without a word, and a hook or an MCP client can start that one.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from mempalace import _other_copies
from mempalace.version import __version__

_OLD = "0.0.1"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    for name in ("XDG_DATA_HOME", "UV_TOOL_DIR", "PIPX_HOME", "MEMPALACE_PYTHON", "MEMPAL_PYTHON"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    return folder


def _package(folder: Path, version=_OLD, gate=False) -> Path:
    folder.mkdir(parents=True)
    (folder / "version.py").write_text(f'"""Doc."""\n\n__version__ = "{version}"\n')
    if gate:
        (folder / "egress.py").touch()
    return folder


def _environment(prefix: Path, **package) -> Path:
    """A virtual environment with MemPalace in it; gives its Python."""
    _package(prefix / "lib" / "python3.12" / "site-packages" / "mempalace", **package)
    python = prefix / "bin" / "python"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    return python


def _script(python, folder: Path, name="mempalace", first=None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    script = folder / name
    script.write_text((first or f"#!{python}") + "\nimport sys\n")
    script.chmod(0o755)


def _said():
    return _other_copies.lines()


def test_the_copy_that_runs_is_named():
    (line,) = _said()
    assert line.startswith(f"MemPalace {__version__} runs from ")
    assert line.removesuffix(".").endswith("mempalace")


@pytest.mark.parametrize("name", ["mempalace", "mempalace-mcp"])
def test_an_old_copy_on_the_path_is_named(tmp_path, monkeypatch, name):
    _script(_environment(tmp_path / "old"), tmp_path / "bin", name)
    monkeypatch.setenv("PATH", os.pathsep.join(["", str(tmp_path / "bin"), "/no/such"]))
    _running, other = _said()
    assert other.startswith(f"Note: another MemPalace, version {_OLD}, is in ")
    assert str(tmp_path / "old") in other and "ignores egress_policy" in other


def test_a_script_with_a_long_path_is_read_too(tmp_path, monkeypatch):
    python = _environment(tmp_path / "old")
    _script(
        python, tmp_path / "bin", first=f"#!/bin/sh\n'''exec' \"{python}\" \"$0\" \"$@\"\n' '''"
    )
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert len(_said()) == 2


@pytest.mark.parametrize("variable", ["MEMPALACE_PYTHON", "MEMPAL_PYTHON"])
def test_the_copy_of_a_variable_is_named(tmp_path, monkeypatch, variable):
    monkeypatch.setenv(variable, str(_environment(tmp_path / "old")))
    assert len(_said()) == 2


@pytest.mark.parametrize(
    "variable, below",
    [
        (None, ".local/share/uv/tools/mempalace"),
        (None, ".local/share/pipx/venvs/mempalace"),
        (None, ".local/pipx/venvs/mempalace"),
        ("XDG_DATA_HOME", "uv/tools/mempalace"),
        ("UV_TOOL_DIR", "mempalace"),
        ("PIPX_HOME", "venvs/mempalace"),
    ],
)
def test_the_folders_of_uv_and_pipx_are_looked_in(tmp_path, monkeypatch, home, variable, below):
    if variable:
        monkeypatch.setenv(variable, str(tmp_path / "data"))
    _environment((tmp_path / "data" if variable else home) / below)
    _running, other = _said()
    assert ("~" in other) is (variable is None) and str(home) not in other


def test_one_installed_for_the_user_is_found(home):
    _package(home / ".local" / "lib" / "python3.12" / "site-packages" / "mempalace")
    assert len(_said()) == 2


def test_an_editable_install_leads_to_its_folder(tmp_path, monkeypatch):
    prefix = tmp_path / "editable"
    info = prefix / "lib" / "python3.12" / "site-packages" / f"mempalace-{_OLD}.dist-info"
    info.mkdir(parents=True)
    checkout = tmp_path / "check out"
    _package(checkout / "mempalace")
    info.joinpath("direct_url.json").write_text(
        json.dumps({"url": checkout.as_uri(), "dir_info": {"editable": True}})
    )
    monkeypatch.setenv("MEMPALACE_PYTHON", str(prefix / "bin" / "python"))
    _running, other = _said()
    assert str(checkout) in other


def test_the_same_version_with_the_gate_is_not_mentioned(tmp_path, monkeypatch):
    python = _environment(tmp_path / "same", version=__version__, gate=True)
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    assert len(_said()) == 1


def test_the_same_version_without_the_gate_is(tmp_path, monkeypatch):
    """A version number says nothing of a fork or of a checkout of an older branch."""
    python = _environment(tmp_path / "same", version=__version__)
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    assert "ignores egress_policy" in _said()[1]


def test_another_version_with_the_gate_is_only_named(tmp_path, monkeypatch):
    python = _environment(tmp_path / "newer", version="99.0.0", gate=True)
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    assert "99.0.0" in _said()[1] and "ignores" not in _said()[1]


def test_a_copy_found_in_two_ways_is_named_once(tmp_path, monkeypatch, home):
    python = _environment(home / ".local/share/uv/tools/mempalace")
    _script(python, tmp_path / "bin")
    _script(python, tmp_path / "bin", "mempalace-mcp")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    assert len(_said()) == 2


def test_the_copy_that_runs_is_not_another_one(tmp_path, monkeypatch):
    own = Path(_other_copies.__file__).parent
    packages = tmp_path / "own" / "lib" / "python3.12" / "site-packages"
    packages.mkdir(parents=True)
    (packages / "mempalace").symlink_to(own, target_is_directory=True)
    monkeypatch.setenv("MEMPALACE_PYTHON", str(tmp_path / "own" / "bin" / "python"))
    assert len(_said()) == 1


def test_the_copy_that_runs_is_not_another_one_after_an_upgrade(tmp_path, monkeypatch):
    """Its files may be newer than what this process has loaded."""
    monkeypatch.setattr(_other_copies, "__version__", "0.0.1")
    test_the_copy_that_runs_is_not_another_one(tmp_path, monkeypatch)


def test_an_agent_is_told_no_folder_and_no_way_around(tmp_path, monkeypatch, home):
    assert _other_copies.lines(agent=True) == [f"MemPalace {_other_copies.__version__}."]
    python = _environment(tmp_path / "a folder")
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    own, other = _other_copies.lines(agent=True)
    assert other.startswith("Note: another MemPalace is on this machine.")
    assert "folder" not in own + other and "egress" not in own + other and _OLD not in other


@pytest.mark.parametrize("content", [b"\xff\xfe\x00", b"", b"#!/no/such/python\n", b"MZ" * 9])
def test_what_is_not_such_a_script_is_passed_over(tmp_path, monkeypatch, content):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "mempalace").write_bytes(content)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert len(_said()) == 1


def test_nothing_of_another_copy_is_run(tmp_path, monkeypatch):
    python = _environment(tmp_path / "old")
    python.unlink()
    python.write_text(f"#!/bin/sh\ntouch {tmp_path}/ran\n")
    python.chmod(0o755)
    monkeypatch.setenv("MEMPALACE_PYTHON", str(python))
    assert len(_said()) == 2 and not (tmp_path / "ran").exists()
