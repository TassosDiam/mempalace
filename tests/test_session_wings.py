"""Which wings are those of the project a session is in.

The same project is filed under other names by each tool, and a search with no wing has to look in all
of them. The table below is run through the real producers: the hook of Claude Code, Codex and DSH,
the shell hooks of Cursor and Antigravity, and a mine of the folder.
"""

import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mempalace import hooks_cli, session_wings
from mempalace.config import SHARED_WINGS, wing_aliases

REPO = Path(__file__).resolve().parents[1]
YAML = "wing: {}\nrooms:\n  - name: general\n    description: all\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home folder with a project, a worktree of it, a project whose yaml names a wing, and a folder
    whose name comes to nothing. No git is run: a worktree is two pointer files."""
    root = tmp_path / "home"
    project = root / "work" / "Shop-Site"
    (project / ".git" / "worktrees" / "feat-x").mkdir(parents=True)
    (project / ".git" / "worktrees" / "feat-x" / "commondir").write_text("../..\n")
    (project / "docs").mkdir()
    tree = root / "trees" / "feat-x"
    (tree / "docs").mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {project}/.git/worktrees/feat-x\n")
    (project / ".git" / "worktrees" / "feat-x" / "gitdir").write_text(f"{tree}/.git\n")
    billing = root / "work" / "api"
    (billing / "src").mkdir(parents=True)
    (billing / "mempalace.yaml").write_text(YAML.format("Billing Service"))
    (root / "work" / "---").mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("USERPROFILE", str(root))
    return root


# folder: (hook, cursor, antigravity, file mine), the session's wings, whether something says it is a project
TABLE = {
    "work/Shop-Site": (("shop_site",) * 4, ("shop_site",), True),
    "work/Shop-Site/docs": (("docs",) * 4, ("docs",), True),
    "trees/feat-x": (("shop_site", "feat_x", "feat_x", "feat_x"), ("shop_site", "feat_x"), True),
    "trees/feat-x/docs": (("shop_site", "docs", "docs", "docs"), ("shop_site", "docs"), True),
    "work/api": (("api", "api", "api", "Billing Service"), ("api", "Billing Service"), True),
    "work/api/src": (("src",) * 4, ("src", "Billing Service"), True),
    ".": ((hooks_cli._workstation_wing(), "home", "home", "home"), (), False),
    "/": (("sessions", "root", "sessions", "project"), (), False),
    "work/---": (("sessions", "cursor_session", "sessions", "project"), (), False),
}


def _folder(home, name):
    return Path("/") if name == "/" else Path(os.path.normpath(home / name))


def _by_the_hook(folder, tmp_path):
    transcript = tmp_path / "t.jsonl"
    message = {"role": "user", "content": "hi"}
    transcript.write_text(
        json.dumps({"type": "user", "cwd": str(folder), "message": message}) + "\n"
    )
    return hooks_cli._project_wing(str(transcript))


def _by_the_shell(harness, folder):
    script = (
        f'source "{REPO}/hooks/{harness}/lib/common.sh" >/dev/null 2>&1; mempal_infer_wing "$1"'
    )
    env = {**os.environ, "MEMPAL_PYTHON_BIN": sys.executable}
    command = ["bash", "-c", script, "x", str(folder)]
    return subprocess.run(
        command, capture_output=True, text=True, env=env, timeout=30
    ).stdout.strip()


def _by_a_mine(folder):
    from mempalace.miner import _project_wing, load_config

    with contextlib.redirect_stderr(io.StringIO()):
        return _project_wing(load_config(str(folder)).get("wing"), folder)


@pytest.mark.skipif(sys.platform == "win32", reason="the shell hooks need bash")
@pytest.mark.parametrize("name", TABLE)
def test_what_each_tool_files_a_folder_under_is_found_again(home, tmp_path, name):
    folder = _folder(home, name)
    filed, wings, known = TABLE[name]
    assert (
        _by_the_hook(folder, tmp_path),
        _by_the_shell("cursor", folder),
        _by_the_shell("antigravity", folder),
        _by_a_mine(folder),
    ) == filed

    found = session_wings.of_folder(str(folder))
    assert (found.names, found.known) == (wings, known)
    if known:
        assert set(filed) <= set(found.names)
        assert found.names[0] == filed[0]


# ── a project, or not ───────────────────────────────────────────────────


def test_the_home_folder_is_a_project_when_the_client_names_it(home):
    found = session_wings.of_folder(str(home), named=True)
    assert found.names == (hooks_cli._workstation_wing(), "home")
    assert found.known


@pytest.mark.parametrize("name", ["/", "work/---"])
def test_a_folder_with_no_name_is_none_also_when_the_client_names_it(home, name):
    found = session_wings.of_folder(str(_folder(home, name)), named=True)
    assert (found.names, found.known) == ((), False)


def test_a_folder_that_nothing_marks_as_a_project(home):
    (home / "plain" / "sub").mkdir(parents=True)
    found = session_wings.of_folder(str(home / "plain" / "sub"))
    assert (found.names, found.known) == (("sub",), False)
    assert session_wings.of_folder(str(home / "plain" / "sub"), named=True).known


def test_nothing_from_the_home_folder_up_marks_a_project(home, tmp_path):
    """A home folder can be a git checkout, and one mempalace.yaml there would be of every project."""
    (home / ".git").mkdir()
    (home / "mempalace.yaml").write_text(YAML.format("everything"))
    (tmp_path / "mempalace.yaml").write_text(YAML.format("more"))
    (home / "plain").mkdir()
    found = session_wings.of_folder(str(home / "plain"))
    assert (found.names, found.known) == (("plain",), False)


# ── mempalace.yaml ──────────────────────────────────────────────────────


def test_a_yaml_counts_up_to_the_root_of_the_checkout_and_no_further(home):
    checkout = home / "work" / "mono"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "apps" / "web").mkdir(parents=True)
    (checkout / "apps" / "mempalace.yaml").write_text(YAML.format("apps team"))
    (checkout / "mempalace.yaml").write_text(YAML.format("mono repo"))
    (home / "work" / "mempalace.yaml").write_text(YAML.format("all my work"))
    found = session_wings.of_folder(str(checkout / "apps" / "web"))
    assert found.names == ("web", "apps team", "mono repo")


def test_a_worktree_finds_the_yaml_of_the_main_checkout(home):
    """``mempalace init`` keeps the file out of git, so a new worktree has none."""
    (home / "work" / "Shop-Site" / "mempalace.yaml").write_text(YAML.format("The Shop"))
    for folder in ("trees/feat-x", "trees/feat-x/docs"):
        assert "The Shop" in session_wings.of_folder(str(home / folder)).names


def test_names_that_come_to_the_same_slug_count_once(home):
    (home / "work" / "Shop-Site" / "mempalace.yaml").write_text(YAML.format("Shop Site"))
    assert session_wings.of_folder(str(home / "work" / "Shop-Site")).names == ("shop_site",)


@pytest.mark.parametrize(
    "text",
    [
        "wing: [a, b]\n",
        "wing:\n",
        "wing: '+++'\n",
        "- not\n- a mapping\n",
        "wing: {unclosed\n",
        "rooms: []\n",
        "wing: " + "[" * 5000 + "\n",
        "wing: far away\n" + "# filler\n" * 10_000,
    ],
)
def test_a_yaml_that_names_no_wing_is_no_error(home, text):
    """The file can arrive with a repository that somebody downloaded."""
    project = home / "work" / "Shop-Site"
    (project / "mempalace.yaml").write_text(text)
    assert session_wings.of_folder(str(project)).names == ("shop_site",)


def test_an_unusual_wing_in_a_yaml_is_the_one_a_mine_uses(home):
    project = home / "work" / "Shop-Site"
    (project / "mempalace.yaml").write_text(YAML.format("Shop/2026 (new)"))
    assert session_wings.of_folder(str(project)).names == ("shop_site", _by_a_mine(project))


def test_a_folder_that_is_gone_is_no_error(home):
    assert session_wings.of_folder(str(home / "work" / "gone")).names == ("gone",)


# ── wings that are of no one project ────────────────────────────────────


@pytest.mark.parametrize("shared", sorted(SHARED_WINGS))
def test_a_folder_with_the_name_of_a_shared_wing_does_not_open_it(home, shared):
    name = shared[len("wing_") :]
    folder = home / "own" / name
    folder.mkdir(parents=True)
    (sent,) = session_wings.of_folder(str(folder)).filters()
    assert sent == f"={name}"
    stored = {shared, shared.replace("_", "-"), name, "other"}
    assert set(wing_aliases(sent, stored)) & stored == {name}
    # Whoever writes the name gets what they always got.
    assert shared in wing_aliases(name, stored)


@pytest.mark.parametrize("shared", sorted(w for w in SHARED_WINGS if "_" in w[len("wing_") :]))
@pytest.mark.parametrize("between", [".", "+", "'"])
def test_nor_does_one_that_an_older_hook_wrote_that_way(home, shared, between):
    """The hooks of Cursor made an underscore of any other sign, so its old name is the shared one."""
    name = shared[len("wing_") :].replace("_", between)
    folder = home / "own" / name.title()
    folder.mkdir(parents=True)
    found = session_wings.of_folder(str(folder))
    (own,) = found.names
    assert shared in wing_aliases(own) and not found.holds(shared)
    assert not SHARED_WINGS & set(wing_aliases(found, SHARED_WINGS | {shared.replace("_", "-")}))
    assert found.holds(own)


@pytest.mark.parametrize("shared", sorted(SHARED_WINGS))
def test_nor_does_the_home_folder_of_a_user_with_that_name(tmp_path, monkeypatch, shared):
    """In a container it often has the name of an agent. A diary of the home folder was once filed
    under the name of the user."""
    home = tmp_path / shared[len("wing_") :]
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    found = session_wings.of_folder(str(home), True)
    assert len(found.names) == 2 and not found.holds(shared)
    assert all(map(found.holds, found.names))


def test_neither_does_a_yaml_that_names_one(home):
    project = home / "work" / "Shop-Site"
    (project / "mempalace.yaml").write_text(YAML.format("wing_api"))
    found = session_wings.of_folder(str(project))
    assert found.names == ("shop_site", "api")
    assert found.filters() == ("shop_site", "=api")


def test_any_other_wing_keeps_its_old_spellings(home):
    (sent,) = session_wings.of_folder(str(home / "work" / "Shop-Site")).filters()
    assert {"wing_shop_site", "shop-site"} <= set(wing_aliases(sent))


@pytest.mark.parametrize(
    "stored, inside",
    [
        ("shop_site", True),
        ("wing_shop_site", True),
        ("Shop-Site", True),
        ("feat_x", True),
        ("web_shop_site", False),
        ("shop", False),
        ("?", False),
        (None, False),
    ],
)
def test_which_stored_wings_are_of_the_session(home, stored, inside):
    assert session_wings.of_folder(str(home / "trees" / "feat-x")).holds(stored) is inside


def test_a_shared_wing_is_not_of_the_session(home):
    found = session_wings.of_folder(str(home / "work" / "api"))
    assert not found.holds("wing_api")
    assert found.holds("api")
    assert found.holds("Billing Service")
