"""A linked worktree and the project it is of.

``mempalace init`` keeps ``mempalace.yaml`` out of git, so a worktree has none, and what the project
leaves out of its mines was stored from there. And the two small files that say whose worktree a
folder is can come with the folder, as in an unpacked archive, and name any project: only what git
wrote in the project itself settles it.
"""
# ruff: noqa: F811  (the fixtures of the other files)

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_exclude_projects import exclude, home  # noqa: F401
from test_exclude_projects_mcp import ROOT, _call, _refuses, session  # noqa: F401
from test_session_mine import LINKS, _mined, _refusal, _through

from mempalace import format_miner, hooks_cli, miner, session_wings
from mempalace.entity_detector import scan_for_detection
from mempalace.exclusion import ExcludedProjects
from mempalace.git_worktree import in_main_checkout, linked_worktree

TEXT = "The heron counted nine boats before the tide went out again. " * 10
ROOMS = "rooms:\n- name: docs\n- name: plans\n- name: general\n"

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="needs git")


def _git(folder, *args):
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
    subprocess.run(["git", *who, *args], cwd=folder, env=env, check=True, capture_output=True)


def _write(path, text=TEXT):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def repo(home):
    """``~/work/shop``, the wing ``store``, whose config leaves ``docs/plans`` out and is not in git."""
    shop = home / "work/shop"
    for name in ("docs/guide.md", "docs/plans/next.md", "readme.md"):
        _write(shop / name)
    _git(shop, "init", "-q")
    _git(shop, "add", "-A")
    _git(shop, "commit", "-qm", "one")
    _config(shop)
    return shop


@pytest.fixture
def tree(repo, home):
    """``~/trees/one``, a worktree of it."""
    _git(repo, "worktree", "add", "-q", "-b", "one", str(home / "trees/one"))
    assert not (home / "trees/one/mempalace.yaml").exists()
    return home / "trees/one"


def _config(folder, text=f"wing: store\n{ROOMS}exclude_patterns: ['docs/plans/']\n"):
    _write(folder / "mempalace.yaml", text)


@pytest.fixture
def mined(monkeypatch, tmp_path):
    """The wing of a mine that stores nothing, and the room of each file by its path from ``top``."""
    real = miner.process_file

    def mine(folder, top, wing=None, **more):
        found = {}

        def process_file(filepath, **kwargs):
            done = real(filepath, **kwargs)
            found[filepath.relative_to(top.resolve()).as_posix()] = done[1]
            found["wing"] = kwargs["wing"]
            return done

        monkeypatch.setattr(miner, "process_file", process_file)
        miner.mine(str(folder), str(tmp_path / "palace"), wing_override=wing, dry_run=True, **more)
        return found

    return mine


# ── the config of the project ───────────────────────────────────────────


@pytest.mark.parametrize("scanned", [False, True], ids=["", "already scanned"])
def test_a_mine_of_the_worktree_goes_by_it(repo, tree, mined, capsys, scanned):
    """And files in the wing of the worktree, whatever the config calls the project."""
    more = {"files": miner.scan_project(str(tree))} if scanned else {}
    kept = {"docs/guide.md": "docs", "readme.md": "general"}
    assert mined(tree, tree, **more) == {**kept, "wing": "one"}
    assert "  Config:  ~/work/shop/mempalace.yaml\n" in capsys.readouterr().out
    assert mined(repo, repo) == {**kept, "wing": "store"}


@pytest.mark.parametrize("wing", ["one", "store", "shop"])
def test_so_does_one_of_a_folder_in_it(repo, tree, mined, wing):
    """Into the wing of the worktree, or the one the project has."""
    if wing == "shop":
        _config(repo, f"{ROOMS}exclude_patterns: ['docs/plans/']\n")
    assert mined(tree / "docs", tree, wing) == {"docs/guide.md": "docs", "wing": wing}
    assert mined(tree / "docs/plans", tree, wing) == {}


def test_the_patterns_start_where_the_config_does(repo, tree, mined):
    _config(repo, f"wing: store\n{ROOMS}exclude_patterns: ['/docs/guide.md', '/next.md']\n")
    assert set(mined(tree, tree)) == {"docs/plans/next.md", "readme.md", "wing"}
    assert set(mined(tree / "docs", tree, "one")) == {"docs/plans/next.md", "wing"}


@pytest.mark.parametrize("wing", [None, "ideas", "docs"])
def test_a_folder_in_it_with_another_wing_is_a_project_of_its_own(repo, tree, mined, wing):
    """As in the main checkout."""
    for top in (tree, repo):
        got = mined(top / "docs", top, wing)
        assert got == {"docs/guide.md": "general", "docs/plans/next.md": "general"} | {
            "wing": wing or "docs"
        }


def test_a_part_of_the_project_with_a_config_of_its_own(repo, tree, mined):
    _config(repo / "docs", "wing: manual\nrooms:\n- name: guide\nexclude_patterns: ['next.md']\n")
    for folder, wing in ((tree / "docs", None), (tree / "docs", "one"), (tree / "docs", "manual")):
        assert mined(folder, tree, wing) == {"docs/guide.md": "guide", "wing": wing or "docs"}
    assert mined(tree / "docs/plans", tree, "manual") == {}


def test_a_config_in_the_worktree_comes_first(repo, tree, mined):
    _config(tree, "wing: trial\nrooms:\n- name: docs\n")
    for wing in (None, "trial"):
        assert mined(tree, tree, wing)["docs/plans/next.md"] == "docs"
    assert mined(tree / "docs", tree, "trial")["docs/plans/next.md"] == "docs"
    assert mined(tree, tree)["wing"] == "trial"
    # And speaks for the worktree, whose folder is then no name of the project.
    assert mined(tree / "docs", tree, "one")["docs/plans/next.md"] == "general"


def test_a_config_above_the_worktree_still_counts(repo, tree, mined):
    (repo / "mempalace.yaml").unlink()
    _config(tree.parent, "wing: trees\nrooms:\n- name: one\n")
    assert mined(tree, tree, "trees")["readme.md"] == "one"


def test_the_folder_above_the_project_is_not_the_one_above_the_worktree(repo, tree):
    """The config of ``~/work`` says nothing of what is in ``~/trees``."""
    (repo / "mempalace.yaml").unlink()
    _config(repo.parent, "wing: one\n")
    assert session_wings.config_folder(tree / "docs", "one") == (tree / "docs",) * 2


def test_a_worktree_in_the_folder_of_the_project(repo, mined):
    """Its wing is that of the project then, and the patterns start from the worktree."""
    tree = repo / ".claude/worktrees/two"
    _git(repo, "worktree", "add", "-q", "-b", "two", str(tree))
    assert mined(tree, tree, "store") == {
        "docs/guide.md": "docs",
        "readme.md": "general",
        "wing": "store",
    }
    assert mined(tree / "docs", tree, "store") == {"docs/guide.md": "docs", "wing": "store"}


def test_a_worktree_of_the_home_folder(home, mined):
    """A config in the home folder would speak for every project."""
    _git(home, "init", "-q")
    _write(home / "dots/a.md")
    _git(home, "add", "dots")
    _git(home, "commit", "-qm", "one")
    _config(home, "wing: all\nrooms:\n- name: dots\nexclude_patterns: ['a.md']\n")
    tree = home / "trees/dots"
    _git(home, "worktree", "add", "-q", "-b", "two", str(tree))
    assert mined(tree, tree) == {"dots/a.md": "general", "wing": "dots"}


def test_office_documents_too(repo, tree, monkeypatch, tmp_path):
    (tree / "docs/offer.pdf").write_bytes(b"%PDF-1.4 stub")
    monkeypatch.setattr(format_miner, "_extract_via_markitdown", lambda *a, **k: TEXT)
    rooms = []
    real = format_miner.detect_room
    monkeypatch.setattr(format_miner, "detect_room", lambda *a: rooms.append(real(*a)) or rooms[-1])
    for folder, wing in ((tree, None), (tree / "docs", "one"), (tree / "docs", None)):
        format_miner.mine_formats(str(folder), str(tmp_path / "palace"), wing=wing, dry_run=True)
    assert rooms == ["docs", "docs", "general"]


def test_init_samples_nothing_that_the_mine_leaves_out(repo, tree):
    for top in (repo, tree):
        found = scan_for_detection(str(top.resolve()))
        assert {p.relative_to(top).as_posix() for p in found} == {"docs/guide.md", "readme.md"}
    _config(repo, "{")
    assert scan_for_detection(str(tree)) == []


# ── the session of an agent ─────────────────────────────────────────────


def _wing(source, **more):
    (call,), _ = _through(_call("mempalace_mine", source=source, **more))
    return call["params"]["arguments"].get("wing")


def _names():
    return session_wings.of_this_process().names


def test_the_wing_of_a_session_in_the_worktree(repo, tree, session):
    session(tree)
    assert _wing(".") == _wing("docs") == "one"
    session(tree / "docs")
    assert _wing(".") == "one" and "one" in _names()
    assert _wing(str(repo / "docs")) == "store" and "store" in _names()


def test_a_project_whose_config_names_no_wing(repo, tree, session):
    """There too a session in ``docs`` goes by its folder."""
    _config(repo, ROOMS)
    for top in (repo, tree):
        session(top / "docs")
        assert _wing(".") == "docs"
    assert "one" not in _names()


def test_a_folder_the_project_leaves_out_is_its_own_there_too(repo, tree, session):
    """In the wing of the worktree a mine of it would file nothing."""
    session(tree)
    assert _wing("docs/plans") == "plans"
    assert _wing("docs/plans", mode="convos") == "one"
    session(tree / "docs/plans")
    assert _wing(".") == "plans" and "plans" in _names()


# ── whose worktree it is ────────────────────────────────────────────────


@pytest.fixture
def claims(repo, home):
    """Folders that say they are a worktree of ``shop``, and are not, by how they say it."""
    git = repo / ".git"
    folder = home / "work/zip"

    def make(how):
        shutil.rmtree(folder, ignore_errors=True)
        _write(folder / "docs/guide.md")
        own = folder / "admin"
        if how == "files of its own":
            _write(own / "commondir", f"{git}\n")
            _write(own / "gitdir", f"{folder}/.git\n")
            _write(folder / ".git", "gitdir: admin\n")
        elif how == "the project above it":
            _write(own / "commondir", "../..\n")
            _write(folder / ".git", "gitdir: admin\n")
        elif how == "another worktree":
            _write(folder / ".git", f"gitdir: {git}/worktrees/one\n")
        elif how == "a link to its .git":
            (folder / ".git").symlink_to(home / "trees/one/.git")
        elif how == "the folder of all worktrees":
            _write(git / "worktrees/commondir", "..\n")
            _write(folder / ".git", f"gitdir: {git}/worktrees\n")
        return folder

    return make


HOW = [
    "files of its own",
    "the project above it",
    "another worktree",
    "the folder of all worktrees",
]
HOW.append(pytest.param("a link to its .git", marks=LINKS))


@pytest.mark.parametrize("how", HOW)
def test_a_folder_that_only_says_so(repo, tree, claims, session, mined, how):
    folder = claims(how)
    assert linked_worktree(str(folder)) is None and in_main_checkout(str(folder / "docs")) is None
    session(folder)
    assert "outside the folder" in _refusal(str(repo)) and "outside" in _refusal("../shop/docs")
    assert _mined(".") == str(folder.resolve())
    assert _names() == ("zip",)
    assert hooks_cli.project_folder(str(folder)) == str(folder)
    assert "Config" not in mined(folder, folder)


@pytest.mark.parametrize("how", HOW)
def test_its_word_is_enough_to_store_nothing(repo, tree, claims, session, exclude, how):
    """With ``exclude_projects`` a mistake costs something only when more is stored."""
    folder = claims(how)
    exclude("~/work" if how == "the project above it" else "~/work/shop")
    session(folder)
    assert _refuses()
    assert ExcludedProjects(["~/work/shop/docs"]).holds(folder / "docs") or "above" in how
    shutil.rmtree(folder)
    assert _refuses()
    session(tree)
    assert _refuses()


def test_a_server_that_starts_in_such_a_folder(repo, tree, claims, home):
    """It looks where it is once, as it starts."""
    code = "from mempalace import mcp_session as m; print(len(m._FOLDERS[0]), len(m._CLAIMED[0]))"
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    env["PYTHONPATH"] = str(ROOT)
    for folder, said in ((claims("files of its own"), "1 2"), (tree, "2 2"), (repo, "1 1")):
        done = subprocess.run(
            [sys.executable, "-c", code], cwd=folder, env=env, capture_output=True, text=True
        )
        assert done.stdout.strip() == said, done.stderr[-1000:]


def test_what_git_writes(repo, tree, home):
    assert linked_worktree(str(tree / "docs")) == (str(tree), repo.as_posix())
    assert in_main_checkout(str(tree / "docs")) == str(repo / "docs")
    # With worktree.useRelativePaths, and as Windows writes a path.
    named = repo / ".git/worktrees/one/gitdir"
    for text in (os.path.relpath(tree / ".git", named.parent), str(tree / ".git")):
        for spelling in (text, text.replace("/", "\\")):
            named.write_text(spelling + "\n")
            assert linked_worktree(str(tree))
    wrong = [tree, tree / "x", tree / ".git/x", home / "gone/.git"]
    for text in ("", "\n", *map(str, wrong)):
        named.write_text(text)
        assert linked_worktree(str(tree)) is None
        assert linked_worktree(str(tree), confirmed=False)


def test_a_worktree_that_was_moved_by_hand(repo, tree, home):
    moved = home / "trees/two"
    tree.rename(moved)
    assert linked_worktree(str(moved)) is None
    _git(moved, "worktree", "repair")
    assert linked_worktree(str(moved)) == (str(moved), repo.as_posix())


@LINKS
def test_a_worktree_by_another_name_of_its_folder(repo, tree, home):
    (home / "alias").symlink_to(home / "trees")
    assert linked_worktree(str(home / "alias/one")) == (str(home / "alias/one"), repo.as_posix())


# ── a home folder that is a link ────────────────────────────────────────


@pytest.fixture
def linked_home(home, tmp_path, monkeypatch):
    """``$HOME`` is a link to the folder, as where ``/home`` leads to ``/var/home``."""
    (tmp_path / "users").symlink_to(home)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "users"))
    assert Path.home() != home
    return tmp_path / "users"


@LINKS
def test_the_lookup_stops_there(home, linked_home, session):
    _config(home, "wing: everything\nrooms: []\n")
    (home / "loose/docs").mkdir(parents=True)
    for top in (home, linked_home):
        assert session_wings.is_home(str(top)) and session_wings.is_home(f"{top}/")
        folder = top / "loose/docs"
        assert not session_wings.is_home(str(folder))
        assert session_wings.config_folder(folder, "everything") == (folder,) * 2
        assert list(session_wings.up_to_the_checkout(str(folder))) == [
            str(folder),
            str(folder.parent),
        ]
        assert session_wings.of_folder(str(folder)).names == ("docs",)
        assert session_wings.of_folder(str(top)).names == ()
        assert hooks_cli._workstation_wing() == session_wings.of_folder(str(top), True).names[0]


@LINKS
def test_so_does_the_one_for_the_worktree(home, linked_home, repo, tree):
    """The home folder can be a worktree itself, and not every folder in it is then one."""
    _write(home / ".git", (tree / ".git").read_text())
    (home / "loose").mkdir()
    for top in (home, linked_home):
        assert linked_worktree(str(top / "loose"), confirmed=False) is None
        assert linked_worktree(str(top / "trees/one"))


@LINKS
def test_any_other_name_of_the_home_folder(home, tmp_path):
    (tmp_path / "alias").symlink_to(home)
    assert session_wings.is_home(str(tmp_path / "alias"))
    assert session_wings.is_home(str(home).upper())


def test_what_does_not_say_where_it_is(home, monkeypatch):
    """A folder that nobody could tell is not the home folder, wherever this process runs."""
    monkeypatch.chdir(home)
    assert not any(map(session_wings.is_home, ("", ".", str(home.parent))))


def test_no_answer_names_the_home_folder(repo, tree, session, home):
    session(tree)
    assert str(home) not in json.dumps(_refusal("~/work"))
