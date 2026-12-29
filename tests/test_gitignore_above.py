"""A mine of a folder in a checkout leaves out what git ignores by the rules above that folder too.

A scan of ``repo/docs`` read the ``.gitignore`` of ``docs`` and below. So a file that the one of
``repo`` ignores was stored by a mine of ``docs``, and left out by a mine of ``repo``.
"""

import os
from pathlib import Path

import pytest

from mempalace.miner import left_out, mine, scan_project

FILES = (
    "docs/guide.md",
    "docs/private.md",
    "docs/plans/next.md",
    "docs/plans/my.local.md",
    "src/a.md",
)
DOCS = {name for name in FILES if name.startswith("docs/")}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    home = (tmp_path / "home").resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    repo = home / "work/repo"
    for name in FILES:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("The heron counted nine boats before the tide went out. " * 9)
    (repo / ".git/info").mkdir(parents=True)
    return repo


def _ignore(folder, *rules, file=".gitignore"):
    (folder / file).write_text("\n".join(rules) + "\n")


def _scan(repo, folder=".", **more):
    return {path.relative_to(repo).as_posix() for path in scan_project(str(repo / folder), **more)}


# ── as a mine of the whole checkout ─────────────────────────────────────


@pytest.mark.parametrize("folder", ["docs", "docs/plans"])
@pytest.mark.parametrize(
    "rules",
    [
        ("private.md", "*.local.md"),
        ("docs/private.md",),
        ("/docs/plans/my.local.md",),
        ("docs/**/*.local.md",),
        ("*.md", "!guide.md", "!next.md"),
        ("docs/*", "!docs/guide.md", "!docs/plans/"),
        ("/private.md", "src/"),  # not about the folder
    ],
)
def test_it_leaves_out_what_a_mine_of_the_checkout_does(repo, folder, rules):
    _ignore(repo, *rules)
    whole = {name for name in _scan(repo) if name.startswith(f"{folder}/")}
    assert whole
    assert _scan(repo, folder) == whole


def test_the_nearest_rule_wins(repo):
    _ignore(repo, "*.local.md", "next.md")
    _ignore(repo / "docs", "!my.local.md")
    assert _scan(repo, "docs/plans") == {"docs/plans/my.local.md"}
    _ignore(repo / "docs/plans", "my.local.md", "!next.md")
    assert _scan(repo, "docs/plans") == {"docs/plans/next.md"}


def test_the_exclude_file_of_the_checkout(repo):
    _ignore(repo / ".git/info", "private.md", "next.md", file="exclude")
    assert _scan(repo, "docs") == {"docs/guide.md", "docs/plans/my.local.md"}
    _ignore(repo, "!next.md")
    assert _scan(repo, "docs/plans") == {"docs/plans/next.md", "docs/plans/my.local.md"}


def test_the_exclude_file_of_a_linked_worktree(repo, tmp_path):
    _ignore(repo / ".git/info", "docs/private.md", file="exclude")
    (repo / ".git/worktrees/one").mkdir(parents=True)
    (repo / ".git/worktrees/one/commondir").write_text("../..\n")
    tree = repo.parent / "one"
    (tree / "docs").mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {repo / '.git/worktrees/one'}\n")
    for name in ("docs/guide.md", "docs/private.md"):
        (tree / name).write_text("The heron")
    assert _scan(tree, "docs") == {"docs/guide.md"}


# ── a folder that git ignores ───────────────────────────────────────────


@pytest.mark.parametrize(
    "rules",
    [
        ("docs/",),
        ("docs",),
        ("/docs/",),
        ("d*s/",),
        ("*",),
        ("docs/*",),
        ("docs/**",),
        ("docs/*", "!docs/.gitkeep"),
        ("docs/", "!docs/guide.md"),  # git does not go into the folder, so this says nothing
    ],
)
def test_what_someone_asks_for_is_mined(repo, rules):
    (repo / "docs/.gitkeep").touch()
    _ignore(repo, *rules)
    assert not DOCS & _scan(repo)
    assert _scan(repo, "docs") == DOCS
    assert _scan(repo, "docs/plans") == {"docs/plans/next.md", "docs/plans/my.local.md"}


@pytest.mark.parametrize("rule", ["docs/", "docs/*", "*"])
def test_but_not_the_files_that_another_rule_is_about(repo, rule):
    _ignore(repo, rule, "*.local.md", "/docs/private.md")
    assert _scan(repo, "docs") == {"docs/guide.md", "docs/plans/next.md"}
    _ignore(repo, "*.local.md", "/docs/private.md", rule)
    assert _scan(repo, "docs") == {"docs/guide.md", "docs/plans/next.md"}


def test_nor_the_folders_in_it(repo):
    _ignore(repo, "docs/", "docs/*/")
    assert _scan(repo, "docs") == {"docs/guide.md", "docs/private.md"}


def test_an_ignored_folder_with_an_exception_in_it(repo):
    _ignore(repo, "docs/", "!docs/plans/")
    assert _scan(repo) == {"src/a.md"}
    assert _scan(repo, "docs/plans") == {"docs/plans/next.md", "docs/plans/my.local.md"}


def test_a_folder_with_a_part_that_git_takes(repo):
    """Someone wrote down what of the folder may be seen."""
    _ignore(repo, "docs/*", "!docs/guide.md")
    assert _scan(repo, "docs") == {"docs/guide.md"}


def test_a_rule_for_the_files_a_folder_happens_to_hold(repo):
    _ignore(repo, "next.md", "*.local.md")
    assert _scan(repo, "docs/plans") == set()


def test_a_folder_is_walked_once(repo, monkeypatch):
    """The files of a large one take a while to look at."""
    walked = []
    walk = os.walk
    monkeypatch.setattr(os, "walk", lambda top, *more, **named: walked.append(top) or walk(top))
    _ignore(repo, "private.md")
    assert len(_scan(repo, "docs")) == 3
    _ignore(repo, "docs/")
    assert len(_scan(repo, "docs")) == 4
    assert walked == [repo / "docs"] * 2


def test_a_link_is_reported_once(repo, capsys):
    try:
        (repo / "docs/link.md").symlink_to(repo / "src/a.md")
    except OSError:
        pytest.skip("no links here")
    _ignore(repo, "docs/*", "!docs/link.md")  # git takes only the link, and a mine takes no links
    assert _scan(repo, "docs") == DOCS
    assert capsys.readouterr().err.count("SKIP: link.md") == 1


# ── how far up ──────────────────────────────────────────────────────────


def test_not_from_above_the_checkout(repo):
    _ignore(repo.parent, "*.md")
    assert _scan(repo, "docs") == DOCS
    _ignore(repo, "docs/private.md")
    (repo / "docs/.git").mkdir()  # a checkout in the checkout
    assert _scan(repo, "docs") == DOCS
    assert _scan(repo, "docs/plans") == {"docs/plans/next.md", "docs/plans/my.local.md"}


def test_in_no_checkout_there_are_no_rules_above(repo):
    _ignore(repo, "private.md")
    (repo / ".git/info").rmdir()
    (repo / ".git").rmdir()
    assert _scan(repo, "docs") == DOCS


def test_a_home_folder_in_git_says_nothing_about_projects(repo):
    """Dotfiles are kept so, with a rule that ignores the rest of the home folder."""
    (repo / ".git/info").rmdir()
    (repo / ".git").rmdir()
    (Path.home() / ".git").mkdir()
    _ignore(Path.home(), "private.md", ".cache/")
    assert _scan(repo, "docs") == DOCS


@pytest.mark.parametrize("git", [False, True], ids=["", "in git"])
def test_the_home_folder_itself(repo, git):
    """Nothing is above it that could count."""
    if git:
        (Path.home() / ".git").mkdir()
    _ignore(Path.home(), "private.md")
    _ignore(Path.home().parent, "guide.md")
    found = {path.relative_to(repo).as_posix() for path in scan_project(str(Path.home()))}
    assert found == set(FILES) - {"docs/private.md"}


# ── what goes past the rules ────────────────────────────────────────────


def test_without_gitignore_none_of_them_count(repo):
    _ignore(repo, "private.md", "*.local.md")
    assert _scan(repo, "docs", respect_gitignore=False) == DOCS


def test_a_file_asked_for_by_name(repo):
    _ignore(repo, "private.md", "*.local.md")
    found = _scan(repo, "docs", include_ignored=["private.md"])
    assert found == {"docs/guide.md", "docs/private.md", "docs/plans/next.md"}


# ── where the scan is used ──────────────────────────────────────────────


def test_a_mine_says_how_many_files_it_takes(repo, tmp_path, capsys):
    _ignore(repo, "private.md", "*.local.md")
    for respect, files in ((True, 2), (False, 4)):
        mine(str(repo / "docs"), str(tmp_path / "palace"), dry_run=True, respect_gitignore=respect)
        assert f"Files:   {files}\n" in capsys.readouterr().out


def test_an_ignored_file_does_not_make_a_folder_part_of_the_project(repo):
    _ignore(repo, "guide.md")
    patterns = ["docs/*", "!docs/guide.md"]
    assert left_out(repo, patterns, repo / "docs") == repo / "docs"
