"""Where a command looks when it is given no wing. A person at a terminal searches everything, as
always; a search that Claude Code runs, and the wake-up text, which goes into a prompt with nobody
asking, are about the project of the folder.
"""
# ruff: noqa: F811  (the fixtures of the other files)

import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_search_scope import _ask, _words, palace, served  # noqa: F401

from mempalace import cli, mcp_server
from mempalace.layers import MemoryStack

ALL = {"moved", "painted", "lit", "sold", "found", "lost"}
WOKEN = ALL - {"moved"}  # it shows the 15 newest of the 18 drawers


@pytest.fixture
def at(tmp_path, monkeypatch, capsys):
    """Runs a command in a folder below home, as Claude Code does unless told otherwise."""
    for name in ("MEMPALACE_SEARCH_SCOPE", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CLAUDECODE", "1")
    (tmp_path / ".mempalace").mkdir(exist_ok=True)
    (tmp_path / ".mempalace" / "identity.txt").write_text("I am Atlas.")

    def run(folder, *command, marked=True):
        where = tmp_path / folder
        where.mkdir(parents=True, exist_ok=True)
        if marked and where != tmp_path:
            (where / ".git").mkdir(exist_ok=True)
        monkeypatch.chdir(where)
        monkeypatch.setattr(sys, "argv", ["mempalace", *command])
        run.code = 0
        try:
            cli.main()
        except SystemExit as exc:
            run.code = exc.code or 0
        run.out, run.err = capsys.readouterr()
        return _words(run.out)

    return run


SEARCH = ("search", "harbour lantern", "--results", "50")


def test_a_search_of_an_agent_looks_in_the_project(palace, at):
    assert at("work/shop-site", *SEARCH) == {"moved", "painted"}
    first = next(line for line in at.out.splitlines() if line.strip())
    assert "shop_site" in first and "--wing '*'" in first
    assert at.code == 0


def test_a_person_searches_everything(palace, at, monkeypatch):
    monkeypatch.delenv("CLAUDECODE")
    assert at("work/shop-site", *SEARCH) == ALL
    assert "--wing '*'" not in at.out


@pytest.mark.parametrize("agent", [True, False])
@pytest.mark.parametrize("given, found", [("*", ALL), (" * ", ALL), ("billing", {"sold"})])
def test_the_wing_it_is_given_counts(palace, at, monkeypatch, given, found, agent):
    if not agent:
        monkeypatch.delenv("CLAUDECODE")
    assert at("work/shop-site", *SEARCH, "--wing", given) == found
    assert "searches every wing" not in at.out


def test_a_blank_wing_is_none(palace, at):
    assert at("work/shop-site", *SEARCH, "--wing", " ") == {"moved", "painted"}


def test_with_the_setting_on_all_it_searches_everything(palace, at, monkeypatch):
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    assert at("work/shop-site", *SEARCH) == ALL
    assert at("work/shop-site", *SEARCH, "--wing", "*") == ALL


def test_each_wing_of_the_project_has_its_part(palace, at, tmp_path):
    (tmp_path / "work/shop-site").mkdir(parents=True)
    (tmp_path / "work/shop-site/mempalace.yaml").write_text("wing: feat_x\n")
    assert at("work/shop-site", *SEARCH) == {"moved", "painted", "lit"}
    assert at.out.index("Wing: shop_site") < at.out.index("Wing: feat_x")
    assert at.out.count("searches every wing") == 1


def test_a_wing_with_nothing_in_it_is_not_searched(palace, at, tmp_path):
    (tmp_path / "work/shop-site").mkdir(parents=True)
    (tmp_path / "work/shop-site/mempalace.yaml").write_text("wing: nothing_yet\n")
    at("work/shop-site", *SEARCH)
    assert "nothing_yet" not in at.out and at.out.count("Results for") == 1


def test_a_folder_deeper_in_the_project_is_the_project(palace, at):
    """The shell of an agent goes into folders, and does not say where the session began."""
    assert at("shop-site/tools/lib", *SEARCH) == {"moved", "painted"}
    assert "shop_site" in at.out


def test_but_never_the_home_folder(palace, at, tmp_path, monkeypatch):
    home = tmp_path / "shop_site" / "billing"  # each has a wing of its name
    home.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    assert at("shop_site/billing/work/new", *SEARCH) == set()
    assert at.code == 1


@pytest.mark.parametrize("folder", ["", "work/new"], ids=["home", "a new project"])
def test_with_no_such_wing_it_says_so_and_searches_nothing(palace, at, folder):
    assert at(folder, *SEARCH) == set()
    assert at.code == 1 and "nothing was searched" in at.err and "--wing '*'" in at.err
    assert "shop_site" in at.err and "billing" in at.err


def test_the_names_it_gives_hold_no_secret(served, at, monkeypatch):
    """An old palace can have one in the name of a wing."""
    from _old_palace import _token

    from mempalace.search_util import _known_wings_cache

    token = _token()
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    col = mcp_server._get_collection(create=True)
    col.add(ids=["d"], documents=["A line."], metadatas=[{"wing": token, "room": "r"}])
    _known_wings_cache.clear()
    at("work/new", *SEARCH)
    assert at.code == 1 and "redacted" in at.err and token not in at.err


def test_through_a_hub_it_is_a_call_for_each_wing(palace, at, tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(
        cli, "_forward_search_to_hub", lambda args, path: asked.append(args.wing) or True
    )
    (tmp_path / "work/shop-site").mkdir(parents=True)
    (tmp_path / "work/shop-site/mempalace.yaml").write_text("wing: feat_x\n")
    at("work/shop-site", *SEARCH)
    at("work/shop-site", *SEARCH, "--wing", "*")
    assert asked == ["shop_site", "feat_x", None]


def test_a_project_named_api_is_not_the_wing_of_all(palace, at):
    assert at("work/api", *SEARCH) == {"found"}
    assert "Wing: api\n" in at.out and "=api" not in at.out
    assert at("work/api", *SEARCH, "--wing", "api") == {"found", "lost"}


def test_the_hallways_too(palace, at, monkeypatch):
    from mempalace import hallways

    monkeypatch.setattr(
        hallways,
        "list_hallways",
        lambda wing=None, config=None: [
            {"label": f"in {w}", "co_occurrence_count": n}
            for n, w in enumerate(("shop_site", "billing"))
            if wing in (None, w)
        ],
    )
    at("work/shop-site", "hallways")
    assert "in shop_site" in at.out and "in billing" not in at.out and "--wing '*'" in at.out
    at("work/shop-site", "hallways", "--wing", "*")
    assert "in shop_site" in at.out and "in billing" in at.out
    monkeypatch.delenv("CLAUDECODE")
    at("work/shop-site", "hallways")
    assert "in billing" in at.out


def test_the_hallways_go_by_the_plain_name(palace, at, monkeypatch):
    """There a wing is matched by its name alone, so nothing has to be left out."""
    from mempalace import hallways

    asked = []
    monkeypatch.setattr(hallways, "list_hallways", lambda wing, config: asked.append(wing) or [])
    at("work/api", "hallways")
    assert asked == ["api"]


def test_a_star_rebuilds_the_hallways_of_every_wing(palace, at, monkeypatch):
    from mempalace import hallways

    done = []
    monkeypatch.setattr(
        hallways, "compute_hallways_for_wing", lambda wing, **more: done.append(wing) or []
    )
    at("work/shop-site", "hallways", "--rebuild", "--wing", "*")
    assert {"shop_site", "billing"} <= set(done) and "*" not in done
    done.clear()
    at("work/shop-site", "hallways", "--rebuild", "--wing", "billing")
    assert done == ["billing"]


# ── the wake-up text ────────────────────────────────────────────────────


@pytest.mark.parametrize("agent", [True, False])
@pytest.mark.parametrize("wing", [(), ("--wing", ""), ("--wing", "  ")])
def test_wake_up_is_about_the_project(palace, at, monkeypatch, wing, agent):
    """Also when a person runs it: what it prints is for a prompt."""
    if not agent:
        monkeypatch.delenv("CLAUDECODE")
    assert at("work/shop-site", "wake-up", *wing) == {"moved", "painted"}
    assert "I am Atlas." in at.out


def test_wake_up_on_what_it_is_given(palace, at, monkeypatch):
    assert at("work/shop-site", "wake-up", "--wing", "*") == WOKEN
    assert at("work/shop-site", "wake-up", "--wing", "billing") == {"sold"}
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    assert at("work/shop-site", "wake-up") == WOKEN


def test_wake_up_has_every_wing_of_the_project_in_one_text(palace, at, tmp_path):
    (tmp_path / "work/shop-site").mkdir(parents=True)
    (tmp_path / "work/shop-site/mempalace.yaml").write_text("wing: feat_x\n")
    assert at("work/shop-site", "wake-up") == {"moved", "painted", "lit"}
    assert at.out.count("## L1") == 1
    assert at("work/api", "wake-up") == {"found"}


@pytest.mark.parametrize(
    "folder, yaml, said",
    [
        ("work/shop-site", "wing: Billing Service\n", "shop_site, Billing Service"),
        ("work/api", None, "api"),
        ("", None, "none"),
    ],
)
def test_wake_up_says_whose_it_is(served, at, tmp_path, folder, yaml, said):
    """Beside the text and not in it, which goes into a prompt. The plugin of DSH reads it."""
    if yaml:
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "mempalace.yaml").write_text(yaml)
    at(folder, "wake-up")
    line = f"Wings of this folder's project: {said}. --wing '*' is every wing."
    assert line in at.err.splitlines() and "Wings of" not in at.out


def test_but_not_when_it_is_told(served, at, monkeypatch):
    for wing in ("*", "billing"):
        at("work/shop-site", "wake-up", "--wing", wing)
        assert "Wings of" not in at.err + at.out
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    at("work/shop-site", "wake-up")
    assert "Wings of" not in at.err + at.out


def test_wake_up_in_no_project_is_the_identity_and_why(palace, at):
    assert at("", "wake-up") == set()
    assert at.code == 0 and "I am Atlas." in at.out
    (why,) = [line for line in at.out.splitlines() if line.startswith("## L1")]
    assert "no project" in why and "--wing '*'" in why


def test_wake_up_where_nothing_is_stored(palace, at):
    """Not of the folders above, as a search does: nobody would see that it did."""
    assert at("shop-site/tools", "wake-up", marked=False) == set()
    assert at.code == 0 and "I am Atlas." in at.out
    assert "No memories yet" in at.out and "tools" in at.out


def test_wake_up_without_a_palace_says_that(served, at):
    at("", "wake-up")
    assert "No palace found" in at.out


def test_the_library_gives_what_it_is_asked(palace, at):
    at("work/shop-site", "wake-up")
    assert _words(MemoryStack().wake_up()) == WOKEN
    assert _words(MemoryStack().wake_up(wing="billing")) == {"sold"}


@pytest.mark.parametrize(
    "wing, found",
    [((), {"moved", "painted"}), (("--wing=",), {"moved", "painted"}), (("--wing=*",), WOKEN)],
)
def test_the_other_command_for_it(palace, at, tmp_path, wing, found):
    at("work/shop-site", "wake-up")
    command = [sys.executable, "-m", "mempalace.layers", "wake-up", *wing]
    env = {**os.environ, "MEMPALACE_PALACE_PATH": str(tmp_path / "palace")}
    env["PYTHONPATH"] = str(Path(mcp_server.__file__).parents[2])  # cli.main() drops it
    done = subprocess.run(command, capture_output=True, text=True, env=env)
    assert _words(done.stdout) == found, done.stderr


def test_a_palace_that_is_no_chroma_one(at, tmp_path, monkeypatch):
    """The names of the wings come another way, and the rule is the same."""
    from mempalace.palace import get_collection

    monkeypatch.setenv("MEMPALACE_BACKEND", "sqlite_exact")
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(tmp_path / "other"))
    col = get_collection(str(tmp_path / "other"), create=True)
    rows = {
        "shop_site": "The harbour lantern was moved.",
        "billing": "The harbour lantern was sold.",
    }
    col.add(
        ids=list(rows),
        documents=list(rows.values()),
        metadatas=[{"wing": w, "room": "r", "filed_at": "2026-10-01"} for w in rows],
    )
    assert at("work/shop-site", *SEARCH) == {"moved"}
    assert at("work/shop-site", "wake-up") == {"moved"}
    assert at("work/new", *SEARCH) == set()
    assert at.code == 1 and "billing" in at.err
