"""Where a mine of an agent files what it reads: in the project, also when the source is a folder in it.

A mine takes the folder it is given for a project. So ``docs`` of ``shop`` became the wing ``docs``,
with the ``docs`` of every other project, where a search of ``shop`` does not look. A later mine of
all of ``shop`` left it there, since the files were stored.

The server of the session knows the project, and sends its wing. The miner, which may run in a hub
that knows no session, finds the ``mempalace.yaml`` of the project with that wing above the source.
"""
# ruff: noqa: F811  (the fixtures of the other files)

import json
import sqlite3
import sys

import pytest
from test_exclude_projects import home  # noqa: F401
from test_exclude_projects_mcp import _call, _worktree, session  # noqa: F401
from test_session_mine import (  # noqa: F401
    LINKS,
    NOWHERE,
    _Hub,
    _through,
    every_route,
    hub_or_none,
    nowhere,
    roots,
    shop,
    work,
)
from test_source_of_drawer import served  # noqa: F401

from mempalace import mcp_server, mcp_session
from mempalace.session_wings import of_this_process

TEXT = "The lantern of {0} was moved before the winter, and nobody asked why. " * 8


def _names(folder, text):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "mempalace.yaml").write_text(text)


def _wing(source, **more):
    """The wing the storage is told to file ``source`` in."""
    (call,), _ = _through(_call("mempalace_mine", source=source, **more))
    return call["params"]["arguments"].get("wing")


# ── which wing ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", ["projects", "convos", "extract"])
@pytest.mark.parametrize("source", [".", "docs", "docs/api/v2", "~/work/shop/docs", "docs/a.jsonl"])
def test_a_folder_of_the_project_is_filed_in_the_project(shop, source, mode):
    assert _wing(source, mode=mode) == "shop"


def test_under_the_name_its_config_gives_it(shop):
    _names(shop, "wing: Billing Service\n")
    assert _wing(".") == _wing("docs") == "Billing Service"


@pytest.mark.parametrize("wing", [None, "", "  "])
def test_a_wing_that_says_nothing_is_none(shop, wing):
    assert _wing("docs", wing=wing) == "shop"


@pytest.mark.parametrize("wing", ["ideas", "docs", 5])
def test_the_wing_the_agent_names_stays(shop, wing):
    assert _wing("docs", wing=wing) == wing


def test_a_folder_with_a_config_of_its_own(shop):
    """What someone wrote down counts, for that folder and what is in it."""
    _names(shop, "wing: store\n")
    _names(shop / "docs/api", "wing: payments\n")
    (shop / "docs/api/v2").mkdir()
    assert _wing("docs/api") == _wing("docs/api/v2") == "payments"
    assert _wing("docs") == "store"


@pytest.mark.parametrize("text", ["rooms: []\n", "", "wing:\n", "wing: [a]\n", "- wing\n", "{"])
def test_a_config_that_names_no_wing_makes_no_project(shop, text):
    _names(shop / "docs", text)
    assert _wing("docs") == "shop"
    _names(shop, text)
    assert _wing("docs") == "shop"


def test_another_checkout_in_the_folder_is_part_of_it(shop):
    """As a repository that was cloned into the folder of the work on it."""
    (shop / "docs/.git").mkdir()
    assert _wing("docs") == "shop"


def test_a_session_in_a_folder_of_the_project(work, session):
    """The config of the project says which project it is. Without one the session goes by its own
    folder, as its hooks and its searches do."""
    (work / "shop/.git").mkdir()
    (work / "shop/docs/api").mkdir()
    session(work / "shop/docs")
    assert _wing(".") == _wing("api") == "docs"
    _names(work / "shop", "wing: store\n")
    assert _wing(".") == _wing("api") == "store"


def test_a_config_above_the_checkout_speaks_for_another(work, session):
    (work / "shop/.git").mkdir()
    _names(work, "wing: everything\n")
    session(work / "shop")
    assert _wing("docs") == "shop"


def test_a_worktree_and_its_main_checkout(work, session, tmp_path):
    tree = _worktree(work / "shop", tmp_path / "trees" / "one")
    session(tree)
    assert _wing(".") == _wing("deep") == "one"
    assert _wing("~/work/shop/docs") == "shop"


def test_a_folder_with_the_worktree_of_the_session_in_it(work, session):
    session(_worktree(work / "shop", work / "shop/.claude/worktrees/one"))
    assert _wing("deep") == "one"
    assert _wing("~/work/shop/.claude") == _wing("~/work/shop") == "shop"


@LINKS
def test_a_session_in_a_folder_that_is_a_link(work, session, home):
    (home / "alias").symlink_to(work / "shop")
    session(home / "alias")
    assert _wing(".") == _wing("docs") == "shop"


def test_a_name_that_leaves_nothing(work, session):
    (work / "+++/docs").mkdir(parents=True)
    session(work / "+++")
    assert _wing(".") == _wing("docs") == "project"  # what a mine calls it


@pytest.mark.parametrize("nowhere", NOWHERE, indirect=True)
def test_in_no_project_the_folder_is_the_project(nowhere, roots, home):
    roots(home / "work")
    for source in ("~/work/shop", "~/work/shop/docs"):
        (call,), _ = _through(_call("mempalace_mine", source=source))
        assert set(call["params"]["arguments"]) == {"source"}


def test_sync_is_left_alone(shop):
    (call,), _ = _through(_call("mempalace_sync", project_dir="docs"))
    assert "wing" not in call["params"]["arguments"]


@pytest.mark.parametrize("config", [None, "wing: Billing Service\n", "rooms: []\n"])
@pytest.mark.parametrize("folder", ["shop", "shop/docs"])
@pytest.mark.parametrize("source", [".", "api"])
def test_a_search_with_no_wing_looks_there(work, session, config, folder, source):
    (work / "shop/.git").mkdir()
    for name in ("shop/api", "shop/docs/api"):
        (work / name).mkdir()
    if config:
        _names(work / "shop", config)
    session(work / folder)
    assert of_this_process().holds(_wing(source))


# ── a folder that the project leaves out ────────────────────────────────


def _leaves_out(folder, *patterns, wing="store"):
    """As a repository leaves out ``packages/foo/`` when ``foo`` is mined on its own."""
    lines = "".join(f"- {json.dumps(pattern)}\n" for pattern in patterns)
    _names(folder, f"wing: {wing}\nexclude_patterns:\n{lines}")


@pytest.fixture
def parts(shop):
    for name in ("docs/api/v2", "docs/plans"):
        (shop / name).mkdir(parents=True)
        (shop / name / "note.md").write_text(TEXT.format(name))
    (shop / "docs/guide.md").write_text(TEXT.format("the guide"))
    return shop


@pytest.mark.parametrize("pattern", ["docs/api/", "docs/api", "/docs/api/", "api/", "docs/a*"])
def test_a_folder_the_project_leaves_out_is_its_own(parts, pattern):
    """In the wing of the project all its files would be left out, and nothing filed."""
    _leaves_out(parts, pattern)
    assert _wing("docs/api") == "api"
    assert _wing("docs/api/v2") == "api"  # a part of the same, as ``docs`` is of ``shop``
    assert _wing("docs") == _wing("docs/plans") == _wing(".") == "store"


@pytest.mark.parametrize("pattern", ["docs/*", "docs/**"])
def test_so_is_one_with_everything_in_it_left_out(parts, pattern):
    _leaves_out(parts, pattern)
    assert _wing("docs") == "docs"
    assert _wing(".") == "store"


def test_not_one_that_the_project_takes_a_part_of(parts):
    _leaves_out(parts, "docs/*", "!docs/guide.md")
    assert _wing("docs") == "store"
    _leaves_out(parts, "note.md")  # says which files, and not which folder
    assert _wing("docs/plans") == "store"


@pytest.mark.parametrize("patterns", [("docs/", "!docs/guide.md"), ("docs/", "!docs/plans/")])
def test_an_exception_in_a_folder_that_no_mine_goes_into(parts, patterns):
    _leaves_out(parts, *patterns)
    assert _wing("docs") == _wing("docs/plans") == "docs"


def test_one_pattern_can_stand_alone(parts):
    _names(parts, "exclude_patterns: docs/api/\n")
    assert _wing("docs/api") == "api"
    assert _wing("docs") == "shop"


@pytest.mark.parametrize(
    "text",
    [
        "wing: store\nexclude_patterns: {docs: api}\n",
        "wing: store\nexclude_patterns: [[docs/api/], {docs/api/: 1}]\n",
        "wing: store\nexclude_patterns:\n",
        "exclude_patterns: [docs/api/\n",
    ],
)
def test_patterns_that_nobody_can_read_leave_nothing_out(parts, text):
    _names(parts, text)
    assert _wing("docs/api") == ("store" if text.startswith("wing") else "shop")


@pytest.mark.parametrize("mode", ["convos", "extract"])
def test_the_patterns_are_not_for_the_other_modes(parts, mode):
    """Those file all of ``docs/api``, so a project can leave its chats out of its own mines."""
    _leaves_out(parts, "docs/api/")
    assert _wing("docs/api", mode=mode) == "store"
    assert _wing("docs/api", mode="projects") == _wing("docs/api", mode=None) == "api"


def test_a_wing_or_a_config_of_its_own_comes_first(parts):
    _leaves_out(parts, "docs/api/")
    assert _wing("docs/api", wing="store") == "store"
    _names(parts / "docs/api", "wing: payments\n")
    assert _wing("docs/api") == _wing("docs/api/v2") == "payments"


@pytest.mark.parametrize("folder", ["docs/api", "docs/api/v2"])
def test_a_session_in_a_folder_the_project_leaves_out(parts, session, folder):
    """It goes by that folder, as its hooks and its searches do."""
    (parts / ".git").mkdir()
    (parts / "docs/api/v2/deep").mkdir()
    _leaves_out(parts, "docs/api/")
    session(parts / folder)
    assert _wing(".") == folder.rpartition("/")[2]
    assert of_this_process().holds(_wing("."))
    assert _wing("deep" if folder.endswith("v2") else "v2") == _wing(".")


def test_the_miner_is_not_loaded_for_a_project_without_patterns(shop, monkeypatch):
    monkeypatch.setitem(sys.modules, "mempalace.miner", None)  # an import of it raises
    _names(shop, "wing: store\n")
    assert _wing("docs") == "store"


# ── what the agent is told ──────────────────────────────────────────────


@pytest.fixture
def scope(monkeypatch):
    """The session looks in its own project by default, as outside the test suite."""
    monkeypatch.delenv("MEMPALACE_SEARCH_SCOPE", raising=False)

    def take():
        monkeypatch.setattr(mcp_session, "_SCOPE", mcp_session.Scope(of_this_process()))

    return take


def _told(**arguments):
    """The note beside the answer of a real mine, or None."""
    answer = mcp_session.scoped(_call("mempalace_mine", **arguments), mcp_server.handle_request)
    result, *more = [json.loads(block["text"]) for block in answer["result"]["content"]]
    assert result["success"] is True, result
    return next((said for said in more if "outside_this_project" in said), None)


def test_it_is_told_when_a_search_does_not_look_there(shop, served, scope):
    _names(shop / "docs/api", "wing: payments\n")
    scope()
    assert _told(source="docs") is None
    assert _told(source=".") is None
    said = _told(source="docs/api")
    assert said["outside_this_project"] == ["payments"] and "no wing" in said["note"]
    assert _told(source="docs", wing="ideas")["outside_this_project"] == ["ideas"]
    assert _told(source="docs", wing="ideas", dry_run=True) is None  # nothing was filed
    _leaves_out(shop, "docs/plans/")
    (shop / "docs/plans").mkdir()
    assert _told(source="docs/plans")["outside_this_project"] == ["plans"]


# ── what is stored ──────────────────────────────────────────────────────


def _stored(tmp_path):
    """The wing and the room of each file in the palace."""
    db = sqlite3.connect(f"file:{tmp_path / 'palace/chroma.sqlite3'}?mode=ro", uri=True)
    try:
        query = "SELECT id, key, string_value FROM embedding_metadata"
        rows = {}
        for number, key, value in db.execute(query):
            rows.setdefault(number, {})[key] = value
    finally:
        db.close()
    return {
        row["source_file"].replace("\\", "/").split("/work/")[-1]: (row["wing"], row["room"])
        for row in rows.values()
        if row.get("source_file")
    }


ROOMS = "rooms:\n- name: docs\n- name: src\n- name: general\n"


@pytest.fixture
def files(shop):
    (shop / "src").mkdir()
    (shop / "docs/guide.md").write_text(TEXT.format("the guide"))
    (shop / "src/main.md").write_text(TEXT.format("the source"))
    return shop


@pytest.mark.parametrize("config, room", [("wing: store\n" + ROOMS, "docs"), (None, "general")])
@hub_or_none
@every_route
def test_every_route_files_it_as_a_mine_of_the_project_does(
    files, served, home, tmp_path, monkeypatch, route, live, config, room
):
    if config:
        _names(files, config)
    wing = "store" if config else "shop"
    hub = _Hub(home / "private") if live else None
    for source in ("docs", "."):
        answer = route(hub, monkeypatch, _call("mempalace_mine", source=source))
        assert '\\"success\\": true' in json.dumps(answer), answer
        assert _stored(tmp_path)["shop/docs/guide.md"] == (wing, room)
    other = "src" if config else "general"
    assert _stored(tmp_path)["shop/src/main.md"] == (wing, other)


@hub_or_none
@every_route
def test_every_route_files_what_the_project_leaves_out(
    parts, served, home, tmp_path, monkeypatch, route, live
):
    _leaves_out(parts, "docs/api/")
    hub = _Hub(home / "private") if live else None
    for source in ("docs/api", "."):
        answer = route(hub, monkeypatch, _call("mempalace_mine", source=source))
        assert '\\"success\\": true' in json.dumps(answer), answer
    assert _stored(tmp_path) == {
        "shop/docs/api/v2/note.md": ("api", "general"),
        "shop/docs/plans/note.md": ("store", "general"),
        "shop/docs/guide.md": ("store", "general"),
    }


def test_two_projects_do_not_share_it(work, session, served, tmp_path):
    for name in ("shop", "other"):
        (work / name / "docs").mkdir(exist_ok=True)
        (work / name / "docs/guide.md").write_text(TEXT.format(name))
        session(work / name)
        mcp_session.scoped(_call("mempalace_mine", source="docs"), mcp_server.handle_request)
    assert _stored(tmp_path) == {
        "shop/docs/guide.md": ("shop", "general"),
        "other/docs/guide.md": ("other", "general"),
    }


# ── what the tool list says ─────────────────────────────────────────────


@hub_or_none
@every_route
def test_the_tool_list_says_so(shop, served, home, monkeypatch, route, live):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    listed = route(_Hub(home) if live else None, monkeypatch, request)["result"]["tools"]
    tools = {tool["name"]: tool["inputSchema"]["properties"] for tool in listed}
    if "palace_exec" in tools:
        said = tools["palace_exec"]["source"]["description"]
    else:
        said = tools["mempalace_mine"]["wing"]["description"]
        assert "source directory name" not in said
    assert "that of the project this session is in" in said
