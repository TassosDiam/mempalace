"""A search that names no wing looks in the wings of the project the session is in, and ``wing="*"``
in all of them. The server of the session decides, because a hub serves every session and cannot tell
them apart; so everything here also holds with a hub of an older version.
"""
# ruff: noqa: F811  (the fixture of the other file)

import json
import os
import re
import shutil
import subprocess
import sys

import pytest
from test_source_of_drawer import _answer, _ask, served  # noqa: F401

from mempalace import mcp_light_server as light, mcp_proxy, mcp_server, mcp_session
from mempalace.config import MempalaceConfig
from mempalace.hub_client import HubClient
from mempalace.session_scope import Scope
from mempalace.session_wings import SessionWings, of_folder, of_this_process


@pytest.fixture(autouse=True)
def _as_a_session_is(monkeypatch):
    """The suite asks for every wing; here the setting is what it is by default."""
    monkeypatch.delenv("MEMPALACE_SEARCH_SCOPE")


def _request(name, arguments):
    params = {"name": name, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


LANTERN = "The harbour lantern was {} near the old stone bridge."


_FILLED = {}


def _filled(fill, folder, factory):
    """What ``fill`` stores, in the palace of this test. It is stored once, and copied after that."""
    skip = shutil.ignore_patterns("kg.sqlite3*")
    if fill not in _FILLED:
        fill()
        kept = factory.mktemp("filled") / "all"
        shutil.copytree(folder, kept, ignore=skip)
        _FILLED[fill] = kept
    else:
        shutil.copytree(_FILLED[fill], folder, dirs_exist_ok=True)


@pytest.fixture
def palace(served, tmp_path, tmp_path_factory):
    """Drawers, tunnels and diaries of a project, of another one, and in the wings all share."""
    _filled(_two_projects, tmp_path, tmp_path_factory)


def _two_projects():
    for wing, word in (
        ("shop_site", "moved"),
        ("wing_shop_site", "painted"),
        ("feat_x", "lit"),
        ("billing", "sold"),
        ("api", "found"),
        ("wing_api", "lost"),
    ):
        _ask("mempalace_add_drawer", wing=wing, room=f"room-{word}", content=LANTERN.format(word))
        _ask("mempalace_add_drawer", wing=wing, room="bridge", content=f"A bridge of {word} stone.")
        _ask("mempalace_diary_write", agent_name="claude", entry=f"It was {word}.", wing=wing)
    for wing, word in (("shop_site", "moved"), ("billing", "sold")):
        _ask(
            "mempalace_create_tunnel",
            source_wing=wing,
            source_room=f"room-{word}",
            target_wing="wing_api",
            target_room="room-lost",
        )


# ── the setting ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "stored, env, scope",
    [
        (None, None, "project"),
        ("all", None, "all"),
        ("project", "all", "all"),
        ("all", "project", "project"),
        ("everything", None, "project"),
        (True, None, "project"),
        ("all", "everything", "project"),
        ("all", " ", "all"),
    ],
)
def test_the_setting(tmp_path, monkeypatch, caplog, stored, env, scope):
    """A value that is neither looks in less, not more, and is told of once."""
    if env is not None:
        monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", env)
    settings = {} if stored is None else {"search_scope": stored}
    (tmp_path / "config.json").write_text(json.dumps(settings))
    assert MempalaceConfig(config_dir=str(tmp_path)).search_scope == scope
    assert MempalaceConfig(config_dir=str(tmp_path)).search_scope == scope
    unknown = "everything" in (stored, env) or stored is True
    assert caplog.text.count("only the project is searched") == unknown


# ── what the tools take, whoever calls them ─────────────────────────────

READS = {
    "mempalace_search": ({"query": "harbour lantern", "limit": 50}, "wing"),
    "mempalace_list_drawers": ({"limit": 100}, "wing"),
    "mempalace_list_rooms": ({}, "wing"),
    "mempalace_list_hallways": ({}, "wing"),
    "mempalace_list_tunnels": ({}, "wing"),
    "mempalace_find_tunnels": ({}, "wing_a"),
    "mempalace_diary_read": ({"agent_name": "claude"}, "wing"),
}


def _without_wing(found):
    return {k: v for k, v in found.items() if k != "filters"} if isinstance(found, dict) else found


@pytest.mark.parametrize("given", ["*", " * ", "", "  "])
@pytest.mark.parametrize("name", READS)
def test_a_star_is_every_wing_as_no_wing_is(palace, name, given):
    arguments, key = READS[name]
    every = _ask(name, **arguments)
    assert _without_wing(_ask(name, **arguments, **{key: given})) == _without_wing(every)


def _words(found):
    return set(re.findall(r"\b(moved|painted|lit|sold|found|lost)\b", json.dumps(found)))


@pytest.mark.parametrize(
    "name",
    ["mempalace_search", "mempalace_list_drawers", "mempalace_list_rooms", "mempalace_diary_read"],
)
def test_an_equals_sign_leaves_out_the_shared_wing(palace, name):
    arguments, key = READS[name]
    assert _words(_ask(name, **arguments, wing="api")) == {"found", "lost"}
    assert _words(_ask(name, **arguments, wing="=api")) == {"found"}


def test_an_equals_sign_without_an_index(palace, monkeypatch):
    """The search that reads the database, for an index that is out of step."""
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
    monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    asked = {"query": "harbour lantern", "limit": 50}
    assert _words(_ask("mempalace_search", **asked, wing="=api")) == {"found"}


def test_tunnels_and_hallways_know_the_equals_sign_too(palace, monkeypatch):
    asked = []
    monkeypatch.setattr(
        mcp_server, "list_hallways_page", lambda wing, **page: asked.append(wing) or ([], 0)
    )
    _ask("mempalace_list_hallways", wing="=api")
    assert asked == ["api"]
    assert _ask("mempalace_list_tunnels", wing="=billing") == _ask(
        "mempalace_list_tunnels", wing="billing"
    )


@pytest.mark.parametrize("bad", ["=", "=*", "==api", "=../x", "**", "a*"])
@pytest.mark.parametrize("name", READS)
def test_a_name_is_checked_as_before(palace, name, bad):
    arguments, key = READS[name]
    assert "error" in _ask(name, **arguments, **{key: bad})


def test_the_drawers_with_no_wing_say_how_they_are_found(palace):
    assert "note" not in _ask("mempalace_list_wings")
    mcp_server._get_collection().add(
        ids=["bare"], documents=["Swept by an older version."], metadatas=[{"room": "general"}]
    )
    mcp_server._invalidate_overview_caches()
    listed = _ask("mempalace_list_wings")
    assert listed["wings"]["unknown"] == 1
    assert 'wing="*"' in listed["note"]


# ── a session of a project ──────────────────────────────────────────────


@pytest.fixture
def session():
    """Says which wings the session of this server has, and asks a tool through it."""

    def start(*names, known=True, hub=None):
        scope = Scope(SessionWings(names, known))
        sent = []

        def send(request):
            sent.append(request["params"])
            return (hub or mcp_server.handle_request)(request)

        def ask(name, **arguments):
            sent.clear()
            answer = _answer(name, arguments, lambda request: scope.run(request, send))
            assert "error" not in answer, answer
            blocks = [json.loads(block["text"]) for block in answer["result"]["content"]]
            ask.said = blocks[1] if len(blocks) > 1 else None
            ask.is_error = answer["result"].get("isError", False)
            return blocks[0]

        ask.sent = sent
        return ask

    return start


BLANK = [{}, {"wing": None}, {"wing": ""}, {"wing": "  "}]


@pytest.mark.parametrize("given", BLANK, ids=["missing", "null", "empty", "blank"])
@pytest.mark.parametrize(
    "name",
    ["mempalace_search", "mempalace_list_drawers", "mempalace_list_rooms", "mempalace_diary_read"],
)
def test_with_no_wing_a_tool_reads_those_of_the_project(palace, session, name, given):
    ask = session("shop_site", "feat_x")
    assert _words(ask(name, **READS[name][0], **given)) == {"moved", "painted", "lit"}
    assert ask.said["searched_wings"] == ["shop_site", "feat_x"]
    assert 'wing="*"' in ask.said["note"]


@pytest.mark.parametrize("name", READS)
def test_with_a_star_it_reads_all_and_no_hub_hears_of_the_star(palace, session, name):
    arguments, key = READS[name]
    ask = session("shop_site")
    assert ask(name, **arguments, **{key: " * "}) == _ask(name, **arguments)
    assert ask.said is None
    assert [call["arguments"] for call in ask.sent] == [arguments]


@pytest.mark.parametrize("name", READS)
def test_with_a_wing_it_does_what_it_did(palace, session, name):
    arguments, key = READS[name]
    ask = session("shop_site")
    for wing in ("billing", "api"):
        assert ask(name, **arguments, **{key: wing}) == _ask(name, **arguments, **{key: wing})
        assert ask.said is None and len(ask.sent) == 1


@pytest.mark.parametrize("name", READS)
def test_with_the_setting_on_all_it_does_what_it_did(palace, session, name, monkeypatch):
    ask = session("shop_site")
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    arguments, key = READS[name]
    assert ask(name, **arguments) == _ask(name, **arguments)
    assert ask.said is None and len(ask.sent) == 1
    assert ask(name, **arguments, **{key: "*"}) == _ask(name, **arguments)


def test_tunnels_are_those_that_touch_the_project(palace, session):
    ask = session("shop_site", "feat_x")
    (tunnel,) = ask("mempalace_list_tunnels")
    assert tunnel["source"]["wing"] == "shop_site"
    assert {t["room"] for t in ask("mempalace_find_tunnels")} == {"bridge", "diary"}
    assert ask.said["searched_wings"] == ["shop_site", "feat_x"]
    # One wing named, or a star with one: the tunnels that wing has, as before.
    assert ask("mempalace_find_tunnels", wing_b="billing") and ask.said is None
    assert ask("mempalace_find_tunnels", wing_a="*", wing_b="nowhere") == []
    assert ask.sent[-1]["arguments"] == {"wing_b": "nowhere"}


def test_the_file_of_a_drawer_says_enough(palace, session):
    """The drawer can be from a search of every wing."""
    drawer = _ask(
        "mempalace_add_drawer",
        wing="billing",
        room="general",
        content="The harbour lantern of the other project.",
        source_file="/srv/billing/README.md",
    )["drawer_id"]
    ask = session("shop_site")
    found = ask("mempalace_search", query="lantern", source_of_drawer=drawer)
    assert [hit["drawer_id"] for hit in found["results"]] == [drawer]
    assert ask.said is None
    ask("mempalace_search", query="lantern", source_of_drawer=drawer, wing="shop_site")
    assert ask.sent[-1]["arguments"]["wing"] == "shop_site"
    # A blank one names no file.
    assert _words(ask("mempalace_search", query="lantern", limit=50, source_of_drawer=" ")) == {
        "moved",
        "painted",
    }


def test_the_label_of_a_drawer_does_not_reach_another_project(palace, session):
    """It is no file, and what is filed by hand in any project can have the same one."""
    text = "The harbour lantern, a note of {}."
    drawers = [
        _ask(
            "mempalace_add_drawer",
            wing=wing,
            room="general",
            content=text.format(wing),
            source_file="notes.md",
        )["drawer_id"]
        for wing in ("shop_site", "billing")
    ]
    ask = session("shop_site")
    for more in ({}, {"wing": "*"}):
        asked = {"query": "lantern", "source_of_drawer": drawers[0], **more}
        found = ask("mempalace_search", **asked)
        assert [hit["drawer_id"] for hit in found["results"]] == drawers[:1]
    assert ask("mempalace_delete_by_source", source_of_drawer=drawers[0])["match_count"] == 1


# ── the wings that all share ────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    ["mempalace_search", "mempalace_list_drawers", "mempalace_list_rooms", "mempalace_diary_read"],
)
def test_a_project_named_api_does_not_read_the_wing_of_all(palace, session, name):
    ask = session("api")
    found = ask(name, **READS[name][0])
    assert _words(found) == {"found"}
    assert ask.said["searched_wings"] == ["api"] and "=api" not in json.dumps(found)
    # The agent that names it itself gets what it always got.
    assert _words(ask(name, **READS[name][0], wing="api")) == {"found", "lost"}


def test_nor_the_tunnels_of_the_wing_of_all(palace, session):
    """The tool matches the name alone, and gets it without the sign."""
    ask = session("api")
    assert len(_ask("mempalace_list_tunnels", wing="wing_api")) == 2
    assert ask("mempalace_list_tunnels") == []
    assert ask.sent[0]["arguments"] == {"wing": "api"}


def _old_hub(request):
    """A hub of an older version refuses a star and an equals sign."""
    arguments = request["params"]["arguments"]
    if any(
        str(arguments.get(key, "")).startswith(("*", "=")) for key in ("wing", "wing_a", "wing_b")
    ):
        what = "name" if request["params"]["name"] == "mempalace_diary_read" else "wing"
        text = json.dumps({"error": f"{what} contains invalid characters"})
        result = {"content": [{"type": "text", "text": text}], "isError": True}
        return {"jsonrpc": "2.0", "id": 1, "result": result}
    return mcp_server.handle_request(request)


@pytest.mark.parametrize("name", READS)
def test_an_older_hub_needs_no_change(palace, session, name):
    arguments, key = READS[name]
    old, new = session("shop_site", "feat_x", hub=_old_hub), session("shop_site", "feat_x")
    assert old(name, **arguments) == new(name, **arguments)
    assert old(name, **arguments, **{key: "*"}) == new(name, **arguments, **{key: "*"})


def test_but_a_project_with_a_shared_name_does(palace, session):
    ask = session("api", hub=_old_hub)
    for name in ("mempalace_search", "mempalace_diary_read"):
        found = ask(name, **READS[name][0])
        assert ask.is_error and "hub" in found["error"] and "Update MemPalace" in found["error"]
        assert "=api" not in found["error"]
    # The wing that all share need not have the name of the one that was asked for.
    ask = session("claude.code", hub=_old_hub)
    error = ask("mempalace_search", query="lantern")["error"]
    assert "the wing claude.code" in error and "wing_claude.code" not in error
    # Another argument that is refused says nothing of the hub.
    for ask in (session("api"), session("shop_site", "feat_x")):
        found = ask("mempalace_search", query="lantern", room="a*")
        assert "room contains invalid characters" in found["error"]


# ── no project ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", [n for n in READS if n != "mempalace_diary_read"])
@pytest.mark.parametrize("names", [(), ("downloads",)], ids=["no name", "nothing stored"])
def test_in_no_project_it_asks_for_a_wing(palace, session, name, names):
    ask = session(*names, known=False)
    found = ask(name, **READS[name][0])
    assert "nothing was searched" in found["error"] and f'{READS[name][1]}="*"' in found["error"]
    assert ask.is_error and {"shop_site", "billing"} <= set(found["wings"])
    assert [call["name"] for call in ask.sent] == ["mempalace_list_wings"]
    assert "error" not in _ask(name, **READS[name][0])


def test_a_folder_that_nothing_marks_is_a_project_once_it_has_drawers(palace, session):
    ask = session("shop-site", known=False)
    assert _words(ask("mempalace_search", query="lantern", limit=50)) == {"moved", "painted"}
    assert [call["name"] for call in ask.sent] == ["mempalace_list_wings", "mempalace_search"]
    ask("mempalace_search", query="lantern")  # it does not ask again
    assert [call["name"] for call in ask.sent] == ["mempalace_search"]


@pytest.mark.parametrize("name", READS)
def test_a_project_with_nothing_stored_says_so(palace, session, name):
    ask = session("new_one", "feat_y")
    found = ask(name, **READS[name][0])
    assert not ask.is_error and not _words(found)
    assert ask.said["searched_wings"] == ["new_one", "feat_y"]
    assert "Nothing is stored for this project yet" in ask.said["note"]
    assert {"shop_site", "billing"} <= set(ask.said["wings"])


def test_a_search_that_finds_nothing_is_not_a_project_with_nothing(palace, session):
    ask = session("shop_site")
    assert ask("mempalace_search", query="lantern", room="attic")["results"] == []
    assert "Nothing is stored" not in ask.said["note"] and "wings" not in ask.said
    assert ask("mempalace_search", query="lantern")["results"]
    assert [call["name"] for call in ask.sent] == ["mempalace_search"]  # nothing else is asked


def test_there_is_no_palace_yet(served, session):
    """What the server says of that, and not that the project has nothing."""
    several = session("shop_site", "feat_x")
    for ask in (session("shop_site"), several, session("x", known=False)):
        error = ask("mempalace_search", query="lantern")["error"]
        assert "No palace found" in error or "database missing" in error
        assert error.startswith("wing shop_site: ") is (ask is several)
        assert ask.said is None


@pytest.mark.parametrize("listed", [{"error": "disk"}, {"wings": {}, "error": "disk"}])
def test_the_wings_cannot_be_told(session, listed):
    """Then neither can it be told that the project has none."""

    def hub(request):
        found = listed if request["params"]["name"] == "mempalace_list_wings" else {"results": []}
        content = [{"type": "text", "text": json.dumps(found)}]
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}

    ask = session("shop_site", hub=hub)
    assert ask("mempalace_search", query="lantern") == {"results": []}
    assert "Nothing is stored" not in ask.said["note"]
    assert session("downloads", known=False, hub=hub)("mempalace_search", query="x") == listed


def test_many_wings_are_not_all_named(palace, session):
    def hub(request):
        wings = {f"wing{n:03}": n for n in range(300)}
        content = [{"type": "text", "text": json.dumps({"wings": wings})}]
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}

    found = session(known=False, hub=hub)("mempalace_search", query="lantern")
    assert len(found["wings"]) == 50 and found["wings"][0] == "wing299"
    assert "250 more" in found["error"] and "mempalace_list_wings" in found["error"]


# ── the diary ───────────────────────────────────────────────────────────


def _wing_of(entry):
    return _ask("mempalace_get_drawer", drawer_id=entry["entry_id"])["wing"]


def _diary(**more):
    return {"agent_name": "claude", "entry": "The lantern works.", **more}


@pytest.mark.parametrize("given", BLANK, ids=["missing", "null", "empty", "blank"])
def test_what_the_session_writes_it_finds(palace, session, given):
    ask = session("shop_site", "feat_x")
    assert _wing_of(ask("mempalace_diary_write", **_diary(**given))) == "shop_site"
    ask("mempalace_checkpoint", items=[], diary=_diary(entry="A checkpoint.", **given))
    said = [e["content"] for e in ask("mempalace_diary_read", agent_name="claude")["entries"]]
    assert {"The lantern works.", "A checkpoint."} <= set(said)


def test_a_diary_given_as_json_text(palace, session):
    """The tools take an object as text too."""
    ask = session("shop_site")
    ask("mempalace_checkpoint", items="[]", diary=json.dumps(_diary(entry="As text.")))
    said = ask("mempalace_diary_read", agent_name="claude")["entries"]
    assert "As text." in [e["content"] for e in said]


def test_in_no_project_the_diary_is_that_of_the_agent(palace, session):
    for ask in (session(known=False), session("downloads", known=False)):
        assert _wing_of(ask("mempalace_diary_write", **_diary(agent_name="My Agent"))) == (
            "wing_my_agent"
        )
        found = ask("mempalace_diary_read", agent_name="My Agent")
        assert [e["content"] for e in found["entries"]][:1] == ["The lantern works."]
        assert ask.said["searched_wings"] == ["wing_my_agent"]
        assert "error" in ask("mempalace_diary_read", agent_name=" ")


def test_in_no_project_an_empty_diary_says_nothing_of_a_project(palace, session):
    ask = session(known=False)
    assert ask("mempalace_diary_read", agent_name="Nobody")["entries"] == []
    assert ask.said["searched_wings"] == ["wing_nobody"] and "project" not in ask.said["note"]


@pytest.mark.parametrize("arguments", [{}, {"agent_name": None}, {"agent_name": 7}])
def test_a_diary_of_nobody_is_refused_as_before(palace, arguments):
    scope = Scope(SessionWings())
    door = mcp_server.handle_request
    asked = ("mempalace_diary_read", arguments)
    assert _answer(*asked, lambda request: scope.run(request, door)) == _answer(*asked)


def test_the_first_entry_of_a_new_project_is_found_later(served, session):
    """Before the hook has stored anything, and after."""
    ask = session("new_one")
    ask("mempalace_diary_write", **_diary())
    _ask("mempalace_add_drawer", wing="new_one", room="general", content="From the hook.")
    assert len(ask("mempalace_diary_read", agent_name="claude")["entries"]) == 1


def test_with_the_setting_on_all_the_diary_is_as_it_was(palace, session, monkeypatch):
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    ask = session("shop_site")
    assert _wing_of(ask("mempalace_diary_write", **_diary())) == "wing_claude"
    assert ask.said is None


# ── what the agent files where its own search does not look ─────────────


@pytest.mark.parametrize(
    "name, arguments, outside",
    [
        (
            "mempalace_add_drawer",
            {"wing": "wing_code", "room": "r", "content": "Notes."},
            ["wing_code"],
        ),
        ("mempalace_add_drawer", {"wing": "Shop-Site", "room": "r", "content": "Notes."}, None),
        ("mempalace_diary_write", _diary(wing="wing_agent"), ["wing_agent"]),
        ("mempalace_diary_write", _diary(wing="wing_shop_site"), None),
        ("mempalace_diary_write", _diary(wing=" Shop Site "), None),
        ("mempalace_diary_write", _diary(), None),
        (
            "mempalace_checkpoint",
            {
                "items": [
                    {"wing": "shop_site", "room": "r", "content": "One of them."},
                    {"wing": "ideas", "room": "r", "content": "Something else entirely."},
                ],
                "diary": _diary(wing="wing_agent"),
            },
            ["ideas", "wing_agent"],
        ),
        # Refused, so there is nothing to find.
        ("mempalace_checkpoint", {"items": [], "diary": _diary(wing="../x")}, None),
        ("mempalace_add_drawer", {"wing": "../x", "room": "r", "content": "Notes."}, None),
    ],
)
def test_it_is_told_so(palace, session, name, arguments, outside):
    ask = session("shop_site")
    ask(name, **arguments)
    if outside is None:
        assert ask.said is None
    else:
        assert ask.said["outside_this_project"] == outside
        assert "no wing" in ask.said["note"]


def test_in_no_project_there_is_no_such_search(palace, session):
    ask = session(known=False)
    ask("mempalace_add_drawer", wing="ideas", room="r", content="Notes.")
    assert ask.said is None


# ── duplicates ──────────────────────────────────────────────────────────


def test_a_duplicate_of_another_project_comes_without_its_text(palace, session):
    ask = session("shop_site")
    arguments = {"content": LANTERN.format("moved"), "threshold": 0.0}
    matches = ask("mempalace_check_duplicate", **arguments)["matches"]
    assert {m["wing"] for m in matches} & {"shop_site", "wing_shop_site"}
    assert {m["wing"] for m in matches} - {"shop_site", "wing_shop_site"}
    for match in matches:
        ours = match["wing"] in ("shop_site", "wing_shop_site")
        assert set(match) == {"id", "wing", "room", "similarity"} | ({"content"} if ours else set())
    assert "mempalace_get_drawer" in ask.said["note"]
    # A checkpoint gives them too.
    item = {"wing": "shop_site", "room": "r", "content": LANTERN.format("sold")}
    found = ask("mempalace_checkpoint", items=[item], dedup_threshold=0.0)
    (duplicate,) = found["duplicates"]
    for match in duplicate["matches"]:
        assert ("content" in match) == (match["wing"] in ("shop_site", "wing_shop_site"))


def test_duplicates_of_the_project_alone_change_nothing(palace, session, monkeypatch):
    arguments = {"content": LANTERN.format("moved"), "threshold": 0.99}
    ask = session("shop_site")
    assert ask("mempalace_check_duplicate", **arguments) == _ask(
        "mempalace_check_duplicate", **arguments
    )
    assert ask.said is None
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    arguments["threshold"] = 0.0
    assert ask("mempalace_check_duplicate", **arguments) == _ask(
        "mempalace_check_duplicate", **arguments
    )


# ── several wings, one answer ───────────────────────────────────────────


@pytest.fixture
def two(served, tmp_path, tmp_path_factory):
    """A palace with nothing but the two wings of one project, so that a search of every wing is what
    a search of both has to give."""
    _filled(_two_wings, tmp_path, tmp_path_factory)


def _two_wings():
    for n in range(14):
        wing = "shop_site" if n % 3 else "feat_x"
        text = (
            f"Note {n}: the {'harbour ' * (n % 4)}lantern was moved near the bridge {'again ' * n}"
        )
        _ask("mempalace_add_drawer", wing=wing, room=f"r{n % 2}", content=text)
        _ask("mempalace_diary_write", agent_name="claude", entry=f"Entry {n}.", wing=wing)


@pytest.mark.parametrize("strategy", ["vector", "union", "lexical", "no vectors"])
def test_the_results_of_two_wings_are_ranked_together(two, session, strategy, monkeypatch):
    if strategy == "no vectors":
        monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
        monkeypatch.setattr(mcp_server, "_vector_disabled", True)
        strategy = "vector"
    asked = {"query": "harbour lantern", "limit": 50, "candidate_strategy": strategy}
    ask = session("shop_site", "feat_x")
    found, every = ask("mempalace_search", **asked), _ask("mempalace_search", **asked)
    drawers = [hit["drawer_id"] for hit in found["results"]]
    assert len(set(drawers)) == len(drawers) > 10
    if strategy != "lexical":  # whose own order is that of the index
        assert drawers == [hit["drawer_id"] for hit in every["results"]]
    assert found["filters"]["wing"] == ["shop_site", "feat_x"]
    assert found["total_before_filter"] == every["total_before_filter"]
    assert found.get("vector_disabled") == every.get("vector_disabled")
    # As many as were asked for, and the best.
    few = ask("mempalace_search", **{**asked, "limit": "3"})["results"]
    assert len(few) == 3 and few[0]["drawer_id"] == drawers[0]
    assert len(ask("mempalace_search", query="harbour lantern")["results"]) == 5


def test_the_weights_and_the_language_of_the_settings_count(two, session, monkeypatch):
    ask = session("shop_site", "feat_x")
    asked = {"query": "again the harbour", "limit": 50}
    for name, value in (
        ("MEMPALACE_HYBRID_VECTOR_WEIGHT", "0"),
        ("MEMPALACE_HYBRID_BM25_WEIGHT", "1"),
        ("MEMPALACE_LANG", "en"),
    ):
        monkeypatch.setenv(name, value)
        order = [h["text"] for h in ask("mempalace_search", **asked)["results"]]
        assert order == [h["text"] for h in _ask("mempalace_search", **asked)["results"]]


def test_so_does_the_way_the_two_rankings_are_put_together(two, session, monkeypatch):
    def notes(asker):
        # The entries of the diaries share no word with the query and are all as far from it.
        found = asker("mempalace_search", query="again the harbour", limit=50)["results"]
        return [hit["text"] for hit in found if hit["text"].startswith("Note")]

    ask, orders = session("shop_site", "feat_x"), {}
    for fusion in ("weighted_linear", "rrf"):
        monkeypatch.setenv("MEMPALACE_HYBRID_FUSION", fusion)
        orders[fusion] = notes(ask)
        assert orders[fusion] == notes(_ask) and len(orders[fusion]) == 14
    assert orders["rrf"] != orders["weighted_linear"]


@pytest.mark.parametrize("sort", ["storage", "recent"])
def test_pages_of_two_wings_hold_every_drawer_once(two, session, sort):
    ask = session("shop_site", "feat_x")
    every = [
        d["drawer_id"] for d in _ask("mempalace_list_drawers", limit=100, sort=sort)["drawers"]
    ]
    total = len(every)
    assert total == 28
    for limit in (1, 5, 9, 100):
        seen = []
        for offset in range(0, total + limit, limit):
            page = ask("mempalace_list_drawers", limit=limit, offset=offset, sort=sort)
            assert (page["total"], page["count"]) == (total, len(page["drawers"]))
            assert (page["offset"], page["limit"]) == (offset, limit)
            assert len(page["drawers"]) == min(limit, max(0, total - offset))
            seen += page["drawers"]
        ids = [d["drawer_id"] for d in seen]
        assert sorted(ids) == sorted(every)
        if sort == "recent":
            assert ids == every
        else:
            assert [d["wing"] for d in seen] == ["shop_site"] * 18 + ["feat_x"] * 10


@pytest.mark.parametrize("name", ["mempalace_list_drawers", "mempalace_list_hallways"])
@pytest.mark.parametrize("bad", [{"limit": "many"}, {"offset": [1]}, {"limit": 1.5}])
def test_a_bad_number_is_refused_as_before(two, session, name, bad):
    scope = Scope(SessionWings(("shop_site", "feat_x"), True))
    answer = _answer(name, bad, lambda request: scope.run(request, mcp_server.handle_request))
    assert answer == _answer(name, bad)


def test_null_is_a_number_that_was_not_given(two, session):
    ask = session("shop_site", "feat_x")
    for name, key, field, count in (
        ("mempalace_search", "limit", "results", 5),
        ("mempalace_list_drawers", "limit", "drawers", 20),
        ("mempalace_list_drawers", "offset", "drawers", 20),
        ("mempalace_diary_read", "last_n", "entries", 10),
    ):
        arguments = {k: v for k, v in READS[name][0].items() if k != "limit"}
        assert len(ask(name, **arguments, **{key: None})[field]) == count


def test_a_page_reads_no_more_than_it_needs(two, session):
    ask = session("shop_site", "feat_x")
    ask("mempalace_list_drawers", limit=5, offset=20, include_content=True)
    asked = [(c["arguments"]["wing"], c["arguments"]["limit"]) for c in ask.sent]
    assert asked == [("shop_site", 5), ("feat_x", 5)]
    ask("mempalace_list_drawers", limit=5)
    assert [c["arguments"]["limit"] for c in ask.sent] == [5, 1]  # the second only for the total


def test_the_newest_entries_of_two_wings(two, session):
    ask = session("shop_site", "feat_x")
    for last_n in (1, 4, 100):
        found = ask("mempalace_diary_read", agent_name="claude", last_n=last_n)
        assert found == _ask("mempalace_diary_read", agent_name="claude", last_n=last_n)
    assert found["total"] == 14


def test_no_more_entries_than_a_call_gives(session):
    def page(day):
        entries = [{"entry_id": n, "timestamp": f"2026-10-{day}T10:00:00"} for n in range(100)]
        return {"agent": "claude", "entries": entries, "total": 100, "showing": 100}

    ask = session("a", "b", hub=_hub({"a": page(10), "b": page(11)}))
    found = ask("mempalace_diary_read", agent_name="claude", last_n=1000)
    assert (len(found["entries"]), found["showing"], found["total"]) == (100, 100, 200)


@pytest.mark.parametrize("names", [("shop_site", "new_one"), ("new_one", "shop_site")])
def test_a_wing_with_no_entries_says_nothing(two, session, names):
    """An empty diary has a message, which is not true of the two together."""
    found = session(*names)("mempalace_diary_read", agent_name="claude")
    assert "message" not in found and found["entries"] and found["total"]
    assert "message" in session("new_one", "feat_y")("mempalace_diary_read", agent_name="claude")


def test_a_tunnel_between_the_two_counts_once(two, session):
    _ask(
        "mempalace_create_tunnel",
        source_wing="shop_site",
        source_room="r0",
        target_wing="feat_x",
        target_room="r1",
    )
    assert len(session("shop_site", "feat_x")("mempalace_list_tunnels")) == 1


def test_the_rooms_of_two_wings_are_added_up(two, session):
    found = session("shop_site", "feat_x")("mempalace_list_rooms")
    assert found["rooms"] == _ask("mempalace_list_rooms")["rooms"]
    assert found["wing"] == ["shop_site", "feat_x"]


def test_output_for_a_terminal_is_one_text_under_the_other(two, session):
    ask = session("shop_site", "feat_x")
    found = ask("mempalace_search", query="harbour lantern", cli_compatible=True)
    shop, feat = (
        found["cli_output"].index("Wing: shop_site"),
        found["cli_output"].index("Wing: feat_x"),
    )
    assert shop < feat


def _hub(answers):
    """Answers each wing with what ``answers`` has for it: a result, or a whole response."""

    def send(request):
        given = answers[request["params"]["arguments"]["wing"]]
        if isinstance(given, dict) and "jsonrpc" in given:
            return given
        blocks = given if isinstance(given, tuple) else (given,)
        content = [
            {"type": "text", "text": b if isinstance(b, str) else json.dumps(b)} for b in blocks
        ]
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": content}}

    return send


def test_hallways_strongest_first(session):
    def page(*counts):
        return {
            "hallways": [{"id": f"h{n}", "co_occurrence_count": n} for n in counts],
            "total": len(counts),
            "count": len(counts),
            "offset": 0,
            "limit": 100,
        }

    ask = session("a", "b", hub=_hub({"a": page(9, 4, 1), "b": page(7, 5, None)}))
    found = ask("mempalace_list_hallways", limit=4)
    assert [h["co_occurrence_count"] for h in found["hallways"]] == [9, 7, 5, 4]
    assert (found["total"], found["count"], found["limit"]) == (6, 4, 4)


def test_a_drawer_in_both_answers_counts_once(session):
    hit = {"drawer_id": "d1", "text": "lantern", "distance": 0.1}
    picture = {"drawer_id": None, "text": "", "distance": 0.2}
    answer = {
        "query": "lantern",
        "filters": {},
        "results": [hit, picture],
        "total_before_filter": 2,
    }
    found = session("a", "b", hub=_hub({"a": answer, "b": answer}))("mempalace_search", query="x")
    assert [h["drawer_id"] for h in found["results"]] == ["d1", None, None]


def test_pictures_and_text_go_by_distance_alone(session):
    def answer(*hits):
        results = [{"text": t, "distance": d, "drawer_id": t} for t, d in hits]
        return {
            "query": "lantern",
            "filters": {},
            "results": results,
            "total_before_filter": 1,
            "ranking": "shared_cosine",
        }

    hub = _hub({"a": answer(("lantern", 0.6)), "b": answer(("a", 0.2), ("b", 0.7))})
    found = session("a", "b", hub=hub)("mempalace_search", query="x", include_media=True)
    assert [h["distance"] for h in found["results"]] == [0.2, 0.6, 0.7]


@pytest.mark.parametrize("where", ["result", "partial", "response"])
def test_when_one_wing_fails_all_fails(session, where):
    """Half an answer would look like a whole one."""
    failed = {
        "result": {"error": "Search error: disk", "results": []},
        "partial": {"rooms": {"x": 1}, "error": "disk", "partial": True},
        "response": {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "disk"}},
    }[where]
    good = {"query": "x", "filters": {}, "results": [], "rooms": {}, "total_before_filter": 0}
    ask = session("shop", "billing", hub=_hub({"shop": good, "billing": failed}))
    tool, arguments = (
        ("mempalace_list_rooms", {}) if where == "partial" else ("mempalace_search", {"query": "x"})
    )
    if where == "response":
        scope = Scope(SessionWings(("shop", "billing"), True))
        send = _hub({"shop": good, "billing": failed})
        error = _answer(tool, arguments, lambda request: scope.run(request, send))["error"]
        assert (error["code"], error["message"]) == (-32000, "wing billing: disk")
    else:
        assert ask(tool, **arguments)["error"].startswith("wing billing: ")
        assert ask.is_error


def test_what_only_one_of_the_answers_says_is_kept(session):
    def answer(**more):
        found = {"query": "x", "filters": {}, "results": [{"text": "x"}], "total_before_filter": 1}
        return {**found, **more}

    hub = _hub({"a": answer(), "b": answer(index_recovery={"command": "mempalace repair"})})
    found = session("a", "b", hub=hub)("mempalace_search", query="x")
    assert found["index_recovery"] == {"command": "mempalace repair"}


def test_the_metric_of_the_palace_counts(session):
    """A distance of 1 is nothing in common by cosine, and half of it by l2."""

    def answer(metric, *hits):
        results = [{"text": t, "distance": d, "drawer_id": t} for t, d in hits]
        found = {"query": "lantern", "filters": {}, "total_before_filter": 1}
        return {**found, "results": results, "distance_metric": metric}

    best = {}
    for metric in ("cosine", "l2"):
        near, word = ("a bridge", 1.0), ("a lantern and " + "words " * 60, 40.0)
        hub = _hub({"a": answer(metric, near), "b": answer(metric, word, ("lantern " * 9, 0.0))})
        found = session("a", "b", hub=hub)("mempalace_search", query="lantern")
        best[metric] = [hit["distance"] for hit in found["results"]]
    assert best == {"cosine": [0.0, 40.0, 1.0], "l2": [0.0, 1.0, 40.0]}


def test_what_is_no_result_goes_back_as_it_came(session):
    """The count of what the filter hid is JSON too, and no result."""
    plain, hidden = "Something went wrong.", {"redacted_on_read": 2}
    hub = _hub({"a": (plain, hidden)})
    scope = Scope(SessionWings(("a",), True))
    answer = _answer("mempalace_search", {"query": "x"}, lambda request: scope.run(request, hub))
    assert [b["text"] for b in answer["result"]["content"]] == [plain, json.dumps(hidden)]


def test_what_the_server_says_beside_the_answers_is_kept(session):
    """A notice that the hub is gone, once, and what each of the two hid."""
    good = {"query": "x", "filters": {}, "results": [{"text": "x"}], "total_before_filter": 1}
    notice, hidden = "[mempalace] WITHOUT its shared hub", {"redacted_on_read": 2}
    hub = _hub({"a": (notice, good, hidden), "b": (notice, good, hidden)})
    scope = Scope(SessionWings(("a", "b"), True))
    answer = _answer("mempalace_search", {"query": "x"}, lambda request: scope.run(request, hub))
    texts = [block["text"] for block in answer["result"]["content"]]
    assert texts.count(notice) == 1 and texts.count(json.dumps(hidden)) == 2


# ── what is no such call ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "request_",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["mempalace_search"]},
        _request("mempalace_search", ["lantern"]),
        _request("mempalace_search", {"query": "x", "wing": ["a"]}),
        _request("mempalace_search", {"query": "x", "wing": 5}),
        _request("mempalace_status", {}),
        _request("a_tool_of_a_newer_hub", {"wing": ""}),
        _request("mempalace_checkpoint", {"items": 5, "diary": "none"}),
        ["a batch"],
        None,
    ],
)
def test_anything_else_goes_on_as_it_is(request_):
    sent, answer = [], {"jsonrpc": "2.0", "id": 1, "result": {"content": "odd"}}
    scope = Scope(SessionWings(("shop",), True))
    assert scope.run(request_, lambda request: sent.append(request) or answer) == answer
    assert sent == [request_]


@pytest.mark.parametrize("answer", [None, {}, {"result": None}, {"result": {"content": []}}, "x"])
def test_an_answer_that_is_none_is_given_back(answer):
    for names in (("shop",), ("shop", "feat")):
        scope = Scope(SessionWings(names, True))
        for name in (*READS, "mempalace_diary_write", "mempalace_check_duplicate"):
            assert scope.run(_request(name, {"wing": ""}), lambda request: answer) == answer


def test_the_call_that_came_in_is_not_changed(palace, session):
    diary = _diary()
    request = _request("mempalace_checkpoint", {"items": [], "diary": diary})
    before = json.dumps(request)
    Scope(SessionWings(("shop_site",), True)).run(request, mcp_server.handle_request)
    assert json.dumps(request) == before


# ── what the tools say of themselves ────────────────────────────────────


def _described(scope):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    listed = scope.run(request, mcp_server.handle_request)["result"]["tools"]
    return {tool["name"]: tool for tool in listed}


def test_the_descriptions_say_what_no_wing_means(served, monkeypatch):
    plain = {tool["name"]: tool for tool in _tools()}
    tools = _described(Scope(SessionWings(("shop",), True)))
    for name, (_, key) in READS.items():
        said = tools[name]["inputSchema"]["properties"][key]["description"]
        assert "the project this session is in" in said and '"*"' in said
    for said in (
        tools["mempalace_diary_write"]["inputSchema"]["properties"]["wing"],
        tools["mempalace_checkpoint"]["inputSchema"]["properties"]["diary"]["properties"]["wing"],
    ):
        assert "the project this session is in" in said["description"]
    # Only words: not a type, a name or another tool.
    strip = lambda tool: re.sub(r'"description": "(\\.|[^"\\])*"', "", json.dumps(tool))  # noqa: E731
    assert {n: strip(t) for n, t in tools.items()} == {n: strip(t) for n, t in plain.items()}
    assert tools["mempalace_add_drawer"] == plain["mempalace_add_drawer"]
    # The server that lists them keeps its own.
    assert {tool["name"]: tool for tool in _tools()} == plain
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", "all")
    assert _described(Scope(SessionWings(("shop",), True))) == plain


def test_nothing_else_in_them_says_otherwise(served):
    """Only that parameter is told of anew, so what stands around it holds with either setting."""
    tools = _described(Scope(SessionWings(("shop",), True)))
    for name in (*READS, "mempalace_diary_write", "mempalace_checkpoint"):
        tool = tools[name]
        texts = {k: v.get("description", "") for k, v in tool["inputSchema"]["properties"].items()}
        texts.pop(READS.get(name, (None, "wing"))[1], None)
        for said in (tool["description"], *texts.values()):
            assert not re.search(r"\b(all|every|no wing|their own diary wing)\b", said, re.I), name


def _tools():
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    return json.loads(json.dumps(mcp_server.handle_request(request)))["result"]["tools"]


def test_the_protocol_says_what_the_named_wings_mean():
    assert 'wing="*"' in mcp_server.PALACE_PROTOCOL


# ── each way a call takes over stdio ────────────────────────────────────


class _Hub(HubClient):
    """A live hub: the server of this process, which is told nothing of the session."""

    def __init__(self, handle=None):
        super().__init__("/p", {"host": "127.0.0.1", "port": 9})
        self.sent, self._handle = [], handle or mcp_server.handle_request

    def post(self, request, **_kw):
        self.sent.append(request)
        return self._handle(request)


class _Local(mcp_proxy._LocalServer):
    def load(self):
        return mcp_server


def _thin_proxy(hub, monkeypatch, request):
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    return mcp_proxy._handle(request, "/p", _Local())


def _full_server(hub, monkeypatch, request):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    return mcp_server._dispatch_stdio_request(request)


def _light(request):
    """The same call in the language of the light server."""
    if request["method"] != "tools/call":
        return request
    name, arguments = request["params"]["name"], request["params"]["arguments"]
    where = f" IN {arguments['wing']}" if "wing" in arguments else ""
    command = {
        "mempalace_search": f'FIND "harbour lantern"{where} LIMIT 50',
        "mempalace_list_drawers": f"DRAWERS{where} LIMIT 100",
        "mempalace_diary_read": f"DIARY claude{where}",
    }[name]
    return {**request, "params": {"name": "palace_query", "arguments": {"query": command}}}


def _light_proxy(hub, monkeypatch, request):
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    proxy = light._LightHubProxy(hub or _Hub(), "/p")
    proxy.hub = hub
    proxy._local_initialized = True  # on the palace of the test
    return proxy.handle(_light(request))


def _light_server(hub, monkeypatch, request):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    return light.dispatch_light_stdio_request(_light(request))


ROUTES = [_thin_proxy, _full_server, _light_proxy, _light_server]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """Puts the session in a checkout of that name."""

    def start(name):
        (tmp_path / "work" / name / ".git").mkdir(parents=True)
        wings = of_folder(str(tmp_path / "work" / name))
        monkeypatch.setattr(mcp_session, "_SCOPE", Scope(wings))

    return start


def _blocks(answer):
    assert "error" not in answer, answer
    found = []
    for block in answer["result"]["content"]:
        if not block["text"].startswith("[mempalace]"):
            found.append(json.loads(block["text"]))
    if isinstance(found[0], dict):
        found[0].pop("connected_tunnels", None)  # of the light server: rooms of other wings
    return found


@pytest.mark.parametrize("live", [True, False], ids=["hub", "no hub"])
@pytest.mark.parametrize(
    "name", ["mempalace_search", "mempalace_list_drawers", "mempalace_diary_read"]
)
@pytest.mark.parametrize("route", ROUTES)
def test_every_route_looks_in_the_project(palace, folder, monkeypatch, route, name, live):
    folder("shop-site")
    hub, (arguments, _) = _Hub() if live else None, READS[name]
    found, said = _blocks(route(hub, monkeypatch, _request(name, arguments)))
    assert _words(found) == {"moved", "painted"}
    assert said["searched_wings"] == ["shop_site"]
    (every,) = _blocks(route(hub, monkeypatch, _request(name, {**arguments, "wing": "*"})))
    assert _words(every) == {"moved", "painted", "lit", "sold", "found", "lost"}
    (other,) = _blocks(route(hub, monkeypatch, _request(name, {**arguments, "wing": "billing"})))
    assert _words(other) == {"sold"}
    assert hub is None or "*" not in json.dumps(hub.sent)


@pytest.mark.parametrize("live", [True, False], ids=["hub", "no hub"])
@pytest.mark.parametrize("route", ROUTES)
def test_the_wing_of_the_project_is_not_changed_for_one_like_it(
    served, folder, monkeypatch, route, live
):
    """The light server takes ``shop`` for ``web_shop`` when it is all there is. That is for the name
    of another project that an agent wrote."""
    _ask("mempalace_add_drawer", wing="web_shop", room="r", content=LANTERN.format("sold"))
    folder("shop")
    hub = _Hub() if live else None
    call = _request("mempalace_search", READS["mempalace_search"][0])
    found, said = _blocks(route(hub, monkeypatch, call))
    assert found["results"] == [] and said["searched_wings"] == ["shop"]
    assert "Nothing is stored" in said["note"] and said["wings"] == ["web_shop"]
    # The agent has just been told that name, and can write it too.
    call = _request("mempalace_search", {**READS["mempalace_search"][0], "wing": "shop"})
    (found,) = _blocks(route(hub, monkeypatch, call))
    assert found["results"] == [] and found["filters"]["wing"] == "shop"


@pytest.fixture
def web_shop(served):
    """One wing, which the light server can take for ``shop``."""
    _ask("mempalace_add_drawer", wing="web_shop", room="r", content=LANTERN.format("sold"))
    _ask("mempalace_add_drawer", wing="wing_api", room="r", content=LANTERN.format("lost"))
    _ask("mempalace_diary_write", agent_name="claude", entry="It was sold.", wing="web_shop")
    ends = {"source_room": "r", "target_wing": "wing_api", "target_room": "r"}
    _ask("mempalace_create_tunnel", source_wing="web_shop", **ends)


@pytest.fixture(params=[True, False], ids=["hub", "no hub"])
def light_door(request, monkeypatch):
    """The light server over stdio, by the way that a hub serves and by the one with none."""
    hub = _Hub() if request.param else None
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    proxy = light._LightHubProxy(hub or _Hub(), "/p")
    proxy.hub, proxy._local_initialized = hub, True

    def ask(name, **arguments):
        return _blocks(proxy.handle(_request(name, arguments)))

    ask.hub = hub
    return ask


LIKE_IT = {
    "search": {"query": "harbour lantern"},
    "drawers": {},
    "diary_read": {"agent": "claude"},
    "rooms": {},
    "hallways": {},
    "tunnels": {},
    "follow_tunnels": {"room": "r"},
    "taxonomy": {},
}


@pytest.mark.parametrize("target", LIKE_IT)
def test_a_read_says_which_wing_it_took_for_the_one_named(web_shop, folder, light_door, target):
    folder("depot")
    asked = {"target": target, **LIKE_IT[target]}
    named = light_door("palace_query", wing="web_shop", **asked)
    assert len(named) == 1
    found, said = light_door("palace_query", wing="shop", **asked)
    assert found == named[0]
    assert said["searched_wings"] == ["web_shop"] and '"shop"' in said["note"]


@pytest.mark.parametrize("target", LIKE_IT)
def test_a_wing_of_the_session_is_not_taken_for_another(web_shop, folder, light_door, target):
    folder("shop")
    (found,) = light_door("palace_query", target=target, wing="shop", **LIKE_IT[target])
    assert "sold" not in json.dumps(found) and "web_shop" not in json.dumps(found)
    assert target != "follow_tunnels" or found == []


def test_but_for_its_own_older_spelling_it_is(served, folder, light_door):
    """What matches a wing by its name alone does not find it otherwise."""
    _ask("mempalace_add_drawer", wing="wing_shop", room="r", content=LANTERN.format("sold"))
    folder("shop")
    found, said = light_door("palace_query", target="taxonomy", wing="shop")
    assert set(found["taxonomy"]) == {"wing_shop"} == set(said["searched_wings"])


@pytest.mark.parametrize("project", ["shop", "depot"])
def test_what_is_written_is_filed_in_the_wing_it_names(web_shop, folder, light_door, project):
    """It would otherwise be in a project that nobody named, where no later search looks for it."""
    folder(project)
    added = light_door("palace_exec", command='ADD IN shop/r "The new shop has a copper kettle."')
    assert added[0]["wing"] == "shop"
    entry = {"action": "diary_write", "agent": "claude", "content": "A kettle.", "wing": "shop"}
    assert light_door("palace_exec", **entry)[0]["success"]
    assert all(("outside_this_project" in b) == (project == "depot") for b in added[1:])
    counts = _ask("mempalace_list_wings")["wings"]
    assert counts["shop"] == 2 and counts["web_shop"] == 2


@pytest.mark.parametrize("action", ["mine", "sync", "create_tunnel", "checkpoint"])
def test_no_wing_of_a_write_is_changed(web_shop, folder, action, monkeypatch):
    sent = []
    folder("depot")
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: None)
    monkeypatch.setattr(light, "_dispatch_light_stdio_tool", sent.append)
    wings = {"wing": "shop", "source_wing": "shop", "target_wing": "shop"}
    call = _request("palace_exec", {"action": action, **wings})
    light.dispatch_light_stdio_request(call)
    given = sent[0]["params"]["arguments"]
    assert set(v for k, v in given.items() if k in wings) <= {"shop"}


def test_a_read_of_no_wing_says_nothing_of_one(web_shop, folder, light_door):
    folder("depot")
    assert len(light_door("palace_query", target="kg_stats", wing="shop")) == 1
    asked = light_door.hub.sent if light_door.hub else []
    assert not [r for r in asked if (r.get("params") or {}).get("name") == "mempalace_list_wings"]


def test_a_read_that_failed_does_not_say_it_searched(web_shop, folder, light_door):
    folder("depot")
    asked = {"target": "search", "query": "lantern", "room": "a*", "wing": "shop"}
    (found,) = light_door("palace_query", **asked)
    assert "room contains invalid characters" in found["error"]


def test_a_star_is_no_name_to_match(web_shop, folder, light_door):
    folder("depot")
    (found,) = light_door("palace_query", target="drawers", wing="*")
    assert _words(found) == {"sold", "lost"}
    asked = light_door.hub.sent if light_door.hub else []
    assert not [r for r in asked if r["params"].get("name") == "mempalace_list_wings"]


def test_a_wing_that_is_new_since_the_last_read(web_shop, folder, light_door):
    folder("depot")
    asked = {"target": "drawers", "wing": "shop"}
    assert light_door("palace_query", **asked)[1]["searched_wings"] == ["web_shop"]
    light_door("palace_exec", command='ADD IN shop/r "The harbour lantern was found again."')
    (found,) = light_door("palace_query", **asked)
    assert _words(found) == {"found"}


def test_a_hub_that_does_not_tell_its_wings(web_shop, folder, monkeypatch):
    """The read then goes on with the name as it is."""
    folder("depot")

    def handle(request):
        if request["params"].get("name") == "mempalace_list_wings":
            return {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": True}}
        return mcp_server.handle_request(request)

    call = _request("palace_query", {"target": "drawers", "wing": "shop"})
    proxy = light._LightHubProxy(_Hub(handle), "/p")
    (found,) = _blocks(proxy.handle(call))
    assert found["drawers"] == []


def test_a_hub_knows_of_no_session(web_shop, folder):
    """It was started in some folder, which is not that of who asks it over HTTP."""
    folder("shop")
    call = _request("palace_query", {"target": "drawers", "wing": "shop"})
    found, said = _blocks(light._dispatch_light_request(call, mcp_server.handle_request))
    assert _words(found) == {"sold"} and said["searched_wings"] == ["web_shop"]


@pytest.mark.parametrize("live", [True, False], ids=["hub", "no hub"])
@pytest.mark.parametrize("route", ROUTES)
def test_every_route_describes_it(served, folder, monkeypatch, route, live):
    folder("shop")
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    listed = route(_Hub() if live else None, monkeypatch, request)["result"]["tools"]
    tools = {tool["name"]: json.dumps(tool) for tool in listed}
    name = "palace_query" if route in (_light_proxy, _light_server) else "mempalace_search"
    assert "the project this session is in" in tools[name]


def test_one_that_asks_a_hub_itself_has_no_session(palace, folder):
    folder("shop-site")
    found = _blocks(mcp_server.handle_request(_request("mempalace_search", {"query": "lantern"})))
    assert len(found) == 1
    listed = mcp_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert "the project this session is in" not in json.dumps(listed)
    light_list = light.handle_light_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert "the project this session is in" not in json.dumps(light_list)


def test_a_hub_that_dies_between_two_wings(two, folder, monkeypatch, tmp_path):
    """The second is then asked here, and the answer says once that the hub is gone."""
    folder("shop-site")
    (tmp_path / "work" / "shop-site" / "mempalace.yaml").write_text("wing: feat_x\n")
    wings = of_folder(str(tmp_path / "work" / "shop-site"))
    assert wings.names == ("shop_site", "feat_x")
    monkeypatch.setattr(mcp_session, "_SCOPE", Scope(wings))

    def handle(request):
        if hub.sent[1:]:
            raise ConnectionRefusedError
        return mcp_server.handle_request(request)

    hub = _Hub(handle)
    call = _request("mempalace_search", {"query": "harbour lantern", "limit": 50})
    answer = _thin_proxy(hub, monkeypatch, call)
    found, _ = _blocks(answer)
    assert {hit["wing"] for hit in found["results"]} == {"shop_site", "feat_x"}
    texts = [block["text"] for block in answer["result"]["content"]]
    assert sum(text.startswith("[mempalace]") for text in texts) == 1


def test_a_star_for_the_taxonomy(palace, folder, monkeypatch):
    folder("shop-site")
    every = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    asked = {}
    for command in ("TAXONOMY", "TAXONOMY IN *", "TAXONOMY IN billing"):
        params = {"name": "palace_query", "arguments": {"query": command}}
        (asked[command],) = _blocks(light.dispatch_light_stdio_request({**every, "params": params}))
    assert asked["TAXONOMY IN *"] == asked["TAXONOMY"]
    assert set(asked["TAXONOMY IN billing"]["taxonomy"]) == {"billing"}


# ── the folder of the session ───────────────────────────────────────────


@pytest.mark.parametrize(
    "project, cwd, names, known",
    [
        ("shop-site", "tools", ("shop_site",), True),  # the one the client names
        (None, "tools", ("tools",), False),
        (None, None, (), False),
    ],
)
def test_where_the_session_is(tmp_path, monkeypatch, project, cwd, names, known):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    for name in filter(None, (project, cwd)):
        (tmp_path / name).mkdir()
    if project:
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path / project))

    def getcwd():
        if cwd is None:
            raise FileNotFoundError
        return str(tmp_path / cwd)

    monkeypatch.setattr(os, "getcwd", getcwd)
    assert of_this_process() == SessionWings(names, known)


def test_the_thin_proxy_stays_light():
    code = (
        "import sys, mempalace.mcp_proxy, mempalace.mcp_session\n"
        "print([m for m in ('chromadb', 'yaml', 'mempalace.i18n', 'mempalace.search_util', "
        "'mempalace.searcher', 'mempalace.mcp_server') if m in sys.modules])"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd="/")
    assert done.stdout.strip() == "[]", done.stderr
