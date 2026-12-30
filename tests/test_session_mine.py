"""What an agent may mine: the folder of its session, and nothing beside it.

Over stdio each session has a server of its own, which knows the folder. A hub behind it serves all
sessions, mines any folder the user can read, and was started in a folder that has nothing to do with
theirs. So the server of the session judges the source, and sends the full path of what it judged.
"""
# ruff: noqa: F811  (the fixtures of the other files)

import json
import os
import subprocess
import sys

import pytest
from test_exclude_projects import home  # noqa: F401
from test_exclude_projects_mcp import ROOT, _call, _worktree, session  # noqa: F401
from test_source_of_drawer import served  # noqa: F401

from mempalace import mcp_light_server as light, mcp_proxy, mcp_server, mcp_session
from mempalace.hub_client import HubClient

LINKS = pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")


@pytest.fixture
def work(home):
    """``~/work`` with a project and its neighbours, and a private folder outside it."""
    for name in ("shop/docs", "shop-old", "other"):
        (home / "work" / name).mkdir(parents=True)
    (home / "private").mkdir()
    return home / "work"


@pytest.fixture
def shop(work, session):
    """A session in ``~/work/shop``."""
    session(work / "shop")
    return work / "shop"


@pytest.fixture
def roots(tmp_path):
    """Writes ``mine_allowed_roots`` in the config of the session."""

    def write(*folders):
        text = json.dumps({"mine_allowed_roots": [str(folder) for folder in folders]})
        (tmp_path / "config/config.json").write_text(text)

    return write


def _through(request):
    """What the storage is sent for a request of the session, and what the agent is told."""
    sent = []

    def send(call):
        sent.append(call)
        return {"jsonrpc": "2.0", "id": call.get("id"), "result": {"content": []}}

    answer = mcp_session.scoped(request, send)
    return sent, answer


def _mined(source, **more):
    """The source the storage is told to mine."""
    (call,), _ = _through(_call("mempalace_mine", source=source, **more))
    return call["params"]["arguments"]["source"]


def _refusal(source, name="mempalace_mine", key="source", **more):
    """Why the session may not; nothing was sent."""
    sent, answer = _through(_call(name, **{key: source}, **more))
    return _error_in(answer) if not sent else pytest.fail(f"sent {sent}")


def _error_in(answer):
    assert answer["id"] == 7 and answer["result"]["isError"] is True
    # The light server with no hub says so first.
    (block,) = [b for b in answer["result"]["content"] if not b["text"].startswith("[mempalace]")]
    said = json.loads(block["text"])
    assert said.pop("success") is False and said.pop("error_class") == "PermissionError"
    assert set(said) == {"error"}
    return said["error"]


# ── the folder of the session ───────────────────────────────────────────


@pytest.mark.parametrize(
    "source, mined",
    [
        (".", ""),
        ("docs", "docs"),
        ("./docs/../docs/", "docs"),
        ("../shop/docs", "docs"),
        ("~/work/shop", ""),
        ("~/work/shop/docs", "docs"),
        ("docs/talk.jsonl", "docs/talk.jsonl"),  # one conversation, or a file that is not there
        (5, "5"),  # the tool reads a number as text
        (" ", " "),
    ],
)
def test_the_storage_gets_the_full_path_of_what_was_judged(shop, monkeypatch, source, mined):
    monkeypatch.chdir(shop.parent / "other")
    assert _mined(source) == os.path.join(shop.resolve(), mined).rstrip(os.sep)
    assert _mined(str(shop / "docs")) == str(shop.resolve() / "docs")


def test_the_rest_of_the_call_stays(shop):
    request = _call("mempalace_mine", source="docs", mode="convos", dry_run=True)
    before = json.dumps(request)
    (sent,), _ = _through(request)
    assert json.dumps(request) == before
    assert sent["params"]["arguments"].pop("source") == str(shop.resolve() / "docs")
    assert sent["params"]["arguments"].pop("wing") == "shop"  # see test_session_mine_wing.py
    # As in a mine with no wing, a conversation filed in another wing stays there.
    assert sent["params"]["arguments"].pop("keep_wing") is True
    assert sent == _call("mempalace_mine", mode="convos", dry_run=True)


def test_only_conversations_keep_the_wing_they_were_filed_in(shop):
    for more in ({}, {"mode": "projects"}, {"mode": "extract"}):
        (sent,), _ = _through(_call("mempalace_mine", source="docs", **more))
        assert "keep_wing" not in sent["params"]["arguments"]
    (sent,), _ = _through(_call("mempalace_mine", source="docs", mode="convos", wing="other"))
    assert "keep_wing" not in sent["params"]["arguments"]  # the wing that was asked for


@pytest.mark.parametrize(
    "source",
    ["..", "docs/../..", "../other", "~/work/other", "~/work/shop-old", "~/private", "~", "~/work"]
    + [os.path.abspath(os.sep)],
)
def test_another_folder_is_refused_before_anyone_hears_of_it(shop, home, source):
    why = _refusal(source)
    assert "outside the folder of this session" in why and "`mempalace mine`" in why
    assert "mine_allowed_roots" not in why  # it would not help
    assert str(home) not in why
    assert "outside the folder" in _refusal(os.path.abspath(os.path.expanduser(home / "private")))


@LINKS
def test_links_are_judged_by_where_they_lead(shop, home):
    (shop / "docs" / "out").symlink_to(home / "private")
    (home / "in").symlink_to(shop / "docs")
    assert "outside" in _refusal("docs/out")
    assert "outside" in _refusal("docs/out/..")  # the parent of the private folder
    assert _mined("~/in") == str(shop.resolve() / "docs")


@LINKS
def test_a_session_in_a_folder_that_is_a_link(work, session, home):
    (home / "alias").symlink_to(work / "shop")
    session(home / "alias")
    assert _mined(".") == str((work / "shop").resolve())
    assert _mined(str(work / "shop" / "docs")) == str((work / "shop" / "docs").resolve())
    assert "outside" in _refusal("~/work/other")


def test_the_folder_is_the_one_the_client_names(work, session):
    """Else the one the server was started in, and not both."""
    session(work / "shop", work / "other")
    assert _mined(".") == str((work / "shop").resolve())
    assert "outside" in _refusal("~/work/other")
    session(None, work / "other")
    assert _mined(".") == str((work / "other").resolve())
    assert "outside" in _refusal("~/work/shop")


def test_a_worktree_and_its_main_checkout(work, session, tmp_path):
    tree = tmp_path / "trees" / "one"
    _worktree(work / "shop", tree)
    (tree / "docs").mkdir()
    session(tree)
    assert _mined(".") == str(tree.resolve())
    assert _mined("~/work/shop") == str((work / "shop").resolve())
    assert "outside" in _refusal("~/work/other")
    assert "outside" in _refusal("..")
    session(tree / "docs")
    assert _mined("~/work/shop/docs") == str((work / "shop" / "docs").resolve())
    assert "outside" in _refusal("~/work/shop")
    assert "outside" in _refusal(str(tree))


# ── a session that is in no project ─────────────────────────────────────


@pytest.fixture
def nowhere(home, work, session, tmp_path, monkeypatch, request):
    """Sessions whose folder is the home folder or holds it, or that nobody can tell."""
    where = request.param
    if where == "unknown":
        session(None, home)

        def getcwd():
            raise FileNotFoundError

        with monkeypatch.context() as patch:
            patch.setattr(os, "getcwd", getcwd)
            folders = mcp_session._session_folders()
        for name in ("_FOLDERS", "_CLAIMED"):
            monkeypatch.setattr(mcp_session, name, folders)
        assert not folders
    elif where == "link":
        (tmp_path / "alias").symlink_to(home)
        session(tmp_path / "alias")
    else:
        given = {"named home": (home, work), "home": (None, home), "above": (None, tmp_path)}
        session(*given.get(where, (None, os.path.abspath(os.sep))))


NOWHERE = ["named home", "home", "above", "/", "unknown", pytest.param("link", marks=LINKS)]


@pytest.mark.parametrize("nowhere", NOWHERE, indirect=True)
def test_a_session_in_no_project_mines_nothing(nowhere, home):
    for source in ("~", "~/work", "~/work/shop", str(home / "work/shop")):
        why = _refusal(source)
        assert "in no project" in why
        assert "mine_allowed_roots" in why and "MEMPALACE_MINE_ALLOWED_ROOTS" in why
        assert "`mempalace mine`" in why and str(home) not in why


@pytest.mark.parametrize("nowhere", NOWHERE, indirect=True)
def test_but_what_the_user_lists(nowhere, roots, home, monkeypatch):
    roots(home / "work" / "shop")
    shop = str((home / "work" / "shop").resolve())
    assert _mined("~/work/shop") == shop
    assert _mined("~/work/shop/docs") == os.path.join(shop, "docs")
    assert "outside the allowed mine roots" in _refusal("~/work/other")
    monkeypatch.setenv("MEMPALACE_MINE_ALLOWED_ROOTS", str(home / "work" / "other"))
    assert _mined("~/work/other") == str((home / "work" / "other").resolve())
    assert "outside the allowed mine roots" in _refusal("~/work/shop")
    monkeypatch.setenv("MEMPALACE_MINE_ALLOWED_ROOTS", "work")
    assert "must be absolute paths" in _refusal("~/work/other")


def test_a_worktree_of_the_home_folder(home, work, session):
    """As with dotfiles kept in git: the main checkout is all of the home folder."""
    (home / ".git").mkdir()
    tree = home / "trees" / "one"
    gitdir = home / ".git/worktrees/one"
    for folder in (tree, gitdir):
        folder.mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {gitdir}\n")
    (gitdir / "commondir").write_text("../..\n")
    (gitdir / "gitdir").write_text(f"{tree}/.git\n")
    session(tree)
    assert os.path.samefile(mcp_session._FOLDERS[0][1], home)
    assert _mined(".") == str(tree.resolve())
    for source in ("~", "~/private", "~/work/shop"):
        assert "outside the folder of this session" in _refusal(source)


# ── with the roots of the user ──────────────────────────────────────────


def test_roots_do_not_open_another_folder(shop, roots, home):
    """Both have to allow it: the session here, and the roots where the mine runs."""
    roots(home / "work" / "other")
    assert "outside the folder of this session" in _refusal("~/work/other")
    assert _mined(".") == str(shop.resolve())


def test_nor_does_the_session_open_what_they_leave_out(shop, roots, served, home, monkeypatch):
    monkeypatch.setenv("MEMPALACE_MINE_ALLOWED_ROOTS", str(home / "work" / "other"))
    answer = mcp_session.scoped(_call("mempalace_mine", source="."), mcp_server.handle_request)
    said = json.loads(answer["result"]["content"][0]["text"])
    assert said["success"] is False and "outside the allowed mine roots" in said["error"]
    assert "'~/work/shop'" in said["error"] and str(home) not in said["error"]


# ── what is no path ─────────────────────────────────────────────────────


@pytest.mark.parametrize("source", ["a\0b", "\ud800"])
def test_what_no_file_can_be_called(shop, source):
    if os.name != "nt" or "\0" in source:
        assert "is not a path" in _refusal(source)
        assert "is not a path" in _refusal(source, "mempalace_sync", "project_dir")


@pytest.mark.parametrize(
    "arguments",
    [{}, {"source": None}, {"source": ""}, {"source": ["/etc"]}, {"source": True}, {"source": 1.5}],
)
def test_what_the_tool_refuses_itself_is_left_to_it(shop, served, monkeypatch, arguments):
    monkeypatch.setattr("mempalace.miner.mine", lambda **k: pytest.fail("mined"))
    request = _call("mempalace_mine", **arguments)
    (sent,), _ = _through(request)
    assert sent is request
    answer = mcp_server.handle_request(sent)
    text = json.dumps(answer)
    assert "error" in answer or "source not found" in text


@pytest.mark.parametrize(
    "request_",
    [
        _call("mempalace_add_drawer", source="..", wing="w"),
        _call("mempalace_delete_by_source", source_file="../x"),
        {**_call("mempalace_mine", source=".."), "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "mempalace_mine"}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": ["mempalace_mine"]},
        ["mempalace_mine"],
    ],
)
def test_any_other_request_is_left_alone(shop, request_):
    sent = []
    mcp_session.scoped(request_, sent.append)
    assert sent[0] is request_


# ── sync ────────────────────────────────────────────────────────────────


NOT_APPLIED = [{}, *({"apply": no} for no in (False, None, 0, "false", " No ", "off", "0"))]
APPLIED = [{"apply": yes} for yes in (True, 1, "true", "Yes", "on", "1", "maybe", 2, [])]
NO_FOLDER = [{}, {"project_dir": None}, {"project_dir": ""}]


@pytest.mark.parametrize("more", [*NOT_APPLIED, {"apply": True}], ids=str)
@pytest.mark.parametrize("given, sent", [(".", "shop"), ("docs", "shop/docs")])
def test_sync_is_sent_the_full_path_too(shop, given, sent, more):
    (call,), answer = _through(_call("mempalace_sync", project_dir=given, wing="shop", **more))
    path = str((shop.parent / sent).resolve())
    assert call == _call("mempalace_sync", project_dir=path, wing="shop", **more)
    assert answer["result"]["content"] == []


@pytest.mark.parametrize("more", NOT_APPLIED, ids=str)
def test_a_sync_that_only_looks_can_look_anywhere(shop, home, more):
    """It opens no file, and says only which drawers have lost theirs."""
    for given in ("../other", "~/work/other"):
        (call,), _ = _through(_call("mempalace_sync", project_dir=given, **more))
        assert call["params"]["arguments"]["project_dir"] == str((home / "work/other").resolve())
    for given in NO_FOLDER:
        request = _call("mempalace_sync", wing="shop", **given, **more)
        assert _through(request)[0][0] is request


@pytest.mark.parametrize("more", APPLIED, ids=str)
@pytest.mark.parametrize("given", ["..", "../other", "~/private", "~", os.path.abspath(os.sep)])
def test_one_that_deletes_stays_in_the_folder_of_the_session(shop, home, given, more):
    sent, answer = _through(_call("mempalace_sync", project_dir=given, wing="shop", **more))
    why = _error_in(answer)
    assert not sent and why.startswith("refusing to sync '")
    assert "outside the folder of this session" in why and "`mempalace sync --apply`" in why
    assert "mine" not in why and str(home) not in why


def _synced(**arguments):
    """What the storage is sent for a sync that deletes, and the note after its result."""
    sent = []

    def send(call):
        sent.append(call)
        content = [{"type": "text", "text": json.dumps({"success": True})}]
        return {"jsonrpc": "2.0", "id": 7, "result": {"content": content}}

    answer = mcp_session.scoped(_call("mempalace_sync", apply=True, **arguments), send)
    result, *said = [json.loads(block["text"]) for block in answer["result"]["content"]]
    assert result == {"success": True}
    return sent, said[0]["note"] if said else None


@pytest.mark.parametrize("given", NO_FOLDER, ids=str)
def test_without_a_folder_it_is_that_one(shop, given):
    """With a wing alone it went through every project the wing has files of."""
    path = str(shop.resolve())
    sent, note = _synced(wing="shop", **given)
    assert sent == [_call("mempalace_sync", wing="shop", apply=True, project_dir=path)]
    assert "'~/work/shop'" in note and "`mempalace sync --apply`" in note
    assert "main checkout" not in note


def test_a_sync_in_a_worktree(work, session, tmp_path):
    tree = _worktree(work / "shop", tmp_path / "trees" / "one")
    session(tree)
    for given, path in ((".", tree), ("~/work/shop", work / "shop"), (None, tree)):
        (call,), _ = _through(_call("mempalace_sync", project_dir=given, apply=True))
        assert call["params"]["arguments"]["project_dir"] == str(path.resolve())
    assert "outside" in _refusal("~/work/other", "mempalace_sync", "project_dir", apply=True)
    assert "main checkout" in _synced()[1] and _synced(project_dir=".")[1] is None


@pytest.mark.parametrize("nowhere", NOWHERE, indirect=True)
def test_a_sync_in_no_project(nowhere, roots, home):
    """As a mine there: only what the user lists."""
    ask = ("mempalace_sync", "project_dir")
    for given in ("~/work/shop", None, ""):
        why = _refusal(given, *ask, apply=True)
        assert "in no project" in why and "mine_allowed_roots" in why
        assert "`mempalace sync --apply`" in why and str(home) not in why
    roots(home / "work/shop")
    (call,), _ = _through(_call("mempalace_sync", project_dir="~/work/shop", apply=True))
    assert call["params"]["arguments"]["project_dir"] == str((home / "work/shop").resolve())
    why = _refusal("~/work/other", *ask, apply=True)
    assert "refusing to sync" in why and "outside the allowed mine roots" in why
    assert "give the project_dir" in _refusal(None, *ask, apply=True)


@pytest.mark.parametrize("nowhere", ["unknown"], indirect=True)
def test_a_relative_path_needs_a_folder(nowhere, roots, home):
    roots(home / "work")
    for name, key in (("mempalace_mine", "source"), ("mempalace_sync", "project_dir")):
        assert "a full path" in _refusal("work", name, key)
        (call,), _ = _through(_call(name, **{key: "~/work/shop"}))
        assert call["params"]["arguments"][key] == str((home / "work/shop").resolve())


# ── each way a call takes over stdio ────────────────────────────────────


class _Hub(HubClient):
    """A live hub, started in a folder of its own."""

    def __init__(self, folder):
        super().__init__("/p", {"host": "127.0.0.1", "port": 9})
        self.sent, self._folder = [], folder

    def post(self, request, **_kw):
        self.sent.append(request)
        before = os.getcwd()
        os.chdir(self._folder)
        try:
            return mcp_server.handle_request(request)
        finally:
            os.chdir(before)

    def tools(self):
        return [r["params"]["name"] for r in self.sent if r["method"] == "tools/call"]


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
    if request["method"] != "tools/call":
        return request
    name, arguments = request["params"]["name"], request["params"]["arguments"]
    action = {"action": name.removeprefix("mempalace_"), **arguments}
    return {**request, "params": {"name": "palace_exec", "arguments": action}}


def _light_proxy(hub, monkeypatch, request):
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    proxy = light._LightHubProxy(hub or HubClient("/p", {"host": "127.0.0.1", "port": 9}), "/p")
    proxy.hub = hub
    proxy._local_initialized = True  # on the palace of the test
    return proxy.handle(_light(request))


def _light_server(hub, monkeypatch, request):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    return light.dispatch_light_stdio_request(_light(request))


every_route = pytest.mark.parametrize(
    "route", [_thin_proxy, _full_server, _light_proxy, _light_server]
)
hub_or_none = pytest.mark.parametrize("live", [True, False], ids=["hub", "no hub"])


@pytest.fixture
def read(served, monkeypatch):
    """The folders that were mined or synced, whoever did it."""
    found = []

    def mine(project_dir, **_kw):
        found.append(project_dir)

    def sync(project_dirs, **_kw):
        found.extend(project_dirs)
        return {}

    monkeypatch.setattr("mempalace.miner.mine", mine)
    monkeypatch.setattr("mempalace.sync.sync_palace", sync)
    monkeypatch.setattr("mempalace.sync.shown_report", dict)
    return found


@hub_or_none
@every_route
def test_every_route_mines_the_folder_that_was_judged(shop, read, home, monkeypatch, route, live):
    hub = _Hub(home / "private") if live else None
    for source in (".", "docs"):
        answer = route(hub, monkeypatch, _call("mempalace_mine", source=source))
        assert json.loads(answer["result"]["content"][-1]["text"])["success"] is True, answer
    assert read == [str(shop.resolve()), str(shop.resolve() / "docs")]
    assert hub is None or hub.tools()[-2:] == ["mempalace_mine"] * 2


@hub_or_none
@every_route
def test_no_route_mines_another_folder(shop, read, home, monkeypatch, route, live):
    hub = _Hub(home / "private") if live else None
    for source in ("..", "~/private"):
        answer = route(hub, monkeypatch, _call("mempalace_mine", source=source))
        assert "outside the folder of this session" in _error_in(answer)
    assert not read and (hub is None or "mempalace_mine" not in hub.tools())


@hub_or_none
@every_route
def test_every_route_syncs_the_folder_that_was_meant(shop, read, home, monkeypatch, route, live):
    hub = _Hub(home / "private") if live else None
    route(hub, monkeypatch, _call("mempalace_sync", project_dir="docs"))
    assert read == [str(shop.resolve() / "docs")]


@hub_or_none
@every_route
def test_no_route_deletes_what_is_filed_from_another(shop, read, home, monkeypatch, route, live):
    hub = _Hub(home / "private") if live else None
    sync = {"wing": "shop", "apply": True}
    answer = route(hub, monkeypatch, _call("mempalace_sync", project_dir="../other", **sync))
    assert "refusing to sync '~/work/other'" in _error_in(answer)
    assert not read and (hub is None or "mempalace_sync" not in hub.tools())
    answer = route(hub, monkeypatch, _call("mempalace_sync", **sync))
    assert read == [str(shop.resolve())]
    (note,) = [b["text"] for b in answer["result"]["content"] if '"note"' in b["text"]]
    assert "'~/work/shop'" in json.loads(note)["note"]


# ── a hub that is older than the server ─────────────────────────────────


@pytest.fixture
def talks(shop, served, monkeypatch):
    """What reached ``mine_convos``, of a hub that has no ``keep_wing``."""
    found = []
    monkeypatch.setattr("mempalace.convo_miner.mine_convos", lambda **kw: found.append(kw))
    schema = mcp_server.TOOLS["mempalace_mine"]["input_schema"]
    properties = {k: v for k, v in schema["properties"].items() if k != "keep_wing"}
    old = {
        **mcp_server.TOOLS["mempalace_mine"],
        "input_schema": {**schema, "properties": properties},
    }
    monkeypatch.setitem(mcp_server.TOOLS, "mempalace_mine", old)
    return found


@every_route
def test_an_old_hub_is_asked_again_without_what_it_does_not_know(
    talks, shop, home, monkeypatch, route
):
    """It refused the whole mine for the one argument, before it did any of it."""
    hub = _Hub(home / "private")
    answer = route(hub, monkeypatch, _call("mempalace_mine", source="docs", mode="convos"))
    (mined,) = talks
    assert mined["wing"] == "shop" and not mined["keep_wing"]
    texts = [json.loads(b["text"]) for b in answer["result"]["content"]]
    assert texts[0]["success"] is True
    (note,) = [text["note"] for text in texts if "note" in text]
    assert "older than this server" in note and "second copy in 'shop'" in note
    assert hub.tools()[-2:] == ["mempalace_mine"] * 2


@every_route
def test_what_the_agent_asks_of_an_old_hub_is_not_taken_out(talks, home, monkeypatch, route):
    """Only what this server added."""
    for more in ({}, {"wing": "shop"}):
        request = _call("mempalace_mine", source="docs", mode="convos", keep_wing=True, **more)
        answer = route(_Hub(home / "private"), monkeypatch, request)
        assert answer["error"]["code"] == -32602 and "keep_wing" in answer["error"]["message"]
    assert not talks


@pytest.mark.parametrize(
    "code, message",
    [
        (-32602, "Unknown parameter 'limits' for tool mempalace_mine"),
        (-32602, "keep_wing"),
        (-32000, "Unknown parameter 'keep_wing' for tool mempalace_mine"),
        (-32602, None),
    ],
)
def test_any_other_error_is_the_answer(shop, code, message):
    sent = []
    error = {"jsonrpc": "2.0", "id": 7, "error": {"code": code, "message": message}}

    def send(call):
        sent.append(call)
        return error

    request = _call("mempalace_mine", source="docs", mode="convos")
    assert mcp_session.scoped(request, send) == error and len(sent) == 1


def test_in_the_language_of_the_light_server(shop, read, monkeypatch):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: None)
    for command in ("MINE docs", "MINE ../other"):
        params = {"name": "palace_exec", "arguments": {"command": command}}
        light.dispatch_light_stdio_request({**_call(""), "params": params})
    assert read == [str(shop.resolve() / "docs")]


def test_one_that_asks_a_hub_itself_has_no_session(shop, read, home):
    """The hooks and the CLI do, and they mine what the user told them to."""
    for ask in (mcp_server.handle_request, mcp_server._http_dispatch):
        ask(_call("mempalace_mine", source=str(home / "private")))
    assert read == [str(home / "private")] * 2


@pytest.mark.parametrize("scope", ["project", "all"])
@hub_or_none
@every_route
def test_every_route_describes_it(shop, served, home, monkeypatch, route, live, scope):
    monkeypatch.setenv("MEMPALACE_SEARCH_SCOPE", scope)
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    listed = route(_Hub(home) if live else None, monkeypatch, request)["result"]["tools"]
    name = "palace_exec" if route in (_light_proxy, _light_server) else "mempalace_mine"
    (tool,) = [tool for tool in listed if tool["name"] == name]
    assert (
        "the folder of this session" in tool["inputSchema"]["properties"]["source"]["description"]
    )
    plain = json.dumps([mcp_server.handle_request(request), light.handle_light_request(request)])
    assert "the folder of this session" not in plain


# ── what the tool says ──────────────────────────────────────────────────


def test_the_answers_do_not_name_the_home_folder(shop, served, home):
    """The agent wrote ``nothing``, and the tool was sent the full path."""
    (shop / "notes.md").write_text("A note.")
    for source, said in (("nothing", "source not found"), ("notes.md", "is a file")):
        answer = mcp_session.scoped(
            _call("mempalace_mine", source=source), mcp_server.handle_request
        )
        error = json.loads(answer["result"]["content"][0]["text"])["error"]
        assert said in error and f"'~/work/shop/{source}'" in error
        assert str(home) not in json.dumps(answer)


# ── real servers ────────────────────────────────────────────────────────


@pytest.mark.parametrize("module", ["mcp_proxy", "mcp_server", "mcp_light_server"])
def test_a_server_started_in_the_folder(work, home, tmp_path, module):
    for folder in ("shop", "other"):
        (work / folder / "notes.md").write_text(f"The lantern of {folder}. " * 40)
    calls = [_call("mempalace_mine", source=s, dry_run=True) for s in (".", "../other")]
    if module == "mcp_light_server":
        calls = list(map(_light, calls))
    code = f"import sys; sys.argv = ['x']; from mempalace import {module} as m; m.main()"
    argv = [sys.executable, "-c", code]
    if module == "mcp_light_server":
        argv = [sys.executable, "-m", "mempalace.mcp_light_server"]
    palace = str(tmp_path / "palace")
    done = subprocess.run(
        argv,
        input="".join(json.dumps(call) + "\n" for call in calls),
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=work / "shop",
        env={**os.environ, "PYTHONPATH": str(ROOT), "MEMPALACE_PALACE_PATH": palace},
        timeout=60,
    )
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(answers) == 2, done.stderr[-2000:]
    mined = json.loads(answers[0]["result"]["content"][-1]["text"])
    assert mined["success"] is True and "shop" in mined["output"], mined
    assert "outside the folder of this session" in _error_in(answers[1])
