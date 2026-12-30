"""``exclude_projects`` and what an agent stores itself, through the MCP tools.

Each agent session starts an MCP server of its own over stdio, in the folder of its project. In a
session of an excluded project that server refuses every tool that writes, before a hub, which
serves all sessions and cannot tell them apart, hears of the call. The tools that read work.
"""
# ruff: noqa: F811  (the fixtures of the other file)

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_exclude_projects import SECRET, exclude, home  # noqa: F401

from mempalace import mcp_light_server, mcp_proxy, mcp_server, mcp_session
from mempalace.hub_client import HubClient
from mempalace.tool_capabilities import MUTATING_TOOLS, READ_TOOLS, TOOL_CAPABILITIES

ROOT = Path(__file__).resolve().parents[1]
CODE = -32006


@pytest.fixture
def session(home, monkeypatch):
    """Says where the session of this server is, as Claude Code does and by the folder it runs in."""

    def start(project=None, folder=None):
        if project is None:
            monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
        else:
            monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project))
        monkeypatch.chdir(folder or home)
        monkeypatch.setattr(mcp_session, "_FOLDERS", mcp_session._session_folders())
        claimed = mcp_session._session_folders(confirmed=False)
        monkeypatch.setattr(mcp_session, "_CLAIMED", claimed)

    return start


def _call(name, **arguments):
    params = {"name": name, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}


def _refused(answer):
    return answer is not None and answer.get("error", {}).get("code") == CODE


def _refuses(name="mempalace_add_drawer"):
    return _refused(mcp_session.refusal(_call(name)))


# ── which calls ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", sorted(TOOL_CAPABILITIES))
def test_a_tool_that_writes_is_refused_and_one_that_reads_is_not(session, exclude, home, name):
    exclude("~/work/infra")
    session(home / "work/infra")
    assert _refuses(name) == (name in MUTATING_TOOLS)
    assert not (name in READ_TOOLS and _refuses(name))


def test_a_tool_this_version_does_not_know_is_refused(session, exclude, home):
    """The hub can be newer than this server, and its new tool one that writes."""
    exclude("~/work/infra")
    session(home / "work/infra")
    assert _refuses("mempalace_write_in_a_new_way")


@pytest.mark.parametrize(
    "request_",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "a_prompt"}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["mempalace_add_drawer"]},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["x"]}},
        [_call("mempalace_add_drawer")],
        "tools/call",
    ],
)
def test_what_is_no_call_of_a_tool_is_left_to_the_server(session, exclude, home, request_):
    exclude("~/work/infra")
    session(home / "work/infra")
    assert mcp_session.refusal(request_) is None


def test_the_answer_says_why_and_names_no_folder(session, exclude, home):
    exclude("~/work/infra")
    session(home / "work/infra")
    answer = mcp_session.refusal(_call("mempalace_diary_write", entry=SECRET))
    assert answer["id"] == 7 and answer["jsonrpc"] == "2.0"
    assert answer["error"]["data"] == {"tool": "mempalace_diary_write"}
    message = answer["error"]["message"]
    assert "exclude_projects" in message and "nothing of it is stored" in message
    assert "infra" not in json.dumps(answer) and "larkspur" not in json.dumps(answer)


# ── which session ───────────────────────────────────────────────────────


def test_without_the_setting_nothing_is_refused(session, home):
    session(home / "work/infra", home / "work/infra")
    assert not _refuses()


def test_a_session_of_another_project_stores(session, exclude, home):
    exclude("~/work/infra")
    (home / "work/infra-docs").mkdir()
    for folder in ("work/app", "work/infra-docs", "work"):
        session(home / folder, home / folder)
        assert not _refuses()


@pytest.mark.parametrize("inside", ["", "modules/network"])
def test_the_project_claude_code_names(session, exclude, home, inside):
    exclude("~/work/infra")
    (home / "work/infra" / inside).mkdir(parents=True, exist_ok=True)
    session(home / "work/infra" / inside, home)
    assert _refuses()


@pytest.mark.parametrize("project", [None, "", "  "])
def test_a_client_that_names_none_goes_by_the_folder_it_runs_in(session, exclude, home, project):
    exclude("~/work/infra")
    session(project, home / "work/infra")
    assert _refuses()


def test_a_client_started_from_a_session_of_another_project(session, exclude, home):
    """It has the variable of the session it was started from, and a folder of its own."""
    exclude("~/work/infra")
    session(home / "work/app", home / "work/infra")
    assert _refuses()


def test_a_parent_of_the_project_in_the_list(session, exclude, home):
    exclude("~/work")
    session(home / "work/infra", home)
    assert _refuses()


def _worktree(project, folder):
    git = project / ".git/worktrees/one"
    git.mkdir(parents=True)
    (git / "commondir").write_text("../..\n")
    (git / "gitdir").write_text(f"{folder}/.git\n")
    (folder / "deep").mkdir(parents=True)
    (folder / ".git").write_text(f"gitdir: {git}\n")
    return folder


@pytest.mark.parametrize("inside", ["", "deep"])
def test_a_worktree_of_the_project_also_once_it_is_gone(session, exclude, home, inside):
    """An agent that finishes a branch removes its worktree, and then writes its diary."""
    exclude("~/work/infra")
    tree = _worktree(home / "work/infra", home / "trees/one")
    session(tree / inside, home)
    assert _refuses()
    shutil.rmtree(tree)
    assert _refuses()


def test_a_folder_in_a_worktree_counts_as_that_folder_of_the_project(session, exclude, home):
    exclude("~/work/infra/deep")
    tree = _worktree(home / "work/infra", home / "trees/one")
    session(tree / "deep", home)
    shutil.rmtree(tree)
    assert _refuses()
    session(home / "work/infra", home)
    assert not _refuses()


@pytest.mark.skipif(os.name == "nt", reason="a folder in use cannot be renamed on Windows")
def test_the_folder_is_the_one_the_session_began_in(session, exclude, home):
    exclude("~/work/infra")
    session(None, home / "work/infra")
    (home / "work/infra").rename(home / "work/renamed")
    assert os.getcwd() == str((home / "work/renamed").resolve())
    assert _refuses()


def test_a_session_whose_folder_nobody_can_tell(session, exclude, home, monkeypatch):
    def gone():
        raise FileNotFoundError(2, "No such file or directory")

    exclude("~/work/infra")
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    with monkeypatch.context() as patched:
        patched.setattr(os, "getcwd", gone)
        folders = mcp_session._session_folders()
    for name in ("_FOLDERS", "_CLAIMED"):
        monkeypatch.setattr(mcp_session, name, folders)
    assert folders == ()
    assert _refuses()
    exclude(raw=[])
    assert not _refuses()


# ── the setting ─────────────────────────────────────────────────────────


def test_a_project_added_while_the_session_runs(session, exclude, home):
    exclude("~/work/app")
    session(home / "work/infra")
    assert not _refuses()
    exclude("~/work/infra")
    assert _refuses()
    exclude("~/work/app")
    assert not _refuses()


@pytest.mark.parametrize("raw", ["~/work/larkspur", ["~/work/app", "larkspur"], {"larkspur": 1}])
def test_a_list_that_cannot_be_read_stops_every_write(session, exclude, home, raw):
    exclude(raw=raw)
    session(home / "work/app")
    answer = mcp_session.refusal(_call("mempalace_kg_add"))
    assert _refused(answer) and "exclude_projects in config.json" in answer["error"]["message"]
    assert "larkspur" not in json.dumps(answer)
    assert not _refuses("mempalace_search")


# ── each way a call takes over stdio ────────────────────────────────────


class _Hub(HubClient):
    """A live hub that notes what it was sent."""

    def __init__(self):
        super().__init__("/p", {"host": "127.0.0.1", "port": 9})
        self.sent = []

    def post(self, request, **_kw):
        self.sent.append(request)
        result = {"tools": []} if request["method"] == "tools/list" else {"content": []}
        return {"jsonrpc": "2.0", "id": request.get("id"), "result": result}

    def tools(self):
        return [r["params"]["name"] for r in self.sent if r["method"] == "tools/call"]


class _Unloaded(mcp_proxy._LocalServer):
    """The storage stack, which a refused call does not need."""

    def load(self):
        raise AssertionError("the local server was loaded")


def _thin_proxy(hub, monkeypatch, request):
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    return mcp_proxy._handle(request, "/p", _Unloaded())


def _full_server(hub, monkeypatch, request):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    monkeypatch.setattr(mcp_server, "handle_request", _not_here)
    return mcp_server._dispatch_stdio_request(request)


def _not_here(request):
    raise AssertionError("the call was run")


LIGHT = {
    "mempalace_add_drawer": ("palace_exec", f'ADD IN w/r "{SECRET}" SOURCE notes.md'),
    "mempalace_search": ("palace_query", 'SEARCH "the cedar gate"'),
    "mempalace_task_create": (
        "palace_coordinate",
        f'TASK CREATE project:p from:f to:t goal:"{SECRET}" branch:b base:c done:"d"',
    ),
}


def _light(request):
    name, command = LIGHT[request["params"]["name"]]
    return {**request, "params": {"name": name, "arguments": command}}


def _light_proxy(hub, monkeypatch, request):
    monkeypatch.setattr(HubClient, "discover", classmethod(lambda cls, palace: hub))
    monkeypatch.setattr(mcp_light_server._LightHubProxy, "_fallback_local", _not_here)
    proxy = mcp_light_server._LightHubProxy(hub or _Hub(), "/p")
    proxy.hub = hub
    return proxy.handle(_light(request))


def _light_server(hub, monkeypatch, request):
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
    monkeypatch.setattr(mcp_server, "handle_request", _not_here)
    monkeypatch.setattr(mcp_server, "_mcp_tool_preflight_refusal", lambda *a, **kw: None)
    return mcp_light_server.dispatch_light_stdio_request(_light(request))


ROUTES = [_thin_proxy, _full_server, _light_proxy, _light_server]


@pytest.mark.parametrize("live", [True, False], ids=["hub", "no hub"])
@pytest.mark.parametrize("tool", ["mempalace_add_drawer", "mempalace_task_create"])
@pytest.mark.parametrize("route", ROUTES)
def test_no_route_lets_a_write_through(session, exclude, home, monkeypatch, route, tool, live):
    exclude("~/work/infra")
    session(home / "work/infra")
    hub = _Hub() if live else None
    answer = route(hub, monkeypatch, _call(tool, content=SECRET))
    assert _refused(answer) and answer["error"]["data"] == {"tool": tool}
    assert hub is None or not hub.tools()


@pytest.mark.parametrize("route", ROUTES)
def test_a_search_goes_on(session, exclude, home, monkeypatch, route):
    exclude("~/work/infra")
    session(home / "work/infra")
    hub = _Hub()
    assert "result" in route(hub, monkeypatch, _call("mempalace_search", query="cedar"))
    assert hub.tools() == ["mempalace_search"]


@pytest.mark.parametrize("route", ROUTES)
def test_a_write_of_another_project_goes_on(session, exclude, home, monkeypatch, route):
    exclude("~/work/infra")
    session(home / "work/app")
    hub = _Hub()
    assert "result" in route(hub, monkeypatch, _call("mempalace_add_drawer", content=SECRET))
    assert hub.tools()[-1:] == ["mempalace_add_drawer"]  # the light one asks for the wings first


def test_a_hub_started_in_the_folder_serves_the_other_sessions(session, exclude, home):
    """Its own folder says nothing about the session a call is from."""
    exclude("~/work/infra")
    session(home / "work/infra", home / "work/infra")
    for dispatch in (mcp_server._http_dispatch, mcp_server.handle_request):
        answer = dispatch(_call("mempalace_add_drawer", wing="w"))
        assert not _refused(answer)


# ── the real server ─────────────────────────────────────────────────────


@pytest.mark.parametrize("module", ["mcp_proxy", "mcp_server", "mcp_light_server"])
def test_a_server_started_in_the_folder(exclude, home, tmp_path, module):
    exclude("~/work/infra")
    call = _call("mempalace_kg_add", subject="gate", predicate="is", object="cedar")
    if module == "mcp_light_server":
        call["params"] = {"name": "palace_exec", "arguments": "KG ADD gate -> is -> cedar"}
    code = f"import sys; sys.argv = ['x']; from mempalace import {module} as m; m.main()"
    argv = [sys.executable, "-c", code]
    if module == "mcp_light_server":
        argv = [sys.executable, "-m", "mempalace.mcp_light_server"]
    done = subprocess.run(
        argv,
        input=json.dumps(call) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=home / "work/infra",
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        timeout=60,
    )
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    assert [_refused(a) for a in answers] == [True], done.stderr[-2000:]
    assert not list((tmp_path / "config").rglob("knowledge_graph.sqlite3"))


def test_the_module_needs_nothing_heavy():
    code = "import sys, mempalace.mcp_session; print('chromadb' in sys.modules)"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)
    assert done.stdout.strip() == "False", done.stderr
