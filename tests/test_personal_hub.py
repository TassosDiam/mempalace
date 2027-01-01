"""A session and the hub behind it, when both hide names.

The hub runs the tool, so it is the one that puts a name back, and a session sends a stand-in as it is.
One that is older, or has the switch off, would store the stand-in. One with another list would take
it for somebody else. So the hub says, with the proof of who it is, which names it hides.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import threading
from types import SimpleNamespace

import pytest

from mempalace import (
    mcp_light_server as light,
    mcp_proxy,
    mcp_server as mcp,
    mcp_session,
    server_registry,
)
from mempalace.egress import EgressRefused
from mempalace.hub_client import HubClient, forward_tool_call
from mempalace.personal import agreement, entries, palace_record
from tests._hub_fakes import LISTENER_KEY, ProvingHub

LIST = {"PERSON_1": ("Kostas Vren", "Kostas"), "HOST_1": ("harbour-box",)}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, home, palace = tmp_path / "config", tmp_path / "home" / "zoeuser", tmp_path / "palace"
    for made in (folder, home, palace):
        made.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    monkeypatch.delenv("MEMPALACE_REDACT_OUTPUT", raising=False)
    entries.save(LIST)
    return SimpleNamespace(list=folder / "personal.json", home=home, palace=palace, all=tmp_path)


def _another(key, nonce):
    return agreement.digest(key, nonce, {"PERSON_1": ("Mira",)}, ("/home/zoeuser",))


HUBS = {"same": agreement.said, "older": None, "another": _another}


@pytest.fixture
def hub(monkeypatch, cfg):
    """Starts a hub that says of its names what ``HUBS`` does, for every palace."""
    started = []

    def start(names, answer=None):
        fake = ProvingHub(answer, names=HUBS[names])
        started.append(fake)
        record = fake.info(pid=1)
        monkeypatch.setattr(server_registry, "read_live_serverinfo", lambda _palace: record)
        fake.client = HubClient(str(cfg.palace), record)
        fake.sent = lambda: [json.loads(body)["params"] for body in fake.bodies]
        return fake

    yield start
    for fake in started:
        fake.stop()


WRITE = {"wing": "shop", "room": "general", "content": "ask [PERSON_1] first"}
READ = {"query": "who is [PERSON_1]?"}
PLAIN = {"wing": "shop", "room": "general", "content": "nobody"}


def _request(name, arguments):
    params = {"name": name, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": params}


# ── What a hub says of its names ─────────────────────────────────────────


def test_what_it_says_holds_no_name_and_is_of_this_question_alone(cfg, monkeypatch):
    said = agreement.said("key", "nonce-1")
    assert len(said) == 8 and int(said, 16) >= 0
    assert said == agreement.said("key", "nonce-1")
    others = {agreement.said("key", "nonce-2"), agreement.said("other", "nonce-1")}
    with monkeypatch.context() as elsewhere:
        elsewhere.setenv("HOME", str(cfg.all))
        elsewhere.setenv("USERPROFILE", str(cfg.all))
        others.add(agreement.said("key", "nonce-1"))
    entries.save({**LIST, "PERSON_2": ("Mira",)})
    others.add(agreement.said("key", "nonce-1"))
    assert said not in others and None not in others and len(others) == 4


def test_it_says_nothing_where_it_cannot_put_a_name_back(cfg, monkeypatch):
    cfg.list.write_text("{")
    assert agreement.said("key", "nonce") is None
    entries.save(LIST)
    assert agreement.said("key", "nonce")
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert agreement.said("key", "nonce") is None


@pytest.fixture
def real_hub(tokenless_http_hub, monkeypatch, cfg):
    httpd = mcp._build_http_server("127.0.0.1", 0)
    httpd.listener_key = LISTENER_KEY
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def test_a_running_hub_says_which_names_it_hides_now(real_hub, monkeypatch):
    def names():
        conn = http.client.HTTPConnection("127.0.0.1", real_hub, timeout=5)
        try:
            return server_registry.prove_listener(conn, LISTENER_KEY, "/healthz").names
        finally:
            conn.close()

    assert names() == agreement.SAME
    monkeypatch.setattr(agreement, "digest", lambda *_: str(threading.get_ident())[-8:])
    assert names() == agreement.OTHER
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert names() is None


# ── What is sent to it ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name, given", [("mempalace_add_drawer", WRITE), ("mempalace_search", READ)]
)
def test_a_hub_with_the_same_list_gets_the_stand_in(hub, name, given):
    same = hub("same")
    same.client.call_tool(name, given)
    assert same.sent() == [{"name": name, "arguments": given}]


@pytest.mark.parametrize(
    "name, given", [("mempalace_add_drawer", WRITE), ("mempalace_search", READ)]
)
@pytest.mark.parametrize("names", ["older", "another"])
def test_any_other_hub_gets_no_stand_in(hub, names, name, given):
    other = hub(names)
    with pytest.raises(EgressRefused) as refused:
        other.client.call_tool(name, given)
    assert other.bodies == [] and "hub" in str(refused.value)
    assert "estart" in refused.value.remedy and "Kostas" not in str(refused.value)


def test_an_older_hub_does_every_other_work(hub):
    older = hub("older")
    for name, given in (("mempalace_add_drawer", PLAIN), ("mempalace_search", {"query": "a"})):
        older.client.call_tool(name, given)
    assert len(older.bodies) == 2


def test_a_hub_with_another_list_gets_no_call(hub):
    """Its ``[PERSON_1]`` is somebody else, and its answer would show both as one."""
    another = hub("another")
    with pytest.raises(EgressRefused, match="other names"):
        another.client.call_tool("mempalace_search", {"query": "a"})
    assert another.bodies == []
    assert another.client.healthy()
    another.client.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert len(another.bodies) == 1


@pytest.mark.parametrize("names", HUBS)
def test_with_the_switch_off_a_hub_gets_everything(hub, monkeypatch, names):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    any_hub = hub(names)
    any_hub.client.call_tool("mempalace_add_drawer", WRITE)
    assert any_hub.sent()[0]["arguments"] == WRITE


@pytest.mark.parametrize("names", HUBS)
def test_with_a_damaged_list_no_hub_gets_a_stand_in(hub, cfg, names):
    any_hub = hub(names)
    cfg.list.write_text("{")
    with pytest.raises(EgressRefused):
        any_hub.client.call_tool("mempalace_add_drawer", WRITE)
    any_hub.client.call_tool("mempalace_add_drawer", PLAIN)
    assert len(any_hub.bodies) == 1


# ── A session with a hub ─────────────────────────────────────────────────


def _full(request, _cfg):
    return mcp._dispatch_stdio_request(request)


def _proxy(request, cfg):
    server = SimpleNamespace(
        handle_request=lambda _: pytest.fail("ran here"), _request_is_mutating=lambda _: True
    )
    local = SimpleNamespace(load=lambda: server, note_forwarded_request=lambda: None)
    return mcp_proxy._handle(request, str(cfg.palace), local)


def _light(request, cfg):
    action = {"mempalace_add_drawer": "add_drawer", "mempalace_search": "search"}
    params = request["params"]
    tool = "palace_query" if params["name"] == "mempalace_search" else "palace_exec"
    key = "target" if tool == "palace_query" else "action"
    given = {key: action[params["name"]], **params["arguments"]}
    proxy = light._LightHubProxy(HubClient.discover(str(cfg.palace)), str(cfg.palace))
    proxy._fallback_local = lambda *_a, **_k: pytest.fail("ran here")
    proxy._param_names_for = lambda _tool: {"wing", "room", "content", "query"}
    return proxy.handle(_request(tool, given))


DOORS = {"full": _full, "proxy": _proxy, "light": _light}


@pytest.fixture(params=sorted(DOORS))
def session(request, monkeypatch, cfg):
    """A session of each kind, which must not run the call itself."""
    monkeypatch.setattr(mcp, "call_tool", lambda *_a, **_k: pytest.fail("ran here"))
    monkeypatch.setattr(mcp._config, "_palace_path", str(cfg.palace), raising=False)
    return lambda name, given: DOORS[request.param](_request(name, given), cfg)


@pytest.mark.parametrize(
    "name, given", [("mempalace_add_drawer", WRITE), ("mempalace_search", READ)]
)
def test_a_session_sends_it_as_it_is(hub, session, name, given):
    same = hub("same")
    session(name, given)
    (sent,) = [call for call in same.sent() if call["name"] == name]
    for key, value in given.items():
        assert sent["arguments"][key] == value


@pytest.mark.parametrize(
    "name, given", [("mempalace_add_drawer", WRITE), ("mempalace_search", READ)]
)
@pytest.mark.parametrize("names", ["older", "another"])
def test_a_session_says_why_it_is_not_sent_and_does_not_run_it(hub, session, names, name, given):
    other = hub(names)
    answer = session(name, given)
    said = json.loads(answer["result"]["content"][0]["text"])
    assert answer["result"]["isError"] is True and said["success"] is False
    assert "hub" in said["error"] and "user" in said["hint"]
    assert not any(call["name"] == name for call in other.sent())


def test_the_answer_of_an_older_hub_is_read_here(hub, session):
    text = json.dumps({"results": [{"text": "Kostas Vren has the keys"}]})
    reply = {"jsonrpc": "2.0", "id": 5, "result": {"content": [{"type": "text", "text": text}]}}
    hub("older", lambda _token, _body: (200, json.dumps(reply).encode()))
    shown = json.dumps(session("mempalace_search", {"query": "keys"}))
    assert "Vren" not in shown and "[PERSON_1]" in shown


def test_what_the_hub_could_not_put_back_is_said_once(hub, session):
    """The hub says it, and the session has nothing of its own to add."""
    kept = json.dumps({"kept_as_text": ["[PERSON_1]"], "hint": "as it is written"})
    blocks = [{"type": "text", "text": text} for text in ('{"success": true}', kept)]
    reply = {"jsonrpc": "2.0", "id": 5, "result": {"content": blocks}}
    hub("same", lambda _token, _body: (200, json.dumps(reply).encode()))
    answer = json.dumps(session("mempalace_add_drawer", WRITE))
    assert answer.count("kept_as_text") == 1


# ── The folder of a mine and of a sync ───────────────────────────────────


@pytest.fixture
def at_home(cfg, monkeypatch):
    """A session in ``~/Kostas shop``."""
    folder = cfg.home / "Kostas shop"
    (folder / "notes").mkdir(parents=True)
    monkeypatch.setattr(mcp_session, "_FOLDERS", ((str(folder),),))
    return folder


@pytest.mark.parametrize(
    "name, key", [("mempalace_mine", "source"), ("mempalace_sync", "project_dir")]
)
def test_the_session_opens_the_folder_itself(at_home, name, key):
    """It judges the path before a hub hears of it, and a hub was started in some other folder."""
    sent = []
    request = _request(name, {key: "~/[PERSON_1.2] shop/notes", "apply": True})
    mcp_session.scoped(request, lambda call: sent.append(call) or {"id": 5, "result": {}})
    assert sent[0]["params"]["arguments"][key] == str(at_home / "notes")


@pytest.mark.parametrize("given", ["~/x[PERSON_1]", "~/[PERSON_7]/notes"])
def test_a_folder_that_cannot_be_opened_stops_the_mine(at_home, given):
    request = _request("mempalace_mine", {"source": given})
    answer = mcp_session.scoped(request, lambda _: pytest.fail("was sent"))
    assert given[2:].strip("x/notes") in json.dumps(answer) and "'source'" in json.dumps(answer)


def test_what_is_said_of_that_folder_has_no_name(at_home):
    request = _request("mempalace_mine", {"source": "~/[PERSON_1.2] shop/none"})

    def run(call):
        said = {"error": f"no such folder: x{call['params']['arguments']['source']}y"}
        return {"id": 5, "result": {"content": [{"type": "text", "text": json.dumps(said)}]}}

    from mempalace import output_filter

    answer = output_filter.answer(request, lambda call: mcp_session.scoped(call, run))
    assert "Kostas" not in json.dumps(answer)


# ── What a conversation holds is no argument ─────────────────────────────


@pytest.mark.parametrize("names", HUBS)
def test_a_hook_files_what_was_said_as_it_was_said(hub, cfg, names):
    """Every conversation with an agent that sees stand-ins has some in it."""
    done = {"result": {"content": [{"type": "text", "text": '{"success": true}'}]}}
    any_hub = hub(names, lambda _token, _body: (200, json.dumps(done).encode()))
    entry = {"agent_name": "claude", "entry": "we said [PERSON_1]"}
    handled, result = forward_tool_call(
        str(cfg.palace), "mempalace_diary_write", entry, as_written=True
    )
    assert handled and result == {"success": True}
    (sent,) = any_hub.sent()
    assert sent["arguments"] == entry and sent["_meta"] == {"mempalace/as_written": True}


def test_a_hub_opens_nothing_in_it(monkeypatch):
    given = {}

    def write(**arguments):
        given.update(arguments)
        return {"success": True}

    write.__signature__ = __import__("inspect").signature(mcp.tool_diary_write)
    monkeypatch.setitem(mcp.TOOLS["mempalace_diary_write"], "handler", write)
    monkeypatch.setattr(mcp, "_mcp_tool_preflight_refusal", lambda *_a, **_k: None)
    request = _request("mempalace_diary_write", {"agent_name": "c", "entry": "we said [PERSON_1]"})
    request["params"]["_meta"] = {"mempalace/as_written": True}
    answer = mcp.handle_request(request)
    assert given["entry"] == "we said [PERSON_1]"
    assert len(answer["result"]["content"]) == 1  # nor does it say that something stayed
    request["params"]["_meta"] = {"progressToken": 1}  # as a client sends it
    mcp.handle_request(request)
    assert given["entry"] == "we said Kostas Vren"


@pytest.mark.parametrize("names", HUBS)
@pytest.mark.parametrize("tool", ["mine", "sync"])
def test_so_does_a_folder_that_was_typed_in_a_terminal(hub, cfg, monkeypatch, capsys, tool, names):
    """It can be called so, and the one who typed it sees the names."""
    from mempalace import cli

    done = {"result": {"content": [{"type": "text", "text": '{"success": true, "output": "a"}'}]}}
    any_hub = hub(names, lambda _token, _body: (200, json.dumps(done).encode()))
    folder = cfg.home / "[PERSON_1]"
    folder.mkdir()
    command = ["mine", str(folder)] if tool == "mine" else ["sync", str(folder)]
    monkeypatch.setattr("sys.argv", ["mempalace", *command])
    with contextlib.suppress(SystemExit):
        cli.main()
    (sent,) = any_hub.sent()
    assert sent["_meta"] == {"mempalace/as_written": True}, capsys.readouterr()
    assert str(folder) in sent["arguments"].values()


def test_the_checkpoint_of_a_hook_says_so(monkeypatch):
    from mempalace import hooks_cli, hub_client

    asked = {}
    monkeypatch.setattr(
        hub_client, "forward_tool_call", lambda *_a, **more: asked.update(more) or (True, None)
    )
    hooks_cli._apply_diary_checkpoint({"entry": "we said [PERSON_1]"})
    assert asked == {"as_written": True}


# ── The daemon ───────────────────────────────────────────────────────────


def test_a_daemon_gets_what_the_session_opened(monkeypatch):
    """It is the session that showed the names. The queue of the daemon is a file of the user, and
    the texts in it are the real ones."""
    forwarded = []
    refused = {"jsonrpc": "2.0", "id": 5, "error": {"code": -32000, "message": "a peer writes"}}
    monkeypatch.setattr(mcp, "_mcp_tool_preflight_refusal", lambda *_a, **_k: refused)
    monkeypatch.setattr(
        mcp,
        "_forward_peer_refused_write",
        lambda _id, _name, arguments, _error: forwarded.append(arguments) or (None, {"ok": True}),
    )
    mcp.call_tool(5, _request("mempalace_add_drawer", WRITE)["params"], forward_refused_writes=True)
    assert forwarded[0]["content"] == "ask Kostas Vren first"


def test_a_daemon_opens_nothing_and_refuses_nothing(monkeypatch, cfg):
    """What the session could not open is a text, and so is what a hook hands over."""
    from mempalace import service

    ran = []
    monkeypatch.setitem(
        mcp.TOOLS["mempalace_add_drawer"],
        "handler",
        lambda wing, room, content: ran.append(content) or {"success": True},
    )
    monkeypatch.setattr(mcp, "_mcp_tool_preflight_refusal", lambda *_a, **_k: None)
    payload = {"name": "mempalace_add_drawer", "palace_path": str(cfg.palace)}
    result = service.run_mcp_tool({**payload, "arguments": {**WRITE, "room": "x[PERSON_1]"}})
    assert result["success"] is True and ran == ["ask [PERSON_1] first"]


def test_a_session_refuses_nothing_before_it_knows_the_hub():
    request = _request("mempalace_add_drawer", WRITE)
    assert mcp_session.refusal(request) is None
