"""Work goes to no hub or daemon whose ``egress_policy`` is looser than that of who asks.

A hub or daemon keeps the environment it was started with. A command that runs with ``deny`` in
its own environment used to hand its work to a hub that runs with ``ask``, which then sent the
text out. It stops now, and does not do the work itself either, for the hub holds the writer lease.
"""

from __future__ import annotations

import http.client
import json
import sys
import threading
from types import SimpleNamespace

import pytest
from test_antigravity_sidecar_bridge import _load_bridge
from test_egress import settings  # noqa: F401

from mempalace import daemon, egress, mcp_proxy, mcp_server as mcp, server_registry
from mempalace.hub_client import HubClient, forward_tool_call
from tests._daemon_fakes import DaemonListener
from tests._hub_fakes import LISTENER_KEY, ProvingHub

_LOOSER = [("deny", "ask"), ("deny", "local-only"), ("deny", None), ("local-only", "ask")]
_SAID = 'egress_policy "deny", the palace hub with "ask"'


@pytest.fixture
def hub(monkeypatch, tmp_path):
    """Starts a hub with a level and registers it for every palace."""
    started = []

    def start(level, guard=False, **info):
        fake = ProvingHub(level=level, guard=guard)
        started.append(fake)
        record = fake.info(pid=1, **info)
        monkeypatch.setattr(server_registry, "read_live_serverinfo", lambda _palace: record)
        fake.client = HubClient(str(tmp_path), record)
        return fake

    yield start
    for fake in started:
        fake.stop()


def _call(name="mempalace_add_drawer", method="tools/call"):
    arguments = {"wing": "w", "room": "r", "content": "text"}
    params = {"name": name, "arguments": arguments} if method == "tools/call" else {}
    return {"jsonrpc": "2.0", "id": 5, "method": method, "params": params}


# ── The hub ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("own, theirs", _LOOSER)
def test_a_hub_with_a_looser_level_gets_nothing(settings, hub, own, theirs):  # noqa: F811
    settings(egress_policy=own)
    looser = hub(theirs)
    for use in (looser.client.healthy, lambda: looser.client.call_tool("mempalace_status", {})):
        with pytest.raises(egress.EgressRefused):
            use()
    assert (looser.tokens, looser.bodies) == ([], [])


@pytest.mark.parametrize(
    "own, theirs", [("ask", None), ("ask", "ask"), ("local-only", "deny"), ("deny", "deny")]
)
def test_a_hub_as_strict_as_the_command_does_its_work(settings, hub, own, theirs):  # noqa: F811
    settings(egress_policy=own)
    as_strict = hub(theirs)
    assert as_strict.client.healthy()
    as_strict.client.call_tool("mempalace_status", {})
    assert len(as_strict.bodies) == 1


def test_a_hub_on_the_network_is_not_connected_to_in_deny(settings, monkeypatch):  # noqa: F811
    settings(egress_policy="deny")
    monkeypatch.setattr(egress, "connect", lambda *_a: pytest.fail("connected"))
    info = {"host": "100.101.102.103", "port": 8765, "listener_key": LISTENER_KEY}
    with pytest.raises(egress.EgressRefused, match="work for the palace hub to http://100.101"):
        HubClient("/palace", info).healthy()


def test_a_running_hub_says_the_level_that_holds_now(settings, tokenless_http_hub):  # noqa: F811
    httpd = mcp._build_http_server("127.0.0.1", 0)
    httpd.listener_key = LISTENER_KEY
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        for level in ("local-only", "ask", "deny"):
            settings(egress_policy=level)
            conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            assert server_registry.prove_listener(conn, LISTENER_KEY, "/healthz").level == level
            conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


# ── Who hands work to it ─────────────────────────────────────────────────


def test_a_hook_gets_the_refusal_as_the_answer(settings, hub, tmp_path):  # noqa: F811
    """``(False, None)`` would have the hook write the entry itself, against the lease."""
    settings(egress_policy="deny")
    looser = hub("ask")
    handled, result = forward_tool_call(str(tmp_path), "mempalace_diary_write", {"entry": "x"})
    assert handled and result["success"] is False and _SAID in result["error"]
    assert looser.bodies == []


@pytest.mark.parametrize("command", ["mine", "sync", "search"])
def test_a_command_stops_with_both_levels_and_what_to_do(
    settings,  # noqa: F811
    hub,
    monkeypatch,
    capsys,
    tmp_path,
    command,
):
    from mempalace import cli
    from mempalace.config import MempalaceConfig

    path = settings(egress_policy="deny")
    palace, project = tmp_path / "palace", tmp_path / "project"
    project.mkdir()
    (project / "a.md").write_text("The team moved the release to Friday.")
    fingerprint = MempalaceConfig(palace_path=str(palace)).search_config_fingerprint
    looser = hub(
        "ask", capabilities=["search_cli_compatible"], search_config_fingerprint=fingerprint
    )
    words = {"mine": [str(project)], "sync": [str(project)], "search": ["release"]}[command]
    monkeypatch.setattr(sys, "argv", ["mempalace", "--palace", str(palace), command, *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capsys.readouterr().err
    assert _SAID in said
    assert f"Restart the palace hub with the same setting. The level here comes from {path}" in said
    assert "forwarding" not in said
    assert looser.bodies == []
    assert not palace.exists()


def _full_server(request, _palace):
    return mcp._route_stdio_request(request)


def _proxy(request, palace):
    server = SimpleNamespace(handle_request=lambda call: {"here": call["method"]})
    local = SimpleNamespace(load=lambda: server, note_forwarded_request=lambda: None)
    return mcp_proxy._send(request, palace, local)


@pytest.mark.parametrize("send", [_full_server, _proxy])
def test_an_mcp_server_answers_a_tool_call_with_an_error(
    settings,  # noqa: F811
    hub,
    monkeypatch,
    tmp_path,
    send,
):
    path = settings(egress_policy="deny")
    looser = hub("ask")
    monkeypatch.setattr(mcp, "handle_request", lambda call: pytest.fail("ran here"))
    answer = send(_call(), str(tmp_path))
    assert answer["id"] == 5 and answer["result"]["isError"] is True
    said = json.loads(answer["result"]["content"][0]["text"])
    assert said["success"] is False and _SAID in said["error"]
    assert str(path) not in json.dumps(answer)
    assert looser.bodies == []


@pytest.mark.parametrize("send", [_full_server, _proxy])
def test_an_mcp_server_still_starts_and_lists_its_tools(
    settings,  # noqa: F811
    hub,
    monkeypatch,
    tmp_path,
    send,
):
    settings(egress_policy="deny")
    looser = hub("ask")
    monkeypatch.setattr(mcp, "handle_request", lambda call: {"here": call["method"]})
    for method in ("initialize", "tools/list"):
        answer = send(_call(method=method), str(tmp_path))
        assert answer["here"] == method
    assert looser.bodies == []


def test_the_light_server_answers_a_tool_call_with_an_error(
    settings,  # noqa: F811
    hub,
    monkeypatch,
    tmp_path,
):
    from mempalace import mcp_light_server as light

    settings(egress_policy="deny")
    looser = hub("ask")
    proxy = light._LightHubProxy(looser.client, str(tmp_path))
    monkeypatch.setattr(proxy, "_fallback_local", lambda *_a, **_k: pytest.fail("ran here"))
    call = _call("palace_query")
    call["params"]["arguments"] = {"query": 'search "release"'}
    answer = proxy.handle(call)
    assert answer["result"]["isError"] is True
    assert _SAID in json.loads(answer["result"]["content"][0]["text"])["error"]
    assert looser.bodies == []


def test_the_sidecar_does_not_read_the_palace_beside_the_hub(settings, hub):  # noqa: F811
    settings(egress_policy="deny")
    bridge = _load_bridge("test_egress_bridge")
    with pytest.raises(egress.EgressRefused):
        bridge._hub_call(hub("ask").client, "mempalace_status")


# ── The daemon ───────────────────────────────────────────────────────────


@pytest.fixture
def running(monkeypatch, tmp_path):
    """Starts a daemon with a level and registers it for the palace; gives a client of it."""
    monkeypatch.setenv(daemon.STATE_ROOT_ENV, str(tmp_path / "state"))
    palace = daemon.canonical_palace_path(str(tmp_path / "palace"))
    started = []

    def start(level, guard=False):
        fake = DaemonListener(proof_key=LISTENER_KEY, level=level, guard=guard)
        started.append(fake)
        daemon.ensure_token(palace)
        endpoint = {"host": "127.0.0.1", "port": fake.port, "listener_key": LISTENER_KEY}
        daemon._write_private(daemon.endpoint_path(palace), json.dumps(endpoint))
        return fake, daemon.DaemonClient(palace)

    yield start
    for fake in started:
        fake.stop()


@pytest.mark.parametrize("own, theirs", _LOOSER)
def test_a_daemon_with_a_looser_level_gets_no_job(settings, running, own, theirs):  # noqa: F811
    settings(egress_policy=own)
    fake, client = running(theirs)
    with pytest.raises(egress.EgressRefused, match="the palace daemon with"):
        client.submit("mine", {"source": "x"})
    # What it was asked for its proof, and nothing with the token.
    assert set(fake.tokens) == {None}


def test_a_daemon_with_a_looser_level_can_still_be_asked_and_stopped(
    settings,  # noqa: F811
    running,
):
    """The remedy is to restart it."""
    settings(egress_policy="deny")
    _fake, client = running("ask")
    assert client.health()["ok"] is True
    assert daemon.stop_daemon(client.palace_path) is True


def test_a_daemon_as_strict_as_the_command_gets_the_job(settings, running):  # noqa: F811
    settings(egress_policy="deny")
    _fake, client = running("deny")
    assert client.submit("mine", {"source": "x"})["state"] == "queued"


def test_a_running_daemon_says_the_level_that_holds_now(settings, monkeypatch, tmp_path):  # noqa: F811
    from tests.test_daemon import _start_server, _stop_server

    settings(egress_policy="deny")
    client, thread, _palace, holders = _start_server(tmp_path, monkeypatch, lambda *_a: {})
    try:
        for level in ("deny", "ask"):
            settings(egress_policy=level)
            conn = http.client.HTTPConnection(client.host, client.port, timeout=5)
            context = server_registry.DAEMON_PROOF_CONTEXT
            said = server_registry.prove_listener(
                conn, client.listener_key, "/proof", context=context
            )
            assert said.level == level
            conn.close()
    finally:
        _stop_server(client, thread, holders)


def test_a_refused_write_is_not_reported_as_one_that_may_have_landed(
    settings,  # noqa: F811
    running,
    monkeypatch,
):
    from mempalace import daemon_forward

    settings(egress_policy="deny")
    _fake, client = running("ask")
    health = {"ok": True, "worker_alive": True, "pid": 77, "palace_path": client.palace_path}
    monkeypatch.setattr(daemon_forward, "lease_holder_is_daemon", lambda *_a: True)
    monkeypatch.setattr(daemon.DaemonClient, "health", lambda *_a, **_k: health)
    with pytest.raises(daemon_forward.NotForwarded, match="the palace daemon with .ask."):
        daemon_forward.forward_write(client.palace_path, 1, "mempalace_add_drawer", {}, 77)
