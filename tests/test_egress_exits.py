"""The other ways out at each ``egress_policy``: a server that listens, programs that are started,
documents, peers, the version check. And a list of every place that can open a connection."""

from __future__ import annotations

import ast
import http.client
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_egress import settings  # noqa: F401
from test_logstream_sse import _append, _open_stream, _read_frames, patched_palace  # noqa: F401
from test_mcp_http_transport import _get, _post, _send

from mempalace import (
    _net,
    cli,
    egress,
    format_miner,
    logsync,
    mcp_server as mcp,
    project_scanner,
    transport,
    update_awareness,
)
from mempalace.cli import cmd_task, cmd_update
from mempalace.egress import EgressRefused

_STRICT = ["local-only", "deny"]
_PUBLISHED = "MEMPALACE_MCP_EXTRA_ALLOWED_HOSTS"


# ── A server that listens ────────────────────────────────────────────────


@pytest.fixture
def server(tokenless_http_hub):
    """Starts the real MCP HTTP server; gives its port. ``server.client`` is the address that its
    clients come from: a test can only connect from this machine."""
    started = []

    def start(host="127.0.0.1"):
        httpd = mcp._build_http_server(host, 0)
        started.append(httpd)
        accept = httpd.get_request

        def get_request():
            request, address = accept()
            return request, address if start.client is None else (start.client, address[1])

        httpd.get_request = get_request
        threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        ).start()
        return httpd.server_address[1]

    start.client = None
    yield start
    for httpd in started:
        httpd.shutdown()
        httpd.server_close()


_CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
_EXTERNAL_CLIENTS = ["203.0.113.9", "::ffff:8.8.8.8", "2001:db8::9", "2002:c0a8:101::1", ""]
_PRIVATE_CLIENTS = ["127.0.0.1", "192.168.1.20", "100.101.102.103", "::ffff:10.0.0.5", "fe80::1%2"]


def _every_answer(port, headers=None):
    """The answer to a request for each thing that the server has, and for one it has not."""
    paths = ["/healthz", "/statusz", "/mcp", "/logstream/stream", "/sync/version_vector", "/x"]
    answers = {f"GET {path}": _send(port, "GET", path, headers)[:2] for path in paths}
    for path in ("/mcp", "/mcp/light", "/x"):
        answers[f"POST {path}"] = _post(port, path, _CALL, headers)[:2]
    answers["DELETE /mcp"] = _send(port, "DELETE", "/mcp", headers)[:2]
    return answers


@pytest.mark.parametrize(
    "level, bind, why",
    [
        *(
            ("deny", bind, "other machines can reach")
            for bind in ["0.0.0.0", "::", "", "192.168.1.20", "100.101.102.103", "box"]
        ),
        # Each client of a server there would be refused.
        *(
            ("local-only", bind, "external host")
            for bind in ["203.0.113.5", "010.0.0.1", "[2001:db8::5]"]
        ),
    ],
)
def test_a_server_where_the_level_allows_no_client_does_not_start(
    settings,  # noqa: F811
    monkeypatch,
    caplog,
    level,
    bind,
    why,
):
    path = settings(egress_policy=level)
    monkeypatch.setattr(mcp, "_http_resolve_token", lambda host: pytest.fail("made a token"))
    with pytest.raises(EgressRefused, match=why):
        mcp._build_http_server(bind, 0)
    with caplog.at_level(logging.ERROR), pytest.raises(SystemExit) as stopped:
        mcp._serve_http(bind, 0)
    assert stopped.value.code == 1
    assert "Let it listen on 127.0.0.1" in caplog.text and str(path) in caplog.text


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize("bind", ["127.0.0.1", "0.0.0.0"])
def test_a_server_that_a_proxy_publishes_does_not_start(
    settings,  # noqa: F811
    monkeypatch,
    level,
    bind,
):
    settings(egress_policy=level)
    monkeypatch.setenv(_PUBLISHED, "palace.tailnet.ts.net")
    with pytest.raises(EgressRefused, match="a proxy publishes"):
        mcp._build_http_server(bind, 0)


@pytest.mark.parametrize("address, starts", [("192.168.1.20", True), ("203.0.113.5", False)])
def test_a_name_to_listen_on_is_judged_by_the_address_it_got(
    settings,  # noqa: F811
    server,
    monkeypatch,
    address,
    starts,
):
    settings(egress_policy="local-only")
    real, bound = _net.bind_without_reverse_dns, []

    def bind(httpd):
        real(httpd)
        httpd.server_address = (address, httpd.server_address[1])
        bound.append(httpd)

    monkeypatch.setattr(_net, "bind_without_reverse_dns", bind)
    if starts:
        assert _get(server("localhost"), "/healthz")[0] == 200
        return
    with pytest.raises(EgressRefused, match="external host"):
        mcp._build_http_server("localhost", 0)
    assert bound[0].socket.fileno() == -1  # closed, and nothing could connect to it before


@pytest.mark.parametrize("level", ["ask", *_STRICT])
@pytest.mark.parametrize("bind", ["127.0.0.1", "localhost", "127.0.0.2"])
def test_a_server_on_this_machine_answers_it(settings, server, level, bind):  # noqa: F811
    if bind == "127.0.0.2" and sys.platform == "darwin":
        pytest.skip("macOS gives loopback one address")
    settings(egress_policy=level)
    conn = http.client.HTTPConnection(bind, server(bind), timeout=5)
    conn.request("GET", "/healthz")
    assert conn.getresponse().status == 200
    conn.close()


@pytest.mark.parametrize("bind", ["0.0.0.0", "127.0.0.1"])
@pytest.mark.parametrize("client", _EXTERNAL_CLIENTS)
def test_an_external_client_gets_nothing_in_local_only(
    settings,  # noqa: F811
    server,
    monkeypatch,
    bind,
    client,
):
    settings(egress_policy="local-only")
    port = server(bind)
    server.client = client
    for name in ("_http_dispatch", "_http_status_payload", "_http_serve_sync"):
        monkeypatch.setattr(mcp, name, lambda *_a: pytest.fail("reached the palace"))
    for asked, (status, body) in _every_answer(port).items():
        assert (asked, status) == (asked, 403)
        assert f"Refused: an answer to {client} (external host".encode() in body
        assert b"config.json" not in body


@pytest.mark.parametrize("client", _PRIVATE_CLIENTS)
def test_the_private_network_is_answered_in_local_only(
    settings,  # noqa: F811
    server,
    patched_palace,  # noqa: F811
    client,
):
    settings(egress_policy="local-only")
    port = server("0.0.0.0")
    server.client = client
    assert _get(port, "/healthz")[0] == _get(port, "/statusz")[0] == 200
    assert _post(port, "/mcp", _CALL)[0] == 200
    conn, stream = _open_stream(port)
    assert stream.status == 200
    settings(egress_policy="deny")
    assert stream.read() == b""  # ended before the palace is taken away
    conn.close()


def test_the_private_network_still_needs_the_token(settings, server, monkeypatch):  # noqa: F811
    settings(egress_policy="local-only")
    monkeypatch.setenv("MEMPALACE_MCP_HTTP_TOKEN", "t" * 40)
    port = server("0.0.0.0")
    server.client = "192.168.1.20"
    assert _post(port, "/mcp", _CALL)[0] == 401
    assert _post(port, "/mcp", _CALL, {"Authorization": "Bearer " + "t" * 40})[0] == 200


@pytest.mark.parametrize("client", ["203.0.113.9", "192.168.1.20"])
def test_ask_answers_every_client(settings, server, client):  # noqa: F811
    settings(egress_policy="ask")
    port = server("0.0.0.0")
    server.client = client
    assert _get(port, "/healthz", {"X-Forwarded-For": "203.0.113.9"})[0] == 200


@pytest.mark.parametrize(
    "level, why",
    [("deny", "an answer to another machine"), ("local-only", "an answer through a proxy")],
)
@pytest.mark.parametrize(
    "header",
    # What a header says about the client is not taken: the client can write it too.
    [{"X-Forwarded-For": "192.168.1.20"}, {"Via": "1.1 box"}, {"Tailscale-User-Login": "a@b"}],
)
def test_a_proxied_request_is_answered_in_ask_only(
    settings,  # noqa: F811
    server,
    level,
    why,
    header,
):
    """``tailscale serve`` in front of a server on loopback, which nobody declared."""
    settings(egress_policy=level)
    for asked, (status, body) in _every_answer(server(), header).items():
        assert (asked, status) == (asked, 403)
        assert f"Refused: {why}".encode() in body
        assert b"config.json" not in body


@pytest.mark.parametrize(
    "level, client, goes_on",
    [
        ("local-only", "192.168.1.20", True),
        ("local-only", "203.0.113.9", False),
        ("deny", "192.168.1.20", False),
    ],
)
def test_a_running_server_keeps_to_a_level_that_became_tighter(
    settings,  # noqa: F811
    server,
    patched_palace,  # noqa: F811
    level,
    client,
    goes_on,
):
    settings(egress_policy="ask")
    port = server("0.0.0.0")
    server.client = client
    assert _post(port, "/mcp", _CALL)[0] == 200
    conn, stream = _open_stream(port)
    assert stream.status == 200
    settings(egress_policy=level)
    assert _post(port, "/mcp", _CALL)[0] == (200 if goes_on else 403)
    if goes_on:
        sent = _append(body="after the level changed")
        assert _read_frames(stream, 1)[0]["id"] == sent["id"]
        settings(egress_policy="deny")
    assert stream.read().strip() == b""  # the open stream ends, with nothing more in it
    conn.close()


@pytest.mark.parametrize("bind", ["127.0.0.1", "0.0.0.0"])
def test_a_published_server_answers_nobody_once_the_level_is_tighter(
    settings,  # noqa: F811
    server,
    monkeypatch,
    bind,
):
    """Every request can come through the proxy, and one that adds no header leaves no trace."""
    settings(egress_policy="ask")
    monkeypatch.setenv(_PUBLISHED, "palace.tailnet.ts.net")
    port = server(bind)
    assert _get(port, "/healthz")[0] == 200
    settings(egress_policy="local-only")
    status, body = _get(port, "/healthz")
    assert status == 403 and b"an answer through a proxy" in body


@pytest.mark.parametrize(
    "level, words, published, remedy",
    [
        ("deny", ["--host", "0.0.0.0"], False, "Let it listen on 127.0.0.1"),
        ("deny", [], True, f"with no {_PUBLISHED}"),
        ("local-only", ["--host", "0.0.0.0"], True, f"with no {_PUBLISHED}"),
        ("local-only", ["--host", "203.0.113.5"], False, "Let it listen on 127.0.0.1"),
        ("local-only", ["--host", "0.0.0.0"], False, None),
        ("local-only", ["--host", "100.101.102.103"], False, None),
    ],
)
def test_serve_stops_before_it_makes_anything(
    settings,  # noqa: F811
    monkeypatch,
    capsys,
    tmp_path,
    level,
    words,
    published,
    remedy,
):
    settings(egress_policy=level)
    if published:
        monkeypatch.setenv(_PUBLISHED, "palace.tailnet.ts.net")
    started = []

    def start(*command, **_options):
        started.append(command)
        raise SystemExit(0)

    monkeypatch.setattr("os.execve", start)
    monkeypatch.setattr(subprocess, "run", start)
    palace = tmp_path / "palace"
    monkeypatch.setattr(sys, "argv", ["mempalace", "--palace", str(palace), "serve", *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    said = capsys.readouterr()
    if remedy is None:
        assert started and stopped.value.code == 0
        return
    assert not started and stopped.value.code == 1
    assert remedy in said.err
    assert "Starting" not in said.out
    assert not palace.exists()


# ── Programs that are started ────────────────────────────────────────────


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize("runner", ["codex", "claude"])
def test_no_agent_is_started_for_a_task(
    settings,  # noqa: F811
    monkeypatch,
    palace_path,
    tmp_path,
    level,
    runner,
):
    settings(egress_policy=level)
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: pytest.fail("started"))
    args = SimpleNamespace(
        palace=palace_path,
        task_action="launch",
        correlation_id="task_x",
        runner=runner,
        workspace=str(tmp_path),
        agent=None,
        json=False,
    )
    with pytest.raises(EgressRefused, match=f"starting {runner} for a task") as raised:
        cmd_task(args)
    assert "to its own provider" in raised.value.remedy


@pytest.mark.parametrize("shell", [None, "1"])
def test_an_agent_that_is_started_keeps_the_login_to_the_hub(settings, monkeypatch, shell):  # noqa: F811
    """It works for the user, who may need a private model there."""
    settings()
    name = "HF_HUB_DISABLE_IMPLICIT_TOKEN"
    monkeypatch.setenv(name, "1")
    if shell is None:
        monkeypatch.delenv(name)
    monkeypatch.setattr(egress, "_own_process", False)
    monkeypatch.setattr(egress, "_set_here", set())
    for _ in range(2):
        egress.install_guard()
    assert os.environ[name] == "1"
    given = egress.environment_of_the_user()
    assert given.get(name) == shell
    assert given == {k: v for k, v in os.environ.items() if k != name or shell}


def test_git_starts_no_gpg_for_the_authors(monkeypatch, tmp_path):
    """``log.showSignature`` has ``git log`` verify each commit, and gpg can ask a key server."""
    ran = []
    real = subprocess.run

    def run(command, **options):
        ran.append(command)
        return real(command, **options)

    def git(*words):
        real(["git", "-C", str(tmp_path), *words], check=True, capture_output=True)

    marker = tmp_path / "gpg-ran"
    gpg = tmp_path / "gpg.sh"
    gpg.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 1\n')
    gpg.chmod(0o755)
    git("init", "-q")
    for name, value in {
        "user.name": "Alice",
        "user.email": "alice@example.com",
        "log.showSignature": "true",
        "gpg.program": str(gpg),
    }.items():
        git("config", name, value)
    git("commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "first")
    # A commit with a signature, since git asks for none to be verified without one.
    raw = real(
        ["git", "-C", str(tmp_path), "cat-file", "commit", "HEAD"], capture_output=True
    ).stdout
    head, _, message = raw.partition(b"\n\n")
    signature = b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----"
    signed = real(
        ["git", "-C", str(tmp_path), "hash-object", "-t", "commit", "-w", "--stdin"],
        input=head + signature + b"\n\n" + message,
        capture_output=True,
        check=True,
    ).stdout.decode()
    git("reset", "-q", "--soft", signed.strip())
    git("log")
    assert marker.exists() or sys.platform == "win32"
    marker.unlink(missing_ok=True)

    monkeypatch.setattr(subprocess, "run", run)
    assert project_scanner._git_authors(tmp_path) == [("Alice", "alice@example.com")]
    assert not marker.exists()
    assert "log.showSignature=false" in ran[-1]


# ── Documents, peers, the version ────────────────────────────────────────


def test_a_document_is_read_from_the_disk_whatever_its_path_looks_like(monkeypatch):
    """``convert`` of the library fetches a path that starts with ``http:``."""
    read = []

    class MarkItDown:
        def convert_local(self, path):
            read.append(path)
            return SimpleNamespace(text_content="text")

    monkeypatch.setitem(sys.modules, "markitdown", SimpleNamespace(MarkItDown=MarkItDown))
    path = Path("http:/example.com/report.pdf")
    assert format_miner._extract_via_markitdown(path) == "text"
    assert read == [str(path)]


def test_a_peer_that_is_refused_is_an_error_of_that_peer_and_is_said_once(
    settings,  # noqa: F811
    monkeypatch,
    caplog,
    tmp_path,
):
    path = settings(egress_policy="deny")
    monkeypatch.setattr("mempalace._net.urlopen", lambda *_a, **_k: pytest.fail("a request"))
    peers = [
        {"name": "one", "url": "http://100.101.102.103:8765"},
        {"name": "two", "url": "https://hub.example.com"},
    ]
    link = SimpleNamespace(peers=lambda: peers)
    for _round in range(3):
        rounds = logsync.sync_all(None, str(tmp_path), transport=link)
    assert [(stats["peer_name"], stats["refused"]) for stats in rounds] == [
        ("one", True),
        ("two", True),
    ]
    assert "Refused: a request to a peer to http://100.101" in rounds[0]["error"]
    assert str(path) not in rounds[0]["error"]
    said = [record.getMessage() for record in caplog.records]
    assert len(said) == 2 and all(str(path) in line for line in said)
    with pytest.raises(transport.TransportError):
        transport.http_request("https://hub.example.com", "t", "/sync/ops")


@pytest.mark.parametrize("level", _STRICT)
def test_the_version_is_not_asked_for(settings, monkeypatch, capsys, level):  # noqa: F811
    settings(egress_policy=level)
    monkeypatch.setattr(update_awareness, "urlopen", lambda *_a, **_k: pytest.fail("a request"))
    with pytest.raises(SystemExit) as stopped:
        cmd_update(SimpleNamespace(update_action="check"))
    assert stopped.value.code == 1
    said = capsys.readouterr().err
    assert "Refused: the check for a new version to https://pypi.org" in said
    assert 'Only "ask" allows an external host.' in said


# ── Every place that can open a connection ───────────────────────────────

_OPENS = {
    "HTTPConnection",
    "HTTPSConnection",
    "MilvusClient",
    "SentenceTransformer",
    "build_opener",
    "convert",
    "create_connection",
    "getaddrinfo",
    "gethostbyname",
    "gethostbyaddr",
    "getfqdn",
    "hf_hub_download",
    "open_connection",
    "open_download",
    "snapshot_download",
    "urlopen",
    "urlretrieve",
}
_LIBRARIES = {
    "aiohttp", "ftplib", "grpc", "httpx", "imaplib", "paramiko", "poplib", "psycopg", "pymilvus",
    "requests", "sentence_transformers", "smtplib", "telnetlib", "urllib3", "websocket",
    "websockets", "xmlrpc",
}  # fmt: skip
_ROOT = Path(__file__).resolve().parents[1]


def _exits(tree: ast.AST) -> set:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "attr", getattr(node.func, "id", None))
            if name in _OPENS:
                found.add(name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            named = [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            named = named or [alias.name for alias in node.names]
            level = getattr(node, "level", 0)
            found |= {n for n in (m.partition(".")[0] for m in named) if n in _LIBRARIES} - (
                {n for n in _LIBRARIES if level}
            )
    return found


def test_no_connection_is_opened_outside_the_gate():
    """A new place goes in this list with the check that comes before it."""
    allowed = {
        # The gate, and the only two ways through it: a request and a connection.
        "mempalace/egress.py": {"create_connection", "getaddrinfo"},
        "mempalace/_net.py": {"HTTPConnection", "HTTPSConnection", "build_opener"},
        # They call ``_net.urlopen``.
        "mempalace/backends/qdrant.py": {"urlopen"},
        "mempalace/llm_client.py": {"urlopen"},
        "mempalace/transport.py": {"urlopen"},
        "mempalace/update_awareness.py": {"urlopen"},
        # They judge the address first, and write it out for the library.
        "mempalace/backends/milvus.py": {"MilvusClient", "pymilvus"},
        "mempalace/backends/pgvector.py": {"psycopg"},
        # It calls ``_net.open_download``, for a model that ``embedding.model_files`` found neither
        # on the disk nor refused by the level.
        "mempalace/_model_download.py": {"open_download"},
        # httpx is imported for its error class, which chromadb raises.
        "mempalace/embedding.py": {"httpx"},
        # It gets a folder on this machine, and may not look elsewhere.
        "mempalace/embeddinggemma2.py": {"SentenceTransformer", "sentence_transformers"},
    }
    found = {}
    for folder in ("mempalace", "plugins"):
        for path in sorted((_ROOT / folder).rglob("*.py")):
            exits = _exits(ast.parse(path.read_text(encoding="utf-8")))
            if exits:
                found[path.relative_to(_ROOT).as_posix()] = exits
    assert found == allowed


def test_every_request_goes_through_the_gate_of_this_package():
    """``urlopen`` of the standard library is imported nowhere."""
    for path in (_ROOT / "mempalace").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.module == "urllib.request":
                assert "urlopen" not in {alias.name for alias in node.names}, path
            if isinstance(node, ast.Attribute) and node.attr == "urlopen":
                assert getattr(node.value, "id", "") == "_net", path
