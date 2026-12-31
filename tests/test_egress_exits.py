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
from test_logstream_sse import _open_stream, patched_palace  # noqa: F401
from test_mcp_http_transport import _get, _post

from mempalace import (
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
    """Starts the real MCP HTTP server; gives its port."""
    started = []

    def start(host="127.0.0.1"):
        httpd = mcp._build_http_server(host, 0)
        started.append(httpd)
        threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        ).start()
        return httpd.server_address[1]

    yield start
    for httpd in started:
        httpd.shutdown()
        httpd.server_close()


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize("bind", ["0.0.0.0", "::", "", "192.168.1.20", "100.101.102.103", "box"])
def test_a_server_that_others_can_reach_does_not_start(
    settings,  # noqa: F811
    monkeypatch,
    caplog,
    level,
    bind,
):
    path = settings(egress_policy=level)
    monkeypatch.setattr(mcp, "_http_resolve_token", lambda host: pytest.fail("made a token"))
    with pytest.raises(EgressRefused, match="other machines can reach"):
        mcp._build_http_server(bind, 0)
    with caplog.at_level(logging.ERROR), pytest.raises(SystemExit) as stopped:
        mcp._serve_http(bind, 0)
    assert stopped.value.code == 1
    assert "Let it listen on 127.0.0.1" in caplog.text and str(path) in caplog.text


@pytest.mark.parametrize("level", _STRICT)
def test_a_server_that_a_proxy_publishes_does_not_start(settings, monkeypatch, level):  # noqa: F811
    settings(egress_policy=level)
    monkeypatch.setenv(_PUBLISHED, "palace.tailnet.ts.net")
    with pytest.raises(EgressRefused, match="a proxy publishes"):
        mcp._build_http_server("127.0.0.1", 0)


@pytest.mark.parametrize("level", ["ask", *_STRICT])
@pytest.mark.parametrize("bind", ["127.0.0.1", "localhost", "127.0.0.2"])
def test_a_server_on_this_machine_answers_it(settings, server, level, bind):  # noqa: F811
    settings(egress_policy=level)
    conn = http.client.HTTPConnection(bind, server(bind), timeout=5)
    conn.request("GET", "/healthz")
    assert conn.getresponse().status == 200
    conn.close()


@pytest.mark.parametrize("path", ["/healthz", "/statusz", "/mcp", "/logstream/stream"])
def test_a_proxied_request_is_answered_in_ask_only(settings, server, path):  # noqa: F811
    """``tailscale serve`` in front of a server on loopback, which nobody declared."""
    settings(egress_policy="deny")
    port = server()
    status, body = _get(port, path, {"X-Forwarded-For": "100.101.102.103"})
    assert status == 403
    assert b"Refused: an answer to another machine" in body
    assert b"config.json" not in body


def test_a_running_server_keeps_to_a_level_that_became_tighter(
    settings,  # noqa: F811
    server,
    patched_palace,  # noqa: F811
):
    settings(egress_policy="ask")
    port = server("0.0.0.0")
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    assert _post(port, "/mcp", call)[0] == 200
    conn, stream = _open_stream(port)
    assert stream.status == 200
    settings(egress_policy="local-only")
    assert _post(port, "/mcp", call)[0] == 403
    assert stream.read() == b""  # the open stream ends, with nothing more in it
    conn.close()


@pytest.mark.parametrize("words", [["--host", "0.0.0.0"], []])
def test_serve_stops_before_it_makes_anything(
    settings,  # noqa: F811
    monkeypatch,
    capsys,
    tmp_path,
    words,
):
    settings(egress_policy="deny")
    if not words:
        monkeypatch.setenv(_PUBLISHED, "palace.tailnet.ts.net")
    monkeypatch.setattr("os.execve", lambda *_a: pytest.fail("started"))
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_k: pytest.fail("started"))
    palace = tmp_path / "palace"
    monkeypatch.setattr(sys, "argv", ["mempalace", "--palace", str(palace), "serve", *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capsys.readouterr()
    assert "Let it listen on 127.0.0.1" in said.err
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
        # A model that is not on the disk is refused outside "ask". httpx is imported for its
        # error class, which chromadb raises.
        "mempalace/embedding.py": {"hf_hub_download", "httpx"},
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
