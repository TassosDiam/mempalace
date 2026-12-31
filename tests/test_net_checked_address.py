"""A request goes to an address that was judged, not to what a second lookup answers.

The verdict on a name and the connection used to be two lookups, so a name that changed in
between (another network, a resolver that rebinds) took the content to an address nobody had
judged. ``_net.urlopen`` connects to the addresses of the verdict, and keeps the name for the
``Host`` header and for TLS.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from urllib.error import URLError
from urllib.request import Request

import pytest
from test_egress import resolver, settings  # noqa: F401

from mempalace import _net, egress
from mempalace.llm_client import OllamaProvider

pytestmark = pytest.mark.resolves_dns

# TEST-NET-1: an address that is nobody's.
_ELSEWHERE = "192.0.2.1"


@pytest.fixture
def server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            seen.append((self.path, self.headers["Host"], self.rfile.read(length)))
            body = json.dumps({"message": {"content": '{"ok": true}'}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, *_args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield SimpleNamespace(port=httpd.server_port, seen=seen)
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(autouse=True)
def connections(monkeypatch):
    """Every address a connection was tried to. Only loopback is let through, also when a test
    fails: the address is that of a name looked up here, as ``create_connection`` does."""
    tried = []
    real = socket.create_connection

    def create_connection(address, *args, **kwargs):
        host = socket.getaddrinfo(address[0], address[1], type=socket.SOCK_STREAM)[0][4][0]
        tried.append(host)
        if not host.startswith("127."):
            raise ConnectionRefusedError(111, "Connection refused")
        return real((host, address[1]), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", create_connection)
    return tried


def test_a_name_that_changes_is_still_reached_where_it_was_judged(resolver, server):  # noqa: F811
    url = f"http://gpu-box:{server.port}"
    resolver.answers["gpu-box"] = ["127.0.0.1"]
    provider = OllamaProvider(model="m", endpoint=url)
    assert not provider.is_external_service
    resolver.answers["gpu-box"] = [_ELSEWHERE]
    provider.classify("system", "the excerpt")
    ((path, host, body),) = server.seen
    assert (path, host) == ("/api/chat", f"gpu-box:{server.port}")
    assert b"the excerpt" in body
    assert resolver.asked == ["gpu-box"]


def test_the_public_address_of_a_name_that_has_both_is_never_tried(resolver, connections):  # noqa: F811
    resolver.answers["nas"] = [_ELSEWHERE, "10.0.0.9", "192.168.1.9"]
    with pytest.raises(URLError):
        _net.urlopen("http://nas:9/", timeout=5)
    assert connections == ["10.0.0.9", "192.168.1.9"]


def test_the_next_address_is_tried_when_one_does_not_answer(
    resolver,  # noqa: F811
    connections,
    server,
):
    resolver.answers["nas"] = ["10.0.0.9", "127.0.0.1"]
    with _net.urlopen(f"http://nas:{server.port}/x", timeout=5) as reply:
        assert reply.status == 200
    assert connections == ["10.0.0.9", "127.0.0.1"]


def test_the_error_is_that_of_the_first_address(monkeypatch):
    """Of ``localhost`` that is 127.0.0.1, and not ``::1``, which a machine may not even have."""

    def create_connection(address, *args, **kwargs):
        if address[0] == "::1":
            raise OSError(97, "Address family not supported by protocol")
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(socket, "create_connection", create_connection)
    with pytest.raises(URLError, match="Connection refused"):
        _net.urlopen("http://localhost:9/", timeout=5)


def test_tls_goes_to_the_judged_address_and_asks_for_the_name(resolver):  # noqa: F811
    hello = []
    with socket.create_server(("127.0.0.1", 0)) as listener:

        def accept():
            connection, _peer = listener.accept()
            with connection:
                hello.append(connection.recv(4096))

        waiting = threading.Thread(target=accept, daemon=True)
        waiting.start()
        resolver.answers["gpu-box"] = ["127.0.0.1"]
        url = f"https://gpu-box:{listener.getsockname()[1]}/"
        egress.judge(url)
        resolver.answers["gpu-box"] = [_ELSEWHERE]
        with pytest.raises(URLError):
            _net.urlopen(url, timeout=5)
        waiting.join(timeout=5)
    # The name in a ClientHello is not encrypted.
    assert b"gpu-box" in hello[0]


def test_a_name_that_moved_is_found_after_a_failed_connection(
    resolver,  # noqa: F811
    connections,
    server,
):
    """A server that runs for weeks keeps working when a machine of the network gets a new address."""
    url = f"http://gpu-box:{server.port}/"
    resolver.answers["gpu-box"] = ["10.0.0.9"]
    with pytest.raises(URLError):
        _net.urlopen(url, timeout=5)
    resolver.answers["gpu-box"] = ["127.0.0.1"]
    for _ in range(2):
        with _net.urlopen(url, timeout=5) as reply:
            assert reply.status == 200
    assert resolver.asked == ["gpu-box"] * 2


def test_the_time_limit_of_a_request_is_that_of_its_connection(monkeypatch):
    limits = []

    def create_connection(address, timeout, *_options):
        limits.append(timeout)
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "create_connection", create_connection)
    with pytest.raises(URLError):
        _net.urlopen("http://10.0.0.9:9/", timeout=3)
    assert limits == [3]


@pytest.mark.parametrize("later", [[_ELSEWHERE], []])
def test_a_name_judged_private_never_becomes_external_in_the_same_process(
    resolver,  # noqa: F811
    connections,
    later,
):
    """Nobody was asked about an external host, so a request must not go to one."""
    resolver.answers["gpu-box"] = ["10.0.0.9"]
    for _ in range(3):
        with pytest.raises(URLError):
            _net.urlopen("http://gpu-box:9/", timeout=5)
        resolver.answers["gpu-box"] = later
    assert connections == ["10.0.0.9"] * 3
    assert egress.judge("http://gpu-box:9/").where == egress.PRIVATE_NETWORK


@pytest.mark.parametrize(
    "url",
    ["localhost:{port}/x", "//127.0.0.1:{port}/x", "file://{file}", "ftp://127.0.0.1:{port}/x"],
)
def test_an_address_that_is_not_of_a_web_server_is_refused(tmp_path, server, url):
    file = tmp_path / "note.txt"
    file.write_text("content", encoding="utf-8")
    with pytest.raises(URLError, match="must start with http:// or https://"):
        _net.urlopen(url.format(port=server.port, file=file.as_posix()), timeout=5)
    assert server.seen == []


@pytest.mark.parametrize("wrap", [str, Request])
def test_a_login_in_the_address_is_refused_and_not_repeated(server, wrap):
    """urllib never sent one: it asked the resolver for all of ``user:password@host``."""
    with pytest.raises(URLError, match="login") as caught:
        _net.urlopen(wrap(f"http://me:hunter2@127.0.0.1:{server.port}/x"), timeout=5)
    assert "hunter2" not in str(caught.value)
    assert server.seen == []


@pytest.mark.parametrize("wrap", [str, Request])
@pytest.mark.parametrize(
    "url",
    [
        "http://local\nhost:{port}/",
        "http://127.0.0.1:{port}\n/x",
        "ht\ttp://127.0.0.1:{port}/",
        "http://127.0.0.1:{port}/a b",
        "http://127.0.0.1:{port}/\x7f",
        # These are read, and then the request cannot be written.
        "http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ:{port}/",
        "http://１２７.0.0.1:{port}/",
        "http://127.0.0.1:{port}/café",
    ],
)
def test_an_address_that_no_request_can_carry_is_a_failed_connection(server, wrap, url):
    """``http.client`` raises ``InvalidURL`` and ``UnicodeEncodeError`` for them, for which no
    caller waits, and ``InvalidURL`` is not even an ``OSError`` or a ``ValueError``."""
    with pytest.raises(URLError, match="cannot"):
        _net.urlopen(wrap(url.format(port=server.port)), timeout=5)
    assert server.seen == []


@pytest.mark.parametrize("key", ["hunter2\nX-Other: 1", "hunter2-κλειδί"])
def test_a_key_that_no_request_can_carry_is_not_repeated(server, key):
    request = Request(
        f"http://127.0.0.1:{server.port}/", headers={"Authorization": f"Bearer {key}"}
    )
    with pytest.raises(URLError, match="cannot") as caught:
        _net.urlopen(request, timeout=5)
    assert "hunter2" not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert server.seen == []


def test_white_space_around_an_address_changes_nothing(server):
    assert _net.urlopen(f" http://127.0.0.1:{server.port}/x\n", timeout=5).status == 200


# ── A level that does not allow it ───────────────────────────────────────


@pytest.mark.parametrize(
    "level, url",
    [
        ("deny", "http://192.168.1.20:8000/x"),
        ("deny", "http://gpu-box:8000/x"),
        ("deny", "https://api.example.com/x"),
        ("local-only", "https://api.example.com/x"),
        ("local-only", "https://192.0.2.1/x"),
    ],
)
def test_a_request_that_the_level_does_not_allow_opens_nothing(
    settings,  # noqa: F811
    resolver,  # noqa: F811
    connections,
    monkeypatch,
    level,
    url,
):
    settings(egress_policy=level)
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    with pytest.raises(egress.EgressRefused):
        _net.urlopen(Request(url, headers={"Authorization": "Bearer k"}), timeout=5)
    assert connections == []
    assert resolver.asked == []


@pytest.mark.parametrize("level", ["local-only", "deny"])
def test_a_request_to_this_machine_is_made_at_every_level(settings, server, level):  # noqa: F811
    settings(egress_policy=level)
    with _net.urlopen(f"http://127.0.0.1:{server.port}/x", timeout=5) as reply:
        assert reply.status == 200


def test_local_only_reaches_a_machine_of_the_network_by_its_name(
    settings,  # noqa: F811
    resolver,  # noqa: F811
    connections,
):
    settings(egress_policy="local-only")
    resolver.answers["gpu-box"] = ["192.168.1.20"]
    with pytest.raises(URLError):  # the address is not let through in these tests
        _net.urlopen("http://gpu-box:8000/x", timeout=5)
    assert connections == ["192.168.1.20"]
