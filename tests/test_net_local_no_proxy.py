"""A local endpoint is reached directly, whatever the proxy variables say.

An endpoint judged local (``llm_client.endpoint_is_local``) is given content without a
question: ``init``'s model, a local embedding server, a Qdrant on this machine. With
``http_proxy`` set and no ``no_proxy`` entry for it, urllib would send that content to the
proxy, on whatever host the proxy runs. So a request to a local endpoint leaves through an
opener with no proxy, and a request to any other endpoint keeps the proxy the user set.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from mempalace import _net
from mempalace.llm_client import OllamaProvider

_PROXY_VARS = (
    "http_proxy",
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
)


def _recording_server():
    """An HTTP server that keeps (method, path, body) of each request and answers like Ollama."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            seen.append((self.command, self.path, self.rfile.read(length) if length else b""))
            body = json.dumps(
                {"models": [{"name": "gemma4:e4b"}], "message": {"content": '{"ok": true}'}}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


@pytest.fixture
def proxied(monkeypatch):
    """A proxy and a target, with ``http_proxy`` naming the proxy and no ``no_proxy``."""
    proxy, proxy_seen = _recording_server()
    target, target_seen = _recording_server()
    for var in _PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
    # An opener reads the proxy variables when it is built: start from none.
    for name in ("_opener", "_direct_opener"):
        monkeypatch.setattr(_net, name, None, raising=False)
    yield SimpleNamespace(port=target.server_port, proxy_seen=proxy_seen, target_seen=target_seen)
    for server in (proxy, target):
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_a_local_endpoint_is_reached_directly(proxied, host):
    with _net.urlopen(f"http://{host}:{proxied.port}/api/tags", timeout=5) as resp:
        resp.read()
    assert proxied.proxy_seen == []
    assert [path for _m, path, _b in proxied.target_seen] == ["/api/tags"]


def test_a_request_with_a_body_to_a_local_endpoint_is_reached_directly(proxied):
    req = urllib.request.Request(
        f"http://localhost:{proxied.port}/api/chat",
        data=b'{"prompt": "excerpt"}',
        headers={"Content-Type": "application/json"},
    )
    with _net.urlopen(req, timeout=5) as resp:
        resp.read()
    assert proxied.proxy_seen == []
    assert proxied.target_seen == [("POST", "/api/chat", b'{"prompt": "excerpt"}')]


def test_a_local_ollama_is_reached_directly(proxied):
    """``init``'s default model: the probe and the excerpts both go straight to it."""
    model = OllamaProvider(model="gemma4:e4b", endpoint=f"http://localhost:{proxied.port}")
    assert model.check_available() == (True, "ok")
    model.classify("system", "the excerpt")
    assert proxied.proxy_seen == []
    assert [path for _m, path, _b in proxied.target_seen] == ["/api/tags", "/api/chat"]


def test_an_external_endpoint_keeps_the_proxy(proxied):
    with _net.urlopen("http://llm.external.example/v1/models", timeout=5) as resp:
        resp.read()
    assert [path for _m, path, _b in proxied.proxy_seen] == [
        "http://llm.external.example/v1/models"
    ]
    assert proxied.target_seen == []
