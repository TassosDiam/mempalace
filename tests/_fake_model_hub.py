"""A server on this machine in the place of the Hugging Face Hub, which can also answer as a hostile
mirror does."""

from __future__ import annotations

import io
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import urlsplit


class _Answer(io.BytesIO):
    def __init__(self, content):
        super().__init__(content)
        self.length = len(content)

    def read(self, size=-1):
        block = super().read(size)
        self.length -= len(block)
        return block


def open_download_of(files, asked):
    """In the place of ``_net.open_download``: a Hub that has ``files``, by their names. What it is
    asked for goes to ``asked``."""

    def open_download(url, _timeout):
        repo, _, rest = urlsplit(url).path.lstrip("/").partition("/resolve/")
        revision, _, name = rest.partition("/")
        asked.append(SimpleNamespace(url=url, repo=repo, revision=revision, name=name))
        if name not in files:
            raise HTTPError(url, 404, "Not Found", {}, None)
        return _Answer(files[name])

    return open_download


class FakeModelHub:
    """``files`` are the contents by path, as ``org/repo/resolve/<revision>/<name>``. ``answers`` has,
    by the same path, a function that writes another answer to the handler it gets. ``headers`` go
    along with each file. ``asked`` are the requests, in their order."""

    def __init__(self):
        self.files, self.answers, self.headers, self.asked = {}, {}, {}, []
        hub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.partition("?")[0].lstrip("/")
                hub.asked.append(
                    SimpleNamespace(
                        method=self.command, path=path, full=self.path, headers=dict(self.headers)
                    )
                )
                if path in hub.answers:
                    return hub.answers[path](self)
                if path not in hub.files:
                    return self.answer(404, reason="Not Found")
                self.answer(200, hub.files[path], **hub.headers)

            do_HEAD = do_GET

            def answer(self, code, content=b"", *, reason=None, length=None, **headers):
                self.send_response(code, reason)
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.send_header("Content-Length", str(len(content) if length is None else length))
                self.end_headers()
                if self.command == "GET":
                    self.wfile.write(content)

            def log_message(self, *_args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_port
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self):
        return [one.path for one in self.asked]


def redirect_to(location, code=302):
    """An answer that sends the client to ``location``."""
    return lambda handler: handler.answer(code, Location=location)
