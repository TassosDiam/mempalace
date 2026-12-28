"""One ``urlopen`` for every request that carries a credential.

``urllib.request.urlopen`` follows redirects, and its redirect handler copies
every header but the content ones onto the new request: ``Authorization``
and API-key headers included, whatever host the ``Location`` names. A sync
peer, an LLM or embedding endpoint, a Qdrant server or a hub that answered
``302 Location: http://elsewhere/`` would be handing the credential meant
for it to ``elsewhere``. Nothing MemPalace talks to legitimately redirects a
credentialed call, so this opener follows none: a 3xx is raised as the
``HTTPError`` it is, naming the target that was not followed.

A request to an endpoint judged local (``llm_client.endpoint_is_local``)
ignores the proxy variables. Such an endpoint is given content without the
question an external one needs, so it must be where the request goes: with
``http_proxy`` set and no ``no_proxy`` entry for it, urllib would hand
``http://localhost:11434`` and everything sent there to the proxy, on whatever
host the proxy runs. Any other endpoint keeps the proxy the user set.

Also the bind step the HTTP servers share, which skips the reverse DNS lookup
``http.server`` would do on the bind address, and what may be shown of an address.
"""

from __future__ import annotations

import re
import socket
import socketserver
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlsplit


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Raise on every redirect instead of re-sending the request elsewhere."""

    def http_error_302(self, req, fp, code, msg, headers):
        location = headers.get("Location") or headers.get("URI") or ""
        raise HTTPError(
            req.full_url,
            code,
            f"{msg} (redirect to {location!r} not followed: the request carries credentials)",
            headers,
            fp,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_opener = None
_direct_opener = None


def _no_redirect_opener(direct: bool = False):
    """Built on first use: building one loads ``ssl``, which most commands never need.

    ``direct`` gives the opener with no proxy, for an endpoint judged local.
    """
    global _opener, _direct_opener
    if direct:
        if _direct_opener is None:
            _direct_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}), NoRedirectHandler
            )
        return _direct_opener
    if _opener is None:
        _opener = urllib.request.build_opener(NoRedirectHandler)
    return _opener


def _is_local_endpoint(url) -> bool:
    """Whether ``url`` (a string or a ``Request``) names an endpoint judged local."""
    # Imported here: llm_client imports this module.
    from .llm_client import endpoint_is_local

    full_url = url.full_url if isinstance(url, urllib.request.Request) else url
    return bool(full_url) and endpoint_is_local(full_url)


def urlopen(url, data=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT):
    """``urllib.request.urlopen`` that never follows a redirect.

    Same arguments and return value; a 3xx reply raises ``HTTPError``. An
    endpoint judged local is reached without a proxy.
    """
    return _no_redirect_opener(direct=_is_local_endpoint(url)).open(url, data, timeout)


def url_origin(url) -> str:
    """``scheme://host:port`` of ``url``, the part of an address that a log line or an answer shows.

    Its login, path and query can hold a key. An address that does not parse
    is not repeated either, since no part of it is known to be the host.
    """
    try:
        parts = urlsplit(url or "")
        host, port = parts.hostname, parts.port
    except (TypeError, ValueError):
        host = None
    if not host or not parts.scheme or "\\" in parts.netloc:
        return "(an address that cannot be read)"
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + ("" if port is None else f":{port}")


_ADDRESS = re.compile(r"\bhttps?://[^\s'\"<>]*[^\s'\"<>:;,.)\]]", re.IGNORECASE)


def url_origins(text: str) -> str:
    """``text`` with each web address in it cut to its :func:`url_origin`."""
    return _ADDRESS.sub(lambda found: url_origin(found.group()), text)


def bind_without_reverse_dns(server: socketserver.TCPServer) -> None:
    """``server_bind`` for an ``HTTPServer`` that keeps the literal host.

    ``http.server.HTTPServer.server_bind`` sets ``server_name`` through
    ``socket.getfqdn(host)``, a reverse DNS lookup of the bind address. On a
    host with slow or absent reverse DNS for that address the lookup blocks
    until the resolver gives up (35 s on one hosted CI runner), which looks
    exactly like the server never coming up. Nothing reads the name except
    CGI handling, so bind as ``TCPServer`` does and name the server after the
    literal host.
    """
    socketserver.TCPServer.server_bind(server)
    host, port = server.server_address[:2]
    server.server_name = host
    server.server_port = port
