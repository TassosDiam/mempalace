"""One ``urlopen`` for every request that carries a credential, and ``open_download`` for a public
file, which carries none.

A credential goes to another machine only encrypted, unless ``egress_hosts`` has an ``http://``
entry for it (:func:`mempalace.egress.admit_credential`).

``urllib.request.urlopen`` follows redirects, and its redirect handler copies
every header but the content ones onto the new request: ``Authorization``
and API-key headers included, whatever host the ``Location`` names. A sync
peer, an LLM or embedding endpoint, a Qdrant server or a hub that answered
``302 Location: http://elsewhere/`` would be handing the credential meant
for it to ``elsewhere``. Nothing MemPalace talks to legitimately redirects a
credentialed call, so this opener follows none: a 3xx is raised as the
``HTTPError`` it is, naming the target that was not followed.

Whether a request may go is decided by :mod:`mempalace.egress`, before anything is opened:
one that ``egress_policy`` does not allow raises its ``EgressRefused``. One to this machine or
to the private network connects to the addresses that were judged, with no second
lookup of the name, which stays in the ``Host`` header and in TLS. It also ignores
the proxy variables: such an endpoint is given content without the question an
external one needs, so it must be where the request goes, and with ``http_proxy``
set and no ``no_proxy`` entry for it, urllib would hand ``http://localhost:11434``
and everything sent there to the proxy, on whatever host the proxy runs. An
external endpoint keeps the proxy the user set.

Also the bind step the HTTP servers share, which skips the reverse DNS lookup
``http.server`` would do on the bind address, and what may be shown of an address.
"""

from __future__ import annotations

import base64
import http.client
import os
import re
import socket
import socketserver
import string
import urllib.request
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from . import egress


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Raise on every redirect instead of re-sending the request elsewhere."""

    def http_error_302(self, req, fp, code, msg, headers):
        location = headers.get("Location") or headers.get("URI") or ""
        raise HTTPError(
            req.full_url,
            code,
            f"{msg} (redirect to {location!r} not followed: a request can carry credentials)",
            headers,
            fp,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _to_judged_address(kind, request):
    """``kind``, a connection class, for a connection to where ``request`` was judged to go."""

    def connection(*args, **kwargs):
        made = kind(*args, **kwargs)
        _connect_to(made, request.destination)
        return made

    return connection


def _connect_to(made, destination: egress.Destination) -> None:
    made._create_connection = lambda address, *options: egress.connect(
        destination, address[1], *options
    )


class _JudgedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_to_judged_address(http.client.HTTPConnection, req), req)


class _JudgedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        connection = _to_judged_address(http.client.HTTPSConnection, req)
        return self.do_open(connection, req, context=self._context)


_opener = None
_direct_opener = None


def _no_redirect_opener(direct: bool = False):
    """Built on first use: building one loads ``ssl``, which most commands never need.

    ``direct`` gives the opener with no proxy, which connects to the judged addresses.
    """
    global _opener, _direct_opener
    if direct:
        if _direct_opener is None:
            _direct_opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _JudgedHTTPHandler,
                _JudgedHTTPSHandler,
                NoRedirectHandler,
            )
        return _direct_opener
    if _opener is None:
        _opener = urllib.request.build_opener(NoRedirectHandler)
    return _opener


_CREDENTIALS = frozenset({"authorization", "proxy-authorization", "api-key", "x-api-key"})


def _holds_credential(request: urllib.request.Request) -> bool:
    return any(name.lower() in _CREDENTIALS for name, _value in request.header_items())


def urlopen(url, data=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT):
    """``urllib.request.urlopen`` that never follows a redirect, for ``http`` and ``https`` only.

    Same arguments and return value; a 3xx reply raises ``HTTPError``, an address that is
    not one of a web server, or has a login in it, ``URLError``, and one that the level does not
    allow, or a key that would travel unencrypted to another machine, ``egress.EgressRefused``.
    This machine and the private network are reached without a proxy, at the addresses that were
    judged. A caller that can say what it sends asks ``egress.admit`` first, for a refusal that
    names it; one that sends text has to ask ``egress.admit_content``.

    An address or a key that ``http.client`` cannot write into a request is a ``URLError`` too.
    """
    return _send(url, data, timeout, _no_redirect_opener)


def _send(url, data, timeout, opener):
    full_url = url.full_url if isinstance(url, urllib.request.Request) else url
    try:
        egress.check_address(full_url)
    except ValueError as exc:
        raise URLError(str(exc)) from None
    if "@" in urlsplit(full_url).netloc:
        # urllib takes all of "user:password@host" for the name of the host.
        raise URLError("the address holds a login, which is not supported")
    request = url if isinstance(url, urllib.request.Request) else urllib.request.Request(url)
    request.destination = egress.admit(full_url, "a request")
    if _holds_credential(request):
        egress.admit_credential(full_url, "a key or token")
    direct = request.destination.where != egress.EXTERNAL
    try:
        return opener(direct=direct).open(request, data, timeout)
    except (ValueError, http.client.InvalidURL) as exc:
        # Not repeated: for a header it holds the value, which can be a key.
        raise URLError(
            f"the address or a header cannot be written into a request ({type(exc).__name__})"
        ) from None


def in_plain_words(exc: BaseException) -> str:
    """What went wrong with a request, in words of this machine alone: a server chooses the reason of
    an ``HTTPError``, which is for the caller to leave out, and a line that is no HTTP."""
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, str):
        return reason  # of this module and of urllib
    import ssl

    if through_proxy := re.match(r"Tunnel connection failed: (\d+)", str(reason)):
        return f"the proxy answered {through_proxy[1]}"
    said = type(reason).__name__
    if isinstance(reason, ssl.SSLCertVerificationError):
        # After the comma is the name of the host.
        return f"{said}: {reason.verify_message.partition(',')[0]}"
    if isinstance(reason, OSError) and reason.errno and reason.strerror:
        return f"{said}: {reason.strerror}"
    return said


# The Hugging Face Hub answers with one or two.
_MOST_REDIRECTS = 5


def open_download(url: str, timeout: float):
    """The answer to a ``GET`` of a file that anybody may read.

    Nothing goes along that is worth a host of its own, so here a redirect is followed: the Hugging
    Face Hub keeps its large files elsewhere. Each address on the way is judged and reached as in
    :func:`urlopen`, which says what is raised. A redirect leads neither from ``https`` to ``http``
    nor from an external host to this machine or its network.

    A login in ``url``, as that of a mirror, is a key: it goes to that one server alone. No error
    repeats the address of a redirect, which is the choice of the server.
    """
    address, login = _without_login(url)
    first = address
    for _ in range(_MOST_REDIRECTS + 1):
        # The name that urllib gives by itself is refused by some hosts.
        request = urllib.request.Request(address, headers={"User-Agent": "mempalace"})
        if login and egress.same_server(address, first):
            request.add_header("Authorization", login)
        try:
            return _send(request, None, timeout, _download_opener)
        except HTTPError as exc:
            target = exc.headers.get("Location") if exc.code in _REDIRECTS else None
            if target is None:
                raise
            exc.close()
        address = _redirected(address, target)
    raise URLError("too many redirects")


_REDIRECTS = frozenset({301, 302, 303, 307, 308})


def _without_login(url: str):
    """``url`` without its login, and that as a value of ``Authorization``."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, None  # it is refused when it is read
    login, _at, host = parts.netloc.rpartition("@")
    if not login:
        return url, None
    user, _colon, password = login.partition(":")
    basic = base64.b64encode(f"{unquote(user)}:{unquote(password)}".encode()).decode()
    return urlunsplit(parts._replace(netloc=host)), f"Basic {basic}"


def _redirected(address: str, target: str) -> str:
    # As urllib does: http.client reads a header as ISO-8859-1.
    target = quote(target, encoding="iso-8859-1", safe=string.punctuation)
    try:
        target = urljoin(address, target)
        egress.check_address(target)
    except ValueError:
        raise URLError("a redirect to an address that cannot be read") from None
    if urlsplit(address).scheme == "https" and urlsplit(target).scheme != "https":
        raise URLError("a redirect to an address that is not encrypted")
    came_from, goes_to = egress.judge(address).where, egress.judge(target).where
    if came_from == egress.EXTERNAL and goes_to != egress.EXTERNAL:
        raise URLError("a redirect from an external host to one inside the network")
    return target


def _download_opener(direct: bool):
    context = _tls_of_downloads()
    if direct:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _JudgedHTTPHandler,
            _JudgedHTTPSHandler(context=context),
            NoRedirectHandler,
        )
    proxies = urllib.request.getproxies()
    if "all" in proxies:  # urllib knows it only by name
        proxies = {"http": proxies["all"], "https": proxies["all"], **proxies}
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(proxies),
        urllib.request.HTTPSHandler(context=context),
        NoRedirectHandler,
    )


def _tls_of_downloads():
    """The authorities of this machine, and those that come with ``huggingface_hub``: a Python for
    macOS from python.org has none until its user runs a script. What the user names is alone."""
    import ssl

    context = ssl.create_default_context()
    if not (os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR")):
        try:
            import certifi

            context.load_verify_locations(certifi.where())
        except (ImportError, OSError):
            pass
    return context


def connection_to(url: str, what: str, timeout: float) -> http.client.HTTPConnection:
    """A connection to the server at ``url``, for a caller that sends several requests on one.
    It goes where the address was judged to go, and ``what`` is for the refusal."""
    destination = egress.admit(url, what)
    parts = urlsplit(url)
    if parts.scheme == "https":
        import ssl

        made = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        made = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    if destination.addresses:
        _connect_to(made, destination)
    return made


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
    if not host or not parts.scheme or "\\" in parts.netloc or egress.is_ambiguous(url):
        return "(an address that cannot be read)"
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}" + ("" if port is None else f":{port}")


# What stands in an address for a login or a key that was hidden before. It has a blank in it.
_HIDDEN = r"\[redacted [^\[\]\n]{0,120}\]"
_HIDDEN_PART = re.compile(_HIDDEN)
_ADDRESS = re.compile(
    rf"\bhttps?://(?:{_HIDDEN}|(?!{_HIDDEN})[^\s'\"<>])*(?:{_HIDDEN}|[^\s'\"<>:;,.)\]])",
    re.IGNORECASE,
)


def url_origins(text: str) -> str:
    """``text`` with each web address in it cut to its :func:`url_origin`."""
    return _ADDRESS.sub(lambda found: url_origin(_HIDDEN_PART.sub("x", found.group())), text)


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
