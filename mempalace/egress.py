"""The network gate: what a destination is, and what the user's settings say about it.

A destination is judged by its address, never by how its name looks, and is one of three things:

* this machine: loopback, and the unspecified address, which a connection takes to loopback;
* the private network: the ranges in ``_PRIVATE``, among them ``100.64.0.0/10``, which Tailscale
  and similar overlays use;
* external: everything else. Python's ``is_private`` is not used, since it also holds 6to4 and
  Teredo addresses, which carry a public one, and reserved ranges.

A name is looked up once in a process, and a connection goes only to the addresses that were
judged (:func:`connect`). With a second lookup the name could lead somewhere else than where the
verdict said. After a failed connection the name is looked up again, so that a server which runs
for weeks finds a machine that got a new address, but a name that was judged inside the network
stays there for the life of the process: nobody was asked about an external host. A library that
looks the name up itself gets it only when none of its addresses is external.

A name of one label, a ``.local`` name and ``host.docker.internal`` are judged by their addresses.
A full name (``gpu-box.tail1234.ts.net``) is external and is not looked up, unless
``egress_hosts`` lists it and every address it has is private: there are resolvers that answer a
private address for a public name, such as a security gateway or a captive portal.

Two settings in ``config.json``:

* ``egress_policy``: ``ask`` (the default), ``local-only`` (this machine and the private network)
  or ``deny`` (this machine). ``MEMPALACE_EGRESS_POLICY`` can only tighten it, unlike the
  variables of other settings, so one left in a shell opens nothing. An unknown value, or a
  ``config.json`` that cannot be read, is ``deny``.
* ``egress_hosts``: a list of ``host``, ``host:port``, ``http://host``, ``http://host:port``,
  ``backend:<name>`` and ``source:<name>``. A host is compared as it is written in the setting
  that opens the connection. Without a port it covers each port. Only an ``http://`` entry allows
  what is not encrypted. An entry that cannot be read is left out, with a warning.

In ``ask`` the list is the consent for an external host: text to embed and the palace itself go to
one only when it is listed (:func:`admit_content`). A command with an LLM asks at each run instead.
At every level a key or token goes to another machine only encrypted, unless an ``http://`` entry
names it (:func:`admit_credential`).

Both are read again when the file changes. Keep this module light: hooks import it.

What the user is told about this is in :mod:`mempalace.egress_notices`.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import sys
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterable, List, NamedTuple, Optional, Tuple
from urllib.parse import urlsplit

from ._env import env_str
from ._once import first_time
from .paths import config_signature, home_as_tilde

logger = logging.getLogger(__name__)

THIS_MACHINE = "this machine"
PRIVATE_NETWORK = "private network"
EXTERNAL = "external"

LEVELS = ASK, LOCAL_ONLY, DENY = "ask", "local-only", "deny"
POLICY_ENV = "MEMPALACE_EGRESS_POLICY"

# ── Settings ─────────────────────────────────────────────────────────────


class Policy(NamedTuple):
    level: str
    source: str  # which file or variable it came from, for the status


class _Host(NamedTuple):
    host: str
    port: Optional[int]
    unencrypted: bool


class _Settings(NamedTuple):
    level: str
    source: str
    hosts: Tuple[_Host, ...]
    add_ons: frozenset


_lock = threading.Lock()
_cached: Tuple[Any, Optional[_Settings]] = (None, None)


def _settings() -> _Settings:
    """What ``config.json`` says, read again whenever the file changes."""
    global _cached
    signature = config_signature()
    with _lock:
        seen, settings = _cached
    if settings is None or seen != signature:
        settings = _read_settings(signature[0])
        with _lock:
            _cached = signature, settings
    return settings


def _read_settings(path: str) -> _Settings:
    from .config import MempalaceConfig

    config = MempalaceConfig()
    values, state = config._file_config, config._file_config_state
    shown = home_as_tilde(path)
    if state in ("unread", "unparsed"):
        if first_time("egress", "unreadable", path):
            logger.warning("%s cannot be read: egress_policy is deny", shown)
        return _Settings(DENY, f"{shown} cannot be read", (), frozenset())
    for key in values:
        if key.lower().startswith("egress") and key not in ("egress_policy", "egress_hosts"):
            if first_time("egress", "key", key):
                logger.warning(
                    "%r in config.json is not a setting; egress_policy and egress_hosts are", key
                )
    if state == "absent":
        level, source = ASK, f"default, no config.json in {home_as_tilde(config._config_dir)}"
    elif "egress_policy" not in values:
        level, source = ASK, f"default, not set in {shown}"
    else:
        level, source = values["egress_policy"], shown
        if not isinstance(level, str) or level not in LEVELS:
            if first_time("egress", "level", repr(level)):
                logger.warning(
                    "egress_policy in config.json is not one of %s; it is deny", ", ".join(LEVELS)
                )
            level, source = DENY, f"unknown egress_policy in {shown}"
    return _Settings(level, source, *_read_hosts(values.get("egress_hosts", [])))


def policy() -> Policy:
    """The level that holds now: the stricter of ``config.json`` and the variable."""
    settings = _settings()
    level, source = settings.level, settings.source
    variable = env_str(POLICY_ENV)
    if variable is None:
        return Policy(level, source)
    named = POLICY_ENV
    if variable not in LEVELS:
        if first_time("egress", "variable", variable):
            logger.warning("%s is not one of %s; it is deny", POLICY_ENV, ", ".join(LEVELS))
        variable, named = DENY, f"unknown {POLICY_ENV}"
    if LEVELS.index(variable) <= LEVELS.index(level):
        return Policy(level, source)
    said = source.removeprefix("default, ")
    return Policy(variable, f"{named}; " + (said if said != source else f'"{level}" in {source}'))


def status_line() -> str:
    """The level and where it came from, for ``mempalace status``."""
    level, source = policy()
    return f'Network: egress_policy "{level}" ({source}).'


def set_by() -> str:
    """What set the level, without its path or value, for the answer of a tool."""
    source = policy().source
    if source.startswith((POLICY_ENV, f"unknown {POLICY_ENV}")):
        return POLICY_ENV
    return "default" if source.startswith("default, ") else "config.json"


# ── egress_hosts ─────────────────────────────────────────────────────────

# ``backend:8000`` is a host with a port: no add-on is named with digits only.
_ADD_ON = re.compile(r"(?:backend|source):(?!\d+\Z)[\w.-]+\Z")
_ENTRY = re.compile(
    r"(?P<http>http://)?"
    r"(?:\[(?P<six>[^\s\[\]/?#@\\*]+)\]|(?P<name>[^\s\[\]/?#@\\*%:]+))"
    r"(?::(?P<port>[0-9]{1,5}))?\Z",
    re.IGNORECASE,
)


def _read_hosts(entries) -> Tuple[Tuple[_Host, ...], frozenset]:
    if not isinstance(entries, list):
        if first_time("egress", "hosts"):
            logger.warning("egress_hosts in config.json is not a list; no host is allowed by it")
        entries = []
    hosts, add_ons = [], set()
    for number, entry in enumerate(entries, 1):
        if isinstance(entry, str) and _ADD_ON.match(entry):
            add_ons.add(entry)
            continue
        host = _read_entry(entry)
        if host is not None:
            hosts.append(host)
        elif first_time("egress", "entry", repr(entry)):
            # Not repeated here: it can hold a login.
            logger.warning(
                "entry %d of egress_hosts in config.json is left out: write host, host:port, "
                "http://host, backend:name or source:name, with no path, login or wildcard, "
                "and an IPv6 address in brackets",
                number,
            )
    return tuple(hosts), frozenset(add_ons)


def _read_entry(entry) -> Optional[_Host]:
    found = _ENTRY.match(entry) if isinstance(entry, str) else None
    if found is None:
        return None
    port = None if found["port"] is None else int(found["port"])
    if port is not None and not 1 <= port <= 65535:
        return None
    try:
        host = str(ipaddress.IPv6Address(found["six"])) if found["six"] else _ascii(found["name"])
    except ValueError:
        return None
    return _Host(_written(host), port, bool(found["http"]))


def _ascii(host: str) -> str:
    """``host`` in the form the resolver is given; ``ValueError`` when it has none."""
    return host.encode("idna").decode("ascii").lower()


def _written(host: str) -> str:
    """``host`` as it is compared: no trailing dot, one form for an IPv6 address."""
    return str(ipaddress.ip_address(host)) if ":" in host else host.removesuffix(".")


def in_force() -> tuple:
    """The settings that a verdict depends on. Who keeps a connection open compares them with
    those it was judged under, and asks again once they changed."""
    settings = _settings()
    return policy().level, settings.hosts, settings.add_ons


def listed(url: Optional[str], *, unencrypted: bool = False) -> bool:
    """Whether ``egress_hosts`` names the host of ``url``; with ``unencrypted``, whether it does
    so with an ``http://`` entry."""
    try:
        _scheme, host, port = _read(url)
        host = _written(host)
    except ValueError:
        return False
    return any(
        entry.host == host and entry.port in (None, port) and (entry.unencrypted or not unencrypted)
        for entry in _settings().hosts
    )


def add_on_listed(name: str) -> bool:
    """Whether ``egress_hosts`` has ``name``, a ``backend:<name>`` or ``source:<name>``."""
    return name in _settings().add_ons


# ── Addresses ────────────────────────────────────────────────────────────

_LOOPBACK = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))
_UNSPECIFIED = tuple(ipaddress.ip_network(n) for n in ("0.0.0.0/32", "::/128"))
_PRIVATE = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        "fe80::/10",
    )
)


def _within(address: str, networks) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    parsed = getattr(parsed, "ipv4_mapped", None) or parsed
    return any(parsed in network for network in networks)


def _where(address: str) -> str:
    if _within(address, _LOOPBACK + _UNSPECIFIED):
        return THIS_MACHINE
    return PRIVATE_NETWORK if _within(address, _PRIVATE) else EXTERNAL


def _literal(host: str) -> Optional[str]:
    """The address ``host`` is a spelling of, else ``None``. The old short, octal and hex forms
    count as the resolver reads them: ``127.1`` is 127.0.0.1, and ``010.0.0.1`` is 8.0.0.1."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        # ``inet_aton`` stops reading at a space.
        return None if re.search(r"\s", host) else socket.inet_ntoa(socket.inet_aton(host))
    except (OSError, ValueError):
        return None


def reaches_other_machines(bind: Optional[str]) -> bool:
    """Whether a server bound to ``bind`` can be reached from another machine.

    Only loopback cannot. ``0.0.0.0`` and ``::`` are this machine as a destination and every
    network card as a bind address; a name is not looked up."""
    host = _bind_address(bind)
    return host != "localhost" and not _within(_literal(host) or "", _LOOPBACK)


def _bind_address(bind: Optional[str]) -> str:
    return (bind or "").strip().strip("[]").lower()


# ── Destinations ─────────────────────────────────────────────────────────


class Destination(NamedTuple):
    where: str
    # Those a connection may go to; none for an external host, which can be behind a proxy.
    addresses: Tuple[str, ...] = ()
    # The name that was looked up, or would have been; of an external host only one with no answer.
    name: str = ""
    mixed: bool = False  # the name has external addresses too, which are not in ``addresses``


# What a server is written with, and the port when none is. The last two are how the backends
# write a Postgres and a Milvus server; a request is made to the first two only.
_WEB = ("http", "https")
_PORTS = {"http": 80, "https": 443, "postgresql": 5432, "tcp": 19530}


# ``looks_up`` while the gate itself asks the resolver, ``asks_nobody`` while it may not.
_this_thread = threading.local()
_names: dict = {}  # the verdict on each name that was judged inside the network
_moved: set = set()  # those of them that did not answer at their addresses
_outside: dict = {}  # the verdict on each listed name that is external, and until when it holds
_OUTSIDE_FOR_S = 30.0  # one request asks for the verdict several times


# ``urlsplit`` drops a tab, a line break and a leading control character without a word. A library
# that looks at the text itself then finds another address in it, or none.
_NEVER_IN_A_URL = re.compile(r"[\x00-\x20\x7f]")
# Every parser leaves these in the name of the host. What is made of them then is up to who
# connects: urllib and gRPC decode "%31" to "1".
_NEVER_IN_A_NAME = re.compile(r"[\s%]")


def is_ambiguous(url: Optional[str]) -> bool:
    """Whether ``url`` holds a character with which two libraries can read two addresses."""
    return bool(_NEVER_IN_A_URL.search((url or "").strip()))


def _read(url: Optional[str]) -> Tuple[str, str, int]:
    """Scheme, host and port of ``url``; ``ValueError`` when no request can be made for it, with
    a message that repeats nothing of it."""
    scheme = host = None
    try:
        if is_ambiguous(url):
            raise ValueError
        parts = urlsplit(url or "")
        scheme, port, named = parts.scheme, parts.port, parts.hostname or ""
        # urllib and urlsplit find another host in "http://evil.example\@localhost".
        if named and "\\" not in parts.netloc:
            if ":" in named and not re.search(r"\s", named):
                host = named  # an IPv6 address, where "%" is before its interface
            elif not _NEVER_IN_A_NAME.search(named):
                host = _ascii(named)
    except ValueError:  # its message can hold a password, taken for the port
        host = None
    if scheme in _PORTS and host:
        return scheme, host, port if port is not None else _PORTS[scheme]
    if scheme is None or scheme in _WEB:
        raise ValueError("the address cannot be read")
    raise ValueError("the address must start with http:// or https://")


def check_address(url: str) -> None:
    """Raise ``ValueError`` when no request can be made for ``url``, whatever the settings."""
    if _read(url)[0] not in _WEB:
        raise ValueError("the address must start with http:// or https://")


def judge(url: Optional[str]) -> Destination:
    """What the host of ``url`` is, and the addresses that say so. An address that cannot be read
    is external, and so is every name in ``deny``, where none is looked up: the question itself
    goes to the network."""
    try:
        _scheme, host, _port = _read(url)
    except ValueError:
        return Destination(EXTERNAL)
    name = host.removesuffix(".")
    if name == "localhost":
        return Destination(THIS_MACHINE, ("127.0.0.1", "::1"))
    address = _literal(host)
    if address is not None:
        where = _where(address)
        return Destination(where, () if where == EXTERNAL else (address,))
    short = "." not in name or name.endswith(".local") or name == "host.docker.internal"
    if not short and not listed(url):
        return Destination(EXTERNAL)
    if policy().level == DENY:
        return Destination(EXTERNAL, name=host)
    return _judge_name(host, short)


class NotLookedUp(Exception):
    """Only the resolver could tell where a name leads, and :func:`without_lookups` holds."""


@contextmanager
def without_lookups():
    """Within it the gate answers this thread as always, but asks no resolver: it raises
    :class:`NotLookedUp` instead. For a notice, which must cost no request to the network."""
    before = getattr(_this_thread, "asks_nobody", False)
    _this_thread.asks_nobody = True
    try:
        yield
    finally:
        _this_thread.asks_nobody = before


def ask_about_each(servers: Iterable[str], ask: Callable[[str], Any]) -> list:
    """What ``ask`` answers about each of ``servers``, for something that uses them all. A name
    that :func:`without_lookups` leaves open hides no refusal of another: it is raised last."""
    answers, left_open = [], None
    for server in servers:
        try:
            answers.append(ask(server))
        except NotLookedUp as exc:
            left_open = exc
    if left_open is not None:
        raise left_open
    return answers


def _judge_name(host: str, short: bool) -> Destination:
    with _lock:
        known = _names.get(host)
        if known is not None and host not in _moved:
            return known
        until, outside = _outside.get(host, (0.0, None))
        if known is None and time.monotonic() < until:
            return outside
    if getattr(_this_thread, "asks_nobody", False):
        raise NotLookedUp(host)
    found = _look_up(host)
    inside = tuple(address for address in found if _where(address) != EXTERNAL)
    if inside and (short or len(inside) == len(found)):
        own = all(_where(address) == THIS_MACHINE for address in inside)
        where = THIS_MACHINE if own else PRIVATE_NETWORK
        known = Destination(where, inside, host, mixed=len(inside) != len(found))
        with _lock:
            _names[host] = known
            _moved.discard(host)
    if known is None:
        known = Destination(EXTERNAL, name="" if found else host)
        if not short:
            with _lock:
                _outside[host] = time.monotonic() + _OUTSIDE_FOR_S, known
    return known


def _look_up(host: str) -> List[str]:
    """Every address of ``host``, in the resolver's order; none when it has no answer."""
    _this_thread.looks_up = True
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    finally:
        _this_thread.looks_up = False
    found = []
    for answer in answers:
        address = answer[4][0]
        # A link-local address means nothing without its interface, which comes apart from it.
        if len(answer[4]) > 3 and answer[4][3] and "%" not in address:
            address = f"{address}%{answer[4][3]}"
        if address not in found:
            found.append(address)
    return found


def connect(destination: Destination, port: int, *options) -> socket.socket:
    """A connection to the first of the judged addresses that answers; no name is looked up.

    ``options`` are the timeout and source address of ``socket.create_connection``. When none
    answers, the error is that of the first."""
    first = None
    for address in destination.addresses:
        try:
            return socket.create_connection((address, port), *options)
        except OSError as exc:
            first = first or exc
    did_not_answer(destination)
    try:
        raise first or OSError("no address to connect to")
    finally:
        first = None  # an exception that holds its own frame is freed late


def did_not_answer(destination: Destination) -> None:
    """After a failed connection: the next verdict on the name asks for its addresses again."""
    if destination.name:
        with _lock:
            _moved.add(destination.name)


def is_https_to(url: Optional[str], host: str) -> bool:
    """Whether ``url`` is an ``https`` address of exactly ``host``."""
    try:
        scheme, named, _port = _read(url)
        return scheme == "https" and _written(named) == host
    except ValueError:
        return False


# ── What the level allows ────────────────────────────────────────────────


# What a tool result adds to the text of a refusal.
REFUSED_HINT = "Which connections MemPalace may open is for the user to decide."


class Refused(Exception):
    """Something that ``egress_policy`` does not allow, for which no connection was opened, or a
    local model with a file that is not the published one. The next file or call is refused too.

    The text says what was refused and by which level. How to allow it is only in ``remedy``, for
    a person at a terminal: the text also reaches an agent through a tool result, and one that
    names a file, a key and a value is an instruction which the agent can carry out itself.
    """

    remedy = ""
    hint = REFUSED_HINT


class EgressRefused(Refused, OSError):
    """The refusal as the gate raises it: an ``OSError``, so whoever waits for a failed connection
    treats it as one. A layer with an error class of its own raises that in its place."""

    def __init__(self, said: str, remedy: str):
        super().__init__(f"Refused: {said}.")
        self.remedy = remedy


def with_remedy(exc: BaseException) -> str:
    """The text of ``exc`` for a person at a terminal, with the remedy when it is a refusal."""
    return f"{exc}\n{exc.remedy}" if isinstance(exc, Refused) else str(exc)


def _refused(said: str, remedy: str, now: Policy) -> EgressRefused:
    return EgressRefused(
        f'{said}egress_policy "{now.level}", which is a setting of the user)',
        f"{remedy} The level comes from {now.source}.",
    )


def admit(url: Optional[str], what: str, *, pinned: bool = True) -> Destination:
    """Where ``url`` goes, for ``what`` that is to be sent there. Raises :class:`EgressRefused`
    when the level does not allow it. Called before anything is opened.

    ``pinned`` is whether the connection goes only to the addresses of the answer. A library that
    looks the name up again can end at any address of it, so then none may be external."""
    now, destination = policy(), judge(url)
    if now.level == ASK:
        return destination
    where = _reached(destination, pinned)
    if where == THIS_MACHINE or (now.level == LOCAL_ONLY and where == PRIVATE_NETWORK):
        _admitted.update(map(plain, destination.addresses))
        if destination.name and not pinned:
            _admitted_names.add(destination.name.removesuffix("."))
        return destination
    from ._net import url_origin

    if where == PRIVATE_NETWORK:
        remedy = '"local-only" allows the private network. For this machine, write 127.0.0.1.'
    elif destination.name and now.level == DENY:
        where, remedy = "a name", "Names are not looked up at this level: write the address."
    elif _not_found(destination):
        where, remedy = _NOT_FOUND
    else:
        where, remedy = "external host", 'Only "ask" allows an external host.'
        if now.level == LOCAL_ONLY and _is_full_name(url):
            remedy += " If all its addresses are private, list it in egress_hosts."
    raise _refused(f"{what} to {url_origin(url)} ({where}, ", remedy, now)


def _reached(destination: Destination, pinned: bool) -> str:
    """Where a connection can end that goes to the judged addresses, or else to any of the name."""
    return destination.where if pinned or not destination.mixed else EXTERNAL


_NOT_FOUND = "a name that was not found", "Check the name, and that its machine is on."


def _not_found(destination: Destination) -> bool:
    return destination.where == EXTERNAL and bool(destination.name)


def admit_content(
    url: Optional[str],
    what: str,
    *,
    pinned: bool = True,
    tls: bool = False,
    accepted: bool = False,
) -> Destination:
    """:func:`admit` for ``what`` that is text of the user, or a palace.

    An external host gets it only when ``egress_hosts`` names it, and with an ``http://`` entry
    when it is not encrypted. ``tls`` is for a caller that encrypts though the scheme does not
    say so. ``accepted`` is for a command that asks the user about the host at each run: then the
    list is needed only for what is not encrypted."""
    destination = admit(url, what, pinned=pinned)
    if _reached(destination, pinned) != EXTERNAL:
        return destination
    encrypted = tls or _is_encrypted(url)
    if listed(url, unencrypted=not encrypted) or (accepted and encrypted):
        return destination
    if _not_found(destination):
        why, remedy = _NOT_FOUND
    else:
        why = (
            f'external host, egress_policy "{ASK}"' if encrypted else "external host, not encrypted"
        )
        remedy = entry_to_write(url, encrypted)
    raise for_the_user_to_allow(what, url, why, remedy)


def admit_credential(url: Optional[str], what: str) -> None:
    """Raise :class:`EgressRefused` when ``what``, a key, would travel to another machine without
    encryption and no ``http://`` entry of ``egress_hosts`` allows it, at every level. Asked
    beside :func:`admit` or :func:`admit_content`, which judge the host."""
    if _is_encrypted(url) or listed(url, unencrypted=True):
        return
    where = judge(url).where
    if where == THIS_MACHINE:
        return
    where = "external host" if where == EXTERNAL else where
    raise for_the_user_to_allow(
        what, url, f"{where}, not encrypted", entry_to_write(url, encrypted=False)
    )


def _is_encrypted(url: Optional[str]) -> bool:
    return (url or "").lower().startswith("https://")


def for_the_user_to_allow(what: str, url: Optional[str], why: str, remedy: str) -> EgressRefused:
    """The refusal of ``what`` that an entry in ``egress_hosts`` would allow, unless no connection
    can be made to ``url`` at all."""
    from ._net import url_origin

    to = f"{what} to {url_origin(url)}"
    try:
        _read(url)
    except ValueError as exc:
        said = str(exc)
        return EgressRefused(f"{to} (not a usable address)", f"{said[0].upper()}{said[1:]}.")
    return EgressRefused(f"{to} ({why}: only the user can allow it)", remedy)


def entry_to_write(url: Optional[str], encrypted: bool = True) -> str:
    """How the user allows ``url`` in ``egress_hosts``, for the remedy of a refusal."""
    try:
        scheme, host, _port = _read(url)
    except ValueError:
        return ""
    host, port = _written(host), urlsplit(url or "").port
    entry = (f"[{host}]" if ":" in host else host) + ("" if port is None else f":{port}")
    if encrypted:
        return to_allow(entry)
    there = _there()
    allow = "Use https, or" if scheme in _WEB else "To allow it,"
    if _is_full_name(url) and not listed(url):
        # Then it is an external host only for want of the entry.
        allow = f'If all its addresses are private, add "{entry}" {there}. If not, ' + (
            "use https, or" if scheme in _WEB else ""
        )
    return f'{allow.rstrip()} add "http://{entry}" {there}: then it travels unencrypted.'


def to_allow(entry: str) -> str:
    """The remedy that says to write ``entry``."""
    return f'To allow it, add "{entry}" {_there()}.'


def _there() -> str:
    return f"to egress_hosts in {home_as_tilde(config_signature()[0])}"


def host_of(url: str) -> str:
    """The host of ``url`` as it is judged, in ASCII; ``ValueError`` when it cannot be read."""
    return _read(url)[1]


def same_server(url: Optional[str], other: Optional[str]) -> bool:
    """Whether both name one server: scheme, host and port."""
    try:
        (scheme, host, port), (scheme_2, host_2, port_2) = _read(url), _read(other)
        return (scheme, _written(host), port) == (scheme_2, _written(host_2), port_2)
    except ValueError:
        return False


def names_a_server(url: Optional[str]) -> bool:
    """Whether a connection can be made to ``url``: no path of a file, and nothing unreadable."""
    try:
        return bool(_read(url))
    except ValueError:
        return False


def stays_here(connection: socket.socket) -> bool:
    """Whether an open connection goes to this machine, also at its address on a network: only
    then is the address at both ends the same."""
    other = plain(connection.getpeername()[0])
    return _where(other) == THIS_MACHINE or other == plain(connection.getsockname()[0])


def _is_full_name(url: Optional[str]) -> bool:
    try:
        host = _read(url)[1]
    except ValueError:
        return False
    return "." in host.removesuffix(".") and _literal(host) is None


def refuse_outside_ask(what: str, why: str) -> None:
    """Raise :class:`EgressRefused` in ``local-only`` and ``deny``, for ``what`` can send data
    out by a way that is not judged. ``why`` starts the remedy."""
    now = policy()
    if now.level != ASK:
        raise _refused(f"{what} (", f'{why} Only "ask" allows it.', now)


def check_listener(bind: Optional[str], published: bool = False) -> None:
    """Raise :class:`EgressRefused` when a server may not listen on ``bind``, or not be published
    by a proxy.

    ``deny`` allows loopback only. ``local-only`` allows every network card and the addresses of
    the private network, since :func:`check_client` judges each client. Behind a proxy that is
    not possible: the server sees the address of the proxy. A name is not looked up here, so
    whoever binds to one asks again with the address it got."""
    now = policy()
    if now.level == ASK:
        return
    if published:
        raise _refused(
            "a server that a proxy publishes to other machines (",
            "Let clients connect to the server itself, with no MEMPALACE_MCP_EXTRA_ALLOWED_HOSTS. "
            'Only "ask" allows a proxy, which hides where a client is.',
            now,
        )
    if now.level == DENY and reaches_other_machines(bind):
        raise _refused(
            f"a server on {bind}, which other machines can reach (",
            'Let it listen on 127.0.0.1. "local-only" allows the private network.',
            now,
        )
    address = _literal(_bind_address(bind))
    if address is not None and _where(address) == EXTERNAL:
        raise _refused(
            f"a server on {bind} (external host, ",
            "Let it listen on 127.0.0.1, or on an address of the private network. "
            'Only "ask" allows an external one.',
            now,
        )


def check_client(address: str, *, remote: bool, proxied: bool) -> None:
    """Raise :class:`EgressRefused` when a server may not answer the client at ``address``.

    ``remote`` is whether the request may come from another machine, and ``proxied`` whether it
    may come through a proxy. Then ``local-only`` allows no answer: ``address`` is that of the
    proxy, and what a header says about the client, the client can have written."""
    now = policy()
    if now.level == LOCAL_ONLY and _where(address) == EXTERNAL:
        said = f"an answer to {address} (external host, "
    elif now.level == LOCAL_ONLY and proxied:
        said = "an answer through a proxy ("
    elif now.level == DENY and remote:
        said = "an answer to another machine ("
    else:
        return
    raise _refused(said, 'Only "ask" allows it.', now)


def check_server(level: Optional[str], server: str) -> None:
    """Raise :class:`EgressRefused` when ``server``, which would do the work of this process, has
    a looser level. ``None`` is a server that names none, since its version knows none.

    A server keeps the variable it started with, and work handed to it goes where its level
    allows."""
    now = policy()
    known = level in LEVELS
    if LEVELS.index(level if known else ASK) >= LEVELS.index(now.level):
        return
    theirs = f'"{level}"' if known else "none"
    raise EgressRefused(
        f'this command runs with egress_policy "{now.level}", {server} with {theirs}',
        f"Restart {server} with the same setting. The level here comes from {now.source}.",
    )


# ── The second net ───────────────────────────────────────────────────────

_CONNECTS = frozenset({"socket.connect", "socket.sendto", "socket.sendmsg"})
_LOOKUPS = frozenset({"socket.getaddrinfo", "socket.gethostbyname"})
_REVERSE_LOOKUPS = frozenset({"socket.gethostbyaddr", "socket.getnameinfo"})
_WATCHED = _CONNECTS | _LOOKUPS | _REVERSE_LOOKUPS

_admitted: set = set()  # the addresses that ``admit`` let through
_admitted_names: set = set()  # the names that it let through for a library to look up
_own_process = False
_guarded = False
_NO_STORED_TOKEN = "HF_HUB_DISABLE_IMPLICIT_TOKEN"
_set_here: set = set()  # the variables that ``environment_of_the_user`` leaves out


def install_guard() -> None:
    """Keep this whole process to the level, also what does not ask the gate: a library, or code
    that forgot to.

    Each entry point of MemPalace calls it first, before the libraries load. ``import mempalace``
    does not: a program that has it as a library keeps its own network, and its own login to the
    Hugging Face Hub.

    At every level ``huggingface_hub`` sends the stored token of the user only where a call asks
    for it, for the models here are public; a value in the shell wins. Nothing else changes in
    ``ask``. In the other two levels an audit hook of Python refuses a connection to what the
    gate did not let through and the lookup of a name, the telemetry of the libraries is off
    whatever the shell says, and ``huggingface_hub`` is offline.

    The hook cannot be taken out, so it asks for the level each time. It does not see what native
    code opens by itself: gRPC, libpq, ``hf_xet``, a child process.
    """
    global _own_process, _guarded
    _own_process = True
    if _NO_STORED_TOKEN not in os.environ:
        os.environ[_NO_STORED_TOKEN] = "1"
        _set_here.add(_NO_STORED_TOKEN)
    if policy().level == ASK:
        return
    os.environ["ANONYMIZED_TELEMETRY"] = "False"
    os.environ["ORT_DISABLE_TELEMETRY"] = os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    hub_offline()
    if not _guarded:
        _guarded = True
        sys.addaudithook(_guard)


def guarded() -> bool:
    """Whether this process has the audit hook. One that started in ``ask`` has none."""
    return _guarded


def environment_of_the_user() -> dict:
    """The environment for a program that works for the user, as the agent of a task does: without
    the token switch that :func:`install_guard` set for this process."""
    return {name: value for name, value in os.environ.items() if name not in _set_here}


def hub_offline() -> bool:
    """Put ``huggingface_hub`` in its offline mode, if this process is MemPalace's own. Whether
    the library is in it."""
    if _own_process:
        os.environ["HF_HUB_OFFLINE"] = "1"
    constants = sys.modules.get("huggingface_hub.constants")
    if constants is None:  # it reads the variable when it loads
        return _own_process
    if _own_process:
        constants.HF_HUB_OFFLINE = True
    return bool(constants.HF_HUB_OFFLINE)


def _guard(event: str, args: tuple) -> None:
    if event not in _WATCHED:
        return
    now = policy()
    if now.level == ASK:
        return
    target = args[1] if event in _CONNECTS else args[0]
    if event in _LOOKUPS:
        host, said = target, "a lookup of"
    elif isinstance(target, tuple):
        host, said = target[0], "a connection to"
    elif event in _CONNECTS:
        return  # a UNIX socket, or a message on a connection that is open
    else:
        host, said = target, "a lookup of"
    if not host:
        return  # a connection to this machine, or the address that a server is to listen on
    host = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
    address = "127.0.0.1" if host.lower().removesuffix(".") == "localhost" else _literal(host)
    if address is None:
        if event in _LOOKUPS and (
            getattr(_this_thread, "looks_up", False)
            or (now.level == LOCAL_ONLY and host.lower().removesuffix(".") in _admitted_names)
        ):
            return
        where = "a name"
    elif event in _LOOKUPS:
        return  # nobody is asked for it
    else:
        where = _where(address)
        if where == THIS_MACHINE:
            return
        if event in _CONNECTS and now.level == LOCAL_ONLY and plain(address) in _admitted:
            return
    raise _refused(
        f"{said} {host} ({where}, ",
        "It did not pass the network gate, which is a fault in MemPalace or in a library it uses.",
        now,
    )


def plain(address: str) -> str:
    """``address`` without its interface, and an IPv4 address without its IPv6 form."""
    parsed = ipaddress.ip_address(address.partition("%")[0])
    return str(getattr(parsed, "ipv4_mapped", None) or parsed)
