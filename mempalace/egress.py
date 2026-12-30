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
stays there for the life of the process: nobody was asked about an external host.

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

Both are read again when the file changes. Keep this module light: hooks import it.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
from typing import Any, List, NamedTuple, Optional, Tuple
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
    line = f'Network: egress_policy "{level}" ({source}).'
    return line if level == ASK else f"{line} This version does not enforce it yet."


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
    host = (bind or "").strip().strip("[]").lower()
    return host != "localhost" and not _within(_literal(host) or "", _LOOPBACK)


# ── Destinations ─────────────────────────────────────────────────────────


class Destination(NamedTuple):
    where: str
    # Those a connection may go to; none for an external host, which can be behind a proxy.
    addresses: Tuple[str, ...] = ()
    name: str = ""  # the name that was looked up


_names: dict = {}  # the verdict on each name that was judged inside the network
_moved: set = set()  # those of them that did not answer at their addresses


def _read(url: Optional[str]) -> Tuple[str, str, int]:
    """Scheme, host and port of ``url``; ``ValueError`` when no request can be made for it, with
    a message that repeats nothing of it."""
    scheme = host = None
    try:
        parts = urlsplit(url or "")
        scheme, port = parts.scheme, parts.port
        # urllib and urlsplit find another host in "http://evil.example\@localhost".
        if parts.hostname and "\\" not in parts.netloc and not re.search(r"\s", parts.hostname):
            host = parts.hostname if ":" in parts.hostname else _ascii(parts.hostname)
    except ValueError:  # its message can hold a password, taken for the port
        host = None
    if scheme in ("http", "https") and host:
        return scheme, host, port if port is not None else (443 if scheme == "https" else 80)
    if scheme is None or scheme in ("http", "https"):
        raise ValueError("the address cannot be read")
    raise ValueError("the address must start with http:// or https://")


def check_address(url: str) -> None:
    """Raise ``ValueError`` when no request can be made for ``url``, whatever the settings."""
    _read(url)


def judge(url: Optional[str]) -> Destination:
    """What the host of ``url`` is, and the addresses that say so. An address that cannot be read
    is external."""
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
    return _judge_name(host, short) or Destination(EXTERNAL)


def _judge_name(host: str, short: bool) -> Optional[Destination]:
    with _lock:
        known = _names.get(host)
        if known is not None and host not in _moved:
            return known
    found = _look_up(host)
    inside = tuple(address for address in found if _where(address) != EXTERNAL)
    if inside and (short or len(inside) == len(found)):
        own = all(_where(address) == THIS_MACHINE for address in inside)
        known = Destination(THIS_MACHINE if own else PRIVATE_NETWORK, inside, host)
        with _lock:
            _names[host] = known
            _moved.discard(host)
    return known


def _look_up(host: str) -> List[str]:
    """Every address of ``host``, in the resolver's order; none when it has no answer."""
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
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
    if destination.name:
        with _lock:
            _moved.add(destination.name)
    try:
        raise first or OSError("no address to connect to")
    finally:
        first = None  # an exception that holds its own frame is freed late


def is_https_to(url: Optional[str], host: str) -> bool:
    """Whether ``url`` is an ``https`` address of exactly ``host``."""
    try:
        scheme, named, _port = _read(url)
        return scheme == "https" and _written(named) == host
    except ValueError:
        return False
