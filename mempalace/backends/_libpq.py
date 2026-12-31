"""Where a Postgres connection goes, settled before libpq is given anything.

libpq takes the address from the DSN, a service file, and the environment: ``PGHOSTADDR`` alone
sends a DSN that says ``localhost`` to another machine. It is native code, so nothing in Python
sees where it connects. So each value that decides it is read here, judged, and written out in
the parameters, which win over the file and the environment.

Another machine is connected to with TLS only, whether the DSN holds a password or not: it can
come from the environment or a password file, and the palace travels on the same connection.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, NamedTuple, Tuple

from .. import egress
from .base import BackendError, admit, refusals

_ENCRYPTED = ("require", "verify-ca", "verify-full")


class Target(NamedTuple):
    params: Dict[str, str]
    destinations: Tuple[egress.Destination, ...]  # none for a UNIX socket


def target(dsn: Dict[str, str]) -> Target:
    """The parameters for ``psycopg.connect``, for ``dsn`` as its ``conninfo_to_dict`` gives it.

    Raises ``BackendRefused`` when the network settings do not allow one of the addresses. They
    are written as lists, for libpq to try in turn, so ``target_session_attrs`` and the like
    work as before. An external name is left to it, which only "ask" allows."""
    found = _servers(dsn)
    urls = [server for *_, server in found if server]
    destinations = egress.ask_about_each(urls, lambda server: _admitted(server, dsn))
    tried: List[Tuple[str, str, str]] = []
    judged = iter(destinations)
    for host, address, port, server in found:
        addresses = (next(judged).addresses or (address,)) if server else ("",)
        tried += [(host, one, port) for one in addresses]
    hosts, addresses, ports = (",".join(column) for column in zip(*tried))
    params = {**dsn, "host": hosts, "hostaddr": addresses, "port": ports}
    if egress.policy().level != egress.ASK:
        params.update(_nothing_beside(dsn))
    if any(to.where != egress.THIS_MACHINE for to in destinations):
        params["sslmode"] = _encrypted(dsn)
    return Target(params, tuple(destinations))


def _admitted(server: str, dsn: Dict[str, str]) -> egress.Destination:
    to = admit(server, "pgvector", tls=True)
    if to.where != egress.THIS_MACHINE:
        _password_is_for(server, dsn)
    return to


def servers(dsn: Dict[str, str], setting: str) -> Tuple[Tuple[str, str], ...]:
    """The URL of each server that ``dsn`` leads to, with what names it: ``setting``, where the
    DSN itself comes from, or a variable of libpq. For the notices; :func:`target` judges them."""
    return tuple(
        (server, _named_by(dsn, bool(address), setting))
        for _host, address, _port, server in _servers(dsn)
        if server
    )


def _named_by(dsn: Dict[str, str], by_address: bool, setting: str) -> str:
    name, variable = ("hostaddr", "PGHOSTADDR") if by_address else ("host", "PGHOST")
    return setting if name in dsn else variable


def _password_is_for(server: str, dsn: Dict[str, str]) -> None:
    """Refuse to send the password of the DSN to another machine that only a variable names: one
    left in a shell would hand it to whoever is there. An entry in ``egress_hosts`` allows it."""
    named = "hostaddr" in dsn or ("host" in dsn and not os.environ.get("PGHOSTADDR"))
    if not dsn.get("password") or named or egress.listed(server):
        return
    with refusals():
        raise egress.for_the_user_to_allow(
            "the password in the pgvector DSN",
            server,
            "the address comes from PGHOST or PGHOSTADDR",
            f"Write the server in the DSN. {egress.entry_to_write(server)}",
        )


def _setting(dsn: Dict[str, str], name: str, variable: str) -> str:
    return dsn[name] if name in dsn else os.environ.get(variable, "")


def _servers(dsn: Dict[str, str]) -> List[Tuple[str, str, str, str]]:
    """Host, address and port of each server, matched as libpq does, and its URL; for a UNIX
    socket that is empty."""
    if "service" in dsn or "PGSERVICE" in os.environ:
        raise BackendError(
            "the pgvector connection names a Postgres service (PGSERVICE, or service= in the DSN), "
            "and its file can lead to another server: write host and port in the DSN instead"
        )
    hosts, addresses, ports = (
        value.split(",") if value else []
        for value in (
            _setting(dsn, "host", "PGHOST"),
            _setting(dsn, "hostaddr", "PGHOSTADDR"),
            _setting(dsn, "port", "PGPORT"),
        )
    )
    count = len(addresses) or len(hosts) or 1
    hosts = hosts or [""] * count
    addresses = addresses or [""] * count
    ports = ports * count if len(ports) == 1 else ports or [""] * count
    if not len(hosts) == len(addresses) == len(ports):
        raise BackendError(
            "the pgvector connection cannot be read: it has another number of host, hostaddr "
            "and port values"
        )
    matched = zip(hosts, addresses, (port or "5432" for port in ports))
    return [(host, address, port, _url(host, address, port)) for host, address, port in matched]


def _url(host: str, address: str, port: str) -> str:
    if not address and _is_socket(host):
        return ""
    written = address or host
    if re.search(r"[\s/?#@\\\[\]]", written):
        raise BackendError("a host of the pgvector connection cannot be read")
    written = f"[{written}]" if ":" in written else written
    return f"postgresql://{written}:{port}"


def _is_socket(host: str) -> bool:
    """Whether libpq takes ``host`` for a UNIX socket. None at all is the default one, and on
    Windows, which has none, localhost."""
    return not host or host[0] in "/@" or os.path.isabs(host)


def _nothing_beside(dsn: Dict[str, str]) -> Dict[str, str]:
    """What keeps libpq from asking a server that is not in the address: the one of Kerberos,
    unless the DSN itself wants it, and the one of an OAuth login."""
    if "oauth_issuer" in dsn:
        with refusals():
            egress.refuse_outside_ask(
                "a Postgres login by OAuth", "libpq asks the issuer, which is not checked."
            )
    return {} if "gssencmode" in dsn else {"gssencmode": "disable"}


def _encrypted(dsn: Dict[str, str]) -> str:
    """The ``sslmode`` for another machine. Left to itself libpq goes on without TLS when the
    server has none, and the password and the palace travel in the clear."""
    mode = _setting(dsn, "sslmode", "PGSSLMODE")
    if not mode:
        # With the certificates of the system libpq accepts nothing weaker.
        system = _setting(dsn, "sslrootcert", "PGSSLROOTCERT") == "system"
        return "verify-full" if system else "require"
    if mode not in _ENCRYPTED:
        with refusals():
            raise egress.EgressRefused(
                f"Postgres on another machine without TLS (sslmode {mode})",
                "Write sslmode=require or a stricter one in the DSN.",
            )
    return mode
