"""Where a Postgres connection goes, settled before libpq is given anything.

libpq takes the address from the DSN, a service file, and the environment: ``PGHOSTADDR`` alone
sends a DSN that says ``localhost`` to another machine. It is native code, so nothing in Python
sees where it connects. So each value that decides it is read here, judged, and written out in
the parameters, which win over the file and the environment.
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

    Raises ``BackendRefused`` when ``egress_policy`` does not allow one of the addresses. They
    are written as lists, for libpq to try in turn, so ``target_session_attrs`` and the like
    work as before. An external name is left to it, which only "ask" allows."""
    if "service" in dsn or "PGSERVICE" in os.environ:
        raise BackendError(
            "the pgvector connection names a Postgres service (PGSERVICE, or service= in the DSN), "
            "and its file can lead to another server: write host and port in the DSN instead"
        )
    tried: List[Tuple[str, str, str]] = []
    destinations = []
    for host, address, port in _servers(dsn):
        if not address and _is_socket(host):
            tried.append((host, "", port))
            continue
        written = address or host
        if re.search(r"[\s/?#@\\\[\]]", written):
            raise BackendError("a host of the pgvector connection cannot be read")
        written = f"[{written}]" if ":" in written else written
        to = admit(f"postgresql://{written}:{port}", "pgvector")
        destinations.append(to)
        tried += [(host, one, port) for one in to.addresses or (address,)]
    hosts, addresses, ports = (",".join(column) for column in zip(*tried))
    params = {**dsn, "host": hosts, "hostaddr": addresses, "port": ports}
    if egress.policy().level != egress.ASK:
        params.update(_nothing_beside(dsn))
        if any(to.where != egress.THIS_MACHINE for to in destinations):
            params["sslmode"] = _encrypted(dsn)
    return Target(params, tuple(destinations))


def _setting(dsn: Dict[str, str], name: str, variable: str) -> str:
    return dsn[name] if name in dsn else os.environ.get(variable, "")


def _servers(dsn: Dict[str, str]) -> List[Tuple[str, str, str]]:
    """Host, address and port of each server, matched as libpq does."""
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
    return [(host, address, port or "5432") for host, address, port in zip(hosts, addresses, ports)]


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
            egress.refuse_outside_ask(
                f"Postgres on another machine without TLS (sslmode {mode})",
                "Write sslmode=require or a stricter one in the DSN.",
            )
    return mode
