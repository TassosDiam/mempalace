"""A stand-in for ``psycopg``, which the test environment does not have."""

import types
from urllib.parse import urlsplit


def fake_psycopg(connect):
    """The module, with ``connect`` and as much of a parser as the DSNs of the tests need."""
    module = types.ModuleType("psycopg")
    module.connect = connect
    module.conninfo = types.SimpleNamespace(conninfo_to_dict=_conninfo_to_dict)
    return module


def _conninfo_to_dict(dsn):
    parts = urlsplit(dsn)
    host, _, port = parts.netloc.partition(":")
    found = {"host": host, "port": port, "dbname": parts.path.lstrip("/")}
    return {name: value for name, value in found.items() if value}
