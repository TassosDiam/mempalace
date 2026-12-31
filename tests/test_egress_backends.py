"""Backends with a server, and code of other packages, at each ``egress_policy``.

The libraries are stand-ins here, which show what they were given. ``test_egress_libraries.py``
has the real ones.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_psycopg import fake_psycopg
from test_egress import resolver, settings  # noqa: F401

from mempalace import cli, egress
from mempalace.backends import BaseBackend, PalaceRef, _libpq, registry as backends
from mempalace.backends.base import BackendError, BackendRefused
from mempalace.backends.milvus import (
    MilvusBackend,
    MilvusCollection,
    _admitted,
    _MilvusConfig,
    milvus_uri_is_server,
)
from mempalace.backends.pgvector import _PgVectorClient, _PgVectorConfig
from mempalace.backends.qdrant import QdrantBackend, _QdrantConfig, _QdrantRESTClient
from mempalace.egress import EgressRefused
from mempalace.sources import BaseSourceAdapter, registry as sources

_STRICT = ["local-only", "deny"]
_LEVELS = ["ask", *_STRICT]


@pytest.fixture(autouse=True)
def _no_postgres_variables(monkeypatch):
    for name in ("PGHOST", "PGHOSTADDR", "PGPORT", "PGSERVICE", "PGSSLMODE", "PGSSLROOTCERT"):
        monkeypatch.delenv(name, raising=False)


# ── Backends with a server ───────────────────────────────────────────────


@pytest.fixture
def libraries(monkeypatch):
    """Stands in for the libraries; ``opened`` has what each was asked to open, ``broken`` the
    addresses that do not answer."""
    opened, broken, closed = [], set(), []

    def answer(where, options):
        opened.append(options)
        if where in broken:
            raise RuntimeError(f"no answer from {where}")
        return SimpleNamespace(
            closed=False,
            close=lambda: closed.append(where),
            has_collection=lambda name: True,
            cursor=_answered,
        )

    def request(sent, timeout):
        opened.append(sent.full_url)
        _answered()

    monkeypatch.setitem(
        sys.modules, "psycopg", fake_psycopg(lambda **o: answer(o.get("hostaddr"), o))
    )
    monkeypatch.setitem(
        sys.modules, "pymilvus", SimpleNamespace(MilvusClient=lambda **o: answer(o["uri"], o))
    )
    monkeypatch.setattr("mempalace._net.urlopen", request)
    return SimpleNamespace(opened=opened, broken=broken, closed=closed)


class _Answered(BaseException):
    """The call went as far as a stand-in can take it."""


def _answered():
    raise _Answered


def _qdrant(url):
    config = _QdrantConfig(url=url)
    return (
        lambda: QdrantBackend()._client(config),
        lambda: _QdrantRESTClient(config).request("GET", "/collections"),
    )


def _pgvector(server):
    client = _PgVectorClient(_PgVectorConfig(dsn=f"postgresql://{server}/x"))
    return client._connect, client.ping


def _milvus(uri):
    backend, config = MilvusBackend(), _MilvusConfig(uri=uri)
    return (lambda: backend._client(config),)


_USES = {
    "qdrant": lambda server: _qdrant(f"http://{server}"),
    "pgvector": _pgvector,
    "milvus": lambda server: _milvus(f"http://{server}"),
}


@pytest.mark.parametrize("backend", _USES)
@pytest.mark.parametrize(
    "level, server, allowed",
    [
        ("deny", "127.0.0.1:7000", True),
        ("deny", "localhost:7000", True),
        ("deny", "192.168.1.20:7000", False),
        ("deny", "gpu-box:7000", False),
        ("deny", "db.example.com:7000", False),
        ("local-only", "127.0.0.1:7000", True),
        ("local-only", "192.168.1.20:7000", True),
        ("local-only", "8.8.8.8:7000", False),
        ("local-only", "db.example.com:7000", False),
        ("ask", "192.168.1.20:7000", True),
        ("ask", "8.8.8.8:7000", False),
        ("ask", "db.example.com:7000", False),
    ],
)
def test_a_backend_connects_where_the_level_allows(
    settings,  # noqa: F811
    resolver,  # noqa: F811
    libraries,
    backend,
    level,
    server,
    allowed,
):
    settings(egress_policy=level)
    for use in _USES[backend](server):
        if allowed:
            try:
                use()
            except _Answered:
                pass
            continue
        with pytest.raises(BackendRefused, match=f"the palace, backend {backend}, to ") as raised:
            use()
        assert server in str(raised.value)
        assert raised.value.remedy
        # A miner takes an OSError for a file that it cannot read, and goes on.
        assert not isinstance(raised.value, OSError)
    assert bool(libraries.opened) is allowed
    assert resolver.asked == []


def test_a_refusal_of_the_request_itself_is_no_failed_request(settings, monkeypatch):  # noqa: F811
    """The level can change between the verdict and the connection."""
    settings(egress_policy="deny")

    def refuse(*args, **kwargs):
        egress.admit("http://10.0.0.5:6333", "a request")

    monkeypatch.setattr("mempalace._net.urlopen", refuse)
    with pytest.raises(BackendRefused, match="a request to http://10.0.0.5:6333"):
        _QdrantRESTClient(_QdrantConfig(url="http://127.0.0.1:1")).request("GET", "/collections")


@pytest.mark.parametrize("backend", ["pgvector", "milvus"])
def test_a_connection_that_is_open_is_closed_once_the_level_does_not_allow_it(
    settings,  # noqa: F811
    libraries,
    backend,
):
    """It would go on sending: gRPC asks its server every few seconds whether it is there."""
    settings(egress_policy="local-only", backend=backend)
    (use, *_) = _USES[backend]("192.168.1.20:7000")
    first = use()
    settings(egress_policy="local-only", backend="chroma")
    assert use() is first and len(libraries.opened) == 1
    settings(egress_policy="deny")
    for _ in range(2):
        with pytest.raises(BackendRefused):
            use()
    assert len(libraries.opened) == len(libraries.closed) == 1
    settings(egress_policy="local-only")
    assert use() is not first
    assert len(libraries.opened) == 2


def test_an_open_milvus_collection_follows_the_level(settings, libraries):  # noqa: F811
    settings(egress_policy="ask")
    config = _MilvusConfig(uri="http://192.168.1.20:19530")
    collection = MilvusCollection(
        backend=MilvusBackend(),
        config=config,
        palace=PalaceRef(id="p"),
        collection_name="c",
        remote_collection="remote",
    )
    assert collection._remote_exists()
    settings(egress_policy="deny")
    with pytest.raises(BackendRefused):
        collection._remote_exists()
    settings(egress_policy="local-only")
    assert collection._remote_exists()


# ── Postgres: where libpq would go ───────────────────────────────────────


def _given(params):
    return tuple(params[name] for name in ("host", "hostaddr", "port"))


@pytest.mark.parametrize(
    "dsn, variables, given",
    [
        # A UNIX socket, at the folder of the library or at one that is written.
        ({}, {}, ("", "", "5432")),
        ({"host": "/run/pg", "port": "5433"}, {}, ("/run/pg", "", "5433")),
        ({"host": "@pg"}, {}, ("@pg", "", "5432")),
        ({}, {"PGHOST": "/run/pg"}, ("/run/pg", "", "5432")),
        ({"host": "", "hostaddr": ""}, {"PGHOST": "8.8.8.8", "PGHOSTADDR": "8.8.8.8"}, ("", "", "5432")),
        # This machine, with each address written so that nobody looks up the name again.
        ({"host": "127.0.0.1"}, {}, ("127.0.0.1", "127.0.0.1", "5432")),
        ({"host": "localhost"}, {}, ("localhost,localhost", "127.0.0.1,::1", "5432,5432")),
        ({"host": "127.1", "port": ""}, {}, ("127.1", "127.0.0.1", "5432")),
        ({"host": "::1"}, {}, ("::1", "::1", "5432")),
        ({}, {"PGHOST": "127.0.0.1", "PGPORT": "6000"}, ("127.0.0.1", "127.0.0.1", "6000")),
        ({"host": "127.0.0.1", "port": "1"}, {"PGPORT": "2"}, ("127.0.0.1", "127.0.0.1", "1")),
        # The address decides, and the name is for TLS: a tunnel to a server elsewhere.
        ({"host": "db.example.com", "hostaddr": "127.0.0.1"}, {}, ("db.example.com", "127.0.0.1", "5432")),
        ({"hostaddr": "127.0.0.1"}, {}, ("", "127.0.0.1", "5432")),
        ({"host": "db.example.com"}, {"PGHOSTADDR": "127.0.0.1"}, ("db.example.com", "127.0.0.1", "5432")),
        # Several, in their order.
        ({"host": "/run/pg,127.0.0.1", "port": "1,2"}, {}, ("/run/pg,127.0.0.1", ",127.0.0.1", "1,2")),
        ({"host": "127.0.0.1,127.0.0.2", "port": "7"}, {}, ("127.0.0.1,127.0.0.2",) * 2 + ("7,7",)),
        ({"host": "a,b", "hostaddr": "127.0.0.1,"}, {"PGPORT": "7"}, None),
    ],
)  # fmt: skip
def test_postgres_gets_every_address_written_out(settings, monkeypatch, dsn, variables, given):  # noqa: F811
    settings(egress_policy="deny")
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    if given is None:
        with pytest.raises(BackendRefused):
            _libpq.target(dsn)
        return
    params = _libpq.target({"dbname": "x", **dsn}).params
    assert _given(params) == given
    assert params["dbname"] == "x" and "sslmode" not in params


@pytest.mark.parametrize(
    "dsn, variables",
    [
        ({"host": "localhost"}, {"PGHOSTADDR": "8.8.8.8"}),
        ({"host": "localhost", "hostaddr": "8.8.8.8"}, {}),
        ({"hostaddr": "8.8.8.8"}, {}),
        ({}, {"PGHOST": "db.example.com"}),
        ({"host": "127.0.0.1,db.example.com"}, {}),
        ({"host": "/run/pg", "hostaddr": "8.8.8.8"}, {}),
        ({"host": "", "hostaddr": "127.0.0.1,8.8.8.8"}, {}),
    ],
)
@pytest.mark.parametrize("level", _STRICT)
def test_postgres_is_refused_when_one_address_is_outside(
    settings,  # noqa: F811
    monkeypatch,
    level,
    dsn,
    variables,
):
    settings(egress_policy=level)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(
        BackendRefused, match=r"to postgresql://(8\.8\.8\.8|db\.example\.com):5432 \("
    ):
        _libpq.target(dsn)


@pytest.mark.parametrize("level", _LEVELS)
def test_a_postgres_service_is_not_followed(settings, monkeypatch, level):  # noqa: F811
    """Its file names another host, and the library shows it to nobody."""
    settings(egress_policy=level)
    for dsn in ({"service": "svc"}, {"service": "", "host": "127.0.0.1"}):
        with pytest.raises(BackendError, match="names a Postgres service"):
            _libpq.target(dsn)
    monkeypatch.setenv("PGSERVICE", "svc")
    with pytest.raises(BackendError, match="names a Postgres service"):
        _libpq.target({"host": "127.0.0.1", "hostaddr": "127.0.0.1"})


@pytest.mark.parametrize(
    "dsn",
    [
        {"host": "127.0.0.1,127.0.0.2", "hostaddr": "127.0.0.1"},
        {"host": "127.0.0.1", "port": "1,2"},
        {"host": "127.0.0.1/x"},
        {"host": "me@127.0.0.1"},
        {"host": "127.0.0.1#x"},
    ],
)
def test_a_postgres_address_that_does_not_add_up_is_an_error(settings, dsn):  # noqa: F811
    for level in _LEVELS:
        settings(egress_policy=level)
        with pytest.raises(BackendError, match="cannot be read") as raised:
            _libpq.target(dsn)
        assert not isinstance(raised.value, BackendRefused)


@pytest.mark.parametrize(
    "dsn, variables, mode",
    [
        ({}, {}, "require"),
        ({"sslmode": "verify-full"}, {"PGSSLMODE": "disable"}, "verify-full"),
        ({}, {"PGSSLMODE": "verify-ca"}, "verify-ca"),
        ({"sslrootcert": "system"}, {}, "verify-full"),
        ({}, {"PGSSLROOTCERT": "system"}, "verify-full"),
        ({"sslmode": "prefer"}, {}, None),
        ({}, {"PGSSLMODE": "disable"}, None),
        ({"sslmode": "disable"}, {"PGSSLMODE": "require"}, None),
    ],
)
@pytest.mark.parametrize("level", ["ask", "local-only"])
def test_postgres_on_another_machine_is_encrypted(
    settings,  # noqa: F811
    monkeypatch,
    dsn,
    variables,
    mode,
    level,
):
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    # The entry allows the host. That the palace travels in the clear to it is not for the list.
    settings(egress_policy=level, egress_hosts=["http://192.168.1.20", "http://8.8.8.8"])
    hosts = ["192.168.1.20", "/run/pg,192.168.1.20"] + (["8.8.8.8"] if level == "ask" else [])
    for host in hosts:
        if mode is None:
            with pytest.raises(BackendRefused, match="without TLS") as raised:
                _libpq.target({**dsn, "host": host})
            assert "sslmode=require" in raised.value.remedy
        else:
            assert _libpq.target({**dsn, "host": host}).params["sslmode"] == mode
    # Not on this machine.
    assert _libpq.target({**dsn, "host": "127.0.0.1"}).params.get("sslmode") == dsn.get("sslmode")


@pytest.mark.parametrize("level", _STRICT)
def test_postgres_asks_no_other_server_on_the_way(settings, level):  # noqa: F811
    """Kerberos asks the server that krb5.conf names, and OAuth the issuer."""
    settings(egress_policy=level)
    assert _libpq.target({"host": "127.0.0.1"}).params["gssencmode"] == "disable"
    own = {"host": "127.0.0.1", "gssencmode": "require"}
    assert _libpq.target(own).params["gssencmode"] == "require"
    with pytest.raises(BackendRefused, match="OAuth"):
        _libpq.target({"host": "127.0.0.1", "oauth_issuer": "https://login.example.com"})
    settings(egress_policy="ask")
    issuer = {"host": "127.0.0.1", "oauth_issuer": "https://login.example.com"}
    assert _libpq.target(issuer).params["oauth_issuer"] == "https://login.example.com"
    assert "gssencmode" not in _libpq.target({"host": "127.0.0.1"}).params


@pytest.mark.resolves_dns
def test_a_name_that_postgres_did_not_answer_at_is_looked_up_again(
    settings,  # noqa: F811
    resolver,  # noqa: F811
    libraries,
):
    settings(egress_policy="local-only")
    resolver.answers["db"] = ["192.168.1.20", "192.168.1.21"]
    (connect, *_) = _pgvector("db:6000")
    libraries.broken.add("192.168.1.20,192.168.1.21")
    with pytest.raises(BackendError, match="no answer from 192.168.1.20,192.168.1.21"):
        connect()
    resolver.answers["db"] = ["192.168.1.30"]
    connect()
    assert [_given(sent) for sent in libraries.opened] == [
        ("db,db", "192.168.1.20,192.168.1.21", "6000,6000"),
        ("db", "192.168.1.30", "6000"),
    ]
    assert resolver.asked == ["db", "db"]


@pytest.mark.resolves_dns
@pytest.mark.resolves_dns
def test_an_external_postgres_server_is_left_to_the_library_in_ask(
    settings,  # noqa: F811
    resolver,  # noqa: F811
    monkeypatch,
):
    settings(egress_policy="ask", egress_hosts=["db.example.com", "8.8.8.8"])
    resolver.answers.update({"db": ["10.0.0.7"], "db.example.com": ["203.0.113.9"]})
    dsn = {"host": "db.example.com,db", "port": "6000,"}
    assert _given(_libpq.target(dsn).params) == ("db.example.com,db", ",10.0.0.7", "6000,5432")
    monkeypatch.setenv("PGHOSTADDR", "8.8.8.8")
    assert _given(_libpq.target({"host": "x"}).params) == ("x", "8.8.8.8", "5432")
    # A listed name is looked up, to see whether it is one of the private network.
    assert resolver.asked == ["db.example.com", "db"]


# ── Milvus: what gRPC is given ───────────────────────────────────────────

_NO_PROXY = {"grpc.enable_http_proxy": 0}


def _open_milvus(libraries, uri, **config):
    del libraries.opened[:]
    MilvusBackend()._client(_MilvusConfig(uri=uri, **config))
    (options,) = libraries.opened
    return options


def test_milvus_in_a_file_of_the_palace_opens_at_every_level(
    settings,  # noqa: F811
    libraries,
    monkeypatch,
    tmp_path,
):
    """pymilvus serves the file on loopback and connects to it, by way of ``http_proxy`` if one
    is set."""
    monkeypatch.chdir(tmp_path)
    for level in _LEVELS:
        settings(egress_policy=level)
        for uri in (str(tmp_path / level / "milvus.db"), "unix:/run/milvus.sock"):
            assert _open_milvus(libraries, uri) == {"uri": uri, "grpc_options": _NO_PROXY}
        assert (tmp_path / level).is_dir()
    assert not (tmp_path / "unix:").exists()


@pytest.mark.parametrize(
    "uri, given",
    [
        ("http://127.0.0.1:19530", "http://127.0.0.1:19530"),
        ("tcp://127.1", "tcp://127.0.0.1:19530"),
        ("HTTP://127.0.0.1", "http://127.0.0.1:19530"),
        ("https://127.0.0.1", "https://127.0.0.1:443"),
        ("http://me:pw@127.0.0.1:1/db1", "http://me:pw@127.0.0.1:1/db1"),
        ("http://[::ffff:127.0.0.1]:1", "http://127.0.0.1:1"),
        ("http://localhost:1", "http://127.0.0.1:1"),
    ],
)
def test_milvus_gets_an_address_and_no_proxy(settings, resolver, libraries, uri, given):  # noqa: F811
    for level in _LEVELS:
        settings(egress_policy=level)
        options = _open_milvus(libraries, uri, token="me:pw", db_name="d")
        assert options["uri"] == given
        assert options["grpc_options"]["grpc.enable_http_proxy"] == 0
        assert (options["token"], options["db_name"]) == ("me:pw", "d")
    assert resolver.asked == []


@pytest.mark.resolves_dns
def test_a_name_goes_to_milvus_beside_its_address(settings, resolver, libraries):  # noqa: F811
    settings(egress_policy="local-only")
    resolver.answers["vectors"] = ["fd00::5", "10.0.0.5", "8.8.8.8"]
    assert _open_milvus(libraries, "https://me:pw@vectors:7000/db1") == {
        "uri": "https://me:pw@10.0.0.5:7000/db1",
        "server_name": "vectors",
        # pymilvus shares a connection by address and token, also between two names.
        "dedicated": True,
        "grpc_options": {**_NO_PROXY, "grpc.default_authority": "vectors:7000"},
    }
    assert "server_name" not in _open_milvus(libraries, "https://10.0.0.5:7000")
    assert _open_milvus(libraries, "https://localhost:7000")["server_name"] == "localhost"


@pytest.mark.resolves_dns
def test_milvus_is_tried_at_each_address_of_its_name(settings, resolver, libraries):  # noqa: F811
    settings(egress_policy="local-only")
    resolver.answers["vectors"] = ["10.0.0.5", "10.0.0.6"]
    backend, config = MilvusBackend(), _MilvusConfig(uri="http://vectors:1")
    libraries.broken |= {"http://10.0.0.5:1", "http://10.0.0.6:1"}
    with pytest.raises(RuntimeError, match="no answer from http://10.0.0.5:1"):
        backend._client(config)
    libraries.broken.remove("http://10.0.0.6:1")
    resolver.answers["vectors"].append("10.0.0.7")
    client = backend._client(config)
    assert backend._client(config) is client
    assert [sent["uri"][-10:-2] for sent in libraries.opened] == ["10.0.0.5", "10.0.0.6"] * 2
    assert resolver.asked == ["vectors", "vectors"]


@pytest.mark.resolves_dns
def test_a_name_with_ipv6_addresses_only_is_looked_up_by_grpc(settings, resolver, libraries):  # noqa: F811
    """pymilvus loses the brackets of an IPv6 address, so it cannot be given one."""
    resolver.answers.update(six=["fd00::5"], mixed=["fd00::5", "2001:4860::1"])
    settings(egress_policy="local-only")
    assert _open_milvus(libraries, "http://six:1") == {
        "uri": "http://six:1",
        "grpc_options": _NO_PROXY,
    }
    with pytest.raises(BackendRefused, match="to http://mixed:1 .external host, "):
        _open_milvus(libraries, "http://mixed:1")


def test_an_ipv6_address_of_milvus_is_refused_outside_ask(settings, libraries):  # noqa: F811
    for level, uri in (("deny", "http://[::1]:1"), ("local-only", "http://[fd00::5]:1")):
        settings(egress_policy=level)
        with pytest.raises(BackendRefused, match="an IPv6 address") as raised:
            _open_milvus(libraries, uri)
        assert "IPv4" in raised.value.remedy
        settings(egress_policy="ask")
        assert _open_milvus(libraries, uri) == {"uri": uri, "grpc_options": _NO_PROXY}


def test_milvus_asks_a_global_cluster_for_other_hosts_only_in_ask(settings, libraries):  # noqa: F811
    uri = "https://203.0.113.9:1/Global-Cluster"
    for level in _STRICT:
        settings(egress_policy=level)
        for one in (uri, "http://127.0.0.1:1/global-cluster"):
            with pytest.raises(BackendRefused, match="global cluster"):
                _open_milvus(libraries, one)
    # Also inside the network: nobody knows where the servers are that it names.
    here = "https://10.0.0.5:1/global-cluster"
    for one, entry in ((uri, "203.0.113.9:1"), (here, "10.0.0.5:1")):
        settings(egress_policy="ask")
        with pytest.raises(BackendRefused, match="only the user can allow it") as raised:
            _open_milvus(libraries, one)
        assert f'"{entry}"' in raised.value.remedy
        settings(egress_policy="ask", egress_hosts=[entry])
        assert _open_milvus(libraries, one) == {"uri": one}


_NOT_USABLE = [
    # pymilvus takes them for a server, and what looks at the raw text does not.
    "ht\ttp://203.0.113.9:1",
    "htt\tps://203.0.113.9:1",
    "tc\np://203.0.113.9:1",
    "\x01http://203.0.113.9:1",
    "http://203.0.\r113.9:1",
    "ht\ttp://127.0.0.1:1",
    "http://127.0.0.1:1/a b",
    # It reads no host here, and connects to localhost.
    "http:203.0.113.9:1",
    "tcp:localhost:1",
    "http://",
    # gRPC decodes the host, after everyone has read it.
    "http://%31%30.9.0.9:1",
    "http://127.0.0.1:99999",
    # A file by its end, and a server or a socket by its start.
    "http://127.0.0.1:1/x.db",
    "HTTP://127.0.0.1:1/x.db",
    # It ends so only once it is put together from its parts.
    "http://127.0.0.1:1/x.db\n",
    "http://127.0.0.1:1/x.db#",
    "http://ⓗⓞⓢⓣ.ⓓⓑ",
    "ht\ttp://127.0.0.1:1/x.db",
    "unix:/run/x.db",
    # Nothing that pymilvus opens.
    "grpc://127.0.0.1:1",
    "postgresql://127.0.0.1:1",
    "UNIX:/run/milvus.sock",
    "unix-abstract:x",
    "folder/milvus",
    "/folder/milvus.DB",
]


@pytest.mark.parametrize("level", _LEVELS)
@pytest.mark.parametrize("uri", _NOT_USABLE)
def test_a_milvus_address_that_two_could_read_differently_opens_nothing(
    settings,  # noqa: F811
    libraries,
    monkeypatch,
    tmp_path,
    level,
    uri,
):
    """gRPC is native code, so nothing after this sees where it connects. The same refusal at
    each level: no setting allows it."""
    folder = tmp_path / "here"
    folder.mkdir()
    monkeypatch.chdir(folder)
    settings(egress_policy=level, egress_hosts=["203.0.113.9", "http://203.0.113.9"])
    with pytest.raises(
        BackendRefused, match=r"backend milvus, to .* \(not a usable address\)\.$"
    ) as raised:
        MilvusBackend()._client(_MilvusConfig(uri=uri, token="hunter2"))
    assert "tcp://" in raised.value.remedy and '".db"' in raised.value.remedy
    assert "folder" not in str(raised.value)
    assert libraries.opened == [] and list(folder.iterdir()) == []


@pytest.mark.parametrize(
    "uri", ["/a b/ta\tb/http:/x.db", "a%20b.db", "C:\\palace\\milvus.db", ".db"]
)
def test_a_path_that_ends_in_db_is_a_file_whatever_is_in_it(uri):
    assert _admitted(uri) == (None, [{"uri": uri, "grpc_options": _NO_PROXY}])
    assert not milvus_uri_is_server(uri)


@pytest.mark.resolves_dns
def test_milvus_gets_an_address_put_together_from_what_was_judged(settings, resolver, libraries):  # noqa: F811
    """Never the text of the setting: gRPC would look up a name as it is written there."""
    settings(egress_policy="ask", egress_hosts=["bücher.example", "http://[2001:4860::1]"])
    for uri, given in {
        "HTTPS://me:Pw@BÜCHER.example/Db1": "https://me:Pw@xn--bcher-kva.example/Db1",
        "https://bücher。example:7": "https://xn--bcher-kva.example:7",
    }.items():
        assert _open_milvus(libraries, uri) == {"uri": given}
    six = "http://[2001:4860::1]:7/d"
    assert _open_milvus(libraries, six) == {"uri": six, "grpc_options": _NO_PROXY}
    settings(egress_policy="deny")
    local = _open_milvus(libraries, "https://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ:7")
    assert (local["uri"], local["server_name"]) == ("https://127.0.0.1:7", "localhost")


def test_the_proxy_of_the_user_is_for_an_encrypted_external_milvus(settings, libraries):  # noqa: F811
    settings(egress_policy="ask", egress_hosts=["http://203.0.113.9"])
    assert _open_milvus(libraries, "https://203.0.113.9") == {"uri": "https://203.0.113.9"}
    for scheme in ("http", "tcp"):
        uri = f"{scheme}://203.0.113.9:1"
        assert _open_milvus(libraries, uri) == {"uri": uri, "grpc_options": _NO_PROXY}


# ── A command and a tool on such a palace ────────────────────────────────


@pytest.mark.parametrize("command", ["status", "search", "mine", "sync"])
def test_a_command_on_such_a_palace_stops(
    settings,  # noqa: F811
    libraries,
    monkeypatch,
    capsys,
    tmp_path,
    command,
):
    monkeypatch.setenv("MEMPALACE_QDRANT_URL", "http://10.0.0.5:6333")
    path = settings(egress_policy="deny", backend="qdrant")
    palace, project = tmp_path / "palace", tmp_path / "project"
    palace.mkdir()
    (palace / "qdrant_backend.json").write_text(json.dumps({"backend": "qdrant"}))
    project.mkdir()
    (project / "a.md").write_text("The team moved the release to Friday. " * 20)
    words = {
        "mine": [str(project), "--wing", "w"],
        "sync": [str(project)],
        "search": ["release"],
        "status": [],
    }[command]
    monkeypatch.setattr(sys, "argv", ["mempalace", "--palace", str(palace), command, *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capsys.readouterr()
    assert "Refused: the palace, backend qdrant, to http://10.0.0.5:6333 (" in said.err
    assert f"The level comes from {path}." in said.err


@pytest.mark.parametrize("mode", ["projects", "convos"])
def test_a_mine_whose_first_question_is_refused_says_why(
    settings,  # noqa: F811
    libraries,
    monkeypatch,
    capsys,
    tmp_path,
    mode,
):
    """pgvector connects when the miner asks what is filed already, and not when it is opened."""
    monkeypatch.setenv("MEMPALACE_BACKEND", "pgvector")
    monkeypatch.setenv("MEMPALACE_PGVECTOR_DSN", "postgresql://10.0.0.5/x")
    path = settings(egress_policy="deny")
    project = tmp_path / "project"
    project.mkdir()
    (project / "a.md").write_text("> When is the release?\n\nIt moved to Friday.\n\n" * 20)
    palace = ["--palace", str(tmp_path / "palace")]
    words = [*palace, "mine", str(project), "--wing", "w", "--mode", mode]
    monkeypatch.setattr(sys, "argv", ["mempalace", *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capsys.readouterr()
    assert "mempalace: Refused: the palace, backend pgvector, to postgresql://10.0.0.5:5432 (" in (
        said.err
    )
    assert f"The level comes from {path}." in said.err
    assert "could not read" not in said.out + said.err


def test_a_tool_answers_with_the_refusal(settings, libraries, monkeypatch, kg, tmp_path):  # noqa: F811
    from _mcp_server_helpers import _patch_mcp_server

    from mempalace.config import MempalaceConfig
    from mempalace.mcp_server import handle_request

    palace = tmp_path / "palace"
    palace.mkdir()
    (palace / "qdrant_backend.json").write_text(json.dumps({"backend": "qdrant"}))
    monkeypatch.setenv("MEMPALACE_QDRANT_URL", "http://10.0.0.5:6333")
    path = settings(egress_policy="deny", backend="qdrant", palace_path=str(palace))
    _patch_mcp_server(monkeypatch, MempalaceConfig(), kg)
    for name, arguments in (
        ("mempalace_search", {"query": "release"}),
        ("mempalace_list_wings", {}),
        ("mempalace_add_drawer", {"wing": "w", "room": "r", "content": "The compost bin."}),
        ("mempalace_diary_write", {"agent_name": "eve", "entry": "Watered the tomatoes."}),
    ):
        call = {"name": name, "arguments": arguments}
        answer = handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
        )["result"]
        said = answer["content"][0]["text"]
        assert "Refused: the palace, backend qdrant, to http://10.0.0.5:6333 (" in said, (
            name,
            said,
        )
        assert json.loads(said)["error"] == "Not allowed by the network settings", name
        assert str(path) not in said and "127.0.0.1" not in said, name
        assert answer.get("isError") is True, name


# ── Code of other packages ───────────────────────────────────────────────


class _Entry(SimpleNamespace):
    def load(self):
        self.loaded.append(self.name)
        if isinstance(self.cls, Exception):
            raise self.cls
        return self.cls


@pytest.fixture(params=["backend", "source"])
def add_ons(request, monkeypatch):
    """A registry that has discovered nothing yet, with add-ons of another package installed
    beside an entry point of this one. ``saying`` is what ``acme`` says about where it connects."""
    registry, base = {
        "backend": (backends, BaseBackend),
        "source": (sources, BaseSourceAdapter),
    }[request.param]
    made = SimpleNamespace(loaded=[], saying=[], asked=[])
    abstract = {name: lambda self, *a, **k: None for name in base.__abstractmethods__}

    def new(name, module, **more):
        return type(name, (base,), {**abstract, "__module__": module, "name": name, **more})

    made.silent = new("silent", "mempalace_acme.main")
    made.acme = new(
        "acme",
        "mempalace_acme.main",
        egress_targets=classmethod(lambda cls: made.asked.append(cls) or made.saying),
        detect=classmethod(lambda cls, path: (Path(path) / "acme.db").exists()),
    )
    entries = [
        _Entry(name=name, value=f"{module}:X", cls=cls, loaded=made.loaded)
        for name, module, cls in (
            ("silent", "mempalace_acme.main", made.silent),
            ("acme", "mempalace_acme.main", made.acme),
            ("acme", "another_acme", new("late", "another_acme")),
            ("broken", "mempalace_acme.main", ImportError("no such library")),
            ("odd", "mempalace_acme.main", SimpleNamespace),
            ("own", "mempalace.backends.own", new("own", "mempalace.backends.own")),
            # A name of this package is not for another one to take.
            ("chroma" if registry is backends else "media", "mempalace_acme.main", made.silent),
        )
    ]
    monkeypatch.setattr(registry, "_registry", dict(registry._registry))
    monkeypatch.setattr(registry, "_instances", {})
    monkeypatch.setattr(registry, "_discovered", False)
    monkeypatch.setattr(registry, "_declared", {})
    monkeypatch.setattr(
        registry.metadata, "entry_points", lambda: SimpleNamespace(select=lambda group: entries)
    )
    made.get = getattr(registry, "get_backend" if registry is backends else "get_adapter")
    made.get_class = getattr(registry, f"{made.get.__name__}_class")
    made.available = getattr(
        registry, f"available_{'backends' if registry is backends else 'adapters'}"
    )
    return made


@pytest.mark.parametrize("level", _LEVELS)
def test_only_the_add_on_that_is_selected_is_loaded(settings, add_ons, level):  # noqa: F811
    settings(egress_policy=level)
    assert {"acme", "silent", "broken", "own"} <= set(add_ons.available())
    assert add_ons.loaded == ["own"]
    for get in (add_ons.get, add_ons.get_class):
        get("own")
        get("chroma" if "chroma" in add_ons.available() else "media")
        with pytest.raises(KeyError):
            get("nobody")
    assert add_ons.loaded == ["own"]
    assert add_ons.get_class("acme") is add_ons.acme
    assert add_ons.get("acme") is add_ons.get("acme")
    add_ons.available()
    assert add_ons.loaded == ["own", "acme"]


@pytest.mark.parametrize("name", ["broken", "odd"])
def test_an_add_on_that_does_not_load_is_unknown(settings, add_ons, name):  # noqa: F811
    settings(egress_policy="ask")
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises(KeyError, match=f"unknown .*{name}") as raised:
            get(name)
        assert name not in str(raised.value).partition("available")[2]
    assert add_ons.loaded.count(name) == 1


@pytest.mark.parametrize("level", _STRICT)
def test_an_add_on_that_does_not_say_where_it_connects_is_refused(settings, add_ons, level):  # noqa: F811
    settings(egress_policy="ask", egress_hosts=["backend:silent", "source:silent"])
    assert isinstance(add_ons.get("silent"), add_ons.silent)
    settings(egress_policy=level)
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises(
            (BackendRefused, EgressRefused), match='"silent" of another package'
        ) as r:
            get("silent")
        assert "does not say where it connects" in r.value.remedy
        assert 'Only "ask" allows it.' in r.value.remedy


@pytest.mark.parametrize(
    "level, saying, refused",
    [
        ("deny", [], None),
        ("deny", ["http://127.0.0.1:1", "tcp://localhost:2"], None),
        ("deny", ["http://127.0.0.1:1", "http://10.0.0.5:2"], "http://10.0.0.5:2"),
        ("deny", ["redis://127.0.0.1:1"], "redis://127.0.0.1:1"),
        ("local-only", ("postgresql://10.0.0.5",), None),
        ("local-only", ["https://x.example.com/v1?key=hunter2"], "https://x.example.com"),
        ("local-only", None, '"acme" of another package'),
        ("ask", [], None),
        ("ask", ["http://10.0.0.5:2"], None),
        ("ask", ["https://x.example.com/v1?key=hunter2"], "https://x.example.com"),
        ("ask", None, '"acme" of another package'),
    ],
)
def test_an_add_on_is_judged_by_what_it_says(settings, add_ons, level, saying, refused):  # noqa: F811
    settings(egress_policy=level)
    add_ons.saying = saying
    for get in (add_ons.get, add_ons.get_class):
        if refused is None:
            assert get("acme")
            continue
        with pytest.raises((BackendRefused, EgressRefused)) as raised:
            get("acme")
        assert refused in str(raised.value) and "hunter2" not in str(raised.value)
    assert add_ons.loaded.count("acme") == 1
    assert add_ons.asked


@pytest.mark.resolves_dns
def test_an_add_on_looks_its_names_up_itself(settings, add_ons, resolver):  # noqa: F811
    """So each address of the name has to be inside, and the second net lets it ask."""
    settings(egress_policy="local-only")
    resolver.answers.update(box=["10.0.0.5"], mixed=["10.0.0.6", "8.8.8.8"])
    add_ons.saying = ["http://mixed:1"]
    with pytest.raises((BackendRefused, EgressRefused), match="http://mixed:1"):
        add_ons.get("acme")
    add_ons.saying = ["http://box:1"]
    add_ons.get("acme")
    egress._guard("socket.getaddrinfo", ("box", 1, 0, 0, 0))
    with pytest.raises(EgressRefused):
        egress._guard("socket.getaddrinfo", ("mixed", 1, 0, 0, 0))


def test_an_add_on_that_is_in_use_is_judged_at_each_call(settings, add_ons):  # noqa: F811
    settings(egress_policy="local-only")
    add_ons.saying = ["http://10.0.0.5:1"]
    add_ons.get("acme")
    settings(egress_policy="deny")
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises((BackendRefused, EgressRefused)):
            get("acme")
        get("own")


@pytest.mark.parametrize("add_ons", ["backend"], indirect=True)
def test_a_palace_that_an_add_on_may_have_made_does_not_get_a_second_backend(
    settings,  # noqa: F811
    add_ons,
    tmp_path,
):
    settings(egress_policy="deny")
    palace = tmp_path / "palace"
    resolve = backends.resolve_backend_for_palace
    assert resolve(palace_path=str(palace)) == "chroma"
    (palace / ".mempalace").mkdir(parents=True)
    assert resolve(palace_path=str(palace)) == "chroma"
    (palace / "acme.db").touch()
    with pytest.raises(BackendRefused) as raised:
        resolve(palace_path=str(palace))
    assert "acme" in raised.value.remedy and "acme" not in str(raised.value)
    assert backends.detect_backends_for_path(str(palace)) == []
    assert resolve(palace_path=str(palace), config_value="chroma") == "chroma"
    assert add_ons.loaded == ["own"]
    # Once it is named and loaded, it is recognised as any other.
    add_ons.get_class("acme")
    assert resolve(palace_path=str(palace)) == "acme"


@pytest.mark.parametrize("add_ons", ["backend"], indirect=True)
def test_in_ask_the_add_ons_are_asked_about_a_palace_that_nobody_knows(
    settings,  # noqa: F811
    add_ons,
    tmp_path,
):
    settings(egress_policy="ask")
    detect = backends.detect_backends_for_path
    (tmp_path / "empty").mkdir()
    (tmp_path / "chroma").mkdir()
    (tmp_path / "chroma" / "chroma.sqlite3").write_bytes(b"SQLite format 3\x00" + b"\0" * 100)
    assert detect(str(tmp_path / "none")) == detect(str(tmp_path / "empty")) == []
    assert detect(str(tmp_path / "chroma")) == ["chroma"]
    assert add_ons.loaded == ["own"]
    (tmp_path / "empty" / "acme.db").touch()
    assert detect(str(tmp_path / "empty")) == ["acme"]
    assert backends.resolve_backend_for_palace(palace_path=str(tmp_path / "empty")) == "acme"
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "x.db").touch()
    assert backends.resolve_backend_for_palace(palace_path=str(tmp_path / "other")) == "chroma"
    assert add_ons.loaded.count("acme") == 1


@pytest.mark.parametrize("add_ons", ["backend"], indirect=True)
def test_without_an_add_on_an_unknown_file_changes_nothing(settings, add_ons, tmp_path):  # noqa: F811
    (tmp_path / "x.db").touch()
    for level in _LEVELS:
        settings(egress_policy=level)
        backends._declared = {}
        backends._discovered = True
        assert backends.resolve_backend_for_palace(palace_path=str(tmp_path)) == "chroma"
