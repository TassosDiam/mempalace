"""Where libpq and gRPC really connect, with the real libraries and servers on loopback.

Both are native code: neither the network gate nor the audit hook sees what they open, and a
stand-in for them shows only what they were given. Needs the extras ``pgvector`` and ``milvus``.
Each address of ``127.0.0.0/8`` is another server here, so that a connection to the wrong one is
seen, and one that is meant to go out goes nowhere.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import socket
import struct
import subprocess
import sys
import textwrap
import threading
import time
from concurrent import futures
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_egress import resolver, settings  # noqa: F401

import mempalace
from mempalace import egress
from mempalace.backends import _libpq
from mempalace.backends.base import BackendError, BackendRefused
from mempalace.backends.milvus import MilvusBackend, _admitted, _MilvusConfig
from mempalace.backends.pgvector import _PgVectorClient, _PgVectorConfig

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="only Linux has all of 127.0.0.0/8"
)

_PASSWORD = "not-a-real-password"
_VARIABLES = ("http_proxy", "https_proxy", "grpc_proxy", "no_proxy", "no_grpc_proxy")


@pytest.fixture(autouse=True)
def _own_environment(monkeypatch, tmp_path):
    for name in list(os.environ):
        if name.startswith("PG") or name.lower() in _VARIABLES:
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))


# ── Postgres ─────────────────────────────────────────────────────────────


def _receive(conn, size):
    data = b""
    while len(data) < size:
        more = conn.recv(size - len(data))
        if not more:
            raise EOFError
        data += more
    return data


@pytest.fixture
def postgres():
    """Servers that have no TLS, ask for a password in the clear and then say no. ``reached()``
    has, for each connection, the address it came to and the password, if one was sent."""
    pytest.importorskip("psycopg")
    opened, reached, listeners = [], [], []

    def answer(conn, address):
        opened.append(address)
        password = None
        with contextlib.suppress(EOFError, OSError), conn:
            while True:
                size, _code = struct.unpack("!II", _receive(conn, 8))
                if size != 8:
                    break
                conn.sendall(b"N")  # to the question whether there is TLS
            _receive(conn, size - 8)
            conn.sendall(b"R" + struct.pack("!II", 8, 3))  # a password in clear text
            _receive(conn, 1)
            (size,) = struct.unpack("!I", _receive(conn, 4))
            password = _receive(conn, size - 4).rstrip(b"\0").decode()
            said = b"SFATAL\0C28P01\0Mno entry\0\0"
            conn.sendall(b"E" + struct.pack("!I", 4 + len(said)) + said)
        reached.append((address, password))

    def serve(listener, address):
        with contextlib.suppress(OSError):
            while True:
                answer(listener.accept()[0], address)

    port = 0
    for address in ("127.0.0.1", "127.0.0.2", "127.0.0.3"):
        listener = socket.create_server((address, port))
        port = listener.getsockname()[1]
        listeners.append(listener)
        threading.Thread(target=serve, args=(listener, address), daemon=True).start()

    def all_of_them():
        """Once the servers are done, which is a moment after the client is."""
        until = time.monotonic() + 10
        while len(reached) < len(opened) and time.monotonic() < until:
            time.sleep(0.01)
        return reached

    yield SimpleNamespace(port=port, reached=all_of_them)
    for listener in listeners:
        listener.close()


def _connect(dsn):
    client = _PgVectorClient(_PgVectorConfig(dsn=dsn))
    with pytest.raises(BackendError) as raised:
        client._connect()
    return raised.value


def test_postgres_goes_where_the_dsn_says_and_not_where_the_shell_does(
    settings,  # noqa: F811
    postgres,
    monkeypatch,
):
    """``PGHOSTADDR`` alone sends ``localhost`` elsewhere, and is not seen in the DSN."""
    settings(egress_policy="deny")
    dsn = f"postgresql://me:{_PASSWORD}@localhost:{postgres.port}/x"
    assert "no entry" in str(_connect(dsn))
    assert postgres.reached() == [("127.0.0.1", _PASSWORD)]
    monkeypatch.setenv("PGHOSTADDR", "127.0.0.3")
    _connect(dsn)
    assert [address for address, _ in postgres.reached()] == ["127.0.0.1", "127.0.0.3"]
    monkeypatch.setenv("PGHOSTADDR", "8.8.8.8")
    assert isinstance(_connect(dsn), BackendRefused)
    assert len(postgres.reached()) == 2


def test_what_is_written_out_wins_over_the_environment(settings, postgres, monkeypatch):  # noqa: F811
    """Also over what comes into the environment after the verdict, as from a ``.env`` file that
    another library loads."""
    import psycopg

    settings(egress_policy="deny")
    dsn = f"host=127.0.0.2 port={postgres.port} user=me password={_PASSWORD}"
    params = _libpq.target(psycopg.conninfo.conninfo_to_dict(dsn)).params
    for name, value in {
        "PGHOST": "127.0.0.3",
        "PGHOSTADDR": "127.0.0.3",
        "PGPORT": "1",
        "PGSERVICE": "svc",
    }.items():
        monkeypatch.setenv(name, value)
    (Path.home() / ".pg_service.conf").write_text("[svc]\nhostaddr=127.0.0.3\nport=1\n")
    with pytest.raises(psycopg.OperationalError, match="no entry"):
        psycopg.connect(**params)
    assert postgres.reached() == [("127.0.0.2", _PASSWORD)]


def test_a_postgres_socket_stays_a_socket(settings, postgres, monkeypatch, tmp_path):  # noqa: F811
    import psycopg

    settings(egress_policy="deny")
    folder = tmp_path / "pg"
    folder.mkdir()
    for dsn in (f"host={folder} port=6000", "dbname=x port=6000"):
        params = _libpq.target(psycopg.conninfo.conninfo_to_dict(dsn)).params
        # In the environment only after the verdict.
        monkeypatch.setenv("PGHOSTADDR", "127.0.0.3")
        monkeypatch.setenv("PGHOST", "127.0.0.3")
        with pytest.raises(psycopg.OperationalError, match=r"/\.s\.PGSQL\.6000"):
            psycopg.connect(**params)
        monkeypatch.delenv("PGHOSTADDR")
        monkeypatch.delenv("PGHOST")
    assert postgres.reached() == []


def test_postgres_is_tried_at_each_address_in_turn(settings, postgres):  # noqa: F811
    settings(egress_policy="deny")
    port = postgres.port
    _connect(f"host=127.0.0.9,127.0.0.3 port={port} user=me password={_PASSWORD}")
    assert [address for address, _ in postgres.reached()] == ["127.0.0.3"]
    _connect(f"host=a,b hostaddr=127.0.0.2,127.0.0.9 port={port} user=me password={_PASSWORD}")
    assert [address for address, _ in postgres.reached()] == ["127.0.0.3", "127.0.0.2"]


def _as_another_machine(monkeypatch):
    """127.0.0.2 counts as the private network: a second machine without one."""
    where = egress._where
    monkeypatch.setattr(
        egress,
        "_where",
        lambda address: egress.PRIVATE_NETWORK if address == "127.0.0.2" else where(address),
    )


@pytest.mark.parametrize("level", ["ask", "local-only"])
def test_a_password_goes_to_another_machine_only_with_tls(
    settings,  # noqa: F811
    postgres,
    monkeypatch,
    level,
):
    _as_another_machine(monkeypatch)
    dsn = f"postgresql://me:{_PASSWORD}@127.0.0.2:{postgres.port}/x"
    settings(egress_policy=level)
    assert "SSL" in str(_connect(dsn))
    assert postgres.reached() == [("127.0.0.2", None)]
    monkeypatch.setenv("PGSSLMODE", "disable")
    assert isinstance(_connect(dsn), BackendRefused)
    assert len(postgres.reached()) == 1


def test_the_shell_does_not_choose_who_gets_the_password_of_the_dsn(
    settings,  # noqa: F811
    postgres,
    monkeypatch,
):
    _as_another_machine(monkeypatch)
    settings()
    dsn = f"postgresql://me:{_PASSWORD}@localhost:{postgres.port}/x"
    monkeypatch.setenv("PGHOSTADDR", "127.0.0.2")
    assert "the password in the pgvector DSN" in str(_connect(dsn))
    assert postgres.reached() == []
    settings(egress_hosts=["127.0.0.2"])
    assert "SSL" in str(_connect(dsn))
    assert postgres.reached() == [("127.0.0.2", None)]


@pytest.mark.resolves_dns
def test_postgres_gets_the_address_of_a_name_and_looks_nothing_up(
    settings,  # noqa: F811
    postgres,
    resolver,  # noqa: F811
):
    settings(egress_policy="ask")
    resolver.answers["db"] = ["127.0.0.9", "127.0.0.3"]
    _connect(f"postgresql://me:{_PASSWORD}@db:{postgres.port}/x")
    assert [address for address, _ in postgres.reached()] == ["127.0.0.3"]
    assert resolver.asked == ["db"]


# ── Milvus ───────────────────────────────────────────────────────────────


def _milvus_server(address, credentials=None):
    """A gRPC server that answers no method; ``calls`` has the authority and the token of each."""
    import grpc

    calls = []

    class Handler(grpc.GenericRpcHandler):
        def service(self, details):
            sent = dict(details.invocation_metadata)
            calls.append((details.method.rpartition("/")[2], sent.get("authorization")))

    server = grpc.server(futures.ThreadPoolExecutor(2))
    server.add_generic_rpc_handlers((Handler(),))
    if credentials is None:
        port = server.add_insecure_port(address)
    else:
        port = server.add_secure_port(address, credentials)
    server.start()
    return SimpleNamespace(port=port, calls=calls, stop=lambda: server.stop(0))


@pytest.fixture
def milvus():
    pytest.importorskip("pymilvus")
    servers = []

    def start(address, credentials=None):
        servers.append(_milvus_server(address, credentials))
        return servers[-1]

    yield start
    for server in servers:
        server.stop()


@pytest.fixture
def proxy(monkeypatch):
    """A proxy that every variable names; gives the first line of each request to it."""
    asked = []
    listener = socket.create_server(("127.0.0.4", 0))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = listener.accept()
                with conn:
                    asked.append(conn.recv(4096).partition(b"\r\n")[0].decode())
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

    threading.Thread(target=serve, daemon=True).start()
    for name in ("http_proxy", "https_proxy", "grpc_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.4:%d" % listener.getsockname()[1])
    yield asked
    listener.close()


def _open(uri, token=None):
    backend = MilvusBackend()
    try:
        backend._client(_MilvusConfig(uri=uri, token=token))
    finally:
        backend.close()


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_milvus_on_this_machine_is_not_reached_through_a_proxy(settings, milvus, proxy, host):  # noqa: F811
    settings(egress_policy="deny")
    server = milvus("127.0.0.1:0")
    with pytest.raises(Exception, match="(?i)not found|unimplemented"):
        _open(f"http://{host}:{server.port}", token=f"me:{_PASSWORD}")
    sent = base64.b64encode(f"me:{_PASSWORD}".encode()).decode()
    assert ("Connect", sent) in server.calls
    assert proxy == []


def test_the_token_of_milvus_goes_to_another_machine_only_with_tls(settings, milvus, monkeypatch):  # noqa: F811
    _as_another_machine(monkeypatch)
    server = milvus("127.0.0.2:0")
    token = f"me:{_PASSWORD}"
    uris = [f"{scheme}://127.0.0.2:{server.port}" for scheme in ("http", "tcp")]
    settings()
    for uri, key in (*((uri, token) for uri in uris), (uris[0].replace("//", f"//{token}@"), None)):
        with pytest.raises(BackendRefused, match="the key of backend milvus"):
            _open(uri, token=key)
    assert server.calls == []
    settings(egress_hosts=["http://127.0.0.2"])
    with pytest.raises(Exception, match="(?i)not found|unimplemented"):
        _open(uris[0], token=token)
    assert ("Connect", base64.b64encode(token.encode()).decode()) in server.calls


def test_what_the_gate_cannot_read_in_a_milvus_address_reaches_no_server(
    settings,  # noqa: F811
    milvus,
):
    """pymilvus alone connects for each of these, as the last call shows."""
    from pymilvus import MilvusClient

    settings(egress_policy="deny")
    server = milvus("127.0.0.1:0")
    here = f"127.0.0.1:{server.port}"
    uris = [f"ht\ttp://{here}", f"tc\np://{here}", f"\x01http://{here}", f"tcp:{here}"]
    uris += [f"http://%31%32%37.0.0.1:{server.port}"]
    for uri in uris:
        with pytest.raises(BackendRefused, match="not a usable address"):
            _open(uri)
    assert server.calls == []
    for uri in uris[:3] + uris[4:]:
        del server.calls[:]
        with pytest.raises(Exception, match="(?i)not found|unimplemented"):
            MilvusClient(uri=uri, grpc_options={"grpc.enable_http_proxy": 0}, dedicated=True)
        assert server.calls, repr(uri)


@pytest.mark.resolves_dns
@pytest.mark.parametrize(
    "uri, address",
    [
        ("http://127.1", "127.0.0.1:19530"),
        ("https://localhost", "127.0.0.1:443"),
        ("TCP://me:pw@127.0.0.1:7/Db", "127.0.0.1:7"),
        ("http://127.0.0.1:0", "127.0.0.1:19530"),
        ("https://m.example.com", "m.example.com:443"),
        ("http://m.example.com:7/a;b?c#d", "m.example.com:7"),
        ("https://BÜCHER.example", "xn--bcher-kva.example:443"),
        ("unix:/run/milvus.sock", "unix:/run/milvus.sock"),
    ],
)
def test_pymilvus_reads_the_address_that_was_judged(settings, resolver, uri, address):  # noqa: F811
    manager = pytest.importorskip("pymilvus.client.connection_manager")
    settings(egress_hosts=["http://m.example.com", "bücher.example"])
    _to, given = _admitted(uri)
    assert [manager.ConnectionConfig.from_uri(one["uri"]).address for one in given] == [address]


@pytest.mark.resolves_dns
def test_milvus_gets_the_address_that_was_judged(settings, milvus, resolver, tmp_path):  # noqa: F811
    """With the name for TLS: the certificate has it, and gRPC could not look it up."""
    import grpc

    settings(egress_policy="local-only")
    resolver.answers.update(vectors=["127.0.0.2"], other=["127.0.0.2"])
    pem, key = tmp_path / "srv.pem", tmp_path / "srv.key"
    made = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
        + ["-subj", "/CN=vectors", "-addext", "subjectAltName=DNS:vectors"]
        + ["-keyout", str(key), "-out", str(pem)],
        capture_output=True,
    )
    if made.returncode:
        pytest.skip("openssl made no certificate")
    credentials = grpc.ssl_server_credentials([(key.read_bytes(), pem.read_bytes())])
    server = milvus("127.0.0.2:0", credentials)
    code = f"""
        from mempalace import egress
        from mempalace.backends.milvus import MilvusBackend, _MilvusConfig

        egress._look_up = lambda host: ["127.0.0.2"]
        said = {{}}
        for name in ("vectors", "other"):
            try:
                MilvusBackend()._client(_MilvusConfig(uri=f"https://{{name}}:{server.port}"))
            except Exception as exc:
                said[name] = str(exc).lower()
        answer(said)
    """
    said = _child(code, tmp_path, GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=str(pem))
    # A server that answers no method is reached by the one name and not by the other.
    assert "not found" in said["vectors"] or "unimplemented" in said["vectors"]
    assert "not found" not in said["other"] and "unimplemented" not in said["other"]
    assert server.calls


def _child(code, folder, **variables):
    """What ``code`` gives to ``answer``, in a process of its own: gRPC reads some variables once,
    and the guard cannot be taken out of a process."""
    code = "import json\n\ndef answer(value):\n    print(json.dumps(value))\n" + textwrap.dedent(
        code
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        cwd=folder,
        env={
            **os.environ,
            "PYTHONPATH": str(Path(mempalace.__file__).resolve().parents[1]),
            **variables,
        },
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.splitlines()[-1])


def test_a_palace_in_a_milvus_file_works_in_deny_behind_a_proxy(settings, proxy, tmp_path):  # noqa: F811
    """With the second net in place, as in a process of MemPalace."""
    pytest.importorskip("milvus_lite")
    settings(egress_policy="deny")
    code = f"""
        from mempalace import egress
        egress.install_guard()
        from mempalace.backends import PalaceRef, get_backend
        path = {str(tmp_path / "palace")!r}
        backend = get_backend("milvus")
        drawers = backend.get_collection(
            palace=PalaceRef(id=path, local_path=path), collection_name="d", create=True
        )
        drawers.add(ids=["a"], documents=["The compost bin."], metadatas=[{{"wing": "w"}}],
                    embeddings=[[1.0, 0.0]])
        answer(drawers.get(ids=["a"]).documents)
        backend.close()
    """
    assert _child(code, tmp_path) == ["The compost bin."]
    assert proxy == []
