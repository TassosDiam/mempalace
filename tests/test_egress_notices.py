"""What MemPalace says about the machines it connects to, before it does.

``mempalace status``, the header of a mine, the log of a server and the MCP status tool get it from
one place, which asks the gate itself and never the resolver. So what they say is what the gate
does, and a name costs no request to the network only to be shown.
"""

from __future__ import annotations

import argparse
import json
import logging
import socket
import sys

import pytest
from _mcp_server_helpers import _patch_mcp_server
from test_egress import resolver, settings  # noqa: F401
from test_egress_backends import _no_postgres_variables, add_ons, libraries  # noqa: F401
from test_egress_forwarding import hub, running  # noqa: F401
from test_redact_off_notice import _mine, adapter, source  # noqa: F401

from mempalace import cli, egress, egress_notices, update_awareness
from mempalace.backends import _libpq
from mempalace.backends.milvus import _admitted
from mempalace.backends.qdrant import _admit, _QdrantConfig
from mempalace.egress import EXTERNAL, PRIVATE_NETWORK, THIS_MACHINE

pytestmark = pytest.mark.resolves_dns

_NAME = "a name, judged when it is used"
_LAN = "192.168.1.20"
_OUT = "https://qdrant.example.com:6333"


@pytest.fixture(autouse=True)
def _nobody_is_asked(resolver, monkeypatch, tmp_path):  # noqa: F811
    """No test here may ask for a name or open a connection, whatever it is about."""
    for name in ("MEMPALACE_BACKEND", "MEMPALACE_BACKEND_EXPLICIT", "MEMPALACE_LLM_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    yield
    assert resolver.asked == []


@pytest.fixture
def palace(tmp_path):
    folder = tmp_path / "palace"
    folder.mkdir()
    return folder


@pytest.fixture
def conf(settings, palace):  # noqa: F811
    """``config.json`` for the palace of the test, with a model that nothing has to download."""

    def write(**values):
        return settings(palace_path=str(palace), **{"embedding_model": "openai-compat", **values})

    write()
    return write


def _found(palace, kinds=egress_notices.ALL):
    return egress_notices.connections(str(palace), kinds)


# ── The gate with the resolver left out ──────────────────────────────────


@pytest.mark.parametrize("level", ["ask", "local-only"])
@pytest.mark.parametrize("url", ["http://gpu-box:8000", "http://nas.local", "https://listed.test"])
def test_what_only_the_resolver_can_tell_is_left_open(settings, level, url):  # noqa: F811
    settings(egress_policy=level, egress_hosts=["listed.test"])
    with egress.without_lookups():
        for use in (egress.judge, lambda url: egress.admit(url, "x")):
            with pytest.raises(egress.NotLookedUp):
                use(url)


@pytest.mark.parametrize(
    "url, where",
    [
        ("http://localhost:1", THIS_MACHINE),
        ("http://127.1", THIS_MACHINE),
        (f"http://{_LAN}", PRIVATE_NETWORK),
        ("https://8.8.8.8", EXTERNAL),
        ("https://api.example.com", EXTERNAL),
    ],
)
def test_the_rest_is_judged_as_always(settings, url, where):  # noqa: F811
    settings(egress_policy="ask")
    with egress.without_lookups():
        assert egress.judge(url).where == where


def test_a_name_that_was_judged_already_is_known(settings, monkeypatch, resolver):  # noqa: F811
    settings(egress_policy="ask")
    resolver.answers["gpu-box"] = [_LAN]
    assert egress.judge("http://gpu-box").where == PRIVATE_NETWORK
    resolver.asked.clear()
    with egress.without_lookups():
        assert egress.judge("http://gpu-box").where == PRIVATE_NETWORK


def test_the_resolver_is_asked_again_afterwards(settings, resolver):  # noqa: F811
    settings(egress_policy="ask")
    resolver.answers["gpu-box"] = [_LAN]
    with pytest.raises(egress.NotLookedUp), egress.without_lookups():
        egress.judge("http://gpu-box")
    assert egress.judge("http://gpu-box").where == PRIVATE_NETWORK
    assert resolver.asked == ["gpu-box"]
    resolver.asked.clear()


# ── The palace ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("backend", ["chroma", "sqlite_exact"])
def test_a_palace_in_files_needs_no_connection(conf, palace, backend):
    conf(backend=backend, qdrant_url=_OUT, milvus_uri="https://m.example.com")
    assert _found(palace) == []


@pytest.mark.parametrize("url", ["http://127.0.0.1:6333", "http://localhost:6333", None])
def test_a_server_on_this_machine_is_not_mentioned(conf, palace, url):
    conf(backend="qdrant", **({"qdrant_url": url} if url else {}))
    assert _found(palace) == []


@pytest.mark.parametrize(
    "url, hosts, where, refused",
    [
        (f"http://{_LAN}:6333", [], "private network", False),
        (_OUT, ["qdrant.example.com"], _NAME, False),
        ("https://203.0.113.9", ["203.0.113.9"], "external host", False),
        (_OUT, [], "external host", True),
        ("http://203.0.113.9:6333", ["203.0.113.9"], "external host", True),
        ("http://gpu-box:6333", [], _NAME, False),
        ("ftp://gpu-box", [], "not a usable address", True),
    ],
)
def test_a_qdrant_server_is_named_with_what_the_gate_says(conf, palace, url, hosts, where, refused):
    conf(backend="qdrant", qdrant_url=url, egress_hosts=hosts)
    (found,) = _found(palace)
    assert found == ("the palace (backend qdrant)", found.server, where, found.setting, refused)
    assert found.setting == "qdrant_url in config.json"


def test_only_scheme_host_and_port_are_shown(conf, palace, monkeypatch):
    conf(backend="qdrant")
    monkeypatch.setenv("MEMPALACE_QDRANT_URL", "https://me:hunter2@qdrant.example.com:6333/a?key=x")
    (found,) = _found(palace)
    assert (found.server, found.setting) == (_OUT, "MEMPALACE_QDRANT_URL")
    assert "hunter2" not in repr(found) and "key" not in repr(found)


@pytest.mark.parametrize("level", ["local-only", "deny"])
@pytest.mark.parametrize("url", [f"http://{_LAN}:6333", "http://gpu-box:6333", _OUT])
def test_the_level_decides_what_is_refused(conf, palace, level, url):
    conf(backend="qdrant", qdrant_url=url, egress_policy=level)
    (found,) = _found(palace)
    assert found.refused is (level == "deny" or url == _OUT)
    if "gpu-box" in url:
        assert found.where == ("a name" if level == "deny" else _NAME)


def test_a_milvus_server_is_named_and_a_file_is_not(conf, palace):
    conf(backend="milvus", milvus_uri=f"http://{_LAN}:19530")
    (found,) = _found(palace)
    assert found[:3] == ("the palace (backend milvus)", f"http://{_LAN}:19530", "private network")
    for uri in (str(palace / "x.db"), "unix:/run/milvus.sock", None):
        conf(backend="milvus", **({"milvus_uri": uri} if uri else {}))
        assert _found(palace) == []


def test_a_milvus_server_is_named_with_the_port_that_pymilvus_uses(conf, palace):
    for scheme, port in (("http", 19530), ("tcp", 19530), ("https", 443)):
        conf(backend="milvus", milvus_uri=f"{scheme}://{_LAN}/db")
        assert _found(palace)[0].server == f"{scheme}://{_LAN}:{port}"


@pytest.mark.parametrize("level", egress.LEVELS)
@pytest.mark.parametrize("uri", ["ht\ttp://203.0.113.9:1", "grpc://127.0.0.1:1"])
def test_a_milvus_address_that_cannot_be_used_is_named_with_its_setting(
    conf, palace, status, level, uri
):
    conf(backend="milvus", milvus_uri=uri, egress_policy=level)
    (found,) = _found(palace)
    assert (found.where, found.refused) == ("not a usable address", True)
    assert "milvus_uri" in found.setting
    out = status()
    assert "opens no connection" not in out and "Milvus Lite" not in out


# ── pgvector, which libpq can send elsewhere than its DSN says ───────────


def _pgvector(conf, dsn="postgresql://localhost:5432/x"):
    conf(backend="pgvector", pgvector_dsn=dsn)


def test_a_postgres_server_is_named(conf, palace, libraries):  # noqa: F811
    _pgvector(conf, f"postgresql://{_LAN}:5433/x")
    (found,) = _found(palace)
    assert found == (
        "the palace (backend pgvector)",
        f"postgresql://{_LAN}:5433",
        "private network",
        "pgvector_dsn in config.json",
        False,
    )
    _pgvector(conf)
    assert _found(palace) == []


def test_the_address_that_a_variable_puts_in_place_of_the_host_is_named(
    conf,
    palace,
    libraries,  # noqa: F811
    monkeypatch,
):
    _pgvector(conf)
    monkeypatch.setenv("PGHOSTADDR", _LAN)
    (found,) = _found(palace)
    assert (found.server, found.setting) == (f"postgresql://{_LAN}:5432", "PGHOSTADDR")


def test_the_host_of_a_variable_is_named(conf, palace, libraries, monkeypatch):  # noqa: F811
    _pgvector(conf, "postgresql:///x")
    monkeypatch.setenv("PGHOST", f"{_LAN},db.example.com")
    found = _found(palace)
    assert [(one.server, one.setting) for one in found] == [
        (f"postgresql://{_LAN}:5432", "PGHOST"),
        ("postgresql://db.example.com:5432", "PGHOST"),
    ]
    # One that is refused stops the connection to the other as well.
    assert all(one.refused for one in found)


@pytest.mark.parametrize(
    "hosts, where, refused",
    [
        ("a-box,db.example.com", ["a name, judged when it is used", "external host"], True),
        ("db.example.com,a-box", ["external host", "a name, judged when it is used"], True),
        (f"a-box,{_LAN}", ["a name, judged when it is used", "private network"], False),
    ],
)
def test_a_name_hides_no_refusal_of_the_server_after_it(
    conf,
    palace,
    libraries,  # noqa: F811
    monkeypatch,
    hosts,
    where,
    refused,
):
    _pgvector(conf, "postgresql:///x")
    monkeypatch.setenv("PGHOST", hosts)
    assert [(one.where, one.refused) for one in _found(palace)] == [(w, refused) for w in where]


def test_a_postgres_service_is_said_to_be_refused(conf, palace, libraries, monkeypatch):  # noqa: F811
    _pgvector(conf)
    monkeypatch.setenv("PGSERVICE", "elsewhere")
    (found,) = _found(palace)
    assert found.refused and not found.server and "PGSERVICE" in found.where


def test_a_dsn_that_cannot_be_read_is_not_repeated(conf, palace, monkeypatch):
    from types import SimpleNamespace

    def unreadable(dsn):
        raise ValueError(f'missing "=" after "{dsn}"')

    monkeypatch.setitem(
        sys.modules,
        "psycopg",
        SimpleNamespace(conninfo=SimpleNamespace(conninfo_to_dict=unreadable)),
    )
    _pgvector(conf, "me:hunter2@db.example.com")
    (found,) = _found(palace)
    assert found.where == "its settings cannot be read" and "hunter2" not in repr(found)


def test_without_the_library_there_is_no_connection_to_tell_of(conf, palace, monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)
    _pgvector(conf, f"postgresql://{_LAN}/x")
    assert _found(palace) == []


# ── A backend of another package ─────────────────────────────────────────


@pytest.fixture
def other():
    """Registers a backend ``other`` of another package, with what its ``egress_targets`` says."""
    from mempalace.backends import registry
    from mempalace.backends.sqlite_exact import SQLiteExactBackend

    def register(targets):
        said = {"egress_targets": classmethod(lambda cls: targets)}
        made = type("Other", (SQLiteExactBackend,), said)
        made.__module__ = "other_package"
        registry.register("other", made)

    yield register
    registry.unregister("other")


def test_a_name_hides_no_refusal_of_another_server_of_a_package(conf, palace, other):
    other(["https://a-box", "https://x.example.com"])
    conf(backend="other")
    assert [one.refused for one in _found(palace)] == [True, True]
    other(["https://a-box", f"http://{_LAN}"])
    assert [one.refused for one in _found(palace)] == [False, False]


@pytest.mark.parametrize(
    "targets, hosts, server, where, refused",
    [
        (None, [], "", "the package does not say where it connects", True),
        (None, ["backend:other"], "", "the package does not say where it connects", False),
        ([f"http://{_LAN}:9"], [], f"http://{_LAN}:9", "private network", False),
        (["https://x.example.com"], [], "https://x.example.com", "external host", True),
        (["https://x.example.com"], ["backend:other"], "https://x.example.com", EXTERNAL, False),
    ],
)
def test_a_backend_of_another_package_is_named_with_what_it_says(
    conf, palace, other, targets, hosts, server, where, refused
):
    other(targets)
    conf(backend="other", egress_hosts=hosts)
    (found,) = _found(palace)
    assert found[0] == "the palace (backend other)" and found.server == server
    assert found.where.startswith(where) and found.refused is refused


def test_a_backend_that_opens_nothing_or_is_not_there_is_not_mentioned(conf, palace):
    conf(backend="no-such-backend")
    assert _found(palace) == []


# ── Text to embed ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url, hosts, where, refused",
    [
        ("http://127.0.0.1:1234/v1", [], None, None),
        (f"http://{_LAN}:11434/v1", [], "private network", False),
        ("https://api.example.com/v1?key=x", [], "external host", True),
        ("https://203.0.113.9/v1", ["203.0.113.9"], "external host", False),
    ],
)
def test_where_text_to_embed_goes(conf, palace, url, hosts, where, refused):
    conf(embedding_api_url=url, embedding_api_model="m", egress_hosts=hosts)
    found = _found(palace)
    if where is None:
        assert found == []
        return
    ((what, server, said, setting, is_refused),) = found
    assert (what, said, is_refused) == ("text to embed", where, refused)
    assert "key" not in server and setting == "embedding_api_url in config.json"


def test_an_endpoint_that_no_model_uses_is_not_mentioned(conf, palace, monkeypatch):
    conf(
        embedding_model="minilm", embedding_api_url="https://api.example.com", egress_policy="deny"
    )
    assert _found(palace) == []


# ── The rest ─────────────────────────────────────────────────────────────


def test_the_peers_of_a_palace_are_named(conf, palace):
    peers = [{"name": "a", "url": f"https://{_LAN}:8765", "token": "hunter2"}]
    peers.append({"name": "b", "url": "http://b.example.com", "token": "hunter2"})
    (palace / "peers.json").write_text(json.dumps({"peers": peers}))
    first, second = _found(palace)
    assert first == (
        "sync with a peer",
        f"https://{_LAN}:8765",
        "private network",
        "peers.json",
        False,
    )
    # Its token would travel unencrypted.
    assert second.refused and "hunter2" not in repr((first, second))


def test_peers_that_cannot_be_read_are_said_so(conf, palace):
    (palace / "peers.json").write_text('{"peers": [{"token": "hunter2"}]}')
    (found,) = _found(palace)
    assert found[:3] == ("sync with a peer", "", "its settings cannot be read")


@pytest.mark.parametrize("level, refused", [("ask", False), ("local-only", True)])
def test_the_check_for_a_new_version_is_named_when_the_user_turned_it_on(
    conf, palace, level, refused
):
    conf(egress_policy=level)
    assert _found(palace) == []
    update_awareness.configure_updates(enabled=True, installer="pipx")
    (found,) = _found(palace)
    assert found.server == "https://pypi.org" and found.where == "external host"
    assert "no text" in found.what and found.refused is refused


@pytest.fixture
def no_models(monkeypatch, tmp_path):
    """An empty home folder and an empty cache of ``huggingface_hub``; gives the latter."""
    from huggingface_hub import constants

    monkeypatch.setattr(constants, "HF_HUB_CACHE", str(tmp_path / "hub"))
    return tmp_path / "hub"


@pytest.mark.parametrize(
    "model, host",
    [
        ("minilm", "https://chroma-onnx-models.s3.amazonaws.com"),
        ("embeddinggemma", "https://huggingface.co"),
        ("embeddinggemma2", "https://huggingface.co"),
    ],
)
def test_a_model_that_has_to_be_downloaded_is_named(conf, palace, no_models, model, host):
    conf(embedding_model=model)
    (found,) = _found(palace)
    assert found[1:] == (host, "external host", "embedding_model in config.json", False)
    assert found.what == f"download of the model {model}, no text"
    # A mine and a server say so right before it, not when they start.
    assert _found(palace, egress_notices.SERVER) == []
    # Outside "ask" it is not downloaded.
    conf(embedding_model=model, egress_policy="local-only")
    assert _found(palace) == []


def test_a_model_on_the_disk_has_no_row(conf, palace, no_models):
    from mempalace.embeddinggemma2 import _SHA256, DEFAULT_REVISION, MODEL_ID

    folder = no_models / ("models--" + MODEL_ID.replace("/", "--")) / "snapshots" / DEFAULT_REVISION
    conf(embedding_model="embeddinggemma2")
    for name in _SHA256:
        assert len(_found(palace)) == 1
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).touch()
    assert _found(palace) == []


def test_the_llm_of_closet_llm_is_named(conf, palace, monkeypatch):
    monkeypatch.setenv("MEMPALACE_LLM_ENDPOINT", "https://llm.example.com/v1")
    monkeypatch.setenv("MEMPALACE_LLM_MODEL", "m")
    (found,) = _found(palace)
    assert found.setting == "MEMPALACE_LLM_ENDPOINT" and not found.refused
    # Neither a mine nor a server uses it.
    assert _found(palace, egress_notices.MINE) == _found(palace, egress_notices.SERVER) == []


def test_a_key_that_the_gate_holds_back_is_refused_in_the_notice(conf, palace, monkeypatch):
    """The server itself is allowed, without a key."""
    conf(embedding_api_url=f"http://{_LAN}/v1", embedding_api_model="m")
    monkeypatch.setenv("MEMPALACE_LLM_ENDPOINT", f"http://{_LAN}:8000/v1")
    monkeypatch.setenv("MEMPALACE_LLM_MODEL", "m")
    assert [found.refused for found in _found(palace)] == [False, False]
    monkeypatch.setenv("MEMPALACE_LLM_KEY", "not-real")
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_KEY", "not-real")
    assert [found.refused for found in _found(palace)] == [True, True]


def test_a_file_that_a_variable_names_is_the_setting(
    conf,
    palace,
    libraries,  # noqa: F811
    monkeypatch,
    tmp_path,
):
    conf(backend="pgvector")
    (tmp_path / "dsn").write_text(f"postgresql://{_LAN}/x")
    (tmp_path / "dsn").chmod(0o600)
    monkeypatch.setenv("MEMPALACE_PGVECTOR_DSN_FILE", str(tmp_path / "dsn"))
    (found,) = _found(palace)
    assert found.setting == "MEMPALACE_PGVECTOR_DSN_FILE"


def test_a_mine_is_not_told_of_what_only_a_server_does(conf, palace):
    (palace / "peers.json").write_text(json.dumps({"peers": [{"url": f"https://{_LAN}"}]}))
    assert _found(palace, egress_notices.MINE) == []
    assert len(_found(palace, egress_notices.SERVER)) == 1


def test_a_fault_in_one_does_not_hide_the_others(conf, palace, monkeypatch, caplog):
    def broken(_palace):
        raise RuntimeError("hunter2")

    caplog.set_level(logging.DEBUG)
    conf(embedding_api_url=f"http://{_LAN}/v1", embedding_api_model="m")
    kinds = (("the palace", broken), *egress_notices.ALL)
    first, second = _found(palace, kinds)
    assert first == ("the palace", "", "its settings cannot be read", "", False)
    assert second.what == "text to embed" and "hunter2" not in repr(first) + caplog.text


# ── The same as the gate says ────────────────────────────────────────────

_GATES = {
    "qdrant": lambda url: _admit(_QdrantConfig(url=url)),
    "milvus": lambda url: _admitted(url),
    "pgvector": lambda url: _libpq.target(
        dict(zip(("host", "port"), url.partition("//")[2].rsplit(":", 1)))
    ),
}


@pytest.mark.parametrize("level", egress.LEVELS)
@pytest.mark.parametrize("backend", _GATES)
@pytest.mark.parametrize("host", [_LAN, "8.8.8.8", "203.0.113.9", "db.example.com", "169.254.1.1"])
def test_a_notice_and_the_gate_never_disagree(
    conf,
    palace,
    libraries,  # noqa: F811
    level,
    backend,
    host,
):
    conf(
        backend=backend,
        egress_policy=level,
        egress_hosts=["203.0.113.9"],
        qdrant_url=f"https://{host}:7000",
        milvus_uri=f"https://{host}:7000",
        pgvector_dsn=f"postgresql://{host}:7000/x",
    )
    (found,) = _found(palace)
    try:
        _GATES[backend](f"https://{host}:7000")
        refused = False
    except egress.Refused:
        refused = True
    assert found.refused is refused


# ── How it is said ───────────────────────────────────────────────────────


@pytest.fixture
def two(conf):
    """A palace and an embedding endpoint on other machines, the second refused."""
    conf(
        backend="qdrant",
        qdrant_url=f"http://{_LAN}:6333",
        embedding_api_url="https://api.example.com/v1",
        embedding_api_model="m",
    )


_LINE = (
    f"Network: the palace (backend qdrant): http://{_LAN}:6333 (private network);"
    " text to embed: https://api.example.com (external host, refused)"
)


def test_the_line_of_a_start_names_each(two, palace):
    assert egress_notices.line(str(palace), egress_notices.MINE) == _LINE


def test_a_peer_is_in_the_line_of_a_server_only(two, palace, capsys, caplog):
    (palace / "peers.json").write_text(json.dumps({"peers": [{"url": f"https://{_LAN}"}]}))
    egress_notices.print_line(str(palace))
    assert capsys.readouterr().out == f"  {_LINE}\n"
    with caplog.at_level(logging.INFO):
        egress_notices.log_line(str(palace))
    peer = f"sync with a peer: https://{_LAN} (private network)"
    assert _logged(caplog) == [f"{_LINE}; {peer}"]


def test_there_is_no_line_when_there_is_no_connection(conf, palace):
    assert egress_notices.line(str(palace), egress_notices.SERVER) is None


@pytest.mark.parametrize("mode", ["projects", "convos", "extract"])
def test_a_mine_says_it_in_its_header(two, palace, source, capsys, mode):  # noqa: F811
    _mine(mode, source, palace, dry_run=True)
    out = capsys.readouterr().out
    assert out.count(_LINE) == 1
    assert out.index("  Palace:") < out.index(f"  {_LINE}\n") < out.index("-" * 55)


@pytest.mark.parametrize("mode", ["projects", "convos", "extract"])
def test_a_mine_with_no_connection_says_nothing_about_them(
    conf,
    palace,
    source,  # noqa: F811
    capsys,
    mode,
):
    _mine(mode, source, palace, dry_run=True)
    assert "Network" not in capsys.readouterr().out


def test_a_mine_with_a_source_adapter_says_it_first(two, palace, adapter, capsys):  # noqa: F811
    cli.mine_source_adapter(
        source_name=adapter, source_path=str(palace), palace_path=str(palace), dry_run=True
    )
    out = capsys.readouterr().out
    assert out.count(_LINE) == 1 and out.index(_LINE) < out.index("ingest begins")


@pytest.fixture
def server(monkeypatch, conf, kg):
    from mempalace import mcp_server
    from mempalace.config import MempalaceConfig

    _patch_mcp_server(monkeypatch, MempalaceConfig(), kg)
    return mcp_server


def test_the_mcp_mine_keeps_the_line_when_the_header_is_cut_away(
    two,
    server,
    source,  # noqa: F811
    monkeypatch,
):
    monkeypatch.setattr("mempalace.miner.mine", lambda *a, **k: print("  + filed\n" * 1000))
    result = server.tool_mine(source=str(source))
    assert result["output_truncated"] is True
    assert result["output"].count(_LINE) == 1 and result["output"].startswith(f"  {_LINE}\n")


# ── The MCP status tool ──────────────────────────────────────────────────


def _status(server):
    call = {"name": "mempalace_status", "arguments": {}}
    response = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
    )
    return json.loads(response["result"]["content"][0]["text"])["network"]


def test_an_agent_gets_the_level_and_the_connections(two, server, palace):
    said = _status(server)
    assert (said["egress_policy"], said["set_by"]) == ("ask", "default")
    assert said["connections"] == [
        {
            "what": "the palace (backend qdrant)",
            "to": f"http://{_LAN}:6333",
            "where": "private network",
        },
        {
            "what": "text to embed",
            "to": "https://api.example.com",
            "where": "external host",
            "refused": True,
        },
    ]


def test_an_agent_is_not_told_how_to_change_it(two, server, conf, monkeypatch):
    """A file, a key and a value together are an instruction."""
    conf(egress_policy="local-only", backend="qdrant", qdrant_url=_OUT)
    said = json.dumps(_status(server))
    assert '"set_by": "config.json"' in said
    for word in ("qdrant_url", "egress_hosts", "settings", str(egress.config_signature()[0])):
        assert word not in said


@pytest.mark.parametrize(
    "values, variable, said",
    [
        ({}, None, "default"),
        ({"egress_policy": "local-only"}, None, "config.json"),
        ({"egress_policy": "bad"}, None, "config.json"),
        ({"egress_policy": "local-only"}, "deny", "MEMPALACE_EGRESS_POLICY"),
        ({"egress_policy": "local-only"}, "ask", "config.json"),
        ({}, "bad", "MEMPALACE_EGRESS_POLICY"),
    ],
)
def test_what_set_the_level_is_named_without_a_path(
    settings,  # noqa: F811
    monkeypatch,
    values,
    variable,
    said,
):
    settings(**values)
    if variable:
        monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", variable)
    assert egress.set_by() == said


# ── Servers say it in their log ──────────────────────────────────────────


def _logged(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("Network:")]


def test_the_mcp_server_logs_it_when_it_starts(two, server, palace, monkeypatch, caplog):
    monkeypatch.setattr(server, "_ensure_sqlite_integrity_status", lambda: None)
    monkeypatch.setattr(server, "_refresh_vector_disabled_flag", lambda: None)
    with caplog.at_level(logging.INFO):
        server._startup_preflight()
    assert _logged(caplog) == [_LINE]


def test_the_light_server_logs_it_too(two, server, palace, monkeypatch, caplog):
    import io

    from _mcp_server_helpers import _keep_server_command_line_state

    from mempalace import mcp_light_server

    _keep_server_command_line_state(monkeypatch)
    for name in (
        "_maybe_eager_warmup_embedder",
        "_start_idle_exit_watchdog",
        "_start_write_stall_watchdog",
    ):
        monkeypatch.setattr(server, name, lambda: None)
    monkeypatch.setattr(mcp_light_server, "_restore_stdout", lambda: None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setattr(sys, "argv", ["mempalace-light-mcp", "--palace", str(palace)])
    with caplog.at_level(logging.INFO):
        mcp_light_server.main()
    assert _logged(caplog) == [_LINE]


def test_the_hub_logs_it_before_it_listens(two, server, monkeypatch, caplog):
    served = []
    monkeypatch.setattr(server, "_READ_ONLY", True)
    monkeypatch.setattr(server, "_args", argparse.Namespace(host="127.0.0.1", port=0))
    monkeypatch.setattr(server, "_serve_http", lambda *_a: served.extend(_logged(caplog)))
    for name in ("_refresh_vector_disabled_flag", "_start_idle_exit_watchdog"):
        monkeypatch.setattr(server, name, lambda: None)
    monkeypatch.setattr(server, "_start_write_stall_watchdog", lambda: None)
    with caplog.at_level(logging.INFO):
        server._run_http_loop()
    assert served == [_LINE]


def test_the_daemon_logs_it_before_it_takes_work(two, tmp_path, monkeypatch):
    from mempalace import daemon
    from tests.test_daemon import _start_server, _stop_server

    said = []
    monkeypatch.setattr(daemon._LIFECYCLE_LOGGER, "info", lambda text, *a: said.append(text % a))
    start_worker = daemon.DaemonRuntime.start_worker
    monkeypatch.setattr(
        daemon.DaemonRuntime,
        "start_worker",
        lambda self: (said.append("the worker starts"), start_worker(self)),
    )
    own = tmp_path / "of the daemon"
    own.mkdir()
    client, thread, _palace, holders = _start_server(own, monkeypatch, lambda *_a: {})
    _stop_server(client, thread, holders)
    assert said.count(_LINE) == 1 and said.index(_LINE) < said.index("the worker starts")


# ── mempalace status ─────────────────────────────────────────────────────


@pytest.fixture
def status(palace, capsys, monkeypatch):
    monkeypatch.setattr("mempalace.miner.status", lambda palace_path: None)

    def run():
        cli.cmd_status(argparse.Namespace(palace=str(palace)))
        return capsys.readouterr().out

    return run


def test_the_status_says_that_nothing_is_opened(conf, status):
    out = status()
    assert "  MemPalace opens no connection to another machine.\n" in out
    assert out.index("  Network: ") < out.index("MemPalace opens no connection")


def test_the_status_has_a_row_for_each_connection(two, status):
    out = status()
    assert "MemPalace opens no connection" not in out
    rows = [line.split("  ") for line in out.splitlines() if "://" in line]
    assert [[cell.strip() for cell in row if cell.strip()] for row in rows] == [
        [
            "the palace (backend qdrant)",
            f"http://{_LAN}:6333",
            "private network",
            "qdrant_url in config.json",
        ],
        [
            "text to embed",
            "https://api.example.com",
            "external host, refused",
            "embedding_api_url in config.json",
        ],
    ]
    starts = {
        (row.index("http"), row.index(" in config.json") > 0)
        for row in out.splitlines()
        if "://" in row
    }
    assert len(starts) == 1  # in columns


@pytest.mark.parametrize("hosts, said", [([], 1), (["203.0.113.9"], 0)])
def test_the_status_says_what_refused_means_when_something_is(conf, status, hosts, said):
    conf(backend="qdrant", qdrant_url="https://203.0.113.9", egress_hosts=hosts)
    assert status().count("Nothing is sent where it says refused.") == said


def test_the_status_says_it_also_when_the_palace_itself_is_refused(
    conf, palace, capsys, monkeypatch
):
    """That is when the user looks for the reason."""
    conf(backend="qdrant", qdrant_url=_OUT, egress_policy="deny")

    def refused(palace_path):
        _admit(_QdrantConfig(url=_OUT))

    monkeypatch.setattr("mempalace.miner.status", refused)
    with pytest.raises(egress.Refused):
        cli.cmd_status(argparse.Namespace(palace=str(palace)))
    out = capsys.readouterr().out
    assert 'egress_policy "deny"' in out and "external host, refused" in out


def test_an_agent_that_runs_the_status_is_told_no_folder_of_a_copy(conf, status, monkeypatch):
    asked = []
    monkeypatch.setattr("mempalace._other_copies.lines", lambda agent: asked.append(agent) or [])
    monkeypatch.delenv("CLAUDECODE", raising=False)
    status()
    monkeypatch.setenv("CLAUDECODE", "1")
    status()
    assert asked == [False, True]


@pytest.mark.parametrize("uri", [None, "file"])
def test_the_status_says_that_milvus_lite_listens(conf, palace, status, uri):
    conf(backend="milvus", **({"milvus_uri": str(palace / "x.db")} if uri else {}))
    out = status()
    assert "MemPalace opens no connection to another machine." in out
    assert "Milvus Lite" in out and "without a token" in out


@pytest.mark.parametrize(
    "backend, uri",
    [
        ("chroma", None),
        ("milvus", f"http://{_LAN}:19530"),
        ("milvus", "unix:/run/milvus.sock"),
        ("milvus", "http://127.0.0.1:19530/x.db"),
    ],
)
def test_the_status_does_not_say_it_of_another_palace(conf, status, backend, uri):
    conf(backend=backend, **({"milvus_uri": uri} if uri else {}))
    assert "Milvus Lite" not in status()


# ── The servers of the palace ────────────────────────────────────────────


def _of_servers(status):
    return [line.strip() for line in status().splitlines() if line.startswith("  The palace ")]


@pytest.mark.parametrize(
    "own, theirs, guard, said",
    [
        ("deny", "ask", False, 'has egress_policy "ask". Restart it with the level above.'),
        (
            "deny",
            None,
            False,
            "is of a version that knows no egress_policy. Restart it with this one.",
        ),
        ("ask", "deny", True, 'has egress_policy "deny".'),
        (
            "deny",
            "deny",
            False,
            "started with a looser egress_policy, so it has no second net: what a library opens "
            "by itself is not refused. Restart it.",
        ),
        ("deny", "deny", True, None),
        ("ask", "ask", False, None),
    ],
)
def test_the_status_says_when_a_hub_has_another_level(
    conf,
    status,
    hub,  # noqa: F811
    own,
    theirs,
    guard,
    said,
):
    conf(egress_policy=own)
    fake = hub(theirs, guard=guard)
    lines = _of_servers(status)
    assert lines == ([] if said is None else [f"The palace hub {said}"])
    assert (fake.tokens, fake.bodies) == ([], [])


@pytest.mark.parametrize("theirs, guard", [("ask", False), ("deny", False), ("deny", True)])
def test_the_status_says_when_the_daemon_has_another_level(
    conf,
    palace,
    status,
    running,  # noqa: F811
    monkeypatch,
    theirs,
    guard,
):
    from mempalace import daemon

    conf(egress_policy="deny")
    _fake, client = running(theirs, guard=guard)
    monkeypatch.setattr(daemon, "DaemonClient", lambda _palace: client)
    lines = _of_servers(status)
    assert [line.startswith("The palace daemon ") for line in lines] == [True] * (not guard)


def test_a_server_says_whether_it_has_the_second_net(settings, monkeypatch):  # noqa: F811
    from mempalace import server_registry

    settings(egress_policy="deny")
    for guarded in (True, False):
        monkeypatch.setattr(egress, "_guarded", guarded)
        headers = server_registry.proof_headers("p")
        assert (headers.get(server_registry.EGRESS_GUARD_HEADER) == "1") is guarded


def test_a_port_that_is_not_the_hub_is_not_mentioned(conf, status, monkeypatch):
    from mempalace import server_registry

    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        info = {"pid": 1, "host": "127.0.0.1", "port": taken.getsockname()[1], "scheme": "http"}
        monkeypatch.setattr(
            server_registry, "read_live_serverinfo", lambda _p: {**info, "listener_key": "k"}
        )
        assert _of_servers(status) == []
