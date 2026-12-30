"""Backends that are not judged, and code of other packages, at each ``egress_policy``."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest
from test_egress import settings  # noqa: F401

from mempalace import cli, egress
from mempalace.backends import BaseBackend, PalaceRef, registry as backends
from mempalace.backends.base import BackendRefused
from mempalace.backends.milvus import MilvusBackend, MilvusCollection
from mempalace.backends.pgvector import _PgVectorClient, _PgVectorConfig
from mempalace.backends.qdrant import _QdrantConfig, _QdrantRESTClient
from mempalace.egress import EgressRefused
from mempalace.sources import BaseSourceAdapter, registry as sources

_STRICT = ["local-only", "deny"]


# ── Backends with a server ───────────────────────────────────────────────


@pytest.fixture
def libraries(monkeypatch):
    """Stands in for the two libraries; gives what they were asked to open."""
    opened = []

    def psycopg_connect(dsn):
        opened.append(dsn)
        return SimpleNamespace(closed=False)

    def milvus_client(**options):
        opened.append(options["uri"])
        return SimpleNamespace(has_collection=lambda name: opened.append(name) or True)

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=psycopg_connect))
    monkeypatch.setitem(sys.modules, "pymilvus", SimpleNamespace(MilvusClient=milvus_client))
    monkeypatch.setattr("mempalace._net.urlopen", lambda *_a, **_k: pytest.fail("a request"))
    return opened


def _config(cls, **values):
    made = cls.__new__(cls)
    for name, value in values.items():
        object.__setattr__(made, name, value)
    return made


@pytest.mark.parametrize("level", _STRICT)
def test_a_backend_that_is_not_judged_is_not_connected_to(
    settings,  # noqa: F811
    libraries,
    tmp_path,
    level,
):
    """Also on this machine: neither the address nor the library is looked at yet."""
    settings(egress_policy=level)
    qdrant = _QdrantRESTClient(_config(_QdrantConfig, url="http://127.0.0.1:6333", timeout=1))
    pgvector = _PgVectorClient(_config(_PgVectorConfig, dsn="postgresql://127.0.0.1/x"))
    lite = _config_of_milvus(str(tmp_path / "new" / "milvus.db"))
    for name, use in {
        "qdrant": lambda: qdrant.request("GET", "/collections"),
        "pgvector": pgvector._connect,
        "milvus": lambda: MilvusBackend()._client(lite),
    }.items():
        with pytest.raises(BackendRefused, match=f"the backend {name} ") as raised:
            use()
        assert 'Only "ask" allows it.' in raised.value.remedy
        # A miner takes an OSError for a file that it cannot read, and goes on.
        assert not isinstance(raised.value, OSError)
    assert libraries == []
    assert not (tmp_path / "new").exists()


def _config_of_milvus(uri):
    from mempalace.backends.milvus import _MilvusConfig

    return _config(_MilvusConfig, uri=uri, token=None, db_name=None, namespace=None)


def test_a_connection_that_is_open_is_not_used_once_the_level_is_tighter(
    settings,  # noqa: F811
    libraries,
):
    settings(egress_policy="ask")
    pgvector = _PgVectorClient(_config(_PgVectorConfig, dsn="postgresql://127.0.0.1/x"))
    pgvector._connect()
    backend = MilvusBackend()
    config = _config_of_milvus("http://127.0.0.1:19530")
    collection = MilvusCollection(
        backend=backend,
        client=backend._client(config),
        config=config,
        palace=PalaceRef(id="p"),
        collection_name="c",
        remote_collection="remote",
    )
    assert collection._remote_exists()
    assert libraries == ["postgresql://127.0.0.1/x", "http://127.0.0.1:19530", "remote"]
    settings(egress_policy="deny")
    for use in (pgvector._connect, collection._remote_exists, lambda: backend._client(config)):
        with pytest.raises(BackendRefused):
            use()
    assert len(libraries) == 3


@pytest.mark.parametrize("command", ["status", "search", "mine", "sync"])
def test_a_command_on_such_a_palace_stops(
    settings,  # noqa: F811
    libraries,
    monkeypatch,
    capsys,
    tmp_path,
    command,
):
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
    assert "Refused: a connection of the backend qdrant" in said.err
    assert f"The level comes from {path}." in said.err


def test_a_tool_answers_with_the_refusal(settings, libraries, monkeypatch, kg, tmp_path):  # noqa: F811
    from _mcp_server_helpers import _patch_mcp_server

    from mempalace.config import MempalaceConfig
    from mempalace.mcp_server import handle_request

    palace = tmp_path / "palace"
    palace.mkdir()
    (palace / "qdrant_backend.json").write_text(json.dumps({"backend": "qdrant"}))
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
        assert "Refused: a connection of the backend qdrant" in said, (name, said)
        assert json.loads(said)["error"] == "Not allowed by the network settings", name
        assert str(path) not in said and "Only" not in said, name
        assert answer.get("isError") is True, name


# ── Code of other packages ───────────────────────────────────────────────


class _Entry(SimpleNamespace):
    def load(self):
        self.loaded.append(self.name)
        return self.cls


@pytest.fixture(params=["backend", "source"])
def add_ons(request, monkeypatch):
    """A registry that has discovered nothing yet, with an add-on of another package installed
    beside an entry point of this one."""
    registry, base = {
        "backend": (backends, BaseBackend),
        "source": (sources, BaseSourceAdapter),
    }[request.param]
    abstract = {name: lambda self, *a, **k: None for name in base.__abstractmethods__}
    foreign = type(
        "Foreign", (base,), {**abstract, "__module__": "mempalace_acme.main", "name": "a"}
    )
    own = type("Own", (base,), {**abstract, "__module__": "mempalace.backends.own", "name": "o"})
    loaded = []
    entries = [
        _Entry(name="acme", value="mempalace_acme.main:Foreign", cls=foreign, loaded=loaded),
        _Entry(name="own", value="mempalace.backends.own:Own", cls=own, loaded=loaded),
    ]
    monkeypatch.setattr(registry, "_registry", dict(registry._registry))
    monkeypatch.setattr(registry, "_instances", {})
    monkeypatch.setattr(registry, "_discovered", False)
    monkeypatch.setattr(registry, "_left_out", set())
    monkeypatch.setattr(
        registry.metadata, "entry_points", lambda: SimpleNamespace(select=lambda group: entries)
    )
    get = getattr(registry, "get_backend" if registry is backends else "get_adapter")
    get_class = getattr(registry, f"{get.__name__}_class")
    available = getattr(registry, f"available_{'backends' if registry is backends else 'adapters'}")
    return SimpleNamespace(
        loaded=loaded, get=get, get_class=get_class, available=available, foreign=foreign
    )


@pytest.mark.parametrize("level", _STRICT)
def test_code_of_another_package_is_not_loaded(settings, add_ons, level):  # noqa: F811
    settings(egress_policy=level)
    assert "acme" not in add_ons.available()
    assert add_ons.loaded == ["own"]
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises((BackendRefused, EgressRefused), match='"acme" of another package'):
            get("acme")
        get("own")
        with pytest.raises(KeyError):  # as before: a name that nobody declares
            get("nobody")
    assert add_ons.loaded == ["own"]


def test_it_is_found_once_the_level_allows_it(settings, add_ons):  # noqa: F811
    settings(egress_policy="deny")
    add_ons.available()
    settings(egress_policy="ask")
    assert add_ons.get_class("acme") is add_ons.foreign
    assert isinstance(add_ons.get("acme"), add_ons.foreign)
    add_ons.available()
    assert add_ons.loaded.count("acme") == 1


def test_a_class_that_is_loaded_already_is_not_used(settings, add_ons):  # noqa: F811
    settings(egress_policy="ask")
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
    assert resolve(palace_path=str(palace), config_value="chroma") == "chroma"
    (palace / "acme.db").rename(palace / "sqlite_exact.sqlite3")
    settings(egress_policy="ask")
    assert resolve(palace_path=str(tmp_path / "other")) == "chroma"


@pytest.mark.parametrize("add_ons", ["backend"], indirect=True)
def test_without_an_add_on_an_unknown_file_changes_nothing(settings, add_ons, tmp_path):  # noqa: F811
    (tmp_path / "x.db").touch()
    for level in ("ask", "deny"):
        settings(egress_policy=level)
        backends._left_out = set()
        backends._discovered = True
        assert backends.resolve_backend_for_palace(palace_path=str(tmp_path)) == "chroma"
