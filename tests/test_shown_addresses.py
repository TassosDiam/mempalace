"""What an answer or a log line says about this machine: an address is its scheme, host and port, a path
begins with ``~`` or at the project, and the machine itself is not named.
"""

import ast
import contextlib
import json
import logging
import os
import platform
import shlex
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

from mempalace import (
    _net,
    egress,
    embedding,
    layers,
    logsync,
    mcp_server,
    paths,
    searcher,
    service,
    sync,
)
from mempalace.backends.base import (
    BackendError,
    BackendMismatchError,
    CollectionNotInitializedError,
    EmbedderIdentityRecordError,
    PalaceNotFoundError,
)
from mempalace.backends.chroma import HNSWReplayIncompleteError
from mempalace.config import MempalaceConfig
from mempalace.knowledge_graph import KnowledgeGraph

# conftest gives every test a function that embeds with no model and no address.
REAL_EMBEDDING_FUNCTION = embedding.get_embedding_function
LOGIN = "bob:pw-9x7k2"
ADDRESS = f"http://{LOGIN}@127.0.0.1:9/deep/path?k=1"
TEXT = "The harbour lantern was moved near the old stone bridge before winter, nobody asked why. "


# ── The two functions ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url, shown",
    [
        ("http://127.0.0.1:8420", "http://127.0.0.1:8420"),
        ("https://api.example.com/v1/embeddings", "https://api.example.com"),
        (ADDRESS, "http://127.0.0.1:9"),
        ("http://key@host.example:80/x#frag", "http://host.example:80"),
        ("HTTPS://Host.Example/x", "https://host.example"),
        ("http://[fd00::1]:8420/v1", "http://[fd00::1]:8420"),
        ("http://a:b@c@host:1/", "http://host:1"),
    ],
)
def test_an_address_is_scheme_host_and_port(url, shown):
    assert _net.url_origin(url) == shown


@pytest.mark.parametrize(
    "url",
    [
        "",
        None,
        "localhost:8420/pw-9x7k2",
        "bob:pw-9x7k2@host:80/x",
        "http://host:pw-9x7k2/",
        "http://[pw-9x7k2/",
        "http:///pw-9x7k2",
        "//host:80/pw-9x7k2",
        "http://evil.example\\pw-9x7k2@localhost/",
        "ht\ttp://host:80/pw-9x7k2",
        "\x01http://host:80/pw-9x7k2",
        "http://host:80/pw 9x7k2",
    ],
)
def test_an_address_that_cannot_be_read_is_not_repeated(url):
    assert _net.url_origin(url) == "(an address that cannot be read)"


def test_every_address_in_a_text():
    text = f"{ADDRESS}: <urlopen error refused>, then https://h.example/a?b=c. And 'http://x@y/z'"
    assert _net.url_origins(text) == (
        "http://127.0.0.1:9: <urlopen error refused>, then https://h.example. And 'http://y'"
    )
    assert _net.url_origins("no address here: a/b") == "no address here: a/b"


@pytest.mark.parametrize(
    "text, shown",
    [
        ("https://[redacted assignment]@h.example:9/deep/a: no", "https://h.example:9: no"),
        ("https://h.example/?key=[redacted aws hmac:ac5ea653]/deep: no", "https://h.example: no"),
        ("https://h.example/deep/[redacted jwt]. Then", "https://h.example. Then"),
        ("https://h.example/deep [redacted jwt] deep", "https://h.example [redacted jwt] deep"),
        ("https://[redacted jwt]/deep: no", "https://x: no"),
    ],
)
def test_an_address_in_which_something_was_hidden(text, shown):
    """The placeholder has a blank in it, and what is after that is still the address."""
    assert _net.url_origins(text) == shown


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "people" / "maria"
    folder.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("USERPROFILE", str(folder))
    return folder


def test_the_home_folder_is_a_tilde(home):
    h = str(home)
    assert paths.home_as_tilde(h) == "~"
    assert paths.home_as_tilde(f"{h}{os.sep}a b{os.sep}c.md") == f"~{os.sep}a b{os.sep}c.md"
    assert (
        paths.home_as_tilde(f"skipped: {h}/x is 9 MB, not '{h}'.")
        == "skipped: ~/x is 9 MB, not '~'."
    )
    assert paths.home_as_tilde(f"It is in {h}. And {h}/.x too") == "It is in ~. And ~/.x too"
    # Another folder whose name begins the same is another folder.
    for other in (f"{h}na/x", f"{h}-old/x", f"{h}.bak", f"/mnt{h}/x"):
        assert paths.home_as_tilde(other) == other
    assert paths.home_as_tilde("/srv/x") == "/srv/x"
    assert paths.home_as_tilde("") == "" and paths.home_as_tilde(None) == ""


def test_a_home_folder_that_is_a_link(home, tmp_path, monkeypatch):
    link = tmp_path / "link"
    link.symlink_to(home, target_is_directory=True)
    monkeypatch.setenv("HOME", str(link))
    monkeypatch.setenv("USERPROFILE", str(link))
    assert paths.home_as_tilde(f"{link}/a {home}/b") == "~/a ~/b"


@pytest.mark.skipif(os.name == "nt", reason="a home folder that is the root")
def test_a_home_folder_that_is_the_root(monkeypatch):
    monkeypatch.setenv("HOME", "/")
    assert paths.home_as_tilde("/srv/x /") == "/srv/x /"


@pytest.mark.parametrize(
    "source, name",
    [
        ("/home/maria/acme-bank/plan.md", "plan.md"),
        (r"C:\Users\maria\acme-bank\plan.md", "plan.md"),
        ("C:/Users/maria/plan.md", "plan.md"),
        (r"\\nas\maria\plan.md", "plan.md"),
        (r"C:\Users\maria/docs\plan.md", "plan.md"),
        ("/home/maria/", "maria"),
        ("C:\\Users\\maria\\", "maria"),
        ("hermes-session:s1", "hermes-session:s1"),
        ("C:plan.md", "C:plan.md"),
        ("plan.md", "plan.md"),
        ("?", "?"),
        ("", ""),
        (None, ""),
    ],
)
def test_the_name_of_a_file_from_any_system(source, name):
    assert paths.file_name(source) == name


# ── The embeddings ───────────────────────────────────────────────────────


@pytest.fixture
def endpoint(monkeypatch):
    """The settings name an address with a login, a path and a query; nothing answers there."""
    monkeypatch.setenv("MEMPALACE_EMBEDDING_MODEL", "openai-compat")
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", ADDRESS)
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_MODEL", "m")
    monkeypatch.setattr(embedding, "_EF_CACHE", {})


def _names_only_the_origin(text):
    assert "http://127.0.0.1:9" in text
    assert not [part for part in ("bob", "pw-9x7k2", "deep", "k=1") if part in text], text


def test_the_label_of_the_device(endpoint):
    assert embedding.describe_device() == "openai-compat (http://127.0.0.1:9)"


def test_the_log_line_and_the_error(endpoint, caplog):
    with caplog.at_level(logging.INFO):
        function = REAL_EMBEDDING_FUNCTION(model="openai-compat")
        with pytest.raises(embedding.EmbeddingAPIError) as failed:
            function(["a text"])
    _names_only_the_origin(caplog.text)
    _names_only_the_origin(str(failed.value))
    # The request itself goes where the settings say.
    assert function._url == f"http://{LOGIN}@127.0.0.1:9/deep/path?k=1/v1/embeddings"


@pytest.mark.parametrize(
    "reply",
    [
        [],
        {"data": None},
        {"data": []},
        {"data": [3]},
        {"data": [{"index": 7, "embedding": [1.0]}]},
        {"data": [{"index": 0, "embedding": "AAAA"}]},
        {"data": [{"index": 0, "embedding": [[1.0]]}]},
    ],
)
def test_the_errors_of_a_reply(reply):
    function = embedding.OpenAICompatEmbeddingFunction(ADDRESS, "m")
    with pytest.raises(embedding.EmbeddingAPIError) as failed:
        function._vectors_from_response(reply, 1)
    _names_only_the_origin(str(failed.value))


def test_the_warning_for_an_address_outside(caplog, monkeypatch):
    monkeypatch.setattr(embedding, "first_time", lambda *_: True)
    monkeypatch.setattr(egress, "listed", lambda _url: True)
    monkeypatch.setattr(egress, "_look_up", lambda _host: ["203.0.113.9"])
    with caplog.at_level(logging.WARNING):
        embedding._warn_if_external_embedding(f"https://{LOGIN}@api.example.com:1/deep/path")
    assert "https://api.example.com:1 is outside" in caplog.text
    assert "bob" not in caplog.text and "deep" not in caplog.text


# ── The mesh ─────────────────────────────────────────────────────────────


@pytest.fixture
def estate(monkeypatch, config, palace_path, kg):
    """Two configured peers, one of them with no name, and what was learned of them."""
    monkeypatch.setattr(mcp_server, "_config", config)
    monkeypatch.setattr(mcp_server, "_get_kg", lambda *a, **k: kg)
    monkeypatch.setattr(mcp_server, "_logstream_by_path", {})
    os.makedirs(palace_path, exist_ok=True)
    unnamed = f"https://{LOGIN}@hub.example:9443/deep/path?k=1"
    peers = [
        {"url": unnamed, "token": "S3CRET"},
        {"name": "attic", "url": "http://attic.example:8765"},
    ]
    (Path(palace_path) / "peers.json").write_text(json.dumps({"peers": peers}))
    profile = {"roles": ["compute"], "drawers": 7, "hardware": "Amiga-4000"}
    monkeypatch.setattr(mcp_server, "_KNOWN_PROFILES", {})
    monkeypatch.setattr(
        mcp_server,
        "_PEER_SYNC_STATE",
        {
            logsync.name_of(peers[0]): {
                "reachable": False,
                "last_error": logsync._shown(f"{unnamed}/sync/ops: timed out"),
            },
            "attic": {
                "reachable": True,
                "replica_id": "rep_a",
                "last_error": None,
                "profile": profile,
            },
        },
    )
    mcp_server._merge_known_profiles({"rep_a": profile})
    yield
    for stream in mcp_server._logstream_by_path.values():
        stream.close()


def test_the_tool_names_no_machine(estate):
    shown = mcp_server.tool_mesh_peers()
    text = json.dumps(shown)
    for fact in (socket.gethostname(), platform.platform(), "Amiga", "bob", "deep", "S3CRET"):
        assert fact not in text, fact
    assert "name" not in shown["self"] and shown["self"]["replica_id"]
    unnamed, attic = shown["peers"]
    assert unnamed["name"] == unnamed["url"] == "https://hub.example:9443"
    assert unnamed["last_error"] == "https://hub.example:9443: timed out"
    assert (attic["name"], attic["url"]) == ("attic", "http://attic.example:8765")
    assert attic["last_error"] is None
    # What the estate is for stays.
    assert (
        attic["profile"]
        == shown["origin_profiles"]["rep_a"]
        == {"roles": ["compute"], "drawers": 7}
    )
    assert shown["self"]["profile"]["roles"] is not None


def test_a_token_file_that_cannot_be_read(estate, home, palace_path, caplog):
    """Its path is in the error of the peer, which the tool, the log and the terminal repeat."""
    tokens = home / "keys"
    tokens.mkdir()
    (tokens / "empty").write_text("")
    peers = [
        {"name": name, "url": "http://attic.example:8765", "token_file": str(tokens / name)}
        for name in ("absent", "empty")
    ]
    (Path(palace_path) / "peers.json").write_text(json.dumps({"peers": peers}))
    for stats in logsync.sync_all(None, palace_path):
        mcp_server._record_peer_sync(stats)
    shown = {peer["name"]: peer["last_error"] for peer in mcp_server.tool_mesh_peers()["peers"]}
    where = os.path.join("~", "keys", "")
    assert f"{where}absent" in shown["absent"] and "could not be read" in shown["absent"]
    assert f"{where}empty" in shown["empty"] and "is empty" in shown["empty"]
    assert "maria" not in json.dumps(mcp_server._mesh_peers_payload()["peers"])
    assert "absent" in caplog.text and "maria" not in caplog.text


def test_the_route_of_the_peers_says_what_it_did(estate):
    before = mcp_server.tool_mesh_peers()
    payload = mcp_server._mesh_peers_payload()
    assert payload["self"]["name"] == socket.gethostname()
    assert payload["self"]["profile"]["hardware"] == platform.platform()
    assert payload["peers"][0]["url"].endswith("/deep/path?k=1")
    assert payload["peers"][1]["profile"]["hardware"] == "Amiga-4000"
    assert set(before) == set(payload)


# ── The palace, the project and the files in it ──────────────────────────


@pytest.fixture
def mined(home, monkeypatch):
    """A server on a palace under the home folder, with a mined project in a client's folder."""
    from mempalace.miner import mine
    from mempalace.palace_graph import invalidate_graph_cache

    palace = home / ".mempalace" / "palace"
    project = home / "clients" / "acme-bank" / "ledger"
    (project / ".git").mkdir(parents=True)
    (project / "docs").mkdir()
    (project / "mempalace.yaml").write_text(
        "wing: ledger\nrooms:\n  - name: general\n    description: all\n"
    )
    for name in ("README.md", "gone.md", "ignored.md", "docs/alone.md"):
        (project / name).write_text(f"# {name}\n\n" + TEXT * 6)
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    config = MempalaceConfig(config_dir=str(home / "settings"))
    kg = KnowledgeGraph(db_path=str(palace / "knowledge_graph.sqlite3"))
    for name, value in (
        ("_config", config),
        ("_get_kg", lambda *a, **k: kg),
        ("_taxonomy_cache", None),
        ("_logstream_by_path", {}),
        ("_sqlite_integrity_checked", False),
    ):
        monkeypatch.setattr(mcp_server, name, value)
    invalidate_graph_cache()
    mine(str(project), str(palace), wing_override="ledger")
    (project / "gone.md").unlink()
    (project / "docs" / "alone.md").unlink()
    (project / ".gitignore").write_text("ignored.md\n")
    yield project
    kg.close()


def _raises(error):
    def fails(*_args, **_kwargs):
        raise error

    return fails


def _ask(name, **arguments):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    answer = mcp_server.handle_request(
        {**request, "params": {"name": name, "arguments": arguments}}
    )
    return json.dumps(answer, ensure_ascii=False)


def _result(text):
    return json.loads(json.loads(text)["result"]["content"][0]["text"])


SEARCHES = [
    {},
    {"candidate_strategy": "union"},
    {"candidate_strategy": "lexical"},
    {"cli_compatible": True},
    {"vectors": "off"},
]


@pytest.mark.parametrize("how", SEARCHES, ids=str)
def test_a_search_names_the_file_and_no_folder(mined, how, monkeypatch):
    how = dict(how)
    if how.pop("vectors", None):
        monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
        monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    text = _ask("mempalace_search", query="harbour lantern", limit=20, **how)
    assert "README.md" in text and "acme-bank" not in text and "maria" not in text
    if "cli_compatible" not in how:
        hits = _result(text)["results"]
        assert hits and not [
            hit for hit in hits if "source_path" in hit or "_source_file_full" in hit
        ]


def test_the_copies_of_a_passage_are_named_the_same_way(mined, home):
    from mempalace.miner import mine

    other = home / "backup" / "ledger"
    other.mkdir(parents=True)
    (other / "copy.md").write_text((mined / "README.md").read_text())
    mine(str(other), str(home / ".mempalace" / "palace"), wing_override="backup")
    for how in SEARCHES[:2]:
        text = _ask("mempalace_search", query="harbour lantern", limit=20, **how)
        copies = [ref for hit in _result(text)["results"] for ref in hit.get("also_in", [])]
        assert {"copy.md", "README.md"} & {ref["source_file"] for ref in copies}
        assert all(ref["drawer_id"] and "source_path" not in ref for ref in copies)
        assert "acme-bank" not in text and "backup/" not in text


WINDOWS = r"C:\Users\maria\acme-bank\plan.md"
COPY = r"C:\Users\maria\backup\copy.md"


@pytest.fixture
def from_windows(mined):
    """A drawer in the palace of :func:`mined` that was filed on Windows. Gives its id."""
    filed = mcp_server.tool_add_drawer(
        wing="abroad", room="general", content="The ferry leaves at noon. " * 4, source_file=WINDOWS
    )
    return filed["drawer_id"]


def _names_only_the_plan(text):
    assert "plan.md" in text and "maria" not in text and "acme-bank" not in text, text


@pytest.mark.parametrize("how", SEARCHES, ids=str)
def test_a_search_names_a_file_of_windows(from_windows, how, monkeypatch):
    how = dict(how)
    if how.pop("vectors", None):
        monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
        monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    _names_only_the_plan(_ask("mempalace_search", query="the ferry leaves", wing="abroad", **how))


def test_a_file_of_windows_that_only_the_words_find(from_windows, monkeypatch):
    nothing = {"ids": [[]], "documents": [[]], "metadatas": [[]], "distances": [[]]}
    monkeypatch.setattr(searcher, "_query_drawers_with_filter_fallback", lambda *_: nothing)
    text = _ask("mempalace_search", query="ferry noon", wing="abroad", candidate_strategy="union")
    assert _result(text)["results"][0]["matched_via"] == "bm25_backend"
    _names_only_the_plan(text)


def test_a_file_of_windows_in_the_terminal(from_windows, capsys):
    palace = str(mcp_server._config.palace_path)
    _run("--palace", palace, "compress", "--dry-run", "--wing", "abroad")
    printed = capsys.readouterr().out
    assert "[abroad/general] plan.md\n" in printed


def test_the_other_places_that_name_a_file_of_windows(from_windows, home):
    from mempalace.exporter import export_palace

    _names_only_the_plan(_ask("mempalace_get_drawer", drawer_id=from_windows))
    _names_only_the_plan(_ask("mempalace_delete_by_source", source_of_drawer=from_windows))
    palace = str(mcp_server._config.palace_path)
    stack = layers.MemoryStack(palace_path=palace)
    _names_only_the_plan(stack.wake_up(wing="abroad"))
    _names_only_the_plan(stack.recall(wing="abroad"))
    _names_only_the_plan(stack.search("the ferry leaves", wing="abroad"))
    [hit] = stack.l3.search_raw("the ferry leaves", wing="abroad", n_results=1)
    assert hit["source_file"] == "plan.md"
    export_palace(palace, str(home / "out"))
    _names_only_the_plan("".join(f.read_text() for f in (home / "out" / "abroad").iterdir()))


def test_the_copies_of_a_passage_of_windows(from_windows, monkeypatch, capsys):
    mcp_server.tool_add_drawer(
        wing="abroad", room="other", content="The ferry leaves at noon. " * 4, source_file=COPY
    )
    for how in SEARCHES[:2]:
        text = _ask("mempalace_search", query="the ferry leaves", wing="abroad", **how)
        assert _result(text)["results"][0]["also_in"]
        _names_only_the_plan(text)
    searcher.search("the ferry leaves", str(mcp_server._config.palace_path), wing="abroad")
    printed = capsys.readouterr().out
    assert "Also in: copy.md" in printed or "Also in: plan.md" in printed
    _names_only_the_plan(printed)


def test_the_status_of_a_sound_and_of_a_damaged_palace(mined, monkeypatch):
    text = _ask("mempalace_status")
    assert "maria" not in text
    assert _result(text)["sqlite_integrity"]["palace"] == os.path.join("~", ".mempalace", "palace")
    monkeypatch.setattr(mcp_server, "_sqlite_integrity_checked", True)
    failure = f"probe failed: {mcp_server._config.palace_path}/chroma.sqlite3: disk I/O error"
    monkeypatch.setattr(mcp_server, "_sqlite_integrity_verdict", None)
    monkeypatch.setattr(mcp_server, "_sqlite_integrity_errors", [failure])
    monkeypatch.setattr(mcp_server, "_sqlite_integrity_check_error", failure)
    for name, arguments in (("mempalace_status", {}), ("mempalace_search", {"query": "x"})):
        text = _ask(name, **arguments)
        assert "disk I/O error" in text and "chroma.sqlite3" in text and "maria" not in text, name


def test_the_reasons_for_no_verdict(mined, monkeypatch):
    monkeypatch.setenv(mcp_server._STARTUP_INTEGRITY_MAX_MB_ENV, "0.001")
    mcp_server._refresh_sqlite_integrity_status()
    reason = _result(_ask("mempalace_status"))["sqlite_integrity"]["reason"]
    assert "skipped: ~" in reason and "maria" not in reason


def test_why_the_vectors_are_off(mined, monkeypatch):
    old = f"{mcp_server._config.palace_path}/old-index"
    told = {"diverged": True, "message": f"incomplete. The old index is kept at {old}."}
    monkeypatch.setattr(mcp_server, "hnsw_capacity_status", lambda *_: told)
    for name, arguments in (("mempalace_status", {}), ("mempalace_search", {"query": "x"})):
        text = _ask(name, **arguments)
        assert "/.mempalace/palace/old-index." in text and "maria" not in text, name


def _names_the_palace(text):
    assert "~/.mempalace/palace" in text and "maria" not in text, text


def test_when_another_process_holds_the_palace(mined, monkeypatch):
    """The most common refusal: two sessions with no hub."""
    from mempalace.palace import MineAlreadyRunning

    def held(palace):
        raise MineAlreadyRunning(f"palace {palace} is held by pid 7", holder_pid=7)

    monkeypatch.setattr("mempalace.palace.mine_palace_lock", held)
    monkeypatch.setattr(mcp_server, "_MCP_WRITER_LOCK_CM", None)
    monkeypatch.setattr(mcp_server, "_MCP_WRITER_CALL_WAIT_SECONDS", 0)
    text = _ask("mempalace_sync", wing="ledger")
    _names_the_palace(text)
    data = json.loads(text)["error"]["data"]
    assert data["palace"] == "~/.mempalace/palace" and "held by pid 7" in data["reason"]


def test_a_daemon_that_did_not_take_the_write(mined, monkeypatch):
    from mempalace import daemon_forward

    why = f"no endpoint in {mcp_server._config.palace_path}"
    monkeypatch.setattr(daemon_forward, "forward_write", _raises(daemon_forward.NotForwarded(why)))
    refusal = {"error": {"data": {"holder": "daemon"}}}
    assert mcp_server._forward_peer_refused_write(1, "mempalace_sync", {}, refusal) is None
    _names_the_palace(refusal["error"]["data"]["daemon_forward"])


def test_a_closing_that_fails(mined, monkeypatch):
    from mempalace import backends, palace

    fails = _raises(OSError(f"cannot close {mcp_server._config.palace_path}/x"))
    broken = SimpleNamespace(name=None, close_palace=fails, close=fails)
    monkeypatch.setattr(palace, "get_backend_for_palace", lambda *_: broken)
    monkeypatch.setattr(backends, "get_backend", lambda *_: broken)
    monkeypatch.setattr(mcp_server, "_collection_cache_backend", "chroma")
    monkeypatch.setattr(mcp_server, "_client_cache", broken)
    text = _ask("mempalace_reconnect")
    _names_the_palace(text)
    assert text.count("cannot close ~/") >= 3


@pytest.mark.parametrize("kind", ["held", "refused", "failed"])
def test_a_sync_that_fails(mined, kind, monkeypatch):
    from mempalace.palace import MineAlreadyRunning

    fails = {"held": MineAlreadyRunning, "refused": ValueError, "failed": OSError}[kind]
    palace = mcp_server._config.palace_path
    monkeypatch.setattr(sync, "sync_palace", _raises(fails(f"it is at {palace}")))
    _names_the_palace(_ask("mempalace_sync", wing="ledger"))


def test_a_write_into_an_index_that_is_out_of_step(mined, monkeypatch):
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
    monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    _names_the_palace(_ask("mempalace_sync", wing="ledger"))


@pytest.mark.parametrize(
    "name",
    [f"mempalace_{n}" for n in ("status", "list_wings", "list_rooms", "get_taxonomy")],
)
def test_an_overview_that_fails(mined, name, monkeypatch):
    fails = _raises(OSError(f"cannot read {mcp_server._config.palace_path}/x"))
    for reader in ("_get_cached_metadata", "_fetch_all_metadata", "_tally_wings_rooms"):
        monkeypatch.setattr(mcp_server, reader, fails)
    monkeypatch.setattr(mcp_server, "_metadata_cache", None)
    monkeypatch.setattr(mcp_server, "_sqlite_taxonomy", lambda *a, **k: None)
    monkeypatch.setattr(mcp_server, "_supports_metadata_facets", lambda col: False)
    _names_the_palace(_ask(name))


@pytest.mark.parametrize("name", ["create", "delete"])
def test_a_file_of_tunnels_that_cannot_be_written(mined, name, monkeypatch, home):
    refused = OSError(f"cannot replace {home}/work/palace/tunnels.json: Permission denied")
    monkeypatch.setattr(mcp_server, f"{name}_tunnel", _raises(refused))
    places = {
        "create": dict(source_wing="a", source_room="b", target_wing="c", target_room="d"),
        "delete": {"tunnel_id": "t1"},
    }
    answer = _result(_ask(f"mempalace_{name}_tunnel", **places[name]))
    assert "~/work/palace/tunnels.json" in answer["error"] and str(home) not in str(answer)


OPENING = {
    "refused": lambda at: HNSWReplayIncompleteError(f"cannot replay {at}/segment"),
    "backend": lambda at: BackendMismatchError(f"{at} was written by another one"),
    "unknown": lambda at: KeyError(f"no backend at {at}"),
    "broken": lambda at: BackendError(f"{at}/chroma.sqlite3 is damaged"),
    "any": lambda at: OSError(f"cannot read {at}/chroma.sqlite3"),
    "model": lambda at: EmbedderIdentityRecordError(f"cannot write {at}/mempalace_embedder.json"),
}


@pytest.mark.parametrize("kind", OPENING)
def test_a_search_that_cannot_open_the_palace(mined, kind, monkeypatch):
    palace = mcp_server._config.palace_path
    monkeypatch.setattr("mempalace.searcher.get_collection", _raises(OPENING[kind](palace)))
    # A program that calls the search itself can hand its answer to a model too.
    result = searcher.search_memories("lantern", palace)
    said = result.get("vector_disabled_reason") or result["details"]
    assert "~/.mempalace/palace" in said and "maria" not in json.dumps(result)
    _names_the_palace(_ask("mempalace_search", query="lantern"))


@pytest.mark.parametrize("media", [False, True])
@pytest.mark.parametrize("kind", ["any", "model"])
def test_a_search_that_fails_on_the_way(mined, media, kind, monkeypatch):
    from mempalace.searcher import media_search

    fails = _raises(OPENING[kind](mcp_server._config.palace_path))
    monkeypatch.setattr(searcher, "_query_drawers_with_filter_fallback", fails)
    monkeypatch.setattr(media_search, "resolve_backend_name", fails)
    settings = SimpleNamespace(embedding_model="embeddinggemma2")
    monkeypatch.setattr(media_search, "MempalaceConfig", lambda: settings)
    text = _ask("mempalace_search", query="lantern", include_media=media)
    _names_the_palace(text)
    assert ("error_class" in _result(text)) == (kind == "model")


@pytest.mark.parametrize("kind", ["any", "model"])
def test_a_search_of_the_terminal_that_fails(mined, kind, monkeypatch, capsys):
    palace = str(mcp_server._config.palace_path)
    fails = _raises(OPENING[kind](palace))
    monkeypatch.setattr(searcher, "_query_drawers_with_filter_fallback", fails)
    with pytest.raises(searcher.SearchError):
        searcher.search("lantern", palace)
    _names_the_palace("".join(capsys.readouterr()))
    _names_the_palace(_ask("mempalace_search", query="lantern", cli_compatible=True))


# ── A mine ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", ["projects", "convos", "extract"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_the_summary_of_a_mine(mined, mode, dry_run):
    text = _ask("mempalace_mine", source=str(mined), mode=mode, dry_run=dry_run)
    _names_the_palace(text)
    assert _result(text)["success"] is True
    if mode != "projects":
        assert f"Source:  {os.path.join('~', 'clients', 'acme-bank', 'ledger')}" in text


def test_a_summary_that_is_cut_inside_a_path(mined, home, monkeypatch):
    """Its end is what is kept, so a path can lose the part by which it is known."""
    line = f"{home}/x "
    printed = iter(line + "y" * (4000 - len(line) + lost) for lost in range(1, len(str(home))))
    monkeypatch.setattr("mempalace.miner.mine", lambda **_: print(next(printed), end=""))
    for _ in range(1, len(str(home))):
        output = _result(_ask("mempalace_mine", source=str(mined)))["output"]
        assert "y" * 3000 in output and "aria/" not in output


def test_the_command_in_a_summary_still_works(mined, home, monkeypatch, capsys):
    """A shell leaves a quoted ``~`` as it is, so the command has to know it."""
    from mempalace import cli

    (home / "my palace").symlink_to(home / ".mempalace" / "palace", target_is_directory=True)
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(home / "my palace"))
    monkeypatch.setenv("MEMPALACE_HALLWAY_AUTO_MAX_WING_DRAWERS", "1")
    (mined / "README.md").write_text("# README\n\n" + TEXT * 7)
    output = _result(_ask("mempalace_mine", source=str(mined), wing="ledger"))["output"]
    [line] = [line for line in output.splitlines() if "Hallways not recomputed" in line]
    command = shlex.split(line.split("until you run: ")[1])
    assert command[:3] == ["mempalace", "--palace", "~/my palace"] and "maria" not in output
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(home / "elsewhere"))
    monkeypatch.setattr("sys.argv", command)
    capsys.readouterr()
    cli.main()
    assert "ledger" in capsys.readouterr().out
    assert not (home / "elsewhere").exists()


@pytest.mark.parametrize("mode", ["projects", "extract"])
@pytest.mark.parametrize("kind", ["held", "import", "value", "other", "files"])
def test_a_mine_that_fails(mined, home, kind, mode, monkeypatch):
    from mempalace.palace import MineAlreadyRunning, MineFileErrors

    said = f"it is at {mcp_server._config.palace_path}"
    fails = {
        "held": MineAlreadyRunning(said),
        "import": ImportError(said),
        "value": ValueError(said),
        "other": OSError(said),
        "files": MineFileErrors([f"{home}/.mempalace/palace/{n}.md" for n in range(3)], 3),
    }[kind]
    monkeypatch.setattr("mempalace.miner.mine", _raises(fails))
    monkeypatch.setattr("mempalace.format_miner.mine_formats", _raises(fails))
    text = _ask("mempalace_mine", source=str(mined), mode=mode)
    _names_the_palace(text)
    answer = _result(text)
    assert answer["success"] is False
    if kind == "files":
        assert answer["failed_files"] == [f"~/.mempalace/palace/{n}.md" for n in range(3)]


# ── A tool that fails ────────────────────────────────────────────────────


def _drawer_of(source):
    rows = mcp_server._get_collection().get(include=["metadatas"])
    return next(
        id
        for id, meta in zip(rows["ids"], rows["metadatas"])
        if meta["source_file"].endswith(source)
    )


READS = {
    "traverse": ("palace_graph._get_palace_collection", {"start_room": "general"}),
    "find_tunnels": ("palace_graph._get_palace_collection", {}),
    "get_drawer": ("mcp_server._sqlite_logical_drawer_record", {"drawer_id": "d"}),
    "get_drawer of a collection": (
        "mcp_server._collection_logical_drawer_record",
        {"drawer_id": "d"},
    ),
    "get_drawers": ("mcp_server._collection_logical_drawer_record", {"drawer_ids": ["d"]}),
    "get_drawers, one of them": ("mcp_server._drawer_payload", {"drawer_ids": ["<drawer>"]}),
    "list_drawers": ("mcp_server._fetch_drawer_rows", {"sort": "storage"}),
    "delete_drawer": ("mcp_server._delete_resolved_drawer", {"drawer_id": "d"}),
    "delete_drawers": ("mcp_server._delete_resolved_drawer", {"drawer_ids": ["d"]}),
    "delete_by_source": ("mcp_server._fetch_all_metadata", {"source_file": "x"}),
    "update_drawer": ("mcp_server._logical_drawer_record", {"drawer_id": "d", "room": "r"}),
    "update_drawer, its journal": (
        "revisions.append_drawer_revision",
        {"drawer_id": "<drawer>", "content": "Another text."},
    ),
    "reconnect": ("mcp_server._get_collection", {}),
}


@pytest.mark.parametrize("case", READS)
def test_a_tool_whose_reading_fails(mined, case, monkeypatch):
    function, arguments = READS[case]
    drawer = _drawer_of("README.md")
    known = {"<drawer>": drawer, "['<drawer>']": [drawer]}
    arguments = {key: known.get(str(value), value) for key, value in arguments.items()}
    if "of a collection" in case:
        monkeypatch.setattr(mcp_server, "_sqlite_logical_drawer_record", lambda _: None)
    if case in ("get_drawers", "delete_drawers"):
        monkeypatch.setattr(mcp_server, "_bulk_drawer_records", _raises(OSError()))
    # The ways that read the file itself give up, and leave it to the collection.
    monkeypatch.setattr("mempalace.palace_graph._try_sqlite_nodes_edges", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "mempalace.backends.chroma_sqlite.sqlite_metadata_snapshot",
        lambda *_a, **_k: contextlib.nullcontext(None),
    )
    fails = OSError(13, "Permission denied", f"{mcp_server._config.palace_path}/chroma.sqlite3")
    monkeypatch.setattr(f"mempalace.{function}", _raises(fails))
    _names_the_palace(_ask(f"mempalace_{case.split(' ')[0].rstrip(',')}", **arguments))


def test_settings_that_cannot_be_read(home, monkeypatch):
    monkeypatch.setattr("mempalace.config.MempalaceConfig", _raises(OSError(f"no {home}/x")))
    assert mcp_server.tool_hook_settings() == {"success": False, "error": "no ~/x"}


@pytest.mark.parametrize("name", ["add_drawer", "update_drawer", "diary_write", "check_duplicate"])
def test_a_model_error(mined, name, monkeypatch):
    palace = mcp_server._config.palace_path
    fails = _raises(EmbedderIdentityRecordError(f"cannot write {palace}/mempalace_embedder.json"))
    drawer = _drawer_of("README.md")
    arguments = {
        "add_drawer": {"wing": "ledger", "room": "general", "content": "A new text."},
        "update_drawer": {"drawer_id": drawer, "content": "Another text."},
        "diary_write": {"agent_name": "claude", "entry": "A new text."},
        "check_duplicate": {"content": "A new text."},
    }[name]
    collection = mcp_server._get_collection()
    for method in ("add", "upsert", "update", "query"):
        monkeypatch.setattr(type(collection), method, fails)
    text = _ask(f"mempalace_{name}", **arguments)
    _names_the_palace(text)
    assert _result(text)["error_class"] == "EmbedderIdentityRecordError"


def test_a_diary_that_another_process_holds(mined, monkeypatch):
    from mempalace.palace import MineAlreadyRunning

    collection = mcp_server._get_collection()
    held = MineAlreadyRunning(f"palace {mcp_server._config.palace_path} is held by pid 7")
    monkeypatch.setattr(type(collection), "add", _raises(held))
    text = _ask("mempalace_diary_write", agent_name="claude", entry="A new text.")
    _names_the_palace(text)
    assert "another mine is in progress" in _result(text)["error"]


def test_no_handler_answers_with_the_error_as_it_was_raised():
    """``_error_text`` is what an answer says of an exception. The log may say all of it."""
    raw = []
    for source in sorted(Path(mcp_server.__file__).parent.glob("tools_*.py")):
        for handler in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(handler, ast.ExceptHandler) and handler.name:
                raw += [f"{source.name}:{line}" for line in _said_raw(handler)]
    assert not raw


def _said_raw(handler):
    """The lines of ``handler`` that make text of its exception, outside a line for the log."""

    def is_it(node):
        return isinstance(node, ast.Name) and node.id == handler.name

    def visit(node):
        if isinstance(node, ast.Call):
            called = node.func
            if isinstance(called, ast.Attribute) and getattr(called.value, "id", "") == "logger":
                return
            if getattr(called, "id", "") in ("str", "repr") and any(map(is_it, node.args)):
                yield node.lineno
        if isinstance(node, ast.FormattedValue) and is_it(node.value):
            yield node.lineno
        for child in ast.iter_child_nodes(node):
            yield from visit(child)

    for statement in handler.body:
        yield from visit(statement)


@pytest.mark.parametrize(
    "body, found",
    [
        ("return {'error': str(e)}", 1),
        ("return {'error': f'failed: {e}'}", 1),
        ("return {'error': f'failed: {e!r}'}", 1),
        ("error = str(e)", 1),
        ("return {'error': _error_text(e)}", 0),
        ("return {'error': f'failed: {_error_text(e)}'}", 0),
        ("return {'error': type(e).__name__}", 0),
        ("logger.warning(f'failed: {e}', str(e))", 0),
    ],
)
def test_what_counts_as_raw(body, found):
    handler = ast.parse(f"try:\n    pass\nexcept OSError as e:\n    {body}\n").body[0].handlers[0]
    assert len(list(_said_raw(handler))) == found


def test_a_key_of_the_placeholders_that_cannot_be_used(mined, home, monkeypatch):
    """The setting to fix is named to the client, and it is a file."""
    from mempalace import redact

    unusable = redact.RedactionKeyUnusable(f"redaction key {home}/settings/redaction.key is empty")
    assert "maria" not in redact.why_unavailable(unusable)
    monkeypatch.setattr("mempalace.redact_gates.redact_tool_arguments", _raises(unusable))
    monkeypatch.setattr(mcp_server, "redact_tool_arguments", _raises(unusable), raising=False)
    text = _ask("mempalace_add_drawer", wing="w", room="r", content="A text.")
    assert "~/settings/redaction.key is empty" in text and "maria" not in text


def test_a_local_server_that_does_not_start(home):
    from mempalace import mcp_proxy

    answer = mcp_proxy._local_server_error({"id": 1}, OSError(f"cannot open {home}/x"))
    assert answer["error"]["message"].endswith("cannot open ~/x")


def test_why_the_palace_did_not_open(mined, monkeypatch):
    told = {"error": "Unknown backend", "details": f"{mined}/x is not one", "tried": 2}
    monkeypatch.setattr(mcp_server, "_collection_open_error", told)
    shown = mcp_server._collection_error_or_no_palace()
    assert shown["details"] == "~/clients/acme-bank/ledger/x is not one" and shown["tried"] == 2


@pytest.mark.parametrize("scope", ["project_dir", "wing", "nothing"])
def test_a_sync_names_files_as_the_project_does(mined, scope):
    asked = {"project_dir": {"project_dir": str(mined)}, "wing": {"wing": "ledger"}, "nothing": {}}
    text = _ask("mempalace_sync", **asked[scope])
    report = _result(text)
    assert set(report["by_source"]) == {"gone.md", "ignored.md"}
    # Nothing beside it is left, so it cannot be told from a volume that is away.
    assert list(report["unresolved_by_source"]) == [os.path.join("docs", "alone.md")]
    assert "acme-bank" not in text and "maria" not in text


def test_a_file_that_a_sync_keeps_can_still_be_deleted(mined):
    report = _result(_ask("mempalace_sync", project_dir=str(mined)))
    ((name, drawer),) = report["unresolved_drawers"].items()
    assert name == os.path.join("docs", "alone.md") and "source_of_drawer" in report["hint"]
    preview = _result(_ask("mempalace_delete_by_source", source_of_drawer=drawer))
    assert preview["match_count"] == report["unresolved_by_source"][name]
    clean = _result(_ask("mempalace_sync", project_dir=str(mined), apply=True))
    assert clean["removed_drawers"] and "hint" in clean


def _report(**sources):
    return {"scanned": 1, "by_source": {}, **sources}


def test_files_of_two_projects_with_one_name(home):
    one, two = str(home / "a" / "ledger"), str(home / "b" / "ledger")
    third = str(home / "c" / "shop")
    report = _report(
        by_source={f"{one}/README.md": 1, f"{two}/README.md": 2, f"{third}/README.md": 3},
        project_roots=[one, two, third],
        unresolved_drawers={},
    )
    shown = sync.shown_report(report)
    assert shown["by_source"] == {
        "~/a/ledger/README.md": 1,
        "~/b/ledger/README.md": 2,
        "shop/README.md": 3,
    }
    assert "project_roots" not in shown and "unresolved_drawers" not in shown
    assert f"{one}/README.md" in report["by_source"]  # the report itself is as it was


def test_a_file_in_no_project_and_one_written_in_two_ways(home):
    root = str(home / "p")
    away = str(home / "q" / "x.md")
    report = _report(
        by_source={f"{root}/a.md": 1, f"{root}/./a.md": 2, away: 4}, project_roots=[root]
    )
    assert sync.shown_report(report)["by_source"] == {"a.md": 3, "~/q/x.md": 4}
    assert sync.shown_report({"scanned": 0}) == {"scanned": 0}


def test_a_root_that_holds_the_home_folder(home):
    """From there the path names the home folder too."""
    for root in (Path(home.anchor), home.parent, home):
        report = _report(by_source={f"{home}/q/x.md": 4}, project_roots=[str(root)])
        assert sync.shown_report(report)["by_source"] == {"~/q/x.md": 4}
        report["project_roots"].append(str(home / "p"))
        report["by_source"] = {f"{home}/q/x.md": 4, f"{home}/p/a.md": 1}
        assert sync.shown_report(report)["by_source"] == {"~/q/x.md": 4, "p/a.md": 1}


def test_a_project_that_was_mined_through_a_link(home):
    (home / "p").mkdir()
    (home / "link").symlink_to(home / "p", target_is_directory=True)
    report = _report(by_source={f"{home}/link/a.md": 1}, project_roots=[str(home / "p")])
    assert sync.shown_report(report)["by_source"] == {"a.md": 1}


def test_a_folder_inside_another_project(home):
    outer, inner = str(home / "p"), str(home / "p" / "sub")
    report = _report(
        by_source={f"{outer}/a.md": 1, f"{inner}/a.md": 2}, project_roots=[outer, inner]
    )
    assert sync.shown_report(report)["by_source"] == {"p/a.md": 1, "sub/a.md": 2}


@pytest.mark.parametrize("door", ["terminal", "daemon"])
def test_the_sync_of_the_terminal(mined, door, monkeypatch, capsys):
    palace = str(mcp_server._config.palace_path)
    if door == "daemon":
        payload = {"palace_path": palace, "dir": str(mined), "wing": "ledger", "dry_run": True}
        service.run_sync(payload)
    else:
        _run("--palace", palace, "sync", str(mined), "--dry-run", "--direct", "--wing", "ledger")
    printed = capsys.readouterr().out
    listed = [line for line in printed.splitlines() if ".md" in line]
    assert len(listed) == 3 and "acme-bank" not in "".join(listed)
    assert "  Palace:   ~/.mempalace/palace\n" in printed and "maria" not in printed
    assert "  Project:  ~/clients/acme-bank/ledger\n" in printed


def _run(*arguments):
    from mempalace import cli

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("sys.argv", ["mempalace", *arguments])
        cli.main()


def test_the_sync_of_the_terminal_through_a_hub(mined, monkeypatch, capsys):
    from mempalace import cli

    failed = {"success": False, "error": f"cannot read {mined}/x"}
    answer = {"result": {"content": [{"type": "text", "text": json.dumps(failed)}]}}
    hub = SimpleNamespace(
        read_only=False,
        healthy=lambda: True,
        base_url="http://127.0.0.1:1",
        pid=7,
        call_tool=lambda *_a, **_k: answer,
    )
    monkeypatch.setattr(cli.HubClient, "discover", lambda *_a, **_k: hub)
    args = SimpleNamespace(dir=str(mined), root=[], wing=None, dry_run=True)
    with pytest.raises(SystemExit):
        cli._forward_sync_to_hub(args, str(mcp_server._config.palace_path))
    printed = capsys.readouterr()
    assert "  Palace:   ~/.mempalace/palace\n" in printed.out
    assert "  Project:  ~/clients/acme-bank/ledger\n" in printed.out
    assert "cannot read ~/clients/acme-bank/ledger/x" in printed.err
    assert "maria" not in printed.out + printed.err


@pytest.mark.parametrize(
    "door, state",
    [
        ("terminal", "absent"),
        ("terminal", "empty"),
        ("terminal", "unknown"),
        ("daemon", "absent"),
        ("daemon", "empty"),
    ],
)
def test_a_sync_of_the_terminal_with_no_palace(home, door, state, monkeypatch, capsys):
    palace = home / ".mempalace" / "palace"
    if state != "absent":
        palace.mkdir(parents=True)
    if state == "unknown":
        fails = _raises(OSError(f"no backend at {palace}"))
        monkeypatch.setattr("mempalace.palace.resolve_backend_name", fails)
    if door == "daemon":
        service.run_sync({"palace_path": str(palace), "dry_run": True})
    else:
        _run("--palace", str(palace), "sync", "--dry-run", "--direct")
    said = "".join(capsys.readouterr())
    assert "~/.mempalace/palace" in said and "maria" not in said


@pytest.mark.parametrize("command", ["sync --dry-run --direct", "compress --dry-run"])
def test_a_command_of_the_terminal_that_cannot_open_the_palace(mined, command, monkeypatch, capsys):
    palace = str(mcp_server._config.palace_path)
    refused = _raises(HNSWReplayIncompleteError(f"cannot replay {palace}/segment"))
    monkeypatch.setattr("mempalace.backends.chroma.ChromaBackend.get_collection", refused)
    with pytest.raises(SystemExit):
        _run("--palace", palace, *command.split())
    printed = "".join(capsys.readouterr())
    assert "~/.mempalace/palace/segment" in printed and "maria" not in printed


WHY = {
    "absent": (None, "No palace found at"),
    "empty": (None, "exists but has no"),
    "other": (BackendMismatchError, "Backend mismatch at"),
    "unknown": (KeyError, "Unknown backend selected for"),
    "new": (CollectionNotInitializedError, "is initialized but empty"),
    "gone": (PalaceNotFoundError, "No palace found at"),
    "model": (EmbedderIdentityRecordError, "mempalace: see"),
    "broken": (OSError, "Error opening palace at"),
}


@pytest.mark.parametrize("state", WHY)
def test_why_a_command_did_not_open_the_palace(home, state, monkeypatch, capsys):
    from mempalace import palace as ops

    palace = home / ".mempalace" / "palace"
    if state != "absent":
        palace.mkdir(parents=True)
    error, says = WHY[state]
    fails = _raises(error(f"see {palace}/x")) if error else None
    if state in ("other", "unknown"):
        monkeypatch.setattr(ops, "resolve_backend_name", fails)
    elif fails:
        monkeypatch.setattr(ops, "resolve_backend_name", lambda *_: "chroma")
        monkeypatch.setattr(ops, "detect_backend_for_path", lambda *_: "chroma")
    told = []
    for out in (None, told.append):
        assert ops._open_collection_or_explain(str(palace), opener=fails, out=out) is None
    printed = "".join(capsys.readouterr())
    for said in (printed, "".join(told)):
        assert says in said and "~/.mempalace/palace" in said and "maria" not in said


# ── The layers ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", ["refused", "held"])
def test_a_layer_that_cannot_open_the_palace(mined, kind, monkeypatch, capsys):
    from mempalace.palace import MineAlreadyRunning

    palace = str(mcp_server._config.palace_path)
    fails = {"refused": HNSWReplayIncompleteError, "held": MineAlreadyRunning}[kind]
    monkeypatch.setattr(layers, "_open_for_read", _raises(fails(f"see {palace}/x")))
    monkeypatch.setattr(layers, "_open_recent_reader", lambda *_: None)
    stack = layers.MemoryStack(palace_path=palace)
    for text in (stack.recall(wing="ledger"), json.dumps(stack.status()) + capsys.readouterr().err):
        assert "see ~/.mempalace/palace/x" in text and "maria" not in text


def test_a_layer_whose_reading_fails(mined, monkeypatch, capsys):
    palace = str(mcp_server._config.palace_path)
    fails = _raises(OSError(f"cannot read {palace}/x"))
    for reader in ("_get_drawer_rows", "_query_drawer_rows"):
        monkeypatch.setattr(layers, reader, fails)
    monkeypatch.setattr(layers, "_keyword_hits", lambda *_: None)
    stack = layers.MemoryStack(palace_path=palace)
    assert stack.l3.search_raw("lantern") == []
    said = [stack.recall(wing="ledger"), stack.search("lantern"), capsys.readouterr().err]
    assert all("cannot read ~/.mempalace/palace/x" in text for text in said), said
    assert "maria" not in "".join(said)


def test_the_status_of_the_layers(mined, home):
    identity = home / ".mempalace" / "identity.txt"
    identity.write_text("I am Atlas.")
    stack = layers.MemoryStack(str(mcp_server._config.palace_path), str(identity))
    status = stack.status()
    assert status["palace_path"] == "~/.mempalace/palace" and status["total_drawers"] > 0
    assert status["L0_identity"]["path"] == "~/.mempalace/identity.txt"
    assert status["L0_identity"]["exists"] is True


# ── Pictures ─────────────────────────────────────────────────────────────


def test_the_metadata_of_a_drawer(home):
    path = str(home / "clients" / "a.png")
    stored = {"source_file": path, "source_path": path, "wing": "w"}
    shown = mcp_server._response_safe_meta(stored)
    assert shown["source_file"] == shown["source_path"] == "a.png"
    assert stored["source_path"] == path


def _found_with_media(monkeypatch, notes, picture):
    """What a search answers that finds the text ``notes`` and the picture, given as metadata."""
    from mempalace.searcher import media_search

    class Rows:
        distance_metric = "cosine"

        def __init__(self, record, metadata):
            self.answer = {
                "ids": [[record]],
                "documents": [["a text"]],
                "metadatas": [[metadata]],
                "distances": [[0.1]],
            }

        def count(self):
            return 1

        def query(self, **_):
            return self.answer

    stores = {None: Rows("d1", notes), "mempalace_assets": Rows("media_1", picture)}
    monkeypatch.setattr(
        media_search, "get_collection", lambda *_a, collection_name, **_k: stores[collection_name]
    )
    monkeypatch.setattr(media_search, "resolve_backend_name", lambda *_: "sqlite_exact")
    monkeypatch.setattr(
        media_search, "MempalaceConfig", lambda: SimpleNamespace(embedding_model="embeddinggemma2")
    )
    monkeypatch.setattr(searcher, "build_where_filter", lambda *_a, **_k: {})
    monkeypatch.setattr(
        embedding,
        "get_embedding_function",
        lambda: SimpleNamespace(embed_query=lambda texts: [[1.0]]),
    )
    return media_search.search_with_media("lantern", "p", include_media=True)


def _of_file(path, **more):
    return {"source_file": str(path), "source_path": str(path), **more}


def test_a_picture_and_a_text_of_windows(home, monkeypatch):
    found = _found_with_media(monkeypatch, _of_file(WINDOWS), _of_file(COPY))
    by_type = {hit["result_type"]: hit for hit in found["results"]}
    assert by_type["text"]["source_file"] == "plan.md"
    assert by_type["asset"]["source_file"] == by_type["asset"]["title"] == "copy.md"


def test_a_picture_can_still_be_opened(home, monkeypatch, capsys):
    """Its path is all that an agent has of it, so it stays, from the home folder on."""
    picture = home / "clients" / "a.png"
    picture.parent.mkdir()
    picture.write_bytes(b"x")
    notes = _of_file(home / "clients" / "notes.md", title="a.png")
    result = _found_with_media(monkeypatch, notes, _of_file(picture, title="a.png"))
    by_type = {hit["result_type"]: hit for hit in result["results"]}
    assert by_type["asset"]["path"] == os.path.join("~", "clients", "a.png")
    assert by_type["asset"]["available"] is True
    assert "path" not in by_type["text"] and by_type["text"]["source_file"] == "notes.md"
    assert "source_path" not in json.dumps(result) and "maria" not in json.dumps(result)
    monkeypatch.setattr(searcher, "search_memories", lambda *_a, **_k: result)
    searcher.search("lantern", "p", include_media=True)
    printed = capsys.readouterr().out
    assert os.path.join("~", "clients", "a.png") in printed and "maria" not in printed
