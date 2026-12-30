"""What an answer or a log line says about this machine: an address is its scheme, host and port, a path
begins with ``~`` or at the project, and the machine itself is not named.
"""

import json
import logging
import os
import platform
import socket
from pathlib import Path

import pytest

from mempalace import _net, embedding, mcp_server, paths, searcher, service, sync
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
            unnamed: {"reachable": False, "last_error": f"{unnamed}/sync/ops?after=0: timed out"},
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
    from types import SimpleNamespace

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


def test_a_search_that_cannot_open_the_index(mined, monkeypatch, home):
    said = {
        "error": f"no index in {home}/work/palace",
        "details": f"{home}/work/palace/chroma.sqlite3 is damaged",
        "vector_disabled_reason": f"see {home}/work/palace",
    }
    monkeypatch.setattr(mcp_server, "search_memories", lambda *_a, **_k: dict(said))
    answer = _result(_ask("mempalace_search", query="lantern"))
    assert str(home) not in str(answer)
    assert {k: answer[k] for k in said} == {k: v.replace(str(home), "~") for k, v in said.items()}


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
        service.run_sync({"palace_path": palace, "wing": "ledger", "dry_run": True})
    else:
        from mempalace import cli

        monkeypatch.setattr(
            "sys.argv",
            ["mempalace", "--palace", palace, "sync", "--dry-run", "--direct", "--wing", "ledger"],
        )
        cli.main()
    lines = capsys.readouterr().out.splitlines()
    listed = [line for line in lines if ".md" in line]
    assert len(listed) == 3 and "acme-bank" not in "".join(listed)


# ── Pictures ─────────────────────────────────────────────────────────────


def test_the_metadata_of_a_drawer(home):
    path = str(home / "clients" / "a.png")
    stored = {"source_file": path, "source_path": path, "wing": "w"}
    shown = mcp_server._response_safe_meta(stored)
    assert shown["source_file"] == shown["source_path"] == "a.png"
    assert stored["source_path"] == path


def test_a_picture_can_still_be_opened(home, monkeypatch, capsys):
    """Its path is all that an agent has of it, so it stays, from the home folder on."""
    from types import SimpleNamespace

    from mempalace.searcher import media_search

    picture = home / "clients" / "a.png"
    picture.parent.mkdir()
    picture.write_bytes(b"x")
    notes = str(home / "clients" / "notes.md")

    class Rows:
        distance_metric = "cosine"

        def __init__(self, record, path):
            self.answer = {
                "ids": [[record]],
                "documents": [["a text"]],
                "metadatas": [[{"source_file": path, "source_path": path, "title": "a.png"}]],
                "distances": [[0.1]],
            }

        def count(self):
            return 1

        def query(self, **_):
            return self.answer

    stores = {None: Rows("d1", notes), "mempalace_assets": Rows("media_1", str(picture))}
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
    result = media_search.search_with_media("lantern", "p", include_media=True)
    by_type = {hit["result_type"]: hit for hit in result["results"]}
    assert by_type["asset"]["path"] == os.path.join("~", "clients", "a.png")
    assert by_type["asset"]["available"] is True
    assert "path" not in by_type["text"] and by_type["text"]["source_file"] == "notes.md"
    assert "source_path" not in json.dumps(result) and "maria" not in json.dumps(result)
    monkeypatch.setattr(searcher, "search_memories", lambda *_a, **_k: result)
    searcher.search("lantern", "p", include_media=True)
    printed = capsys.readouterr().out
    assert os.path.join("~", "clients", "a.png") in printed and "maria" not in printed
