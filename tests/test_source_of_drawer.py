"""``source_of_drawer``: the file a drawer came from, named by the drawer. A result shows only the
name of a file, and two projects have a ``README.md`` each.
"""

import json
import re

import pytest

from mempalace import mcp_light_server as light, mcp_server, wal
from mempalace.config import MempalaceConfig
from mempalace.knowledge_graph import KnowledgeGraph
from mempalace.query_parser import QueryParseError, parse_exec_input, parse_query_input
from mempalace.tool_capabilities import TOOL_ARGUMENTS

ONE, TWO = "/srv/one/README.md", "/srv/two/README.md"


@pytest.fixture
def served(tmp_path, monkeypatch):
    """A server on an empty palace, and its write-ahead log."""
    from mempalace.palace_graph import invalidate_graph_cache

    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(tmp_path / "palace"))
    monkeypatch.setattr(wal, "_WAL_FILE", tmp_path / "wal" / "write_log.jsonl")
    monkeypatch.setattr(wal, "_WAL_INITIALIZED_DIR", None)
    kg = KnowledgeGraph(db_path=str(tmp_path / "kg.sqlite3"))
    for name, value in (
        ("_config", MempalaceConfig(config_dir=str(tmp_path / "settings"))),
        ("_get_kg", lambda *a, **k: kg),
        ("_taxonomy_cache", None),
        ("_logstream_by_path", {}),
    ):
        monkeypatch.setattr(mcp_server, name, value)
    invalidate_graph_cache()
    yield wal._WAL_FILE
    kg.close()


def _answer(name, arguments, door=None):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    call = {**request, "params": {"name": name, "arguments": arguments}}
    return (door or mcp_server.handle_request)(call)


def _ask(name, door=None, **arguments):
    answer = _answer(name, arguments, door)
    assert "error" not in answer, answer
    return json.loads(answer["result"]["content"][0]["text"])


def _add(content, wing="one", source=None):
    arguments = {"wing": wing, "room": "general", "content": content}
    if source:
        arguments["source_file"] = source
    return _ask("mempalace_add_drawer", **arguments)["drawer_id"]


@pytest.fixture
def ids(served):
    """Two files with one name, one of them with drawers in two wings, and three with no file."""
    given = {
        "one": _add("The harbour lantern was moved.", source=ONE),
        "one again": _add("The harbour lantern was lit.", wing="other", source=ONE),
        "two": _add("The harbour lantern was sold.", wing="two", source=TWO),
        "by hand": _add("The harbour lantern, by hand."),
        "by hand too": _add("The harbour lantern, by another hand.", wing="two"),
        "long": _add("The harbour lantern again. " * 200, wing="long", source="/srv/long.md"),
    }
    given["diary"] = _ask(
        "mempalace_diary_write", agent_name="claude", entry="The harbour lantern.", wing="one"
    )["entry_id"]
    return given


def _left(ids):
    """Which of the drawers are still there."""
    return {k for k, v in ids.items() if "error" not in _ask("mempalace_get_drawer", drawer_id=v)}


# ── Search ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("strategy", ["vector", "union", "lexical", "no vectors"])
def test_a_search_in_the_file_of_a_drawer(ids, strategy, monkeypatch):
    if strategy == "no vectors":
        monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
        monkeypatch.setattr(mcp_server, "_vector_disabled", True)
        # An index that is out of step can crash the process when it is opened.
        monkeypatch.setattr(mcp_server, "_get_collection", lambda *a, **k: 1 / 0)
        strategy = "vector"
    asked = {"query": "harbour lantern", "limit": 50, "candidate_strategy": strategy}
    found = _ask("mempalace_search", source_of_drawer=ids["one"], **asked)
    assert {hit["drawer_id"] for hit in found["results"]} == {ids["one"], ids["one again"]}
    assert found["filters"]["source_of_drawer"] == ids["one"]
    assert "source_file" not in found["filters"] and "/srv" not in json.dumps(found)
    # With a wing, which is the choice of who asks.
    found = _ask("mempalace_search", source_of_drawer=ids["one"], wing="other", **asked)
    assert [hit["drawer_id"] for hit in found["results"]] == [ids["one again"]]


def test_what_a_result_gives_back_can_be_asked(ids):
    hits = _ask("mempalace_search", query="harbour lantern sold", limit=50)["results"]
    hit = next(hit for hit in hits if hit["text"].endswith("sold."))
    found = _ask("mempalace_search", query="lantern", source_of_drawer=hit["drawer_id"])
    assert [h["text"] for h in found["results"]] == [hit["text"]]


def test_a_drawer_in_chunks(ids):
    """By its own id, and by that of one of its chunks."""
    record = _ask("mempalace_get_drawer", drawer_id=ids["long"])
    assert len(record["chunk_ids"]) > 1
    for drawer in (ids["long"], record["chunk_ids"][1]):
        found = _ask("mempalace_search", query="lantern", limit=50, source_of_drawer=drawer)
        assert {hit["drawer_id"] for hit in found["results"]} == {ids["long"]}
        preview = _ask("mempalace_delete_by_source", source_of_drawer=drawer)
        assert preview["by_wing"] == {"long": len(record["chunk_ids"])}


def test_a_backend_with_no_shortcut(ids, monkeypatch):
    monkeypatch.setattr(mcp_server, "_sqlite_logical_drawer_record", lambda drawer_id: None)
    for name in ("one", "long"):
        assert _ask("mempalace_search", query="lantern", source_of_drawer=ids[name])["results"]


def test_a_path_is_matched_as_it_was_stored(served):
    """Also one that ends in a space, which the filter of a caller would lose."""
    drawer = _add("The harbour lantern.", source="/srv/odd ")
    found = _ask("mempalace_search", query="lantern", source_of_drawer=drawer)
    assert [hit["drawer_id"] for hit in found["results"]] == [drawer]


NOT_ONE = {
    "a drawer filed by hand": ("by hand", "no source file"),
    "a diary entry": ("diary", "no source file"),
    "an unknown drawer": ("drawer_nowhere", "Drawer not found: drawer_nowhere"),
    "a path": (ONE, f"Drawer not found: {ONE}"),
}


@pytest.mark.parametrize("case", NOT_ONE)
def test_a_drawer_with_no_file_is_refused(ids, case):
    """As a filter its empty source would match every drawer filed by hand, in every wing."""
    drawer, why = NOT_ONE[case]
    drawer = ids.get(drawer, drawer)
    found = _ask("mempalace_search", query="lantern", source_of_drawer=drawer)
    assert why in found["error"] and "results" not in found
    for more in ({}, {"dry_run": False}, {"dry_run": False, "confirm": "x"}):
        answer = _ask("mempalace_delete_by_source", source_of_drawer=drawer, **more)
        assert answer["success"] is False and why in answer["error"]
    assert _left(ids) == set(ids)


def test_an_unknown_drawer_is_refused_when_the_index_is_unsafe(ids, monkeypatch):
    """Opening one that is out of step with the database can crash the process."""

    def off():
        mcp_server._vector_disabled = True

    monkeypatch.setattr(mcp_server, "_vector_disabled", False)
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", off)
    monkeypatch.setattr(mcp_server, "_get_collection", lambda *a, **k: 1 / 0)
    found = _ask("mempalace_search", query="lantern", source_of_drawer="drawer_nowhere")
    assert "Drawer not found" in found["error"]


def test_one_of_the_two_not_both(ids):
    both = {"source_file": ONE, "source_of_drawer": ids["two"]}
    assert "not both" in _ask("mempalace_search", query="lantern", **both)["error"]
    for dry_run in (True, False):
        answer = _ask("mempalace_delete_by_source", dry_run=dry_run, **both)
        assert answer["success"] is False and "not both" in answer["error"]
    assert _left(ids) == set(ids)


def test_an_empty_one(ids):
    """Some clients fill in what they leave out. For a search that is no filter, as with the others."""
    for empty in ("", "  ", None):
        assert len(_ask("mempalace_search", query="lantern", source_of_drawer=empty)["results"]) > 2
        found = _ask("mempalace_search", query="lantern", source_file=ONE, source_of_drawer=empty)
        assert len(found["results"]) == 2
        answer = _ask("mempalace_delete_by_source", source_of_drawer=empty, dry_run=False)
        assert answer["success"] is False and "non-empty" in answer["error"]
    assert _left(ids) == set(ids)


def test_spaces_around_an_id(ids):
    asked = {"source_of_drawer": f" {ids['one']}\n"}
    assert len(_ask("mempalace_search", query="lantern", **asked)["results"]) == 2
    preview = _ask("mempalace_delete_by_source", **asked)
    assert (preview["match_count"], preview["source_of_drawer"]) == (2, ids["one"])


def test_a_search_that_fails(ids):
    asked = {"query": "lantern", "since": "no date", "source_of_drawer": ids["one"]}
    answer = _ask("mempalace_search", **asked)
    assert "since" in answer["error"] and "/srv" not in json.dumps(answer)


def test_a_search_for_the_terminal(ids):
    asked = {"query": "lantern", "cli_compatible": True, "source_of_drawer": ids["one"]}
    assert "does not support source_of_drawer" in _ask("mempalace_search", **asked)["error"]


def test_with_no_palace(served):
    for name, more in (("mempalace_search", {"query": "x"}), ("mempalace_delete_by_source", {})):
        assert "database missing" in _ask(name, source_of_drawer="drawer_x", **more)["error"]


# ── Delete ───────────────────────────────────────────────────────────────


def test_the_dry_run_and_then_the_delete(ids, served, caplog):
    caplog.set_level("INFO")
    preview = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"])
    assert preview["dry_run"] is True and preview["match_count"] == 2
    assert preview["by_wing"] == {"one": 1, "other": 1}
    assert preview["source_of_drawer"] == ids["one"] and preview["source_file"] == "README.md"
    assert preview["confirm"] in preview["hint"] and _left(ids) == set(ids)
    done = _ask(
        "mempalace_delete_by_source",
        source_of_drawer=ids["one"],
        dry_run=False,
        confirm=preview["confirm"],
    )
    assert (done["deleted"], done["source_of_drawer"]) == (2, ids["one"])
    assert done["source_file"] == "README.md" and "/srv" not in json.dumps([preview, done])
    assert _left(ids) == set(ids) - {"one", "one again"}
    line = next(
        entry
        for entry in map(json.loads, served.read_text().splitlines())
        if entry["operation"] == "delete_by_source"
    )
    assert line["params"]["source_of_drawer"] == ids["one"] and "/srv" not in json.dumps(line)
    assert f"from source: {ids['one']}" in caplog.text and "/srv" not in caplog.text
    again = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"], dry_run=False)
    assert again["success"] is False and "not found" in again["error"]


def test_a_delete_with_no_dry_run_before_it(ids):
    answer = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"], dry_run=False)
    assert answer["success"] is False and "dry run" in answer["error"]
    # The refusal is no way around it.
    preview = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"])
    assert preview["confirm"] not in json.dumps(answer) and _left(ids) == set(ids)


def _refused_after_a_change(ids, change):
    preview = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"])
    change()
    before = _left(ids)
    answer = _ask(
        "mempalace_delete_by_source",
        source_of_drawer=ids["one"],
        dry_run=False,
        confirm=preview["confirm"],
    )
    assert answer["success"] is False and "changed since" in answer["error"], answer
    assert _left(ids) == before


def test_one_more_drawer_since_the_dry_run(ids):
    _refused_after_a_change(ids, lambda: _add("One more lantern.", source=ONE))


def test_another_file_since_the_dry_run(ids):
    """As many drawers, but not the ones that were shown."""

    def move():
        col = mcp_server._get_collection()
        for name, source in (("one", TWO), ("two", ONE)):
            meta = col.get(ids=[ids[name]], include=["metadatas"])["metadatas"][0]
            col.update(ids=[ids[name]], metadatas=[{**meta, "source_file": source}])

    _refused_after_a_change(ids, move)


def test_the_sign_of_another_file(ids):
    other = _ask("mempalace_delete_by_source", source_of_drawer=ids["two"])["confirm"]
    asked = {"source_of_drawer": ids["one"], "dry_run": False, "confirm": other}
    assert "changed since" in _ask("mempalace_delete_by_source", **asked)["error"]
    assert _left(ids) == set(ids)


def test_a_delete_by_path_is_as_it_was(ids, served):
    """No sign is asked for, since who gives the path has named the file. One that is given is read."""
    wrong = {"source_file": ONE, "dry_run": False, "confirm": "0" * 16}
    assert _ask("mempalace_delete_by_source", **wrong)["success"] is False
    assert _left(ids) == set(ids)
    done = _ask("mempalace_delete_by_source", source_file=ONE, dry_run=False)
    assert (done["deleted"], done["source_file"]) == (2, ONE) and "source_of_drawer" not in done
    assert ONE in served.read_text()


def test_an_empty_sign_is_no_sign(ids):
    for empty in ("", "  ", None):
        asked = {"dry_run": False, "confirm": empty}
        answer = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"], **asked)
        assert "needs the confirm value" in answer["error"]
        assert _ask("mempalace_delete_by_source", source_file="/nowhere", **asked)["deleted"] == 0
    assert _left(ids) == set(ids)


def test_the_sign_of_a_path_that_is_no_text():
    """A file name is bytes, and Python holds the ones that are not UTF-8 as lone surrogates."""
    assert mcp_server._delete_sign("/srv/\udce9.md", 1) != mcp_server._delete_sign("/srv/e.md", 1)


def test_the_sign_passes_the_gates_of_the_secrets(ids):
    """It is a hash, and those can look like a token to the detector."""
    for name in ("one", "two", "long"):
        sign = _ask("mempalace_delete_by_source", source_of_drawer=ids[name])["confirm"]
        assert re.fullmatch("[0-9a-f]{16}", sign)
    assert mcp_server.validate_tool_arguments(
        "mempalace_delete_by_source", {"confirm": sign, "source_of_drawer": ids["one"]}
    ) == {"confirm": sign, "source_of_drawer": ids["one"]}


def test_a_secret_in_a_path_is_not_shown_and_can_be_deleted(served, monkeypatch):
    """A drawer from before the gates: the path that a caller could give is not the stored one."""
    value = "hunter-" + "x9Kq2mZ7"
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    drawer = _add("The harbour lantern.", source=f"/srv/password={value}/notes.md")
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")
    preview = _ask("mempalace_delete_by_source", source_of_drawer=drawer)
    asked = {"source_of_drawer": drawer, "dry_run": False, "confirm": preview["confirm"]}
    done = _ask("mempalace_delete_by_source", **asked)
    assert done["deleted"] == 1 and value not in json.dumps([preview, done]) + served.read_text()


# ── A label in place of a file ───────────────────────────────────────────


LABELS = [
    "notes.md",
    "hermes-session:unknown",
    "docs/notes.md",
    "~/notes.md",
    "https://example.com/x",
]


@pytest.fixture
def labelled(served, monkeypatch):
    """Drawers filed by hand under one label, in three wings that have nothing to do with each other.
    ``wing_api`` is also what the wing ``api`` finds, as the older spelling of its name.

    They are from before names were hidden: since then ``~/`` in a path is the home folder."""

    def file(label):
        with monkeypatch.context() as before:
            before.setenv("MEMPALACE_REDACT_PERSONAL", "0")
            return {
                "one": _add("The harbour lantern was moved.", wing="api", source=label),
                "one too": _add("The harbour lantern was lit.", wing="api", source=label),
                "two": _add("The harbour lantern was sold.", wing="two", source=label),
                "all": _add("The harbour lantern was lost.", wing="wing_api", source=label),
            }

    return file


@pytest.mark.parametrize("label", LABELS)
def test_a_label_is_one_wing_s(labelled, label):
    """Any two projects can have used it, so what it names is not one file wherever it is."""
    ids = labelled(label)
    asked = {"query": "harbour lantern", "limit": 50}
    for drawer, its in (("one", {"one", "one too"}), ("two", {"two"}), ("all", {"all"})):
        found = _ask("mempalace_search", source_of_drawer=ids[drawer], **asked)
        assert {hit["drawer_id"] for hit in found["results"]} == {ids[name] for name in its}
        preview = _ask("mempalace_delete_by_source", source_of_drawer=ids[drawer])
        wing = {"one": "api", "two": "two", "all": "wing_api"}[drawer]
        assert preview["by_wing"] == {wing: len(its)} and preview["match_count"] == len(its)
        # Which wing that is, since who asks has not named one.
        assert found["filters"]["wing"] == wing and preview["wing"] == wing
        assert "a label" in preview["hint"]
    # By the label itself, or with a wing, it is the choice of who asks.
    found = _ask("mempalace_search", source_of_drawer=ids["one"], wing="two", **asked)
    assert [hit["drawer_id"] for hit in found["results"]] == [ids["two"]]
    # Where names are hidden, one with ``~/`` is a file of the home folder, and no label.
    count = 0 if label.startswith("~/") else 4
    assert len(_ask("mempalace_search", source_file=label, **asked)["results"]) == count
    assert _ask("mempalace_delete_by_source", source_file=label)["match_count"] == count


def test_a_label_with_no_vectors(labelled, monkeypatch):
    ids = labelled("notes.md")
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
    monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    found = _ask("mempalace_search", query="harbour lantern", source_of_drawer=ids["two"])
    assert [hit["drawer_id"] for hit in found["results"]] == [ids["two"]]
    assert found["filters"]["wing"] == "two"


@pytest.mark.parametrize(
    "path", ["/srv/README.md", "C:\\srv\\README.md", "\\\\nas\\srv\\README.md"]
)
def test_a_path_is_one_file_in_every_wing(labelled, path):
    """Also one of another system: a palace can be moved."""
    ids = labelled(path)
    found = _ask("mempalace_search", query="harbour lantern", limit=50, source_of_drawer=ids["one"])
    assert len(found["results"]) == 4 and found["filters"]["wing"] is None
    preview = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"])
    assert preview["match_count"] == 4 and "wing" not in preview and "label" not in preview["hint"]


def test_a_label_in_no_wing_is_refused(labelled):
    """Nothing then says which of the drawers with that label belong together."""
    ids = labelled("notes.md")
    col = mcp_server._get_collection()
    meta = col.get(ids=[ids["one"]], include=["metadatas"])["metadatas"][0]
    text = "The harbour lantern."
    col.upsert(ids=["bare"], documents=[text], metadatas=[{**meta, "wing": ""}])
    for name, more in (("mempalace_search", {"query": "x"}), ("mempalace_delete_by_source", {})):
        assert "no source file" in _ask(name, source_of_drawer="bare", **more)["error"]


def _delete(drawer, **more):
    sign = _ask("mempalace_delete_by_source", source_of_drawer=drawer)["confirm"]
    asked = {"source_of_drawer": drawer, "dry_run": False, "confirm": sign, **more}
    return _ask("mempalace_delete_by_source", **asked)


def test_a_delete_by_a_label_keeps_to_its_wing(labelled):
    ids = labelled("notes.md")
    done = _delete(ids["one"])
    assert (done["deleted"], done["wing"]) == (2, "api")
    assert _left(ids) == {"two", "all"}


def test_the_sign_of_a_label_in_another_wing(labelled):
    """As many drawers under the same label, but not the ones that were shown."""
    ids = labelled("notes.md")
    other = _ask("mempalace_delete_by_source", source_of_drawer=ids["all"])["confirm"]
    assert "changed since" in _delete(ids["two"], confirm=other)["error"]
    assert _left(ids) == set(ids)


def test_what_a_delete_by_a_label_takes_along(labelled):
    """The earlier texts and the summaries of its own drawers, also of one in chunks and of one that
    was in another wing then, and of no other drawer with that label."""
    from mempalace.palace import get_aaak_collection
    from mempalace.revisions import load_drawer_revisions

    ids = labelled("notes.md")
    ids["long"] = _add("The harbour lantern again. " * 200, wing="api", source="notes.md")
    ids["came"] = _add("The harbour lantern came.", wing="two", source="notes.md")
    for name in ("one", "two", "long", "came"):
        text = "A newer text. " * (400 if name == "long" else 1)
        _ask("mempalace_update_drawer", drawer_id=ids[name], content=f"{name}: {text}")
    _ask("mempalace_update_drawer", drawer_id=ids["came"], wing="api")
    palace = mcp_server._config.palace_path
    get_aaak_collection(palace, create=True).upsert(
        ids=[ids["one"], ids["two"]],
        documents=["SUMMARY", "SUMMARY"],
        metadatas=[{"kind": "aaak", "source_file": "notes.md"}] * 2,
    )
    preview = _ask("mempalace_delete_by_source", source_of_drawer=ids["one"])
    assert preview["revision_match_count"] == 3 and "3 earlier text" in preview["hint"]
    assert _delete(ids["one"])["revisions_deleted"] == 3
    assert {row["drawer_id"] for row in load_drawer_revisions(palace)} == {ids["two"]}
    assert get_aaak_collection(palace, create=False).get(include=[])["ids"] == [ids["two"]]
    assert _left(ids) == {"two", "all"}


# ── The light server ─────────────────────────────────────────────────────


def test_the_words_of_a_command():
    # An id or a sign of digits only is still text.
    for text in (
        "FIND lantern SOURCE_OF_DRAWER 0123 LIMIT 3",
        "FIND lantern source_of_drawer:0123 LIMIT 3",
    ):
        target, params = parse_query_input(text)
        assert (target, params) == (
            "search",
            {"query": "lantern", "source_of_drawer": "0123", "limit": 3},
        )
    delete = {"source_of_drawer": "0123", "dry_run": True}
    assert parse_exec_input("DELETE SOURCE_OF_DRAWER 0123") == ("delete_by_source", delete)
    delete = {**delete, "dry_run": False}
    assert parse_exec_input("DELETE SOURCE_OF_DRAWER 0123 COMMIT") == ("delete_by_source", delete)
    given = parse_exec_input("DELETE SOURCE_OF_DRAWER 0123 commit 12e4567890123456")
    assert given == ("delete_by_source", {**delete, "confirm": "12e4567890123456"})
    # A path in the old form keeps its meaning.
    old = parse_exec_input("DELETE SOURCE /a/b COMMIT 1234567890123456")
    assert old == (
        "delete_by_source",
        {"source_file": "/a/b", "dry_run": False, "confirm": "1234567890123456"},
    )
    with pytest.raises(QueryParseError, match="drawer_id"):
        parse_exec_input("DELETE SOURCE_OF_DRAWER")


@pytest.mark.parametrize("door", [light.handle_light_request, light.dispatch_light_stdio_request])
def test_the_light_server(ids, door):
    asked = {"target": "search", "query": "lantern", "source_of_drawer": ids["one"]}
    for arguments in (asked, {"query": f"FIND lantern SOURCE_OF_DRAWER {ids['one']}"}):
        found = _ask("palace_query", door, **arguments)
        assert {hit["drawer_id"] for hit in found["results"]} == {ids["one"], ids["one again"]}
        assert "/srv" not in json.dumps(found)
    preview = _ask("palace_exec", door, command=f"DELETE SOURCE_OF_DRAWER {ids['one']}")
    assert preview["dry_run"] is True and preview["match_count"] == 2
    structured = {"action": "delete_by_source", "source_of_drawer": ids["one"], "dry_run": False}
    assert _ask("palace_exec", door, **structured)["success"] is False
    command = f"DELETE SOURCE_OF_DRAWER {ids['one']} COMMIT {preview['confirm']}"
    assert _ask("palace_exec", door, command=command)["deleted"] == 2


def test_the_light_tools_list_the_arguments():
    query, execute = (
        light.LIGHT_TOOLS[name]["input_schema"] for name in ("palace_query", "palace_exec")
    )
    assert "source_of_drawer" in query["properties"]
    assert {"source_of_drawer", "confirm", "dry_run"} <= set(execute["properties"])


# ── A hub ────────────────────────────────────────────────────────────────


class _Hub:
    """A hub that lists the tools of this version, less some of their arguments."""

    base_url = "http://127.0.0.1:9"
    info = {}

    def __init__(self, *unknown):
        self.unknown, self.calls = set(unknown), []

    def post(self, request, **_):
        if request["method"] == "tools/list":
            tools = [
                {
                    "name": name,
                    "inputSchema": {
                        "properties": {
                            k: v
                            for k, v in tool["input_schema"].get("properties", {}).items()
                            if k not in self.unknown
                        }
                    },
                }
                for name, tool in mcp_server.TOOLS.items()
            ]
            return {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}
        self.calls.append(request["params"])
        content = [{"type": "text", "text": json.dumps({"results": []})}]
        return {"jsonrpc": "2.0", "id": request["id"], "result": {"content": content}}


SEARCH = {"target": "search", "query": "x", "source_of_drawer": "drawer_1"}
DELETE = {"action": "delete_by_source", "source_of_drawer": "drawer_1", "dry_run": False}


@pytest.mark.parametrize("name, asked", [("palace_query", SEARCH), ("palace_exec", DELETE)])
def test_an_older_hub_does_not_get_half_a_call(served, name, asked):
    """It would search every wing, or be asked to delete by nothing."""
    hub = _Hub("source_of_drawer", "confirm")
    answer = _answer(name, asked, light._LightHubProxy(hub, "/p").handle)
    message = answer["error"]["message"]
    assert "source_of_drawer" in message and "restart the hub" in message
    assert answer["id"] == 1 and hub.calls == []


def test_a_hub_of_this_version_gets_it(served):
    hub = _Hub()
    door = light._LightHubProxy(hub, "/p").handle
    _ask("palace_query", door, **SEARCH)
    _answer("palace_exec", {**DELETE, "confirm": "0" * 16}, door)
    assert [call["arguments"].get("source_of_drawer") for call in hub.calls] == ["drawer_1"] * 2
    assert hub.calls[1]["arguments"]["confirm"] == "0" * 16


def test_a_hub_that_was_updated_since(served):
    """On the same port, so nothing tells the proxy but the hub's own list."""
    hub = _Hub("source_of_drawer")
    door = light._LightHubProxy(hub, "/p").handle
    assert "error" in _answer("palace_query", SEARCH, door)
    hub.unknown = set()
    _ask("palace_query", door, **SEARCH)
    assert len(hub.calls) == 1


def test_what_the_tool_does_not_take_is_dropped_as_before(served):
    """Also when it is empty, and when it is an argument of another tool."""
    hub = _Hub("source_of_drawer")
    door = light._LightHubProxy(hub, "/p").handle
    asked = {"target": "search", "query": "x", "last_n": 3, "nonsense": 1}
    for empty in (None, "", " "):
        _ask("palace_query", door, source_of_drawer=empty, **asked)
    assert [call["arguments"] for call in hub.calls] == [{"query": "x"}] * 3


def test_a_missing_filter_of_any_tool_is_refused(served):
    hub = _Hub("since")
    door = light._LightHubProxy(hub, "/p").handle
    answer = _answer("palace_query", {"target": "drawers", "since": "2026-01-01"}, door)
    assert "since" in answer["error"]["message"] and hub.calls == []


def test_the_list_of_arguments_is_that_of_the_tools():
    """The light proxy reads it with no server loaded."""
    listed = {name: set(arguments.split()) for name, arguments in TOOL_ARGUMENTS.items()}
    assert listed == {
        name: set(tool["input_schema"]["properties"])
        for name, tool in mcp_server.TOOLS.items()
        if tool["input_schema"].get("properties")
    }
