"""``mempalace privacy scan``: what a palace that is filled already holds, as numbers.

Every value here is random and made at run time.
"""

# ruff: noqa: F811  (the tests name the fixtures that they import)

import hashlib
import json
import os
import shutil
import sqlite3
from contextlib import closing

import chromadb
import pytest
from _filled_home import _jwt, _private_key, home  # noqa: F401  (a fixture)
from _old_palace import WORDS, _password, _rand, _token, _words, old  # noqa: F401

from mempalace import daemon, paths
from mempalace.backends import base, registry
from mempalace.backends.sqlite_exact import SQLiteExactBackend
from mempalace.config import normalize_wing_name
from mempalace.logstream import Logstream
from mempalace.privacy_check import judge, stores
from mempalace.privacy_check.needles import says_something
from mempalace.privacy_check.scan import scan
from mempalace.privacy_check.scan_report import render
from mempalace.privacy_check.stores import contents
from mempalace.redact import SecretPatternsUnavailable
from mempalace.revisions import append_drawer_revision


def _store(report, store):
    rows = [row for row in report["stores"] if row["store"] == store]
    assert len(rows) == 1, [row["store"] for row in report["stores"]]
    return rows[0]


def _numbers(row):
    return row["rows"], row["with"], row["values"]


# ── Rows ─────────────────────────────────────────────────────────────────


def test_it_counts_by_store_kind_and_wing(home):
    token, other, password = (home.secret(v) for v in (_token(), _token(), _password()))
    home.drawers(
        [
            ("a", f"Alice pasted {token}, then {other}", {}),
            ("b", f"DB_PASSWORD={password}", {"wing": "ops"}),
            ("c", "A plain note.", {}),
        ]
    )
    home.drawers([("k", f"db|{password}|→a", {}), ("l", f"key {token}", {})], "mempalace_closets")
    report = home.scan()
    assert _numbers(_store(report, "drawers")) == (3, 2, 3)
    assert _store(report, "drawers")["kinds"] == {"github": 2, "assignment": 1}
    assert _numbers(_store(report, "closets")) == (2, 1, 1)
    assert report["kinds"] == {
        "github": {"values": 3, "rows": 2},
        "assignment": {"values": 1, "rows": 1},
    }
    assert report["wings"]["shop"] == {"rows": 2, "with": 1, "values": 2, "kinds": {"github": 2}}
    assert report["wings"]["ops"]["kinds"] == {"assignment": 1}
    assert not report["incomplete"] and report["not_read"] == []


def test_a_clean_palace_has_no_findings(home):
    home.drawers([("a", "A plain note.", {})])
    home.graph(("Alice", "likes", "tea"))
    report = home.scan()
    assert report["kinds"] == {} and report["cut"]["values"] == report["elsewhere"]["values"] == 0
    assert _numbers(_store(report, "graph entities")) == (2, 0, 0)
    assert "nothing found" in render(report).lower()


def test_a_collection_with_any_name_is_read(home):
    home.drawers([("a", f"seen {home.secret(_token())}", {})], "hermes_notes")
    assert _numbers(_store(home.scan(), "collection hermes_notes")) == (1, 1, 1)


def test_the_configured_collection_holds_the_drawers(home):
    (home.state / "config.json").write_text('{"collection_name": "my_drawers"}')
    home.drawers([("a", f"seen {home.secret(_token())}", {})], "my_drawers")
    assert _numbers(_store(home.scan(), "drawers")) == (1, 1, 1)


def test_the_name_of_a_wing_or_a_collection_is_not_shown_when_it_is_a_secret(home):
    home.drawers([("a", "note", {"wing": home.secret(_token())})], "notes_" + home.secret(_token()))
    home.drawers([("a", "note", {"wing": home.secret(_token())})])
    report = home.scan(ids=True)
    assert len(report["wings"]) == 1
    home.drawers([(f"d{i}", "note", {"wing": home.secret(_token())}) for i in range(3)])
    report = home.scan(ids=True)
    assert len(report["wings"]) == 4, "two wings with one name in the report are still two"
    assert "is not shown whole" not in render(report)
    home.drawers([(home.secret(_token()), "x " + home.secret(_token()), {})])
    assert "is not shown whole" in render(home.scan(ids=True))


def test_a_deleted_text_in_the_queue_of_chroma_is_counted_apart(home):
    token = home.secret(_token())
    home.drawers([("a", f"seen {token}", {}), ("b", "plain", {})])
    client = chromadb.PersistentClient(str(home.palace))
    client.get_collection("mempalace_drawers").delete(ids=["a"])
    report = home.scan()
    assert _numbers(_store(report, "drawers")) == (1, 0, 0)
    assert _numbers(_store(report, "earlier writes")) == (1, 1, 1)


def test_a_list_in_the_metadata_of_a_row_is_read(home):
    """Chroma keeps it in a table of its own."""
    token, password = home.secret(_token()), home.secret(_password())
    home.drawers(
        [
            ("a", "plain", {"tags": ["one", token], "sizes": [1, 2]}),
            ("b", "plain", {"tags": ["two", "three"]}),
        ]
    )
    home.drawers([("a", "plain", {"tags": [f"DB_PASSWORD={password}"]})], "mempalace_closets")
    report = home.scan(ids=True)
    assert _numbers(_store(report, "drawers")) == (2, 1, 1) and report["ids"]["drawers"] == ["a"]
    assert _numbers(_store(report, "closets")) == (1, 1, 1)
    row = next(row for row in contents(str(home.palace)).stores[1].rows if row.id == "a")
    assert row.value[1]["tags"] == ["one", token] and row.value[1]["sizes"] == [1, 2]


def test_a_database_of_an_older_chroma_has_no_table_of_lists(home):
    home.drawers([("a", f"seen {home.secret(_token())}", {})])
    with sqlite3.connect(home.palace / "chroma.sqlite3") as conn:
        conn.execute("DROP TABLE embedding_metadata_array")
    conn.close()
    assert _numbers(_store(home.scan(), "drawers")) == (1, 1, 1)


def test_the_rows_of_a_sqlite_exact_palace_are_read(home):
    backend = SQLiteExactBackend()
    ref = base.PalaceRef(id=str(home.palace), local_path=str(home.palace))
    collection = backend.get_collection(
        palace=ref, collection_name="mempalace_drawers", create=True
    )
    token = home.secret(_token())
    collection.add(
        ids=["a", "b"],
        documents=[f"seen {token}", "with a \0 in it"],
        metadatas=[{"wing": "shop"}, {"wing": "shop", "password": home.secret(_password())}],
        embeddings=[[1.0, 0.0], [0.0, 1.0]],
    )
    backend.close()
    assert _numbers(_store(home.scan(), "drawers")) == (2, 2, 2)
    row = contents(str(home.palace)).stores[0].rows[1]
    assert row.value[0] == "with a \0 in it" and set(row.value[1]) == {"wing", "password"}
    # Metadata that is damaged is text, and text is read.
    with sqlite3.connect(home.palace / "sqlite_exact.sqlite3") as conn:
        conn.execute(
            "UPDATE documents SET metadata_json = ? WHERE id = 'b'",
            (json.dumps(f"torn {home.secret(_token())}"),),
        )
    conn.close()
    report = home.scan(ids=True)
    assert not report["incomplete"] and report["wings"][""]["rows"] == 1


def test_the_rows_of_a_backend_with_a_server_are_read_through_it(home, monkeypatch):
    token = home.secret(_token())
    pages = {
        "mempalace_drawers": [(f"d{i}", f"n {token}" if i == 700 else "n") for i in range(900)]
    }

    class Collection:
        def __init__(self, rows):
            self.rows = rows

        def get(self, limit, offset, include):
            page = self.rows[offset : offset + limit]
            return {
                "ids": [row[0] for row in page],
                "documents": [row[1] for row in page],
                "metadatas": [{"wing": "shop"} for _ in page],
            }

    def get_collection(palace, name, *, create, read_only, backend, **_):
        assert not create and read_only and backend == "qdrant"
        if name not in pages:
            raise base.CollectionNotInitializedError(name)
        return Collection(pages[name])

    monkeypatch.setattr(registry, "detect_backends_for_path", lambda path: ["qdrant"])
    monkeypatch.setattr("mempalace.palace.get_collection", get_collection)
    report = home.scan(ids=True)
    assert _numbers(_store(report, "drawers")) == (900, 1, 1) and report["ids"]["drawers"] == [
        "d700"
    ]
    assert not report["incomplete"]


def test_a_backend_that_does_not_answer_is_named(home, monkeypatch):
    value = home.secret(_token())

    def get_collection(*a, **k):
        raise ConnectionError(f"cannot reach http://user:{value}@host")

    monkeypatch.setattr(registry, "detect_backends_for_path", lambda path: ["qdrant"])
    monkeypatch.setattr("mempalace.palace.get_collection", get_collection)
    report = home.scan()
    assert report["incomplete"]
    assert report["not_read"] == [{"store": "qdrant", "file": "", "error": "ConnectionError"}]


# ── The other stores ─────────────────────────────────────────────────────


def test_every_store_of_a_filled_palace_is_read(home):
    password = lambda: "DB_PASSWORD=" + home.secret(_password())  # noqa: E731
    home.drawers([("a", "plain", {})])
    home.graph(("db", "uses", password()))
    log = Logstream(str(home.palace / "logstream.sqlite3"))
    log.append_event(
        type="note.posted",
        stream="project/shop",
        room="general",
        from_agent="a",
        body=password(),
        metadata={"password": home.secret(_password())},
    )
    log.put_artifact(kind="note", content=password(), created_by="a")
    log.close()
    append_drawer_revision(str(home.palace), "a", password(), {"wing": "shop"})
    (home.palace / "rooms").mkdir()
    (home.palace / "rooms" / "shop.json").write_text(json.dumps({"rooms": [password()]}))
    (home.palace / "corrupt_ids.txt").write_text(password())
    (home.state / "tunnels.json").write_text(json.dumps([{"label": password()}, {"label": "x"}]))
    (home.state / "hallways.json").write_text(json.dumps([{"wing": "shop", "note": password()}]))
    (home.state / "wal").mkdir()
    line = json.dumps({"operation": "x", "params": {"query": password()}})
    (home.state / "wal" / "write_log.jsonl").write_text(f'{line}\n{{"torn": "{password()}')
    (home.state / "hook_state").mkdir()
    checkpoint = {"entry": password()}
    (home.state / "hook_state" / "diary_checkpoint_1.json").write_text(json.dumps(checkpoint))
    (home.state / "hook_state" / "hook.log").write_text(f"[10:00] {password()}\n")
    (home.state / "known_entities.json").write_text(json.dumps({"people": [password()]}))
    (home.state / "identity.txt").write_text(password())
    (home.state / "diary.jsonl").write_text(json.dumps({"entry": password()}) + "\n")
    transcripts = home.state.parent / ".dsh" / "mempalace" / "transcripts"
    transcripts.mkdir(parents=True)
    (transcripts / "s.jsonl").write_text(json.dumps({"text": password()}) + "\n")
    queue = daemon.queue_path(str(home.palace))
    daemon.QueueStore(queue)
    with sqlite3.connect(queue) as conn:
        conn.execute(
            "INSERT INTO jobs (id, kind, payload_json, state, created_at, error_json) "
            "VALUES ('1', 'tool', ?, 'done', 'now', ?)",
            (json.dumps({"content": password()}), json.dumps({"message": password()})),
        )
    conn.close()
    report = home.scan()
    found = {row["store"]: row["values"] for row in report["stores"] if row["values"]}
    assert found == {
        "graph entities": 1,
        "graph facts": 1,
        "events": 2,
        "artifacts": 1,
        "earlier texts": 1,
        "proposals": 1,
        "corrupt_ids.txt": 1,
        "tunnels": 1,
        "hallways": 1,
        "write log": 2,
        "hook state": 2,
        "known_entities.json": 1,
        "identity.txt": 1,
        "Hermes diary": 1,
        "DSH transcripts": 1,
        "daemon queue": 2,
    }
    assert report["files"]["unknown"] == [] and not report["incomplete"]


def test_the_graph_the_server_reads_is_read_also_outside_the_palace(home):
    home.drawers([("a", "plain", {})])
    token = home.secret(_token())
    home.graph(("db", "uses", token), path=home.state / "knowledge_graph.sqlite3")
    inside = _store(home.scan(), "graph facts")
    assert inside["with"] == 1 and inside["file"] == "~/.mempalace/knowledge_graph.sqlite3"
    home.graph(("a", "b", "c"))
    row = _store(home.scan(), "graph facts")
    assert row["with"] == 0 and row["file"] == "knowledge_graph.sqlite3"


def test_a_palace_named_by_its_path_has_its_graph_inside(home, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    home.drawers([("a", "plain", {})], palace=other)
    home.graph(("db", "uses", home.secret(_token())), path=home.state / "knowledge_graph.sqlite3")
    stores = [row["store"] for row in scan(str(other), explicit=True)["stores"]]
    assert "graph facts" not in stores
    assert "graph facts" in [row["store"] for row in scan(str(other))["stores"]]


def test_a_store_that_cannot_be_read_is_named_and_the_rest_is_read(home):
    token = home.secret(_token())
    home.drawers([("a", f"seen {token}", {})])
    (home.palace / "knowledge_graph.sqlite3").write_bytes(token.encode() * 200)
    report = home.scan()
    assert report["incomplete"] and _store(report, "drawers")["with"] == 1
    assert report["not_read"] == [
        {"store": "graph", "file": "knowledge_graph.sqlite3", "error": "DatabaseError"}
    ]


# ── What a row does not show alone ───────────────────────────────────────


@pytest.mark.parametrize("make", (_jwt, _private_key))
def test_a_secret_over_two_drawers_is_counted_once(home, make):
    value = home.secret(make())
    text = _words(500) + "\n" + value
    rows = [
        (f"d{i}", text[start : start + 800], {"chunk_index": i, "parent_drawer_id": "d"})
        for i, start in enumerate(range(0, len(text), 800))
    ]
    home.drawers(rows)
    report = home.scan(ids=True)
    assert report["cut"]["values"] == 1 and report["cut"]["drawers"] >= 1
    assert report["cut"]["not_joined"] == 0
    assert report["ids"]["drawers"] == [row[0] for row in rows]


def test_a_value_seen_only_over_a_cut_is_looked_for_elsewhere_too(home):
    password = home.secret(_password())
    texts = [_words(780) + "DB_PASSWORD=", password + " and more"]
    home.drawers(
        [(f"d{i}", t, {"chunk_index": i, "parent_drawer_id": "d"}) for i, t in enumerate(texts)]
    )
    home.graph(("db", "opens_with", password))
    report = home.scan()
    assert report["cut"]["values"] == 1 and report["elsewhere"]["stores"]["graph facts"] == 1


def test_a_file_with_a_missing_drawer_is_reported(home):
    meta = {"source_file": "/srv/a.md"}
    home.drawers([("b", "x", {"source_file": "/srv/b.md", "chunk_index": 1})])
    assert home.scan()["cut"]["not_joined"] == 1
    home.drawers([("a", "x", {**meta, "chunk_index": 0}), ("c", "x", {**meta, "chunk_index": 2})])
    assert home.scan()["cut"]["not_joined"] == 2


def test_a_swept_session_has_no_drawer_missing(home):
    """``mempalace sweep`` files a drawer for each message, with no number."""
    swept = {"source_file": "/srv/s.jsonl", "ingest_mode": "sweep"}
    home.drawers([(f"sweep_s_{i}", f"USER: note {i}", swept) for i in range(4)])
    report = home.scan()
    assert report["cut"]["not_joined"] == 0 and "Read drawer by drawer" not in render(report)


def test_a_value_hidden_in_a_drawer_is_looked_for_in_every_store(home):
    password = home.secret(_password())
    home.drawers(
        [
            ("a", f"DB_PASSWORD={password}", {}),
            ("b", f"she typed {password.upper()} twice", {}),
            ("c", "She said PASSWORD=somewhere", {}),
            ("d", "somewhere else", {}),
        ]
    )
    home.drawers([("k", f'"{password}"|→a', {}), ("l", "tea|→a", {})], "mempalace_closets")
    home.graph(("db", "opens_with", password))
    report = home.scan(ids=True)
    assert report["elsewhere"] == {
        "values": 1,
        "words": int(not says_something(password)),
        "not_looked_for": 1,
        "stores": {"drawers": 1, "closets": 1, "graph entities": 1, "graph facts": 1},
    }
    assert report["ids"]["elsewhere"] == ["b"]


def _elsewhere(home, value):
    """What the scan says of a value that one drawer hides and four other places show."""
    home.drawers(
        [
            ("a", f"DB_PASSWORD={value}", {}),
            ("b", f"she typed {value} twice", {}),
            ("c", "somewhere else", {}),
        ]
    )
    home.drawers([("k", f'"{value}"|→a', {})], "mempalace_closets")
    home.graph(("db", "opens_with", value))
    report = scan(str(home.palace), ids=True)
    return report["elsewhere"], render(report)


EVERYWHERE = {"drawers": 1, "closets": 1, "graph entities": 1, "graph facts": 1}


@pytest.mark.parametrize(
    "value",
    (
        "correct-horse-battery",
        "sunny_Mountains",
        "pleis-wodtBhuip",
        "correcthorsebattery",
        "sunnymountainlake",
    ),
)
def test_a_value_that_reads_as_words_is_looked_for_too(home, value):
    elsewhere, text = _elsewhere(home, value)
    assert elsewhere == {"values": 1, "words": 1, "not_looked_for": 0, "stores": EVERYWHERE}
    assert "1 of them reads as words" in text and "Not looked for" not in text
    home.values.append(value)
    home.assert_shows_none(text)


@pytest.mark.parametrize(
    "value", ("somewhere", "qwertyuiopasdfg", "4821-7733", "k7-x", "aa-aaa-aaa")
)
def test_the_report_says_how_many_values_it_did_not_look_for(home, value):
    elsewhere, text = _elsewhere(home, value)
    assert elsewhere == {"values": 0, "words": 0, "not_looked_for": 1, "stores": {}}
    assert "Not looked for in other places: 1 value" in text


@pytest.mark.parametrize("value", ("kq_zvw_Xk29LmQpR", "kqzvw%Xk29LmQpR", "kqzvw%_Xk29LmQpR"))
def test_a_value_is_looked_for_as_the_graph_spells_it(home, value):
    """The ends of a fact are ids, where "_" is "%5F" and "%" is "%25"."""
    elsewhere, text = _elsewhere(home, value)
    assert elsewhere == {"values": 1, "words": 0, "not_looked_for": 0, "stores": EVERYWHERE}
    assert "as words" not in text


def test_only_the_values_that_were_found_are_said_to_read_as_words(home):
    left, alone = home.secret("correct-horse-battery"), home.secret("sunny-mountain-lake")
    home.drawers(
        [
            ("a", f"DB_PASSWORD={left}", {}),
            ("b", f"API_PASSWORD={alone}", {}),
            ("c", f"it was {left}", {}),
        ]
    )
    elsewhere = home.scan()["elsewhere"]
    assert (elsewhere["values"], elsewhere["words"]) == (1, 1)


def test_a_value_is_looked_for_in_any_case_also_with_accents(home):
    value = "Καλημέρα7-Κόσμε"
    home.drawers([("a", f"DB_PASSWORD={value}", {}), ("b", f"it was {value.upper()}", {})])
    assert home.scan()["elsewhere"]["stores"] == {"drawers": 1}


def test_two_values_in_one_row_are_two_values_and_one_row(home):
    one, two = home.secret(_password()), home.secret(_password())
    home.drawers(
        [
            ("a", f"DB_PASSWORD={one}", {}),
            ("b", f"API_PASSWORD={two}", {}),
            ("c", f"it was {one}, then {two}, then {one}", {}),
        ]
    )
    elsewhere = home.scan(ids=True)["elsewhere"]
    assert elsewhere["values"] == 2 and elsewhere["stores"] == {"drawers": 1}


def test_a_value_that_is_still_in_its_own_drawer_counts_as_elsewhere(home):
    password = home.secret(_password())
    home.drawers([("a", f"DB_PASSWORD={password}\n{_words(300)}\nyes, {password} it is", {})])
    report = home.scan(ids=True)
    hidden = _store(report, "drawers")["values"]
    assert hidden == 2 or report["ids"]["elsewhere"] == ["a"]


def test_old_tool_outputs_are_counted_in_conversations_only(home):
    text = "> what is in it?\n[Bash] ls\n→ a.txt\n→ b.txt"
    home.drawers(
        [
            ("a", text, {"ingest_mode": "convos"}),
            ("b", text, {}),
            ("c", "a → b", {"ingest_mode": "convos"}),
        ]
    )
    assert home.scan()["tool_outputs"] == 1


# ── Files ────────────────────────────────────────────────────────────────


def test_files_that_are_not_read_are_named(home):
    home.drawers([("a", "plain", {})])
    copies = home.palace.parent
    for name in ("palace.backup", "palace.pre-rebuild-20261229"):
        (copies / name).mkdir()
        (copies / name / "chroma.sqlite3").write_bytes(b"x" * 1000)
    (home.palace / "chroma.sqlite3.backup.20261229").write_bytes(b"x" * 10)
    (home.palace / "peers.json").write_text(json.dumps({"peers": [{"token": _token()}]}))
    (home.palace / "notes.odt").write_bytes(b"x")
    (home.palace / f"dump-{home.secret(_token())}.sql").write_bytes(b"x")
    (home.state / "old.tar").write_bytes(b"x")
    files = home.scan()["files"]
    assert files["copies"] == [
        {"file": "chroma.sqlite3.backup.20261229", "size": 10},
        {"file": "~/.mempalace/palace.backup", "size": 1000},
        {"file": "~/.mempalace/palace.pre-rebuild-20261229", "size": 1000},
    ]
    assert files["by_design"] == ["peers.json", "~/.mempalace/config.json"]
    assert "notes.odt" in files["unknown"] and "~/.mempalace/old.tar" in files["unknown"]
    assert len(files["unknown"]) == 3


def test_a_record_of_ours_is_no_unknown_file(home):
    from mempalace import _model_files
    from mempalace.privacy_check import last_scan

    home.drawers([("a", "plain", {})])
    for name in (_model_files.FILENAME, last_scan.FILENAME):
        (home.state / name).write_text("{}")
    assert home.scan()["files"]["unknown"] == []


def test_the_index_of_chroma_is_no_unknown_file(home):
    home.drawers([(f"d{i}", "plain", {}) for i in range(5)])
    segment = home.palace / "0d2c1d9e-3f43-4a3b-9c39-0f5a1f3f9a10"
    segment.mkdir(exist_ok=True)
    (segment / "data_level0.bin").write_bytes(b"x")
    (home.palace / "0d2c1d9e.drift-20261229").mkdir()
    (home.palace / "0d2c1d9e.drift-20261229" / "data_level0.bin").write_bytes(b"x")
    files = home.scan()["files"]
    assert files["unknown"] == []
    assert [row["file"] for row in files["copies"]] == ["0d2c1d9e.drift-20261229"]


def test_what_is_kept_for_other_palaces_is_named_and_searched(home, known):
    """A palace that was moved leaves its state under its old key, where no scan would look."""
    phrase = known()
    home.drawers([("a", "plain", {})])
    old = "0123456789abcdef01234567"
    for folder in ("daemon", "server"):
        for key in (old, paths.palace_key(str(home.palace))):
            (home.state / folder / key).mkdir(parents=True)
            (home.state / folder / key / "token").write_text(_rand(30))
    (home.state / "daemon" / old / "daemon.log").write_text(f"stored {phrase}\n")
    (home.state / "daemon" / "notes.txt").write_text("mine")
    (home.state / "locks").mkdir()
    (home.state / "locks" / "a.lock").write_text(phrase)
    other = home.state.parent / "other"
    other.mkdir()
    home.drawers([("a", phrase, {})], palace=other)
    own = paths.palace_key(str(home.palace))
    report = home.scan(**known.options)
    assert report["files"]["others"] == [f"~/.mempalace/{f}/{old}" for f in ("daemon", "server")]
    assert report["files"]["unknown"] == ["~/.mempalace/daemon/notes.txt"]
    assert report["files"]["by_design"] == [
        "~/.mempalace/config.json",
        f"~/.mempalace/daemon/{own}/token",
        f"~/.mempalace/server/{own}/token",
    ]
    assert _files(report) == {
        f"~/.mempalace/daemon/{old}": (1, 0),
        "~/.mempalace/locks/a.lock": (1, 0),
    }
    text = render(home.scan())
    assert "Other palaces" in text and f"~/.mempalace/daemon/{old}" in text
    # The palace of the default place, when another one is scanned.
    report = scan(str(other), explicit=True)
    assert "~/.mempalace/palace" in report["files"]["others"]
    shutil.rmtree(home.palace)
    home.palace.mkdir()
    assert "~/.mempalace/palace" not in scan(str(other), explicit=True)["files"]["others"]


def test_a_state_folder_of_the_user_is_not_listed(home, tmp_path, monkeypatch):
    home.drawers([("a", "plain", {})])
    mine = tmp_path / "mine"
    (mine / "0123456789abcdef01234567").mkdir(parents=True)
    (mine / "letters.txt").write_text("x")
    monkeypatch.setenv(daemon.STATE_ROOT_ENV, str(mine))
    files = home.scan()["files"]
    assert files["others"] == [str(mine / "0123456789abcdef01234567")] and files["unknown"] == []


def _picture(folder):
    return {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(folder.rglob("*"))
        if path.is_file() and path.suffix != ".sqlite3-shm"
    }


def test_the_scan_changes_nothing_in_the_palace(old, monkeypatch, tmp_path):
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    before = _picture(old.folder)
    report = scan(str(old.folder / "palace"), explicit=True, ids=True, known_secrets=())
    assert _picture(old.folder) == before
    assert not (tmp_path / "config").exists()
    text = json.dumps(report) + render(report)
    assert old.planted.left_in(text) == []
    found = {row["store"]: row["with"] for row in report["stores"]}
    for store in ("drawers", "graph entities", "graph facts", "events", "artifacts", "tunnels"):
        assert found[store] >= 3, store


def test_two_processes_find_the_same_as_one(old, monkeypatch, tmp_path):
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    secrets = tmp_path / "secrets"
    secrets.write_text("\n".join(v for v in old.planted.fields if v != v.lower()))
    options = {"explicit": True, "ids": True, "known_secrets": [str(secrets)]}
    palace = str(old.folder / "palace")
    assert scan(palace, jobs=2, **options) == scan(palace, jobs=1, **options)


# ── Values the user knows ────────────────────────────────────────────────


@pytest.fixture
def known(home, tmp_path):
    """A file of secrets, and what writes a new one into it."""
    path = tmp_path / ".env"
    path.write_text("")

    def add(value=None):
        value = home.secret(value or "plum " + _rand(6) + " kettle " + _rand(5))
        with path.open("a") as out:
            out.write(f'PASSPHRASE="{value}"\n')
        return value

    add.options = {"known_secrets": [str(path)], "ids": True}
    return add


def test_the_three_lists_of_a_value_that_leaked(home, known):
    phrase, other, gone = known(), known(), known()
    source = {"source_file": "/srv/a.md"}
    home.drawers(
        [
            ("a", f"he wrote {phrase}", {}),
            ("b", "plain", {}),
            ("c", "plain now", {**source, "chunk_index": 0}),
            ("e", "plain", {}),
        ]
    )
    palace = str(home.palace)
    remined = {"revision_reason": "remine_overwrite"}
    append_drawer_revision(palace, "b", f"it was {other}", {"source_file": "/srv/b.md"})
    append_drawer_revision(palace, "c", f"it was {other}", {**source, **remined})
    append_drawer_revision(
        palace, "x", f"it was {gone}", {"source_file": "/srv/gone.md", **remined}
    )
    append_drawer_revision(palace, "e", "it was plain", {})
    report = home.scan(**known.options)
    assert report["ids"]["known"] == {
        "drawers": ["a"],
        "revised": ["b"],
        "sources": [{"source_of_drawer": "c"}, {"source_file": "/srv/gone.md"}],
    }
    assert report["known"]["values"] == 3
    assert report["known"]["stores"] == {"drawers": 1, "earlier texts": 3}


def test_an_earlier_text_under_a_label_is_named_by_the_label(home, known):
    """A drawer that names a label stands for those of its own wing alone, and for what they had. This
    text has no drawer left, so only the label finds it."""
    gone = known()
    home.drawers([("c", "plain", {"source_file": "notes.md", "wing": "one"})])
    old = {"source_file": "notes.md", "wing": "one"}
    append_drawer_revision(str(home.palace), "x", f"it was {gone}", old)
    assert home.scan(**known.options)["ids"]["known"]["sources"] == [{"source_file": "notes.md"}]


@pytest.mark.parametrize("source", (12, ["/srv/a.md"], {"a": 1}, True, None, ""))
def test_an_earlier_text_with_an_odd_source_ends_no_scan(home, known, source):
    phrase = known()
    home.drawers([("a", "plain", {}), ("b", "plain", {"source_file": 12, "chunk_index": 0})])
    lines = [
        {"drawer_id": "gone", "document": phrase, "metadata": {"source_file": source}},
        {"drawer_id": 5, "document": phrase, "metadata": "none"},
        [1, phrase],
    ]
    journal = home.palace / "drawer_revisions.jsonl"
    journal.write_text("".join(json.dumps(line) + "\n" for line in lines))
    report = home.scan(**known.options)
    assert report["ids"]["known"] == {"drawers": [], "revised": ["gone", "5"], "sources": []}
    assert report["known"]["stores"] == {"earlier texts": 3}


def test_a_known_value_cut_by_the_end_of_a_drawer_names_both(home, known):
    phrase = known("plum k4 kettle")
    text = "x " * 396 + phrase + " and more"
    parts = [text[:800], text[800:]]
    assert phrase not in parts[0] and phrase not in parts[1]
    home.drawers(
        [(f"d{i}", p, {"chunk_index": i, "parent_drawer_id": "d"}) for i, p in enumerate(parts)]
    )
    assert home.scan(**known.options)["ids"]["known"]["drawers"] == ["d0", "d1"]
    # Also when the value stands whole in one of the two.
    whole = [parts[0], f"{parts[1]}, again {phrase}"]
    home.drawers(
        [(f"e{i}", p, {"chunk_index": i, "parent_drawer_id": "e"}) for i, p in enumerate(whole)]
    )
    assert set(home.scan(**known.options)["ids"]["known"]["drawers"]) == {"d0", "d1", "e0", "e1"}


def _files(report):
    return {row["file"]: (row["whole"], row["part"]) for row in report["known"]["files"]}


def test_a_known_value_only_in_the_wal_is_found(home, known):
    phrase = known()
    home.drawers([("a", "plain", {})])
    path = home.palace / "knowledge_graph.sqlite3"
    home.graph(("a", "b", "c"))
    writer = sqlite3.connect(path)
    try:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("INSERT INTO entities (id, name) VALUES ('p', ?)", (f"x {phrase}",))
        writer.commit()
        report = home.scan(**known.options)
    finally:
        writer.close()
    assert _files(report) == {"knowledge_graph.sqlite3-wal": (1, 0)}
    assert report["known"]["stores"] == {"graph entities": 1}


def test_a_known_value_only_in_free_pages_is_found(home, known):
    phrase, long = known(), known(_rand(3000))
    home.graph(("a", "b", "c"))
    conn = sqlite3.connect(home.palace / "knowledge_graph.sqlite3")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA secure_delete=OFF")
    for i, value in enumerate((phrase, long)):
        text = _words(6000) + value + _words(9000)  # past what a page of the table holds
        conn.execute("INSERT INTO entities (id, name) VALUES (?, ?)", (f"p{i}", text))
    conn.commit()
    conn.execute("DELETE FROM entities WHERE id LIKE 'p%'")
    conn.commit()
    conn.close()
    report = home.scan(**known.options)
    whole, part = _files(report)["knowledge_graph.sqlite3"]
    assert whole + part == 2
    assert report["known"]["stores"] == {}


def test_a_known_value_is_looked_for_in_the_files_that_are_not_read(home, known):
    phrase = known()
    home.drawers([("a", "plain", {})])
    copy = home.palace.parent / "palace.backup"
    copy.mkdir()
    (copy / "chroma.sqlite3").write_bytes(b"\0" + phrase.encode())
    (home.palace / "notes.odt").write_bytes(phrase.encode())
    (home.state / "config.json").write_text(json.dumps({"note": phrase}))
    (home.state / "tunnels.json").write_text(json.dumps([{"label": phrase}]))
    assert _files(home.scan(**known.options)) == {
        "notes.odt": (1, 0),
        "~/.mempalace/palace.backup": (1, 0),
        "~/.mempalace/tunnels.json": (1, 0),
    }


def test_the_file_of_secrets_is_not_searched_itself(home, known):
    phrase = known()
    home.drawers([("a", "plain", {})])
    mine = home.state / "mine.env"
    mine.write_text(f'PASSPHRASE="{phrase}"')
    assert home.scan(known_secrets=[str(mine)])["known"]["files"] == []


def test_a_known_value_in_a_name_is_not_shown(home, known):
    phrase = known("plum" + _rand(9))
    home.drawers([(f"drawer_{phrase}_1", f"x {phrase}", {"wing": phrase})])
    (home.palace / f"{phrase}.odt").write_bytes(b"x")
    report = home.scan(**known.options)
    assert len(report["ids"]["known"]["drawers"]) == 1 and len(report["files"]["unknown"]) == 1


@pytest.mark.parametrize(
    "spell",
    (
        str.lower,
        str.upper,
        lambda value: normalize_wing_name(value),
        lambda value: "wing_" + normalize_wing_name(value)[:14],
        lambda value: "φάκελος İ " + value.lower() + " Ω",
    ),
)
def test_a_known_value_in_a_name_is_hidden_as_mempalace_spells_it(home, known, spell):
    value = known(f"Kq{_rand(6)}-{_rand(6)} {_rand(6)}+Z{_rand(5)}")
    name = spell(value)
    home.drawers([(f"drawer_{name}_1", f"x {value}", {"wing": name})])
    append_drawer_revision(
        str(home.palace), "gone", f"it was {value}", {"source_file": f"/srv/{name}/a.md"}
    )
    report = home.scan(**known.options)
    seen = json.dumps(report, ensure_ascii=False)
    bare = "".join(c for c in seen.lower() if c.isalnum())
    letters = "".join(c for c in value.lower() if c.isalnum())
    assert not any(letters[i : i + 8] in bare for i in range(len(letters) - 7))
    assert len(report["ids"]["known"]["drawers"]) == 1 and len(report["wings"]) == 1
    assert report["ids"]["known"]["sources"][0]["source_file"].startswith("/srv/")
    assert "known secret>" in seen and "is not shown whole" in render(report)


# ── What stops it ────────────────────────────────────────────────────────


@pytest.mark.parametrize("extra", (None, "letter.txt", "notes/a.md", "rooms/a.json"))
def test_a_folder_that_is_no_palace_is_an_error(home, extra):
    if extra:
        (home.palace / extra).parent.mkdir(exist_ok=True)
        (home.palace / extra).write_text("mine")
    with pytest.raises(FileNotFoundError, match="no palace at ~/.mempalace/palace"):
        home.scan()


def test_the_folder_around_a_palace_is_no_palace(home):
    """The graph of an older version is in there, so the folder has a file of a palace."""
    home.drawers([("a", "plain", {})])
    home.graph(("a", "b", "c"), path=home.state / "knowledge_graph.sqlite3")
    with pytest.raises(FileNotFoundError):
        scan(str(home.state), explicit=True)


@pytest.mark.parametrize(
    "name",
    (
        "knowledge_graph.sqlite3",
        "logstream.sqlite3",
        "sqlite_exact.sqlite3",
        "drawer_revisions.jsonl",
        "chroma.sqlite3.backup.20261229",
        "mempalace_embedder.json",
    ),
)
def test_what_is_left_of_a_palace_is_scanned(home, name):
    (home.palace / name).write_bytes(b"")
    assert home.scan()["palace"] == "~/.mempalace/palace"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root writes all")
def test_a_palace_on_a_disk_that_takes_no_writes_is_read_whole(home):
    """The graph is in WAL mode, and what SQLite wants beside it cannot be made there."""
    home.graph(("db", "uses", home.secret(_token())))
    backend = SQLiteExactBackend()
    ref = base.PalaceRef(id=str(home.palace), local_path=str(home.palace))
    backend.get_collection(palace=ref, collection_name="mempalace_drawers", create=True).add(
        ids=["a"],
        documents=[f"seen {home.secret(_token())}"],
        metadatas=[{"wing": "shop"}],
        embeddings=[[1.0, 0.0]],
    )
    backend.close()
    names = sorted(path.name for path in home.palace.iterdir())
    assert not any(name.endswith(("-wal", "-shm")) for name in names), names
    home.palace.chmod(0o555)
    try:
        report = home.scan()
    finally:
        home.palace.chmod(0o755)
    assert not report["incomplete"], report["not_read"]
    assert _store(report, "drawers")["with"] == _store(report, "graph facts")["with"] == 1
    assert sorted(path.name for path in home.palace.iterdir()) == names


def test_only_a_database_that_needs_it_is_read_as_one_that_does_not_change(tmp_path, monkeypatch):
    """What is told so is read without its -wal, and so without the last rows of a live one."""
    monkeypatch.setattr(stores.os, "access", lambda folder, mode: folder != str(tmp_path))
    for mode, wanted in (("wal", True), ("delete", False)):
        path = tmp_path / f"{mode}.sqlite3"
        with closing(sqlite3.connect(path)) as conn:
            conn.execute(f"PRAGMA journal_mode={mode}")
            conn.execute("CREATE TABLE t (x)")
            assert not stores._frozen(str(path)), "it is open"
        assert stores._frozen(str(path)) is wanted
        monkeypatch.setattr(stores.os, "access", lambda folder, mode: True)
        assert not stores._frozen(str(path)), "its folder takes writes"
        monkeypatch.setattr(stores.os, "access", lambda folder, mode: folder != str(tmp_path))


def test_no_palace_is_an_error_without_a_folder_made(home):
    with pytest.raises(FileNotFoundError):
        scan(str(home.state / "nothing"))
    assert not (home.state / "nothing").exists()


def test_a_config_that_stops_the_detector_stops_the_scan(home):
    home.drawers([("a", f"seen {_token()}", {})])
    (home.state / "config.json").write_text('{"secret_patterns": ["("]}')
    with pytest.raises(SecretPatternsUnavailable):
        home.scan()
    shutil.rmtree(home.palace)
    home.palace.mkdir()
    with pytest.raises(SecretPatternsUnavailable):  # also when there is no row to judge
        home.scan()


def test_a_changed_setting_counts_in_the_next_scan(home):
    home.drawers([("a", "note", {"label": "ticket AB-778812"})])
    assert home.scan()["kinds"] == {}
    (home.state / "config.json").write_text(json.dumps({"secret_patterns": [r"AB-\d{6}"]}))
    assert set(home.scan()["kinds"]) == {"custom"}


def test_an_error_while_a_row_is_judged_does_not_quote_it(home, monkeypatch):
    token = home.secret(_token())
    home.drawers([("a", f"seen {token}", {}), ("b", "plain", {})])
    real = judge._judge

    def broken(gate, value):
        if token in str(value):
            raise ValueError(value)
        return real(gate, value)

    monkeypatch.setattr(judge, "_judge", broken)
    report = home.scan()
    assert report["incomplete"]
    assert report["not_read"] == [
        {"store": "drawers", "file": "chroma.sqlite3", "error": "ValueError", "rows": 1}
    ]
    assert _store(report, "drawers")["rows"] == 2


def test_the_name_of_a_store_that_was_not_read_is_no_secret_either(home, monkeypatch):
    home.drawers([("a", "plain", {})], "notes_" + home.secret(_token()))

    def broken(gate, value):
        raise ValueError(value)

    monkeypatch.setattr(judge, "_judge", broken)
    assert len(home.scan()["not_read"]) == 1


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="root reads all")
def test_a_file_that_cannot_be_searched_is_named(home, known):
    home.drawers([("a", "plain", {})])
    closed = home.palace / "notes.odt"
    closed.write_bytes(known().encode())
    closed.chmod(0)
    report = home.scan(**known.options)
    assert report["incomplete"] and report["not_read"] == [
        {"store": "files", "file": "notes.odt", "error": "PermissionError"}
    ]


def test_the_report_says_what_the_scan_does_not_see(home):
    home.drawers([("a", "plain", {})])
    text = render(home.scan())
    assert "vectors" in text and "--known-secrets" in text
    assert os.path.expanduser("~") not in text and paths.DIRNAME in text
    assert WORDS not in text
