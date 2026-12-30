"""``mempalace privacy scan``: what a palace that is filled already holds, as numbers.

Every value here is random and made at run time.
"""

# ruff: noqa: F811  (the tests name the fixtures that they import)

import hashlib
import json
import os
import shutil
import sqlite3

import chromadb
import pytest
from _filled_home import _jwt, _private_key, home  # noqa: F401  (a fixture)
from _old_palace import WORDS, _password, _rand, _token, _words, old  # noqa: F401

from mempalace import daemon, paths
from mempalace.backends import base, registry
from mempalace.backends.sqlite_exact import SQLiteExactBackend
from mempalace.logstream import Logstream
from mempalace.privacy_check import judge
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
    home.drawers([("a", "x", {**meta, "chunk_index": 0}), ("c", "x", {**meta, "chunk_index": 2})])
    assert home.scan()["cut"]["not_joined"] == 1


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
        "stores": {"drawers": 1, "closets": 1, "graph entities": 1, "graph facts": 1},
    }
    assert report["ids"]["elsewhere"] == ["b"]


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


def test_a_known_value_cut_by_the_end_of_a_drawer_names_both(home, known):
    phrase = known("plum k4 kettle")
    text = "x " * 396 + phrase + " and more"
    parts = [text[:800], text[800:]]
    assert phrase not in parts[0] and phrase not in parts[1]
    home.drawers(
        [(f"d{i}", p, {"chunk_index": i, "parent_drawer_id": "d"}) for i, p in enumerate(parts)]
    )
    assert home.scan(**known.options)["ids"]["known"]["drawers"] == ["d0", "d1"]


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


# ── What stops it ────────────────────────────────────────────────────────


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
