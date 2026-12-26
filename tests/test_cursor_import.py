"""``mempalace import-cursor`` files the conversations Cursor kept in its database.

The database also holds the login of the user, the outputs of tools and thinking. Of its keys
only the conversations and their messages are read, and it is left as it was. The words that must
not be filed look like no secret, so the detector cannot be what keeps them out.
"""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from mempalace import cursor_import
from mempalace.cli import main
from mempalace.cursor_import import database_path

THINKING, OUTPUT, ARGUMENT, TITLE, LOGIN, LOOSE = (
    "borborygm",
    "gallimaufry",
    "widdershins",
    "sesquipedal",
    "tatterdemalion",
    "quincunx",
)
NEVER_FILED = (THINKING, OUTPUT, ARGUMENT, TITLE, LOGIN, LOOSE)
ASKED = "Why does the magnolia deploy stop at the second step?"
ANSWERED = "The jonquil region is not set, so the second step has no host."
FIRST = "0f8fad5b-d9cb-469f-a165-70867728950e"


def _bubble(kind, text="", when="2025-11-03T10:00:00.000Z", **extra):
    return {"_v": 3, "type": kind, "text": text, "createdAt": when, **extra}


def _call(name, given, result=None, **extra):
    call = {"name": name, "rawArgs": json.dumps(given), "params": "{}", "status": "completed"}
    if result is not None:
        call["result"] = result if isinstance(result, str) else json.dumps(result)
    return _bubble(2, toolFormerData={**call, **extra})


QUESTION = _bubble(1, ASKED)
ANSWER = _bubble(2, ANSWERED, "2025-11-03T10:05:00.000Z")
SHELL = _call("run_terminal_cmd", {"command": "make deploy"}, {"output": f"REGION={OUTPUT}"})
TALK = [QUESTION, _bubble(2, thinking={"text": THINKING}), SHELL, ANSWER]


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    (tmp_path / "config").mkdir()
    return tmp_path / "home"


@pytest.fixture
def config(home, tmp_path):
    return lambda **settings: (tmp_path / "config/config.json").write_text(json.dumps(settings))


@pytest.fixture
def store(home):
    """Writes a database as Cursor does: a row for each conversation and one for each message."""

    def write(talks, headers=None, more=(), wal=False, **data):
        path = home / "cursor" / "state.vscdb"
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(f"PRAGMA journal_mode={'wal' if wal else 'delete'}")
            for table in ("ItemTable", "cursorDiskKV"):
                db.execute(
                    f"CREATE TABLE IF NOT EXISTS {table} "
                    "(key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)"
                )
                db.execute(f"INSERT INTO {table} VALUES (?, ?)", ("cursorAuth/accessToken", LOGIN))
            put = "INSERT INTO cursorDiskKV VALUES (?, ?)"
            for name, bubbles in talks.items():
                order = [{"bubbleId": f"b{n}", "type": b["type"]} for n, b in enumerate(bubbles)]
                row = {"composerId": name, "name": TITLE, "createdAt": 1762164000000, **data}
                row["fullConversationHeadersOnly"] = order
                db.execute(put, (f"composerData:{name}", json.dumps(row)))
                for n, bubble in enumerate(bubbles):
                    db.execute(put, (f"bubbleId:{name}:b{n}", json.dumps(bubble)))
            db.executemany(put, more)
            if headers is not None:
                db.execute("CREATE TABLE composerHeaders (composerId TEXT, isSubagent INTEGER)")
                db.executemany("INSERT INTO composerHeaders VALUES (?, ?)", headers)
        return path

    return write


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Runs the command and gives what it printed."""

    def command(*args):
        palace = ["--palace", str(tmp_path / "palace")]
        monkeypatch.setattr("sys.argv", ["mempalace", *palace, "import-cursor", *map(str, args)])
        main()
        return capsys.readouterr().out

    return command


def _stored(tmp_path):
    from mempalace.palace import get_collection

    found = get_collection(str(tmp_path / "palace"), create=False).get(
        include=["documents", "metadatas"]
    )
    return found["ids"], "\n".join(found["documents"]), found["metadatas"]


# ── What is filed ───────────────────────────────────────────────────────


def test_the_conversation_is_filed_and_nothing_else(store, run, tmp_path):
    said = run(store({FIRST: TALK}))
    ids, text, metas = _stored(tmp_path)
    assert text == f"> {ASKED}\n[Bash] make deploy\n{ANSWERED}"
    assert len(ids) == 1
    (meta,) = metas
    assert meta["source_file"] == f"cursor-composer:{FIRST}"
    assert meta["wing"] == "wing_api" and meta["ingest_mode"] == "convos"
    assert meta["authored_at"] == "2025-11-03T10:05:00.000Z"
    assert "tool_result_omitted" in meta["transforms"]
    assert "Conversations filed: 1" in said and "Drawers filed: 1" in said
    assert "Capture: messages only" in said
    assert not [word for word in NEVER_FILED if word in said + text + json.dumps(metas)]


def test_the_order_is_the_one_of_the_conversation(store, run, tmp_path):
    late = [_bubble(1, f"Is {n} on?", f"2025-11-{30 - n}T10:00:00Z") for n in range(12)]
    run(store({FIRST: late}))
    _ids, text, metas = _stored(tmp_path)
    assert [line for line in text.split("\n") if line] == [f"> Is {n} on?" for n in range(12)]
    assert metas[0]["authored_at"] == "2025-11-30T10:00:00Z"


def _in_a_log(*chunks, name=FIRST, **log):
    """The rows of a conversation of version 3.36, which keeps the order of the messages in rows
    of its own, some to each."""
    count = sum(map(len, chunks))
    log = {"chunkSize": 256, "chunkCount": len(chunks), "count": count, "generation": "g", **log}
    row = {"composerId": name, "fullConversationHeadersOnly": [], "headerLog": log}
    rows = [(f"composerData:{name}", json.dumps(row))]
    for n, chunk in enumerate(chunks):
        order = json.dumps([{"bubbleId": bubble, "type": 1, "grouping": {}} for bubble in chunk])
        rows.append((f"composerConvHeaders:{name}:{n:06}", order))
    return rows


def _said(*texts, name=FIRST):
    """A message for each text, called as it, all of the same time and stored backwards."""
    return [(f"bubbleId:{name}:{text}", json.dumps(_bubble(1, text))) for text in reversed(texts)]


def test_the_order_can_be_in_rows_of_its_own(store, run, tmp_path):
    said = run(store({}, more=[*_in_a_log(["b", "d"], ["a"], ["c"]), *_said("a", "b", "c", "d")]))
    text = _stored(tmp_path)[1]
    assert [line for line in text.split("\n") if line] == ["> b", "> d", "> a", "> c"]
    assert "Conversations filed: 1" in said
    for word in ("no messages", "missing", "in no conversation"):
        assert word not in said


def test_a_message_that_is_not_in_that_order_is_not_filed(store, run, tmp_path):
    rows = [*_in_a_log(["a", "b"]), *_said("a", "b", LOOSE)]
    said = run(store({}, more=rows))
    assert "> b" in (text := _stored(tmp_path)[1]) and LOOSE not in text
    assert "Messages in no conversation, not read: 1" in said


@pytest.mark.parametrize("log", [{"chunkCount": 1, "count": 2}, {"chunkCount": 2, "count": 2}])
def test_nor_one_the_conversation_does_not_count_any_more(store, run, tmp_path, log):
    """It can have been undone while a row with it is still there."""
    said = run(store({}, more=[*_in_a_log(["a", "b"], [LOOSE], **log), *_said("a", "b", LOOSE)]))
    assert "> b" in (text := _stored(tmp_path)[1]) and LOOSE not in text
    assert "Messages in no conversation, not read: 1" in said and "missing" not in said


def test_nor_one_of_a_row_left_from_before(store, run, tmp_path):
    log = {"chunkCount": 1, "count": 2}
    said = run(store({}, more=[*_in_a_log(["a"], [LOOSE], **log), *_said("a", LOOSE)]))
    assert _stored(tmp_path)[1] == "> a"
    assert "Messages missing from the database: 1" in said


def test_nor_one_in_the_order_of_another_conversation(store, run, tmp_path):
    other = f"{FIRST}-2"
    rows = [*_in_a_log(["a"]), *_in_a_log([LOOSE], name=other), *_said("a", LOOSE)]
    said = run(store({}, more=rows))
    assert LOOSE not in _stored(tmp_path)[1]
    assert "Conversations filed: 1" in said and "Messages missing from the database: 1" in said


@pytest.mark.parametrize(
    "gone",
    [None, "{", "7", '["b"]', '[{"bubbleId": 7}]', '[{"bubbleId": [7]}]', '{"bubbleId": "b"}'],
)
def test_a_part_of_the_order_that_cannot_be_read_is_told(store, run, tmp_path, gone):
    rows = dict([*_in_a_log(["a"], ["b"], ["c"]), *_said("a", "b", "c")])
    rows[f"composerConvHeaders:{FIRST}:000001"] = gone
    said = run(store({}, more=list(rows.items())))
    text = _stored(tmp_path)[1]
    assert [line for line in text.split("\n") if line] == ["> a", "> c"]
    assert "Messages missing from the database: 1" in said
    assert "Messages in no conversation, not read: 1" in said


@pytest.mark.parametrize(
    "log",
    [
        None,
        7,
        {},
        {"chunkCount": "1", "count": 1},
        {"chunkCount": 1},
        {"count": 1},
        {"chunkCount": 1, "count": -1},
    ],
)
def test_an_order_in_the_conversation_counts_without_such_rows(store, run, tmp_path, log):
    run(store({FIRST: TALK}, headerLog=log))
    assert ANSWERED in _stored(tmp_path)[1]


def test_what_the_user_typed_is_whole(store, run, tmp_path):
    typed = f"The <user_query>first</user_query> tag, {ASKED}"
    run(store({FIRST: [_bubble(1, typed), ANSWER, _bubble(1, "And then?")]}))
    text = _stored(tmp_path)[1]
    assert f"> {typed}" in text and "> And then?" in text


def test_a_conversation_with_no_times_has_the_one_of_its_row(store, run, tmp_path):
    asked = {k: v for k, v in QUESTION.items() if k != "createdAt"}
    run(store({FIRST: [asked]}))
    assert _stored(tmp_path)[2][0]["authored_at"] == "2025-11-03T10:00:00+00:00"


CALLS = {
    "[Read /w/a.py]": ("read_file", {"target_file": "/w/a.py"}),
    "[Edit /w/b.py]": ("search_replace", {"file_path": "/w/b.py", "new_string": ARGUMENT}),
    "[Write /w/c.py]": ("write", {"file_path": "/w/c.py", "contents": ARGUMENT}),
    "[Delete /w/d.py]": ("delete_file", {"target_file": "/w/d.py", "explanation": ARGUMENT}),
    "[Grep] host in /w": ("grep", {"pattern": "host", "path": "/w"}),
    "[Glob] *.py": ("glob_file_search", {"glob_pattern": "*.py", "target_directory": "/w"}),
    "[codebase_search]": ("codebase_search", {"query": ARGUMENT}),
}


@pytest.mark.parametrize("shown", CALLS)
def test_a_call_is_shown_as_in_a_transcript(store, run, tmp_path, shown):
    name, given = CALLS[shown]
    run(store({FIRST: [QUESTION, _call(name, given, {"contents": OUTPUT}), ANSWER]}))
    text = _stored(tmp_path)[1]
    assert text == f"> {ASKED}\n{shown}\n{ANSWERED}"


def test_what_cursor_made_of_a_call_is_read_when_the_call_is_gone(store, run, tmp_path):
    calls = [
        _call("run_terminal_cmd", None, params=json.dumps({"command": "make deploy"})),
        _call("read_file", None, params=json.dumps({"targetFile": "/w/a.py"})),
        _call("write", None, params=json.dumps({"relativeWorkspacePath": "c.py"})),
        _call("glob_file_search", None, params=json.dumps({"globPattern": "*.py"})),
    ]
    run(store({FIRST: [QUESTION, *calls]}))
    shown = "[Bash] make deploy\n[Read /w/a.py]\n[Write c.py]\n[Glob] *.py"
    assert _stored(tmp_path)[1] == f"> {ASKED}\n{shown}"


def test_a_call_of_version_3_36_is_shown_the_same(store, run, tmp_path):
    calls = [
        _call("run_terminal_command_v2", None, params=json.dumps({"command": "make deploy"})),
        _call("read_file_v2", {"path": "/w/a.py"}, {"totalLinesInFile": OUTPUT}),
        _call("edit_file_v2", None, params=json.dumps({"relativeWorkspacePath": "/w/b.py"})),
        _call("ripgrep_raw_search", {"pattern": "host", "path": "/w", "outputMode": ARGUMENT}),
        _call("glob_file_search", {"globPattern": "*.py", "targetDirectory": "/w"}),
        _call("task_v2", None, params=json.dumps({"prompt": ARGUMENT})),
    ]
    run(store({FIRST: [QUESTION, *calls]}))
    shown = "[Bash] make deploy\n[Read /w/a.py]\n[Edit /w/b.py]\n[Grep] host in /w\n[Glob] *.py"
    assert _stored(tmp_path)[1] == f"> {ASKED}\n{shown}\n[task_v2]"


def test_outputs_are_filed_when_the_setting_asks_for_them(store, run, config, tmp_path):
    talk = [*TALK, _call("codebase_search", {"query": "a"}, {"codeResults": LOOSE})]
    config(convo={"capture": "all"})
    run(store({FIRST: talk}))
    text = _stored(tmp_path)[1]
    assert f"[Bash] make deploy\n→ REGION={OUTPUT}" in text and LOOSE in text
    assert THINKING not in text


def test_or_only_those_of_one_tool(store, run, config, tmp_path):
    talk = [*TALK, _call("codebase_search", {"query": "a"}, {"codeResults": LOOSE})]
    config(convo={"keep_tool_output": ["Bash"]})
    run(store({FIRST: talk}))
    text = _stored(tmp_path)[1]
    assert OUTPUT in text and LOOSE not in text


def test_a_private_part_and_a_secret_are_not_filed(store, run, tmp_path):
    key = "AKIA" + "Q7XW2LMZ9PRT4VBN"
    asked = _bubble(1, f"Use <private>hellebore</private> and {key} there.")
    run(store({FIRST: [asked, _call("run_terminal_cmd", {"command": f"use {key}"})]}))
    text = _stored(tmp_path)[1]
    assert "hellebore" not in text and key not in text and "there." in text


def test_a_private_mark_left_open_hides_only_its_own_message(store, run, tmp_path):
    run(store({FIRST: [_bubble(1, "The door is <private>hellebore"), ANSWER]}))
    text = _stored(tmp_path)[1]
    assert "hellebore" not in text and "The door is" in text and ANSWERED in text


ODD = [
    None,
    7,
    [],
    "text",
    {"type": 3, "text": OUTPUT},
    {"type": 2, "text": [OUTPUT]},
    {"type": 2, "toolFormerData": OUTPUT},
    {"type": 2, "toolFormerData": {"additionalData": {}, "result": OUTPUT}},
    {"type": 2, "toolFormerData": {"name": "write", "rawArgs": "{", "params": None}},
    {"type": 2, "createdAt": 7, "workspaceUris": 7, "lastTerminalCwd": [7]},
    {"type": 2, "workspaceProjectDir": [7]},
]


@pytest.mark.parametrize("odd", ODD)
def test_a_row_of_an_odd_shape_stops_nothing(store, run, config, tmp_path, odd):
    config(exclude_projects=["~/work/infra"])
    path = store({FIRST: [{**QUESTION, "workspaceUris": ["file:///w"]}, _bubble(2), ANSWER]})
    with closing(sqlite3.connect(path)) as db, db:
        value = json.dumps(odd)
        db.execute("UPDATE cursorDiskKV SET value=? WHERE key=?", (value, f"bubbleId:{FIRST}:b1"))
    run(path)
    text = _stored(tmp_path)[1]
    assert ASKED in text and ANSWERED in text and OUTPUT not in text


# ── What is counted and not filed ───────────────────────────────────────


def test_what_the_database_does_not_have_is_told(store, run, tmp_path):
    gone = [{"bubbleId": "gone", "type": 1}, {"bubbleId": "b0", "type": 1}]
    more = [
        ("composerData:empty", json.dumps({"composerId": "empty"})),
        ("composerData:null", None),
        ("composerData:broken", "{"),
        ("composerData:odd", json.dumps({"fullConversationHeadersOnly": 7})),
        ("composerData:part", json.dumps({"fullConversationHeadersOnly": gone})),
        ("bubbleId:part:b0", json.dumps(QUESTION)),
        (f"bubbleId:{FIRST}:loose", json.dumps(_bubble(2, LOOSE))),
        ("messageRequestContext:a", LOOSE),
    ]
    path = store({FIRST: TALK}, headers=[(FIRST, 0), ("empty", 0), ("elsewhere", 0)], more=more)
    said = run(path)
    assert "Conversations filed: 2" in said
    assert "Conversations with no messages in the database: 5" in said
    assert "Messages missing from the database: 1" in said
    assert "Messages in no conversation, not read: 1" in said
    assert LOOSE not in _stored(tmp_path)[1]


def test_nothing_is_told_of_what_is_not_there(store, run):
    said = run(store({FIRST: TALK}))
    for word in ("no messages", "missing", "in no conversation", "excluded", "Left out"):
        assert word not in said


def test_a_subagent_is_left_out_as_from_a_transcript(store, run, config, tmp_path):
    path = store({FIRST: TALK, "helper": [_bubble(1, LOOSE)]}, headers=[(FIRST, 0), ("helper", 1)])
    said = run(path)
    assert LOOSE not in _stored(tmp_path)[1] and "Left out, not typed by you: subagent 1" in said
    assert "no messages" not in said
    config(convo={"keep_tool_output": ["Task"]})
    run(path)
    assert LOOSE in _stored(tmp_path)[1]


# ── The database is only read ───────────────────────────────────────────


@pytest.mark.parametrize("wal", [False, True])
def test_the_database_and_its_folder_stay_as_they_were(store, run, wal):
    path = store({FIRST: TALK}, wal=wal)

    def state():
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in path.parent.iterdir()}

    before = state()
    assert run(path) and state() == before


def test_what_cursor_has_not_put_into_the_file_yet_is_read_too(store, run, tmp_path):
    path = store({}, wal=True)
    with closing(sqlite3.connect(path)) as cursor:
        cursor.execute("PRAGMA wal_autocheckpoint=0")
        rows = {
            f"composerData:{FIRST}": {"fullConversationHeadersOnly": [{"bubbleId": "b"}]},
            f"bubbleId:{FIRST}:b": QUESTION,
        }
        with cursor:
            for key, value in rows.items():
                cursor.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (key, json.dumps(value)))
        run(path)
    assert ASKED in _stored(tmp_path)[1]


def test_a_log_that_cursor_left_behind_stays_there(store, run, home, tmp_path):
    path, left = store({}, wal=True), home / "left"
    left.mkdir()
    with closing(sqlite3.connect(path)) as cursor:
        cursor.execute("PRAGMA wal_autocheckpoint=0")
        with cursor:
            cursor.execute("INSERT INTO cursorDiskKV VALUES ('composerData:x', NULL)")
        for name in ("state.vscdb", "state.vscdb-wal"):
            (left / name).write_bytes((path.parent / name).read_bytes())
    before = {p.name: p.read_bytes() for p in left.iterdir()}
    assert "with no messages in the database: 1" in run(left / "state.vscdb")
    assert {name: (left / name).read_bytes() for name in before} == before


def test_only_conversations_and_messages_are_asked_for(store, run, monkeypatch):
    more = [*_in_a_log(["a"], name="b"), *_said("a", name="b")]
    path = store({FIRST: TALK}, headers=[(FIRST, 0)], more=more)
    asked, connect = [], sqlite3.connect

    def watched(target, *args, **kwargs):
        db = connect(target, *args, **kwargs)
        if "state.vscdb" in str(target):
            db.set_trace_callback(asked.append)
        return db

    monkeypatch.setattr(cursor_import.sqlite3, "connect", watched)
    run(path)
    assert asked and not [q for q in asked if "ItemTable" in q or "cursorAuth" in q]
    of_table = [q for q in asked if "FROM cursorDiskKV" in q]
    kinds = ("composerData:", "composerConvHeaders:", "bubbleId:")
    assert of_table and all(any(kind in q for kind in kinds) for q in of_table)


def test_where_cursor_keeps_it(home, monkeypatch):
    inside = "User/globalStorage/state.vscdb"
    monkeypatch.setenv("APPDATA", str(home / "Roaming"))
    for platform, folder in (
        ("linux", ".config/Cursor"),
        ("darwin", "Library/Application Support/Cursor"),
        ("win32", "Roaming/Cursor"),
    ):
        monkeypatch.setattr("sys.platform", platform)
        assert database_path() == home / folder / inside


def test_it_is_read_from_there_when_none_is_given(store, run, home, monkeypatch, tmp_path):
    path = store({FIRST: TALK})
    monkeypatch.setattr(cursor_import, "database_path", lambda: path)
    run()
    assert ASKED in _stored(tmp_path)[1]


@pytest.mark.parametrize("kind", ["missing", "a folder", "no database", "another database"])
def test_what_is_no_database_of_cursor_is_refused(home, run, tmp_path, capsys, kind):
    path = home / "state.vscdb"
    home.mkdir()
    if kind == "a folder":
        path.mkdir()
    elif kind == "no database":
        path.write_text(f"{OUTPUT}\n" * 40, encoding="utf-8")
    elif kind == "another database":
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE other (key TEXT)")
    with pytest.raises(SystemExit) as stopped:
        run(path)
    said = capsys.readouterr()
    assert stopped.value.code == 1 and str(path) in said.err
    assert OUTPUT not in said.err and "Traceback" not in said.err
    assert not (tmp_path / "palace").exists()


# ── Again, and before ───────────────────────────────────────────────────


def test_a_second_run_adds_nothing(store, run, tmp_path):
    path = store({FIRST: TALK, "b": [QUESTION]})
    run(path)
    before = _stored(tmp_path)
    said = run(path)
    assert _stored(tmp_path) == before
    assert "Conversations filed: 0" in said
    assert "Conversations skipped (already filed): 2" in said


def test_one_that_went_on_is_filed_again_in_place(store, run, tmp_path):
    run(store({FIRST: [QUESTION], "b": [QUESTION]}))
    before = set(_stored(tmp_path)[0])
    said = run(store({FIRST: TALK}))
    ids, text, _metas = _stored(tmp_path)
    assert set(ids) == before and ANSWERED in text
    assert "Conversations filed: 1" in said and "(already filed): 1" in said


def test_a_dry_run_stores_nothing(store, run, tmp_path):
    said = run(store({FIRST: TALK}), "--dry-run")
    assert "DRY RUN" in said and "Conversations filed: 1" in said and "Drawers filed: 1" in said
    assert not (tmp_path / "palace").exists()


def test_the_wing_can_be_named(store, run, tmp_path):
    run(store({FIRST: TALK}), "--wing", "Cursor Old")
    assert _stored(tmp_path)[2][0]["wing"] == "cursor_old"


def test_a_palace_in_use_stops_it(store, run, monkeypatch, capsys):
    from mempalace.palace import MineAlreadyRunning

    def busy(_palace):
        raise MineAlreadyRunning("another mine is at work")

    monkeypatch.setattr(cursor_import, "mine_palace_lock", busy)
    with pytest.raises(SystemExit) as stopped:
        run(store({FIRST: TALK}))
    assert stopped.value.code == 1 and "another mine is at work" in capsys.readouterr().err


def test_one_that_fails_does_not_stop_the_others(store, run, monkeypatch, tmp_path, capsys):
    file_it = cursor_import._file_chunks_locked

    def broken(collection, source, *args, **kwargs):
        if source.endswith(FIRST):
            raise ValueError("no")
        return file_it(collection, source, *args, **kwargs)

    monkeypatch.setattr(cursor_import, "_file_chunks_locked", broken)
    with pytest.raises(SystemExit) as stopped:
        run(store({FIRST: TALK, "b": [_bubble(1, "And the other one?")]}))
    assert stopped.value.code == 1 and FIRST in capsys.readouterr().err
    assert "And the other one?" in _stored(tmp_path)[1]


# ── exclude_projects ────────────────────────────────────────────────────


def _kept_for(folder):
    name = str(folder).replace("\\", "/").strip("/").replace(":", "").replace("/", "-")
    return (Path("/x/.cursor/projects") / name).as_posix()


def _infra(home, inside=""):
    return (home / "work/infra" / inside).as_posix()


INFRA = {
    "the workspace": lambda home: {"workspaceUris": [Path(_infra(home)).as_uri()]},
    "a folder in it": lambda home: {"workspaceUris": [Path(_infra(home, "my app")).as_uri()]},
    "the name of its folder of files": lambda home: {
        "workspaceProjectDir": _kept_for(home / "work/infra")
    },
    "its terminal": lambda home: {"lastTerminalCwd": _infra(home)},
    "a file": lambda home: _call("read_file", {"target_file": _infra(home, "a.py")}),
    "a file, as Cursor saw it": lambda home: _call(
        "read_file", None, params=json.dumps({"targetFile": _infra(home, "a.py")})
    ),
    "a command": lambda _home: _call("run_terminal_cmd", {"command": "cat ~/work/infra/.env"}),
    "a file put into the message": lambda home: {
        "context": {"fileSelections": [{"uri": {"fsPath": _infra(home, "a.py")}}]}
    },
}


@pytest.mark.parametrize("way", INFRA)
def test_a_conversation_of_an_excluded_project_is_not_filed(
    home, store, run, config, tmp_path, way
):
    for name in ("infra", "app"):
        (home / "work" / name).mkdir(parents=True)
    odd = {**_bubble(2), **INFRA[way](home)}
    other = {**QUESTION, "workspaceUris": [(home / "work/app").as_uri()]}
    path = store({FIRST: [_bubble(1, ASKED), ANSWER, odd], "b": [other]})
    config(exclude_projects=["~/work/infra"])
    said = run(path)
    assert _stored(tmp_path)[1] == f"> {ASKED}"
    assert "Conversations of excluded projects, not stored: 1" in said
    assert FIRST not in said and "infra" not in said


def test_nor_one_that_reached_it_from_above_or_beside(home, store, run, config, tmp_path):
    for name in ("infra", "app"):
        (home / "work" / name).mkdir(parents=True)
    above = {"workspaceUris": [(home / "work").as_uri()]}
    beside = {"workspaceUris": [(home / "work/app").as_uri()]}
    inside = _call("read_file", {"target_file": "infra/a.py"})
    upward = _call("run_terminal_cmd", {"command": "cat ../infra/a.py"})
    talks = {
        "a": [{**QUESTION, **above}, inside],
        "b": [{**QUESTION, **beside}, upward],
        "c": [{**QUESTION, **beside}, inside],
    }
    path = store(talks)
    config(exclude_projects=["~/work/infra"])
    assert "Conversations of excluded projects, not stored: 2" in run(path)
    assert {m["source_file"] for m in _stored(tmp_path)[2]} == {"cursor-composer:c"}


def test_one_that_names_no_folder_is_left_out_when_a_project_is_excluded(
    store, run, config, tmp_path
):
    talks = {FIRST: TALK, "b": [{**QUESTION, "workspaceUris": ["file:///w/app"]}], "empty": []}
    path = store(talks)
    config(exclude_projects=["~/work/infra"])
    said = run(path)
    assert {m["source_file"] for m in _stored(tmp_path)[2]} == {"cursor-composer:b"}
    assert "Conversations that name no folder, not stored with exclude_projects: 1" in said
    assert "with no messages in the database: 1" in said and "of excluded projects" not in said


def _opened(folder):
    """Where version 3.36 writes the folder that was open: once, in the row of the conversation."""
    uri = {"$mid": 1, "fsPath": str(folder), "path": folder.as_posix(), "scheme": "file"}
    return {"workspaceIdentifier": {"id": "a1", "uri": uri}}


@pytest.mark.parametrize("name, filed", [("app", 1), ("infra", 0), ("infra/deep", 0)])
def test_the_folder_can_be_told_of_the_conversation(home, store, run, config, name, filed):
    path = store({FIRST: TALK}, **_opened(home / "work" / name))
    config(exclude_projects=["~/work/infra"])
    said = run(path)
    assert f"Conversations filed: {filed}" in said
    assert ("Conversations of excluded projects, not stored: 1" in said) == (not filed)
    assert "name no folder" not in said


def test_what_it_did_is_followed_from_there(home, store, run, config):
    for name in ("infra", "app"):
        (home / "work" / name).mkdir(parents=True)
    upward = _call("run_terminal_command_v2", None, params='{"command": "cat ../infra/a.py"}')
    path = store({FIRST: [QUESTION, upward]}, **_opened(home / "work/app"))
    config(exclude_projects=["~/work/infra"])
    assert "Conversations of excluded projects, not stored: 1" in run(path)


@pytest.mark.parametrize(
    "odd",
    [
        {"workspaceIdentifier": 7},
        {"workspaceIdentifier": {"id": "a1", "configPath": {"fsPath": "/w/all.code-workspace"}}},
        {"workspaceIdentifier": {"uri": 7}},
        {"workspaceIdentifier": {"uri": {"fsPath": 7}}},
        {"workspaceIdentifier": {"uri": {"fsPath": ""}}},
        {"workspaceUris": 7},
        {"workspaceUris": [""]},
    ],
)
def test_a_folder_that_cannot_be_read_is_not_told(store, run, config, odd):
    path = store({FIRST: TALK}, **odd)
    config(exclude_projects=["~/work/infra"])
    assert "name no folder, not stored with exclude_projects: 1" in run(path)


def test_the_name_counts_only_when_the_folder_is_not_told(home, store, run, config, tmp_path):
    kept = {"workspaceProjectDir": _kept_for(home / "work/infra-docs")}
    open_ = {"workspaceUris": [(home / "work/infra-docs").as_uri()]}
    path = store({"a": [{**QUESTION, **kept, **open_}], "b": [{**QUESTION, **kept}]})
    config(exclude_projects=["~/work/infra"])
    assert "Conversations of excluded projects, not stored: 1" in run(path)
    assert {m["source_file"] for m in _stored(tmp_path)[2]} == {"cursor-composer:a"}


def test_a_worktree_of_the_conversation_counts(home, store, run, config, tmp_path):
    tree = {"worktreePath": _infra(home), "branchName": "x"}
    path = store({FIRST: [QUESTION]}, gitWorktree=tree)
    config(exclude_projects=["~/work/infra"])
    assert "Conversations of excluded projects, not stored: 1" in run(path)


def test_what_is_only_said_of_a_project_does_not_count(home, store, run, config, tmp_path):
    said_so = _bubble(1, f"Is {_infra(home)} excluded?", workspaceUris=["file:///w/app"])
    path = store({FIRST: [said_so, _call("codebase_search", {"query": "a"}, _infra(home))]})
    config(exclude_projects=["~/work/infra"])
    run(path)
    assert "excluded?" in _stored(tmp_path)[1]


def test_a_broken_list_of_projects_stops_it(store, run, config, tmp_path, capsys):
    config(exclude_projects="~/work/infra")
    with pytest.raises(SystemExit) as stopped:
        run(store({FIRST: TALK}))
    assert stopped.value.code == 1 and "exclude_projects" in capsys.readouterr().err
    assert not (tmp_path / "palace").exists()


# ── What else reads the palace ──────────────────────────────────────────


def test_a_sync_keeps_it(store, run, tmp_path):
    from mempalace.sync import sync_palace

    run(store({FIRST: TALK}))
    before = _stored(tmp_path)[0]
    report = sync_palace(str(tmp_path / "palace"), wing="wing_api", dry_run=False)
    assert report["no_source"] == 1 and _stored(tmp_path)[0] == before
