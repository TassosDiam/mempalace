"""``convo.capture`` on the routes that do not go through a mine: ``mempalace sweep``, the Hermes
provider and the diary entry of the Stop hook.

The records are those of ``test_convo_capture.py``, so what leaves a mine has to leave here too.
"""

import argparse
import json
from collections import Counter

import pytest
from test_convo_capture import (
    ANSWER,
    ANSWERED,
    ARGUMENT,
    AROUND,
    ASKED,
    INJECTED,
    KEPT_TEXT,
    LEAVES,
    ONCE,
    OUTPUT,
    QUESTION,
    QUEUED,
    SAID_WORDS,
    SECOND,
    SESSION,
    STAYS,
    TWICE,
    _call,
    _queued,
    _read,
    _result,
    _says,
    _user,
    _write,
)
from test_hermes_integration import (  # noqa: F401  (fixtures, one of them autouse)
    _isolate_palace_env,
    integration_module,
    provider,
)

from mempalace import hooks_cli, service, sweeper
from mempalace.capture import ALL, MESSAGES, Capture, left_out_line
from mempalace.cli import cmd_sweep
from mempalace.normalize import normalize_conversations, recording_transforms
from mempalace.palace import get_collection
from mempalace.sweeper import parse_claude_jsonl, read_messages, sweep, sweep_directory

WORDS = (OUTPUT, ARGUMENT, INJECTED)


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    """Sets ``convo`` of the config every route reads."""
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(config))
    monkeypatch.delenv("MEMPALACE_CONVO_CAPTURE", raising=False)
    monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)

    def write(convo, **others):
        (config / "config.json").write_text(json.dumps({"convo": convo, **others}), "utf-8")

    return write


def _numbered(records, first=0):
    """Each record with an id and a time of its own, as Claude Code writes them."""
    ids = [
        {"uuid": f"u{first + i}", "timestamp": f"2026-12-01T10:{first + i:02d}:00Z"}
        for i in range(len(records))
    ]
    return [{**record, **own} for record, own in zip(records, ids)]


# ── sweep ───────────────────────────────────────────────────────────────


def _messages(folder, records, mode=MESSAGES, keep=(), **options):
    path = _write(folder, _numbered(records))
    return read_messages(str(path), Capture(mode, frozenset(keep)), **options)


@pytest.mark.parametrize("name", LEAVES)
def test_what_leaves_a_mine_leaves_a_sweep(tmp_path, name):
    records, label = LEAVES[name]
    messages, run = _messages(tmp_path, [QUESTION, *records, ANSWER])
    texts = [m["content"] for m in messages]
    assert texts[0] == ASKED and texts[-1] == ANSWERED
    assert not any(word in text for text in texts for word in WORDS)
    assert run.left_out == ({} if label is None else {label: 1})


def _lines(text):
    return [line for line in text.replace("\n> ", "\n").removeprefix("> ").split("\n") if line]


SAME = {
    **{name: records for name, (records, _line) in STAYS.items()},
    **{name: [_user(text)] for name, text in KEPT_TEXT.items()},
    **{name: [_user(text)] for name, (text, _kept) in AROUND.items()},
    **{name: records for name, records in (*ONCE.items(), *TWICE.items())},
    "noise of the harness": [_user(f"<command-name>/x</command-name>\n{SECOND}")],
}


@pytest.mark.parametrize("name", [*ONCE, *TWICE])
def test_with_all_a_sweep_takes_a_queued_prompt_too(tmp_path, name):
    records = [QUESTION, *(ONCE | TWICE)[name], ANSWER]
    messages = list(parse_claude_jsonl(str(_write(tmp_path, _numbered(records)))))
    mined, _run = _read(tmp_path, records, ALL)
    typed = [_lines(m["content"]) for m in messages if m["role"] == "user"]
    said = [line[2:] for line in mined.splitlines() if line.startswith("> ")]
    assert [line for lines in typed for line in lines if OUTPUT not in line] == said
    assert len({m["uuid"] for m in messages}) == len(messages)


@pytest.mark.parametrize("prompt", [None, "", [], 7])
def test_but_not_one_with_no_prompt(tmp_path, prompt):
    records = _numbered([QUESTION, _queued(prompt), ANSWER])
    messages = parse_claude_jsonl(str(_write(tmp_path, records)))
    assert [m["content"] for m in messages] == [ASKED, ANSWERED]


@pytest.mark.parametrize("name", SAME)
def test_a_sweep_stores_the_text_a_mine_stores(tmp_path, name):
    records = [QUESTION, *SAME[name], ANSWER]
    messages, _run = _messages(tmp_path, records)
    mined, _run = _read(tmp_path, records)
    assert [line for m in messages for line in _lines(m["content"])] == _lines(mined)


def test_each_message_keeps_what_tells_it_apart(tmp_path):
    records = [QUESTION, _queued(QUEUED), _call("AskUserQuestion"), _result("the larkspur one")]
    messages, _run = _messages(tmp_path, records)
    assert [(m["uuid"], m["role"], m["content"]) for m in messages] == [
        ("u0", "user", ASKED),
        ("u1", "user", QUEUED),
        ("u2", "assistant", "[AskUserQuestion]"),
        ("u3", "user", "→ the larkspur one"),
    ]
    assert {m["session_id"] for m in messages} == {"s1"}
    assert messages[1]["timestamp"] == "2026-12-01T10:01:00Z"
    assert {m["encoding"] for m in messages} == {"utf-8"}


def test_the_encoding_is_that_of_the_line(tmp_path):
    path = _write(tmp_path, _numbered([QUESTION, ANSWER]))
    path.write_bytes(path.read_bytes().replace(b"periwinkle", b"caf\xe9"))
    messages, _run = read_messages(str(path), Capture())
    assert messages[1]["content"].startswith("The café region")
    assert [m["encoding"] for m in messages] == ["utf-8", "windows-1252"]


def test_thinking_and_pictures_leave(tmp_path):
    blocks = [
        {"type": "thinking", "thinking": INJECTED},
        {"type": "image", "source": {"data": OUTPUT}},
        {"type": "text", "text": ANSWERED},
    ]
    messages, _run = _messages(tmp_path, [{**ANSWER, "message": {"role": "assistant", "content": blocks}}])  # fmt: skip
    assert [m["content"] for m in messages] == [ANSWERED]


def test_records_that_cannot_be_stored_are_passed_over(tmp_path):
    """Without an id a message has no drawer, so it is not the copy that is kept either."""
    path = tmp_path / "session.jsonl"
    anonymous = {k: v for k, v in _queued(QUEUED).items() if k != "uuid"}
    records = [*_numbered([QUESTION]), anonymous, *_numbered([_user(QUEUED), ANSWER], 5)]
    lines = ["[]", "7", "{", *map(json.dumps, records)]
    path.write_text("\n".join(lines) + "\n", "utf-8")
    messages, _run = read_messages(str(path), Capture())
    assert [m["content"] for m in messages] == [ASKED, QUEUED, ANSWERED]
    assert [r["content"] for r in parse_claude_jsonl(str(path))] == [ASKED, QUEUED, ANSWERED]


def test_a_private_pair_over_two_messages_hides_what_is_between(tmp_path):
    records = [
        _user(f"Look:\n<private>{INJECTED}"),
        _says(f"Seen {INJECTED}."),
        _user(f"{INJECTED}</private>\nand {ASKED}"),
        ANSWER,
    ]
    messages, _run = _messages(tmp_path, records)
    texts = [m["content"] for m in messages]
    assert len(texts) == 3 and texts[-1] == ANSWERED
    assert ASKED in texts[1] and not any(INJECTED in text for text in texts)
    assert messages[1]["uuid"] == "u2"
    assert not any(ord(c) in (0xE000, 0xE001) for text in texts for c in text)
    texts = [m["content"] for m in _messages(tmp_path, records, redact_private=False)[0]]
    assert sum(INJECTED in text for text in texts) == 3


def test_a_private_tag_that_a_cut_would_take_away_still_hides(tmp_path):
    lines = ["head"] * 30 + ["<private>"] + ["middle"] * 30 + [INJECTED]
    records = [QUESTION, _call("Bash", command="env"), _result("\n".join(lines))]
    messages, _run = _messages(tmp_path, records, keep=["Bash"])
    assert messages[-1]["content"].startswith("→ head")
    assert INJECTED not in messages[-1]["content"]


@pytest.mark.parametrize("name", ["Agent", "Task"])
def test_the_output_of_a_named_tool_stays_in_a_sweep(tmp_path, name):
    side = {**_user("Look at it."), "isSidechain": True}
    records = [QUESTION, _call(name), _result(OUTPUT), side]
    texts = [m["content"] for m in _messages(tmp_path, records, keep=[name])[0]]
    assert texts == [ASKED, f"[{name}]", f"→ {OUTPUT}", "Look at it."]
    texts = [m["content"] for m in _messages(tmp_path, records, keep=["Bash"])[0]]
    assert texts == [ASKED, f"[{name}]"]


def _stored(palace):
    rows = get_collection(str(palace)).get(include=["documents", "metadatas"])
    return dict(zip(rows["ids"], zip(rows["documents"], rows["metadatas"])))


def test_a_secret_in_a_message_is_hidden_before_it_is_stored(tmp_path):
    told = _user(f"{ASKED} It is at postgres://svc:quernstone-41@db.example.com/x")
    sweep(str(_write(tmp_path, _numbered([told]))), str(tmp_path / "palace"))
    ((text, _metadata),) = _stored(tmp_path / "palace").values()
    assert ASKED in text and "[redacted" in text and "quernstone" not in text


def test_with_all_a_record_of_another_type_is_none(tmp_path):
    """Neither a sweep nor a mine takes it for a message, whatever role it gives itself."""
    others = [{**QUESTION, "type": kind} for kind in ("api-request-blob", "system", "attachment")]
    none = [{**QUESTION, "message": message} for message in (7, None, "x", [])]
    system = {**QUESTION, "message": {"role": "system", "content": OUTPUT}}
    path = _write(tmp_path, _numbered([QUESTION, *others, *none, ANSWER]))
    assert [m["content"] for m in parse_claude_jsonl(str(path))] == [ASKED, ANSWERED]
    with recording_transforms(capture=Capture(ALL)):
        (mined,) = normalize_conversations(str(path))
    assert mined.count(ASKED) == 1 and mined.count(ANSWERED) == 1
    path = _write(tmp_path, _numbered([QUESTION, system]))
    assert [m["content"] for m in parse_claude_jsonl(str(path))] == [ASKED]


def test_the_line_of_what_was_left_out_begins_with_the_most():
    left_out = Counter({"origin peer": 1, "<ide_selection>": 1, "isMeta": 2})
    line = "Left out, not typed by you: isMeta 2, <ide_selection> 1, origin peer 1"
    assert left_out_line(left_out) == line


def test_a_sweep_stores_the_messages_only(tmp_path):
    result = sweep(str(_write(tmp_path, _numbered(SESSION))), str(tmp_path / "palace"))
    files = [p for p in (tmp_path / "palace").rglob("*") if p.is_file()]
    # What this one holds beside its rows is whatever was in memory, see test_convo_capture.py.
    written = b"\n".join(p.read_bytes() for p in files if p.name != "data_level0.bin")
    assert all(word.encode() in written for word in SAID_WORDS)
    assert not any(word.encode() in written for word in WORDS)
    assert result["left_out"] == {"isMeta": 2, "<ide_selection>": 1, "origin channel": 1}
    stored = _stored(tmp_path / "palace")
    assert len(stored) == result["drawers_added"] == 5
    document, metadata = stored["sweep_s1_u0"]
    assert document == f"USER: {ASKED}" and metadata["role"] == "user"
    assert "tool_result_omitted" in metadata["transforms"].split(",")
    assert sweep(str(tmp_path / "session.jsonl"), str(tmp_path / "palace"))["drawers_added"] == 0


def test_with_all_a_sweep_stores_what_it_did(tmp_path, settings):
    settings({"capture": "all"})
    path = _write(tmp_path, _numbered(SESSION))
    result = sweep(str(path), str(tmp_path / "palace"))
    stored = _stored(tmp_path / "palace")
    texts = [document for document, _metadata in stored.values()]
    assert sorted(texts) == sorted(
        f"{r['role'].upper()}: {r['content']}" for r in parse_claude_jsonl(str(path))
    )
    assert f'ASSISTANT: [tool_use: mcp__x__y input={{"query": "{ARGUMENT}"}}]' in texts
    assert f'USER: [tool_result: "{OUTPUT}"]' in texts and f"USER: {INJECTED}" in texts
    assert "USER: Try the camellia host first." in texts
    assert result["left_out"] == {} and result["drawers_added"] == 9
    assert not any("transforms" in metadata for _document, metadata in stored.values())


def test_the_variable_decides_for_a_sweep_too(tmp_path, settings, monkeypatch):
    settings({"capture": "all"})
    monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", "messages")
    sweep(str(_write(tmp_path, _numbered(SESSION))), str(tmp_path / "palace"))
    assert not any(OUTPUT in text for text, _metadata in _stored(tmp_path / "palace").values())


def test_a_sweep_follows_the_setting_for_private_spans(tmp_path, settings):
    settings({}, redact_private_spans=False)
    said = f"<private>{SECOND}</private>"
    sweep(str(_write(tmp_path, _numbered([_user(said)]))), str(tmp_path / "palace"))
    assert _stored(tmp_path / "palace")["sweep_s1_u0"][0] == f"USER: {said}"


@pytest.fixture
def projects(tmp_path):
    """The folder of Claude Code, with a session and the file of a subagent of it."""
    folder = tmp_path / ".claude" / "projects" / "-w-app"
    (folder / "s1" / "subagents").mkdir(parents=True)
    _write(folder, _numbered(SESSION))
    # Its records do not say whose they are; the folder does.
    _write(folder / "s1" / "subagents", _numbered([_user("Weigh the hyacinth."), ANSWER], 20))
    return folder


def test_a_sweep_leaves_the_files_of_subagents_out(tmp_path, projects, settings):
    result = sweep_directory(str(projects), str(tmp_path / "one"))
    assert result["files_succeeded"] == 2 and result["drawers_added"] == 5
    assert result["left_out"]["subagent"] == 2 and result["left_out"]["isMeta"] == 2
    for convo in ({"keep_tool_output": ["Agent"]}, {"capture": "all"}):
        settings(convo)
        palace = tmp_path / ("two" if "capture" in convo else "three")
        assert "subagent" not in sweep_directory(str(projects), str(palace))["left_out"]
        assert "USER: Weigh the hyacinth." in [text for text, _m in _stored(palace).values()]


# A prompt typed while the assistant works is written when the assistant takes it up, with the time it
# was typed. The records before it in the file are newer.
LATE = {**_queued(QUEUED), "uuid": "late", "timestamp": "2026-12-01T10:00:30Z"}


def _resumed(tmp_path, *more):
    """What a second sweep adds to a session that went on with the records ``more``."""
    path = _write(tmp_path, _numbered([QUESTION, _says("Looking."), _says("Still.")]))
    sweep(str(path), str(tmp_path / "palace"))
    with open(path, "a", encoding="utf-8") as f:
        f.writelines(json.dumps(record) + "\n" for record in more)
    before = set(_stored(tmp_path / "palace"))
    result = sweep(str(path), str(tmp_path / "palace"))
    added = set(_stored(tmp_path / "palace")) - before
    assert result["drawers_added"] == len(added) and result["drawers_skipped"] == 2
    return added


def test_a_prompt_that_is_older_than_the_records_before_it_is_not_lost(tmp_path):
    more = [LATE, *_numbered([ANSWER], 9)]
    assert _resumed(tmp_path, *more) == {"sweep_s1_late", "sweep_s1_u9"}


def test_neither_is_any_other_message_with_all(tmp_path, settings):
    settings({"capture": "all"})
    late = {**_user(QUEUED), "uuid": "late", "timestamp": LATE["timestamp"]}
    assert _resumed(tmp_path, late) == {"sweep_s1_late"}


def test_another_session_in_the_file_does_not_reach_the_cursor_for_it(tmp_path):
    """Two sessions in one file: each is resumed by its own times."""
    path = _write(tmp_path, _numbered([QUESTION, ANSWER]))
    sweep(str(path), str(tmp_path / "palace"))
    other = {**_user(SECOND), "sessionId": "s2", "uuid": "o1", "timestamp": "2026-12-02T10:00:00Z"}
    _write(tmp_path, [other, *_numbered([QUESTION, ANSWER])])
    result = sweep(str(path), str(tmp_path / "palace"))
    assert result["drawers_added"] == 1 and result["drawers_skipped"] == 1


SAID_LINE = " Left out, not typed by you: isMeta 2, <ide_selection> 1, origin channel 1\n"


@pytest.mark.parametrize("target", ["file", "folder"])
@pytest.mark.parametrize("route", ["command", "daemon"])
def test_a_sweep_says_what_it_left_out(tmp_path, capsys, settings, route, target):
    chats = tmp_path / "chats"
    chats.mkdir()
    path = _write(chats, _numbered(SESSION))
    path = str(path if target == "file" else chats)

    def run(palace):
        if route == "daemon":
            result = service.run_sweep({"target": path, "palace_path": str(palace)})
            assert result["success"]
        else:
            cmd_sweep(argparse.Namespace(target=path, palace=str(palace)))
        return capsys.readouterr().out

    assert SAID_LINE in run(tmp_path / "one")
    settings({"capture": "all"})
    assert "Left out" not in run(tmp_path / "two")


def test_a_failed_file_does_not_take_the_count_of_the_others(tmp_path, monkeypatch):
    chats = tmp_path / "chats"
    chats.mkdir()
    for name in ("a.jsonl", "b.jsonl", "c.jsonl"):
        records = [{**r, "sessionId": name} for r in _numbered(SESSION)]
        _write(chats, records, name)
    real = sweeper.sweep

    def broken(path, *args, **kwargs):
        if path.endswith("b.jsonl"):
            raise OSError("no")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(sweeper, "sweep", broken)
    result = sweep_directory(str(chats), str(tmp_path / "palace"))
    assert len(result["failures"]) == 1 and result["left_out"]["isMeta"] == 4


@pytest.mark.parametrize("convo", [{"capture": "all"}, {"keep_tool_output": ["Agent"]}, {}])
def test_the_file_of_a_subagent_does_not_hide_its_session(tmp_path, settings, convo):
    """It has the id of the session, is read before it, and its last message is a later one."""
    settings(convo)
    projects = tmp_path / ".claude" / "projects" / "-w-other"
    (projects / "s1" / "subagents").mkdir(parents=True)
    asked, answered = _numbered([QUESTION, ANSWER])
    late = {**_numbered([_user(OUTPUT)], 9)[0], "isSidechain": True}
    _write(projects, [asked, answered], "s1.jsonl")
    _write(projects / "s1" / "subagents", [late], "agent-1.jsonl")
    palace = tmp_path / "palace"
    added = 3 if convo else 2
    first = sweep_directory(str(projects), str(palace))
    assert (first["drawers_added"], first["drawers_skipped"]) == (added, 0)
    texts = {text.split(": ", 1)[1] for text, _metadata in _stored(palace).values()}
    assert texts == {ASKED, ANSWERED, *([OUTPUT] if convo else [])}

    more = _numbered([_user(SECOND)], 2)
    _write(projects, [asked, answered, *more], "s1.jsonl")
    again = sweep_directory(str(projects), str(palace))
    assert (again["drawers_added"], again["drawers_skipped"]) == (1, 1)


# ── Hermes ──────────────────────────────────────────────────────────────

TURN = [
    {"type": "text", "text": "Looking."},
    {"type": "tool_use", "id": "t1", "name": "terminal", "input": {"command": ARGUMENT}},
    {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": OUTPUT}]},
    {"type": "tool_use", "id": "t2", "name": "browser", "input": {}},
    {"type": "tool_result", "tool_use_id": "t2", "content": INJECTED},
    {"type": "tool_result", "tool_use_id": "t9", "content": INJECTED},
    {"type": "text", "text": ANSWERED},
]


def _filed(hermes, act, capture=None):
    """The turns that ``act`` puts in the queue of the provider."""
    hermes._initialized = True
    if capture is not None:
        hermes._capture = capture
    act()
    turns = []
    while not hermes._worker_queue.empty():
        task, payload = hermes._worker_queue.get_nowait()
        assert task == "file_turn"
        turns.append((payload["user"], payload["assistant"]))
    return turns


CALLS = "Looking.\n[tool_use: terminal]\n[tool_use: browser]"
HERMES = {
    "by default": (None, f"{CALLS}\n{ANSWERED}"),
    "messages": (Capture(), f"{CALLS}\n{ANSWERED}"),
    "one tool": (
        Capture(MESSAGES, frozenset({"terminal"})),
        f"Looking.\n[tool_use: terminal]\n[tool_result] {OUTPUT}\n[tool_use: browser]\n{ANSWERED}",
    ),
    "all": (
        Capture(ALL),
        f"Looking.\n[tool_use: terminal]\n[tool_result] {OUTPUT}\n[tool_use: browser]\n"
        f"[tool_result] {INJECTED}\n[tool_result] {INJECTED}\n{ANSWERED}",
    ),
}


@pytest.mark.parametrize("name", HERMES)
def test_a_turn_of_hermes(provider, name):  # noqa: F811
    capture, stored = HERMES[name]
    assert _filed(provider, lambda: provider.sync_turn(ASKED, TURN), capture) == [(ASKED, stored)]


def test_content_of_hermes_read_with_no_setting_is_whole(integration_module):  # noqa: F811
    assert integration_module._normalize_content(TURN) == HERMES["all"][1]


def test_an_output_of_hermes_goes_by_the_call_it_answers(provider):  # noqa: F811
    turn = [TURN[1], TURN[3], TURN[2], TURN[4]]
    calls = "[tool_use: terminal]\n[tool_use: browser]"
    keep = Capture(MESSAGES, frozenset({"terminal"}))
    filed = _filed(provider, lambda: provider.sync_turn(ASKED, turn), keep)
    assert filed == [(ASKED, f"{calls}\n[tool_result] {OUTPUT}")]


def test_a_turn_with_nothing_but_output_is_none(provider):  # noqa: F811
    assert _filed(provider, lambda: provider.sync_turn([TURN[2]], [TURN[5]])) == []
    assert len(_filed(provider, lambda: provider.sync_turn([TURN[2]], []), Capture(ALL))) == 1


def test_what_a_subagent_of_hermes_said_is_not_a_turn(provider):  # noqa: F811
    def act():
        provider.on_delegation("Weigh it.", OUTPUT, child_session_id="c1")

    both = [("[delegated task]\nWeigh it.", f"[subagent c1 returned]\n{OUTPUT}")]
    assert _filed(provider, act) == []
    assert _filed(provider, act, Capture(MESSAGES, frozenset({"terminal"}))) == []
    assert _filed(provider, act, Capture(MESSAGES, frozenset({"Agent"}))) == both
    assert _filed(provider, act, Capture(ALL)) == both


@pytest.mark.parametrize("convo", [{}, {"capture": "all"}, {"keep_tool_output": ["Agent"]}])
def test_hermes_reads_the_setting_when_a_session_starts(provider, settings, tmp_path, convo):  # noqa: F811
    settings(convo, palace_path=str(tmp_path / "palace"))
    provider.initialize("s1", hermes_home=str(tmp_path / "hermes"), platform="cli")
    try:
        provider._wake_up_done.wait(timeout=10)
        provider.sync_turn(ASKED, TURN)
        provider.on_delegation("Weigh it.", "hyacinth")
        provider._worker_queue.join()
        assert provider._write_failures == 0
    finally:
        provider.shutdown()
    stored = "\n".join(text for text, _metadata in _stored(tmp_path / "palace").values())
    assert ANSWERED in stored
    assert (OUTPUT in stored) == ("capture" in convo) and ("hyacinth" in stored) == bool(convo)


# ── The diary entry of the Stop hook ────────────────────────────────────


def _recent(folder, records, name="session.jsonl"):
    return hooks_cli._extract_recent_messages(str(_write(folder, records, name)))


@pytest.mark.parametrize("name", LEAVES)
def test_what_leaves_a_mine_leaves_the_diary_entry(tmp_path, name):
    assert _recent(tmp_path, [QUESTION, *LEAVES[name][0], ANSWER]) == [ASKED]


@pytest.mark.parametrize("name", AROUND)
def test_the_words_around_it_are_in_the_entry(tmp_path, name):
    written, kept = AROUND[name]
    # The first words decide whether a message says what the session is about.
    assert _recent(tmp_path, [_user(written)]) == [kept.strip()[:200]]


@pytest.mark.parametrize("name", ONCE)
def test_a_queued_prompt_is_in_the_entry_once(tmp_path, name):
    said = _recent(tmp_path, [QUESTION, *ONCE[name], ANSWER])
    assert said == [ASKED, QUEUED, *[SECOND] * ("both" in name)]


def test_a_command_with_a_slash_says_nothing_about_the_session(tmp_path):
    """The user typed it, so it is no matter of who wrote it: the entry has its own list."""
    command = "<command-name>/model</command-name>\n<command-args>x</command-args>"
    opened = f"<ide_opened_file>{INJECTED}</ide_opened_file>\n"
    stopped = [{"type": "text", "text": "[Request interrupted by user]"}]
    records = [_user(command), _user(opened + command), _user(stopped), QUESTION]
    assert _recent(tmp_path, records) == [ASKED]


def test_the_older_name_of_a_record_of_the_user(tmp_path):
    assert _recent(tmp_path, [{**QUESTION, "type": "human"}, ANSWER]) == [ASKED]


def test_records_that_name_no_type_are_read_as_before(tmp_path):
    record = {"message": {"role": "user", "content": ASKED}}
    codex = {"type": "event_msg", "payload": {"type": "user_message", "message": SECOND}}
    path = _write(tmp_path, [record, 7, [], codex, {"type": "user", "message": 7}])
    assert hooks_cli._extract_recent_messages(str(path)) == [ASKED, SECOND]


@pytest.mark.parametrize("kind", ["api-request-blob", "system", "a kind of tomorrow", "", 7, None])
def test_a_record_of_another_type_is_no_message_of_the_user(tmp_path, settings, kind):
    """Claude Code also keeps what it sent to the model, in the role of the user."""
    sent = f"{ASKED} <system-reminder>{INJECTED}</system-reminder>"
    copy = {
        "type": kind,
        "hash": "0f",
        "sessionId": SESSION,
        "message": {"role": "user", "content": [{"type": "text", "text": sent}]},
    }
    path = _write(tmp_path, [*_numbered([QUESTION]), copy, *_numbered([ANSWER], 1)])
    assert hooks_cli._extract_recent_messages(str(path)) == [ASKED]
    assert [m["content"] for m in read_messages(str(path), Capture())[0]] == [ASKED, ANSWERED]
    settings({"capture": "all"})
    assert hooks_cli._extract_recent_messages(str(path)) == [ASKED, sent[:200]]


def test_the_file_of_a_subagent_has_no_entry(tmp_path, projects, settings):
    path = projects / "s1" / "subagents" / "session.jsonl"
    """Also when what subagents say is stored: the entry names what the user typed."""
    assert hooks_cli._extract_recent_messages(str(path)) == []
    settings({"keep_tool_output": ["Agent"]})
    assert hooks_cli._extract_recent_messages(str(path)) == []
    sidechain = _user("Weigh the hyacinth.", isSidechain=True)
    assert _recent(tmp_path, [QUESTION, sidechain, ANSWER]) == [ASKED]


def test_with_all_the_entry_has_every_record_of_the_user(tmp_path, settings):
    settings({"capture": "all"})
    records = [
        QUESTION,
        _user(f"<bash-stdout>{OUTPUT}</bash-stdout>"),
        _user(INJECTED, isCompactSummary=True),
        _user([{"type": "text", "text": SECOND}], isSidechain=True),
        _queued(QUEUED),
    ]
    assert _recent(tmp_path, records) == [
        ASKED,
        f"<bash-stdout>{OUTPUT}</bash-stdout>",
        INJECTED,
        SECOND,
        QUEUED,
    ]


@pytest.mark.parametrize("name", ONCE)
def test_and_a_queued_prompt_once(tmp_path, settings, name):
    settings({"capture": "all"})
    said = _recent(tmp_path, [QUESTION, *ONCE[name], ANSWER])
    assert said == [ASKED, QUEUED, *[SECOND] * ("both" in name)]


def test_the_checkpoint_holds_what_was_typed(tmp_path, monkeypatch):
    filed = []
    monkeypatch.setattr(hooks_cli, "_queue_diary_checkpoint", lambda p: filed.append(p) or True)
    path = _write(tmp_path, SESSION)
    result = hooks_cli._save_diary_direct(str(path), "s1", agent_name="claude")
    said = f"{ASKED}|Is it the wisteria host?|Try the camellia host first."
    assert filed[0]["entry"].endswith(f"|session:s1|msgs:3|recent:{said}")
    assert result["messages_folded"] == 3
    assert not any(word in json.dumps(filed) for word in WORDS)
