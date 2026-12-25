"""A Claude Code session is never filed as the JSON it is written in.

The conversation reader gave up on a session with fewer than two turns, and the
file was then filed as it is: every tool output whole, the files an edit had
before, attachments. The values here look like no secret, so the detector
cannot be what keeps them out.
"""

import itertools
import json
from pathlib import Path

import pytest

from mempalace import convo_miner, normalize as normalize_module
from mempalace.normalize import normalize, normalize_conversations, recording_transforms

STDOUT, OLD_FILE, THINKING, ATTACHED, RESULT = (
    "quernstone",
    "palimpsest",
    "haruspex",
    "ombudsman",
    "zeugma",
)
RAW_ONLY = (OLD_FILE, THINKING, ATTACHED, RESULT)
ASKED = "Why does the marigold deploy stop at the second step?"
ANSWERED = "The periwinkle region is not set, so the second step has no host."


def _record(kind, content, **extra):
    return {
        "parentUuid": None,
        "type": kind,
        "message": {"role": kind, "content": content},
        "uuid": "u1",
        "sessionId": "s1",
        **extra,
    }


QUESTION = _record("user", ASKED)
ANSWER = _record("assistant", [{"type": "text", "text": ANSWERED}])
CALL = _record(
    "assistant", [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "env"}}]
)
OUTPUT = _record(
    "user",
    [{"type": "tool_result", "tool_use_id": "t1", "content": f"REGION={STDOUT}"}],
    toolUseResult={"stdout": f"REGION={STDOUT}", "originalFile": OLD_FILE},
)

# Records that hold no turn of the conversation.
SILENT = {
    "tool output": OUTPUT,
    "thinking": _record("assistant", [{"type": "thinking", "thinking": THINKING}]),
    "reminder": _record("user", f"<system-reminder>\n{ATTACHED}\n</system-reminder>"),
    "empty": _record("user", ""),
    "attachment": {
        "type": "attachment",
        "uuid": "u2",
        "sessionId": "s1",
        "attachment": {"type": "file", "content": ATTACHED},
    },
    "workflow": {"type": "result", "agentId": "a1", "key": "k", "result": {"text": RESULT}},
    "snapshot": {"type": "file-history-snapshot", "messageId": "m1", "snapshot": {"f": OLD_FILE}},
    "title": {"type": "ai-title", "sessionId": "s1", "aiTitle": RESULT},
}
MARK = SILENT["title"]  # a record that names the session, for a file whose others do not


def _write(folder, records, name="session.jsonl"):
    path = folder / name
    lines = (r if isinstance(r, str) else json.dumps(r) for r in records)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _read(path):
    """The conversations of ``path``; both readers have to agree on them."""
    conversations = normalize_conversations(str(path))
    assert normalize(str(path)) == "\n\n".join(conversations)
    return conversations


# ── A session with no turn ──────────────────────────────────────────────


@pytest.mark.parametrize("name", SILENT)
def test_a_session_with_no_turn_gives_nothing(tmp_path, name):
    assert _read(_write(tmp_path, [SILENT[name], MARK])) == []


@pytest.mark.parametrize("file", ["session.jsonl", "SESSION.JSONL"])
@pytest.mark.parametrize("name", [n for n in SILENT if n != "snapshot"])
def test_so_does_a_session_of_one_record(tmp_path, name, file):
    assert _read(_write(tmp_path, [SILENT[name]], file)) == []


# ── A session with one turn ─────────────────────────────────────────────


def test_a_question_without_an_answer_is_filed_alone(tmp_path):
    assert _read(_write(tmp_path, [*SILENT.values(), QUESTION])) == [f"> {ASKED}\n"]


def test_an_answer_without_a_question_is_filed_alone(tmp_path):
    assert _read(_write(tmp_path, [*SILENT.values(), ANSWER])) == [f"{ANSWERED}\n"]


def test_a_session_of_tool_calls_is_filed_like_any_other(tmp_path):
    """The call and its output are one turn, as they are in a longer session."""
    alone = _read(_write(tmp_path, [CALL, OUTPUT]))
    assert alone == [f"[Bash] env\n→ REGION={STDOUT}\n"]
    asked = _read(_write(tmp_path, [QUESTION, CALL, OUTPUT]))
    assert asked == [f"> {ASKED}\n{alone[0]}"]


def test_no_mix_of_records_is_filed_as_json(tmp_path):
    turns = [(), (QUESTION,), (ANSWER,), (CALL, OUTPUT)]
    silent = [r for name, r in SILENT.items() if name != "tool output"]
    for turn, count in itertools.product(turns, (0, 1, 2)):
        for others in itertools.combinations(silent, count):
            for records in ([*others, *turn, MARK], [MARK, *turn, *others]):
                conversations = _read(_write(tmp_path, records))
                assert len(conversations) == bool(turn), records
                for text in conversations:
                    assert not text.lstrip().startswith("{"), records
                    assert not any(value in text for value in RAW_ONLY), records


# ── What makes a file a session ─────────────────────────────────────────


@pytest.mark.parametrize("name", ["saved.txt", "saved.json", "saved.md"])
@pytest.mark.parametrize("turn", [[], [QUESTION]])
def test_a_copy_under_another_name_is_a_session_too(tmp_path, name, turn):
    records = [SILENT["attachment"], SILENT["workflow"], *turn]
    assert _read(_write(tmp_path, records, name)) == [f"> {ASKED}\n"] * len(turn)


@pytest.mark.parametrize("turn", [[], [QUESTION]])
def test_broken_lines_do_not_pass_a_session_for_a_text(tmp_path, turn):
    """Three lines that begin with ">" mark a text that is filed as it is."""
    broken = ["> one", "> two", "> three", json.dumps(OUTPUT)[:-20]]
    path = _write(tmp_path, [SILENT["attachment"], *broken, *turn])
    assert _read(path) == [f"> {ASKED}\n"] * len(turn)


def test_a_session_of_two_turns_reads_as_before(tmp_path):
    path = _write(tmp_path, [*SILENT.values(), QUESTION, ANSWER])
    assert _read(path) == [f"> {ASKED}\n{ANSWERED}\n"]


NO_ID = {"type": "user", "message": {"role": "user", "content": ASKED}}


@pytest.mark.parametrize(
    "name, text",
    [
        ("one-turn.jsonl", json.dumps(NO_ID)),
        ("events.jsonl", '{"type": "click", "page": "/home"}\n{"type": "click", "page": "/"}'),
        ("module.json", json.dumps({"type": "module", "uuid": "u1", "items": [1]}, indent=2)),
        ("format.md", f"# Format\n\n{json.dumps(QUESTION)}\n\nEvery line is a record.\n"),
        ("notes.txt", "Remember the blue notebook."),
        ("quoted.jsonl", "\n".join(["> a", "> b", "> c", json.dumps(NO_ID), json.dumps(NO_ID)])),
        # A session of another agent is not this reader's to leave out.
        ("gemini.jsonl", json.dumps({"sessionId": "s1", "projectHash": "app"})),
    ],
)
def test_any_other_file_is_filed_as_before(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    assert _read(path) == [text]


def test_a_conversation_another_reader_knows_is_not_lost(tmp_path):
    """One line of JSON with a type and an id can still be an export of Claude.ai."""
    export = {
        "type": "conversation",
        "uuid": "u1",
        "chat_messages": [
            {"sender": "human", "text": ASKED},
            {"sender": "assistant", "text": ANSWERED},
        ],
    }
    assert _read(_write(tmp_path, [export])) == [f"> {ASKED}\n{ANSWERED}\n"]


def test_what_was_left_out_of_a_lone_turn_is_recorded(tmp_path):
    path = _write(tmp_path, [OUTPUT, SILENT["thinking"], QUESTION])
    with recording_transforms() as run:
        assert _read(path) == [f"> {ASKED}\n"]
    assert run.applied == {"tool_result_omitted", "conversations.content_block_drop"}


# ── Through the mine ────────────────────────────────────────────────────


def _mine(folder, palace, capsys):
    convo_miner.mine_convos(str(folder), str(palace), wing="app")
    return capsys.readouterr().out


def _stored(palace):
    return b"\n".join(p.read_bytes() for p in Path(palace).rglob("*") if p.is_file()).decode(
        "utf-8", "replace"
    )


def test_a_mine_files_the_turn_and_nothing_else_of_the_session(tmp_path, capsys):
    folder, palace = tmp_path / "convos", tmp_path / "palace"
    folder.mkdir()
    _write(folder, [*SILENT.values(), QUESTION], "one.jsonl")
    _write(folder, [*SILENT.values()], "none.jsonl")

    assert "Drawers filed: 1\n" in _mine(folder, palace, capsys)

    stored = _stored(palace)
    assert ASKED in stored
    assert [value for value in (STDOUT, *RAW_ONLY) if value in stored] == []


def test_a_session_with_no_turn_is_read_again_only_when_it_changes(tmp_path, capsys, monkeypatch):
    folder, palace = tmp_path / "convos", tmp_path / "palace"
    folder.mkdir()
    path = _write(folder, [*SILENT.values()])
    reads = []
    read = normalize_module.normalize_conversations_with_mtime

    def counted(filepath, **kwargs):
        reads.append(filepath)
        return read(filepath, **kwargs)

    monkeypatch.setattr(convo_miner, "normalize_conversations_with_mtime", counted)
    _mine(folder, palace, capsys)
    assert "Files skipped (already filed): 1\n" in _mine(folder, palace, capsys)
    assert len(reads) == 1

    _write(folder, [*SILENT.values(), QUESTION, ANSWER], path.name)
    assert "Drawers filed: 1\n" in _mine(folder, palace, capsys)
    assert len(reads) == 2
    assert ANSWERED in _stored(palace)
