"""A Codex rollout or a Pi session is never filed as the JSON it is written in.

One turn is enough to file it. With none, or when the rollout is one of a sub-agent,
nothing is filed and the file is read again only when it changes. A rollout that may
hold a conversation the reader cannot read is an error, and stays eligible for retry.
"""

import json
from unittest.mock import Mock

import pytest

from mempalace import convo_miner
from mempalace.convo_miner import _normalize_convo_conversations
from mempalace.normalize import (
    UnparsedCodexTranscriptError,
    _try_codex_jsonl,
    normalize,
    normalize_conversations,
    recording_transforms,
)

STDOUT, INJECTED = "quernstone", "ombudsman"
ASKED = "Why does the marigold deploy stop at the second step?"
ANSWERED = "The periwinkle region is not set, so the second step has no host."
META = {"type": "session_meta", "payload": {"id": "synthetic-session", "source": "vscode"}}
SUBAGENT = {"type": "session_meta", "payload": {"id": "s2", "source": {"subagent": "review"}}}


def _event(kind, **payload):
    return {"type": "event_msg", "payload": {"type": kind, **payload}}


def _item(kind, **payload):
    return {"type": "response_item", "payload": {"type": kind, **payload}}


def _message(role, text):
    block = {"type": "output_text" if role == "assistant" else "input_text", "text": text}
    return _item("message", role=role, content=[block])


def _write(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return path


def _rollout(path, events, meta=META):
    return _write(path, [meta, *events])


def _read(path):
    """The conversations of ``path``; both readers have to agree on them."""
    conversations = normalize_conversations(str(path))
    assert normalize(str(path)) == "\n\n".join(conversations)
    return conversations


# What a rollout holds next to the conversation (Codex 0.166 to 0.180).
NOTES = {
    "context": {"type": "turn_context", "payload": {"cwd": "/w/app"}},
    "state": {"type": "world_state", "payload": {"state": INJECTED}},
    "usage": {"type": "token_usage_record", "payload": {"total": 12}},
    "compaction": {"type": "compacted", "payload": {"message": INJECTED}},
    "count": _event("token_count", info=None),
    "started": _event("task_started", turn_id="1"),
    "complete": _event("task_complete", last_agent_message=None),
    "aborted": _event("turn_aborted", reason="interrupted"),
    "settings": _event("thread_settings_applied"),
    "thinking": _event("agent_reasoning", text=INJECTED),
    "blank": _event("user_message", message="  "),
    "command": _event("item_completed", item={"type": "CommandExecution", "output": STDOUT}),
    "change": _event("item_completed", item={"type": "FileChange", "diff": STDOUT}),
    "reasoning": _item("reasoning", summary=[]),
    "tools": _item("additional_tools", role="developer"),
    "call": _item("function_call", arguments=INJECTED),
    "output": _item("function_call_output", output=STDOUT),
    "custom output": _item("custom_tool_call_output", output=STDOUT),
    "instructions": _message("developer", INJECTED),
    "odd instructions": _item("message", role="developer", content=INJECTED),
    "environment": _message("user", f"<environment_context>{INJECTED}</environment_context>"),
    "nothing said": _item("message", role="assistant", content=[]),
}
# The same turn in both schemas Codex has written.
TURNS = {
    "event, user": (_event("user_message", message=ASKED), f"> {ASKED}\n"),
    "event, agent": (_event("agent_message", message=ANSWERED), f"{ANSWERED}\n"),
    "item, user": (_message("user", ASKED), f"> {ASKED}\n"),
    "item, agent": (_message("assistant", ANSWERED), f"{ANSWERED}\n"),
}


# ── Codex: one turn, none, or a sub-agent ───────────────────────────────


@pytest.mark.parametrize("name", TURNS)
def test_one_turn_is_enough(tmp_path, name):
    turn, filed = TURNS[name]
    assert _read(_rollout(tmp_path / "rollout.jsonl", [*NOTES.values(), turn])) == [filed]
    assert _read(_rollout(tmp_path / "rollout.jsonl", [turn])) == [filed]


@pytest.mark.parametrize("name", NOTES)
def test_a_rollout_with_no_turn_gives_nothing(tmp_path, name):
    assert _read(_rollout(tmp_path / "rollout.jsonl", [NOTES[name]])) == []


def test_so_does_one_that_was_only_opened(tmp_path):
    assert _read(_rollout(tmp_path / "rollout.jsonl", [])) == []
    assert _read(_rollout(tmp_path / "rollout.jsonl", NOTES.values())) == []


@pytest.mark.parametrize("schema", ["event", "item"])
def test_a_rollout_of_a_subagent_gives_nothing(tmp_path, schema):
    """What it was asked, another agent wrote: its answer is in the session that started it."""
    turns = [turn for name, (turn, _filed) in TURNS.items() if name.startswith(schema)]
    unknown = {"type": "future_record", "payload": {}}
    assert _read(_rollout(tmp_path / "rollout.jsonl", turns, meta=SUBAGENT)) == []
    assert _read(_rollout(tmp_path / "rollout.jsonl", [*turns, unknown], meta=SUBAGENT)) == []


@pytest.mark.parametrize("name", ["saved.txt", "saved.json", "saved.md"])
def test_a_copy_under_another_name_is_a_rollout_too(tmp_path, name):
    turn, filed = TURNS["item, user"]
    assert _read(_rollout(tmp_path / name, [NOTES["output"], turn])) == [filed]
    assert _read(_rollout(tmp_path / name, [NOTES["output"]])) == []


def test_quoted_lines_do_not_make_it_plain_text(tmp_path):
    """Three lines that begin with ">" mark a plain transcript, also when a record is broken."""
    path = _rollout(tmp_path / "rollout.jsonl", [NOTES["output"]])
    path.write_text(path.read_text("utf-8") + f"> {STDOUT}\n" * 3, encoding="utf-8")
    assert _read(path) == []


# ── Codex: what the reader does not know ────────────────────────────────

UNREAD = {
    "event": _event("future_conversation_format"),
    "record": {"type": "future_record", "payload": {"text": ASKED}},
    "item": _item("future_message", text=ASKED),
    "completed item": _event("item_completed", item={"type": "UserMessage", "content": ASKED}),
    "completed item of no type": _event("item_completed", item=ASKED),
    "text that is no string": _event("user_message", message={"text": ASKED}),
    "content that is no list": _item("message", role="user", content=ASKED),
    "content of unknown blocks": _item("message", role="assistant", content=[{"words": ASKED}]),
    "payload that is no object": {"type": "event_msg", "payload": ASKED},
}


@pytest.mark.parametrize("reader", [normalize, normalize_conversations])
@pytest.mark.parametrize("name", UNREAD)
def test_an_unread_conversation_is_an_error_not_json(tmp_path, reader, name):
    records = [NOTES["count"], UNREAD[name], NOTES["complete"]]
    source = _rollout(tmp_path / "rollout.jsonl", records)
    original = source.read_bytes()
    with pytest.raises(UnparsedCodexTranscriptError, match="refusing raw JSON fallback"):
        reader(str(source))
    assert source.read_bytes() == original


@pytest.mark.parametrize("name", UNREAD)
def test_a_turn_next_to_it_is_filed(tmp_path, name):
    turn, filed = TURNS["item, user"]
    assert _read(_rollout(tmp_path / "rollout.jsonl", [UNREAD[name], turn])) == [filed]


# ── Codex: a rollout without its first record ───────────────────────────


@pytest.mark.parametrize("name", ["event, user", "event, agent"])
def test_events_are_read_without_the_session_meta(tmp_path, name):
    turn, filed = TURNS[name]
    assert _read(_write(tmp_path / "cut.jsonl", [NOTES["output"], turn])) == [filed]


@pytest.mark.parametrize("name", ["item, user", "item, agent"])
def test_items_are_not_since_it_may_be_a_subagent(tmp_path, name):
    path = _write(tmp_path / "cut.jsonl", [NOTES["output"], TURNS[name][0]])
    with pytest.raises(UnparsedCodexTranscriptError):
        normalize_conversations(str(path))


def test_with_no_turn_it_gives_nothing(tmp_path):
    assert _read(_write(tmp_path / "cut.jsonl", [NOTES["output"], NOTES["environment"]])) == []


def test_a_file_not_known_to_be_a_rollout_needs_more(tmp_path):
    """Two turns, as before: one record that looks right can stand in any file."""
    turns = [TURNS["event, user"][0], TURNS["event, agent"][0]]
    one, two = ("\n".join(map(json.dumps, [SUBAGENT, *turns[:n]])) for n in (1, 2))
    assert _try_codex_jsonl(one) is None
    assert _try_codex_jsonl(two) == f"> {ASKED}\n{ANSWERED}\n"
    assert _try_codex_jsonl(two, session=True) is None


# ── Pi ──────────────────────────────────────────────────────────────────

PI = {"type": "session", "version": 3, "id": "s1", "cwd": "/w/app"}
FIRST_PI = {"type": "session", "id": "s1", "cwd": "/w/app"}  # the oldest ones have no version


def _pi(role, content):
    return {"type": "message", "id": "m1", "message": {"role": role, "content": content}}


PI_OUTPUT = _pi("toolResult", [{"type": "text", "text": STDOUT}])


@pytest.mark.parametrize("header", [PI, FIRST_PI])
def test_a_pi_session_is_filed_from_its_first_turn_on(tmp_path, header):
    path, question = tmp_path / "session.jsonl", _pi("user", ASKED)
    answer = _pi("assistant", [{"type": "text", "text": ANSWERED}])
    assert _read(_write(path, [header])) == []
    assert _read(_write(path, [header, PI_OUTPUT])) == []
    assert _read(_write(path, [header, question, PI_OUTPUT])) == [f"> {ASKED}\n"]
    assert _read(_write(path, [header, PI_OUTPUT, answer])) == [f"{ANSWERED}\n"]
    whole = [f"> {ASKED}\n{ANSWERED}\n"]
    assert _read(_write(path, [header, question, PI_OUTPUT, answer])) == whole


# ── What the miner does with them ───────────────────────────────────────


def _mined(source, monkeypatch, dry_run=False):
    register, collection = Mock(), Mock()
    monkeypatch.setattr(convo_miner, "_register_file", register)
    found = _normalize_convo_conversations(
        source, str(source), collection, "test", "agent", "exchange", dry_run
    )
    assert collection.mock_calls == []
    return found, register


@pytest.mark.parametrize("dry_run", [False, True])
def test_an_unread_source_is_not_registered_and_can_be_retried(
    tmp_path, monkeypatch, caplog, dry_run
):
    source = _rollout(tmp_path / "rollout.jsonl", [UNREAD["event"]])
    found, register = _mined(source, monkeypatch, dry_run)
    assert found is None
    register.assert_not_called()
    assert "source remains eligible for retry" in caplog.text

    _rollout(source, [_event("user_message", message=ASKED), UNREAD["event"]])
    (conversations, _mtime), register = _mined(source, monkeypatch, dry_run)
    assert conversations == [f"> {ASKED}\n"]
    register.assert_not_called()


@pytest.mark.parametrize(
    "rows", [[META], [SUBAGENT, TURNS["item, user"][0]], [PI, PI_OUTPUT]], ids=str
)
def test_a_source_with_nothing_to_file_is_registered(tmp_path, monkeypatch, caplog, rows):
    source = _write(tmp_path / "session.jsonl", rows)
    found, register = _mined(source, monkeypatch)
    assert found is None
    register.assert_called_once()
    assert caplog.text == ""


def test_left_out_output_is_stamped(tmp_path):
    path = _rollout(tmp_path / "rollout.jsonl", [NOTES["output"], TURNS["item, user"][0]])
    with recording_transforms() as run:
        assert normalize_conversations(str(path))
    assert run.applied == {"tool_result_omitted"}


@pytest.mark.parametrize("reader", [normalize, normalize_conversations])
def test_unrelated_plain_text_and_json_fallback_are_unchanged(tmp_path, reader):
    source = tmp_path / "notes.json"
    text = '{"personal_note": "Remember the blue notebook"}'
    source.write_text(text, encoding="utf-8")
    expected = text if reader is normalize else [text]
    assert reader(str(source)) == expected
