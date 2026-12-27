"""The project miner and ``init`` never read an AI session transcript as a plain file.

A transcript holds every tool output of the session whole. The conversation
reader knows which parts of it are the conversation; the project miner took the
file as text and stored all of it, together with the ``tool-results/`` and
``subagents/`` folders Claude Code keeps beside it.

The values that must not be stored look like nothing in particular, so the
secret detector cannot be what keeps them out.
"""

import argparse
import json
import os
import re
import shlex
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from mempalace import capture
from mempalace.convo_miner import scan_convos
from mempalace.miner import mine, scan_project

SESSION = "0b9c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
OTHER_SESSION = "1c9c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"

# One made-up word per place a value can sit in. None of them looks like a secret.
STDOUT, FILE_TEXT, THINKING, PAGED, AGENT, WORKFLOW = (
    "quernstone",
    "palimpsest",
    "haruspex",
    "ombudsman",
    "zeugma",
    "vellichor",
)
KEPT = "marigold"


def _record(kind, content, **extra):
    record = {
        "parentUuid": None,
        "isSidechain": False,
        "type": kind,
        "message": {"role": kind, "content": content},
        "uuid": "5f0c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3",
        "sessionId": SESSION,
        "cwd": "/w/app",
    }
    return json.dumps({**record, **extra})


def session_text():
    """A short Claude Code session with a value in each place only a raw read takes."""
    return "\n".join(
        [
            json.dumps({"type": "file-history-snapshot", "messageId": "m1", "snapshot": {}}),
            _record("user", "Why does the deploy fail? " + "It stops at the second step. " * 4),
            _record(
                "assistant",
                [
                    {"type": "thinking", "thinking": f"the {THINKING} comes first"},
                    {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "env"}},
                ],
            ),
            _record(
                "user",
                [{"type": "tool_result", "tool_use_id": "t1", "content": f"REGION={STDOUT}"}],
                toolUseResult={"stdout": f"REGION={STDOUT}", "originalFile": FILE_TEXT},
            ),
            _record("assistant", [{"type": "text", "text": "The region is not set. " * 5}]),
        ]
    )


def codex_text():
    """A short Codex rollout with a value in the output of a command."""
    call = {"type": "function_call", "name": "shell", "arguments": "{}", "call_id": "c1"}
    output = {"type": "function_call_output", "call_id": "c1", "output": f"REGION={STDOUT}"}
    records = [
        ("session_meta", {"id": SESSION, "cwd": "/w/app", "cli_version": "0.166.0"}),
        ("event_msg", {"type": "user_message", "message": "Why does the deploy fail? " * 5}),
        ("response_item", call),
        ("response_item", output),
        ("event_msg", {"type": "agent_message", "message": "The region is not set. " * 5}),
    ]
    stamp = "2026-12-01T10:00:00.000Z"
    return "\n".join(
        json.dumps({"timestamp": stamp, "type": kind, "payload": payload})
        for kind, payload in records
    )


GEMINI_HEADER = {
    "sessionId": SESSION,
    "projectHash": "app",
    "startTime": "2026-12-01T10:00:00.000Z",
    "lastUpdated": "2026-12-01T10:00:00.000Z",
    "kind": "main",
}


def _gemini_messages():
    output = {"functionResponse": {"id": "c1", "response": {"output": f"REGION={STDOUT}"}}}
    call = {"id": "c1", "name": "run_shell_command", "args": {"command": "env"}, "result": [output]}
    ask = [{"text": "Why does the deploy fail? " * 5}]
    return [
        {"id": "m1", "timestamp": "t", "type": "user", "content": ask},
        {
            "id": "m2",
            "timestamp": "t",
            "type": "gemini",
            "content": "The region is not set. " * 5,
            "toolCalls": [call],
        },
    ]


def gemini_text():
    """A session as Gemini CLI writes it: a first line with no type, then the messages."""
    return "\n".join(map(json.dumps, [GEMINI_HEADER, *_gemini_messages()]))


def gemini_document(**kwargs):
    """The same as older versions of Gemini CLI wrote it, one JSON document."""
    return json.dumps({**GEMINI_HEADER, "messages": _gemini_messages()}, **kwargs)


def pi_text():
    """A session of the Pi agent with a value in the output of a command."""
    result = {"role": "toolResult", "toolName": "bash", "content": [{"type": "text"}]}
    result["content"][0]["text"] = f"REGION={STDOUT}"
    messages = [
        {"role": "user", "content": "Why does the deploy fail? " * 5},
        result,
        {"role": "assistant", "content": [{"type": "text", "text": "The region is not set."}]},
    ]
    records = [{"type": "session", "version": 3, "id": SESSION, "timestamp": "t", "cwd": "/w/app"}]
    records += [
        {"type": "message", "id": str(n), "parentId": None, "timestamp": "t", "message": message}
        for n, message in enumerate(messages)
    ]
    return "\n".join(map(json.dumps, records))


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def fill_project_folder(folder):
    """What Claude Code keeps for one project: a session, its folder, and ``memory/``."""
    _write(folder / f"{SESSION}.jsonl", session_text())
    _write(folder / SESSION / "tool-results" / "toolu_01.txt", f"{PAGED} " * 40)
    _write(
        folder / SESSION / "subagents" / "agent-a1.jsonl",
        _record("user", f"{AGENT} " * 40, agentId="a1", isSidechain=True),
    )
    _write(folder / SESSION / "workflows" / "wf_1.json", json.dumps({"result": f"{WORKFLOW} " * 9}))
    _write(folder / "memory" / "MEMORY.md", f"# Memory\n\n{KEPT} is the staging host. " * 6)
    return folder


@pytest.fixture
def claude_root(tmp_path):
    """``~/.claude/projects`` with one project in it."""
    root = tmp_path / ".claude" / "projects"
    fill_project_folder(root / "-w-app")
    return root


@pytest.fixture
def project(tmp_path):
    """An ordinary project with a transcript someone saved in it."""
    root = tmp_path / "app"
    _write(root / "notes.md", f"# Notes\n\nThe {KEPT} host is staging. " * 6)
    _write(root / "logs" / "run.jsonl", session_text())
    return root


def scanned(folder, **kwargs):
    return sorted(p.relative_to(folder).as_posix() for p in scan_project(str(folder), **kwargs))


def stored_text(palace):
    """Everything under the palace folder as bytes, whatever store it is in, but for the index file
    of ChromaDB: its unused part is memory of this process, which may hold another test's palace."""
    files = [p for p in Path(palace).rglob("*") if p.is_file() and p.name != "data_level0.bin"]
    return b"\n".join(p.read_bytes() for p in files).lower()


# ── What a transcript is ────────────────────────────────────────────────


@pytest.mark.parametrize("key", ["sessionId", "agentId", "uuid", "parentUuid"])
def test_a_typed_record_with_an_id_of_claude_code_is_a_transcript(key):
    assert capture.is_transcript_text(json.dumps({"type": "progress", key: "a1"}), jsonl=True)


@pytest.mark.parametrize(
    "record",
    [
        {"role": "user", "content": "hello"},
        {"sessionId": SESSION, "display": "a prompt of history.jsonl"},
        {"type": "click", "page": "/home"},
        {"type": "click", "uuid": None},
        {"type": "click", "uuid": ""},
        {"type": "click", "uuid": 7},
        {"type": "click", "uuid": None, "item": {"uuid": "a1"}},
        {"type": 3, "uuid": "a1"},
        {"event": {"type": "click", "uuid": "a1"}},
        {"text": json.dumps({"type": "user", "uuid": "a1"})},
        [{"type": "user", "uuid": "a1"}],
    ],
)
def test_other_json_lines_are_not_a_transcript(record):
    line = json.dumps(record)
    assert not capture.is_transcript_text(f"{line}\n{line}\n", jsonl=True)


@pytest.mark.parametrize("kind", ["session_meta", "event_msg", "response_item"])
def test_a_record_of_a_codex_rollout_is_a_transcript(kind):
    assert capture.is_transcript_text(json.dumps({"type": kind, "payload": {}}), jsonl=True)


@pytest.mark.parametrize(
    "record",
    [
        {"type": "session_meta"},
        {"type": "event_msg", "payload": "text"},
        {"type": "order", "payload": {"type": "event_msg"}},
        {"data": {"type": "event_msg", "payload": {}}},
    ],
)
def test_other_records_with_such_names_are_not(record):
    assert not capture.is_transcript_text(json.dumps(record), jsonl=True)


@pytest.mark.parametrize(
    "text, jsonl",
    [
        (gemini_text(), True),
        (gemini_text(), False),
        (gemini_document(), False),
        (gemini_document(indent=2), False),
        ("\n" + gemini_document(indent=2) + "\n", False),
        (json.dumps({"type": "session_metadata", **GEMINI_HEADER}), True),
        (json.dumps({"type": "session_metadata"}), True),
        ('{"$set": {"summary": "s"}}\n' + gemini_text(), True),  # the header is not first
    ],
)
def test_a_session_of_gemini_cli_is_a_transcript(text, jsonl):
    assert capture.transcript_platform(text, jsonl=jsonl) == capture.GEMINI


@pytest.mark.parametrize("version", [{"version": 3}, {}])  # the first version had no number
def test_a_session_of_pi_is_a_transcript(version):
    header = {"type": "session", **version, "id": SESSION, "timestamp": "t", "cwd": "/w/app"}
    assert capture.transcript_platform(json.dumps(header), jsonl=True) == capture.PI
    assert capture.transcript_platform(pi_text()) == capture.PI


@pytest.mark.parametrize(
    "record",
    [
        {"sessionId": SESSION, "startTime": "t"},
        {"sessionId": SESSION, "projectHash": None},
        {"sessionId": "", "projectHash": "app"},
        {"sessionId": SESSION, "projectHash": ""},
        {"projectHash": "app", "startTime": "t"},
        {"session": {"sessionId": SESSION, "projectHash": "app"}},
        {"type": "session", "version": 3},
        {"type": "session", "id": "a1", "version": 3},
        {"type": "session", "cwd": "/w/app"},
        {"type": "session", "id": 7, "cwd": "/w/app"},
        {"type": "session", "id": "", "cwd": "/w/app"},
        {"type": "login", "id": "a1", "cwd": "/w/app"},
        {"type": "login", "id": "a1", "cwd": "/w/app", "of": {"type": "session"}},
    ],
)
def test_other_records_and_documents_of_sessions_are_not(record):
    assert not capture.is_transcript_text(json.dumps(record), jsonl=True)
    assert not capture.is_transcript_text(json.dumps(record, indent=2))


def test_one_record_among_other_lines_is_enough():
    lines = [
        '{"type": "file-history-snapshot", "messageId": "m1"}',
        "not json at all",
        '{"event": {"type": "x", "uuid": "nested"}}',
        '{"type": "last-prompt", "sessionId": "s1"',  # cut in the middle of a write
        '{"type":"last-prompt","sessionId":"s1"}',
    ]
    assert capture.is_transcript_text("\n".join(lines), jsonl=True)
    assert not capture.is_transcript_text("\n".join(lines[:-1]), jsonl=True)


def test_a_document_is_not_read_as_lines():
    """A ``.json`` file is one document; its text may well hold a typed object with an id."""
    data = {"type": "module", "uuid": "a1", "items": [{"type": "x", "uuid": "a2"}]}
    assert not capture.is_transcript_text(json.dumps(data))
    assert not capture.is_transcript_text(json.dumps(data) + "\n")
    assert not capture.is_transcript_text(json.dumps(data, indent=2))
    listed = ",\n".join(json.dumps(item) for item in data["items"])
    assert not capture.is_transcript_text(f"[\n{listed}\n]\n")


def test_a_transcript_under_another_name_is_still_one():
    assert capture.is_transcript_text(session_text())
    assert capture.is_transcript_text("\n" + session_text())


def test_text_that_quotes_a_record_is_not_a_transcript():
    record = _record("user", "hi")
    assert not capture.is_transcript_text(f"# Format\n\n{record}\n\nEvery line is a record.\n")


def test_a_line_nested_too_deep_to_parse_is_passed_over():
    deep = '{"type":"x","uuid":"a1","d":' + "[" * 200_000 + "]" * 200_000 + "}"
    assert not capture.is_transcript_text(deep, jsonl=True)
    assert capture.is_transcript_text(f"{deep}\n{_record('user', 'hi')}", jsonl=True)


def test_reading_a_long_file_of_other_records_takes_linear_time():
    def seconds(lines):
        text = '{"event": {"type": "x", "uuid": "a1", "uuid2": "b"}}\n' * lines
        start = time.perf_counter()
        assert not capture.is_transcript_text(text, jsonl=True)
        return time.perf_counter() - start

    seconds(1_000)
    small = min(seconds(5_000) for _ in range(3))
    assert min(seconds(40_000) for _ in range(3)) < small * 24


@pytest.mark.parametrize("name", ["s.jsonl", "S.JSONL", "s.json", "s.txt"])
def test_a_transcript_file_is_known_by_its_first_lines(tmp_path, name):
    path = _write(tmp_path / name, session_text() + "\n" + "x" * (2 << 20))
    assert capture.is_transcript_file(path)


@pytest.mark.parametrize("name", ["s.jsonl", "S.JSONL"])
def test_a_transcript_of_one_record_is_known_by_the_files_name(tmp_path, name):
    """Of one line alone only the name says that it is a line and not a document."""
    path = _write(tmp_path / "app" / name, _record("user", f"{STDOUT} " * 40))
    assert capture.is_transcript_file(path)
    assert STDOUT.encode() not in stored_text(_mine(tmp_path / "app", tmp_path, files=[path]))
    path = _write(tmp_path / "s.json", _record("user", "hi"))
    assert not capture.is_transcript_file(path)


def test_the_first_id_may_come_after_a_long_line(tmp_path):
    first = json.dumps({"type": "file-history-snapshot", "note": "x" * 50_000})
    for name in ("s.jsonl", "s.txt"):
        path = _write(tmp_path / name, f"{first}\n{session_text()}")
        assert capture.is_transcript_file(path)


@pytest.mark.parametrize("name", ["s.jsonl", "s.txt"])
def test_a_transcript_file_may_start_with_a_byte_order_mark(tmp_path, name):
    path = tmp_path / name
    line = _record("user", "hi").encode() + b"\r\n"
    path.write_bytes(b"\xef\xbb\xbf" + line + line)
    assert capture.is_transcript_file(path)


def test_what_cannot_be_read_is_not_called_a_transcript(tmp_path):
    assert not capture.is_transcript_file(tmp_path / "missing.jsonl")
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe.jsonl")
        assert not capture.is_transcript_file(tmp_path / "pipe.jsonl")


# ── Where Claude Code keeps them ────────────────────────────────────────


def test_the_projects_folder_is_known_by_its_name(tmp_path):
    """Its folders start with a drive letter on Windows (``C--w-app``), so the name decides."""
    root = tmp_path / ".claude" / "projects"
    _write(root / "C--w-app" / "memory" / "MEMORY.md", "x")
    assert capture.is_claude_projects_folder(root)
    assert capture.in_claude_projects(root)
    assert capture.in_claude_projects(root / "C--w-app" / "memory")


def test_the_projects_folder_is_known_by_its_contents_anywhere(tmp_path):
    fill_project_folder(tmp_path / "backup" / "-w-app")
    assert capture.is_claude_projects_folder(tmp_path / "backup")
    assert capture.in_claude_projects(tmp_path / "backup" / "-w-app" / "memory")


def test_a_folder_with_other_folders_in_it_is_not_the_projects_folder(tmp_path):
    """Refusing to mine it would leave the rest of it out too."""
    fill_project_folder(tmp_path / "work" / "-w-app")
    _write(tmp_path / "work" / "app" / "notes.md", "x")
    assert not capture.is_claude_projects_folder(tmp_path / "work")
    assert not capture.in_claude_projects(tmp_path / "work" / "app")
    assert capture.in_claude_projects(tmp_path / "work" / "-w-app")


def test_a_dash_folder_without_a_transcript_means_nothing(tmp_path):
    _write(tmp_path / "data" / "-old" / "events.jsonl", '{"type": "click"}\n')
    assert not capture.is_claude_projects_folder(tmp_path / "data")
    assert not capture.in_claude_projects(tmp_path / "data" / "-old")
    assert not capture.is_claude_projects_folder(tmp_path / "missing")
    assert not capture.is_claude_projects_folder(tmp_path / "data" / "-old" / "events.jsonl")


def test_a_dash_folder_of_codex_sessions_is_not_claude_codes(tmp_path):
    _write(tmp_path / "root" / "-w-app" / "rollout-1.jsonl", codex_text())
    assert not capture.is_claude_projects_folder(tmp_path / "root")


def test_geminis_tool_outputs_are_a_session_folder(tmp_path):
    """Gemini CLI keeps the long outputs of all sessions of a project beside ``chats/``."""
    known = tmp_path / ".gemini" / "tmp" / "app" / "tool-outputs"
    known.mkdir(parents=True)
    assert capture.is_session_folder(known)
    copied = _write(tmp_path / "backup" / "chats" / "session-1.json", gemini_document()).parent
    (copied.parent / "tool-outputs").mkdir()
    assert capture.is_session_folder(copied.parent / "tool-outputs")
    assert not capture.is_session_folder(copied)


@pytest.mark.parametrize("chat", [None, "{}", "[]"])
def test_a_projects_own_tool_outputs_are_not(tmp_path, chat):
    _write(tmp_path / "app" / "tool-outputs" / "a.txt", f"{KEPT} " * 40)
    if chat:
        _write(tmp_path / "app" / "chats" / "one.json", chat)
    assert not capture.is_session_folder(tmp_path / "app" / "tool-outputs")
    assert "tool-outputs/a.txt" in scanned(tmp_path / "app")


def test_a_session_folder_is_known_beside_its_transcript(tmp_path):
    """Also in a copy of one project's folder, where nothing above it says Claude Code."""
    copy = fill_project_folder(tmp_path / "copy")
    assert capture.is_session_folder(copy / SESSION)
    assert not capture.is_session_folder(copy / "memory")


@pytest.mark.parametrize("held", ["tool-results", "subagents", "Subagents"])
def test_and_in_a_copy_without_it_by_what_it_holds(tmp_path, held):
    """Claude Code deletes a transcript after a while, so a backup can have the folder alone."""
    _write(tmp_path / "copy" / SESSION / held / "a.txt", f"{PAGED} " * 40)
    assert capture.is_session_folder(tmp_path / "copy" / SESSION)


@pytest.mark.parametrize("held", ["tool-results", "Subagents", "a-later-one"])
def test_a_session_folder_can_have_another_name(tmp_path, held):
    """A session saved under a name of the user's, with its folder."""
    _write(tmp_path / "copy" / "monday.jsonl", session_text())
    _write(tmp_path / "copy" / "monday" / held / "a.txt", f"{PAGED} " * 40)
    _write(tmp_path / "copy" / "tuesday" / held / "a.txt", f"{KEPT} " * 40)
    assert capture.is_session_folder(tmp_path / "copy" / "monday")
    assert not capture.is_session_folder(tmp_path / "copy" / "tuesday")


def test_a_folder_beside_the_session_of_another_agent_is_no_session_folder(tmp_path):
    _write(tmp_path / "app" / "monday.jsonl", codex_text())
    _write(tmp_path / "app" / "monday" / "subagents" / "notes.md", f"{KEPT} " * 40)
    assert not capture.is_session_folder(tmp_path / "app" / "monday")


def test_a_session_folder_outlives_its_transcript(claude_root):
    """Claude Code deletes transcripts after a while."""
    (claude_root / "-w-app" / f"{SESSION}.jsonl").unlink()
    assert capture.is_session_folder(claude_root / "-w-app" / SESSION)
    assert capture.is_session_folder(claude_root / "-w-app" / "old" / "Subagents")
    assert capture.is_session_folder(claude_root / "-w-app" / "old" / "tool-results")


@pytest.mark.parametrize("name", ["subagents", "tool-results", SESSION, "dataset"])
def test_a_projects_own_folder_of_that_name_is_not_a_session_folder(tmp_path, name):
    _write(tmp_path / "app" / name / "notes.md", "x")
    _write(tmp_path / "app" / "dataset.jsonl", '{"type": "row"}\n')
    assert not capture.is_session_folder(tmp_path / "app" / name)


# ── The scan ────────────────────────────────────────────────────────────


def test_the_scan_leaves_transcripts_out_and_says_which(project):
    _write(project / "logs" / "saved.json", session_text())
    _write(project / "logs" / "events.jsonl", '{"type": "click", "page": "/"}\n')
    _write(project / "chat.jsonl", '{"role": "user", "content": "hi"}\n')
    left_out = []
    files = scanned(project, transcripts=left_out)
    assert files == ["chat.jsonl", "logs/events.jsonl", "notes.md"]
    assert sorted(p.name for p in left_out) == ["run.jsonl", "saved.json"]


def test_an_explicit_include_does_not_bring_a_transcript_back(project):
    (project / ".gitignore").write_text("logs/\n")
    assert scanned(project, include_ignored=["logs/run.jsonl"]) == ["notes.md"]


def test_the_scan_of_one_projects_folder_takes_only_its_notes(claude_root):
    folder = claude_root / "-w-app"
    left_out = []
    assert scanned(folder, transcripts=left_out) == ["memory/MEMORY.md"]
    assert [p.name for p in left_out] == [f"{SESSION}.jsonl"]
    kept = scanned(folder, include_ignored=[SESSION, f"{SESSION}/tool-results/toolu_01.txt"])
    assert kept == ["memory/MEMORY.md"]


def test_the_scan_from_above_the_projects_folder_leaves_it_out_too(claude_root, tmp_path):
    _write(tmp_path / "notes.md", "x")
    assert scanned(tmp_path) == [".claude/projects/-w-app/memory/MEMORY.md", "notes.md"]


@pytest.mark.parametrize("inside", [SESSION, f"{SESSION}/tool-results", f"{SESSION}/subagents"])
def test_the_scan_of_a_session_folder_itself_is_empty(claude_root, inside):
    assert scanned(claude_root / "-w-app" / inside) == []


def test_a_projects_own_folders_are_scanned_as_before(tmp_path):
    for name in ("subagents/reviewer.md", "tool-results/a.txt", "dataset/a.md"):
        _write(tmp_path / name, "x")
    _write(tmp_path / "dataset.jsonl", '{"type": "row"}\n')
    assert len(scanned(tmp_path)) == 4


# ── The mine ────────────────────────────────────────────────────────────


def _mine(folder, tmp_path, **kwargs):
    palace = tmp_path / "palace"
    mine(str(folder), str(palace), **kwargs)
    return palace


def test_nothing_of_a_transcript_is_stored(project, tmp_path, capsys):
    stored = stored_text(_mine(project, tmp_path))
    assert KEPT.encode() in stored
    for word in (STDOUT, FILE_TEXT, THINKING, SESSION):
        assert word.encode() not in stored
    out = capsys.readouterr().out
    assert "Session transcripts skipped: 1 (mine them with --mode convos)" in out
    assert "Files:   1\n" in out


@pytest.mark.parametrize("name", ["rollout-1.jsonl", "saved.txt"])
def test_nothing_of_a_codex_rollout_is_stored(tmp_path, capsys, name):
    _write(tmp_path / "app" / "notes.md", f"{KEPT} " * 40)
    _write(tmp_path / "app" / "logs" / name, codex_text())
    stored = stored_text(_mine(tmp_path / "app", tmp_path))
    assert KEPT.encode() in stored
    assert STDOUT.encode() not in stored
    assert "Session transcripts skipped: 1 " in capsys.readouterr().out


@pytest.mark.parametrize(
    "name, text",
    [
        ("chats/session-1.jsonl", gemini_text()),
        ("chats/session-1.json", gemini_document(indent=2)),
        ("saved.json", gemini_document()),
        ("saved.txt", gemini_text()),
        ("logs/1_a.jsonl", pi_text()),
        ("saved.md", pi_text()),
    ],
)
def test_nothing_of_a_gemini_or_pi_session_is_stored(tmp_path, capsys, name, text):
    _write(tmp_path / "app" / "notes.md", f"{KEPT} " * 40)
    _write(tmp_path / "app" / name, text)
    stored = stored_text(_mine(tmp_path / "app", tmp_path))
    assert KEPT.encode() in stored
    assert STDOUT.encode() not in stored
    assert "Session transcripts skipped: 1 " in capsys.readouterr().out


def test_nothing_of_geminis_tool_outputs_is_stored(tmp_path, capsys):
    folder = tmp_path / ".gemini" / "tmp" / "app"
    _write(folder / "notes.md", f"{KEPT} " * 40)
    _write(folder / "chats" / "session-1.jsonl", gemini_text())
    _write(folder / "tool-outputs" / f"session-{SESSION}" / "shell_1.txt", f"{PAGED} " * 40)
    stored = stored_text(_mine(folder, tmp_path))
    assert KEPT.encode() in stored
    assert STDOUT.encode() not in stored
    assert PAGED.encode() not in stored
    with pytest.raises(capture.TranscriptsFolderError):
        _mine(folder / "tool-outputs", tmp_path)


def test_nothing_of_a_copy_without_its_transcripts_is_stored(tmp_path):
    copy = fill_project_folder(tmp_path / "copy")
    (copy / f"{SESSION}.jsonl").rename(copy / "monday.jsonl")
    _write(copy / "monday" / "tool-results" / "toolu_02.txt", f"{PAGED} " * 40)
    stored = stored_text(_mine(copy, tmp_path))
    assert KEPT.encode() in stored
    for word in (STDOUT, FILE_TEXT, THINKING, PAGED, AGENT, WORKFLOW):
        assert word.encode() not in stored


def test_nothing_of_a_session_folder_is_stored(claude_root, tmp_path, capsys):
    stored = stored_text(_mine(claude_root / "-w-app", tmp_path))
    assert KEPT.encode() in stored
    for word in (STDOUT, FILE_TEXT, THINKING, PAGED, AGENT, WORKFLOW):
        assert word.encode() not in stored
    assert "Session transcripts skipped: 1 " in capsys.readouterr().out


def test_a_mine_without_transcripts_does_not_mention_them(tmp_path, capsys):
    _write(tmp_path / "app" / "notes.md", f"{KEPT} " * 40)
    _mine(tmp_path / "app", tmp_path)
    assert "ranscripts skipped" not in capsys.readouterr().out


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_transcript_in_a_given_file_list_is_not_stored(project, tmp_path, capsys, dry_run):
    """``init`` and the daemon hand the mine a list; what it reads is looked at again."""
    files = [project / "notes.md", project / "logs" / "run.jsonl"]
    palace = _mine(project, tmp_path, files=files, dry_run=dry_run)
    if not dry_run:
        assert STDOUT.encode() not in stored_text(palace)
    out = capsys.readouterr().out
    assert "Session transcripts skipped: 1 " in out
    assert re.search(r"Files skipped \([^)]*\): 0\n", out)
    assert "run.jsonl" not in out


def test_a_record_past_the_first_lines_is_seen_when_the_file_is_read(tmp_path, capsys):
    """The scan reads the start of a file only, and a session may begin after it."""
    filler = json.dumps({"type": "file-history-snapshot", "note": KEPT * 20})
    lines = [filler] * ((capture.HEAD_BYTES // len(filler)) + 2)
    path = _write(tmp_path / "app" / "long.jsonl", "\n".join([*lines, session_text()]))
    assert not capture.is_transcript_file(path)
    palace = _mine(tmp_path / "app", tmp_path)
    assert STDOUT.encode() not in stored_text(palace)
    assert "Session transcripts skipped: 1 " in capsys.readouterr().out


@pytest.mark.parametrize("name", ["saved.txt", "saved.csv"])
def test_a_transcript_under_another_extension_is_not_stored(tmp_path, name):
    _write(tmp_path / "app" / name, session_text())
    assert STDOUT.encode() not in stored_text(_mine(tmp_path / "app", tmp_path))


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("inside", ["", f"-w-app/{SESSION}", f"-w-app/{SESSION}/tool-results"])
def test_the_projects_folder_is_refused(claude_root, tmp_path, inside, dry_run):
    folder = claude_root / inside
    with pytest.raises(capture.TranscriptsFolderError) as exc:
        _mine(folder, tmp_path, dry_run=dry_run)
    assert "--mode convos" in str(exc.value)
    assert str(folder) in str(exc.value)
    assert not (tmp_path / "palace").exists()


def test_a_refused_mine_releases_the_hooks_slot(claude_root, tmp_path, monkeypatch):
    slot = _write(tmp_path / "mine.pid", f"{os.getpid()} 1")
    monkeypatch.setenv("MEMPALACE_MINE_PID_FILE", str(slot))
    with pytest.raises(capture.TranscriptsFolderError):
        _mine(claude_root, tmp_path)
    assert not slot.exists()


def _mine_args(folder, palace, **extra):
    values = dict(
        dir=str(folder),
        palace=str(palace),
        mode="projects",
        wing=None,
        agent="mempalace",
        limit=0,
        dry_run=False,
        no_gitignore=False,
        include_ignored=[],
        extract="exchange",
        direct=True,
    )
    return argparse.Namespace(**{**values, **extra})


def test_the_command_says_which_mode_to_use(claude_root, tmp_path, capsys):
    from mempalace.cli import cmd_mine

    with pytest.raises(SystemExit) as exc:
        cmd_mine(_mine_args(claude_root, tmp_path / "palace"))
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("mempalace: ") and "--mode convos" in err
    assert "Traceback" not in err


def test_the_mcp_tool_and_the_daemon_say_it_too(claude_root, config, monkeypatch):
    from mempalace import mcp_server, service

    monkeypatch.setattr(mcp_server, "_config", config)
    result = mcp_server.tool_mine(source=str(claude_root))
    assert result["success"] is False and "--mode convos" in result["error"]

    result = service.execute_job(
        "mine", {"source": str(claude_root), "palace_path": config.palace_path}
    )
    assert result["success"] is False and "--mode convos" in result["error"]


# ── init ────────────────────────────────────────────────────────────────


def _init_config(tmp_path):
    cfg = MagicMock()
    cfg.palace_path = str(tmp_path / "palace")
    return cfg


def _after_init(folder, tmp_path, answer="", **extra):
    """Run init's last step; what it asked, and the two miners it may have called."""
    from mempalace.cli import _maybe_run_mine_after_init

    args = argparse.Namespace(dir=str(folder), yes=False, auto_mine=False, direct=True, **extra)
    with (
        patch("mempalace.miner.mine") as projects,
        patch("mempalace.convo_miner.mine_convos") as convos,
        patch("builtins.input", return_value=answer) as asked,
    ):
        _maybe_run_mine_after_init(args, _init_config(tmp_path))
    return asked.call_args.args[0], projects, convos


@pytest.mark.parametrize("inside", ["", "-w-app"])
def test_init_offers_the_conversations_of_the_projects_folder(
    claude_root, tmp_path, capsys, inside
):
    folder = claude_root / inside
    question, projects, convos = _after_init(folder, tmp_path)
    projects.assert_not_called()
    convos.assert_called_once_with(convo_dir=str(folder), palace_path=str(tmp_path / "palace"))
    assert "conversations" in question
    count = len(scan_convos(str(folder)))
    assert f"~{count} files (" in capsys.readouterr().out


def test_init_offers_the_conversations_of_a_folder_of_transcripts(tmp_path):
    _write(tmp_path / "saved" / "a.jsonl", session_text())
    _question, projects, convos = _after_init(tmp_path / "saved", tmp_path)
    projects.assert_not_called()
    convos.assert_called_once()


def test_init_names_the_mode_when_the_offer_is_declined(claude_root, tmp_path, capsys):
    _question, projects, convos = _after_init(claude_root, tmp_path, answer="n")
    projects.assert_not_called()
    convos.assert_not_called()
    expected = f"mempalace mine {shlex.quote(str(claude_root))} --mode convos"
    assert f"`{expected}`" in capsys.readouterr().out


def test_init_mines_a_project_as_before_and_counts_its_transcripts(project, tmp_path, capsys):
    question, projects, convos = _after_init(project, tmp_path)
    convos.assert_not_called()
    assert projects.call_args.kwargs["files"] == [project / "notes.md"]
    assert "conversations" not in question
    out = capsys.readouterr().out
    assert "~1 files" in out
    assert "Session transcripts skipped: 1 (mine them with --mode convos)" in out


def test_init_hands_the_daemon_a_conversation_mine(claude_root, tmp_path):
    from mempalace import cli

    routing = MagicMock(use_daemon=True)
    with (
        patch.object(cli, "_resolve_cli_write_routing_or_exit", return_value=routing),
        patch.object(cli, "_submit_daemon_cli_job") as submit,
    ):
        _after_init(claude_root, tmp_path)
    payload = submit.call_args.args[1]
    assert payload["mode"] == "convos"
    assert payload["files"] is None


def test_init_samples_no_transcript(project):
    """Its name search and the model's excerpts read what a mine would read."""
    from mempalace.entity_detector import scan_for_detection
    from mempalace.llm_refine import collect_corpus_text

    assert [p.name for p in scan_for_detection(str(project))] == ["notes.md"]
    _write(project / "saved.md", session_text())
    assert STDOUT not in collect_corpus_text(str(project))


def test_init_next_step_names_the_mode(claude_root, project, capsys):
    from mempalace.room_detector_local import detect_rooms_local

    detect_rooms_local(str(claude_root), yes=True)
    assert f"mempalace mine {claude_root} --mode convos\n" in capsys.readouterr().out
    detect_rooms_local(str(project), yes=True)
    assert f"mempalace mine {project}\n" in capsys.readouterr().out


def test_a_folder_of_transcripts_is_a_dialogue_with_an_ai(claude_root, tmp_path, capsys):
    """Known by the format: no session is opened as a sample of the user's prose."""
    from mempalace.cli import _run_pass_zero

    _write(tmp_path / "saved" / "a.jsonl", session_text())
    for folder in (claude_root, tmp_path / "saved"):
        result = _run_pass_zero(str(folder), str(tmp_path / "palace"), None)["result"]
        assert result["likely_ai_dialogue"] is True
        assert result["confidence"] == 1.0
        assert "Claude Code" in result["primary_platform"]
        assert "transcripts" in " ".join(result["evidence"])
    assert "Detected: Claude Code" in capsys.readouterr().out


def test_a_folder_of_codex_sessions_is_named_as_codexs(tmp_path):
    """And one with as many of Claude Code's is named as Claude Code's."""
    from mempalace.cli import _run_pass_zero

    root = tmp_path / ".codex" / "sessions"
    _write(root / "2026" / "12" / "01" / "rollout-1.jsonl", codex_text())

    def platform():
        result = _run_pass_zero(str(root), str(tmp_path / "palace"), None)["result"]
        assert result["likely_ai_dialogue"] is True
        return result["primary_platform"]

    assert platform() == "Codex (OpenAI)"
    _write(root / "a.jsonl", session_text())
    assert platform() == "Claude Code (Anthropic)"


@pytest.mark.parametrize("text, name", [(gemini_text(), "Gemini CLI (Google)"), (pi_text(), "Pi")])
def test_the_origin_is_the_agent_of_most_sessions(tmp_path, text, name):
    from mempalace.cli import _run_pass_zero

    def platform():
        result = _run_pass_zero(str(tmp_path / "saved"), str(tmp_path / "palace"), None)
        return result["result"]["primary_platform"]

    _write(tmp_path / "saved" / "b.jsonl", text)
    assert platform() == name
    _write(tmp_path / "saved" / "a.jsonl", codex_text())
    _write(tmp_path / "saved" / "c.jsonl", text)
    assert platform() == name
    _write(tmp_path / "saved" / "d.jsonl", codex_text())
    _write(tmp_path / "saved" / "e.jsonl", codex_text())
    assert platform() == "Codex (OpenAI)"


def test_a_project_with_a_transcript_is_judged_by_its_own_files(project, tmp_path):
    from mempalace.cli import _run_pass_zero

    _write(project / "story.md", "The harbour was quiet and the nets were dry. " * 20)
    result = _run_pass_zero(str(project), str(tmp_path / "palace"), None)["result"]
    assert result["likely_ai_dialogue"] is False


def test_the_conversation_mine_does_not_file_what_init_wrote(claude_root):
    for name in ("entities.json", "mempalace.yaml"):
        _write(claude_root / name, "{}")
    names = [p.name for p in scan_convos(str(claude_root))]
    assert sorted(names) == sorted([f"{SESSION}.jsonl", "MEMORY.md"])


@pytest.mark.parametrize("place", [".gemini/tmp/app", "backup"])
def test_nor_the_tool_outputs_of_gemini(tmp_path, place):
    """Each is the whole output of a command, too long for the session."""
    folder = tmp_path / place
    _write(folder / "chats" / "session-1.json", gemini_document())
    output = _write(folder / "tool-outputs" / "shell_1.txt", f"{PAGED} " * 40)
    assert [p.name for p in scan_convos(str(folder))] == ["session-1.json"]
    assert [p.name for p in scan_convos(str(tmp_path))] == ["session-1.json"]
    assert scan_convos(str(output)) == [output]  # asked for by name


def test_tool_outputs_beside_no_session_of_gemini_are_read(tmp_path):
    _write(tmp_path / "exports" / "tool-outputs" / "chat.md", "> Why?\nBecause.\n")
    assert [p.name for p in scan_convos(str(tmp_path / "exports"))] == ["chat.md"]
