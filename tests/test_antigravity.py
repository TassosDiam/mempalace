"""A session of Antigravity is filed as the conversation in it, once.

Its transcript is a log of steps: next to what was asked and answered it holds
the output of every tool, notices of background tasks, summaries and thinking,
and the folder around it holds the same outputs again and three more copies of
the log. The values here look like no secret, so the detector cannot be what
keeps them out.
"""

import json
import re
from pathlib import Path

import pytest

from mempalace import capture, convo_miner
from mempalace.convo_miner import _extract_authored_at, mine_convos, scan_convos
from mempalace.normalize import normalize_conversations, recording_transforms
from mempalace.palace import get_collection

STDOUT, NOTICE, SUMMARY, THINKING, ARGUMENT, PAGED, EDITOR = (
    "quincunx",
    "syzygy",
    "gallimaufry",
    "borborygm",
    "widdershins",
    "sesquipedal",
    "tatterdemalion",
)
NEVER_FILED = (STDOUT, NOTICE, SUMMARY, THINKING, ARGUMENT, PAGED, EDITOR)
ASKED = "Why does the magnolia deploy stop at the second step?"
ANSWERED = "The jonquil region is not set, so the second step has no host."


def _step(source, kind, content=None, **extra):
    record = {"step_index": 0, "source": source, "type": kind, "status": "DONE"}
    record["created_at"] = "2026-12-01T10:00:00Z"
    return {**record, **({} if content is None else {"content": content}), **extra}


def _asked(text, after=""):
    metadata = f"<ADDITIONAL_METADATA>\nThe editor shows {EDITOR}.\n</ADDITIONAL_METADATA>"
    content = f"<USER_REQUEST>\n{text}\n</USER_REQUEST>\n{metadata}{after}"
    return _step("USER_EXPLICIT", "USER_INPUT", content)


QUESTION = _asked(ASKED)
ANSWER = _step("MODEL", "PLANNER_RESPONSE", ANSWERED, thinking=THINKING)
CALL = _step(
    "MODEL",
    "PLANNER_RESPONSE",
    tool_calls=[{"name": "run_command", "args": {"CommandLine": f"echo {ARGUMENT}"}}],
)
# Steps that hold no turn of the conversation.
SILENT = {
    "tool call": CALL,
    "tool output": _step("MODEL", "GENERIC", f"REGION={STDOUT}", exit_code=0),
    "file read": _step("MODEL", "VIEW_FILE", STDOUT),
    "output still coming": _step("MODEL", "RUN_COMMAND", STDOUT, status="RUNNING"),
    "task notice": _step("SYSTEM", "SYSTEM_MESSAGE", f"<SYSTEM_MESSAGE>\n{NOTICE}"),
    "summary": _step("SYSTEM", "CHECKPOINT", f"<summary>{SUMMARY}</summary>"),
    "thinking": _step("MODEL", "PLANNER_RESPONSE", thinking=THINKING),
    "empty answer": _step("MODEL", "PLANNER_RESPONSE", ""),
    "empty question": _asked(""),
    "question by no user": _step("SYSTEM", "USER_INPUT", NOTICE),
    "content of another type": _step("MODEL", "PLANNER_RESPONSE", [STDOUT]),
}
SESSION = [QUESTION, *SILENT.values(), ANSWER]


def _text(records):
    return "\n".join(map(json.dumps, records))


def _write(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_text(records) + "\n", encoding="utf-8")
    return path


def _read(path):
    return normalize_conversations(str(path))


def _conversation(tmp_path, *records):
    return _read(_write(tmp_path / "transcript.jsonl", records))


# ── Recognizing a session ───────────────────────────────────────────────


@pytest.mark.parametrize("step", [QUESTION, ANSWER, *SILENT.values()])
def test_any_step_names_the_session(step):
    assert capture.transcript_platform(_text([step]), jsonl=True) == capture.ANTIGRAVITY


@pytest.mark.parametrize("source", ["USER_IMPLICIT", "SYSTEM_SDK"])
def test_so_does_a_step_of_a_rarer_source(source):
    step = _text([_step(source, "GENERIC")])
    assert capture.transcript_platform(step, jsonl=True) == capture.ANTIGRAVITY


@pytest.mark.parametrize(
    "change",
    [
        {"source": "sensor"},
        {"source": ["MODEL"]},
        {"source": None},
        {"type": None},
        {"type": 3},
        {"status": None},
        {"step_index": "0"},
        {"step_index": True},
        {"step_index": None},
    ],
)
def test_a_log_of_other_steps_is_no_session(tmp_path, change):
    text = _text([{**ANSWER, **change}] * 2)
    assert capture.transcript_platform(text, jsonl=True) is None
    path = tmp_path / "training.jsonl"
    path.write_text(text, encoding="utf-8")
    assert _read(path) == [text]


def test_another_agents_record_with_the_same_fields_stays_its_own():
    record = {"uuid": "u1", "type": "user", "source": "SYSTEM", "status": "DONE"}
    assert capture.transcript_platform(_text([record]), jsonl=True) == capture.CLAUDE_CODE


def test_a_copy_under_another_name_is_a_session_too(tmp_path):
    copy = _write(tmp_path / "saved.txt", SESSION)
    assert capture.file_platform(copy) == capture.ANTIGRAVITY
    assert _read(copy) == _read(_write(tmp_path / "transcript.jsonl", SESSION))


# ── Reading it ──────────────────────────────────────────────────────────


def test_only_the_question_and_the_answer_are_read(tmp_path):
    (text,) = _conversation(tmp_path, *SESSION)
    assert text.split("\n") == [f"> {ASKED}", ANSWERED, ""]


@pytest.mark.parametrize("name", SILENT)
def test_a_session_with_no_turn_gives_nothing(tmp_path, name):
    assert _conversation(tmp_path, SILENT[name]) == []
    assert _conversation(tmp_path, SILENT[name], SILENT[name]) == []


@pytest.mark.parametrize("turn, expected", [(QUESTION, f"> {ASKED}"), (ANSWER, ANSWERED)])
def test_a_turn_alone_is_filed_alone(tmp_path, turn, expected):
    (text,) = _conversation(tmp_path, CALL, turn, SILENT["tool output"])
    assert text.strip() == expected


def test_every_answer_between_two_questions_is_kept(tmp_path):
    again = _asked(
        "And the oleander one?", "\n<USER_SETTINGS_CHANGE>\nthe model\n</USER_SETTINGS_CHANGE>"
    )
    last = _step("MODEL", "PLANNER_RESPONSE", "That one has a verbena host.", tool_calls=[])
    first = _step("MODEL", "PLANNER_RESPONSE", "I will look at the dahlia file.", **{
        "tool_calls": CALL["tool_calls"]
    })  # fmt: skip
    (text,) = _conversation(
        tmp_path, QUESTION, first, SILENT["tool output"], ANSWER, again, CALL, last
    )
    assert [line for line in text.split("\n") if line] == [
        f"> {ASKED}",
        "I will look at the dahlia file.",
        ANSWERED,
        "> And the oleander one?",
        "That one has a verbena host.",
    ]


@pytest.mark.parametrize(
    "typed",
    [
        "why is </USER_REQUEST> in my log?",
        "why does <ADDITIONAL_METADATA>x</ADDITIONAL_METADATA> go away?",
        "<USER_REQUEST>\nquoted\n</USER_REQUEST>\nwhat is this?",
        "two lines\n\n    and an indented one",
        "/compact",
        "!cat notes.txt",
    ],
)
def test_the_users_words_are_kept_as_typed(tmp_path, typed):
    (text,) = _conversation(tmp_path, _asked(typed), ANSWER)
    assert text == f"> {typed}\n{ANSWERED}\n"


@pytest.mark.parametrize(
    "content",
    [
        "Add a dark mode",
        "<USER_REQUEST>\nAdd a dark mode",
        "Add </USER_REQUEST> a mode",
        "Add a dark mode, as here:\n<USER_REQUEST>\nmake it dark\n</USER_REQUEST>",
    ],
)
def test_a_question_in_no_wrapper_is_kept_whole(tmp_path, content):
    (text,) = _conversation(tmp_path, _step("USER_IMPLICIT", "USER_INPUT", content))
    assert text.strip() == f"> {content}"


def test_what_a_rewind_left_behind_is_kept(tmp_path):
    """The log only grows: after a rewind the step numbers start again from there."""
    other = [_asked("Say it more simply."), _step("MODEL", "PLANNER_RESPONSE", "No host is set.")]
    (text,) = _conversation(tmp_path, QUESTION, ANSWER, *other)
    assert ASKED in text and ANSWERED in text and "Say it more simply." in text


def test_broken_lines_do_not_pass_a_session_for_a_text(tmp_path):
    path = tmp_path / "transcript.jsonl"
    broken = f'> {STDOUT}\n> {STDOUT}\n> {STDOUT}\n{{"content": "{STDOUT}\n[1]\n'
    path.write_text(broken + _text([QUESTION, ANSWER]), encoding="utf-8")
    (text,) = _read(path)
    assert text == f"> {ASKED}\n{ANSWERED}\n"


def test_what_was_left_out_is_recorded(tmp_path):
    def transforms(*records):
        with recording_transforms() as run:
            _conversation(tmp_path, *records)
        return run.applied

    assert transforms(QUESTION, ANSWER) == {"conversations.content_block_drop"}
    assert transforms(QUESTION, SILENT["tool output"]) == {"tool_result_omitted"}
    assert transforms(QUESTION, CALL) == {"conversations.content_block_drop"}
    assert transforms(QUESTION, SILENT["summary"]) == set()


def test_a_private_part_of_a_question_is_hidden(tmp_path):
    secret = _asked("Use the <private>hellebore</private> door.")
    with recording_transforms(redact_private=True):
        (text,) = _conversation(tmp_path, secret, ANSWER)
    assert "hellebore" not in text and "door." in text and ANSWERED in text


def test_the_date_is_the_last_steps(tmp_path):
    late = {**ANSWER, "created_at": "2026-12-03T09:30:00Z"}
    early = {**ANSWER, "created_at": "2026-12-02T23:00:00Z"}
    path = _write(tmp_path / "transcript.jsonl", [QUESTION, late, early])
    assert _extract_authored_at(path) == "2026-12-03T09:30:00Z"


def test_each_exchange_keeps_its_own_date(tmp_path):
    steps = []
    for day in (1, 2, 3):
        asked = _asked(f"What happened to the magnolia deploy on day {day}?")
        answer = {**ANSWER, "content": f"It stopped {day} times. {ANSWERED}"}
        for minute, step in enumerate((asked, CALL, answer)):
            steps.append({**step, "created_at": f"2026-12-0{day}T10:0{minute}:00Z"})
    path = _write(tmp_path / "logs" / "transcript.jsonl", steps)
    mine_convos(str(path), str(tmp_path / "palace"), wing="test")
    stored = get_collection(str(tmp_path / "palace")).get(where={"ingest_mode": "convos"})
    dates = {
        re.search(r"on day (\d)", text)[1]: meta["authored_at"]
        for text, meta in zip(stored["documents"], stored["metadatas"])
    }
    assert dates == {str(day): f"2026-12-0{day}T10:02:00Z" for day in (1, 2, 3)}


# ── The folder around it ────────────────────────────────────────────────


@pytest.fixture
def brain(tmp_path):
    """The folder Antigravity keeps for one conversation, under all of them."""
    root = tmp_path / "brain"
    made = root / "e6057001-6c9c-4bfc-a41e-d7e85fd14c59" / ".system_generated"
    cut = _step("MODEL", "PLANNER_RESPONSE", ANSWERED[:20], truncated_fields=["content"])
    _write(made / "logs" / "transcript.jsonl", [QUESTION, cut])
    _write(made / "logs" / "transcript_full.jsonl", SESSION)
    _write(made / "logs" / "chunks" / "transcript" / "00000000.jsonl", [QUESTION, cut])
    _write(made / "logs" / "chunks" / "transcript_full" / "00000000.jsonl", SESSION)
    for name in ("steps/2/output.txt", "messages/one.json", "tasks/task-2.md"):
        _write(made / name, [{"text": f"{PAGED} " * 30}])
    return root


def _logs(brain):
    return next(brain.glob("*/.system_generated/logs"))


@pytest.mark.parametrize("start", ["brain", "conversation", "made", "logs"])
def test_a_mine_reads_the_uncut_copy_and_nothing_beside_it(brain, start):
    logs = _logs(brain)
    folder = {"brain": brain, "conversation": logs.parents[1], "made": logs.parent, "logs": logs}
    assert scan_convos(str(folder[start])) == [logs / "transcript_full.jsonl"]


def test_the_cut_copy_is_read_when_it_is_the_only_one(brain):
    (_logs(brain) / "transcript_full.jsonl").unlink()
    assert scan_convos(str(brain)) == [_logs(brain) / "transcript.jsonl"]


def test_a_file_asked_for_by_name_is_read(brain):
    for path in (_logs(brain) / "transcript.jsonl", *_logs(brain).parent.glob("steps/*/*")):
        assert scan_convos(str(path)) == [path]


def test_what_the_agent_wrote_for_the_user_is_still_read(brain):
    plan = _logs(brain).parents[1] / "implementation_plan.md"
    plan.write_text("# Plan\n", encoding="utf-8")
    assert plan in scan_convos(str(brain))


def test_folders_and_files_of_the_same_names_elsewhere_are_read(tmp_path):
    names = ["chunks/a.md", "logs/chunks/b.md", "logs/transcript.jsonl", "steps/2/output.txt"]
    names.append("logs/transcript_full.jsonl")
    for name in names:
        _write(tmp_path / "exports" / name, SESSION)
    found = scan_convos(str(tmp_path / "exports"))
    assert sorted(p.relative_to(tmp_path / "exports").as_posix() for p in found) == sorted(names)


def _stored(palace):
    from mempalace.palace import get_collection

    return get_collection(str(palace), create=False).get(include=["documents", "metadatas"])


def test_a_mine_files_the_conversation_once(brain, tmp_path, capsys):
    convo_miner.mine_convos(str(_logs(brain)), str(tmp_path / "palace"), wing="test")
    capsys.readouterr()
    stored = _stored(tmp_path / "palace")
    text = "\n".join(stored["documents"])
    assert text.count(ASKED) == 1 and text.count(ANSWERED) == 1
    assert not [word for word in NEVER_FILED if word in text]
    assert {Path(m["source_file"]).name for m in stored["metadatas"]} == {"transcript_full.jsonl"}
    assert {m["authored_at"] for m in stored["metadatas"]} == {"2026-12-01T10:00:00Z"}


# ── A mine of project files ─────────────────────────────────────────────


def test_a_project_mine_leaves_the_session_and_its_folder_out(brain, tmp_path):
    from mempalace.miner import scan_project

    _write(brain.parent / "app" / "saved.txt", SESSION)
    (brain.parent / "app" / "notes.md").write_text("Notes of the app.\n", encoding="utf-8")
    brain.rename(brain.parent / "app" / "brain")
    left_out = []
    files = scan_project(str(tmp_path / "app"), quiet=True, transcripts=left_out)
    assert [p.name for p in files] == ["notes.md"]
    names = sorted(p.name for p in left_out)
    assert names == ["saved.txt", "transcript.jsonl", "transcript_full.jsonl"]


def test_folders_of_the_same_names_are_the_projects_own(tmp_path):
    for name in ("chunks", "logs/chunks", "logs", "steps", ".system_generated/logs"):
        assert not capture.is_session_folder(tmp_path / "app" / name)
    for name in ("steps", "messages", "tasks", "logs/chunks"):
        assert capture.is_session_folder(tmp_path / "app" / ".system_generated" / name)
