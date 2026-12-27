"""A transcript of Cursor is filed as the conversation in it, or not at all.

Its lines have no type and no times, and hold what the user asked inside a tag, next to what
the editor added. What the tools gave back is in other folders of the project. Nobody has
documented the form, so a file with a line of another form is not read by guessing. The words
that must not be filed look like no secret, so the detector cannot be what keeps them out.
"""

import json
import os
import re
from pathlib import Path

import pytest

from mempalace import capture, convo_miner, exclusion
from mempalace.capture import ALL, Capture
from mempalace.convo_miner import _is_ai_tool_path, scan_convos
from mempalace.exclusion import ExcludedProjects
from mempalace.normalize import normalize_conversations, recording_transforms

EDITOR, FILE, OUTPUT, ARGUMENT, OTHER = (
    "tatterdemalion",
    "quincunx",
    "gallimaufry",
    "widdershins",
    "sesquipedal",
)
NEVER_FILED = (EDITOR, FILE, OUTPUT, ARGUMENT, OTHER)
ASKED = "Why does the magnolia deploy stop at the second step?"
ANSWERED = "The jonquil region is not set, so the second step has no host."
MESSAGES = Capture()
ID = "e6057001-6c9c-4bfc-a41e-d7e85fd14c59"
TIME = "<timestamp>Thursday, Jul 23, 2026, 11:20 PM (UTC+2)</timestamp>\n"
FOLLOWUP = "MemPalace save checkpoint. Call mempalace_checkpoint ONCE with: "


def _line(role, *blocks):
    content = [{"type": "text", "text": b} if isinstance(b, str) else b for b in blocks]
    return {"role": role, "message": {"content": content}}


def _asked(text, before=TIME, after=""):
    return _line("user", f"{before}<user_query>\n{text}\n</user_query>{after}")


def _call(name, **inputs):
    return {"type": "tool_use", "name": name, "input": inputs}


QUESTION = _asked(ASKED)
ANSWER = _line("assistant", ANSWERED)
ENDED = {"type": "turn_ended", "status": "success"}
STOPPED = {"type": "turn_ended", "status": "error", "error": "User aborted request"}


def _text(records):
    return "\n".join(r if isinstance(r, str) else json.dumps(r) for r in records) + "\n"


def _write(path, *records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_text(records), encoding="utf-8")
    return path


def _read(tmp_path, *records, capture=MESSAGES, name="copy.jsonl", **options):
    """The conversation in a file, if any, and the run that read it."""
    path = _write(tmp_path / name, *records)
    with recording_transforms(capture=capture, **options) as run:
        return "".join(normalize_conversations(str(path))), run


def _said(tmp_path, *records, **options):
    return _read(tmp_path, *records, **options)[0]


# ── Which file is one ───────────────────────────────────────────────────


@pytest.mark.parametrize("records", [[QUESTION, ANSWER], [ANSWER], [QUESTION, ENDED]])
@pytest.mark.parametrize("name", ["a.jsonl", "saved.txt"])
def test_a_transcript_is_known_by_its_lines(tmp_path, records, name):
    if name.endswith(".txt"):  # which has to have more than one line, as for any other agent
        records = [*records, ANSWER]
    assert capture.file_platform(_write(tmp_path / name, *records)) == capture.CURSOR


@pytest.mark.parametrize(
    "record",
    [
        {"type": "user", **QUESTION},
        {"role": "system", "message": QUESTION["message"]},
        {"role": "system", "message": {"role": "user", "content": ASKED}},
        {"role": "user", "content": ASKED},
        {"role": "user", "message": ASKED},
        {"role": "user", "message": {"text": ASKED}},
        ENDED,
        {"messages": [QUESTION]},
    ],
)
def test_records_of_another_form_are_not_cursors(tmp_path, record):
    assert capture.file_platform(_write(tmp_path / "a.jsonl", record, record)) is None


def test_the_records_of_other_agents_are_still_theirs(tmp_path):
    claude = {"type": "user", "sessionId": "s", "message": {"role": "user", "content": ASKED}}
    codex = {"type": "response_item", "payload": {"role": "user", "content": []}}
    for record, platform in ((claude, capture.CLAUDE_CODE), (codex, capture.CODEX)):
        assert capture.file_platform(_write(tmp_path / "a.jsonl", record)) == platform


# ── What is read of it ──────────────────────────────────────────────────


def test_the_question_and_the_answer(tmp_path):
    said, run = _read(tmp_path, QUESTION, ANSWER, ENDED)
    assert said == f"> {ASKED}\n{ANSWERED}\n"
    assert not run.left_out and not run.unknown_format


@pytest.mark.parametrize("last", [[], [ENDED], [STOPPED]])
@pytest.mark.parametrize("before", [TIME, ""])
def test_the_same_with_and_without_what_newer_versions_add(tmp_path, before, last):
    said = _said(tmp_path, _asked(ASKED, before), ANSWER, *last)
    assert said == f"> {ASKED}\n{ANSWERED}\n"


def test_a_question_alone_is_a_conversation(tmp_path):
    assert _said(tmp_path, QUESTION) == f"> {ASKED}\n"


@pytest.mark.parametrize("capture_", [Capture(), Capture(ALL)])
def test_a_file_with_nothing_said_files_nothing(tmp_path, capture_):
    empty = _line("assistant", " ")
    assert _said(tmp_path, empty, _asked(" "), ENDED, capture=capture_) == ""


def test_an_answer_in_parts_is_one_answer(tmp_path):
    parts = (_line("assistant", "First.", "Second."), _line("assistant", "Third."))
    assert _said(tmp_path, QUESTION, *parts) == f"> {ASKED}\nFirst.\nSecond.\nThird.\n"


@pytest.mark.parametrize("capture_", [Capture(), Capture(ALL)])
def test_only_what_is_in_the_tag_is_the_users(tmp_path, capture_):
    added = f"<attached_files>{FILE}</attached_files>\n"
    asked = _asked(ASKED, TIME + added, f"\n<open_files>{EDITOR}</open_files>")
    said, run = _read(tmp_path, asked, ANSWER, capture=capture_)
    assert said == f"> {ASKED}\n{ANSWERED}\n"
    assert run.left_out == {"outside <user_query>": 1}


def test_also_when_the_editor_adds_a_block_of_its_own(tmp_path):
    asked = _line("user", f"<open_files>{EDITOR}</open_files>", f"<user_query>{ASKED}</user_query>")
    said, run = _read(tmp_path, asked, ANSWER)
    assert said == f"> {ASKED}\n{ANSWERED}\n"
    assert run.left_out == {"outside <user_query>": 1}


def test_a_question_may_hold_the_same_tag(tmp_path):
    asked = "What does </user_query> close?\nAnd <user_query> open?"
    assert _said(tmp_path, _asked(asked)) == f"> {asked}\n"


def test_a_message_without_the_tag_is_the_editors_once_the_tag_was_seen(tmp_path):
    notice = _line("user", f"A background task ended: {OUTPUT}")
    said, run = _read(tmp_path, QUESTION, ANSWER, notice, _line("assistant", "Good."))
    assert said == f"> {ASKED}\n{ANSWERED}\nGood.\n"
    assert run.left_out == {"outside <user_query>": 1}


@pytest.mark.parametrize("before", ["", TIME])
def test_and_the_users_in_a_file_that_has_no_tags(tmp_path, before):
    asked = "Is a <user_query> closed?\n<timestamp>now</timestamp>"
    said, run = _read(tmp_path, _line("user", before + asked), ANSWER)
    assert said == f"> {asked}\n{ANSWERED}\n"
    assert not run.left_out


def test_what_our_own_hook_asks_for_is_not_the_users(tmp_path):
    hook = Path(__file__).parents[1] / "hooks" / "cursor" / "mempal_save_hook_cursor.sh"
    assert FOLLOWUP in hook.read_text(encoding="utf-8")
    followups = [_asked(FOLLOWUP + EDITOR), _line("user", FOLLOWUP + EDITOR)]
    for followup in followups:
        said, run = _read(tmp_path, _line("user", ASKED), ANSWER, followup)
        assert said == f"> {ASKED}\n{ANSWERED}\n"
        assert run.left_out == {"save checkpoint": 1}


def test_the_mark_for_hidden_thinking_is_no_answer(tmp_path):
    marked = [_line("assistant", "[REDACTED]"), _line("assistant", f"{ANSWERED}\n\n[REDACTED]")]
    assert _said(tmp_path, QUESTION, *marked) == f"> {ASKED}\n{ANSWERED}\n"
    for quoted in ("It writes\n[REDACTED]\nthere.", "What it writes is [REDACTED]"):
        assert _said(tmp_path, QUESTION, _line("assistant", quoted)) == f"> {ASKED}\n{quoted}\n"


# ── The calls of its tools ──────────────────────────────────────────────

CALLS = {
    "[Bash] make deploy": _call(
        "Shell", command="make deploy", description=ARGUMENT, working_directory="/w/app"
    ),
    "[Read /w/app/a.py]": _call("Read", path="/w/app/a.py"),
    "[Read /w/app/b.py:10-15]": _call("Read", path="/w/app/b.py", offset=10, limit=5),
    "[Write /w/app/c.py]": _call("Write", path="/w/app/c.py", contents=ARGUMENT),
    "[Edit /w/app/d.py]": _call(
        "StrReplace", path="/w/app/d.py", old_string=ARGUMENT, new_string=ARGUMENT
    ),
    "[Delete /w/app/e.py]": _call("Delete", path="/w/app/e.py"),
    "[Grep] host in /w/app": _call("Grep", pattern="host", path="/w/app"),
    "[Glob] *.py": _call("Glob", glob_pattern="*.py", target_directory="/w/app"),
    "[AskQuestion]": _call("AskQuestion", questions=[ARGUMENT]),
    "[CallDynamicTool]": _call("CallDynamicTool", toolName="x", arguments={"a": ARGUMENT}),
}


@pytest.mark.parametrize("shown", CALLS)
def test_a_call_is_shown_as_one_of_claude_code(tmp_path, shown):
    said = _said(tmp_path, QUESTION, _line("assistant", ANSWERED, CALLS[shown]))
    assert said == f"> {ASKED}\n{ANSWERED}\n{shown}\n"


def test_what_another_tool_was_given_is_stored_with_all(tmp_path):
    answer = _line("assistant", CALLS["[AskQuestion]"])
    assert f'[AskQuestion] {{"questions":["{ARGUMENT}"]}}' in _said(
        tmp_path, QUESTION, answer, capture=Capture(ALL)
    )


@pytest.mark.parametrize(
    "call",
    [
        _call("Shell"),
        _call("Read", path=None),
        _call("Delete", path=[ARGUMENT]),
        {"type": "tool_use", "name": "Shell", "input": ARGUMENT},
        {"type": "tool_use", "name": None, "input": None},
        {"type": "tool_use"},
        {"type": "tool_result", "content": OUTPUT},
        {"type": "image", "data": OUTPUT},
    ],
)
def test_a_call_of_an_odd_shape_stops_nothing(tmp_path, call):
    said = _said(tmp_path, QUESTION, _line("assistant", call, ANSWERED))
    assert ASKED in said and ANSWERED in said
    assert not [word for word in NEVER_FILED if word in said]


def test_a_command_is_redacted_as_one_before_it_is_cut(tmp_path):
    key = "q7Xw2LmZ9pRt4VbN8sKd3FgH"
    command = f"deploy {'a' * 170} {key} {'b' * 80}"
    said = _said(tmp_path, QUESTION, _line("assistant", _call("Shell", command=command)))
    assert key[:12] not in said and "deploy" in said and said.endswith("...\n")


def test_a_private_part_is_hidden(tmp_path):
    question = _asked("Use the <private>hellebore</private> door.")
    call = _call("Shell", command="open <private>hellebore</private> now")
    for capture_ in (Capture(), Capture(ALL)):
        said = _said(
            tmp_path,
            question,
            _line("assistant", ANSWERED, call),
            capture=capture_,
            redact_private=True,
        )
        assert "hellebore" not in said and "door." in said and "now" in said and ANSWERED in said


def test_what_was_left_out_is_recorded(tmp_path):
    def transforms(*records):
        return _read(tmp_path, *records)[1].applied

    assert transforms(QUESTION, ANSWER) == set()
    assert transforms(QUESTION, _line("assistant", {"type": "image"})) == {
        "conversations.content_block_drop"
    }
    assert transforms(QUESTION, _line("assistant", CALLS["[AskQuestion]"])) == {
        "conversations.tool_input_summarize"
    }


# ── A form nobody has seen ──────────────────────────────────────────────

ODD = {
    "a type": {"type": "assistant", **ANSWER},
    "another role": {"role": "tool", "message": {"content": [{"type": "text", "text": OUTPUT}]}},
    "another record": {"type": "tool_result", "output": OUTPUT},
    "a text for blocks": {"role": "assistant", "message": {"content": OUTPUT}},
    "a number for blocks": {"role": "assistant", "message": {"content": 7}},
    "a block that is a text": {"role": "assistant", "message": {"content": [OUTPUT]}},
    "a block with no type": {"role": "assistant", "message": {"content": [{"text": OUTPUT}]}},
    "a text that is a list": {
        "role": "assistant",
        "message": {"content": [{"type": "text", "text": [OUTPUT]}]},
    },
    "an end with a role": {**ENDED, "role": "assistant"},
    "no record": [OUTPUT],
    "no json": '{"role": "assistant", "mess',
    "a line of text": OUTPUT,
}


@pytest.mark.parametrize("name", ["copy.jsonl", "copy.json", "copy.txt", "copy.md"])
@pytest.mark.parametrize("capture_", [Capture(), Capture(ALL)])
@pytest.mark.parametrize("odd", ODD)
def test_a_line_of_another_form_makes_the_file_unknown(tmp_path, odd, capture_, name):
    said, run = _read(tmp_path, QUESTION, ODD[odd], ANSWER, capture=capture_, name=name)
    assert said == "" and run.unknown_format


def test_the_last_line_may_be_half_written(tmp_path):
    path = _write(tmp_path / "a.jsonl", QUESTION, ANSWER)
    half = json.dumps(ANSWER)[:40]
    path.write_text(path.read_text(encoding="utf-8") + half, encoding="utf-8")
    with recording_transforms(capture=Capture()) as run:
        assert normalize_conversations(str(path)) == [f"> {ASKED}\n{ANSWERED}\n"]
    for end in (f"{half}\n", OUTPUT):
        path.write_text(_text([QUESTION, ANSWER]) + end, encoding="utf-8")
        with recording_transforms(capture=Capture()) as run:
            assert normalize_conversations(str(path)) == [] and run.unknown_format


def test_what_is_kept_with_the_transcripts_in_another_form_is_not_stored(tmp_path):
    talk = f"user:\n{ASKED}\n\n[Tool result]\n{OUTPUT}\n"
    inside = f"project/agent-transcripts/{ID}.txt"
    said, run = _read(tmp_path, talk, name=inside)
    assert said == "" and run.unknown_format
    assert OUTPUT in _said(tmp_path, talk, name=f"project/{ID}.txt")


# ── Subagents ───────────────────────────────────────────────────────────

SUBAGENT = f"p/agent-transcripts/{ID}/subagents/one.jsonl"


def test_what_a_subagent_said_is_not_stored(tmp_path):
    said, run = _read(tmp_path, QUESTION, ANSWER, name=SUBAGENT)
    assert said == "" and run.left_out == {"subagent": 2} and not run.unknown_format


@pytest.mark.parametrize("capture_", [Capture(ALL), Capture(keep_tool_output=frozenset({"Task"}))])
def test_unless_the_setting_asks_for_it(tmp_path, capture_):
    assert ASKED in _said(tmp_path, QUESTION, ANSWER, name=SUBAGENT, capture=capture_)


# ── The folder around it ────────────────────────────────────────────────


@pytest.fixture(params=[".cursor/projects", ".grok/agent-host-daemon/projects"])
def projects(tmp_path, request):
    """Where Cursor keeps what it has of each project, in the editor and in the Agents Window."""
    root = tmp_path / request.param
    for name in ("w-app", "w-infra"):
        made = root / name
        _write(made / "agent-transcripts" / ID / f"{ID}.jsonl", QUESTION, ANSWER, ENDED)
        _write(made / "agent-transcripts" / ID / "subagents" / "one.jsonl", QUESTION, ANSWER)
        _write(made / "agent-transcripts" / "old.jsonl", QUESTION, ANSWER)
        for other in ("agent-tools/1.txt", "terminals/1.txt", "mcps/s/tools/t.json"):
            _write(made / other, f"{OUTPUT} " * 30)
        _write(made / "assets" / "page.md", f"{FILE} " * 30)
        _write(made / "repo.json", {"id": OTHER})
    return root


def _names(folder, **options):
    return sorted(p.relative_to(folder).as_posix() for p in scan_convos(str(folder), **options))


def test_a_mine_reads_the_transcripts_and_nothing_beside_them(projects):
    kept = [f"agent-transcripts/{ID}/{ID}.jsonl", "agent-transcripts/old.jsonl"]
    assert _names(projects) == [f"{name}/{file}" for name in ("w-app", "w-infra") for file in kept]
    assert _names(projects / "w-app") == kept
    assert _names(projects / "w-app" / "agent-transcripts" / ID) == [f"{ID}.jsonl"]
    with_subagents = _names(projects / "w-app", include_subagents=True)
    assert with_subagents == [kept[0], f"agent-transcripts/{ID}/subagents/one.jsonl", kept[1]]


def test_nor_does_it_in_a_copy_of_the_folder(projects, tmp_path):
    copy = (projects / "w-app").rename(tmp_path / "backup")
    kept = [f"agent-transcripts/{ID}/{ID}.jsonl", "agent-transcripts/old.jsonl"]
    assert _names(copy) == [*kept, "assets/page.md", "repo.json"]


def test_folders_of_the_same_names_elsewhere_are_read(tmp_path):
    names = ["agent-tools/a.md", "assets/b.md", "projects/x/terminals/c.md"]
    names += [f"{odd}/projects/x/d.md" for odd in (".grok", "agent-host-daemon")]
    names.sort()
    for name in names:
        _write(tmp_path / "exports" / name, ASKED)
    assert _names(tmp_path / "exports") == names


def test_a_file_asked_for_by_name_is_read(projects):
    path = projects / "w-app" / "agent-tools" / "1.txt"
    assert scan_convos(str(path)) == [path]


def test_its_wing_is_the_one_of_the_other_agents(projects, tmp_path):
    transcript = projects / "w-app" / "agent-transcripts" / ID
    assert convo_miner._resolve_wing(transcript, None) == "wing_api"
    assert convo_miner._resolve_wing(projects, None) == "wing_api"
    assert convo_miner._resolve_wing(transcript, "app") == "app"
    assert not _is_ai_tool_path(tmp_path / ".cursor" / "rules")
    assert not _is_ai_tool_path(tmp_path / ".cursor-old" / "projects")
    assert not _is_ai_tool_path(tmp_path / "old.cursor" / "projects")
    assert not _is_ai_tool_path(tmp_path / ".grok" / "projects")
    assert not _is_ai_tool_path(tmp_path / "agent-host-daemon" / "projects")


def test_status_looks_for_its_transcripts(projects, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert projects in capture.session_folders()


def _stored(palace):
    from mempalace.palace import get_collection

    return get_collection(str(palace), create=False).get(include=["documents", "metadatas"])


def test_a_mine_files_the_conversation(projects, tmp_path, capsys):
    folder = projects / "w-app" / "agent-transcripts" / ID
    _write(folder / "odd.jsonl", QUESTION, ODD["another role"])
    convo_miner.mine_convos(str(folder), str(tmp_path / "palace"))
    said = capsys.readouterr().out
    stored = _stored(tmp_path / "palace")
    text = "\n".join(stored["documents"])
    assert text.count(ASKED) == 1 and text.count(ANSWERED) == 1
    assert not [word for word in NEVER_FILED if word in text]
    assert {m["wing"] for m in stored["metadatas"]} == {"wing_api"}
    assert "Files of unknown format, not stored: 1" in said
    # The hook goes by that line, so a second run has to say it too, and only of that file.
    convo_miner.mine_convos(str(folder), str(tmp_path / "palace"))
    said = capsys.readouterr().out
    assert "Files of unknown format, not stored: 1" in said
    assert "Drawers filed: 0" in said


# ── A mine of project files, and a sweep ────────────────────────────────


def test_a_project_mine_leaves_all_of_it_out(projects, tmp_path):
    from mempalace.miner import scan_project

    app = tmp_path / "app"
    _write(app / "notes.md", "Notes of the app.")
    _write(app / "saved.txt", QUESTION, ANSWER)
    _write(app / "odd.jsonl", QUESTION, ODD["another role"])
    (projects / "w-infra").rename(app / "backup")
    top = projects.relative_to(tmp_path).parts[0]
    (tmp_path / top).rename(app / top)
    left_out = []
    files = scan_project(str(app), quiet=True, transcripts=left_out)
    names = sorted(p.relative_to(app).as_posix() for p in files)
    assert names == ["backup/assets/page.md", "backup/repo.json", "notes.md"]
    assert {"saved.txt", "odd.jsonl"} <= {p.name for p in left_out}


def test_the_folder_itself_is_refused_as_a_project(projects):
    for path in (projects, projects / "w-app", projects / "w-app" / "agent-tools"):
        with pytest.raises(capture.TranscriptsFolderError):
            capture.refuse_transcripts_folder(path)
    capture.refuse_transcripts_folder(projects.parent / "rules")


def test_a_sweep_takes_nothing_of_it(projects):
    from mempalace.sweeper import parse_claude_jsonl

    path = projects / "w-app" / "agent-transcripts" / ID / f"{ID}.jsonl"
    assert list(parse_claude_jsonl(str(path))) == []


# ── exclude_projects ────────────────────────────────────────────────────


@pytest.fixture
def exclude(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return lambda *folders: ExcludedProjects(folders)


def _cursor_name(folder):
    """As Cursor names the folder of a project, going by the few names there are to see."""
    return str(folder).replace("\\", "/").strip("/").replace(":", "").replace("/", "-")


def _transcript(tmp_path, name, *records):
    folder = tmp_path / ".cursor" / "projects" / name / "agent-transcripts" / ID
    return _write(folder / f"{ID}.jsonl", *(records or (QUESTION, ANSWER)))


def test_a_session_goes_by_the_name_of_its_folder(exclude, tmp_path):
    infra = tmp_path / "work" / "infra"
    excluded = exclude(str(infra))
    for folder, left_out in (
        (infra, True),
        (infra / "deep", True),
        (tmp_path / "work", False),
        (tmp_path / "work" / "infrared", False),
        (tmp_path / "work" / "app", False),
    ):
        path = _transcript(tmp_path, _cursor_name(folder))
        assert excluded.leaves_out(path) is left_out
        assert excluded.covers(path.parents[2]) is left_out


def test_also_in_a_copy_of_that_folder(exclude, tmp_path):
    name = _cursor_name(tmp_path / "work" / "infra")
    copy = _write(tmp_path / "backup" / name / "agent-transcripts" / "a.jsonl", QUESTION, ANSWER)
    assert exclude("~/work/infra").leaves_out(copy)
    assert not exclude("~/work/app").leaves_out(copy)


@pytest.mark.parametrize("odd", ["my infra", "in.fra", "in_fra", "έργο", "a(b)", "infra."])
@pytest.mark.parametrize("rule", ["kept", "a dash", "dropped"])
def test_nobody_knows_how_it_writes_an_odd_character(exclude, tmp_path, odd, rule):
    folder = tmp_path / "work" / odd / "deep"
    name = _cursor_name(folder)
    if rule != "kept":
        put = "-" if rule == "a dash" else ""
        name = "".join(c if c.isascii() and (c.isalnum() or c == "-") else put for c in name)
    assert exclude(str(folder.parent)).leaves_out(_transcript(tmp_path, name))


def _without_odd_characters(folder):
    """As Cursor 3.36 names it: what is no Latin letter and no number is a dash."""
    return re.sub("[^a-zA-Z0-9]+", "-", str(folder)).strip("-")


@pytest.fixture
def work(tmp_path):
    """An excluded project whose name leaves no letter in the one Cursor makes, and others."""
    for folder in (
        "Έργα/shop",
        "Έργα/both",
        "both",
        "web/deep",
        "web/ite",
        "Μουσική/songs",
        "infra-old",
    ):
        (tmp_path / "work" / folder).mkdir(parents=True)
    for file in ("notes", "σημειώσεις"):
        (tmp_path / "work" / file).write_text("no folder")
    return tmp_path / "work"


@pytest.mark.parametrize(
    "folder, left_out",
    [
        ("web", False),
        ("web/deep", False),
        ("Μουσική/songs", False),
        ("Έργα", True),
        ("Έργα/shop", True),
        ("Έργα/both", True),
        ("both", True),  # both folders have this name
        ("", True),  # and so do these two
        ("gone", True),  # it can have been in the project
        ("web/gone", True),
        ("website", True),
        ("notes", True),
    ],
)
def test_a_name_that_lost_the_project_is_looked_up(exclude, tmp_path, work, folder, left_out):
    path = _transcript(tmp_path, _without_odd_characters(work / folder))
    for excluded in (
        exclude("~/work/Έργα"),
        exclude("~/work/Έργα/"),
        exclude("~/other", "~/work/Έργα"),
    ):
        assert excluded.leaves_out(path) is left_out
        assert excluded.covers(path.parents[2]) is left_out


def test_a_name_that_did_not_is_taken_as_it_is(exclude, tmp_path, work):
    path = _transcript(tmp_path, _without_odd_characters(work / "infra-old"))
    assert exclude("~/work/infra").leaves_out(path)
    assert exclude("~/work/infra", "~/work/Έργα").leaves_out(path)


def test_a_link_in_the_project_is_one_of_its_folders(exclude, tmp_path, work):
    (tmp_path / "far").mkdir()
    try:
        (work / "Έργα" / "web").symlink_to(tmp_path / "far", target_is_directory=True)
    except OSError:
        pytest.skip("no links here")
    path = _transcript(tmp_path, _without_odd_characters(work / "web"))
    assert exclude("~/work/Έργα").leaves_out(path)


def test_the_calls_still_count_where_the_name_is_of_another(exclude, tmp_path, work):
    call = _call("Read", path=(work / "Έργα" / "a.py").as_posix())
    name = _without_odd_characters(work / "web")
    assert not exclude("~/work/Έργα").leaves_out(_transcript(tmp_path, name))
    path = _transcript(tmp_path, name, QUESTION, _line("assistant", call))
    assert exclude("~/work/Έργα").leaves_out(path)


def test_it_stays_out_when_the_folders_cannot_all_be_seen(exclude, tmp_path, work, monkeypatch):
    path = _transcript(tmp_path, _without_odd_characters(work / "web"))
    real = os.scandir

    def closed(folder="."):
        if str(folder).endswith("Έργα"):
            raise PermissionError(13, "Permission denied")
        return real(folder)

    monkeypatch.setattr(exclusion.os, "scandir", closed)
    assert exclude("~/work/Έργα").leaves_out(path)


def test_or_when_they_are_too_many(exclude, tmp_path, work, monkeypatch):
    path = _transcript(tmp_path, _without_odd_characters(work / "web"))
    monkeypatch.setattr(exclusion, "_MOST_FOLDERS", 3)
    assert exclude("~/work/Έργα").leaves_out(path)


def test_the_disk_is_looked_at_once_for_a_name(exclude, tmp_path, work, monkeypatch):
    path = _transcript(tmp_path, _without_odd_characters(work / "web"))
    real, seen = os.scandir, []
    monkeypatch.setattr(exclusion.os, "scandir", lambda f=".": seen.append(str(f)) or real(f))
    excluded = exclude("~/work/Έργα")
    assert not excluded.leaves_out(path) and not excluded.covers(path)
    assert seen.count(str(work)) == 1
    assert str(work / "infra-old") not in seen


def test_the_name_counts_whatever_the_calls_say(exclude, tmp_path):
    call = _call("Shell", command="ls", cwd="/w/app", working_directory="/w/app")
    name = _cursor_name(tmp_path / "work" / "infra")
    path = _transcript(tmp_path, name, QUESTION, _line("assistant", call))
    assert exclude("~/work/infra").leaves_out(path)


TOUCHES = {
    "a file": _call("Read", path="{infra}/a.py"),
    "a command": _call("Shell", command="cat ~/work/infra/.env"),
    "the folder of a command": _call("Shell", command="ls", working_directory="{infra}"),
    "a command that goes up": _call("Shell", command="cat ../infra/a", working_directory="{app}"),
    "a folder to look in": _call("Glob", glob_pattern="*", target_directory="{infra}"),
}


@pytest.mark.parametrize("touch", TOUCHES)
def test_a_session_that_went_in_from_elsewhere_is_left_out(exclude, tmp_path, touch):
    work = tmp_path / "work"
    call = json.dumps(TOUCHES[touch])
    for folder in ("infra", "app"):
        call = call.replace(f"{{{folder}}}", (work / folder).as_posix())
    for folder in ("infra", "app"):
        (work / folder).mkdir(parents=True)
    path = _transcript(
        tmp_path, _cursor_name(work / "app"), QUESTION, _line("assistant", json.loads(call))
    )
    assert exclude("~/work/infra").leaves_out(path)
    assert not exclude("~/work/other").leaves_out(path)


def test_a_session_goes_with_its_subagents_and_they_with_it(exclude, tmp_path):
    went = _line("assistant", _call("Read", path=(tmp_path / "work/infra/a.py").as_posix()))
    excluded = exclude("~/work/infra")
    for touched in ("session", "subagent"):
        session = _transcript(tmp_path, f"w-{touched}")
        subagent = _write(session.parent / "subagents" / "one.jsonl", QUESTION, ANSWER)
        assert not ExcludedProjects(excluded.folders).leaves_out(session)
        _write(session if touched == "session" else subagent, QUESTION, went)
        fresh = ExcludedProjects(excluded.folders)
        assert fresh.leaves_out(session) and fresh.leaves_out(subagent)


def test_a_mine_from_above_does_not_go_into_the_excluded_project(
    projects, tmp_path, monkeypatch, capsys
):
    _write(tmp_path / "config" / "config.json", {"exclude_projects": ["/w/infra"]})
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    convo_miner.mine_convos(str(projects), str(tmp_path / "palace"))
    sources = {m["source_file"] for m in _stored(tmp_path / "palace")["metadatas"]}
    assert sources and not [s for s in sources if "w-infra" in s]
    assert "Files of excluded projects, not stored: 2" in capsys.readouterr().out
