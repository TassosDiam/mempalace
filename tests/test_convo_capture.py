"""``convo.capture``: what of a conversation is stored.

"messages" stores what the user wrote and what the assistant answered, and no tool
output. "all" stores what was stored before the setting. The values here look like no
secret, so the detector cannot be what keeps them out.
"""

import json
import time
from collections import Counter

import pytest

from mempalace import _once
from mempalace.capture import ALL, MESSAGES, Capture, TypedRecords
from mempalace.config import MempalaceConfig
from mempalace.convo_miner import mine_convos
from mempalace.normalize import normalize_conversations, recording_transforms

OUTPUT, ARGUMENT, INJECTED = "quernstone", "palimpsest", "ombudsman"
ASKED = "Why does the marigold deploy stop at the second step?"
ANSWERED = "The periwinkle region is not set, so the second step has no host."
PLAN = "Move the foxglove step.\n" + "Then check every host again.\n" * 200 + "End with snapdragon."
REFUSED = "The user doesn't want to proceed with this tool use. The tool use was rejected"


# ── Records of Claude Code ──────────────────────────────────────────────


def _record(kind, content, **extra):
    message = {"role": kind, "content": content}
    return {"type": kind, "uuid": "u1", "sessionId": "s1", "message": message, **extra}


def _user(content, **extra):
    return _record("user", content, **extra)


def _says(text):
    return _record("assistant", [{"type": "text", "text": text}])


def _call(name, tool_id="t1", **inputs):
    block = {"type": "tool_use", "id": tool_id, "name": name, "input": inputs}
    return _record("assistant", [block])


def _result(text, tool_id="t1", is_error=None, **extra):
    block = {"type": "tool_result", "tool_use_id": tool_id, "content": text}
    return _user([block if is_error is None else {**block, "is_error": is_error}], **extra)


def _queued(prompt, record=(), **extra):
    prompt = {"type": "queued_command", "commandMode": "prompt", "prompt": prompt, **extra}
    return {"type": "attachment", "uuid": "u2", "sessionId": "s1", "attachment": prompt, **dict(record)}  # fmt: skip


def _write(folder, records, name="session.jsonl"):
    path = folder / name
    path.write_text("\n".join(map(json.dumps, records)) + "\n", encoding="utf-8")
    return path


def _read(folder, records, mode=MESSAGES, keep=(), name="session.jsonl"):
    """The conversation in ``records`` as a mine reads it, and the run that read it."""
    path = _write(folder, records, name)
    with recording_transforms(capture=Capture(mode, frozenset(keep))) as run:
        conversations = normalize_conversations(str(path))
    assert len(conversations) <= 1
    return "".join(conversations), run


QUESTION, ANSWER = _user(ASKED), _says(ANSWERED)
WHOLE = f"> {ASKED}\n{ANSWERED}\n"

# ── What leaves ─────────────────────────────────────────────────────────

# Records that hold nothing the user wrote or the assistant said, and the label each is counted
# under. None: a tool output, which the drawer's ``transforms`` tells.
LEAVES = {
    "output of Bash": ([_call("Bash", command="env"), _result(OUTPUT)], None),
    "output of Grep": ([_call("Grep", pattern="x"), _result(OUTPUT)], None),
    "output of an MCP tool": ([_call("mcp__x__y"), _result(OUTPUT)], None),
    "output of a subagent": ([_call("Agent"), _result([{"type": "text", "text": OUTPUT}])], None),
    "output of a call that is not there": ([_result(OUTPUT, "t9")], None),
    "output that failed": ([_call("Bash", command="x"), _result(OUTPUT, is_error=True)], None),
    "output that quotes a refusal": ([_call("Bash", command="x"), _result(f"{REFUSED} {OUTPUT}")], None),
    "output that failed and quotes a refusal": (
        [_call("Bash", command="x"), _result(f"{OUTPUT} {REFUSED}", is_error=True)],
        None,
    ),
    "message to a subagent": ([_user(INJECTED, isSidechain=True)], "subagent"),
    "message of a subagent": ([{**_says(INJECTED), "isSidechain": True}], "subagent"),
    "queued in a subagent": ([_queued(INJECTED, {"isSidechain": True})], "subagent"),
    "note of the harness": ([_user(INJECTED, isMeta=True)], "isMeta"),
    "summary": ([_user(INJECTED, isCompactSummary=True)], "compact summary"),
    "another session": ([_user(INJECTED, origin={"kind": "peer"})], "origin peer"),
    "origin of a new kind": ([_user(INJECTED, origin={"kind": "channel"})], "origin channel"),
    "origin that is a string": ([_user(INJECTED, origin="channel")], "origin channel"),
    "origin of an odd kind": ([_user(INJECTED, origin={"kind": f"{INJECTED} x"})], "origin unknown"),
    "origin of no kind of text": ([_user(INJECTED, origin={"kind": 7})], "origin unknown"),
    "notification": (
        [_user(f"<task-notification>\n{INJECTED}\n\nend\n</task-notification>")],
        "task-notification",
    ),
    "queued notification": ([_queued(INJECTED, commandMode="task-notification")], None),
    "queued by another session": ([_queued(INJECTED, origin={"kind": "peer"})], "origin peer"),
    "queued by the harness": ([_queued(INJECTED, isMeta=True)], "isMeta"),
    "queued record of the harness": ([_queued(INJECTED, {"isMeta": True})], "isMeta"),
    "queued in no mode": ([_queued(INJECTED, commandMode=None)], None),
    "another attachment": (
        [{"type": "attachment", "uuid": "u2", "attachment": {"type": "file", "prompt": INJECTED}}],
        None,
    ),
    "another attachment that has a prompt": ([_queued(INJECTED, type="hook")], None),
    "refusal in a result that may be no error": (
        [_call("Bash", command="x"), _result(f"{REFUSED} {OUTPUT}", is_error="false")],
        None,
    ),
    "attachment that is no object": ([{"type": "attachment", "uuid": "u2", "attachment": INJECTED}], None),
    "reminder": (
        [_user(f"<system-reminder>\n{INJECTED}\n\nmore\n</system-reminder>")],
        "<system-reminder>",
    ),
    "selection": ([_user(f"<ide_selection>{INJECTED}\n\nx</ide_selection>")], "<ide_selection>"),
    "opened file": ([_user(f"<ide_opened_file>{INJECTED}</ide_opened_file>")], "<ide_opened_file>"),
}  # fmt: skip
for _tag in ("bash-stdout", "bash-stderr", "local-command-stdout", "local-command-stderr"):
    LEAVES[_tag] = ([_user(f"<{_tag}>{OUTPUT}\n\n{OUTPUT}</{_tag}>\n{OUTPUT}")], "shell output")


@pytest.mark.parametrize("name", LEAVES)
def test_what_is_no_message_leaves(tmp_path, name):
    records, label = LEAVES[name]
    text, run = _read(tmp_path, [QUESTION, *records, ANSWER])
    assert OUTPUT not in text and INJECTED not in text
    for line in (f"> {ASKED}", ANSWERED):
        assert line in text.split("\n")
    assert run.left_out == ({} if label is None else {label: 1})


@pytest.mark.parametrize("name", LEAVES)
def test_and_leaves_no_json_behind_when_there_is_nothing_else(tmp_path, name):
    """The label is still counted: it is what the summary of the mine has to say."""
    records, label = LEAVES[name]
    text, run = _read(tmp_path, records)
    assert OUTPUT not in text and INJECTED not in text and "{" not in text
    assert run.left_out == ({} if label is None else {label: 1})
    assert not run.unknown_format


def test_an_output_left_out_is_stamped(tmp_path):
    _text, run = _read(tmp_path, [QUESTION, *LEAVES["output of Bash"][0], ANSWER])
    assert "tool_result_omitted" in run.applied
    assert not {"tool_result_truncate", "synthesized_marker"} & run.applied


TRANSFORM = "conversations.content_block_drop"


@pytest.mark.parametrize(
    "record",
    [
        _user(f"<ide_selection>{INJECTED}</ide_selection>\nOr so."),
        _user(INJECTED, isMeta=True),
        _user(f"<bash-stdout>{OUTPUT}</bash-stdout>"),
    ],
    ids=["a block", "a record", "an output"],
)
def test_so_is_a_text_that_nobody_typed(tmp_path, record):
    _text, run = _read(tmp_path, [QUESTION, record, ANSWER])
    assert TRANSFORM in run.applied
    assert TRANSFORM not in _read(tmp_path, [QUESTION, ANSWER])[1].applied
    assert TRANSFORM not in _read(tmp_path, [QUESTION, record, ANSWER], ALL)[1].applied


def test_so_is_the_input_of_a_call(tmp_path):
    stamp = "conversations.tool_input_summarize"
    assert stamp in _read(tmp_path, [QUESTION, _call("mcp__x__y", query=ARGUMENT)])[1].applied
    assert stamp not in _read(tmp_path, [QUESTION, _call("mcp__x__y")])[1].applied


def test_an_output_after_what_an_ide_put_first_leaves_too(tmp_path):
    written = f"<ide_opened_file>{INJECTED}</ide_opened_file>\n<bash-stdout>{OUTPUT}</bash-stdout>"
    text, run = _read(tmp_path, [QUESTION, _user(written), ANSWER])
    assert text == WHOLE and run.left_out == {"<ide_opened_file>": 1, "shell output": 1}


def test_a_file_under_subagents_leaves_whole(tmp_path):
    """Also where its records do not say so."""
    folder = tmp_path / ".claude" / "projects" / "-w-app" / "s1" / "subagents"
    folder.mkdir(parents=True)
    text, run = _read(folder, [QUESTION, ANSWER], name="agent-1.jsonl")
    assert text == "" and run.left_out == {"subagent": 2} and not run.unknown_format
    assert _read(folder, [QUESTION, ANSWER], keep=["Agent"], name="agent-1.jsonl")[0] == WHOLE
    assert _read(folder, [QUESTION, ANSWER], ALL, name="agent-1.jsonl")[0] == WHOLE


def test_a_folder_of_the_users_with_that_name_does_not(tmp_path):
    folder = tmp_path / "subagents"
    folder.mkdir()
    assert _read(folder, [QUESTION, ANSWER])[0] == WHOLE


# ── What stays ──────────────────────────────────────────────────────────

STAYS = {
    "command": ([_call("Bash", command="ls -la"), _result(OUTPUT)], "[Bash] ls -la"),
    "file that was read": ([_call("Read", file_path="/w/a.py"), _result(OUTPUT)], "[Read /w/a.py]"),
    "file that was written": (
        [_call("Write", file_path="/w/a.py", content=ARGUMENT), _result(OUTPUT)],
        "[Write /w/a.py]",
    ),
    "pattern": ([_call("Grep", pattern="def x", path="src"), _result(OUTPUT)], "[Grep] def x in src"),
    "name of another tool": ([_call("mcp__x__y", query=ARGUMENT), _result(OUTPUT)], "[mcp__x__y]"),
    "name of a subagent's call": ([_call("Agent", prompt=ARGUMENT), _result(OUTPUT)], "[Agent]"),
    "answer to a question": (
        [_call("AskUserQuestion", questions=ARGUMENT), _result('"Which?"="the larkspur one"')],
        '[AskUserQuestion]\n→ "Which?"="the larkspur one"',
    ),
    "answer in blocks": (
        [_call("AskUserQuestion"), _result([{"type": "text", "text": "the larkspur one"}])],
        "[AskUserQuestion]\n→ the larkspur one",
    ),
    "approved plan": ([_call("ExitPlanMode", plan=ARGUMENT), _result(PLAN)], f"[ExitPlanMode]\n→ {PLAN}"),
    "refusal": (
        [_call("Bash", command="rm x"), _result(f"{REFUSED}. The user said:\nuse larkspur", is_error=True)],
        f"[Bash] rm x\n→ {REFUSED}. The user said:\nuse larkspur",
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", STAYS)
def test_what_tells_the_conversation_stays(tmp_path, name):
    records, line = STAYS[name]
    text, run = _read(tmp_path, [QUESTION, *records, ANSWER])
    assert text == f"> {ASKED}\n{line}\n{ANSWERED}\n"
    assert run.left_out == {}


SAID = {
    "plain": ASKED,
    "origin human": _user(ASKED, origin={"kind": "human"}),
    "origin none": _user(ASKED, origin=None),
    "origin of no kind": _user(ASKED, origin={}),
    "flags that are off": _user(ASKED, isMeta=False, isCompactSummary=False, isSidechain=False),
    "blocks": _user([{"type": "text", "text": ASKED}]),
    "block that is a string": _user([ASKED]),
}


@pytest.mark.parametrize("name", SAID)
def test_what_the_user_wrote_stays(tmp_path, name):
    record = SAID[name] if isinstance(SAID[name], dict) else _user(SAID[name])
    text, run = _read(tmp_path, [record, ANSWER])
    assert text == WHOLE and run.left_out == {}


# The same words in "messages" as in "all", with nothing taken out.
KEPT_TEXT = {
    "command typed with !": f"<bash-input>grep {ASKED}</bash-input>",
    "pasted text": f'<pasted_content id="a1">\n{INJECTED}\n\nx\n</pasted_content id="a1">\n{ASKED}',
    "tag named in a sentence": f"what is <system-reminder>{INJECTED}\n\nx</system-reminder> for?",
    "output tag inside a message": f"I ran it:\n<bash-stdout>{INJECTED}</bash-stdout>\nwhy?",
    "tag with a longer name": f"<bash-stdout-width>{INJECTED}</bash-stdout-width>\n{ASKED}",
    "notification named later": f"see\n\n{ASKED} <task-notification>",
    "tag that is never closed": f"<ide_selection>{INJECTED}\n\n{ASKED}",
    "blank lines and indents": "first\n\n\n\n    then",
    "reminder in pasted text": (
        f'<pasted_content id="a1">\n<system-reminder>\n{INJECTED}\n\nx\n</system-reminder>\n'
        f'</pasted_content id="a1">\n{ASKED}'
    ),
}


@pytest.mark.parametrize("name", KEPT_TEXT)
def test_text_stays_as_it_was_written(tmp_path, name):
    records = [_user(KEPT_TEXT[name]), ANSWER]
    text, run = _read(tmp_path, records)
    assert text == f"> {KEPT_TEXT[name]}\n{ANSWERED}\n" == _read(tmp_path, records, ALL)[0]
    assert run.left_out == {}


def test_what_the_assistant_says_is_never_searched_for_tags(tmp_path):
    said = f"<task-notification> starts one.\n<ide_selection>{INJECTED}\n\nx</ide_selection>"
    text, run = _read(tmp_path, [QUESTION, _says(said)])
    assert said in text and run.left_out == {}


AROUND = {
    "before": (f"<ide_opened_file>{INJECTED}</ide_opened_file>\n{ASKED}", ASKED),
    "before, on the same line": (f"<ide_selection>{INJECTED}\n\nx</ide_selection>{ASKED}", ASKED),
    "after": (f"{ASKED}\n<system-reminder>\n{INJECTED}\n\nx\n</system-reminder>", ASKED),
    "between": (
        f"one\n<system-reminder>\n{INJECTED}\n\nx\n</system-reminder>\n    two\n\nthree",
        "one\n    two\n\nthree",
    ),
    "two in a row": (
        f"<ide_selection>{INJECTED}</ide_selection>\n<ide_selection>{INJECTED}</ide_selection>\n{ASKED}",
        ASKED,
    ),
    "two on one line": (
        f"<ide_selection>{INJECTED}</ide_selection><ide_opened_file>{INJECTED}</ide_opened_file>\n{ASKED}",
        ASKED,
    ),
    "on both sides": (
        f"<system-reminder>{INJECTED}</system-reminder>\n{ASKED}\n"
        f"<system-reminder>{INJECTED}</system-reminder>",
        ASKED,
    ),
    "one tag in the other": (
        f"<ide_selection>\n<system-reminder>\nx\n</system-reminder>\n{INJECTED}</ide_selection>\n{ASKED}",
        ASKED,
    ),
    "after pasted text": (
        f'<pasted_content id="a1">\nx\n</pasted_content id="a1">\n<ide_selection>{INJECTED}\n\n'
        "x</ide_selection>",
        '<pasted_content id="a1">\nx\n</pasted_content id="a1">',
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", AROUND)
def test_words_around_what_was_put_in_stay(tmp_path, name):
    written, kept = AROUND[name]
    text, run = _read(tmp_path, [_user(written), ANSWER])
    assert text == f"> {kept}\n{ANSWERED}\n"
    assert sum(run.left_out.values()) == written.count(INJECTED)


def test_each_block_of_a_message_is_judged_alone(tmp_path):
    blocks = [f"<ide_selection>{INJECTED}\n\nx</ide_selection>", f"<bash-stdout>{OUTPUT}", ASKED]
    content = [{"type": "text", "text": text} for text in blocks]
    text, run = _read(tmp_path, [_user([*content, {"type": "image", "source": {}}]), ANSWER])
    assert text == WHOLE
    assert run.left_out == {"<ide_selection>": 1, "shell output": 1}
    assert "conversations.content_block_drop" in run.applied


def test_an_answer_stays_whatever_its_record_says(tmp_path):
    """``isMeta`` and ``origin`` speak of the text of a record, not of a result in it."""
    content = [
        {"type": "tool_result", "tool_use_id": "t1", "content": "the larkspur one"},
        {"type": "text", "text": INJECTED},
    ]
    records = [QUESTION, _call("AskUserQuestion"), _user(content, isMeta=True), ANSWER]
    text, run = _read(tmp_path, records)
    assert text == f"> {ASKED}\n[AskUserQuestion]\n→ the larkspur one\n{ANSWERED}\n"
    assert run.left_out == {"isMeta": 1}


def test_a_record_with_results_only_has_no_text_to_leave_out(tmp_path):
    result = _result(OUTPUT, isMeta=True, origin={"kind": "peer"})
    _text, run = _read(tmp_path, [QUESTION, _call("Bash", command="x"), result, ANSWER])
    assert run.left_out == {}


def test_an_origin_is_named_also_on_a_record_that_is_meta(tmp_path):
    """Else a kind nobody has met would hide behind a reason everybody knows."""
    records = [_user(INJECTED, isMeta=True, origin={"kind": "channel"}), ANSWER]
    assert _read(tmp_path, records)[1].left_out == {"origin channel": 1}


def test_private_spans_of_an_answer_are_hidden(tmp_path):
    answer = f"the larkspur one <private>{INJECTED}</private> please"
    path = _write(tmp_path, [QUESTION, _call("AskUserQuestion"), _result(answer), ANSWER])
    with recording_transforms(redact_private=True, capture=Capture()):
        (text,) = normalize_conversations(str(path))
    assert "→ the larkspur one [private] please\n" in text and INJECTED not in text


def test_a_private_tag_in_what_left_hides_nothing(tmp_path):
    note = _user(f"<system-reminder>\n\n<private>{INJECTED}\n</system-reminder>\n{ASKED}")
    output = _result(f"<private>{OUTPUT}")
    path = _write(tmp_path, [note, _call("Bash", command="ls"), output, ANSWER])
    with recording_transforms(redact_private=True, capture=Capture()):
        assert normalize_conversations(str(path)) == [f"> {ASKED}\n[Bash] ls\n{ANSWERED}\n"]


def test_a_reply_goes_on_past_what_left(tmp_path):
    """A notification between two texts of one reply does not cut it in two."""
    note = _user("<task-notification>done</task-notification>")
    text, _run = _read(tmp_path, [QUESTION, _says("First."), note, _says("Second.")])
    assert text == f"> {ASKED}\nFirst.\nSecond.\n"


# ── Prompts typed while the assistant was working ───────────────────────

QUEUED = "Use the bluebell host."


@pytest.mark.parametrize("prompt", [QUEUED, [{"type": "text", "text": QUEUED}]])
def test_a_queued_prompt_is_a_message(tmp_path, prompt):
    records = [QUESTION, _says("Looking."), _queued(prompt, origin={"kind": "human"}), ANSWER]
    text, run = _read(tmp_path, records)
    assert text == f"> {ASKED}\nLooking.\n\n> {QUEUED}\n{ANSWERED}\n"
    assert run.left_out == {}
    assert _read(tmp_path, records, ALL)[0] == text


def test_what_was_put_into_it_leaves(tmp_path):
    prompt = f"<ide_opened_file>{INJECTED}</ide_opened_file>\n{QUEUED}"
    text, run = _read(tmp_path, [QUESTION, _queued(prompt), ANSWER])
    assert f"> {QUEUED}\n" in text and INJECTED not in text
    assert run.left_out == {"<ide_opened_file>": 1}
    text, run = _read(tmp_path, [QUESTION, _queued(prompt), ANSWER], ALL)
    assert QUEUED in text and INJECTED in text and run.left_out == {}


@pytest.mark.parametrize("mode", [MESSAGES, ALL])
@pytest.mark.parametrize("change", [{"commandMode": "task-notification"}, {"type": "file"}])
def test_no_other_attachment_is_a_message(tmp_path, mode, change):
    text, _run = _read(tmp_path, [QUESTION, _queued(QUEUED, **change), ANSWER], mode)
    assert text == WHOLE


@pytest.mark.parametrize("mode", [MESSAGES, ALL])
@pytest.mark.parametrize("prompt", [None, "", [], 7])
def test_nor_is_one_with_no_prompt(tmp_path, mode, prompt):
    assert _read(tmp_path, [QUESTION, _queued(prompt), ANSWER], mode)[0] == WHOLE


def test_an_output_after_a_queued_prompt_stays_with_all(tmp_path):
    """Nothing is open to add it to, as when a file begins with one, but here a call came first."""
    records = [QUESTION, _call("Bash", command="env"), _queued(QUEUED), _result(OUTPUT), ANSWER]
    text, _run = _read(tmp_path, records, ALL)
    assert text == f"> {ASKED}\n[Bash] env\n\n> {QUEUED}\n→ {OUTPUT}\n{ANSWERED}\n"


def test_but_not_one_after_a_message_sent_since(tmp_path):
    """Nothing came before it that the output is of, as when a file begins with one."""
    records = [QUESTION, _says("Looking."), _queued(QUEUED), _user(SECOND), _result(OUTPUT), ANSWER]
    text, run = _read(tmp_path, records, ALL)
    assert OUTPUT not in text and "tool_result_omitted" in run.applied


SECOND = "And the hyacinth one."
ONCE = {
    "then sent": [_queued(QUEUED), _user(QUEUED)],
    "sent before": [_user(QUEUED), _queued(QUEUED)],
    "then sent, in blocks": [_queued(QUEUED), _user([{"type": "text", "text": f"{QUEUED}\n"}])],
    "both, then both sent": [_queued(QUEUED), _queued(SECOND), _user(QUEUED), _user(SECOND)],
    "sent after an output": [_queued(QUEUED), _call("Bash", command="x"), _result(OUTPUT), _user(QUEUED)],
}  # fmt: skip


@pytest.mark.parametrize("mode", [MESSAGES, ALL])
@pytest.mark.parametrize("name", ONCE)
def test_a_queued_prompt_that_is_a_message_too_counts_once(tmp_path, name, mode):
    text, _run = _read(tmp_path, [QUESTION, *ONCE[name], ANSWER], mode)
    assert text.count(QUEUED) == 1
    assert text.count(SECOND) == ("both" in name)


TWICE = {
    "in another message": [_user(f"{QUEUED} Or not."), _queued(QUEUED)],
    "with a message between": [_queued("yes"), _user("Something else."), _user("yes")],
    "long before": [_user("yes"), _user("Something else."), _queued("yes")],
    "sent, then queued twice": [_user("yes"), _queued("yes"), _queued("yes")],
    "queued twice": [_queued("yes"), _queued("yes")],
    "sent twice": [_user("yes"), _user("yes")],
    "sent twice after it": [_queued("yes"), _user("yes"), _user("yes")],
    "sent, answered, then queued": [_user("yes"), _says("Done."), _queued("yes")],
    "around the copy of another": [_user("yes"), _queued("A"), _says("Done."), _user("A"), _queued("yes")],
    "right after the copy of another": [_user("yes"), _queued("A"), _user("A"), _queued("yes")],
    "in a summary": [_user(QUEUED, isCompactSummary=True), _queued(QUEUED)],
}  # fmt: skip


@pytest.mark.parametrize("mode", [MESSAGES, ALL])
@pytest.mark.parametrize("name", TWICE)
def test_the_same_words_said_again_are_not_lost(tmp_path, name, mode):
    text, _run = _read(tmp_path, [QUESTION, *TWICE[name], ANSWER], mode)
    said = text.split("\n")
    if name == "in another message":
        assert f"> {QUEUED}" in said and f"> {QUEUED} Or not." in said
    elif name == "in a summary":
        assert said.count(f"> {QUEUED}") == (2 if mode == ALL else 1)
    else:
        assert said.count("> yes") == 2


def test_an_answer_in_the_record_of_the_second_copy_is_not_lost(tmp_path):
    result = {"type": "tool_result", "tool_use_id": "t1", "content": "the larkspur one"}
    both = _user([result, {"type": "text", "text": QUEUED}])
    records = [QUESTION, _queued(QUEUED), _call("AskUserQuestion"), both]
    text, _run = _read(tmp_path, records)
    assert text.count(QUEUED) == 1 and "→ the larkspur one\n" in text


def test_an_answer_after_a_queued_prompt_is_not_lost(tmp_path):
    """The prompt stands between the call and its result, so no reply is open to add it to."""
    records = [QUESTION, _call("AskUserQuestion"), _queued(QUEUED), _result("the larkspur one")]
    text, _run = _read(tmp_path, records)
    assert text == f"> {ASKED}\n[AskUserQuestion]\n\n> {QUEUED}\n→ the larkspur one\n"


# ── keep_tool_output ────────────────────────────────────────────────────


def test_the_output_of_a_named_tool_stays(tmp_path):
    records = [
        QUESTION,
        *(_call("Bash", "t1", command="env"), _result(OUTPUT, "t1")),
        *(_call("mcp__x__y", "t2", query=ARGUMENT), _result(INJECTED, "t2")),
    ]
    text, _run = _read(tmp_path, records, keep=["Bash"])
    assert text == f"> {ASKED}\n[Bash] env\n→ {OUTPUT}\n[mcp__x__y]\n"
    text, _run = _read(tmp_path, records, keep=["mcp__x__y"])
    assert text == f"> {ASKED}\n[Bash] env\n[mcp__x__y]\n→ {INJECTED}\n"


def test_it_is_cut_as_in_all(tmp_path):
    long = "\n".join(f"line {i}" for i in range(100))
    records = [QUESTION, _call("Bash", command="env"), _result(long), ANSWER]
    assert _read(tmp_path, records, keep=["Bash"])[0] == _read(tmp_path, records, ALL)[0]


@pytest.mark.parametrize("name", ["Agent", "Task"])
@pytest.mark.parametrize("kept", ["Agent", "Task"])
def test_agent_brings_back_the_subagents(tmp_path, name, kept):
    """``Task`` is what older versions of Claude Code call it."""
    side = [_user("Look at it.", isSidechain=True), {**_says("Seen."), "isSidechain": True}]
    records = [QUESTION, _call(name), _result(OUTPUT), *side]
    text, run = _read(tmp_path, records, keep=[kept])
    assert text == f"> {ASKED}\n[{name}]\n→ {OUTPUT}\n\n> Look at it.\nSeen.\n"
    assert run.left_out == {}
    assert _read(tmp_path, records, keep=["Bash"])[1].left_out == {"subagent": 2}


# ── "all", and no setting at all ────────────────────────────────────────


def test_all_reads_as_without_the_setting(tmp_path):
    every = [QUESTION]
    for records, _label in (*LEAVES.values(), *STAYS.values()):
        every += records
    every += [_user(text) for text in KEPT_TEXT.values()] + [ANSWER]
    path = _write(tmp_path, every)
    with recording_transforms() as before:
        plain = normalize_conversations(str(path))
    text, run = _read(tmp_path, every, ALL)
    assert [text] == plain and run.applied == before.applied
    assert run.left_out == {} and OUTPUT in text and ARGUMENT in text and INJECTED in text
    assert normalize_conversations(str(path)) == plain


# ── Other formats ───────────────────────────────────────────────────────

CONTINUE = {
    "history": [
        {"role": "user", "content": ASKED},
        {"role": "assistant", "content": "Looking."},
        {"role": "tool", "content": OUTPUT},
        {"role": "assistant", "content": ANSWERED},
    ]
}
CLAUDE_AI = {
    "chat_messages": [
        {"sender": "human", "content": [{"type": "text", "text": ASKED}]},
        {
            "sender": "assistant",
            "content": [
                {"type": "tool_use", "name": "web_search", "input": {"query": ARGUMENT}},
                {"type": "tool_result", "name": "web_search", "content": OUTPUT},
                {"type": "text", "text": ANSWERED},
            ],
        },
    ]
}


def test_continue_leaves_its_tool_messages_out(tmp_path):
    text, run = _read(tmp_path, [CONTINUE], name="chat.json")
    assert text == f"> {ASKED}\nLooking.\n\n{ANSWERED}\n" and "tool_result_omitted" in run.applied
    assert f"[tool] {OUTPUT}" in _read(tmp_path, [CONTINUE], ALL, name="chat.json")[0]


def test_so_does_an_export_of_claude_ai(tmp_path):
    text, run = _read(tmp_path, [CLAUDE_AI], name="chat.json")
    assert text == f"> {ASKED}\n[web_search]\n{ANSWERED}\n"
    assert "tool_result_omitted" in run.applied
    text, _run = _read(tmp_path, [CLAUDE_AI], ALL, name="chat.json")
    assert OUTPUT in text and ARGUMENT in text


# ── Files of a format no reader knows ───────────────────────────────────

GEMINI = [
    {"sessionId": "s1", "projectHash": "app", "startTime": "2026-12-01T10:00:00Z"},
    {"id": "m1", "type": "user", "content": [{"text": ASKED}]},
    {"id": "m2", "type": "gemini", "content": ANSWERED, "toolCalls": [{"result": OUTPUT}]},
]
OLD_GEMINI = {"sessionId": "s1", "projectHash": "app", "messages": GEMINI[1:]}
UNKNOWN = {
    "records.jsonl": [{"role": "user", "text": ASKED}, {"role": "tool", "text": OUTPUT}],
    "RECORDS.JSONL": [{"role": "user", "text": ASKED}, {"role": "tool", "text": OUTPUT}],
    "document.json": [{"result": OUTPUT}],
    "list.json": [[{"result": OUTPUT}]],
    "gemini.jsonl": GEMINI,
    "gemini.json": [OLD_GEMINI],
    "gemini.txt": GEMINI,
    "gemini.md": GEMINI,
    "one turn.json": [{"messages": [{"role": "user", "content": ASKED}]}],
}


@pytest.mark.parametrize("name", UNKNOWN)
def test_an_unknown_format_is_not_filed(tmp_path, name):
    text, run = _read(tmp_path, UNKNOWN[name], name=name)
    assert text == "" and run.unknown_format
    text, run = _read(tmp_path, UNKNOWN[name], ALL, name=name)
    assert text == (tmp_path / name).read_text("utf-8") and not run.unknown_format


def test_of_an_unknown_format_only_the_file_is_counted(tmp_path):
    """It has a record like one of Claude Code, but no id says that it is."""
    record = {"type": "user", "isMeta": True, "message": {"content": INJECTED}}
    text, run = _read(tmp_path, [record, {"role": "tool", "text": OUTPUT}])
    assert text == "" and run.unknown_format and run.left_out == {}


@pytest.mark.parametrize("name", ["records.jsonl", "document.json", "gemini.txt"])
def test_neither_is_a_broken_one_with_quoted_lines(tmp_path, name):
    """Three lines that begin with ">" mark a plain transcript, but not in a JSON file."""
    path = _write(tmp_path, UNKNOWN[name], name)
    path.write_text(path.read_text("utf-8") + f"> {OUTPUT}\n" * 3, encoding="utf-8")
    with recording_transforms(capture=Capture()) as run:
        assert normalize_conversations(str(path)) == []
    assert run.unknown_format


@pytest.mark.parametrize("name", ["notes.md", "notes.txt", "saved.md"])
def test_plain_text_is_filed_as_it_is(tmp_path, name):
    text = f"> {ASKED}\n{ANSWERED}\n" * 3 if name == "saved.md" else f'{{"note": "{ASKED}"}}\n'
    (tmp_path / name).write_text(text, encoding="utf-8")
    with recording_transforms(capture=Capture()) as run:
        assert normalize_conversations(str(tmp_path / name)) == [text]
    assert not run.unknown_format


def test_an_empty_file_is_of_no_format(tmp_path):
    text, run = _read(tmp_path, [], name="empty.jsonl")
    assert text == "" and not run.unknown_format


# ── The filter itself ───────────────────────────────────────────────────


def test_the_filter_does_not_change_the_record_it_is_given():
    blocks = [{"type": "text", "text": f"<ide_selection>{INJECTED}</ide_selection>\n{ASKED}"}]
    record = _user(blocks, timestamp="2026-12-01T10:00:00Z")
    before = json.dumps(record)
    left_out = Counter()
    kept = TypedRecords(Capture(), left_out).take(record)
    assert json.dumps(record) == before
    assert kept["message"]["content"] == [{"type": "text", "text": ASKED}]
    assert kept["timestamp"] == record["timestamp"] and left_out == {"<ide_selection>": 1}


@pytest.mark.parametrize("content", [f"<bash-stdout>{OUTPUT}", " \n", "", [], [" "]])
def test_a_record_with_nothing_typed_in_it_is_none(content):
    assert TypedRecords(Capture(), Counter()).take(_user(content)) is None


@pytest.mark.parametrize("record", [{}, {"type": "user"}, {"type": "user", "message": "x"},
                                    {"type": "user", "message": {}}, {"type": 7},
                                    {"type": "attachment", "attachment": {"type": "queued_command",
                                     "commandMode": "prompt", "prompt": 7}}])  # fmt: skip
def test_an_odd_record_holds_no_message(tmp_path, record):
    text, run = _read(tmp_path, [QUESTION, {**record, "uuid": "u9"}, ANSWER])
    assert text == WHOLE and run.left_out == {}


@pytest.mark.parametrize("piece", ["<ide_selection>", "\n<system-reminder>", "\n<pasted_content ",
                                   '\n<pasted_content id="a">', "\n<ide_selection>x</ide_selection>",
                                   "\n\t" * 40])  # fmt: skip
def test_the_time_is_linear(piece):
    def took(size):
        record = _user(piece * (size // len(piece)))
        start = time.perf_counter()
        TypedRecords(Capture(), Counter()).take(record)
        return time.perf_counter() - start

    small = min(took(200_000) for _ in range(3))
    assert took(1_600_000) < 30 * max(small, 0.002)


# ── The setting ─────────────────────────────────────────────────────────


def _config(tmp_path, monkeypatch, settings, env=None):
    _once.reset()
    monkeypatch.delenv("MEMPALACE_CONVO_CAPTURE", raising=False)
    if env is not None:
        monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", env)
    (tmp_path / "config.json").write_text(json.dumps(settings), encoding="utf-8")
    return MempalaceConfig(config_dir=str(tmp_path))


def test_only_messages_are_stored_by_default(tmp_path, monkeypatch):
    default = Capture(MESSAGES, frozenset())
    assert Capture() == default
    for settings in ({}, {"convo": {}}, {"convo": None}, {"convo": {"capture": None}}):
        assert _config(tmp_path, monkeypatch, settings).convo_capture == default


def test_the_setting_and_the_variable(tmp_path, monkeypatch, caplog):
    def mode(value, env=None):
        config = _config(tmp_path, monkeypatch, {"convo": {"capture": value}}, env)
        return config.convo_capture.mode

    assert mode("all") == ALL and mode("messages") == MESSAGES
    assert mode("all", env="messages") == MESSAGES and mode("messages", env=" all ") == ALL
    assert mode("all", env="") == ALL
    assert caplog.text == ""


@pytest.mark.parametrize("value", ["ALL", "everything", "", True, 1, ["all"], {"mode": "all"}])
def test_a_value_it_does_not_know_stores_the_messages(tmp_path, monkeypatch, caplog, value):
    config = _config(tmp_path, monkeypatch, {"convo": {"capture": value}})
    assert [config.convo_capture.mode for _ in range(3)] == [MESSAGES] * 3
    assert caplog.text.count("convo.capture") == 1


def test_so_does_a_variable_it_does_not_know(tmp_path, monkeypatch, caplog):
    """As with the switch of the detector: the config does not decide for a word nobody knows."""
    config = _config(tmp_path, monkeypatch, {"convo": {"capture": "all"}}, env="everything")
    assert config.convo_capture.mode == MESSAGES == config.convo_capture.mode
    assert caplog.text.count("MEMPALACE_CONVO_CAPTURE") == 1


def test_the_tools_whose_output_stays(tmp_path, monkeypatch, caplog):
    settings = {"convo": {"keep_tool_output": ["Agent", "mcp__x__y"]}}
    capture = _config(tmp_path, monkeypatch, settings).convo_capture
    assert capture == Capture(MESSAGES, frozenset({"Agent", "mcp__x__y"}))
    assert caplog.text == ""


@pytest.mark.parametrize("value", ["Agent", ["Agent", 7], ["Agent", ""], {"Agent": True}, True])
def test_a_list_that_is_none_keeps_no_output(tmp_path, monkeypatch, caplog, value):
    config = _config(tmp_path, monkeypatch, {"convo": {"keep_tool_output": value}})
    assert [config.convo_capture.keep_tool_output for _ in range(2)] == [frozenset()] * 2
    assert caplog.text.count("convo.keep_tool_output") == 1


# ── A mine, end to end ──────────────────────────────────────────────────


@pytest.fixture
def mine(tmp_path, monkeypatch, capsys):
    """Mine ``files`` into a new palace; what was printed, and every byte that was written."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "home"))
    monkeypatch.delenv("MEMPALACE_CONVO_CAPTURE", raising=False)

    def run(files, settings=None, **options):
        (tmp_path / "home").mkdir(exist_ok=True)
        (tmp_path / "chats").mkdir(exist_ok=True)
        config = json.dumps({"convo": settings or {}})
        (tmp_path / "home" / "config.json").write_text(config, encoding="utf-8")
        for name, records in files.items():
            _write(tmp_path / "chats", records, name)
        mine_convos(str(tmp_path / "chats"), str(tmp_path / "home/palace"), wing="test", **options)
        # ChromaDB saves the unused part of this one as it found it in memory, so it can hold a
        # piece of the palace of an earlier test.
        files = [p for p in (tmp_path / "home").rglob("*") if p.name != "data_level0.bin"]
        written = [p.read_bytes() for p in files if p.is_file()]
        return capsys.readouterr().out, b"\n".join(written).decode("utf-8", "replace")

    return run


SESSION = [
    QUESTION,
    *(_call("mcp__x__y", query=ARGUMENT), _result(OUTPUT)),
    _user(f"<ide_selection>{INJECTED}\n\nx</ide_selection>\nIs it the wisteria host?"),
    *(_user(INJECTED, origin={"kind": "channel"}), _user(INJECTED, isMeta=True)),
    *(_user(INJECTED, isMeta=True), _queued("Try the camellia host first.")),
    ANSWER,
]
SAID_WORDS = ("marigold", "periwinkle", "wisteria", "camellia")


def test_a_mine_stores_the_messages_only(mine):
    printed, written = mine({"session.jsonl": SESSION, "other.jsonl": UNKNOWN["records.jsonl"]})
    assert all(word in written for word in SAID_WORDS)
    assert not any(word in written for word in (OUTPUT, ARGUMENT, INJECTED))
    assert "  Files of unknown format, not stored: 1\n" in printed
    left_out = "isMeta 2, <ide_selection> 1, origin channel 1"
    assert f"  Left out, not typed by you: {left_out}\n" in printed


def test_a_dry_run_says_the_same_and_stores_nothing(mine):
    files = {"session.jsonl": SESSION, "other.jsonl": UNKNOWN["records.jsonl"]}
    printed, written = mine(files, dry_run=True)
    assert "  Files of unknown format, not stored: 1\n" in printed
    assert "  Left out, not typed by you: isMeta 2" in printed
    assert not any(word in written for word in (*SAID_WORDS, OUTPUT))


def test_the_next_mine_reads_only_the_unknown_file_again(mine):
    """What it holds is not filed, so it has to say so each time."""
    files = {"session.jsonl": SESSION, "other.jsonl": UNKNOWN["records.jsonl"]}
    mine(files)
    printed, _written = mine({})
    assert "Files skipped (already filed): 1" in printed
    assert "  Files of unknown format, not stored: 1\n" in printed
    assert "Left out" not in printed


def test_a_setting_that_takes_the_unknown_file_finds_it(mine):
    """Also when the file has not changed since a mine that could not read it."""
    _printed, written = mine({"other.jsonl": UNKNOWN["records.jsonl"]})
    assert OUTPUT not in written
    printed, written = mine({}, {"capture": "all"})
    assert OUTPUT in written
    assert "unknown format" not in printed


def test_a_known_file_with_no_message_is_not_read_again(mine):
    mine({"session.jsonl": [_call("Bash", command="env"), _result(OUTPUT)][1:]})
    printed, _written = mine({})
    assert "Files skipped (already filed): 1" in printed


SUBAGENT = [_user("Look at the edelweiss host.", isSidechain=True, agentId="a1")]
HINT = '"convo": {"keep_tool_output": ["Agent"]}'


@pytest.fixture
def with_subagent(tmp_path):
    folder = tmp_path / "chats" / "session" / "subagents"
    folder.mkdir(parents=True)
    _write(folder, SUBAGENT, "agent-a1.jsonl")
    _write(tmp_path / "chats", [QUESTION, ANSWER], "session.jsonl")


def test_a_mine_of_subagents_says_which_setting_it_needs(with_subagent, mine):
    printed, written = mine({}, include_subagents=True)
    assert "edelweiss" not in written
    assert HINT in printed
    assert "  Files:   1\n" in printed


def test_and_with_the_setting_it_takes_them(with_subagent, mine):
    """Also when a mine without it came first: that one did not mark them as read."""
    mine({}, include_subagents=True)
    printed, written = mine({}, {"keep_tool_output": ["Agent"]}, include_subagents=True)
    assert "edelweiss" in written
    assert HINT not in printed


def test_so_it_does_with_all(with_subagent, mine):
    printed, written = mine({}, {"capture": "all"}, include_subagents=True)
    assert "edelweiss" in written
    assert HINT not in printed


def test_a_mine_without_subagents_gives_no_hint(with_subagent, mine):
    printed, written = mine({})
    assert "edelweiss" not in written
    assert HINT not in printed


def test_with_all_it_stores_what_it_did(mine):
    files = {"session.jsonl": SESSION, "other.jsonl": UNKNOWN["records.jsonl"]}
    printed, written = mine(files, {"capture": "all"})
    assert all(word in written for word in (*SAID_WORDS, OUTPUT, ARGUMENT, INJECTED))
    assert "unknown format" not in printed and "Left out" not in printed


def test_an_export_with_a_result_only_does_not_fall_back_to_its_flat_text(tmp_path):
    """``text`` of a message of Claude.ai repeats its blocks as one text."""
    blocks = [{"type": "tool_result", "name": "web_search", "content": OUTPUT}]
    message = {"sender": "assistant", "content": blocks, "text": OUTPUT}
    export = {"chat_messages": [*CLAUDE_AI["chat_messages"], message]}
    assert OUTPUT not in _read(tmp_path, [export], name="chat.json")[0]
    flat = {"sender": "assistant", "content": [], "text": "The hyacinth one."}
    export = {"chat_messages": [*CLAUDE_AI["chat_messages"], flat]}
    assert "The hyacinth one." in _read(tmp_path, [export], name="chat.json")[0]


def test_the_variable_decides_for_a_mine(mine, monkeypatch):
    monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", "messages")
    _printed, written = mine({"session.jsonl": SESSION}, {"capture": "all"})
    assert "marigold" in written and OUTPUT not in written


def test_a_mine_keeps_the_output_of_a_named_tool(mine):
    _printed, written = mine({"session.jsonl": SESSION}, {"keep_tool_output": ["mcp__x__y"]})
    assert OUTPUT in written and ARGUMENT not in written and INJECTED not in written


def test_the_drawers_say_that_output_was_left_out(mine, tmp_path):
    from mempalace.palace import get_collection

    mine({"session.jsonl": SESSION})
    rows = get_collection(str(tmp_path / "home/palace")).get(include=["metadatas"])
    stamps = {m.get("transforms", "") for m in rows["metadatas"] if m["room"] != "_registry"}
    assert stamps and all("tool_result_omitted" in stamp.split(",") for stamp in stamps)


def test_the_privacy_check_reads_what_a_mine_reads(tmp_path, monkeypatch):
    from mempalace.privacy_check import check

    path = _write(tmp_path, SESSION)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "none"))
    sizes = {}
    for mode in (MESSAGES, ALL):
        monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", mode)
        sizes[mode] = check(str(path))["characters"]
        assert sizes[mode] == len(_read(tmp_path, SESSION, mode)[0])
    assert sizes[MESSAGES] < sizes[ALL]
