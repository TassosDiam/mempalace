"""Where a command is stored, it is read as one: a mine, ``mempalace sweep``, the diary entry of the
Stop hook, ``mempalace privacy check``.

What goes and what stays in a command is for ``test_redact_commands.py``. Every value here is random
and made at run time.
"""

import json
import random
import re
import string

import pytest
from test_convo_capture import (
    ANSWER,
    ANSWERED,
    ASKED,
    QUESTION,
    _call,
    _read,
    _result,
    _says,
    _user,
    _write,
)
from test_convo_capture_routes import _numbered, _stored

from mempalace import hooks_cli, privacy_check, redact
from mempalace.capture import ALL, MESSAGES
from mempalace.convo_miner import mine_convos
from mempalace.normalize import _format_tool_use, normalize_conversations, recording_transforms
from mempalace.palace import MineFileErrors
from mempalace.redact import SecretPatternsUnavailable
from mempalace.sweeper import sweep

_rng = random.Random(612026)
SMALL = string.ascii_lowercase + string.digits


def _rand(n, alphabet=SMALL):
    return "".join(_rng.choice(alphabet) for _ in range(n))


KEY, OTHER = _rand(28), _rand(24, "0123456789abcdef")
GITHUB = "gh" + "p_" + _rand(36, string.ascii_letters + string.digits)
MARK = r"\[redacted (?:token|hex) hmac:[0-9a-f]{8}\]"
LONG = "ls -la; " * 24  # 192 characters
MODES = [MESSAGES, ALL]


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    """Sets the config every route reads."""
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(config))
    for name in ("CONVO_CAPTURE", "REDACT_PRIVATE_SPANS", "REDACT_SECRETS"):
        monkeypatch.delenv(f"MEMPALACE_{name}", raising=False)

    def write(mode=MESSAGES, **others):
        (config / "config.json").write_text(json.dumps({"convo": {"capture": mode}, **others}))

    write.folder = config
    return write


def _bash(command, tool_id="t1"):
    return _call("Bash", tool_id, command=command)


def _typed(command):
    return _user(f"<bash-input>{command}</bash-input>")


# ── The reader ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", MODES)
def test_a_random_value_in_a_command_goes(tmp_path, mode):
    text, _run = _read(tmp_path, [QUESTION, _bash(f"./deploy.sh {KEY} --force"), ANSWER], mode)
    assert re.fullmatch(
        rf"> {re.escape(ASKED)}\n\[Bash\] \./deploy\.sh {MARK} --force\n{re.escape(ANSWERED)}\n",
        text,
    )


@pytest.mark.parametrize("mode", MODES)
def test_a_random_value_in_a_command_the_user_typed_goes(tmp_path, mode):
    text, _run = _read(tmp_path, [_typed(f"./deploy.sh {KEY} --force"), ANSWER], mode)
    assert re.fullmatch(
        rf"> <bash-input>\./deploy\.sh {MARK} --force</bash-input>\n{re.escape(ANSWERED)}\n", text
    )


TYPED = {
    "blank first": f"\n  <bash-input>./run {KEY}</bash-input>",
    "never closed": f"<bash-input>./run {KEY}",
    "names its own tag": f"<bash-input>grep '</bash-input>' {KEY}</bash-input>",
    "over lines": f"<bash-input>cd x\n\n\n./run {KEY}\n</bash-input>",
    "longer than a line of a tool": f"<bash-input>{LONG * 3}./run {KEY}</bash-input>",
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("name", TYPED)
def test_the_whole_of_a_typed_command_is_read(tmp_path, name, mode):
    for content in (TYPED[name], [{"type": "text", "text": TYPED[name]}], [TYPED[name]]):
        text, _run = _read(tmp_path, [_user(content), ANSWER], mode)
        want = re.escape(f"> {TYPED[name].strip()}\n{ANSWERED}\n").replace(KEY, MARK)
        assert re.fullmatch(want, text)


@pytest.mark.parametrize("mode", MODES)
def test_in_what_was_said_the_same_value_stays(tmp_path, mode):
    said = [
        _user(f"what is {KEY}?"),
        _says(f"<bash-input>./run {KEY}</bash-input>"),
        _user(f"I typed <bash-input>./run {KEY}</bash-input>"),
        _user([{"type": "text", "text": f"see {KEY}"}, {"type": "text", "text": "ok"}]),
        _says(f"[Bash] ./run {KEY}"),
    ]
    text, _run = _read(tmp_path, said, mode)
    assert text.count(KEY) == len(said) and "[redacted" not in text


@pytest.mark.parametrize("mode", MODES)
def test_a_value_on_the_cut_leaves_no_half(tmp_path, mode):
    """The rest of the text is redacted later, when half of the value is gone."""
    for value in (KEY, GITHUB):
        text, _run = _read(tmp_path, [QUESTION, _bash(f"{LONG}{value} and more"), ANSWER], mode)
        line = text.split("\n")[1]
        assert line.startswith(f"[Bash] {LONG}[redacted ") and line.endswith("]...")
        assert not any(value[i : i + 5] in line for i in range(len(value) - 4))


def test_a_long_command_is_cut_where_it_was(tmp_path):
    command = f"./run {KEY} " + "".join(f"w{i:03d} " for i in range(80))
    text, run = _read(tmp_path, [QUESTION, _bash(command), ANSWER])
    line = re.sub(MARK, KEY, text.split("\n")[1])
    assert line == f"[Bash] {command[:200]}..."
    assert "conversations.tool_input_summarize" in run.applied


@pytest.mark.parametrize("command", ["ls -la", "x" * 200, "x" * 201, f"git show {'0f' * 20}", ""])
@pytest.mark.parametrize("mode", MODES)
def test_a_command_with_no_value_is_as_it_was(tmp_path, mode, command):
    text, _run = _read(tmp_path, [QUESTION, _bash(command), ANSWER], mode)
    shown = command if len(command) <= 200 else command[:200] + "..."
    assert text.split("\n")[1] == f"[Bash] {shown}".rstrip()


def test_a_call_that_is_read_alone_is_redacted_too():
    line = _format_tool_use({"name": "Bash", "input": {"command": f"./run {KEY}"}})
    assert re.fullmatch(rf"\[Bash\] \./run {MARK}", line)


@pytest.mark.parametrize("command", [None, 7, ["ls"], {"a": "b"}])
def test_a_command_that_is_no_text_stops_nothing(command):
    assert _format_tool_use({"name": "Bash", "input": {"command": command}}).startswith("[Bash]")


@pytest.mark.parametrize("name", ["Monitor", "PowerShell", "mcp__box__ssh"])
def test_with_all_the_command_of_another_tool_is_read_as_one_too(tmp_path, name):
    call = _call(name, command=f"./run {KEY}", note=OTHER)
    assert _read(tmp_path, [QUESTION, call, ANSWER])[0].split("\n")[1] == f"[{name}]"
    line = _read(tmp_path, [QUESTION, call, ANSWER], ALL)[0].split("\n")[1]
    assert re.fullmatch(rf'\[{name}\] {{"command":"\./run {MARK}","note":"{OTHER}"}}', line)


@pytest.mark.parametrize("mode", MODES)
def test_with_redaction_off_a_command_is_as_it_was(tmp_path, settings, mode):
    settings(redact_secrets=False)
    command = f"{LONG}{KEY} and more"
    records = [_typed(f"./run {KEY}"), _bash(command), _call("Monitor", command=f"./run {KEY}")]
    text, _run = _read(tmp_path, [*records, ANSWER], mode)
    assert f"> <bash-input>./run {KEY}</bash-input>\n[Bash] {command[:200]}...\n" in text
    assert (f'[Monitor] {{"command":"./run {KEY}"}}' in text) == (mode == ALL)
    assert not (settings.folder / "redaction.key").exists()


# ── Private spans ────────────────────────────────────────────────────────


def _hidden(tmp_path, *records):
    path = _write(tmp_path, records)
    with recording_transforms(redact_private=True):
        (text,) = normalize_conversations(str(path))
    return text


@pytest.mark.parametrize("record", [_bash, _typed])
def test_a_private_span_is_hidden_before_the_command_is_read(tmp_path, record):
    """A value ends at a blank, so read first it would take the closing tag with it."""
    command = f"./run --zone <private>{GITHUB} hyacinth</private> {KEY} end"
    text = _hidden(tmp_path, QUESTION, ANSWER, record(command), ANSWER)
    assert re.search(rf"\./run --zone \[private\] {MARK} end", text)
    command = f"echo '<private>' hyacinth --password={GITHUB}</private> end"
    text = _hidden(tmp_path, QUESTION, ANSWER, record(command), ANSWER)
    assert "echo '[private] end" in text and "hyacinth" not in text


@pytest.mark.parametrize("record", [_bash, _typed])
@pytest.mark.parametrize("n", [1, 12])
def test_a_private_pair_over_two_messages_still_hides_what_is_between(tmp_path, record, n):
    """A tag with no partner leaves a random mark for the join, and it is no value of the command."""
    opens, closes = "<private>" * n, "</private>" * n
    records = [record(f"./run {KEY} {opens} a"), _says("hyacinth"), _user(f"b {closes} end")]
    text = _hidden(tmp_path, QUESTION, ANSWER, *records, ANSWER)
    assert "hyacinth" not in text and KEY not in text
    assert "\ue000" not in text and "\ue001" not in text
    assert re.search(rf"\./run {MARK} \[private\]\s+(?:> )?\[private\] end", text)


# ── What is stored ───────────────────────────────────────────────────────

SESSION = [
    QUESTION,
    _bash(f"./deploy.sh {KEY} --force"),
    _result("ok"),
    ANSWER,
    _typed(f"./other.sh {OTHER}"),
    _says("Done with the periwinkle, all of it."),
]


@pytest.fixture
def folder(tmp_path):
    folder = tmp_path / "projects" / "-w-app"
    folder.mkdir(parents=True)
    _write(folder, _numbered(SESSION))
    return folder


def _bytes(palace):
    skip = "data_level0.bin"  # ChromaDB leaves old memory of the process there
    return b"".join(p.read_bytes() for p in palace.rglob("*") if p.is_file() and p.name != skip)


@pytest.mark.parametrize("mode", MODES)
def test_a_mine_stores_no_random_value_of_a_command(tmp_path, folder, settings, mode):
    settings(mode)
    mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "palace").values())
    assert re.search(rf"\[Bash\] \./deploy\.sh {MARK} --force", text)
    assert re.search(rf"<bash-input>\./other\.sh {MARK}</bash-input>", text)
    assert not any(value.encode() in _bytes(tmp_path / "palace") for value in (KEY, OTHER))


@pytest.mark.parametrize("mode", MODES)
def test_neither_does_a_sweep(tmp_path, folder, settings, mode):
    settings(mode)
    sweep(str(folder / "session.jsonl"), str(tmp_path / "palace"))
    texts = [document for document, _meta in _stored(tmp_path / "palace").values()]
    line = r"\[Bash\] " if mode == MESSAGES else r'\[tool_use: Bash input={"command": "'
    end = "" if mode == MESSAGES else r'"}\]'
    assert any(
        re.search(rf"^ASSISTANT: {line}\./deploy\.sh {MARK} --force{end}$", t) for t in texts
    )
    assert any(
        re.search(rf"^USER: <bash-input>\./other\.sh {MARK}</bash-input>$", t) for t in texts
    )
    assert not any(value.encode() in _bytes(tmp_path / "palace") for value in (KEY, OTHER))


def test_with_all_a_sweep_reads_the_whole_command(tmp_path, settings):
    settings(ALL)
    records = [_bash(f"{LONG * 20}./run {KEY}"), _call("Monitor", command=f"./run {OTHER}")]
    path = _write(
        tmp_path, _numbered([QUESTION, *records, _says(f"<bash-input>{KEY}</bash-input>")])
    )
    sweep(str(path), str(tmp_path / "palace"))
    texts = [document for document, _meta in _stored(tmp_path / "palace").values()]
    assert any(LONG * 20 in t and re.search(rf"\./run {MARK}\"}}\]$", t) for t in texts)
    assert any(re.search(rf"Monitor input={{\"command\": \"\./run {MARK}\"}}", t) for t in texts)
    assert f"ASSISTANT: <bash-input>{KEY}</bash-input>" in texts


@pytest.mark.parametrize("mode", MODES)
def test_neither_does_the_diary_entry_of_the_stop_hook(tmp_path, settings, mode):
    settings(mode)
    first = _user(f"\n <bash-input>./other.sh {OTHER} now</bash-input>")
    records = [first, _user(f"what is {KEY}?"), _typed(LONG + KEY)]
    typed, asked, cut = hooks_cli._extract_recent_messages(str(_write(tmp_path, records)))
    assert re.fullmatch(rf"<bash-input>\./other\.sh {MARK} now</bash-input>", typed)
    assert asked == f"what is {KEY}?"
    assert len(cut) <= 200 and KEY[:5] not in cut


def test_a_file_the_detector_fails_on_is_not_stored(
    tmp_path, folder, settings, monkeypatch, capsys
):
    """The next mine takes it, once the detector reads it."""
    palace = tmp_path / "palace"
    real = redact._redact_netrc

    def fail(text):
        if "deploy.sh" in text:
            raise IndexError(text)
        return real(text)

    monkeypatch.setattr(redact, "_redact_netrc", fail)
    with pytest.raises(MineFileErrors):
        mine_convos(str(folder), str(palace), wing="w")
    said = capsys.readouterr()
    assert "SecretRedactionFailed" in said.err and KEY not in said.out + said.err
    monkeypatch.setattr(redact, "_redact_netrc", real)
    settings(secret_patterns=["("])
    with pytest.raises((MineFileErrors, SecretPatternsUnavailable)):
        mine_convos(str(folder), str(palace), wing="w")
    assert not _stored(palace)
    settings()
    mine_convos(str(folder), str(palace), wing="w")
    assert any("[Bash] ./deploy.sh [redacted" in text for text, _meta in _stored(palace).values())


# ── privacy check ────────────────────────────────────────────────────────


def test_the_check_counts_what_a_mine_hides_in_a_command(tmp_path, folder, settings):
    _write(folder, [QUESTION, _bash(f"{LONG}{GITHUB} then {KEY}"), ANSWER], "two.jsonl")
    report = privacy_check.check(str(folder))
    hidden = {rule: row["values"] for rule, row in report["hidden"].items()}
    assert hidden == {"token": 1, "hex": 1, "github": 1}
    assert not (settings.folder / "redaction.key").exists()
    mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "palace").values())
    assert len(re.findall(r"\[redacted ", text)) == sum(hidden.values())


def test_the_check_makes_no_key_for_a_session_with_a_private_span(folder, settings):
    _write(folder, [_user("a <private>b</private> c"), _bash(f"./run {KEY}"), ANSWER], "two.jsonl")
    report = privacy_check.check(str(folder))
    assert report["private"] == {"spans": 1, "files": 1}
    assert not (settings.folder / "redaction.key").exists()


def test_the_check_counts_the_characters_before_redaction(folder, settings):
    before = privacy_check.check(str(folder))["characters"]
    settings(secret_rules_off=["token", "hex"])
    assert privacy_check.check(str(folder))["characters"] == before


def test_the_samples_show_the_value_a_command_held(tmp_path, folder):
    samples = tmp_path / "samples.txt"
    privacy_check.check(str(folder), samples=str(samples))
    lines = samples.read_text("utf-8").split("\n")
    assert f"[Bash] ./deploy.sh ⟦<{len(KEY)} random>⟧ --force" in lines
    assert f"> <bash-input>./other.sh ⟦<{len(OTHER)} random>⟧</bash-input>" in lines


def test_a_known_secret_in_a_command_is_found(tmp_path, folder):
    secrets = tmp_path / "list.txt"
    secrets.write_text(f"{KEY}\n{OTHER}\n")
    known = privacy_check.check(str(folder), known_secrets=[str(secrets)])["known"]
    assert known["found"]["values"] == 2
    assert known["whole"]["values"] == known["half"]["values"] == 0
