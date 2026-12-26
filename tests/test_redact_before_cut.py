"""What a tool was given or gave back is redacted before it is shortened: the cut can take away one
half of a value, or the word that says what a value is.

Every value here is random and made at run time.
"""

import base64
import json
import random
import re
import string

import pytest
from test_convo_capture import ANSWER, QUESTION, _call, _read, _result, _write
from test_convo_capture_routes import _numbered, _stored

from mempalace import privacy_check, redact
from mempalace.capture import ALL, MESSAGES
from mempalace.convo_miner import mine_convos
from mempalace.normalize import (
    _format_tool_result,
    _format_tool_use,
    normalize_conversations,
    recording_transforms,
)
from mempalace.palace import MineFileErrors
from mempalace.privacy import redact_private_text

_rng = random.Random(712026)
ANY = string.ascii_letters + string.digits


def _rand(n, alphabet=ANY):
    return "".join(_rng.choice(alphabet) for _ in range(n))


GITHUB = "gh" + "p_" + _rand(36)
OTHER = "gh" + "p_" + _rand(36)
MARK = r"\[redacted github hmac:[0-9a-f]{8}\]"
HALF = re.compile(r"\[redacted\b(?![^\[\]\n]*\])")  # the start of a placeholder and not its end


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    """Sets the config every route reads."""
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(config))
    for name in ("CONVO_CAPTURE", "REDACT_PRIVATE_SPANS", "REDACT_SECRETS"):
        monkeypatch.delenv(f"MEMPALACE_{name}", raising=False)

    def write(mode=ALL, keep=(), **others):
        convo = {"capture": mode, "keep_tool_output": list(keep)}
        (config / "config.json").write_text(json.dumps({"convo": convo, **others}))

    write.folder = config
    write()
    return write


def _pieces(value, text, size=4):
    """The parts of ``value`` that ``text`` shows."""
    return [
        value[i : i + size] for i in range(len(value) - size + 1) if value[i : i + size] in text
    ]


def _lines(n, word="step"):
    return [f"{word} {i} done" for i in range(n)]


# ── A value on the cut ───────────────────────────────────────────────────


@pytest.mark.parametrize("kept", [4, 5, 8, 11, 12, 20, 30])
def test_no_half_of_a_value_is_left_of_an_output(kept):
    text = "x" * (2047 - kept) + " " + GITHUB + " and more" * 9
    line = _format_tool_result(text, "WebFetch")
    assert re.fullmatch(rf"→ x+ {MARK}\.\.\. \[truncated, \d+ chars\]", line)
    assert not _pieces(GITHUB[4:], redact_private_text(line))


@pytest.mark.parametrize("kept", [4, 5, 8, 11, 12, 20, 30])
def test_no_half_of_a_value_is_left_of_the_input_of_a_call(kept):
    note = "x" * (200 - len('{"note":"') - kept - 1)
    call = {"name": "mcp__box__send", "input": {"note": f"{note} {GITHUB} and more"}}
    line = _format_tool_use(call)
    assert re.fullmatch(rf'\[mcp__box__send\] {{"note":"x+ {MARK}\.\.\.', line)


@pytest.mark.parametrize("before, after", [("https://maria:", "@db.example/x"), ("secret ", "")])
@pytest.mark.parametrize("kept", [4, 8, 15, 19])
def test_nor_of_one_that_no_rule_takes_by_its_start(before, after, kept):
    """The start of a provider's key is known, and 12 characters of it were enough before too."""
    value = _rand(20)
    text = "x" * (2047 - len(before) - kept) + f" {before}{value}{after} and more" + " y" * 40
    assert not _pieces(value, redact_private_text(_format_tool_result(text, "WebFetch")))
    text = "x" * (189 - len(before) - kept) + f" {before}{value}{after} and more" + " y" * 40
    line = _format_tool_use({"name": "mcp__box__send", "input": {"note": text}})
    assert len(line) < 260 and not _pieces(value, redact_private_text(line))


@pytest.mark.parametrize("over", range(1, 31, 5))
def test_no_half_of_a_placeholder_is_left(over):
    """The value ends before the cut, and what stands for it after."""
    size = len(redact.redact(GITHUB))
    text = "x" * (2048 - size + over - 1) + " " + GITHUB + " " + "y " * 200
    line = _format_tool_result(text, "WebFetch")
    assert not HALF.search(line) and re.search(rf"{MARK}\.\.\. \[truncated, ", line)
    note = "x" * (200 - len('{"note":"') - size + over - 1)
    call = {"name": "Monitor", "input": {"note": f"{note} {GITHUB} {'y ' * 200}"}}
    line = _format_tool_use(call)
    assert not HALF.search(line) and re.search(rf"{MARK}\.\.\.$", line)


def test_neither_of_one_that_stood_in_a_command():
    """The command of another tool is redacted by itself before."""
    call = {"name": "Monitor", "input": {"command": f"{'x' * 170} {GITHUB} {'y ' * 200}"}}
    line = _format_tool_use(call)
    assert not HALF.search(line) and re.search(rf"{MARK}\.\.\.$", line)


@pytest.mark.parametrize("after", [0, 1, 5])
def test_a_placeholder_before_the_cut_does_not_move_it(after):
    size = len(redact.redact(GITHUB))
    text = "x" * (2048 - size - after - 1) + " " + GITHUB + " " + "y" * 200
    line = _format_tool_result(text, "WebFetch")
    end = " yyyy"[:after]
    assert re.fullmatch(rf"→ x+ {MARK}{end}\.\.\. \[truncated, \d+ chars\]", line)
    assert len(line.split("...")[0]) == len("→ ") + 2048


def test_only_the_placeholder_the_cut_falls_in_is_kept_whole():
    first, second = redact.redact(GITHUB), redact.redact(OTHER)
    text = f"ab {first} cd {second} ef"
    start, end = text.index(first), text.index(first) + len(first)
    for shown in range(len(text) + 2):
        kept = redact.first_characters(text, shown)
        inside = start < shown < end or text.index(second) < shown < len(text) - 3
        assert text.startswith(kept) and not HALF.search(kept)
        assert inside or kept == text[:shown]


# ── A word on the other side of the cut ──────────────────────────────────


def _notes(n, form):
    return "".join(form.format(i) for i in range(n))


# What a tool prints of Kubernetes Secrets: the keys are in the order of the alphabet, so the values
# come before the line that says what they are. "first" is no word of a secret.
SECRETS = {
    "a list": lambda value, n: (
        f"apiVersion: v1\nitems:\n- apiVersion: v1\n  data:\n    first: {value}\n"
        + _notes(n, "    note{}: aGVsbG8=\n")
        + "  kind: Secret\n  metadata:\n    name: db\nkind: List\n"
    ),
    "json": lambda value, n: (
        f'{{\n "apiVersion": "v1",\n "data": {{\n  "first": "{value}",\n'
        + _notes(n, '  "note{}": "aGVsbG8=",\n')
        + '  "z": "eg=="\n },\n "kind": "Secret"\n}\n'
    ),
}


@pytest.mark.parametrize("tool, notes", [("Bash", 60), ("Grep", 60), ("mcp__kube__get", 200)])
@pytest.mark.parametrize("form", SECRETS)
def test_a_word_that_is_left_out_still_counts(form, tool, notes):
    value = base64.b64encode(_rand(12).encode()).decode()
    line = _format_tool_result(SECRETS[form](value, notes) + "done\n" * 30, tool)
    assert "Secret" not in line and "first" in line
    assert value not in redact_private_text(line)


def _pem(lines):
    body = "\n".join(_rand(64) for _ in range(lines))
    return f"-----BEGIN RSA PRIVATE {'KEY'}-----\n{body}\n-----END RSA PRIVATE {'KEY'}-----"


@pytest.mark.parametrize("before", [0, 10, 19, 25])
@pytest.mark.parametrize("tool", ["Bash", "Grep", "WebFetch"])
def test_a_key_over_many_lines_is_one_placeholder(tool, before):
    key = _pem(50)
    text = "\n".join([*_lines(before), key, *_lines(60, "then")])
    line = _format_tool_result(text, tool)
    assert not any(part in line for part in key.split("\n"))
    assert len(re.findall(r"\[redacted pem hmac:[0-9a-f]{8}\]", line)) == (
        1 if before < 20 or tool == "WebFetch" else 0
    )


# ── How much is kept ─────────────────────────────────────────────────────


@pytest.mark.parametrize("tool, end", [("Bash", 3), ("Grep", 3), ("WebFetch", 60)])
def test_the_cut_counts_what_is_stored(tool, end):
    """Less is left out where a long key became one placeholder, or nothing at all."""
    text = "\n".join([_pem(50), *_lines(end, "then")])
    with recording_transforms() as run:
        line = _format_tool_result(text, tool)
    assert re.match(r"→ \[redacted pem hmac:[0-9a-f]{8}\]\n", line)
    assert line.endswith(f"then {end - 1} done") and run.applied == set()


def test_the_numbers_are_those_of_the_text_that_was_cut():
    rows = [*_lines(30), _pem(50), *_lines(30)]
    assert "\n→ ... [21 lines omitted] ...\n" in _format_tool_result("\n".join(rows), "Bash")
    assert _format_tool_result("\n".join(rows), "Grep").endswith("\n→ ... [41 more matches]")
    clean = redact.redact("\n".join([*rows, "z" * 3000]))
    line = _format_tool_result("\n".join([*rows, "z" * 3000]), "WebFetch")
    assert line == f"→ {clean[:2048]}... [truncated, {len(clean)} chars]"


def test_one_line_or_character_more_is_a_cut():
    """And it is read: the value in it goes."""
    for tool, rows, end in (("Bash", 41, "1 lines omitted"), ("Grep", 21, "1 more matches")):
        line = _format_tool_result("\n".join([GITHUB, *_lines(rows - 1)]), tool)
        assert re.match(rf"→ {MARK}\n", line) and end in line
    line = _format_tool_result(GITHUB + " " * 2 + "x" * (2049 - len(GITHUB) - 2), "WebFetch")
    assert re.fullmatch(rf"→ {MARK}  x+", line)
    call = {"name": "X", "input": {"note": GITHUB + "x " * 75}}
    assert len(json.dumps(call["input"], separators=(",", ":"))) == 201
    assert GITHUB not in _format_tool_use(call)


@pytest.mark.parametrize("tool", ["Bash", "Grep", "WebFetch"])
def test_an_output_that_is_not_cut_is_left_for_the_gate_of_the_store(tool, monkeypatch):
    """As before: the join and the drawers are redacted anyway."""
    monkeypatch.setattr(redact, "_redact", lambda *a, **k: pytest.fail("read twice"))
    rows = {"Bash": 40, "Grep": 20, "WebFetch": 1}[tool]
    text = "\n".join([*_lines(rows - 1), f"token {GITHUB}"])
    text = text if tool != "WebFetch" else "x" * (2048 - len(text)) + text
    line = _format_tool_result(text, tool)
    assert line == "→ " + text.replace("\n", "\n→ ")


def test_an_input_of_200_characters_is_whole():
    call = {"name": "mcp__box__send", "input": {"note": "x " * 94 + "x"}}
    assert len(_format_tool_use(call)) == len("[mcp__box__send] ") + 200


def test_an_input_that_fits_without_its_secrets_is_whole():
    call = {"name": "mcp__box__send", "input": {"key": _pem(6), "to": "maria"}}
    with recording_transforms() as run:
        line = _format_tool_use(call)
    assert line.endswith('","to":"maria"}') and "[redacted pem" in line
    assert run.applied == set()


def test_with_redaction_off_the_cut_is_as_it_was(settings):
    settings(redact_secrets=False)
    text = "x" * 2030 + " " + GITHUB
    assert _format_tool_result(text, "X") == f"→ {text[:2048]}... [truncated, 2071 chars]"
    rows = [*_lines(19), GITHUB, *_lines(40)]
    assert f"→ {GITHUB}\n→ ... [20 lines omitted] ...\n" in _format_tool_result(
        "\n".join(rows), "Bash"
    )
    inp = {"note": "x" * 180 + " " + GITHUB}
    summary = json.dumps(inp, separators=(",", ":"))[:200]
    assert _format_tool_use({"name": "X", "input": inp}) == f"[X] {summary}..."
    assert not (settings.folder / "redaction.key").exists()


# ── Private spans ────────────────────────────────────────────────────────


@pytest.mark.parametrize("tool", ["Bash", "WebFetch"])
def test_a_private_span_is_hidden_before(tmp_path, tool):
    """A value ends at a blank, so read first it would take the closing tag with it."""
    value = f"echo '<private>' hyacinth --password={GITHUB}</private> end"
    text = "\n".join([value, *_lines(300)])
    path = _write(tmp_path, [QUESTION, _call(tool, "t1", url="x"), _result(text), ANSWER])
    with recording_transforms(redact_private=True):
        (stored,) = normalize_conversations(str(path))
    assert "→ echo '[private] end\n" in stored and "hyacinth" not in stored


# ── What is stored ───────────────────────────────────────────────────────

FETCHED = "x" * 2036 + " " + GITHUB + " and more"
SESSION = [
    QUESTION,
    _call("WebFetch", "t1", url="https://example.invalid", note="y" * 140 + " " + OTHER),
    _result(FETCHED),
    ANSWER,
]


@pytest.fixture
def folder(tmp_path):
    folder = tmp_path / "projects" / "-w-app"
    folder.mkdir(parents=True)
    _write(folder, _numbered(SESSION))
    return folder


@pytest.mark.parametrize("mode, keep", [(ALL, ()), (MESSAGES, ("WebFetch",))])
def test_a_mine_stores_no_half_of_a_value(tmp_path, folder, settings, mode, keep):
    settings(mode, keep)
    mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "palace").values())
    assert re.search(rf"x {MARK}\.\.\. \[truncated, ", text)
    assert not _pieces(GITHUB, text, 6) and not _pieces(OTHER, text, 6)
    assert bool(re.search(rf"y {MARK}\.\.\.", text)) == (mode == ALL)


def test_a_file_the_detector_fails_on_is_not_stored(tmp_path, folder, monkeypatch, capsys):
    def fail(text):
        raise IndexError(text)

    monkeypatch.setattr(redact, "_redact_netrc", fail)
    with pytest.raises(MineFileErrors):
        mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    said = capsys.readouterr()
    assert "SecretRedactionFailed" in said.err and GITHUB not in said.out + said.err
    assert not _stored(tmp_path / "palace")


# ── privacy check ────────────────────────────────────────────────────────


def test_the_check_counts_what_a_mine_hides_and_not_what_it_leaves_out(tmp_path, folder, settings):
    left_out = "\n".join([*_lines(30), f"token {_rand(4)} gh{'p_'}{_rand(36)}", *_lines(30)])
    kept = "\n".join([f"token gh{'p_'}{_rand(36)}", *_lines(50)])
    records = [QUESTION]
    for i, text in enumerate((left_out, kept)):
        records += [_call("Bash", f"b{i}", command="ls"), _result(text, f"b{i}")]
    _write(folder, _numbered([*records, ANSWER]), "two.jsonl")
    report = privacy_check.check(str(folder))
    hidden = {rule: row["values"] for rule, row in report["hidden"].items()}
    assert hidden == {"github": 3}
    assert not (settings.folder / "redaction.key").exists()
    mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "palace").values())
    assert len(re.findall(r"\[redacted ", text)) == 3


def test_the_check_does_not_count_a_placeholder_the_output_held(folder):
    """Of a session about MemPalace, for one. Neither those that are left out."""
    held = "[redacted github hmac:0a1b2c3d]"
    rows = [f"token {GITHUB}", held, *_lines(30), held, held, *_lines(30)]
    records = [QUESTION, _call("Bash", "b1", command="ls"), _result("\n".join(rows), "b1"), ANSWER]
    _write(folder, _numbered(records))
    hidden = privacy_check.check(str(folder))["hidden"]
    assert {rule: row["values"] for rule, row in hidden.items()} == {"github": 1}


def test_a_known_secret_on_the_cut_is_found(tmp_path, folder):
    """Its half is what the text held, and nothing of it is left."""
    path = tmp_path / "list.txt"
    path.write_text(f"{GITHUB}\n")
    known = privacy_check.check(str(folder), known_secrets=[str(path)])["known"]
    assert known["whole"]["values"] == known["half"]["values"] == 0


def test_the_check_counts_the_characters_before_redaction(folder, settings):
    before = privacy_check.check(str(folder))["characters"]
    settings(secret_rules_off=["github"])
    assert privacy_check.check(str(folder))["characters"] == before


def test_what_is_kept_of_an_output_follows_the_setting(tmp_path):
    text, _run = _read(tmp_path, SESSION, MESSAGES, keep={"WebFetch"})
    assert re.search(rf"\n→ x+ {MARK}\.\.\. \[truncated, ", text)
    assert "→" not in _read(tmp_path, SESSION, MESSAGES)[0]
