"""With ``convo.capture`` at "all" a sweep stores what a tool was given and gave back as JSON, and a
mine the input of most tools: a text of many lines is one string there, with "\\n" for each line. It
is redacted as the text it stands for.

Every value here is random and made at run time.
"""

import base64
import json
import random
import re
import string
import time

import pytest
from test_convo_capture import ANSWER, QUESTION, _call, _read, _result, _says, _user, _write
from test_convo_capture_routes import _numbered, _stored

from mempalace import privacy_check, redact
from mempalace.capture import ALL, MESSAGES
from mempalace.convo_miner import mine_convos
from mempalace.normalize import _format_tool_use, recording_transforms
from mempalace.privacy import redact_private_text
from mempalace.sweeper import parse_claude_jsonl, sweep

_rng = random.Random(812026)
ANY = string.ascii_letters + string.digits
SMALL = string.ascii_lowercase + string.digits


def _rand(n, alphabet=ANY):
    return "".join(_rng.choice(alphabet) for _ in range(n))


VALUE, KEY = _rand(11, SMALL), _rand(28, SMALL)
CODED = base64.b64encode(_rand(12).encode()).decode()
LINE = _rand(64)
FORMS = {
    "kubernetes": (CODED, f"apiVersion: v1\ndata:\n  first: {CODED}\nkind: Secret\n"),
    "kubernetes, json": (
        CODED,
        json.dumps({"apiVersion": "v1", "data": {"first": CODED}, "kind": "Secret"}, indent=1),
    ),
    "ini": (VALUE, f"[client]\nuser = app\npassword = {VALUE}\n"),
    "toml": (VALUE, f'[db]\npassword = "{VALUE}"\nuser = "app"\n'),
    "a numbered file": (VALUE, f"1→[client]\n2→password = {VALUE}\n"),
    "a header": (CODED, f"GET /\nAuthorization: Basic {CODED}\nHost: x.example\n"),
    "a cookie": (CODED, f"HTTP/2 200\nset-cookie: sid={CODED}; Path=/\n"),
    # These went before too.
    "env": (VALUE, f"HOME=/x\nDB_PASSWORD={VALUE}\nA=1\n"),
    "a key": (
        LINE,
        f"-----BEGIN RSA PRIVATE {'KEY'}-----\n{LINE}\n-----END RSA PRIVATE {'KEY'}-----\n",
    ),
}


@pytest.fixture(autouse=True)
def settings(tmp_path, monkeypatch):
    """Sets the config every route reads."""
    config = tmp_path / "config"
    config.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(config))
    for name in ("CONVO_CAPTURE", "REDACT_PRIVATE_SPANS", "REDACT_SECRETS"):
        monkeypatch.delenv(f"MEMPALACE_{name}", raising=False)

    def write(mode=ALL, **others):
        (config / "config.json").write_text(json.dumps({"convo": {"capture": mode}, **others}))

    write.folder = config
    write()
    return write


def _swept(tmp_path, *records):
    """The drawers of a sweep, in the order of the records."""
    path = _write(tmp_path, _numbered(records))
    sweep(str(path), str(tmp_path / "palace"))
    stored = _stored(tmp_path / "palace")
    return [stored[f"sweep_s1_u{i}"][0] for i in range(len(records)) if f"sweep_s1_u{i}" in stored]


# ── A sweep ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", FORMS)
def test_a_sweep_reads_the_lines_of_an_output_and_of_an_input(tmp_path, name):
    value, text = FORMS[name]
    drawers = _swept(
        tmp_path,
        QUESTION,
        _call("Write", "t1", file_path="/w/a", content=text),
        _result(text),
        _result([{"type": "text", "text": text}]),
        ANSWER,
    )
    assert len(drawers) == 5 and all("[redacted " in drawer for drawer in drawers[1:4])
    assert not any(value in drawer for drawer in drawers)
    for drawer, start, end in zip(
        drawers[1:4],
        (
            'ASSISTANT: [tool_use: Write input={"file_path": "/w/a", "content": "',
            'USER: [tool_result: "',
            'USER: [tool_result: [{"type": "text", "text": "',
        ),
        ('"}]', '"]', '"}]]'),
    ):
        assert drawer.startswith(start) and drawer.endswith(end)
        json.loads(drawer[drawer.index(": ", 12) + 2 : -1].partition("input=")[2] or "0")


ODD = [
    'say "hi" \\ to \\n them\nand "again"\n',
    "Καλημέρα, 東京 \u2028 \x07 \x85 end\nof it",
    "C:\\new\\table\r\n\ttab",
    '{"a": "b\\nc", "d": [1, 2]}\n"',
    '"',
    "",
    "a\n" * 3000,
]


@pytest.mark.parametrize("text", ODD)
def test_with_no_secret_in_it_a_message_is_stored_as_it_was(tmp_path, text):
    records = [
        _call("Write", "t1", content=text, other=[text, {"command": text}]),
        _result(text),
        _says(f'He said "{text}'),
        _user(f'And \\" is {text} and "command": "ls'),
    ]
    want = [
        f"[tool_use: Write input={json.dumps({'content': text, 'other': [text, {'command': text}]})}]",
        f"[tool_result: {json.dumps(text)}]",
        f'He said "{text}',
        f'And \\" is {text} and "command": "ls',
    ]
    roles = ("ASSISTANT", "USER", "ASSISTANT", "USER")
    assert _swept(tmp_path, *records) == [f"{r}: {w}" for r, w in zip(roles, want)]


def test_only_the_value_changes(tmp_path):
    text = f'say "hi" \\ Καλημέρα\npassword = {VALUE}\n\ttab\\n "end"'
    (drawer,) = _swept(tmp_path, _result(text))
    stored = json.loads(drawer[len("USER: [tool_result: ") : -1])
    assert re.fullmatch(re.escape(text).replace(VALUE, r"\[redacted [^\]]*\]"), stored)


@pytest.mark.parametrize("beside", ['A 5" screen', 'A 5" screen \\'])
def test_a_message_beside_the_output_does_not_hide_it_from_the_rules(tmp_path, beside):
    """The strings of each line are found again: a quote with no other half says nothing of them."""
    value, text = FORMS["ini"]
    blocks = [
        {"type": "text", "text": beside},
        {"type": "tool_result", "content": text},
        {"type": "text", "text": 'and a 6" one'},
    ]
    (drawer,) = _swept(tmp_path, _user(blocks))
    assert value not in drawer and drawer.endswith('\nand a 6" one')
    assert drawer.startswith(f'USER: {beside}\n[tool_result: "[client]\\nuser = app\\n')


def test_what_somebody_said_is_no_string_of_ours(tmp_path):
    """Written again, more than the value would change in it."""
    said = [
        rf'"Καλημέρα\npassword = {VALUE}\n"',
        rf'"a\/b\npassword = {VALUE}\n"',
        rf'"C:\new\users\npassword = {VALUE}\n"',
    ]
    assert _swept(tmp_path, *map(_says, said)) == [f"ASSISTANT: {text}" for text in said]


def test_only_a_command_is_read_as_one(tmp_path):
    text = f"the note\nis {KEY}\n"
    drawers = _swept(tmp_path, _call("Write", content=text), _result(text))
    assert all(KEY in drawer for drawer in drawers)


def test_a_string_of_one_line_is_judged_with_its_key(tmp_path):
    """The hash of a transaction and a private key look the same."""
    number = "0x" + _rand(64, "0123456789abcdef")
    call = _call("mcp__chain__get", tx_hash=number, note=number)
    (drawer,) = _swept(tmp_path, call)
    assert f'"tx_hash": "{number}"' in drawer and f'"note": "{number}"' not in drawer


@pytest.mark.parametrize("tool", ["Bash", "Monitor"])
def test_a_sweep_still_reads_a_command_as_one(tmp_path, tool):
    command = f"cat 'a \"b\"'\n./run {KEY} \\\n --force"
    call, said = _swept(tmp_path, _call(tool, command=command), _says(f'"note": "{KEY}"'))
    assert KEY not in call and KEY in said
    shown = json.loads(call[call.index("input=") + len("input=") : -1])["command"]
    assert re.fullmatch(re.escape(command).replace(KEY, r"\[redacted token [^\]]*\]"), shown)


def test_with_messages_only_a_sweep_stores_what_a_mine_does(tmp_path, settings):
    """No JSON of ours is in it: a command that somebody shows in an answer is what they said."""
    settings(MESSAGES)
    said = f'Set it so: {{"command": "./run {KEY}"}}'
    assert _swept(tmp_path, QUESTION, _says(said))[1] == f"ASSISTANT: {said}"


def test_with_redaction_off_a_sweep_stores_all_of_it(tmp_path, settings):
    settings(redact_secrets=False)
    records = [_call("Write", content=FORMS["ini"][1], command=f"./run {KEY}"), _result(CODED)]
    drawers = _swept(tmp_path, *records)
    path = tmp_path / "session.jsonl"
    assert [d.partition(": ")[2] for d in drawers] == [
        r["content"] for r in parse_claude_jsonl(str(path))
    ]
    assert VALUE in drawers[0] and KEY in drawers[0] and CODED in drawers[1]


# ── The input of a tool in a mine ────────────────────────────────────────


@pytest.mark.parametrize("name", FORMS)
def test_a_mine_reads_the_lines_of_an_input(tmp_path, name):
    value, text = FORMS[name]
    for filler in ("", "x" * 150):  # one that fits, and one that is cut
        call = _call("mcp__box__put", note=filler, content=text)
        line = redact_private_text(_read(tmp_path, [QUESTION, call, ANSWER], ALL)[0])
        assert "[mcp__box__put] {" in line
        assert not any(value[i : i + 8] in line for i in range(len(value) - 7))
        assert _read(tmp_path, [QUESTION, call, ANSWER], MESSAGES)[0].split("\n")[1] == (
            "[mcp__box__put]"
        )


def test_the_output_of_a_tool_is_text_in_a_mine(tmp_path):
    """JSON in it is what the tool printed, and a "command" there no command of the session's."""
    text = json.dumps({"command": f"./run {KEY}"}) + "\n" + "step\n" * 60
    records = [QUESTION, _call("Bash", command="cat x.json"), _result(text), ANSWER]
    assert KEY in _read(tmp_path, records, ALL)[0]


def test_the_check_counts_what_is_stored_of_an_input(tmp_path, settings):
    """Of 200 characters, and not of all that the tool was given."""
    folder = tmp_path / "projects" / "-w-app"
    folder.mkdir(parents=True)
    far = "\n".join(f"password = {_rand(11, SMALL)}" for _ in range(40))
    calls = [
        _call("mcp__box__put", "t1", content=f"a\npassword = {VALUE}\nb"),
        _call("mcp__box__put", "t2", content="x" * 190 + "\n" + far),
        _call("Monitor", "t3", note="x" * 200, command=f"./run {KEY}"),
    ]
    _write(folder, _numbered([QUESTION, *calls, ANSWER]))
    hidden = privacy_check.check(str(folder))["hidden"]
    assert sum(row["values"] for row in hidden.values()) == 1
    assert not (settings.folder / "redaction.key").exists()
    mine_convos(str(folder), str(tmp_path / "palace"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "palace").values())
    assert len(re.findall(r"\[redacted ", text)) == 1


def test_a_reading_that_stores_nothing_leaves_it():
    call = {"name": "mcp__box__put", "input": {"content": FORMS["ini"][1]}}
    with recording_transforms(redact_as_read=False):
        assert VALUE in _format_tool_use(call)


# ── Private spans ────────────────────────────────────────────────────────

FIRST, SECOND = _rand(12), _rand(12)
GLUED = {
    "both": f"--password=<private>{FIRST} hyacinth --token={SECOND}</private> end",
    "over lines": f"password: <private>{FIRST}\nhyacinth\npassword: {SECOND}</private>\nend",
    "the first": f"--password=<private>{FIRST} hyacinth</private> end",
    "the last": f"a <private>hyacinth --password={SECOND}</private> end",
    "addresses": (
        f"https://u:{FIRST}<private>@h.example hyacinth https://u:{SECOND}</private>@h.example end"
    ),
}


@pytest.mark.parametrize("field", ["command", "content"])
@pytest.mark.parametrize("name", GLUED)
def test_a_value_does_not_take_the_private_tag_it_touches(tmp_path, name, field):
    """Both tags gone, what is between them would be there to read. One, and the rest would go."""
    records = [
        _call("Monitor", "t1", **{field: GLUED[name]}),
        _result(GLUED[name]),
        _user(f"<bash-input>{GLUED[name]}</bash-input>"),
    ]
    for drawer in _swept(tmp_path, *records):
        assert "hyacinth" not in drawer and re.search(r'end(?:"\}?\]|</bash-input>)$', drawer)
    path = _write(tmp_path, _numbered([QUESTION, records[0], ANSWER]))
    mine_convos(str(tmp_path), str(tmp_path / "mined"), wing="w")
    text = "\n".join(document for document, _meta in _stored(tmp_path / "mined").values())
    assert "[Monitor] {" in text and "hyacinth" not in text and 'end"}' in text and path.exists()


def test_a_private_pair_over_two_blocks_hides_what_is_between(tmp_path):
    blocks = [
        {"type": "text", "text": "a <private> b"},
        {"type": "tool_result", "content": f"[db]\npassword = {VALUE}\nhyacinth"},
        {"type": "text", "text": "c </private> end"},
    ]
    assert _swept(tmp_path, _user(blocks)) == ["USER: a [private] end"]


# ── Time ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("unit", ['\\"', '"a\\n', '"command": ', '"command": "\\', '"\\n" '])
def test_strings_that_never_close_are_read_once(unit):
    text = f'"{unit * 60_000}'
    start = time.perf_counter()
    redact._redact_json_strings(text, None)
    assert time.perf_counter() - start < 5
