"""``redact_command``: a long random value in a shell command goes with no word beside it.

``./deploy.sh <key>`` says nothing about its argument, so the rules for text leave it. In a command
every long random run goes, and names, paths and public ids stay. Every value here is random and
made at run time.
"""

from __future__ import annotations

import json
import random
import re
import string
import time

import pytest

from mempalace import redact_gates
from mempalace.redact import (
    SecretPatternsUnavailable,
    SecretRedactionFailed,
    redact,
    redact_command,
    trial,
)

_rng = random.Random(26122026)
LOWER, UPPER, DIGITS = string.ascii_lowercase, string.ascii_uppercase, string.digits
HEX = "0123456789abcdef"
ANY = LOWER + UPPER + DIGITS


def _rand(n: int, alphabet: str) -> str:
    """A random value with every class of ``alphabet`` in it."""
    kinds = [k for k in (LOWER, UPPER, DIGITS) if set(k) & set(alphabet)]
    while True:
        value = "".join(_rng.choice(alphabet) for _ in range(n))
        if all(set(k) & set(value) for k in kinds):
            return value


COMMIT, UUID = _rand(40, HEX), "-".join(_rand(n, HEX) for n in (8, 4, 4, 4, 12))
ADDRESS = "0x" + _rand(40, HEX)
B58 = "".join(c for c in ANY if c not in "0OIl")
WEAK = "hunter" + "2pass"
MARK = re.compile(r"\[redacted [^\]\n]*\]")

VALUES = {
    "mixed": _rand(24, ANY),
    "mixed, no digit": "".join(a + b for a, b in zip("QXVZKJWPQXVZ", "kqzwxvjpzkqx")),
    "base64url": _rand(12, ANY) + "-" + _rand(12, ANY) + "_" + _rand(6, ANY),
    "base64": _rand(14, ANY) + "/" + _rand(12, ANY) + "+" + _rand(9, ANY) + "=",
    "hex of 24": _rand(24, HEX),
    "hex of 48": _rand(48, HEX),  # a commit and 8 more
    "hex of 64": _rand(64, HEX),
    "HEX of 24": _rand(24, HEX).upper(),
    "small letters and digits": _rand(24, LOWER + DIGITS),
    "capitals and digits": _rand(24, UPPER + DIGITS),
    "groups": "-".join(_rand(5, UPPER + DIGITS) for _ in range(5)),
    "a short prefix": "acme_live_" + _rand(16, LOWER + DIGITS),
    "0x and 32": "0x" + _rand(32, HEX),
    "0x and 64": "0x" + _rand(64, HEX),
    "0x and 64 in capitals": "0x" + _rand(64, HEX).upper(),
    "0x and 64 of both": "0x" + _rand(64, HEX + "ABCDEF"),
}
LINES = [
    "./deploy.sh {} --force",
    "{}",
    "./run -x {}",
    "ZONE={} ./run",
    "./run --zone={}",
    "curl https://api.example/v1/{}/send",
    "curl 'https://api.example/send?a={}&b=1'",
    'echo "{}" | base64 -d',
    "echo '{}' > out.txt",
    "ssh box ./run:{}",
    "./run a,{},b",
    "cd app && ./run {}; ls",
    "./run <<EOF\n{}\nEOF",
    "printf 'x\\n{}'",
    "cat /srv/{}/list",
    "cat {}.json",
]


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS", raising=False)

    def write(settings: dict) -> None:
        (folder / "config.json").write_text(json.dumps(settings))

    return write


def _stable(command: str, out: str) -> None:
    assert redact_command(out) == out, "a second pass changed the command"
    assert redact(out) == out, "the pass over the whole conversation changed the command"
    kept = MARK.split(out)
    assert all(part in command for part in kept), "a pass changed what is no value"


# ── What goes ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("line", LINES)
@pytest.mark.parametrize("kind", VALUES)
def test_a_random_value_goes_wherever_it_stands(kind, line):
    command = line.format(VALUES[kind])
    out = redact_command(command)
    assert len(MARK.findall(out)) == 1
    pieces = re.findall(r"[A-Za-z0-9]{5,}", VALUES[kind].removeprefix("acme_live_"))
    assert not any(piece in out for piece in pieces), "a part of the value is left"
    head, _, tail = line.partition("{}")
    if head.endswith("/") and "[redacted encoded " in out:
        # "/" is a character of base64, so the path around a value with both cases goes with it.
        head, tail = re.match(r"(.*[\s.])?", head).group(), ""
    assert out.startswith(head) and MARK.match(out, len(head)) and out.endswith(tail)
    _stable(command, out)


@pytest.mark.parametrize("kind", ["mixed", "hex of 24", "small letters and digits", "hex of 64"])
def test_in_text_the_same_value_stays(kind):
    text = f"./deploy.sh {VALUES[kind]} --force"
    assert redact(text) == text


@pytest.mark.parametrize(
    "alphabet, n, least",
    [
        (ANY, 20, 990),
        (ANY, 24, 990),
        (ANY + "+/", 32, 985),
        (ANY + "-_", 32, 985),
        (HEX, 20, 980),
        (HEX, 24, 985),
        (LOWER + DIGITS, 20, 940),
        (LOWER + DIGITS, 24, 960),
        (LOWER + DIGITS, 32, 980),
        (UPPER + DIGITS, 24, 960),
    ],
)
def test_nearly_every_random_value_goes(alphabet, n, least):
    rng = random.Random(n)
    values = ["".join(rng.choice(alphabet) for _ in range(n)) for _ in range(1000)]
    with trial():
        assert sum(v not in redact_command(f"./deploy.sh {v} --force") for v in values) >= least


def test_most_keys_written_in_groups_go():
    rng = random.Random(5)
    groups = ["-".join("".join(rng.choices(UPPER + DIGITS, k=5)) for _ in "12345") for _ in range(1000)]  # fmt: skip
    with trial():
        assert sum(v not in redact_command(f"./activate {v}") for v in groups) >= 800


HASH = "0x" + _rand(64, HEX)


@pytest.mark.parametrize(
    "command",
    [
        f"cast tx {HASH} # tx hash",
        f"cast tx {HASH.upper().replace('X', 'x')} # tx hash",
        f"node scripts/send-tx.js {HASH}",
        f"""curl -d '{{"id":"{HASH}"}}' https://rpc.example""",
        f"open https://explorer.example/tx/{HASH}",
        f"printf 'hash:\\t{HASH}\\n' > f",
    ],
)
def test_so_does_a_hash_which_nobody_can_tell_from_a_key(command):
    """Also beside a word that says it is a hash. An address and a commit are shorter, and stay."""
    out = redact_command(command)
    assert len(MARK.findall(out)) == 1
    assert HASH[2:10] not in out.lower()
    _stable(command, out)


def test_a_quoted_value_of_17_goes():
    value = _rand(17, ANY)
    assert value not in redact_command(f'./run "{value}"')


@pytest.mark.parametrize("n", [12, 16, 19])
def test_a_short_value_stays(n):
    command = f"./run {_rand(n, LOWER + DIGITS)} x"
    assert redact_command(command) == command


def test_what_the_rules_for_text_take_goes_here_too():
    out = redact_command(f"DB_PASSWORD={WEAK} curl -u me:{WEAK} https://a.example")
    assert WEAK not in out and out.count("[redacted assignment]") == 2


def test_two_values_go_and_the_words_between_them_stay():
    a, b = _rand(24, HEX), _rand(28, LOWER + DIGITS)
    out = redact_command(f"./run {a} then {b} end")
    assert MARK.sub("*", out) == "./run * then * end"


# ── What stays ───────────────────────────────────────────────────────────

STAYS = {
    "a commit": f"git show {COMMIT}",
    "a commit in capitals": f"git show {COMMIT.upper()}",
    "a UUID": f"cat {UUID}.jsonl",
    "a UUID in capitals": f"./run {UUID.upper()}",
    "an address": f"cast balance {ADDRESS}",
    "an address in checksum case": "cast balance 0x" + _rand(40, "0123456789abcdefABCDEF"),
    "a name with a UUID": f"kubectl logs payments-worker-{UUID}",
    "a name with a UUID and capitals": f"cat /tmp/Worker-{UUID}/out",
    "a UUID after an underscore": f"docker logs run_{UUID}",
    "two UUIDs": f"diff {UUID}_{UUID}",
    "a name with a commit": f"docker pull app:release-{COMMIT}",
    "a name with an address": f"cat deployed-{ADDRESS}.json",
    "an id of the Claude API": f"grep toolu_01{_rand(22, B58)} log.jsonl",
    "a digest with its label": f"docker pull postgres@sha256:{_rand(64, HEX)}",
    "a digest with its label, sha512": f"echo sha512:{_rand(128, HEX)}",
    "a name with an id of the Claude API": f"cat toolu_01{_rand(22, B58)}_output-v2.json",
    "a word nobody can say and a time": "ls srvhkgdb2-20261225132102.tar",
    "a name in code": "grep -rn parse_http2_request_headers_v2 src",
    "a name in capitals": "echo $NEXT_PUBLIC_API_BASE_URL_V2",
    "a name with few digits": "rg oauth2callbackhandler64 src",
    "a path": "cat src/components/oauth2/PlayerScreen2/index.test.tsx",
    "a file with a date": "tail logs/backup-2026-12-25-nightly-run.log",
    "a folder made for one session": (
        f"D=/tmp/claude-1001/-home-me-Projects--worktrees-payments-aB3xY9/{UUID}/scratchpad/p6b"
    ),
    "a folder made for one run": "ls /tmp/claude-1001/-home-me-Projects-payments-aB3xY9/7c1/run2",
    "a backup with a date and a number": "ls Backup-20261225-123456789",
    "a quoted path with a date": "sed -i 's/x' \"b/Reports-Q4-EU/2026-12-25/\"",
    "a time in one word": "ls dump-2026-12-25t13-21-02z.sql",
    "a time in capitals": "ls 2026-12-25T13-21-02Z.sql",
    "a pod": "kubectl logs payments-api-7d9f8b6c5d-x2k4j",
    "a platform": "tar xf tool-x86_64-unknown-linux-gnu-v1.2.3.tar.gz",
    "a long number": "echo 123456789012345678901234567890",
    "a number with an exponent": "echo 6969873156525615158e-11",
    "a mask": f"echo {'ab1' * 10}",
    "small letters alone": "echo abcdefghijklmnopabcdefghijklmnop",
}


@pytest.mark.parametrize("name", STAYS)
def test_a_name_a_path_or_a_public_id_stays(name):
    assert redact_command(STAYS[name]) == STAYS[name]


def test_a_random_value_beside_a_public_id_goes():
    for value in (VALUES["small letters and digits"], VALUES["mixed"], VALUES["hex of 24"]):
        for joined in (f"{UUID}-{value}", f"{value}_{COMMIT}", f"{ADDRESS}-{value}"):
            assert value not in redact_command(f"./run {joined}")


def test_a_word_that_says_it_is_a_secret_counts_in_a_command_too():
    command = f"./run Worker-{UUID}"
    assert redact_command(command) == command
    for with_word in (f"{command} # the api token", f"echo the password is Worker-{UUID}"):
        assert UUID not in redact(with_word) and UUID not in redact_command(with_word)


def test_the_variable_an_exported_value_was_in_keeps_its_name(monkeypatch):
    name, value = "ACME_X9K2_Q7Z4_V8W3_B5N6_TOKEN", _rand(30, ANY)
    monkeypatch.setenv(name, value)
    out = redact_command(f"./run {value}")
    assert out == f"./run [redacted env {name}]"
    _stable(f"./run {value}", out)


# ── The settings of the detector ─────────────────────────────────────────


@pytest.mark.parametrize(
    "rule, kind",
    [
        ("token", "mixed"),
        ("token", "small letters and digits"),
        ("token", "capitals and digits"),
        ("hex", "hex of 24"),
        ("hex", "HEX of 24"),
        ("hex", "hex of 64"),
        ("encoded", "base64"),
    ],
)
def test_a_rule_that_is_off_is_off_in_a_command(cfg, rule, kind):
    command = f"./run {VALUES[kind]}"
    assert f"[redacted {rule} " in redact_command(command)
    cfg({"secret_rules_off": [rule]})
    left = [p for p in re.findall("[A-Za-z0-9]{5,}", VALUES[kind]) if p in redact_command(command)]
    assert left


def test_with_every_shape_on_a_name_goes_too(cfg):
    command = "cat src/PlayerScreen2/parseHttp2RequestHeaders"
    assert redact_command(command) == command
    cfg({"secret_shapes": "all"})
    assert redact_command(command) == redact(command) != command


def test_the_gate_follows_the_switch(cfg):
    command = f"DB_PASSWORD={WEAK} ./run {VALUES['mixed']} " + "x" * 300
    assert redact_gates.redact_command(command) == redact_command(command)
    assert redact_gates.redact_command(command, 200) == redact_command(command, 200)
    cfg({"redact_secrets": False})
    assert redact_gates.redact_command(command) == command
    assert redact_gates.redact_command(command, 200) == command[:200]


def test_the_gate_stops_on_a_config_it_cannot_use_and_on_a_bug(cfg, monkeypatch):
    cfg({"secret_patterns": ["("]})
    for command in ("ls", ""):
        with pytest.raises(SecretPatternsUnavailable):
            redact_gates.redact_command(command)
    cfg({})
    monkeypatch.setattr("mempalace.redact._redact_netrc", lambda text: text[10**9])
    with pytest.raises(SecretRedactionFailed) as failed:
        redact_gates.redact_command(f"./run {VALUES['mixed']}")
    assert VALUES["mixed"] not in str(failed.value)


@pytest.mark.parametrize("value", [None, 7, ["ls"], {"a": 1}])
def test_the_gate_gives_back_what_is_no_text(value):
    assert redact_gates.redact_command(value) == value
    assert redact_gates.redact_command(value, 200) == value


# ── The start of a command ───────────────────────────────────────────────


def _words(n: int) -> str:
    return ("ls -la; " * (n // 8 + 1))[:n]


@pytest.mark.parametrize("at", [150, 176, 180, 190, 199])
@pytest.mark.parametrize("kind", ["mixed", "hex of 24", "base64", "hex of 64"])
def test_a_value_on_the_cut_leaves_no_half(kind, at):
    command = _words(at - 1) + " " + VALUES[kind] + " and more words " * 20
    out = redact_command(command, 200)
    assert out.startswith(command[:at])
    marks = MARK.findall(out)
    assert len(marks) == 1 and out[at:].startswith(marks[0])
    assert out[at + len(marks[0]) :] == command[at + len(VALUES[kind]) : 200]


def test_a_value_after_the_cut_is_not_in_it():
    command = _words(200) + VALUES["mixed"]
    assert redact_command(command, 200) == _words(200)


def test_the_cut_counts_in_the_command_not_in_its_placeholders():
    """A placeholder is shorter than its value: counted in the result, words come in that the cut
    at 200 leaves out."""
    long = _rand(150, ANY)
    command = f"./run {long} " + "".join(f"w{i:03d} " for i in range(60))
    out = redact_command(command, 200)
    assert MARK.sub(long, out) == command[:200]


def test_the_cut_with_several_values():
    a, b, c = (_rand(n, ANY) for n in (60, 44, 90))
    command = f"./run --a {a} --b {b} --c {c} --d and more " + "x " * 100
    out = redact_command(command, 200)
    assert MARK.sub("*", out) == "./run --a * --b * --c *"
    values = iter((a, b, c))
    assert MARK.sub(lambda m: next(values), out) == command[: command.index(c) + len(c)]


def _pem(lines: int) -> str:
    body = "\n".join(_rand(64, ANY) for _ in range(lines))
    return f"-----BEGIN RSA PRIVATE {'KEY'}-----\n{body}\n-----END RSA PRIVATE {'KEY'}-----"


def test_in_doubt_the_cut_shows_less():
    """What stands between the two keys, the end of a line, stands in each of them too."""
    command = f"cat > k.pem <<EOF\n{_pem(6)}\n{_pem(6)}\nEOF\nls"
    assert len(MARK.findall(redact_command(command))) == 2
    out = redact_command(command, 200)
    assert re.fullmatch(r"cat > k\.pem <<EOF\n\[redacted pem hmac:[0-9a-f]{8}\]", out)


def test_text_that_the_command_did_not_hold_does_not_move_the_cut():
    """A value that begins with "-" goes with only the start of the placeholder in it."""
    command = f"./run --password=-{'gh' + 'p_' + _rand(36, ANY)} " + "x " * 200
    whole = redact_command(command)
    assert "[redacted assignment] github hmac:" in whole
    out = redact_command(command, 200)
    assert whole.startswith(out) and len(MARK.sub("", out)) <= 200


def test_the_same_words_inside_a_value_do_not_move_the_cut():
    value = "correct horse -p battery -p staple"
    command = f'PGPASSWORD="{value}" -p ' + "".join(f"w{i:03d} " for i in range(60))
    out = redact_command(command, 200)
    assert out == command.replace(value, "[redacted assignment]")[: 200 - len(value) + 21]


def test_a_command_that_is_short_comes_whole():
    for command in ("", "ls", _words(200)):
        assert redact_command(command, 200) == command
    assert redact_command(f"./run {VALUES['mixed']}", 200).startswith("./run [redacted token ")


def test_a_placeholder_already_there_is_not_cut_in_two():
    mark = redact_command(VALUES["mixed"])
    command = _words(190) + mark + " " + "x " * 200
    assert redact_command(command, 200) == _words(190) + mark
    # What stands between two of them, a blank, is in each of them too.
    marks = [mark] * 20
    assert redact_command(" ".join(marks), 200) == " ".join(marks[: 200 // (len(mark) + 1) + 1])


def test_a_word_after_the_cut_still_says_what_a_value_is():
    value = "0x" + _rand(64, HEX)
    assert value not in redact_command(f"cast send {value} " + _words(150) + " --private-key", 200)


def test_a_key_longer_than_what_is_read():
    key = _pem(60)
    out = redact_command(f"cat > k.pem <<EOF\n{key}\nEOF\n", 200)
    lines = key.split("\n")[1:-1]
    assert not any(line[i : i + 8] in out for line in lines for i in range(0, 56, 8))


def test_a_long_command_is_read_at_its_start_only():
    command = f"./run {VALUES['mixed']} <<EOF\n" + "DB_PASSWORD=x9 " * 400_000
    start = time.perf_counter()
    out = redact_command(command, 200)
    assert time.perf_counter() - start < 0.5
    assert out.startswith("./run [redacted token ") and len(out) < 600


@pytest.mark.parametrize(
    "unit", ["a1b2c3d4e5f6g7h8i9j0-", "x9_", "ab12cd34 ", "0123456789abcdef-", "A1-", "a1b2/"]
)
def test_the_time_grows_with_the_length_only(unit):
    def took(n: int) -> float:
        text = "./run " + unit * (n // len(unit))
        best = 9e9
        for _ in range(3):
            start = time.perf_counter()
            redact_command(text)
            best = min(best, time.perf_counter() - start)
        return best

    with trial():
        assert took(80_000) < 3.2 * took(40_000) + 0.02


# ── What a trial run counts ──────────────────────────────────────────────


def _counted(command, shown=None):
    with trial() as hidden:
        out = redact_command(command, shown)
    return dict(hidden), out


def test_a_trial_counts_by_the_name_of_the_rule():
    a, b = VALUES["small letters and digits"], VALUES["hex of 24"]
    command = (
        f'curl -H "Authorization: Bearer {_rand(30, ANY)}" -d {a} -d {b} -d DB_PASSWORD={WEAK}'
    )
    counted, _ = _counted(command)
    assert counted == {"http": 1, "token": 1, "hex": 1, "assignment": 1}


def test_a_trial_counts_what_the_cut_leaves():
    head = f'curl -H "Authorization: Bearer {_rand(30, ANY)}" -d {VALUES["mixed"]} '
    tail = f"-d {VALUES['hex of 24']} -e DB_PASSWORD={WEAK} -e API_TOKEN={WEAK}"
    command = head + _words(200 - len(head)) + tail
    assert _counted(command)[0] == {"http": 1, "token": 1, "hex": 1, "assignment": 2}
    counted, out = _counted(command, 200)
    assert counted == {"http": 1, "token": 1}
    assert len(MARK.findall(out)) == 2


def test_a_trial_counts_no_placeholder_that_was_there():
    _, done = _counted(f"./run {VALUES['mixed']} DB_PASSWORD={WEAK} " + _words(300))
    assert _counted(done, 200)[0] == {}
    counted, _ = _counted(f"API_TOKEN={WEAK} {done}", 200)
    assert counted == {"assignment": 1}
    counted, _ = _counted(f"./run {VALUES['mixed']} " + _words(200) + done, 200)
    assert counted == {"token": 1}


@pytest.mark.parametrize(
    "rule, text",
    [
        ("http", f'curl -H "Authorization: Bearer {_rand(30, ANY)}"'),
        ("netrc", f"machine a.example login me password {WEAK}"),
        ("webhook", "webhook id: 1234567890123"),
    ],
)
def test_a_trial_counts_no_value_after_the_cut_by_any_rule(rule, text):
    assert _counted(f"ls; {text}")[0] == {rule: 1}
    assert _counted(f"{_words(200)}{text}", 200)[0] == {}
