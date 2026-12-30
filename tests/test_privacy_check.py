"""``mempalace privacy check``: what redaction does to local transcripts, as numbers.

The report prints numbers and fixed labels; a line of text is written only to the samples file
the user asks for. Every secret here is random or built in pieces at run time.
"""

from __future__ import annotations

import json
import os
import random
import re
import stat
import string

import pytest

from mempalace import privacy_check
from mempalace.convo_miner import mine_convos
from mempalace.privacy_check.report import render
from mempalace.redact import SecretPatternsUnavailable

_rng = random.Random(23122026)
ALNUM = string.ascii_letters + string.digits
POSIX = os.name != "nt"


def _rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


GITHUB = "gh" + "p_" + _rand(36)
WEAK = "Tr0ub4" + "dorX9"


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("MEMPALACE_REDACT_SECRETS", "CLAUDECODE", "CLAUDE_CONFIG_DIR"):
        monkeypatch.delenv(name, raising=False)
    return folder


def _session(path, *turns):
    """A Claude Code transcript of user prompts and the replies to them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for i, text in enumerate(turns):
            role = "assistant" if i % 2 else "user"
            record = {"type": role, "message": {"role": role, "content": text}}
            fh.write(json.dumps(record) + "\n")
    return path


@pytest.fixture
def source(tmp_path):
    folder = tmp_path / "projects"
    _session(
        folder / "-home-me-app" / "one.jsonl",
        "Show me the settings of the app please",
        f"The file says DB_PASSWORD={WEAK} and the token is {GITHUB} for now",
    )
    _session(
        folder / "-home-me-app" / "two.jsonl",
        "And the other file of the app as well",
        f"It says API_TOKEN={WEAK} and nothing else of interest to anybody",
    )
    return folder


# ── What is counted ──────────────────────────────────────────────────────


def test_it_counts_values_and_files_by_rule(source):
    report = privacy_check.check(str(source))
    assert report["files"] == {"read": 2, "failed": {}}
    assert report["hidden"] == {
        "assignment": {"values": 2, "files": 2},
        "github": {"values": 1, "files": 1},
    }


def test_it_writes_nothing_anywhere(source, tmp_path, cfg):
    before = sorted(p for p in tmp_path.rglob("*"))
    privacy_check.check(str(source))
    assert sorted(p for p in tmp_path.rglob("*")) == before
    assert list(cfg.iterdir()) == []


def test_it_hides_what_a_mine_of_the_same_folder_hides(source, tmp_path):
    from mempalace.palace import get_collection

    report = privacy_check.check(str(source))
    palace = tmp_path / "palace"
    mine_convos(str(source), str(palace), wing="w")
    stored = "\n".join(get_collection(str(palace), create=False).get()["documents"])
    placeholders = re.findall(r"\[redacted [a-z]+", stored)
    assert len(placeholders) == sum(row["values"] for row in report["hidden"].values()) == 3


def test_it_reads_the_files_a_mine_reads(source):
    _session(source / "-home-me-app" / "one" / "subagents" / "a.jsonl", "Hello there agent", "Hi")
    (source / "-home-me-app" / "tool-results").mkdir()
    (source / "-home-me-app" / "tool-results" / "big.txt").write_text(f"DB_PASSWORD={WEAK}\n")
    assert privacy_check.check(str(source))["files"]["read"] == 2
    with_agents = privacy_check.check(str(source), include_subagents=True)
    assert with_agents["files"]["read"] == 3


def test_a_file_that_cannot_be_read_is_counted_not_named(source, monkeypatch):
    real = privacy_check.normalize_conversations_with_mtime

    def fail(path, **kwargs):
        if path.endswith("two.jsonl"):
            raise PermissionError("no")
        return real(path, **kwargs)

    monkeypatch.setattr(privacy_check, "normalize_conversations_with_mtime", fail)
    report = privacy_check.check(str(source))
    assert report["files"] == {"read": 1, "failed": {"PermissionError": 1}}


def test_a_text_the_detector_fails_on_is_counted(source, monkeypatch):
    from mempalace import redact

    real = redact._redact_netrc

    def fail(text):
        if "API_TOKEN" in text:
            raise IndexError(text)
        return real(text)

    monkeypatch.setattr(redact, "_redact_netrc", fail)
    report = privacy_check.check(str(source))
    assert report["files"] == {"read": 1, "failed": {"SecretRedactionFailed": 1}}
    assert "API_TOKEN" not in json.dumps(report)


def test_private_spans_are_counted_apart(source):
    _session(
        source / "-home-me-app" / "three.jsonl",
        "Remember this <private>the cat is called Tom</private> and go on please",
        "Fine, the text says [private] in one more place of its own",
    )
    assert privacy_check.check(str(source))["private"] == {"spans": 1, "files": 1}


def test_what_only_the_cut_into_drawers_hides_is_counted_apart(tmp_path):
    # The label that says "hashes" ends up in another drawer than the last of its values.
    values = "\n".join(f'  "0x{_rand(64, "0123456789abcdef")}",' for _ in range(24))
    folder = tmp_path / "projects"
    _session(
        folder / "one.jsonl",
        "List the blocks of the last hour for me please",
        f"block_hashes = [\n{values}\n]",
    )
    report = privacy_check.check(str(folder))
    assert "ethkey" not in report["hidden"]
    assert report["drawers"]["hidden"]["ethkey"]["values"] > 0
    assert report["drawers"]["count"] > 1


def test_a_check_says_when_redaction_is_off_and_still_counts(source, cfg):
    (cfg / "config.json").write_text('{"redact_secrets": false}')
    report = privacy_check.check(str(source))
    assert report["hidden"]["github"]["values"] == 1
    assert "redact_secrets is false" in report["off"]


def test_a_rule_that_is_off_counts_nothing(source, cfg):
    (cfg / "config.json").write_text('{"secret_rules_off": ["github", "token"]}')
    report = privacy_check.check(str(source))
    assert "github" not in report["hidden"]
    assert report["rules_off"] == ["github", "token"]
    assert report["off"] is None


def test_the_report_holds_no_text_of_the_transcripts(source):
    text = json.dumps(privacy_check.check(str(source)))
    for part in (WEAK, GITHUB, "DB_PASSWORD", "API_TOKEN", "one.jsonl", "home-me-app"):
        assert part not in text


def test_a_folder_with_no_conversation_says_so(tmp_path):
    (tmp_path / "empty").mkdir()
    assert privacy_check.check(str(tmp_path / "empty"))["files"] == {"read": 0, "failed": {}}


def test_more_processes_give_the_same_report(source):
    assert privacy_check.check(str(source), jobs=2) == privacy_check.check(str(source))


def test_a_file_that_goes_away_after_the_scan_is_a_failed_one(source, monkeypatch):
    real = privacy_check.scan_convos

    def scan(folder, **kwargs):
        files = real(folder, **kwargs)
        files[0].unlink()
        return files

    monkeypatch.setattr(privacy_check, "scan_convos", scan)
    files = privacy_check.check(str(source))["files"]
    assert files["read"] == 1 and sum(files["failed"].values()) == 1


# ── What was left and looks like a secret ────────────────────────────────


def _left(text):
    return [(s.shape, text[s.start : s.end], s.mixed) for s in privacy_check.suspects(text)]


@pytest.mark.parametrize(
    "text, shape, value, mixed",
    [
        ("the password: hunter and more", "named", "hunter", False),
        (f"creds are user: me, secret={WEAK}, port 5432", "named", WEAK, True),
        (f'password: str = "{WEAK}"', "code-default", WEAK, True),
        (f'password = os.getenv("DB_PASSWORD", "{WEAK}")', "code-default", WEAK, True),
        (f'const token = process.env.API_TOKEN || "{WEAK}";', "code-default", WEAK, True),
        (f"**Admin password:** {WEAK}", "markup", WEAK, True),
        (f"`password`: {WEAK}", "markup", WEAK, True),
        (f"<b>Password:</b> {WEAK}", "markup", WEAK, True),
        ("password: Passw0rd(12)", "call", "Passw0rd(12)", True),
        (f"| password | {WEAK} |", "table", WEAK, True),
        (f"| user | password |\n|---|---|\n| me | {WEAK} |", "table", WEAK, True),
        (f"the password is {WEAK}.", "prose", WEAK, True),
        (f"ο κωδικός είναι {WEAK}", "prose", WEAK, True),
        (f"az login --password {WEAK}", "flag", WEAK, True),
        (f"helm registry login r.example -u me -p {WEAK}", "flag", WEAK, True),
        (f"ALTER USER me IDENTIFIED BY '{WEAK}'", "flag", WEAK, True),
        (f"DBPASS={WEAK}", "other-name", WEAK, True),
        (f"db_pw: {WEAK}", "other-name", WEAK, True),
        (f"git clone https://{'k3' * 10}@git.example/x", "url-user", "k3" * 10, True),
    ],
)
def test_a_value_that_was_left_is_found_by_its_shape(text, shape, value, mixed):
    assert _left(text) == [(shape, value, mixed)]


def test_a_key_sized_value_under_a_key_word_two_lines_up_is_found():
    value = "0x" + _rand(64, "0123456789abcdef")
    assert _left(f"the private key of the node\nblock hash\n{value} root") == [
        ("hex-context", value, True)
    ]
    assert _left(f"the root of the tree\nblock hash\n{value} root") == []


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD=[redacted assignment]",
        'secret = process.env.DB_URL ?? "postgres://me:[redacted assignment]@db/app";',
        "token [redacted github hmac:0123abcd] end",
        "password: ${DB_PASSWORD}",
        "password=$DB_PASSWORD",
        "password: {{ vault_db }}",
        "password: <your password>",
        'password: ""',
        "password:",
        "password: null",
        'password = os.getenv("DB_PASSWORD")',
        "password: str",
        "| password | [redacted assignment] |",
        "| name | password |\n|---|---|\n",
        "the password is wrong",
        "mysql --password $DB_PASSWORD",
        "max_tokens: 4096",
        "tokens_used=18231",
        "bypass: v2beta3",
        "https://github.com/me/repo@v2",
        "",
    ],
)
def test_a_hidden_value_a_reference_or_no_value_is_no_suspect(text):
    assert _left(text) == []


def test_suspects_are_looked_for_in_the_redacted_text(source):
    _session(
        source / "-home-me-app" / "three.jsonl",
        "What did the notes of the app say again",
        f"They say: the password is {WEAK}\nand DB_PASSWORD={WEAK}",
    )
    report = privacy_check.check(str(source))
    assert report["left"] == {"prose": {"values": 1, "files": 1, "mixed": 1}}


def test_the_search_for_suspects_is_linear():
    import time

    def cost(n):
        texts = ("password: a, " * n, "| password " * n, "password" * n, "a:" * n, "`" * n)
        start = time.process_time()
        for text in texts:
            privacy_check.suspects(text)
        return time.process_time() - start

    cost(500)
    small, large = min(cost(2000) for _ in range(3)), min(cost(16000) for _ in range(3))
    assert large < small * 8 * 3 + 0.05


# ── The samples file ─────────────────────────────────────────────────────


def _samples(source, tmp_path, **kwargs):
    path = tmp_path / "samples.txt"
    report = privacy_check.check(str(source), samples=str(path), **kwargs)
    return report, path


def test_samples_show_each_hidden_value_in_its_line(source, tmp_path):
    report, path = _samples(source, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert f"says DB_PASSWORD=⟦{WEAK}⟧ and the token is [redacted github] for now" in text
    assert "DB_PASSWORD=[redacted assignment] and the token is ⟦<40 random>⟧ for now" in text
    assert "== hidden: assignment (2 values) ==" in text
    assert GITHUB not in text and GITHUB[:12] not in text
    assert WEAK not in json.dumps(report)


def test_samples_show_what_was_left(source, tmp_path):
    _session(
        source / "-home-me-app" / "three.jsonl",
        "What did the notes of the app say again",
        f"They say: the password is {WEAK} and also {_rand(30)} {GITHUB}",
    )
    _, path = _samples(source, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "== left: prose (1 value) ==" in text
    assert f"They say: the password is ⟦{WEAK}⟧ and also" in text
    assert GITHUB[:12] not in text


def test_the_samples_file_is_readable_by_its_owner_only(source, tmp_path):
    _, path = _samples(source, tmp_path)
    if POSIX:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_file_that_is_there_is_never_written_over(source, tmp_path):
    path = tmp_path / "samples.txt"
    path.write_text("mine")
    with pytest.raises(FileExistsError):
        privacy_check.check(str(source), samples=str(path))
    assert path.read_text() == "mine"


def test_samples_never_hold_an_exported_value(source, tmp_path, monkeypatch):
    exported = "plain-words-" + "for-a-secret"
    monkeypatch.setenv("ACME_TOKEN", exported)
    _session(
        source / "-home-me-app" / "three.jsonl",
        "Print the variable of the app for me",
        f"It is {exported} and the password: {WEAK} was next to {exported}",
    )
    _, path = _samples(source, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "== hidden: env" in text and "[redacted env ACME_TOKEN]" in text
    assert exported not in text


def test_samples_are_few_per_kind_and_their_lines_short(tmp_path):
    folder = tmp_path / "projects"
    turns = []
    for i in range(40):
        turns += [
            f"Question number {i} about the app",
            f"{'word ' * 200}API_TOKEN={WEAK}{i:02} end",
        ]
    _session(folder / "one.jsonl", *turns)
    _, path = _samples(folder, tmp_path)
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if "API_TOKEN" in line]
    assert 0 < len(lines) <= privacy_check.SAMPLES_PER_KIND
    assert max(map(len, lines)) <= 260


def test_a_key_over_many_lines_is_one_sample_with_none_of_its_text(tmp_path):
    body = [_rand(64) for _ in range(6)]
    key = "\n".join(["-----BEGIN " + "PRIVATE KEY-----", *body, "-----END " + "PRIVATE KEY-----"])
    folder = tmp_path / "projects"
    _session(folder / "one.jsonl", "Print the key of the node please", f"Here it is:\n{key}\ndone")
    _, path = _samples(folder, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "== hidden: pem (1 value) ==" in text
    assert not any(line[i : i + 12] in text for line in body for i in range(0, 52, 13))


def test_samples_from_more_processes_are_the_same(source, tmp_path):
    _, one = _samples(source, tmp_path)
    text = one.read_text(encoding="utf-8")
    one.unlink()
    _, two = _samples(source, tmp_path, jobs=2)
    assert two.read_text(encoding="utf-8") == text


# ── Known secrets ────────────────────────────────────────────────────────


@pytest.fixture
def dotenv(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# settings\nPORT=3000\nNODE_ENV=production\n"
        f"export DB_PASSWORD='{WEAK}'\nODD_ONE={WEAK}zz9\nUNSEEN_TOKEN={_rand(30)}\nEMPTY=\n"
    )
    return path


def test_known_secrets_are_counted_before_and_after(source, dotenv):
    _session(
        source / "-home-me-app" / "three.jsonl",
        "Which value did we end up with there",
        f"It was {WEAK}zz9 in the end, not something else",
    )
    known = privacy_check.check(str(source), known_secrets=[str(dotenv)])["known"]
    assert known == {
        "values": 3,
        "skipped": 2,
        "not_understood": 0,
        "found": {"values": 2, "times": 3, "files": 3},
        "whole": {"values": 1, "times": 1, "files": 1},
        "half": {"values": 0, "times": 0, "files": 0},
    }


def test_half_of_a_known_secret_left_behind_is_counted(tmp_path, monkeypatch):
    first, last = _rand(12), _rand(12, string.ascii_lowercase)
    (tmp_path / ".env").write_text(f"API_TOKEN={first}{last}\n")
    _session(
        tmp_path / "projects" / "one.jsonl",
        "Print the token of the app for me",
        f"API_TOKEN={first}{last} is the one we use",
    )
    from mempalace import redact

    real = redact._redact_assignments
    monkeypatch.setattr(
        redact,
        "_redact_assignments",
        lambda text, wide=False: real(text.replace(first + last, first + " " + last), wide),
    )
    known = privacy_check.check(str(tmp_path / "projects"), known_secrets=[str(tmp_path / ".env")])[
        "known"
    ]
    assert known["whole"]["times"] == 0
    assert known["half"] == {"values": 1, "times": 1, "files": 1}


def test_without_known_secrets_the_report_says_nothing_of_them(source):
    assert privacy_check.check(str(source))["known"] is None


@pytest.mark.parametrize(
    "name, content",
    [
        (".netrc", "machine example.org\n  login me\n  password {}\n"),
        (".pgpass", "db.example.org:5432:app:me:{}\n"),
        ("credentials", "[default]\naws_access_key_id = short\naws_secret_access_key = {}\n"),
        ("config.yaml", 'db:\n  password: "{}"\n  port: 5432\n'),
        ("auth.json", '{{"tokens": {{"access": "{}"}}, "count": 3}}'),
        ("one-per-line.txt", "{}\n"),
        ("url.env", "DATABASE_URL=postgres://app:{}@db.example.org/app\n"),
    ],
)
def test_known_secrets_are_read_from_the_usual_files(tmp_path, name, content):
    value = _rand(20)
    (tmp_path / name).write_text(content.format(value))
    _session(tmp_path / "projects" / "one.jsonl", "What was it again, tell me", f"It is {value} ok")
    known = privacy_check.check(str(tmp_path / "projects"), known_secrets=[str(tmp_path / name)])[
        "known"
    ]
    assert known["found"]["times"] == 1


def test_a_known_secret_is_found_as_json_writes_it(tmp_path):
    value = 'a"b' + _rand(12) + "\\c"
    (tmp_path / "list.txt").write_text(value + "\n")
    _session(
        tmp_path / "projects" / "one.jsonl",
        "What was it again, tell me",
        "The file holds " + json.dumps({"x": value}),
    )
    known = privacy_check.check(
        str(tmp_path / "projects"), known_secrets=[str(tmp_path / "list.txt")]
    )["known"]
    assert known["found"]["times"] == 1


def test_samples_never_hold_a_known_secret(source, tmp_path, dotenv):
    _, path = _samples(source, tmp_path, known_secrets=[str(dotenv)])
    text = path.read_text(encoding="utf-8")
    assert WEAK not in text
    assert "DB_PASSWORD=⟦<known secret>⟧" in text


def test_a_known_secrets_file_that_cannot_be_read_stops_the_check(source, tmp_path):
    with pytest.raises(OSError):
        privacy_check.check(str(source), known_secrets=[str(tmp_path / "missing")])


@pytest.mark.parametrize(
    "text, shown",
    [
        (_rand(30), "<30 random>"),
        ("src/main/java/PlayerScreen.java", "src/main/java/PlayerScreen.java"),
        ("https://example.org/a/some-long-page-name", "https://example.org/a/some-long-page-name"),
        ("aB3dE6gH9/xY9kLm2Pq/Rt5Uv8Wx1+Zz4==", "<35 random>"),
        ("call 2101234567 now", "call <10 digits> now"),
        (f"key={'x9K' * 8}", "key=<24 random>"),
        ("Tr0ub4dor", "Tr0ub4dor"),
    ],
    ids=["random", "path", "url", "base64", "number", "pair", "short"],
)
def test_a_sample_masks_what_looks_random_and_keeps_names(text, shown):
    from mempalace.privacy_check.samples import mask

    assert mask(text) == shown


def test_a_base64_line_of_a_key_file_is_a_known_secret(tmp_path):
    from mempalace.privacy_check.known import KnownSecrets

    lines = [_rand(43) + "=", _rand(42) + "==", _rand(64)]
    (tmp_path / "keys").write_text("\n".join(lines))
    assert set(KnownSecrets.read([str(tmp_path / "keys")]).values) == set(lines)


@pytest.mark.parametrize(
    "alphabet",
    [ALNUM, string.ascii_lowercase + string.digits, ALNUM + "+/", string.hexdigits.lower()[:16]],
    ids=["base62", "lower", "base64", "hex"],
)
def test_a_random_key_is_almost_never_shown_in_a_sample(alphabet):
    from mempalace.privacy_check.samples import mask

    for length in (14, 20):
        shown = sum("<" not in mask(_rand(length, alphabet)) for _ in range(2000))
        assert shown <= 80 if length == 14 else shown <= 20


def test_a_check_that_fails_leaves_no_samples_file(source, tmp_path, monkeypatch):
    def fail(folder, **kwargs):
        raise PermissionError("no")

    monkeypatch.setattr(privacy_check, "scan_convos", fail)
    with pytest.raises(PermissionError):
        privacy_check.check(str(source), samples=str(tmp_path / "samples.txt"))
    assert not (tmp_path / "samples.txt").exists()


def test_a_placeholder_cut_in_two_is_no_value_of_a_drawer(tmp_path):
    folder = tmp_path / "cut"
    folder.mkdir()
    for pad in range(740, 780):
        turns = [
            ("user", "What was the token of the app"),
            ("assistant", ("word " * 200)[:pad] + f"\nAPP_TOKEN={_rand(24)}\nand that was all"),
        ]
        with open(folder / f"{pad}.jsonl", "w", encoding="utf-8") as fh:
            for role, text in turns:
                line = {"type": role, "message": {"role": role, "content": text}}
                fh.write(json.dumps(line) + "\n")
    report = privacy_check.check(str(folder))
    assert report["files"]["read"] == 40
    assert sum(row["values"] for row in report["hidden"].values()) == 40
    assert report["drawers"]["hidden"] == {}


# ── Limits, and what a sample leaves out ─────────────────────────────────


def test_a_private_tag_left_open_hides_only_its_own_message(tmp_path):
    folder = tmp_path / "projects"
    _session(
        folder / "one.jsonl", "a <private> note of mine", f"The line is DB_PASSWORD={WEAK} now"
    )
    report = privacy_check.check(str(folder))
    assert report["private"] == {"spans": 1, "files": 1}
    assert report["hidden"] == {"assignment": {"values": 1, "files": 1}}


def test_two_values_in_one_file_are_one_file(tmp_path):
    folder = tmp_path / "projects"
    _session(
        folder / "one.jsonl",
        "Which passwords did the app have there",
        f"DB_PASSWORD={WEAK}\nand then\nMAIL_PASSWORD={WEAK}2\nthat was it",
    )
    hidden = privacy_check.check(str(folder))["hidden"]
    assert hidden == {"assignment": {"values": 2, "files": 1}}


def test_a_broken_config_stops_the_check_before_it_reads_anything(source, cfg, monkeypatch):
    def scan(*args, **kwargs):
        raise AssertionError("read before the config was checked")

    monkeypatch.setattr(privacy_check, "scan_convos", scan)
    (cfg / "config.json").write_text('{"secret_patterns": ["("]}')
    with pytest.raises(SecretPatternsUnavailable):
        privacy_check.check(str(source))


def test_a_word_under_an_unknown_name_is_no_suspect():
    assert _left("DBPASS=production") == []


def test_a_value_two_shapes_find_keeps_the_first():
    value = "0x" + _rand(64, "0123456789abcdef")
    assert _left(f"the private key of the node\nprivate_key: {value}") == [("named", value, True)]


def test_samples_hide_an_exported_value_even_with_its_rule_off(source, tmp_path, cfg, monkeypatch):
    exported = "Plain-words-" + "for-a-secret"
    monkeypatch.setenv("ACME_TOKEN", exported)
    (cfg / "config.json").write_text('{"secret_rules_off": ["env", "assignment"]}')
    _session(
        source / "-home-me-app" / "three.jsonl",
        "Print the variable of the app for me",
        f"the password: {exported} was next to it",
    )
    _, path = _samples(source, tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "the password: ⟦[redacted env ACME_TOKEN]⟧ was next" in text
    assert exported not in text


def test_a_sample_of_a_key_says_only_how_long_it_is(tmp_path):
    key = (
        "-----BEGIN "
        + f"PRIVATE KEY-----\n{_rand(64)}\n{_rand(64)}\n-----END "
        + "PRIVATE KEY-----"
    )
    folder = tmp_path / "projects"
    _session(folder / "one.jsonl", "Print the key of the node please", f"Here it is:\n{key}\ndone")
    _, path = _samples(folder, tmp_path)
    assert f"⟦<{len(key)} characters in 4 lines>⟧" in path.read_text(encoding="utf-8")


def test_the_limit_of_samples_holds_in_a_file_and_over_files(tmp_path):
    from mempalace.privacy_check import samples

    lines = [f"MAIL_PASSWORD={WEAK}{i:02}" for i in range(40)]
    before, after = "\n".join(lines), "\n".join(["MAIL_PASSWORD=[redacted assignment]"] * 40)
    section = samples.collect(before, after, [], [], str)["hidden: assignment"]
    assert section.count == 40 and len(section.lines) == privacy_check.SAMPLES_PER_KIND

    folder = tmp_path / "projects"
    for name in ("one", "two"):
        turns = []
        for i in range(10):
            turns += [f"Question number {i} about the app", f"MAIL_PASSWORD={WEAK} in {name}"]
        _session(folder / f"{name}.jsonl", *turns)
    _, path = _samples(folder, tmp_path)
    shown = [x for x in path.read_text(encoding="utf-8").splitlines() if "MAIL_PASSWORD" in x]
    assert len(shown) == privacy_check.SAMPLES_PER_KIND
    assert {x.split()[-1] for x in shown} == {"one", "two"}


def test_a_plain_value_is_not_looked_for_even_under_a_secrets_name(tmp_path):
    from mempalace.privacy_check.known import KnownSecrets

    path = tmp_path / ".env"
    path.write_text(
        "DB_PASSWORD=production\nAPI_TOKEN=/run/secrets/api_token\nAPP_SECRET=12345678.90\n"
        f"MAIL_PASSWORD={WEAK}\n"
    )
    assert KnownSecrets.read([str(path)]) == ((WEAK,), 3, 0)


PHRASE = "plum k4Tz kettle"
MARKERS = "-----BEGIN {0}-----\nabcdEFGH1234\n-----END {0}-----\n".format(
    "OPENSSH PRIVATE" + " KEY"
)


@pytest.mark.parametrize(
    "text, values, skipped, not_understood",
    (
        (f"{PHRASE}\n", {PHRASE}, 0, 0),
        (f"  {PHRASE}  \n# mine\n\nfig\tKq82mZ\n{WEAK}\n", {PHRASE, "fig\tKq82mZ", WEAK}, 0, 0),
        ("correct horse battery staple\n", {"correct horse battery staple"}, 0, 0),
        ("a b\n", set(), 1, 0),
        (f"DB_PASSWORD={WEAK}\n{PHRASE}\nplum tree\n", {WEAK}, 0, 2),
        (f"db.example.org:5432:app:me:{WEAK}\n{PHRASE}\n", {WEAK}, 0, 1),
        (f"machine a.org login me password {WEAK}\n{PHRASE}\n", {WEAK}, 0, 1),
        (f"machine a.org\n  login me\n  account x\n  password {WEAK}\n", {WEAK}, 0, 0),
        (f"default login me password {WEAK}\nmacdef init\n", {WEAK}, 0, 0),
        (MARKERS, {"abcdEFGH1234"}, 0, 0),
        (f"DB_PASSWORD={WEAK}\n{MARKERS}", {WEAK, "abcdEFGH1234"}, 0, 0),
        (f"db:\n  password: {WEAK}\n  - read only\n", {WEAK}, 0, 1),
        (f"Kq82mZtR9xLw4Tz=\n{PHRASE}\n", {"Kq82mZtR9xLw4Tz=", PHRASE}, 0, 0),
        (f"API_KEY=\nApiToken1=\napikeyprod1=\nDB_PASSWORD={WEAK}\n", {WEAK}, 0, 0),
        (f"apiPassword=\n{PHRASE}\n", set(), 0, 1),
        (f"login with k4Tz plum\n{PHRASE}\n", {"login with k4Tz plum", PHRASE}, 0, 0),
        ("", set(), 0, 0),
    ),
)
def test_a_line_with_blanks_is_a_value_or_is_counted(
    tmp_path, text, values, skipped, not_understood
):
    """In a list of values a line is one; beside names it can be anything, so the report says so."""
    from mempalace.privacy_check.known import KnownSecrets

    path = tmp_path / "secrets"
    path.write_text(text)
    known = KnownSecrets.read([str(path)])
    assert (set(known.values), *known[1:]) == (values, skipped, not_understood)


def test_the_lines_of_two_files_are_counted_together(tmp_path):
    from mempalace.privacy_check.known import KnownSecrets

    for name in "ab":
        (tmp_path / name).write_text(f"DB_PASSWORD={WEAK}{name}\n{PHRASE}\n")
    assert KnownSecrets.read([str(tmp_path / "a"), str(tmp_path / "b")]).not_understood == 2


def test_the_report_says_how_many_lines_were_not_understood(source, tmp_path):
    from mempalace.privacy_check.report import render

    path = tmp_path / ".env"
    path.write_text(f"DB_PASSWORD={WEAK}\n{PHRASE}\n")
    report = privacy_check.check(str(source), known_secrets=[str(path)])
    text = render(report, str(source))
    assert "1 line not understood" in text and "NAME=value" in text and PHRASE not in text
    path.write_text(f"DB_PASSWORD={WEAK}\n")
    report = privacy_check.check(str(source), known_secrets=[str(path)])
    assert "not understood" not in render(report, str(source))


# ── The ids of Claude Code ───────────────────────────────────────────────

B58 = "".join(c for c in ALNUM if c not in "0OIl")


def _id(prefix: str, size: int = 22) -> str:
    return f"{prefix}_01{_rand(size - 3, B58)}aA1"


def _claude_session(path, version, message_id, request_id, tool_id):
    records = [
        {"type": "user", "version": version, "message": {"role": "user", "content": "List it"}},
        {
            "type": "assistant",
            "version": version,
            "requestId": request_id,
            "message": {
                "id": message_id,
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Running it now for you."},
                    {"type": "tool_use", "id": tool_id, "name": "Bash", "input": {"id": "x"}},
                ],
            },
        },
        {
            "type": "user",
            "version": version,
            "message": {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": tool_id, "content": "done"}],
            },
        },
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records) + "no json\n[1]\n")


def test_ids_in_the_known_form_are_counted(tmp_path):
    folder = tmp_path / "projects"
    _claude_session(folder / "a.jsonl", "2.1.0", _id("msg"), _id("req"), _id("toolu"))
    ids = privacy_check.check(str(folder))["claude_ids"]
    assert ids == {"known": 3, "other": []}


def test_a_new_form_is_named_with_the_version_that_first_wrote_it(tmp_path):
    folder = tmp_path / "projects"
    new = [f"toolu_02{_rand(27)}" for _ in range(2)]
    _claude_session(folder / "a.jsonl", "2.10.0", _id("msg"), _id("req"), new[0])
    _claude_session(folder / "b.jsonl", "2.9.4", _id("msg"), _id("req"), new[1])
    report = privacy_check.check(str(folder))
    assert report["claude_ids"] == {
        "known": 4,
        "other": [{"form": "toolu_, 35 characters", "ids": 2, "since": "2.9.4"}],
    }
    text = render(report, "x")
    assert "2 ids: toolu_, 35 characters, since Claude Code 2.9.4" in text
    assert not any(value[8:] in text + json.dumps(report) for value in new)


def test_an_id_no_shape_takes_is_no_new_form(tmp_path):
    folder = tmp_path / "projects"
    uuid = "2ca17ab7-9efe-4c37-bc71-2a23568bc11c"
    _claude_session(folder / "a.jsonl", "2.1.0", uuid, "17", _id("toolu"))
    assert privacy_check.check(str(folder))["claude_ids"] == {"known": 1, "other": []}


def test_a_text_that_looks_like_an_id_is_not_one_of_the_formats(source):
    _session(
        source / "ids.jsonl",
        f"The log holds toolu_02{_rand(27)} and nothing else",
        "I see it there, thank you very much",
    )
    ids = privacy_check.check(str(source))["claude_ids"]
    assert ids == {"known": 0, "other": []}
    assert "Claude ids" not in render(privacy_check.check(str(source)), "x")


# ── Runs left because nothing beside them says secret ────────────────────


def test_a_bare_random_run_is_counted_as_left_and_masked_in_the_samples(tmp_path):
    folder = tmp_path / "projects"
    bare, named = _rand(32), _rand(32)
    _session(
        folder / "one.jsonl",
        "Which build is on the staging server today?",
        f"The build is {bare} there.\nThe passcode is {named} there.\nIn parseHttp2RequestHeaders.",
    )
    out = tmp_path / "samples.txt"
    report = privacy_check.check(str(folder), samples=str(out))
    assert report["left"]["random-run"] == {"values": 1, "files": 1, "mixed": 1}
    assert report["hidden"] == {"token": {"values": 1, "files": 1}}
    text = out.read_text(encoding="utf-8")
    assert "== left: random-run (1 value) ==" in text
    assert "⟦<32 random>⟧" in text
    assert bare not in text and named not in text
