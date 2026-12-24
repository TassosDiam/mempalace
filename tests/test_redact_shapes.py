"""Which runs the prefix-free shapes take: one a secret's word stands beside, not a bare one.

A shape cannot tell a key from a name in code, a digest or an id, and on real transcripts nearly
all it took was no secret. So by default a run goes only when its line says it may be one, and it
does not read as a name or a path. ``"secret_shapes": "all"`` takes every run, as before. Every
value here is random and made at run time.
"""

from __future__ import annotations

import json
import random
import string

import pytest

from mempalace import redact_gates
from mempalace.redact import (
    SecretPatternsUnavailable,
    redact,
    redact_metadatas,
    trial,
    unhinted_runs,
)

_rng = random.Random(24122026)
ALNUM = string.ascii_letters + string.digits
B58 = "".join(c for c in ALNUM if c not in "0OIl")
HEX = "0123456789abcdef"


def _rand(n: int, alphabet: str = ALNUM) -> str:
    while True:
        value = "".join(_rng.choice(alphabet) for _ in range(n))
        kinds = (str.isupper, str.islower, str.isdigit)
        if alphabet == HEX or all(any(kind(c) for c in value) for kind in kinds):
            return value


TOKEN = _rand(32)
HEXED = _rand(64, HEX)
ENCODED = _rand(20) + "/" + _rand(12) + "+" + _rand(9) + "="
QUOTED = _rand(17)
RUNS = {"token": TOKEN, "hex": HEXED, "encoded": ENCODED}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))

    def write(settings: dict) -> None:
        (folder / "config.json").write_text(json.dumps(settings))

    return write


def _hidden(text: str, value: str) -> bool:
    out = redact(text)
    assert redact(out) == out, "a second pass changed the text"
    return value not in out


# ── A bare run stays ─────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", sorted(RUNS))
@pytest.mark.parametrize(
    "line",
    ["{}", "built {} in 3 s", "saw `{}` there", "https://cdn.example/a/{}/main.js", "  - {}"],
)
def test_a_run_with_no_secret_word_on_its_line_stays(kind, line):
    text = line.format(RUNS[kind])
    assert redact(text) == text


def test_a_quoted_run_with_no_secret_word_stays():
    assert redact(f'chunk "{QUOTED}" loaded') == f'chunk "{QUOTED}" loaded'
    assert _hidden(f'the passcode was "{QUOTED}" then', QUOTED)


# ── A run beside a secret's word goes ────────────────────────────────────


@pytest.mark.parametrize("kind", sorted(RUNS))
@pytest.mark.parametrize(
    "line",
    [
        "the API key {} looks live",
        "here is my token {}",
        "use tokens {} from now on",
        "log in with password {}",
        "| Secret | {} |",
        "accessToken was {}",
        "my_service_token -> {}",
        "apiKey -> {}",
        "GITLAB_TOKEN env is {}",
        "bearer {}",
        "the cookie is {}",
        "dbpassword is {}",
        "Ο κωδικός μου είναι {}",
        "το κλειδί: {}",
        "https://api.example/v1/keys/{}",
        "DBPASS={}",
        "{} is the new password",
    ],
)
def test_a_run_beside_a_secrets_word_goes(kind, line):
    assert _hidden(line.format(RUNS[kind]), RUNS[kind])


def test_a_run_that_holds_a_secrets_word_itself_goes():
    assert _hidden(f"saw myapp_token_{TOKEN} there", TOKEN)
    assert not _hidden(f"saw myapp_build_{TOKEN} there", TOKEN)


@pytest.mark.parametrize("kind", sorted(RUNS))
@pytest.mark.parametrize(
    "line",
    [
        "the tokenizer gave {}",
        "the monkey saw {}",
        "a keyboard {}",
        "MONKEY {}",
        "the author of {}",
        "a secretary wrote {}",
        "bypass {}",
        "compass: {}",
        "{} on the login page",
        "κώδικας {}",
    ],
)
def test_a_word_that_only_holds_a_secrets_word_does_not_count(kind, line):
    text = line.format(RUNS[kind])
    assert redact(text) == text


def test_only_the_line_of_the_run_counts():
    text = f"the token expired\nbuild {TOKEN} done\nthe password works"
    assert redact(text) == text


def test_a_word_far_away_on_a_long_line_does_not_count():
    text = "the token expired. " + "word " * 200 + TOKEN + " word" * 200 + " password"
    assert redact(text) == text


def test_long_values_between_the_word_and_the_run_do_not_count_as_distance():
    many = [_rand(40) for _ in range(12)]
    out = redact("tokens: " + ", ".join(many))
    assert not any(value in out for value in many)


@pytest.mark.parametrize("gap", ["\n", "\n\n", "\n```\n", "\n  "])
def test_a_run_alone_under_a_line_that_announces_it_goes(gap):
    assert _hidden(f"Here is the API key for staging:{gap}{TOKEN}\n", TOKEN)
    text = f"Here is the build of today:{gap}{TOKEN}\n"
    assert redact(text) == text


@pytest.mark.parametrize("kind", sorted(RUNS))
def test_a_label_counts_only_with_a_colon_and_for_a_run_that_opens_its_line(kind):
    value = RUNS[kind]
    assert not _hidden(f"The key is in the vault.\n{value}", value)
    assert not _hidden(f"Here is the API key:\nI saw {value} there", value)


@pytest.mark.parametrize("kind", ["token", "encoded"])
def test_the_user_of_a_url_goes(kind):
    value = RUNS[kind]
    assert _hidden(f"clone https://{value}@git.example/a.git", value)
    assert not _hidden(f"clone https://git.example/{value}/a.git", value)


def test_the_signature_of_a_signed_url_goes():
    assert _hidden(f"https://files.example/a?sv=1&sig={ENCODED}", ENCODED)
    assert not _hidden(f"https://files.example/a?sv=1&big={ENCODED}", ENCODED)


def test_a_bypass_is_no_password():
    assert _hidden(f"DBPASS={TOKEN}", TOKEN)
    assert not _hidden(f"bypass={TOKEN}", TOKEN)
    assert not _hidden(f"BYPASS={TOKEN}", TOKEN)


def test_a_placeholder_is_no_secrets_word():
    text = f"saw [redacted token hmac:0a1b2c3d] and {TOKEN} there"
    assert redact(text) == text
    text = f"saw [redacted env MY_TOKEN] and {TOKEN} there"
    assert redact(text) == text


# ── Names, paths and ids stay, whatever the line says ────────────────────


@pytest.mark.parametrize(
    "name",
    [
        "parseHttp2RequestHeaders",
        "test_Sha256_digest_of_the_file",
        "MyServiceTokenProviderV2",
        "getOauth2ClientFromConfig",
        "src/Components/Login/OAuth2Screen/IndexPage",
    ],
)
def test_a_name_or_a_path_beside_a_secrets_word_stays(name):
    text = f"the token comes from {name} here"
    assert redact(text) == text


def test_a_random_tail_after_words_is_no_name():
    for head in ("acme_live_secret_", "my-app-prod-"):
        values = [head + _rand(24) for _ in range(500)]
        kept = sum(value in redact(f"the key {value} works") for value in values)
        assert kept <= 10, (head, kept)  # measured 0.8%; `"secret_shapes": "all"` misses 0.3%


@pytest.mark.parametrize(
    "value",
    [
        "application-production-environment-settings-x7Kq9mZ2Lp4R",  # a random part
        "Bad9Cat7Dog8Fox2Hen4",  # short words with a digit after each
        "kX7-qZ9-house-wR3-table-pL8-mN4",  # half of it in words, no long part
    ],
)
def test_a_value_only_partly_in_words_is_no_name(value):
    assert _hidden(f"the key {value} works", value)


def test_few_random_keys_read_as_names():
    for size, most in ((20, 12), (32, 4), (43, 2)):
        kept = sum(
            value in redact(f"key {value} end") for value in (_rand(size) for _ in range(2000))
        )
        assert kept <= most, (size, kept)


CLAUDE_IDS = [f"{p}_01{_rand(22, B58)}" for p in ("toolu", "srvtoolu", "msg", "req")]


@pytest.mark.parametrize("value", CLAUDE_IDS)
@pytest.mark.parametrize("shapes", ["hinted", "all"])
@pytest.mark.parametrize(
    "line",
    [
        "the token call {} failed",
        '{{"key": 1, "id2": "{}"}}',
        "/tmp/session/tool-results/{}.txt",
        "key?x={}",
    ],
)
def test_an_id_of_the_claude_api_stays(cfg, value, shapes, line):
    cfg({"secret_shapes": shapes})
    text = line.format(value)
    assert redact(text) == text


@pytest.mark.parametrize("value", CLAUDE_IDS)
def test_such_an_id_stays_with_a_value_glued_to_it(value):
    text = f"the key {value}=abc"
    assert redact(text) == text


@pytest.mark.parametrize("shapes", ["hinted", "all"])
def test_what_only_comes_close_to_such_an_id_goes(cfg, shapes):
    cfg({"secret_shapes": shapes})
    for value in (
        f"session_01{_rand(22, B58)}",
        f"toolu_01{_rand(23, B58)}",
        f"req_01{_rand(21, B58)}",
        f"msg_01{_rand(21, B58)}0",
        f"toolu_02{_rand(22, B58)}",
        f"x{CLAUDE_IDS[0]}",
    ):
        assert _hidden(f"key {value} end", value), value


# ── The other rules do not change ────────────────────────────────────────


@pytest.mark.parametrize(
    "beside",
    [
        "x7Kq9mZ2-Tx-Lp4RbW8sYd3F",  # a random run that stays, with a hash word in it
        "x7Kq9mZ2+Lp4RbW8s/Tx/Yd3FgH6jQvN2=",
        "toolu_017Kq9TxRbW8sYd3mZ2HkLp4",  # an id of the Claude API
    ],
)
def test_a_hash_word_in_a_random_run_does_not_keep_a_private_key(beside):
    key = "0x" + _rand(64, HEX)
    for line in (f"{beside} {key}", f"{key} {beside}", f'{{"a": "{beside}", "b": "{key}"}}'):
        out = redact(line)
        assert key not in out and beside in out, line
    assert key not in redact(f"{beside.rstrip('=')}Tx={key}")
    assert key in redact(f"tx {key}")  # the word itself still keeps a hash


def test_a_long_name_that_says_hash_keeps_one():
    digest = "0x" + _rand(64, HEX)
    text = f"votingRound2MerkleRootHash={digest}"
    assert redact(text) == text


def test_a_value_written_as_an_env_name_goes_with_no_word_beside_it():
    assert _hidden(f"[redacted env X{TOKEN}]", TOKEN)
    assert redact("[redacted env MY_BUILD_NUMBER]") == "[redacted env MY_BUILD_NUMBER]"


def test_a_named_or_a_vendor_value_goes_as_before():
    github = "gh" + "p_" + _rand(36)
    for text, value in (
        (f"DB_PASSWORD={TOKEN}", TOKEN),
        (f"build {github} done", github),
        (f"Authorization: Bearer {TOKEN}", TOKEN),
    ):
        assert _hidden(text, value)


def test_a_bare_run_under_a_key_that_names_a_secret_goes_in_a_dictionary():
    out = redact_gates.redact_value({"password": TOKEN, "note": TOKEN})
    assert out == {"password": "[redacted assignment]", "note": TOKEN}


def test_metadata_follows_the_same_rule():
    meta = {"aaak_source": f"the key {TOKEN}", "topic": f"build {TOKEN}"}
    out = redact_metadatas(meta)
    assert TOKEN not in out["aaak_source"]
    assert out["topic"] == meta["topic"]


# ── The setting ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", sorted(RUNS))
def test_all_takes_every_run(cfg, kind):
    cfg({"secret_shapes": "all"})
    assert _hidden(f"built {RUNS[kind]} in 3 s", RUNS[kind])
    assert _hidden("the token comes from parseHttp2RequestHeaders", "parseHttp2RequestHeaders")


def test_a_rule_that_is_off_stays_off(cfg):
    cfg({"secret_rules_off": ["token"]})
    text = f"the passcode {TOKEN} works"
    assert redact(text) == text
    assert _hidden(f"the passcode {HEXED} works", HEXED)


@pytest.mark.parametrize("value", ["none", "ALL", "", True, 1, ["all"], None])
def test_a_setting_it_does_not_know_fails_closed(cfg, value):
    cfg({"secret_shapes": value})
    if value is None:  # null is the default, as for every other setting
        assert redact(f"built {TOKEN} now") == f"built {TOKEN} now"
        return
    with pytest.raises(SecretPatternsUnavailable, match="secret_shapes"):
        redact("anything")


# ── What it left, for the report ─────────────────────────────────────────


def test_the_runs_it_left_can_be_listed():
    text = (
        f"build {TOKEN} done\nthe key {_rand(32)} works\nid {CLAUDE_IDS[0]}\n"
        f"in parseHttp2RequestHeaders\nsum {HEXED}\nblob {ENCODED}\n"
    )
    with trial():
        clean = redact(text)
        found = [clean[a:b] for a, b in unhinted_runs(clean)]
    assert found == [TOKEN, HEXED, ENCODED]


def test_with_all_no_run_is_left_for_want_of_a_word(cfg):
    cfg({"secret_shapes": "all"})
    assert unhinted_runs(f"saw {TOKEN} there") == []


def test_listing_changes_nothing_and_counts_nothing(cfg):
    with trial() as hidden:
        assert unhinted_runs(f"build {TOKEN} done") == [(6, 6 + len(TOKEN))]
        assert not hidden
    cfg({"secret_shapes": "all"})
    assert unhinted_runs(redact(f"build {TOKEN} done")) == []


# ── Time ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "make",
    [
        lambda n: (TOKEN + " ") * n,
        lambda n: "token " + (TOKEN + " ") * n,
        lambda n: "x" * n * 20 + " " + (TOKEN + " ") * n,
        lambda n: (TOKEN + " key ") * n,
        lambda n: ("key " + TOKEN + "\n") * n,
        lambda n: ("key:\n" + TOKEN + "\n") * n,
        lambda n: "\n" * n * 20 + (TOKEN + "\n") * n,
        lambda n: ("ab/" * 40 + TOKEN + " ") * (n // 4),
    ],
    ids=["bare", "hinted", "long-start", "words", "lines", "announced", "blank-lines", "paths"],
)
def test_the_words_around_many_runs_are_read_in_linear_time(make):
    from tests.test_redact import _assert_scales_linearly

    _assert_scales_linearly(make, redact, n=400)
