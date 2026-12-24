"""A trial run of the detector: it counts what each rule replaces and leaves nothing on disk.

Every value here is random or built in pieces at run time.
"""

from __future__ import annotations

import random
import re
import string

import pytest

from mempalace import redact, redact_gates

_rng = random.Random(1223)
ALNUM = string.ascii_letters + string.digits
KEY_FILE = "redaction.key"


def _rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


GITHUB = "gh" + "p_" + _rand(36)
WEAK = "hunter" + "2pass"


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS", raising=False)
    return folder


def test_a_trial_makes_no_key_file(cfg):
    with redact.trial():
        out = redact.redact(f"token {GITHUB} end")
    assert re.fullmatch(r"token \[redacted github hmac:[0-9a-f]{8}\] end", out)
    assert list(cfg.iterdir()) == []


def test_a_trial_in_a_config_folder_that_is_not_there_does_not_make_it(tmp_path, monkeypatch):
    missing = tmp_path / "missing"
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(missing))
    with redact.trial():
        redact.redact(f"token {GITHUB} end")
    assert not missing.exists()


def test_after_a_trial_the_machine_key_is_made_and_used_again(cfg):
    with redact.trial():
        during = redact.redact(GITHUB)
    after = redact.redact(GITHUB)
    assert (cfg / KEY_FILE).is_file()
    assert during != after


def test_a_trial_does_not_hash_with_the_key_that_is_there():
    stored = redact.redact(GITHUB)
    with redact.trial():
        assert redact.redact(GITHUB) != stored


def test_a_damaged_key_stops_a_trial_as_it_stops_a_write(cfg):
    (cfg / KEY_FILE).write_text("not a key")
    with redact.trial(), pytest.raises(redact.RedactionKeyUnusable):
        redact.redact("anything")


@pytest.mark.usefixtures("all_shapes")
@pytest.mark.parametrize(
    "text, rule",
    [
        (f"token {GITHUB} end", "github"),
        (f"DB_PASSWORD={WEAK}", "assignment"),
        (f"Authorization: Bearer {_rand(30)}", "http"),
        (f"machine example.org login me password {WEAK}", "netrc"),
        (f"db.example.org:5432:app:me:{WEAK}", "pgpass"),
        ("G-" + "482913 is your Google verification code", "code"),
        (f"value {_rand(40)} end", "token"),
        ("PRIVATE_KEY 0x" + _rand(64, "0123456789abcdef"), "ethkey"),
    ],
    ids=["github", "assignment", "http", "netrc", "pgpass", "code", "token", "ethkey"],
)
def test_a_trial_counts_by_the_name_secret_rules_off_takes(text, rule):
    with redact.trial() as hidden:
        out = redact.redact(text)
    assert out != text
    assert dict(hidden) == {rule: 1}
    assert rule in redact.rule_names()


def test_a_trial_counts_a_configured_pattern_as_custom(cfg):
    (cfg / "config.json").write_text('{"secret_patterns": ["ACME-[0-9]{4}"]}')
    with redact.trial() as hidden:
        redact.redact("badge ACME-1234 and ACME-9876")
    assert dict(hidden) == {"custom": 2}


def test_a_trial_counts_an_exported_value(monkeypatch):
    monkeypatch.setenv("ACME_TOKEN", WEAK + "xyz")
    with redact.trial() as hidden:
        redact.redact(f"it printed {WEAK}xyz twice: {WEAK}xyz")
    assert dict(hidden) == {"env": 2}


def test_a_trial_does_not_count_a_placeholder_that_was_already_there():
    with redact.trial():
        done = redact.redact(f"token {GITHUB} DB_PASSWORD={WEAK}")
    with redact.trial() as hidden:
        assert redact.redact(done) == done
    assert not hidden


def test_a_name_judged_inside_an_env_placeholder_is_counted_once():
    with redact.trial() as hidden:
        redact.redact(f"[redacted env {GITHUB}]")
    assert dict(hidden) == {"github": 1}


def test_a_trial_adds_up_over_texts_and_ends_with_its_block():
    with redact.trial() as hidden:
        redact.redact(f"DB_PASSWORD={WEAK}")
        redact.redact(f"API_TOKEN={WEAK}")
    redact.redact(f"DB_PASSWORD={WEAK}")
    assert dict(hidden) == {"assignment": 2}


def test_the_text_comes_out_of_a_trial_as_it_does_of_a_write():
    text = f"DB_PASSWORD={WEAK}\nAuthorization: Bearer {_rand(30)}\nand {GITHUB}\n"
    with redact.trial():
        tried = redact.redact(text)
    hashes = re.compile(r"hmac:[0-9a-f]{8}")
    assert hashes.sub("hmac:", tried) == hashes.sub("hmac:", redact.redact(text))


def test_the_gates_run_in_a_trial_even_when_redaction_is_off(cfg):
    (cfg / "config.json").write_text('{"redact_secrets": false}')
    with redact.trial() as hidden:
        assert WEAK not in redact_gates.redact_text(f"DB_PASSWORD={WEAK}")
        assert redact_gates.off_notice()
    assert dict(hidden) == {"assignment": 1}
    assert WEAK in redact_gates.redact_text(f"DB_PASSWORD={WEAK}")
