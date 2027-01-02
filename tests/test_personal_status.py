"""The switch of the personal list, what a palace remembers of it, and the line of
``mempalace status``."""

from __future__ import annotations

import argparse
import json
import os
from unittest.mock import patch

import pytest

from mempalace import redact_gates
from mempalace.personal import entries, palace_record, status

LIST = {"PERSON_1": ("Kostas Vren", "Kostas"), "HOST_1": ("harbour-box",), "PERSON_2": ()}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("MEMPALACE_REDACT_PERSONAL", "MEMPALACE_REDACT_OUTPUT"):
        monkeypatch.delenv(name, raising=False)
    return folder


@pytest.fixture
def palace(tmp_path):
    folder = tmp_path / "palace"
    folder.mkdir()
    return str(folder)


# ── The switch ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "config, variable, on",
    [
        (None, None, True),
        ("{}", None, True),
        ("{", None, True),  # nobody can read what was asked for
        ('{"redact_personal": null}', None, True),
        ('{"redact_personal": false}', None, False),
        ('{"redact_personal": true}', None, True),
        ('{"redact_personal": "no"}', None, True),
        ('{"redact_personal": 0}', None, True),
        ("{}", "1", True),
        ("{}", "flase", True),
        ("{}", "", True),
        ("{}", "0", False),
        ('{"redact_personal": false}', "1", True),
        ('{"redact_personal": true}', "0", False),
        ('{"redact_personal": true, "redact_output": false}', None, False),
        ('{"redact_output": false}', "1", False),
    ],
)
def test_names_are_hidden_unless_that_is_turned_off(cfg, monkeypatch, config, variable, on):
    if config is not None:
        (cfg / "config.json").write_text(config)
    if variable is not None:
        monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", variable)
    assert redact_gates.personal_enabled() is on


def test_with_the_output_filter_off_names_are_shown_too(monkeypatch):
    assert redact_gates.personal_enabled()
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert not redact_gates.personal_enabled()


def test_a_value_that_is_no_switch_is_told_as_it_counts(cfg, caplog):
    (cfg / "config.json").write_text('{"redact_personal": "no"}')
    redact_gates.personal_enabled()
    (told,) = [r.getMessage() for r in caplog.records if "redact_personal" in r.getMessage()]
    assert "stays on" in told


# ── What a palace remembers ──────────────────────────────────────────────


def test_a_palace_remembers_how_many_entries_and_nothing_else(palace):
    assert palace_record.entries_seen(palace) == 0
    palace_record.remember(palace, LIST)
    assert palace_record.entries_seen(palace) == 3
    kept = [os.path.join(d, f) for d, _, files in os.walk(palace) for f in files]
    assert len(kept) == 1
    assert json.loads(open(kept[0], encoding="utf-8").read()) == {"entries": 3}


def test_it_remembers_the_longest_list(palace):
    palace_record.remember(palace, LIST)
    palace_record.remember(palace, {"PERSON_1": ("Kostas Vren",)})
    palace_record.remember(palace, {})
    assert palace_record.entries_seen(palace) == 3


def test_an_empty_list_leaves_no_trace(palace):
    palace_record.remember(palace, {})
    assert os.listdir(palace) == []


def test_no_palace_is_made_for_it(tmp_path):
    palace_record.remember(str(tmp_path / "none"), LIST)
    assert not (tmp_path / "none").exists()


@pytest.mark.parametrize(
    "content", ["", "{", "[]", "{}", '{"entries": "3"}', '{"entries": -2}', '{"entries": true}']
)
def test_a_damaged_record_still_says_that_there_was_a_list(palace, content):
    palace_record.remember(palace, LIST)
    path = palace_record.path(palace)
    path.write_text(content, encoding="utf-8")
    assert palace_record.entries_seen(palace) == 1
    palace_record.remember(palace, LIST)
    assert palace_record.entries_seen(palace) == 3


def test_a_rebuilt_palace_remembers_too(palace, tmp_path):
    from mempalace.repair import _preserve_journal_and_state_dir

    palace_record.remember(palace, LIST)
    _preserve_journal_and_state_dir(palace, str(tmp_path / "rebuilt"))
    assert palace_record.entries_seen(str(tmp_path / "rebuilt")) == 3


# ── mempalace status ─────────────────────────────────────────────────────


def _status(palace, capsys):
    from mempalace.cli import cmd_status

    with patch("mempalace.miner.status"):
        cmd_status(argparse.Namespace(palace=palace))
    return capsys.readouterr().out


def test_the_status_says_how_many_entries_there_are(palace, capsys, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    entries.save(LIST)
    said = _status(palace, capsys)
    assert "  Personal list: 2 entries in ~" in said  # the third one left
    assert "redact_personal is on" in said
    assert "Kostas" not in said and "harbour" not in said


@pytest.mark.parametrize("on", [False, True])
def test_the_status_says_what_the_switch_does(palace, monkeypatch, on):
    entries.save(LIST)
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1" if on else "0")
    said = status.line(palace).partition("; ")[2]
    # Nothing of what an agent writes: that is stored, with the names put back.
    shown = {
        True: "redact_personal is on: agents see stand-ins in place of the names",
        False: "redact_personal is off: agents see the names",
    }
    assert said == shown[on]


@pytest.mark.parametrize("on", [False, True])
def test_the_status_says_what_a_list_that_is_gone_stops(palace, monkeypatch, on):
    palace_record.remember(palace, LIST)
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1" if on else "0")
    assert ("Until then no stored text is shown" in status.note(palace)) is on


def test_the_status_of_an_installation_without_a_list(palace, capsys):
    assert "  Personal list: none. `mempalace personal init` starts one" in _status(palace, capsys)


def test_the_status_says_that_the_list_of_this_palace_is_gone(palace, capsys, cfg):
    palace_record.remember(palace, LIST)
    said = _status(palace, capsys)
    assert (
        "Note: This palace was used with a personal list of 3 entries, and there is none at" in said
    )
    assert "personal.json" in said and "MEMPALACE_CONFIG_DIR" in said
    # A new list would give the stand-ins of the old one to others.
    assert "personal init" not in said


def test_a_list_that_was_started_anew_on_purpose_has_a_way_out(palace):
    palace_record.remember(palace, LIST)
    said = status.note(palace)
    assert "delete .mempalace/personal_list.json in the folder of the palace" in said
    assert str(palace) not in said  # nothing could hide a name in it
    palace_record.path(palace).unlink()
    assert status.note(palace) is None


def test_the_status_says_that_the_list_lost_some(palace, capsys):
    palace_record.remember(palace, LIST)
    entries.save({"PERSON_1": ("Kostas Vren",)})
    said = _status(palace, capsys)
    assert "Personal list: 1 entry in" in said
    assert (
        "Note: This palace was used with a personal list of 3 entries, and this one has 1" in said
    )


def test_an_entry_that_was_removed_is_not_missed(palace, capsys):
    palace_record.remember(palace, LIST)
    entries.save({**LIST, "HOST_1": ()})
    said = _status(palace, capsys)
    assert "Personal list: 1 entry in" in said and "was used with" not in said


def test_the_status_says_what_is_wrong_with_the_list(palace, capsys, cfg, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    (cfg / "personal.json").write_text('{"PERSON_1": ["Kostas Vren",]}')
    said = _status(palace, capsys)
    assert "Note: The personal list ~" in said and "is not JSON (line 1)" in said
    assert "Kostas" not in said and str(tmp_path) not in said


WORDED = "afm, amka, idcard, passport, plate, birth, place"


def test_the_status_says_what_is_hidden_without_a_list(palace, capsys, cfg):
    said = _status(palace, capsys)
    assert (
        f"  Hidden by their form, in no list: email, ip, mac, phone, iban, card, {WORDED}\n" in said
    )
    (cfg / "config.json").write_text('{"personal_rules_off": ["mac", "ip"]}')
    said = _status(palace, capsys)
    assert f"card, {WORDED}; personal_rules_off turns off ip, mac\n" in said
    (cfg / "config.json").write_text('{"personal_countries": []}')
    assert "email, ip, mac, phone, iban, card, birth, place\n" in _status(palace, capsys)


def test_the_status_says_nothing_of_it_with_the_switch_off(monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert status.rules_line() is None


def test_the_status_says_what_is_wrong_with_the_setting(palace, capsys, cfg):
    (cfg / "config.json").write_text('{"personal_rules_off": ["adress"]}')
    said = _status(palace, capsys)
    assert "Note: Personal_rules_off" not in said
    assert "Note: personal_rules_off in config.json is not a list with names of afm, " in said
    (cfg / "config.json").write_text('{"personal_countries": ["Greece"]}')
    assert "Note: personal_countries in config.json is not a list" in _status(palace, capsys)
    assert "Until then no stored text is shown" in said
    assert "adress" not in said and "Hidden by their form" not in said


# ── What is stored ───────────────────────────────────────────────────────


@pytest.mark.parametrize("on", ["0", "1"])
def test_what_is_stored_keeps_the_names(monkeypatch, on):
    entries.save(LIST)
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", on)
    text = "Kostas Vren keeps the keys of harbour-box"
    assert redact_gates.redact_text(text) is text
    assert redact_gates.redact_value({"wing": "kostas", "body": text})["body"] == text


def test_the_scan_knows_the_list_as_a_file_of_its_own(cfg, tmp_path):
    from mempalace.privacy_check import stores

    assert "personal.json" in stores._HOME_DESIGN
