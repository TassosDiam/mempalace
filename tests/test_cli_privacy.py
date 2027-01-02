"""``mempalace privacy`` from the command line: what it prints, and when it refuses."""

# ruff: noqa: F811  (the tests name the fixture that they import)

from __future__ import annotations

import json
import os
import re

import pytest
from _filled_home import home  # noqa: F401  (a fixture)
from _old_palace import _password, _rand, _token

from mempalace.cli import main

WEAK = "Tr0ub4" + "dorX9"
NAME = "ACME_PASSWORD"


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("MEMPALACE_REDACT_SECRETS", "CLAUDECODE", "CLAUDE_CONFIG_DIR"):
        monkeypatch.delenv(name, raising=False)
    return folder


def _session(folder, reply):
    folder.mkdir(parents=True, exist_ok=True)
    turns = [("user", "What did the notes of the app say again"), ("assistant", reply)]
    with open(folder / "secret-client-name.jsonl", "w", encoding="utf-8") as fh:
        for role, text in turns:
            fh.write(json.dumps({"type": role, "message": {"role": role, "content": text}}) + "\n")
    return folder


@pytest.fixture
def source(tmp_path):
    return _session(
        tmp_path / "projects", f"They say {NAME}={WEAK} and then the Admin password is {WEAK}"
    )


def _run(monkeypatch, capsys, *argv):
    monkeypatch.setattr("sys.argv", ["mempalace", "privacy", *map(str, argv)])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code
    out = capsys.readouterr()
    return code, out.out, out.err


def _row(text, start):
    return next(line.split() for line in text.splitlines() if line.strip().startswith(start))


def test_it_prints_what_is_replaced_and_what_is_left(source, monkeypatch, capsys):
    code, out, err = _run(monkeypatch, capsys, "check", source)
    assert code == 0 and err == ""
    assert "nothing is stored" in out
    assert _row(out, "assignment")[-2:] == ["1", "1"]
    assert _row(out, "in a sentence,")[-3:] == ["1", "1", "1"]
    assert "--samples" in out


def test_it_prints_no_text_of_the_transcripts(source, tmp_path, monkeypatch, capsys):
    samples = tmp_path / "samples.txt"
    _, out, err = _run(monkeypatch, capsys, "check", source, "--samples", samples)
    for part in (WEAK, NAME, "secret-client-name", "Admin"):
        assert part not in out + err
    assert WEAK in samples.read_text(encoding="utf-8")
    assert str(samples) in out


def test_json_is_the_report(source, monkeypatch, capsys):
    from mempalace import privacy_check

    code, out, _ = _run(monkeypatch, capsys, "check", source, "--json")
    assert code == 0
    assert json.loads(out) == privacy_check.check(str(source))


def test_known_secrets_are_shown_as_numbers(source, tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text(f"{NAME}={WEAK}\nPORT=3000\n")
    _, out, _ = _run(monkeypatch, capsys, "check", source, "--known-secrets", tmp_path / ".env")
    assert "1 value looked for, 1 too short or too plain" in out
    assert _row(out, "in the transcripts")[-3:] == ["1", "2", "1"]
    assert _row(out, "still whole once redacted")[-3:] == ["1", "1", "1"]
    assert WEAK not in out


def test_the_default_folder_is_claude_codes(source, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    code, out, _ = _run(monkeypatch, capsys, "check")
    assert code == 0 and str(source) in out
    monkeypatch.delenv("CLAUDE_CONFIG_DIR")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    _session(tmp_path / "home" / ".claude" / "projects", "Nothing of interest to anybody here")
    code, out, _ = _run(monkeypatch, capsys, "check")
    assert code == 0 and os.path.join("~", ".claude", "projects") in out
    assert str(tmp_path / "home") not in out


def test_it_says_when_redaction_is_off(source, cfg, monkeypatch, capsys):
    (cfg / "config.json").write_text('{"redact_secrets": false, "secret_rules_off": ["hex"]}')
    code, out, _ = _run(monkeypatch, capsys, "check", source)
    assert code == 0
    assert "redact_secrets is false in config.json" in out
    assert "would be" in out
    assert _row(out, "Rules off:") == ["Rules", "off:", "hex"]


@pytest.mark.parametrize("agent", [True, False])
def test_an_agent_is_told_to_leave_the_samples_alone(agent, source, tmp_path, monkeypatch, capsys):
    if agent:
        monkeypatch.setenv("CLAUDECODE", "1")
    _, out, _ = _run(monkeypatch, capsys, "check", source, "--samples", tmp_path / "s.txt")
    assert ("An agent is running this" in out) is agent


def test_a_folder_with_no_conversation_is_an_error(tmp_path, monkeypatch, capsys):
    (tmp_path / "empty").mkdir()
    code, out, err = _run(monkeypatch, capsys, "check", tmp_path / "empty")
    assert code == 1 and out == ""
    assert "no conversation files" in err


def test_a_folder_that_is_not_there_is_an_error(tmp_path, monkeypatch, capsys):
    code, _, err = _run(monkeypatch, capsys, "check", tmp_path / "missing")
    assert code == 1 and "no conversation files" in err


def test_a_config_that_would_stop_a_mine_stops_the_check(source, cfg, monkeypatch, capsys):
    (cfg / "config.json").write_text('{"secret_patterns": ["(' + WEAK + '"]}')
    code, out, err = _run(monkeypatch, capsys, "check", source)
    assert code == 1 and out == ""
    assert "fix secret_patterns in config.json" in err and WEAK not in err


def test_a_samples_file_that_is_there_is_an_error(source, tmp_path, monkeypatch, capsys):
    (tmp_path / "s.txt").write_text("mine")
    code, _, err = _run(monkeypatch, capsys, "check", source, "--samples", tmp_path / "s.txt")
    assert code == 1 and "exists" in err
    assert (tmp_path / "s.txt").read_text() == "mine"


def test_files_that_could_not_be_read_are_said_by_error(source, monkeypatch, capsys):
    from mempalace import privacy_check

    _session(source / "other", "Another file with nothing of interest in it")
    real = privacy_check.normalize_conversations_with_mtime

    def fail(path, **kwargs):
        if "other" in path:
            raise PermissionError(path)
        return real(path, **kwargs)

    monkeypatch.setattr(privacy_check, "normalize_conversations_with_mtime", fail)
    code, out, _ = _run(monkeypatch, capsys, "check", source, "--jobs", "1")
    assert code == 0
    assert "1 read, 1 not (PermissionError: 1)" in out


def test_without_an_action_it_prints_its_usage(monkeypatch, capsys):
    code, out, _ = _run(monkeypatch, capsys)
    assert code == 2 and "mempalace privacy check" in out and "mempalace privacy scan" in out


def test_a_folder_with_no_conversation_leaves_no_samples_file(tmp_path, monkeypatch, capsys):
    (tmp_path / "empty").mkdir()
    samples = tmp_path / "s.txt"
    code, _, _ = _run(monkeypatch, capsys, "check", tmp_path / "empty", "--samples", samples)
    assert code == 1 and not samples.exists()


# ── privacy scan ─────────────────────────────────────────────────────────


@pytest.fixture
def filled(home, cfg, monkeypatch):
    """A palace with a token, named by the settings, with the gates as they are by default."""
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")
    monkeypatch.delenv("MEMPALACE_PALACE_PATH", raising=False)
    (cfg / "config.json").write_text(json.dumps({"palace_path": str(home.palace)}))
    home.drawers([("d1", f"seen {home.secret(_token())}", {}), ("d2", "plain", {})])
    return home


def _status(monkeypatch, capsys, *argv):
    monkeypatch.setattr("sys.argv", ["mempalace", *map(str, argv), "status"])
    main()
    out = capsys.readouterr().out
    lines = [line.strip() for line in out.splitlines() if "rivacy scan" in line]
    assert len(lines) == 1, out
    return lines[0]


def test_scan_prints_numbers_and_no_value(filled, monkeypatch, capsys):
    code, out, err = _run(monkeypatch, capsys, "scan")
    assert code == 0 and err == ""
    filled.assert_shows_none(out)
    assert _row(out, "drawers")[-3:] == ["2", "1", "1"] and "d1" not in out


def test_scan_json_is_the_report(filled, monkeypatch, capsys):
    code, out, err = _run(monkeypatch, capsys, "scan", "--json", "--ids", "--jobs", "1")
    report = json.loads(out)
    assert code == 0 and err == "" and report["ids"]["drawers"] == ["d1"]
    assert report == filled.scan(ids=True)


def test_scan_takes_the_palace_on_either_side(filled, tmp_path, monkeypatch, capsys):
    other = tmp_path / "other"
    other.mkdir()
    filled.drawers([(f"x{i}", "plain", {}) for i in range(7)], palace=other)
    _, out, _ = _run(monkeypatch, capsys, "scan", "--palace", other)
    assert _row(out, "drawers")[-3:] == ["7", "0", "0"]
    monkeypatch.setattr("sys.argv", ["mempalace", "--palace", str(other), "privacy", "scan"])
    main()
    assert _row(capsys.readouterr().out, "drawers")[-3:] == ["7", "0", "0"]


def test_scan_of_a_named_palace_leaves_the_graph_of_the_default_one(
    filled, tmp_path, monkeypatch, capsys
):
    filled.graph(("a", "b", "c"), path=filled.state / "knowledge_graph.sqlite3")
    assert "graph facts" in _run(monkeypatch, capsys, "scan")[1]
    other = tmp_path / "other"
    other.mkdir()
    filled.drawers([("x", "plain", {})], palace=other)
    assert "graph facts" not in _run(monkeypatch, capsys, "scan", "--palace", other)[1]


def test_scan_looks_for_known_secrets(filled, tmp_path, monkeypatch, capsys):
    phrase = filled.secret("plum " + _rand(6) + " kettle")
    filled.drawers([("d3", f"he wrote {phrase}", {})])
    secrets = tmp_path / ".env"
    secrets.write_text(f'PASSPHRASE="{phrase}"\n')
    code, out, err = _run(monkeypatch, capsys, "scan", "--ids", "--known-secrets", secrets)
    assert code == 0 and "drawers that hold one: 1\n    d3\n" in out
    filled.assert_shows_none(out + err)


def test_scan_says_what_it_did_not_understand_in_the_file(filled, tmp_path, monkeypatch, capsys):
    phrase = filled.secret("plum " + _rand(6) + " kettle")
    filled.drawers([("d3", f"he wrote {phrase}", {})])
    secrets = tmp_path / "list.txt"
    secrets.write_text(f"{phrase}\n")
    argv = ("scan", "--ids", "--known-secrets", secrets)
    _, out, _ = _run(monkeypatch, capsys, *argv)
    assert "drawers that hold one: 1\n    d3\n" in out and "not understood" not in out
    secrets.write_text(f"DB_PASSWORD={_password()}\n{phrase}\n")
    _, out, err = _run(monkeypatch, capsys, *argv)
    assert "1 line not understood" in out and "NAME=value" in out
    filled.assert_shows_none(out + err)


def test_scan_says_that_stored_data_is_not_changed(filled, monkeypatch, capsys):
    """Not that nothing is: SQLite makes files of its own beside a database that is read."""
    assert "a report only, no stored data is changed" in _run(monkeypatch, capsys, "scan")[1]
    code, out, _ = _run(monkeypatch, capsys, "scan", "--help")
    assert code == 0 and "changes no stored data" in " ".join(out.split())


def test_scan_of_a_folder_that_is_no_palace_leaves_no_record(filled, cfg, monkeypatch, capsys):
    """A palace that is misspelled must not read as a clean one."""
    letters = filled.state.parent / "letters"
    letters.mkdir()
    (letters / "a.txt").write_text("mine")
    code, out, err = _run(monkeypatch, capsys, "scan", "--palace", letters)
    assert code == 1 and out == "" and "no palace at ~/letters" in err
    assert not (cfg / "privacy_scans.json").exists()


def test_scan_of_a_part_exits_with_an_error(filled, monkeypatch, capsys):
    (filled.palace / "knowledge_graph.sqlite3").write_bytes(b"no database " * 99)
    code, out, _ = _run(monkeypatch, capsys, "scan")
    assert code == 1 and "NOT READ" in out and "DatabaseError" in out
    assert "not complete" in _status(monkeypatch, capsys)


@pytest.mark.parametrize("more", ([], ["--json"]))
def test_scan_refuses_without_a_palace_or_a_file_of_secrets(
    home, tmp_path, monkeypatch, capsys, more
):
    gone = tmp_path / "gone"
    code, out, err = _run(monkeypatch, capsys, "scan", "--palace", gone, *more)
    assert code == 1 and out == "" and "no palace at" in err and not gone.exists()
    secrets = tmp_path / "no.env"
    code, out, err = _run(
        monkeypatch, capsys, "scan", "--palace", home.palace, "--known-secrets", secrets, *more
    )
    assert code == 1 and out == "" and "no.env" in err and "Traceback" not in err


def test_scan_names_the_setting_that_stops_it(filled, cfg, monkeypatch, capsys):
    (cfg / "config.json").write_text('{"secret_patterns": ["hunter2("]}')
    code, out, err = _run(monkeypatch, capsys, "scan", "--palace", filled.palace)
    assert code == 1 and out == "" and "secret_patterns" in err and "hunter2" not in err


def test_scan_says_that_the_key_is_damaged(filled, cfg, monkeypatch, capsys):
    (cfg / "redaction.key").write_text("not a key")
    code, out, err = _run(monkeypatch, capsys, "scan")
    assert code == 1 and out == "" and "redaction.key" in err and "Traceback" not in err


def test_status_says_when_the_palace_was_scanned(filled, cfg, monkeypatch, capsys):
    never = _status(monkeypatch, capsys)
    assert "never" in never and "`mempalace privacy scan`" in never
    assert not (cfg / "privacy_scans.json").exists()
    _run(monkeypatch, capsys, "scan")
    line = _status(monkeypatch, capsys)
    assert re.search(r"Last privacy scan: 20\d\d-\d\d-\d\d, rules [0-9a-f]{8}: 1 of 2 rows ", line)
    assert "since" not in line and "not complete" not in line
    record = cfg / "privacy_scans.json"
    assert record.stat().st_mode & 0o077 == 0
    filled.assert_shows_none(record.read_text())
    assert str(filled.palace) not in record.read_text()


def test_status_of_another_palace_has_its_own_scan(filled, tmp_path, monkeypatch, capsys):
    other = tmp_path / "other"
    other.mkdir()
    filled.drawers([("x", "plain", {})], palace=other)
    _run(monkeypatch, capsys, "scan")
    assert "never" in _status(monkeypatch, capsys, "--palace", other)
    _run(monkeypatch, capsys, "scan", "--palace", other)
    assert " 0 of 1 rows " in _status(monkeypatch, capsys, "--palace", other)
    assert " 1 of 2 rows " in _status(monkeypatch, capsys)


def test_status_says_when_the_rules_changed_since(filled, cfg, monkeypatch, capsys):
    _run(monkeypatch, capsys, "scan")
    settings = {"palace_path": str(filled.palace), "secret_patterns": [r"AB-\d{6}"]}
    (cfg / "config.json").write_text(json.dumps(settings))
    assert "the rules changed since" in _status(monkeypatch, capsys)
    _run(monkeypatch, capsys, "scan")
    assert "since" not in _status(monkeypatch, capsys)


def test_a_cut_secret_counts_in_the_line_of_status(filled, monkeypatch, capsys):
    text = "x " * 390 + "DB_PASSWORD="
    meta = {"parent_drawer_id": "p"}
    rows = [("p0", text, {**meta, "chunk_index": 0})]
    rows.append(("p1", filled.secret(_password()) + "\n and more", {**meta, "chunk_index": 1}))
    filled.drawers(rows)
    _run(monkeypatch, capsys, "scan")
    assert " 2 of 4 rows " in _status(monkeypatch, capsys)


def test_a_record_that_cannot_be_written_or_read_stops_nothing(filled, cfg, monkeypatch, capsys):
    (cfg / "privacy_scans.json").mkdir()
    code, out, err = _run(monkeypatch, capsys, "scan")
    assert code == 0 and "drawers" in out and "status" in err
    assert "never" in _status(monkeypatch, capsys)
    (cfg / "privacy_scans.json").rmdir()
    for text in ("[torn", "[]", '{"x": 1}'):
        (cfg / "privacy_scans.json").write_text(text)
        assert "never" in _status(monkeypatch, capsys)
    assert _run(monkeypatch, capsys, "scan")[0] == 0
    assert "never" not in _status(monkeypatch, capsys)


def test_the_config_folder_is_not_made_for_the_record(filled, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "removed"))
    code, _, err = _run(monkeypatch, capsys, "scan", "--palace", filled.palace)
    assert code == 0 and err == "" and not (tmp_path / "removed").exists()


def test_status_without_a_palace_says_nothing_of_a_scan(home, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["mempalace", "--palace", str(tmp_path / "gone"), "status"])
    main()
    assert "rivacy scan" not in capsys.readouterr().out
