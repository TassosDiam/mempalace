"""``mempalace privacy check`` from the command line: what it prints, and when it refuses."""

from __future__ import annotations

import json

import pytest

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
    assert code == 0 and str(tmp_path / "home" / ".claude" / "projects") in out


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
    assert code == 2 and "mempalace privacy check" in out


def test_a_folder_with_no_conversation_leaves_no_samples_file(tmp_path, monkeypatch, capsys):
    (tmp_path / "empty").mkdir()
    samples = tmp_path / "s.txt"
    code, _, _ = _run(monkeypatch, capsys, "check", tmp_path / "empty", "--samples", samples)
    assert code == 1 and not samples.exists()
