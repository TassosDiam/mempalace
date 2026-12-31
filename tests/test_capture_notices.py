"""What the user is told about what is stored: the header of a mine, a sweep, ``mempalace status``
and ``mempalace privacy check``.

They say which ``convo.capture`` applied and what ``exclude_projects`` keeps out. A folder of the
list is named only by ``status``, and not when an agent runs it.
"""
# ruff: noqa: F811  (the fixtures of the other file)

import argparse
import json
import os
from concurrent.futures.process import BrokenProcessPool

import pytest
from test_exclude_projects import (  # noqa: F401
    OTHER,
    SECRET,
    SESSION,
    _cli,
    _record,
    _session,
    _talk,
    _tool,
    _write,
    home,
    palace,
    sessions,
)

from mempalace import exclusion, privacy_check, service
from mempalace.capture import ALL, MESSAGES, Capture, session_folders
from mempalace.cli import cmd_status, main
from mempalace.convo_miner import mine_convos
from mempalace.exclusion import ExcludeProjectsInvalid, files_by_folder
from mempalace.miner import mine
from mempalace.privacy_check.report import render

DEFAULT = "Capture: messages only (tool output left out of transcripts)"
EXCEPT = "Capture: messages only (tool output left out of transcripts, except Agent, Bash)"
SETTINGS = [
    ({}, DEFAULT),
    ({"capture": "messages", "keep_tool_output": ["Bash", "Agent"]}, EXCEPT),
    ({"capture": "all"}, "Capture: all"),
    ({"capture": "everything"}, DEFAULT),
]


@pytest.fixture(autouse=True)
def _no_overrides(monkeypatch):
    for name in ("MEMPALACE_CONVO_CAPTURE", "CLAUDECODE", "CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def settings(home, tmp_path):
    """Writes config.json."""

    def write(**values):
        (tmp_path / "config/config.json").write_text(json.dumps(values), encoding="utf-8")

    return write


def _lines(text):
    return [line.strip() for line in text.splitlines()]


# ── the mode, where it applies ──────────────────────────────────────────


@pytest.mark.parametrize(
    "capture, said",
    [
        (Capture(), DEFAULT),
        (Capture(MESSAGES, frozenset({"Bash", "Agent"})), EXCEPT),
        (Capture(ALL), "Capture: all"),
        (Capture(ALL, frozenset({"Bash"})), "Capture: all"),
    ],
)
def test_the_line(capture, said):
    assert capture.line == said


@pytest.mark.parametrize("convo, said", SETTINGS)
@pytest.mark.parametrize("dry_run", [False, True])
def test_the_header_of_a_mine_says_it(settings, sessions, palace, capsys, convo, said, dry_run):
    settings(convo=convo)
    mine_convos(str(sessions), palace, dry_run=dry_run)
    header = capsys.readouterr().out.split("-" * 55)[0]
    assert _lines(header).count(said) == 1


def test_the_variable_wins_there_too(settings, sessions, palace, capsys, monkeypatch):
    settings(convo={"capture": "messages"})
    monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", "all")
    mine_convos(str(sessions), palace, dry_run=True)
    assert "Capture: all" in _lines(capsys.readouterr().out)


def test_a_mine_of_documents_has_no_say_in_it(settings, home, palace, capsys):
    (home / "work/app/notes.md").write_text(f"{OTHER}\n" * 3)
    mine(str(home / "work/app"), palace, dry_run=True)
    assert "Capture:" not in capsys.readouterr().out


@pytest.mark.parametrize("convo, said", SETTINGS)
@pytest.mark.parametrize("one", [False, True], ids=["folder", "file"])
def test_a_sweep_says_it(settings, sessions, palace, capsys, convo, said, one):
    settings(convo=convo)
    target = str(next(sessions.rglob(f"{SESSION}.jsonl")) if one else sessions)
    _cli("sweep", target, palace)
    assert _lines(capsys.readouterr().out).count(said) == 1
    assert service.run_sweep({"target": target, "palace_path": palace})["success"]
    assert _lines(capsys.readouterr().out).count(said) == 1


# ── files no reader knows ───────────────────────────────────────────────


@pytest.fixture
def unknown(sessions):
    """Two files in a format MemPalace does not know, beside the sessions."""
    for name in ("ledger-a.json", "ledger-b.jsonl"):
        (sessions / name).write_text(json.dumps({"rows": [SECRET]}) + "\n")
    return sessions


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_mine_names_the_files_it_cannot_read(settings, unknown, palace, capsys, dry_run):
    settings()
    mine_convos(str(unknown), palace, dry_run=dry_run)
    said = capsys.readouterr().out
    named = [line for line in _lines(said) if line.endswith("unknown format, not stored")]
    assert sorted(line.split("] ")[1].split()[0] for line in named) == [
        "ledger-a.json",
        "ledger-b.jsonl",
    ]
    assert "Files of unknown format, not stored: 2" in said


def test_and_says_it_again_at_the_next_mine(settings, unknown, palace, capsys):
    """They are not marked as read, and the hook of Cursor goes by the line with their number."""
    settings()
    mine_convos(str(unknown), palace)
    capsys.readouterr()
    mine_convos(str(unknown), palace)
    assert "Files of unknown format, not stored: 2" in capsys.readouterr().out


def test_an_excluded_file_is_counted_and_not_named(settings, sessions, palace, capsys):
    settings(exclude_projects=["~/work/infra"])
    mine_convos(str(sessions), palace)
    said = capsys.readouterr().out
    assert "Files of excluded projects, not stored: 2" in said
    assert "infra" not in said and SESSION not in said


# ── mempalace status ────────────────────────────────────────────────────


@pytest.fixture
def status(palace, capsys):
    def run():
        cmd_status(argparse.Namespace(palace=palace))
        return capsys.readouterr().out

    return run


@pytest.mark.parametrize("convo, said", SETTINGS)
def test_status_says_the_mode(settings, status, convo, said):
    settings(convo=convo)
    out = status()
    assert _lines(out).count(said) == 1
    assert "xclude" not in out


def test_without_a_list_status_reads_no_session(settings, status, sessions, monkeypatch):
    monkeypatch.setattr(exclusion, "files_by_folder", None)
    monkeypatch.setattr("mempalace.convo_miner.scan_convos", None)
    settings(exclude_projects=[])
    assert "xclude" not in status()


def test_status_counts_what_each_entry_keeps_out(settings, status, sessions, home):
    """The session and the memory of the project; none for the folder that is no project."""
    went = _tool("Bash", home / "work/app", command="cat ~/work/infra/.env")
    _session(home, home / "work/app", [*_talk(home / "work/app", OTHER), went], "2" + SESSION[1:])
    settings(exclude_projects=["~/work/infra", "~/work/infre", str(home / "work")])
    said = [line for line in _lines(status()) if line.startswith(("~/work", str(home / "work")))]
    assert [line.split()[:2] for line in said] == [
        ["~/work/infra", "3"],
        ["~/work/infre", "none:"],
        [str(home / "work"), "4"],
    ]


def test_an_entry_that_keeps_out_nothing_is_marked(settings, status, sessions):
    settings(exclude_projects=["~/work/infra", "~/gone"])
    lines = _lines(status())
    marked = [line for line in lines if "none:" in line]
    assert len(marked) == 1 and marked[0].startswith("~/gone")


def test_status_run_by_an_agent_names_no_folder(settings, status, sessions, monkeypatch):
    """What an agent reads goes to its provider."""
    settings(exclude_projects=["~/work/infra", "~/gone"])
    monkeypatch.setenv("CLAUDECODE", "1")
    out = status()
    assert "infra" not in out and "gone" not in out
    assert [line.split()[:3] for line in _lines(out) if line.startswith("entry")] == [
        ["entry", "1", "2"],
        ["entry", "2", "none:"],
    ]


@pytest.mark.parametrize("raw", ["~/work/larkspur", ["~/work/app", "larkspur"]])
def test_status_says_that_nothing_is_stored_for_a_broken_list(settings, status, raw):
    settings(exclude_projects=raw)
    out = status()
    assert "exclude_projects in config.json" in out and "nothing is stored until" in out
    assert "larkspur" not in out


def test_status_leaves_the_notes_of_the_scan_out(settings, status, sessions, capsys):
    settings(exclude_projects=["~/work/infra"])
    os.symlink(sessions / "x.jsonl", sessions / "link.jsonl")
    cmd_status(argparse.Namespace(palace=str(sessions / "no-palace")))
    assert "SKIP" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "folder",
    [
        ".claude/projects/-w",
        ".codex/sessions/2026/12/01",
        ".codex/archived_sessions",
        ".gemini/tmp/one/chats",
        ".gemini/antigravity-cli/brain/x/.system_generated/logs",
        ".gemini/antigravity/brain/x/.system_generated/logs",
        ".pi/agent/sessions/one",
        ".config/pi/agent/sessions/one",
        ".continue/sessions",
    ],
)
def test_status_looks_where_each_agent_keeps_its_sessions(settings, status, home, folder):
    infra = home / "work/infra"
    _write(home / folder / "one.jsonl", [{"cwd": str(infra), "text": SECRET}])
    settings(exclude_projects=["~/work/infra"])
    assert any(line.split()[:2] == ["~/work/infra", "1"] for line in _lines(status()))


@pytest.mark.parametrize(
    "variable, inside", [("CLAUDE_CONFIG_DIR", "projects"), ("CODEX_HOME", "sessions")]
)
def test_the_folder_of_an_agent_can_be_elsewhere(home, tmp_path, monkeypatch, variable, inside):
    default = {str(f) for f in session_folders()}
    monkeypatch.setenv(variable, str(tmp_path / "moved"))
    assert session_folders() == [] and default == set()
    (tmp_path / "moved" / inside).mkdir(parents=True)
    assert session_folders() == [tmp_path / "moved" / inside]


@pytest.mark.parametrize("jobs", [1, 3])
def test_files_are_counted_by_folder(home, tmp_path, jobs):
    infra, app = home / "work/infra", home / "work/app"
    files = [_session(home, infra, _talk(infra), f"{n}{SESSION[1:]}") for n in range(5)]
    files += [_session(home, app, _talk(app), f"{n}{SESSION[1:]}") for n in range(2)]
    files.append(tmp_path / "gone.jsonl")
    folders = [str(infra), str(app), str(home / "work"), str(home / "other")]
    assert files_by_folder(folders, files, jobs) == [5, 2, 7, 0]
    assert files_by_folder(folders, [], jobs) == [0, 0, 0, 0]


@pytest.mark.parametrize(
    "error",
    [BrokenProcessPool, OSError, ImportError, NotImplementedError],
    ids=lambda e: e.__name__,
)
def test_where_no_process_can_be_started_they_are_counted_all_the_same(home, monkeypatch, error):
    """As in a container without shared memory."""

    def pool(jobs):
        raise error("no semaphores here")

    monkeypatch.setattr("concurrent.futures.ProcessPoolExecutor", pool)
    infra = home / "work/infra"
    files = [_session(home, infra, _talk(infra), f"{n}{SESSION[1:]}") for n in range(3)]
    assert files_by_folder([str(infra)], files, 2) == [3]


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs a file it cannot read")
def test_a_session_that_cannot_be_read_does_not_end_the_count(home):
    infra = home / "work/infra"
    files = [_session(home, infra, _talk(infra), f"{n}{SESSION[1:]}") for n in range(2)]
    files[0].chmod(0)
    assert files_by_folder([str(infra)], files) == [1]


# ── mempalace privacy check ─────────────────────────────────────────────


def _check(source, **options):
    report = privacy_check.check(str(source), **options)
    return report, render(report, str(source))


@pytest.mark.parametrize("convo, said", SETTINGS)
def test_a_check_says_the_mode(settings, sessions, convo, said):
    settings(convo=convo)
    report, text = _check(sessions)
    assert f"Capture: {report['capture']}" == said
    assert [" ".join(line.split()) for line in _lines(text)].count(said) == 1


@pytest.mark.parametrize("jobs", [1, 3])
def test_a_check_reads_nothing_of_an_excluded_project(settings, sessions, tmp_path, jobs):
    settings()
    everything, text = _check(sessions)
    assert everything["not_stored"]["excluded"] == 0 and "xclude" not in text
    settings(exclude_projects=["~/work/infra"])
    samples = tmp_path / "samples.txt"
    report, text = _check(sessions, jobs=jobs, samples=str(samples))
    assert (report["files"]["read"], report["not_stored"]["excluded"]) == (1, 2)
    assert report["characters"] < everything["characters"]
    assert "Files of excluded projects, not stored: 2" in _lines(text)
    assert "larkspur" not in samples.read_text("utf-8")


def test_a_check_counts_what_a_mine_leaves_out(settings, unknown, home, palace, capsys):
    app = home / "work/app"
    added = [_record(SECRET, app, isMeta=True), _record(SECRET, app, origin={"kind": "channel"})]
    _session(home, app, [*_talk(app, OTHER), *added], "2" + SESSION[1:])
    settings(exclude_projects=["~/work/infra"])
    report, text = _check(unknown)
    assert report["not_stored"] == {
        "excluded": 2,
        "unknown_format": 2,
        "left_out": {"isMeta": 1, "origin channel": 1},
    }
    mine_convos(str(unknown), palace, dry_run=True)
    mined = _lines(capsys.readouterr().out)
    said = [line for line in _lines(text) if "not stored" in line or line.startswith("Left out")]
    assert len(said) == 3 and set(said) <= set(mined)


def test_a_check_with_nothing_left_out_says_nothing_of_it(settings, home):
    app = home / "work/app"
    _session(home, app, _talk(app, OTHER))
    settings()
    _report, text = _check(home / ".claude/projects")
    assert "not stored" not in text and "Left out" not in text


def _privacy(monkeypatch, capsys, *argv):
    monkeypatch.setattr("sys.argv", ["mempalace", "privacy", "check", *map(str, argv)])
    code = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code
    said = capsys.readouterr()
    return code, said.out, said.err


def test_a_check_of_excluded_sessions_only(settings, sessions, monkeypatch, capsys):
    settings(exclude_projects=["~/work"])
    code, out, err = _privacy(monkeypatch, capsys, sessions)
    assert code == 0 and err == ""
    assert "Files of excluded projects, not stored: 3" in out


def test_a_broken_list_stops_a_check_as_it_stops_a_mine(settings, sessions, monkeypatch, capsys):
    settings(exclude_projects=["larkspur"])
    with pytest.raises(ExcludeProjectsInvalid):
        privacy_check.check(str(sessions))
    code, out, err = _privacy(monkeypatch, capsys, sessions)
    assert code == 1 and out == ""
    assert "entry 1 of exclude_projects" in err and "larkspur" not in err
