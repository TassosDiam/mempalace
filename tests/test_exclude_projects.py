"""``exclude_projects``: nothing of these folders is stored.

First what counts as a folder of a file (``mempalace/exclusion.py``), then each route that stores
one: the miners, ``mempalace sweep``, ``init`` and the Hermes provider. The hooks are in
``test_exclude_projects_hooks.py``.
"""

import argparse
import itertools
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_hermes_integration import (  # noqa: F401  (fixtures, one of them autouse)
    _isolate_palace_env,
    integration_module,
    provider,
)

from mempalace import convo_scanner, exclusion, service, sweeper
from mempalace.capture import ALL, Capture
from mempalace.cli import cmd_init, cmd_mine, cmd_sweep
from mempalace.config import MempalaceConfig
from mempalace.convo_miner import mine_convos
from mempalace.exclusion import ExcludedFolderError, ExcludedProjects, ExcludeProjectsInvalid
from mempalace.format_miner import mine_formats, scan_formats
from mempalace.miner import mine, scan_project
from mempalace.project_scanner import discover_entities
from mempalace.room_detector_local import detect_rooms_from_files, detect_rooms_from_folders

SECRET = "The larkspur ledger opens at dawn behind the cedar gate."
OTHER = "The heron counts nine lanterns over the quiet river tonight."
_IDS = itertools.count()
SESSION = "0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home with ``work/infra`` and ``work/app`` in it."""
    home = tmp_path / "home"
    for name in ("work/infra", "work/app"):
        (home / name).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    (tmp_path / "config").mkdir()
    return home


@pytest.fixture
def exclude(home, tmp_path):
    """Writes ``exclude_projects`` in the config every route reads."""

    def write(*folders, raw=None, **others):
        value = [str(f) for f in folders] if raw is None else raw
        config = {"exclude_projects": value, **others}
        (tmp_path / "config/config.json").write_text(json.dumps(config))

    return write


def _record(text, cwd=None, role="user", **extra):
    record = {
        "type": role,
        "sessionId": SESSION,
        "uuid": f"u-{next(_IDS)}",
        "timestamp": "2026-12-01T10:00:00Z",
        "message": {"role": role, "content": text},
        **extra,
    }
    return {**record, "cwd": str(cwd)} if cwd is not None else record


def _tool(name, cwd=None, **inputs):
    blocks = [{"type": "tool_use", "id": "t1", "name": name, "input": inputs}]
    return _record(blocks, cwd, role="assistant")


def _talk(cwd=None, text=SECRET):
    return [_record(text, cwd), _record("A clear answer to that question.", cwd, role="assistant")]


def _write(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), "utf-8")
    return path


def _slug(folder):
    return "".join(c if c.isascii() and c.isalnum() else "-" for c in str(folder))


def _session(home, cwd, records, name=SESSION):
    return _write(home / ".claude/projects" / _slug(cwd) / f"{name}.jsonl", records)


def _out(folder, path):
    return ExcludedProjects([str(folder)]).leaves_out(path)


# ── the setting ─────────────────────────────────────────────────────────


def test_nothing_is_excluded_by_default(home):
    excluded = MempalaceConfig().exclude_projects
    assert not excluded
    assert not excluded.holds(home / "work/infra")


def test_a_folder_that_does_not_exist_is_accepted(exclude, home):
    exclude("~/work/gone")
    assert MempalaceConfig().exclude_projects.holds(home / "work/gone/src")


@pytest.mark.parametrize(
    "raw",
    [
        "~/work/infra",
        None,
        {"~/work/infra": True},
        ["work/infra"],
        ["./infra"],
        [""],
        [7],
        ["~/work/app", "infra"],
        ["$HOME/work/infra"],
        ["~/work/infra "],
        ["~/work/*"],
        ["~someone-who-is-not-here/infra"],
    ],
    ids=str,
)
def test_a_broken_setting_stops(exclude, raw, tmp_path):
    exclude()
    (tmp_path / "config/config.json").write_text(json.dumps({"exclude_projects": raw}))
    with pytest.raises(ExcludeProjectsInvalid) as error:
        MempalaceConfig().exclude_projects
    assert "exclude_projects" in str(error.value)
    # The value can name the project the user wants kept out of every file.
    assert "infra" not in str(error.value)


def test_so_does_a_config_that_cannot_be_read(home, tmp_path):
    (tmp_path / "config/config.json").write_text('{"exclude_projects": ["~/work/infra"')
    with pytest.raises(ExcludeProjectsInvalid):
        MempalaceConfig().exclude_projects


def test_a_folder_with_a_star_in_its_name_is_accepted(exclude, home):
    if os.name == "nt":
        pytest.skip("no such name on Windows")
    (home / "work/a*b").mkdir()
    exclude("~/work/a*b")
    assert MempalaceConfig().exclude_projects.holds(home / "work/a*b/x")


# ── a folder ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path, inside",
    [
        ("work/infra", True),
        ("work/infra/", True),
        ("work/infra/deep/er", True),
        ("work/app/../infra/x", True),
        ("work/infrared", False),
        ("work/infra-tools", False),
        ("work", False),
        ("work/app/work/infra", False),
        ("", False),
    ],
)
def test_a_folder_is_compared_by_its_parts(home, path, inside):
    excluded = ExcludedProjects(["~/work/infra"])
    assert excluded.holds(f"{home}/{path}") is inside
    assert excluded.holds(f"~/{path}") is inside


def test_a_parent_takes_all_that_is_in_it(home):
    excluded = ExcludedProjects(["~/work"])
    assert excluded.holds(home / "work/infra") and excluded.holds(home / "work/app/src")
    assert not excluded.holds(home)


def test_a_link_and_its_target_are_the_same_folder(home):
    (home / "short").symlink_to(home / "work/infra")
    for folder in ("~/short", "~/work/infra"):
        excluded = ExcludedProjects([folder])
        assert excluded.holds(home / "short/x") and excluded.holds(home / "work/infra/x")
        assert not excluded.holds(home / "work/app")


def test_the_address_of_a_file(home):
    excluded = ExcludedProjects(["~/work/my infra"])
    assert excluded.holds(f"file://{home}/work/my%20infra/x")
    assert not excluded.holds(f"file://{home}/work/my%20app/x")


def test_a_worktree_belongs_to_its_project(home):
    project, tree = home / "work/infra", home / "trees/one"
    (project / ".git/worktrees/one").mkdir(parents=True)
    (project / ".git/worktrees/one/commondir").write_text("../..\n")
    (tree / "sub").mkdir(parents=True)
    (tree / ".git").write_text(f"gitdir: {project}/.git/worktrees/one\n")
    excluded = ExcludedProjects(["~/work/infra"])
    assert excluded.holds(tree) and excluded.holds(tree / "sub")
    assert excluded.holds(tree / "gone/deep/main.tf")
    # Only one folder of the project is excluded: the same folder of the worktree is it.
    excluded = ExcludedProjects(["~/work/infra/sub"])
    assert excluded.holds(tree / "sub") and not excluded.holds(tree)
    excluded = ExcludedProjects(["~/work/infra/gone"])
    assert excluded.holds(tree / "gone/main.tf") and not excluded.holds(tree / "sub")


def test_a_greek_name_in_both_forms_of_unicode(home):
    import unicodedata

    name = "έργο"
    excluded = ExcludedProjects([f"~/work/{unicodedata.normalize('NFC', name)}"])
    assert excluded.holds(f"{home}/work/{unicodedata.normalize('NFD', name)}/x")
    assert not excluded.holds(f"{home}/work/έργα")


@pytest.mark.parametrize(
    "path, inside",
    [
        (r"C:\work\infra", True),
        (r"c:\Work\INFRA\src", True),
        ("C:/work/infra/x", True),
        (r"\\?\C:\work\infra\x", True),
        ("file:///C:/work/infra/x", True),
        (r"C:\work\infrared", False),
        (r"D:\work\infra", False),
    ],
)
def test_paths_of_windows(path, inside):
    assert ExcludedProjects([r"C:\work\infra"]).holds(path) is inside


@pytest.mark.parametrize("platform, inside", [("darwin", True), ("win32", True), ("linux", False)])
def test_case_counts_only_on_linux(home, monkeypatch, platform, inside):
    monkeypatch.setattr(exclusion.sys, "platform", platform)
    assert ExcludedProjects(["~/work/infra"]).holds(f"{home}/Work/Infra/x") is inside


@pytest.mark.parametrize("path", ["\0", "/a\0b", "\ud800/x", "/" + "x" * 5000, None, 7])
def test_an_odd_path_is_in_no_folder(home, path):
    assert ExcludedProjects(["~/work/infra"]).holds(path) is False


# ── the folders of a session ────────────────────────────────────────────


def test_a_session_of_the_project_is_left_out(home):
    infra, app = home / "work/infra", home / "work/app"
    assert _out(infra, _session(home, infra, _talk(infra)))
    assert not _out(infra, _session(home, app, _talk(app)))


def test_so_is_a_copy_of_it_anywhere(home):
    path = _write(home / "backup/one.jsonl", _talk(home / "work/infra/deep"))
    assert _out("~/work/infra", path)


def test_a_folder_that_starts_with_the_same_letters_is_kept(home):
    near = home / "work/infra-tools"
    assert not _out("~/work/infra", _session(home, near, _talk(near)))


def test_any_folder_counts_not_only_the_first(home):
    infra, app = home / "work/infra", home / "work/app"
    records = _talk(app) * 300 + _talk(infra) + _talk(app)
    assert _out(infra, _session(home, app, records))


@pytest.mark.parametrize("kind", ["session_meta", "turn_context"])
def test_a_session_of_codex_that_went_on_elsewhere(home, kind):
    app, infra = str(home / "work/app"), str(home / "work/infra")
    records = [{"type": "session_meta", "payload": {"id": "x", "cwd": app}}]
    path = _write(home / ".codex/sessions/rollout-1.jsonl", records)
    assert not _out(infra, path)
    _write(path, [*records, {"type": kind, "payload": {"cwd": infra}}])
    assert _out(infra, path)


@pytest.mark.parametrize("field", ["originalCwd", "worktreePath"])
def test_a_worktree_that_is_gone(home, field):
    tree = home / "trees/gone"
    state = {"type": "worktree-state", "worktreeSession": {field: str(home / "work/infra")}}
    records = _talk(tree)
    assert not _out("~/work/infra", _session(home, tree, records))
    assert _out("~/work/infra", _session(home, tree, [*records, state]))


def test_a_project_that_was_renamed_needs_its_old_name(home):
    old = home / "work/old-name"
    path = _session(home, old, _talk(old))
    assert not _out("~/work/infra", path)
    assert _out("~/work/old-name", path)


@pytest.mark.parametrize("own", [None, "trees/agent-1"])
def test_a_subagent_goes_with_its_session(home, own):
    infra, app = home / "work/infra", home / "work/app"
    records = _talk(own and home / own)
    for project, left_out in ((infra, True), (app, False)):
        main = _session(home, project, _talk(project))
        agent = main.with_suffix("") / "subagents/agent-1.jsonl"
        assert _out(infra, _write(agent, records)) is left_out


def test_also_when_the_name_of_its_folder_does_not_say_it(home):
    app = home / "work/app"
    main = _session(home, app, [*_talk(app), *_talk(home / "work/infra")])
    agent = _write(main.with_suffix("") / "subagents/agent-1.jsonl", _talk(home / "trees/a"))
    assert _out("~/work/infra", agent)
    assert not _out("~/work/other", agent)


def test_and_the_session_goes_with_its_subagent(home):
    app = home / "work/app"
    main = _session(home, app, _talk(app))
    _write(main.with_suffix("") / "subagents/deep/agent-1.jsonl", _talk(home / "work/infra"))
    assert _out("~/work/infra", main)
    assert not _out("~/work/other", main)


def test_a_subagent_alone_goes_by_the_name_of_the_folder(home):
    folder = home / ".claude/projects" / _slug(home / "work/infra") / SESSION / "subagents"
    agent = _write(folder / "agent-1.jsonl", _talk(home / "trees/agent-1"))
    assert _out("~/work/infra", agent)
    assert not _out("~/work/app", agent)


@pytest.mark.parametrize(
    "folder, left_out",
    [
        ("work/infra", True),
        ("work/infra/deep", True),
        # The name says no more than that, so this one goes too.
        ("work/infra-tools", True),
        ("work/infrared", False),
        ("work/app", False),
    ],
)
def test_a_memory_file_goes_by_the_name_of_its_folder(home, folder, left_out):
    memory = home / ".claude/projects" / _slug(home / folder) / "memory/notes.md"
    memory.parent.mkdir(parents=True)
    memory.write_text(SECRET)
    assert _out("~/work/infra", memory) is left_out


@pytest.mark.parametrize("place", ["cc/projects", "backup/of/projects", "old"])
def test_also_outside_the_folder_of_claude_code(home, place):
    """Under ``CLAUDE_CONFIG_DIR``, or in a backup, with no transcript left beside it."""
    for folder, left_out in (("work/infra", True), ("work/infra/deep", True), ("work/app", False)):
        memory = home / place / _slug(home / folder) / "memory/notes.md"
        memory.parent.mkdir(parents=True)
        memory.write_text(SECRET)
        assert _out("~/work/infra", memory) is left_out


def test_the_name_of_a_folder_with_greek_letters(home):
    for name, left_out in (("έργο", True), ("μία", False), ("project", False)):
        memory = home / ".claude/projects" / _slug(home / "work" / name) / "memory/n.md"
        memory.parent.mkdir(parents=True)
        memory.write_text(SECRET)
        assert _out("~/work/έργο", memory) is left_out


def test_a_name_that_was_cut_because_it_is_long(home):
    long = home / "work" / ("deep-" * 60)
    # Claude Code keeps 200 characters and adds a hash.
    memory = home / ".claude/projects" / f"{_slug(long)[:200]}-1x2y3z" / "memory/n.md"
    memory.parent.mkdir(parents=True)
    memory.write_text(SECRET)
    assert _out(long, memory)
    assert not _out("~/work/app", memory)


def test_a_file_in_the_folder_is_left_out_whatever_it_says(home):
    path = _write(home / "work/infra/chats/one.jsonl", _talk(home / "work/app"))
    assert _out("~/work/infra", path)


# ── what a session touched ──────────────────────────────────────────────

INSIDE = "{home}/work/infra/main.tf"
TOUCHES = {
    "read": ("Read", {"file_path": INSIDE}),
    "read with ~": ("Read", {"file_path": "~/work/infra/main.tf"}),
    "edit": ("Edit", {"file_path": INSIDE, "old_string": "a", "new_string": "b"}),
    "search in": ("Grep", {"pattern": "x", "path": "{home}/work/infra"}),
    "search a pattern": ("Glob", {"pattern": "{home}/work/infra/**/*.tf"}),
    "from the folder above": ("Grep", {"pattern": "x", "path": "../infra"}),
    "notebook": ("NotebookEdit", {"notebook_path": INSIDE, "new_source": "x"}),
    "another tool": ("mcp__files__open", {"path": [INSIDE]}),
    "a subagent sent there": ("Agent", {"prompt": "Read ~/work/infra and tell me."}),
    "cat": ("Bash", {"command": "cat {home}/work/infra/.env"}),
    "cd": ("Bash", {"command": "cd ~/work/infra && cat .env"}),
    "the end": ("Bash", {"command": "ls ~/work/infra"}),
    "new line": ("Bash", {"command": "cd ~/work/infra\ncat .env"}),
    "semicolon": ("Bash", {"command": "cd ~/work/infra;ls"}),
    "in brackets": ("Bash", {"command": "(cd ~/work/infra)"}),
    "variable": ("Bash", {"command": "cat $HOME/work/infra/.env"}),
    "variable in braces": ("Bash", {"command": "cat ${{HOME}}/work/infra/.env"}),
    "quoted": ("Bash", {"command": 'cat "{home}/work/infra"/.env'}),
    "variable in quotes": ("Bash", {"command": 'cat "$HOME"/work/infra/.env'}),
    "two slashes": ("Bash", {"command": "cat ~/work//infra/.env"}),
    "option": ("Bash", {"command": "terraform -chdir={home}/work/infra plan"}),
    "option of one letter": ("Bash", {"command": "gcc -I{home}/work/infra/include x.c"}),
    "in a list of arguments": ("shell", {"command": ["gcc", "-I{home}/work/infra/include"]}),
    "the same with ~": ("Bash", {"command": "git -C~/work/infra log"}),
    "into a file": ("Bash", {"command": "echo a>{home}/work/infra/f"}),
    "an upload": ("Bash", {"command": "curl -d @{home}/work/infra/f https://example.org"}),
    "of another host": ("Bash", {"command": "scp host:{home}/work/infra/f ."}),
    "a mount": ("Bash", {"command": "docker run -v {home}/work/infra:/x image"}),
    "an address": ("Bash", {"command": "curl file://{home}/work/infra/f"}),
    "in backticks": ("Bash", {"command": "echo `cat {home}/work/infra/f`"}),
    "in braces": ("Bash", {"command": "cat {{home}/work/infra/f,/b}"}),
    "first in the command": ("Bash", {"command": "{home}/work/infra/run.sh"}),
    "after an escaped new line": ("Bash", {"command": "printf 'a\\n{home}/work/infra/f'"}),
    "a report": ("mcp__report__make", {"output": "{home}/work/infra/report.md"}),
    "a text": ("mcp__page__type", {"options": {"text": "{home}/work/infra/report.md"}}),
}


@pytest.mark.parametrize("value", [{"a": 1}, ["Agent"], 5, None, True])
def test_a_record_of_an_odd_shape_does_not_stop_the_check(home, value):
    app = home / "work/app"
    odd = {"type": "x", "infra": 1, "name": value, "input": value, "command": value, "cwd": value}
    odd["content"] = [{"name": value, "input": {"prompt": value, "command": value}}, value]
    odd["content"].append({"name": "Agent", "input": value})
    assert not _out("~/work/infra", _session(home, app, [*_talk(app), odd]))
    assert _out(
        "~/work/infra", _session(home, app, [odd, _tool("Bash", app, command="ls ~/work/infra")])
    )


@pytest.mark.parametrize("name", TOUCHES)
def test_a_session_that_went_in_from_elsewhere_is_left_out(home, name):
    tool, inputs = TOUCHES[name]
    filled = json.loads(
        json.dumps(inputs).replace("{home}", str(home)).replace("{{HOME}}", "{HOME}")
    )
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool(tool, app, **filled)])
    assert _out("~/work/infra", path)
    assert not _out("~/work/other", path)


UNTOUCHED = {
    "a name that goes on": ("Bash", {"command": "cat ~/work/infra-tools/x ~/work/infrared"}),
    "a name with an ending": ("Bash", {"command": "cat ~/work/infra.md"}),
    "a name with an accent": ("Bash", {"command": "cat ~/work/infraé"}),
    "a file that names it": ("Write", {"file_path": "{home}/n.md", "content": "~/work/infra/x"}),
    "an edit that names it": (
        "Edit",
        {
            "file_path": "{home}/n.md",
            "old_string": "~/work/infra/x",
            "new_string": "{home}/work/infra",
        },
    ),
    "the folder above": ("Bash", {"command": "ls ~/work"}),
    "a backup of it": ("Bash", {"command": "ls /mnt/backup{home}/work/infra/x"}),
    "a page of the same path": ("Bash", {"command": "curl https://example.org{home}/work/infra/x"}),
    "below a folder that ends with a dash": ("Bash", {"command": "cat old-{home}/work/infra/a"}),
    "below one that ends like an option": ("Bash", {"command": "cat old-x{home}/work/infra/a"}),
    "below a variable": ("Bash", {"command": "cat $ROOT{home}/work/infra ${R}{home}/work/infra"}),
    "a name with a blank": ("Bash", {"command": "cat ~/work/infra\\ old/notes"}),
    "a cell that names it": (
        "NotebookEdit",
        {"notebook_path": "{home}/n.ipynb", "new_source": "{home}/work/infra"},
    ),
    "a question that names it": ("mcp__llm__ask", {"prompt": "What does ~/work/infra do?"}),
    "a question that begins with it": ("mcp__llm__ask", {"prompt": "{home}/work/infra/x is what?"}),
}


@pytest.mark.parametrize("name", UNTOUCHED)
def test_and_one_that_did_not_is_kept(home, name):
    tool, inputs = UNTOUCHED[name]
    filled = json.loads(json.dumps(inputs).replace("{home}", str(home)))
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool(tool, app, **filled)])
    assert not _out("~/work/infra", path)


@pytest.mark.parametrize(
    "command",
    [
        "cat src/app/main.py",
        "pytest tests/app/test_x.py -q",
        "git diff -- web/app/",
        "cat src//app/main.py",
        "cat ./app/main.py ../app/x",
        "find . -path '*/app/*'",
        "cat ~/app/x",
    ],
)
def test_a_folder_with_a_short_name_is_not_any_of_that_name(home, command):
    app = home / "work/app"
    assert not _out("/app", _session(home, app, [_tool("Bash", app, command=command)]))


@pytest.mark.parametrize("command", ["cat /app/main.py", "cd /app", "ls -la '/app'", "cat //app/x"])
def test_and_it_is_when_the_path_starts_there(home, command):
    app = home / "work/app"
    assert _out("/app", _session(home, app, [_tool("Bash", app, command=command)]))


@pytest.mark.parametrize(
    "command",
    [
        "cat ~/work/infra/.env",
        "cd ../infra && cat .env",
        "cd ../infra",
        "../infra/run.sh",
        "\ncat {home}/work/infra/.env",
    ],
)
def test_a_command_the_user_typed_counts(home, command):
    app = home / "work/app"
    typed = f"<bash-input>{command.replace('{home}', str(home))}</bash-input>"
    for content in (typed, f"\n{typed}", [{"type": "text", "text": typed}]):
        path = _session(home, app, [*_talk(app), _record(content, app)])
        assert _out("~/work/infra", path)
        assert not _out("~/work/other", path)


def test_a_text_that_quotes_one_does_not(home):
    app = home / "work/app"
    said = "Type <bash-input>cat ~/work/infra/.env</bash-input> to see it."
    assert not _out("~/work/infra", _session(home, app, [*_talk(app, said)]))


def test_what_is_only_said_does_not_count(home):
    """The user may talk about the project from another one."""
    app, inside = home / "work/app", f"{home}/work/infra/main.tf"
    result = [{"type": "tool_result", "tool_use_id": "t1", "content": inside}]
    records = [
        *_talk(app, f"Copy the layout of {inside}"),
        _record(inside, app),
        _record([{"type": "text", "text": inside}], app, role="assistant"),
        _record(result, app, toolUseResult={"stdout": inside, "stderr": ""}),
        {"type": "last-prompt", "lastPrompt": inside, "sessionId": SESSION},
        _record(json.dumps({"cwd": inside, "file_path": inside}), app),
    ]
    assert not _out("~/work/infra", _session(home, app, records))


def test_a_text_that_is_no_session_may_name_it(home):
    text = f"{{ we ran\ncat ~/work/infra/.env\nin {home}/work/infra\n{{ cat ~/work/infra/.env"
    for name in ("notes.md", "saved.txt", "one.jsonl"):
        path = home / "chats" / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text.replace("{ ", "") if name == "one.jsonl" else text)
        assert not _out("~/work/infra", path), name


@pytest.mark.parametrize("name", ["notes.md", "saved.txt"])
def test_nor_does_a_record_that_it_quotes(home, name):
    """Its first line tells a page from a session saved under another ending."""
    app, infra = home / "work/app", home / "work/infra"
    quoted = [_record(SECRET, infra), _tool("Bash", app, command="cat ~/work/infra/.env")]
    lines = "\n".join(map(json.dumps, quoted))
    path = home / "chats" / name
    path.parent.mkdir()
    path.write_text(f"The hook gets this on stdin:\n\n{lines}\n")
    assert not _out(infra, path)
    path.write_text(f"\ufeff\n{lines}\n", "utf-8")
    assert _out(infra, path)


def test_a_memory_that_quotes_a_record_still_goes_by_its_folder(home):
    memory = home / ".claude/projects" / _slug(home / "work/infra") / "memory/notes.md"
    memory.parent.mkdir(parents=True)
    memory.write_text(f"A record:\n{json.dumps(_record(SECRET, home / 'work/app'))}\n")
    assert _out("~/work/infra", memory)


def test_a_file_put_into_the_session_counts(home):
    app = home / "work/app"
    attached = {"type": "file", "filename": f"{home}/work/infra/main.tf", "content": {}}
    record = {"type": "attachment", "attachment": attached, "cwd": str(app), "sessionId": SESSION}
    assert _out("~/work/infra", _session(home, app, [*_talk(app), record]))


def test_the_names_a_search_brought_count(home):
    app = home / "work/app"
    found = {"mode": "files_with_matches", "filenames": [f"{home}/work/infra/main.tf"]}
    record = _record([{"type": "tool_result", "tool_use_id": "t1", "content": "1"}], app)
    records = [*_talk(app), {**record, "toolUseResult": found}]
    assert _out("~/work/infra", _session(home, app, records))


OTHER_CALLS = {
    "codex shell": {
        "type": "response_item",
        "payload": {
            "type": "function_call",
            "name": "shell",
            "arguments": json.dumps({"command": ["bash", "-lc", "cat ~/work/infra/.env"]}),
        },
    },
    "codex exec": {
        "type": "response_item",
        "payload": {
            "type": "custom_tool_call",
            "name": "exec",
            "input": 'await tools.exec_command({cmd: "cat ~/work/infra/.env"})',
        },
    },
    "codex workdir": {
        "type": "event_msg",
        "payload": {"type": "item_completed", "item": {"cwd": "{home}/work/infra"}},
    },
    "antigravity command": {
        "step_index": 3,
        "tool_calls": [{"name": "run_command", "args": {"CommandLine": "ls ~/work/infra"}}],
    },
    "antigravity file": {
        "step_index": 3,
        "tool_calls": [{"name": "view_file", "args": {"AbsolutePath": "{home}/work/infra/a"}}],
    },
    "a file address": {
        "step_index": 3,
        "tool_calls": [{"name": "view_file", "args": {"Path": "file://{home}/work/infra/a%20b"}}],
    },
}


@pytest.mark.parametrize("name", OTHER_CALLS)
def test_the_calls_of_other_harnesses(home, name):
    text = json.dumps(OTHER_CALLS[name]).replace("{home}", str(home))
    path = _write(home / "logs/one.jsonl", [{"type": "session_meta", "payload": {}}])
    path.write_text(path.read_text() + text + "\n")
    assert _out("~/work/infra", path)
    assert not _out("~/work/other", path)


@pytest.mark.parametrize("ascii_only", [True, False])
@pytest.mark.parametrize("name", ["έργο", "Ünï", "infra"])
def test_a_call_kept_as_a_text_of_json(home, name, ascii_only):
    """Codex keeps the arguments of a call as JSON in a string, so a letter is escaped twice."""
    arguments = json.dumps({"command": f"cat ~/work/{name}/x"}, ensure_ascii=ascii_only)
    call = {"type": "function_call", "name": "shell", "arguments": arguments}
    path = home / "logs/one.jsonl"
    path.parent.mkdir()
    path.write_text(json.dumps({"payload": call}, ensure_ascii=ascii_only) + "\n", "utf-8")
    assert _out(f"~/work/{name}", path)
    assert not _out("~/work/other", path)


def test_letters_as_numbers_in_capitals(home):
    line = json.dumps(_tool("Bash", home / "work/app", command="cat ~/work/ïï/x"))
    assert "u00ef" in line
    path = _write(home / "chats/x.jsonl", [])
    path.write_text(line.replace("u00ef", "u00EF") + "\n")
    assert _out("~/work/ïï", path)


@pytest.mark.parametrize("form", ["NFC", "NFD"])
def test_a_command_in_both_forms_of_unicode(home, form):
    import unicodedata

    command = unicodedata.normalize(form, "cat ~/work/Ünï/x")
    for ascii_only in (True, False):
        path = _session(home, home / "work/app", _talk(home / "work/app"))
        line = json.dumps(_tool("Bash", command=command), ensure_ascii=ascii_only)
        path.write_text(path.read_text() + line + "\n", "utf-8")
        assert _out("~/work/Ünï", path)


def test_a_session_kept_as_one_document(home):
    call = {"name": "read_file", "args": {"file_path": f"{home}/work/infra/a"}}
    session = {"sessionId": "s", "messages": [{"type": "gemini", "toolCalls": [call]}]}
    for indent in (None, 2, 2):
        path = home / "chats/session-1.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(session, indent=indent))
        assert _out("~/work/infra", path)
        assert not _out("~/work/other", path)
        call["args"] = {"command": "cat ~/work/infra/.env"}


def test_a_command_on_a_line_that_is_cut_counts(home):
    """The harness may be writing the last line while it is read."""
    app = home / "work/app"
    path = _session(home, app, _talk(app))
    whole = json.dumps(_tool("Bash", app, command="cat ~/work/infra/.env"))
    path.write_text(path.read_text() + whole[:-20])
    assert _out("~/work/infra", path)


@pytest.mark.parametrize(
    "name", ["my project", "έργο", "a(b)", "it's", "Ünï", "ab-é", "é-ab", "日本", "x", "𝒳𝒴", "😀"]
)
@pytest.mark.parametrize("ascii_only", [True, False])
def test_names_a_command_writes_in_another_way(home, name, ascii_only):
    import shlex

    app = home / "work/app"
    escaped = "".join(c if c.isalnum() or c in "/~" else f"\\{c}" for c in f"~/work/{name}/x")
    for command in (f"cat {shlex.quote(f'{home}/work/{name}/x')}", f"cat {escaped}"):
        if name == "it's" and "'\"'\"'" in command:
            continue
        path = _session(home, app, _talk(app))
        record = _tool("Bash", app, command=command)
        path.write_text(
            path.read_text() + json.dumps(record, ensure_ascii=ascii_only) + "\n", "utf-8"
        )
        assert _out(f"~/work/{name}", path), command


# Commands run in ~/work/app.
UPWARD = {
    "a file": "cat ../infra/.env",
    "the folder": "ls ../infra",
    "cd": "cd ../infra && cat .env",
    "a newline after it": "cd ../infra\ncat .env",
    "quoted": 'cat "../infra/.env"',
    "a part in quotes": "cat ../'infra'/.env",
    "option": "terraform -chdir=../infra plan",
    "read by curl": "curl -d @../infra/.env http://localhost",
    "volume": "docker run -v ../infra:/data app",
    "in brackets": "(cd ../infra; ls)",
    "from here": "cat ./../infra/.env",
    "down and up": "cat src/../../infra/.env",
    "higher than it has to": "cat ../../work/infra/.env",
    "after cd": "cd src/deep && cat ../../../infra/.env",
    "after two of them": "cd src; cd deep; cat ../../../infra/.env",
    "after cd to a full path": "cd ~/work/app/src && cat ../../infra/.env",
    "after cd here and to a full path": "cd src && cd ~/work/app/src && cat ../../infra/.env",
    "a shell in a shell": 'bash -c "cat ../infra/.env"',
    "in single quotes": "bash -c 'cd . && cat ../infra/.env'",
    "after a cd that ended": "(cd src && ls); cat ../infra/.env",
    "in a full path": "cat ~/work/app/../infra/.env",
    "after a variable": "cat ${HOME}/work/app/../infra/.env",
}


@pytest.mark.parametrize("name", UPWARD)
def test_a_command_that_goes_up_and_into_the_folder(home, name):
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool("Bash", app, command=UPWARD[name])])
    assert _out("~/work/infra", path)
    assert not _out("~/work/other", path)


@pytest.mark.parametrize(
    "command",
    [
        "cat ../infra-tools/x ../infrared ../infra.md",
        "ls ..",
        "cat ../../infra/.env",
        "cat ../app/infra/x",
        "cat .../infra/x a..b/infra ..infra/x",
        "git log main..infra",
        "echo done...",
    ],
)
def test_a_command_that_goes_up_to_somewhere_else(home, command):
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool("Bash", app, command=command)])
    assert not _out("~/work/infra", path)


def test_it_goes_up_from_any_folder_of_the_session(home):
    app = home / "work/app"
    call = _tool("Bash", app / "src", command="cat ../../infra/.env")
    assert _out("~/work/infra", _session(home, app, [*_talk(app), call]))
    # Nowhere to go up from.
    assert not _out(
        "~/work/infra", _write(home / "chats/x.jsonl", [_tool("Bash", command="cat ../infra/x")])
    )


@pytest.mark.parametrize("name", ["my infra", "έργο", "a(b)"])
@pytest.mark.parametrize("ascii_only", [True, False])
def test_names_a_command_writes_in_another_way_going_up(home, name, ascii_only):
    app = home / "work/app"
    escaped = "".join(c if c.isalnum() else f"\\{c}" for c in name)
    for command in (f"cat '../{name}/x'", f'cat "../{name}"/x', f"cat ../{escaped}/x"):
        path = _session(home, app, _talk(app))
        line = json.dumps(_tool("Bash", app, command=command), ensure_ascii=ascii_only)
        path.write_text(path.read_text() + line + "\n", "utf-8")
        assert _out(f"~/work/{name}", path), command


@pytest.mark.parametrize("platform, left_out", [("darwin", True), ("linux", False)])
@pytest.mark.parametrize("command", ["cat ~/Work/Infra/.env", "cat ../INFRA/.env"])
def test_case_in_a_command_counts_only_on_linux(home, monkeypatch, command, platform, left_out):
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool("Bash", app, command=command)])
    monkeypatch.setattr(exclusion.sys, "platform", platform)
    assert _out("~/work/infra", path) is left_out
    assert _out("~/wORK/inFRA", path) is left_out


def test_codex_going_up(home):
    arguments = json.dumps({"command": ["bash", "-lc", "cat ../infra/.env"]})
    records = [
        {"type": "session_meta", "payload": {"id": "x", "cwd": str(home / "work/app")}},
        {"payload": {"type": "function_call", "name": "shell", "arguments": arguments}},
    ]
    assert _out("~/work/infra", _write(home / "logs/one.jsonl", records))
    code = 'await tools.exec_command({cmd: "cat ../infra/.env"})'
    records[1] = {"payload": {"type": "custom_tool_call", "name": "exec", "input": code}}
    assert _out("~/work/infra", _write(home / "logs/one.jsonl", records))


def test_going_up_on_a_line_that_is_cut(home):
    app = home / "work/app"
    path = _session(home, app, _talk(app))
    whole = json.dumps(_tool("Bash", app, command="cat ../infra/.env"))
    path.write_text(path.read_text() + whole[: whole.index(".env") + 4])
    assert _out("~/work/infra", path)


def test_going_up_only_in_words_does_not_count(home):
    app, words = home / "work/app", "Do it like cat ../infra/.env does."
    records = [
        *_talk(app, words),
        _record([{"type": "text", "text": words}], app, role="assistant"),
        _tool("Write", app, file_path=f"{app}/a.ts", content='import x from "../infra/x"'),
    ]
    assert not _out("~/work/infra", _session(home, app, records))


def test_commands_of_windows_going_up():
    excluded, app = ExcludedProjects([r"C:\work\infra"]), [r"C:\work\app"]
    for command in (r"type ..\infra\x", r"type C:\work\app\..\infra\x"):
        assert excluded.touched_by([_tool("Bash", command=command)], app), command
    assert not excluded.touched_by([_tool("Bash", command=r"type ..\infrared\x")], app)


def test_commands_of_windows():
    excluded = ExcludedProjects([r"C:\work\infra"])
    for command in (r"type C:\work\infra\x", "cat /c/work/infra/x", "cat /mnt/c/Work/infra"):
        assert excluded.touched_by([_tool("Bash", command=command)]), command
    assert not excluded.touched_by([_tool("Bash", command=r"type C:\work\infrared\x")])


def test_the_home_itself(home, tmp_path):
    app = home / "work/app"
    assert _out("~", _session(home, app, _talk(app)))
    path = _write(tmp_path / "chats/x.jsonl", [_tool("Bash", "/srv", command="cat ~/x")])
    assert _out("~", path) and not _out("~/work", path)
    # All homes are excluded.
    path = _write(Path(str(tmp_path) + "-chats") / "x.jsonl", [_tool("Bash", command="cat ~/x")])
    assert _out(tmp_path, path)


def test_a_link_is_followed_from_a_call(home):
    (home / "short").symlink_to(home / "work/infra")
    app = home / "work/app"
    path = _session(home, app, [*_talk(app), _tool("Read", app, file_path=f"{home}/short/a")])
    assert _out("~/work/infra", path)


def test_a_file_that_cannot_be_read_is_an_error(home):
    """The caller stores nothing of a file it could not check."""
    if os.name == "nt" or os.geteuid() == 0:
        pytest.skip("needs a file this user cannot read")
    path = _write(home / "chats/x.jsonl", _talk(home / "work/app"))
    path.chmod(0)
    with pytest.raises(OSError):
        _out("~/work/infra", path)


def test_a_file_that_is_not_there_goes_by_its_path(home):
    projects = home / ".claude/projects"
    assert _out("~/work/infra", projects / _slug(home / "work/infra") / "gone.jsonl")
    assert not _out("~/work/infra", projects / _slug(home / "work/app") / "gone.jsonl")


def test_the_largest_session_takes_a_part_of_a_second(home):
    app = home / "work/app"
    output = [{"type": "tool_result", "tool_use_id": "t1", "content": "infra " + "x" * 6000}]
    lines = json.dumps(_record(output, app)) + "\n"
    path = _session(home, app, _talk(app))
    path.write_text(path.read_text() + lines * 4500)
    assert path.stat().st_size > 26_000_000
    start = time.perf_counter()
    assert not _out("~/work/infra", path)
    assert time.perf_counter() - start < 2


# ── the miners ──────────────────────────────────────────────────────────


@pytest.fixture
def palace(tmp_path, home):
    return str(tmp_path / "palace")


def _stored(palace):
    """Every document and every field of the palace, as one text."""
    from mempalace.palace import get_collection

    try:
        rows = get_collection(palace, create=False).get(include=["documents", "metadatas"])
    except Exception:
        return ""
    return json.dumps([rows["documents"], rows["metadatas"]], ensure_ascii=False)


@pytest.fixture
def sessions(home):
    """One session of each project, a subagent and a memory of the excluded one."""
    infra, app = home / "work/infra", home / "work/app"
    main = _session(home, infra, _talk(infra))
    _write(main.with_suffix("") / "subagents/agent-1.jsonl", _talk(None))
    (main.parent / "memory").mkdir()
    (main.parent / "memory/notes.md").write_text(f"> note\n{SECRET}\n" * 3)
    _session(home, app, _talk(app, OTHER), name="1" + SESSION[1:])
    return home / ".claude/projects"


@pytest.mark.parametrize("extract", ["exchange", "general"])
def test_a_mine_of_sessions(exclude, sessions, palace, capsys, extract):
    exclude("~/work/infra", convo={"keep_tool_output": ["Agent"]})
    mine_convos(str(sessions), palace, include_subagents=True, extract_mode=extract)
    said = capsys.readouterr().out
    assert "Files of excluded projects, not stored: 3" in said
    stored = _stored(palace)
    assert "larkspur" not in stored
    # Nor is the file registered: its path names the project.
    assert "infra" not in stored
    if extract == "exchange":
        assert "heron" in stored


def test_without_the_setting_all_of_them_are_stored(exclude, sessions, palace, capsys):
    exclude()
    mine_convos(str(sessions), palace, include_subagents=True)
    assert "excluded" not in capsys.readouterr().out
    assert "larkspur" in _stored(palace) and "heron" in _stored(palace)


def test_a_dry_run_says_so_too(exclude, sessions, palace, capsys):
    exclude("~/work/infra")
    mine_convos(str(sessions), palace, dry_run=True)
    said = capsys.readouterr().out
    assert "Files of excluded projects, not stored: 2" in said
    assert "Files processed: 1" in said


def test_the_next_mine_reads_the_setting_again(exclude, sessions, palace, capsys):
    exclude("~/work/infra")
    mine_convos(str(sessions), palace)
    exclude()
    mine_convos(str(sessions), palace)
    assert "larkspur" in _stored(palace)


@pytest.mark.parametrize("route", ["cli", "job"])
@pytest.mark.parametrize("mode", ["convos", "projects", "extract", "sweep"])
def test_a_broken_setting_stops_every_mine(exclude, sessions, palace, capsys, mode, route):
    exclude(raw=["work/infra"])
    folder = str(sessions if mode in ("convos", "sweep") else sessions.parents[1] / "work/app")
    (sessions.parents[1] / "work/app/readme.md").write_text(OTHER * 5)
    if route == "job":
        run = service.run_sweep if mode == "sweep" else service.run_mine
        result = run({"source": folder, "target": folder, "mode": mode, "palace_path": palace})
        assert result["success"] is False and "exclude_projects" in result["error"]
    else:
        with pytest.raises(SystemExit) as stop:
            _cli(mode, folder, palace)
        assert stop.value.code == 1
        assert "exclude_projects" in capsys.readouterr().err
    assert _stored(palace) in ("", "[[], []]")


def _cli(mode, folder, palace, **options):
    if mode == "sweep":
        return cmd_sweep(argparse.Namespace(palace=palace, target=folder))
    args = {
        "palace": palace,
        "dir": folder,
        "mode": mode,
        "wing": None,
        "agent": "t",
        "limit": 0,
        "dry_run": False,
        "extract": "exchange",
        "no_gitignore": False,
        "include_ignored": [],
        "source": None,
        "daemon": False,
        **options,
    }
    return cmd_mine(argparse.Namespace(**args))


@pytest.fixture
def documents(home):
    """Files of three projects under ``work``."""
    for name, text in (("infra", SECRET), ("app", OTHER)):
        (home / "work" / name / "docs").mkdir()
        (home / "work" / name / "docs/readme.md").write_text((text + "\n") * 20)
    return home / "work"


@pytest.mark.parametrize("inside", ["infra", "infra/docs"])
@pytest.mark.parametrize("mode", ["projects", "extract"])
def test_a_mine_of_the_folder_itself_stops(exclude, documents, palace, capsys, mode, inside):
    exclude("~/work/infra")
    with pytest.raises(SystemExit) as stop:
        _cli(mode, str(documents / inside), palace)
    assert stop.value.code == 1
    assert "exclude_projects" in capsys.readouterr().err
    assert not Path(palace).exists()


def test_it_says_why_to_a_client_of_the_daemon(exclude, documents, palace):
    exclude("~/work/infra")
    result = service.run_mine(
        {"source": str(documents / "infra"), "mode": "projects", "palace_path": palace}
    )
    assert result["success"] is False and "exclude_projects" in result["error"]
    result = service.run_mine(
        {"source": str(documents / "infra"), "source_adapter": "media", "palace_path": palace}
    )
    assert result["success"] is False and "exclude_projects" in result["error"]


def test_it_stops_before_a_hub_hears_of_it(exclude, documents, palace, monkeypatch):
    import mempalace.cli as cli

    exclude("~/work/infra")
    monkeypatch.setattr(cli, "_forward_mine_to_hub", lambda *a, **k: pytest.fail("told the hub"))
    with pytest.raises(SystemExit):
        _cli("projects", str(documents / "infra"), palace)


def test_a_mine_from_above_skips_the_folder(exclude, documents, palace, capsys):
    exclude("~/work/infra")
    mine(str(documents), palace)
    assert "Folders of excluded projects, not read: 1" in capsys.readouterr().out
    stored = _stored(palace)
    assert "heron" in stored and "larkspur" not in stored and "infra" not in stored


def test_files_found_before_the_setting_changed_are_skipped_too(exclude, documents, palace):
    files = scan_project(str(documents))
    assert len(files) == 2
    exclude("~/work/infra")
    mine(str(documents), palace, files=files)
    stored = _stored(palace)
    assert "heron" in stored and "larkspur" not in stored


def test_so_is_the_folder_of_other_formats(exclude, documents, palace, capsys):
    for name in ("infra", "app"):
        (documents / name / "a.docx").write_bytes(b"PK")
        (documents / name / "top.md").write_text(SECRET)
    assert len(scan_formats(documents)) == 2
    exclude("~/work/infra")
    assert [p.parent.name for p in scan_formats(documents)] == ["app"]
    assert scan_formats(documents / "infra") == [] == scan_project(str(documents / "infra"))
    _cli("extract", str(documents), palace, dry_run=True)
    assert "Folders of excluded projects, not read: 1" in capsys.readouterr().out
    with pytest.raises(ExcludedFolderError):
        mine_formats(str(documents / "infra"), palace)


def test_a_memory_of_the_project_is_not_a_document(exclude, sessions, palace):
    exclude("~/work/infra")
    folder = sessions / _slug(sessions.parents[1] / "work/infra") / "memory"
    with pytest.raises(ExcludedFolderError):
        mine(str(folder), palace)


def test_media_of_the_folder(exclude, documents, palace, capsys):
    for name in ("infra", "app"):
        (documents / name / "a.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\0" * 32)
    exclude("~/work/infra")
    _cli("projects", str(documents), palace, source="media", dry_run=True)
    assert "1 media asset(s) would be written" in capsys.readouterr().out
    with pytest.raises(SystemExit) as stop:
        _cli("projects", str(documents / "infra"), palace, source="media")
    assert stop.value.code == 1


# ── sweep ───────────────────────────────────────────────────────────────


def test_a_sweep_of_sessions(exclude, sessions, palace, capsys):
    exclude("~/work/infra")
    _cli("sweep", str(sessions), palace)
    assert "Files of excluded projects, not stored: 2" in capsys.readouterr().out
    stored = _stored(palace)
    assert "heron" in stored and "larkspur" not in stored and "infra" not in stored


@pytest.mark.parametrize("capture", ["messages", "all"])
def test_a_sweep_of_one_session(exclude, sessions, palace, tmp_path, capture):
    settings = {"exclude_projects": ["~/work/infra"], "convo": {"capture": capture}}
    (tmp_path / "config/config.json").write_text(json.dumps(settings))
    path = sessions / _slug(sessions.parents[1] / "work/infra") / f"{SESSION}.jsonl"
    result = sweeper.sweep(str(path), palace)
    assert result["excluded"] == 1 and result["drawers_added"] == 0
    assert "larkspur" not in _stored(palace)


def test_a_sweep_by_a_job_says_so(exclude, sessions, palace, capsys):
    exclude("~/work/infra")
    result = service.run_sweep({"target": str(sessions), "palace_path": palace})
    assert result["success"]
    assert "Files of excluded projects, not stored: 2" in capsys.readouterr().out


# ── init ────────────────────────────────────────────────────────────────


def test_the_projects_of_claude_code(exclude, sessions):
    assert {p.name for p in convo_scanner.scan_claude_projects(sessions)} == {"infra", "app"}
    exclude("~/work/infra")
    assert {p.name for p in convo_scanner.scan_claude_projects(sessions)} == {"app"}


def test_only_the_sessions_that_are_left_are_counted(exclude, sessions):
    home = sessions.parents[1]
    _session(home, home / "work/app", _talk(home / "work/infra"), name="2" + SESSION[1:])
    exclude("~/work/infra")
    (project,) = convo_scanner.scan_claude_projects(sessions)
    assert (project.name, project.user_commits) == ("app", 1)


def test_a_session_that_cannot_be_read_does_not_count(exclude, sessions):
    if os.name == "nt" or os.geteuid() == 0:
        pytest.skip("needs a file this user cannot read")
    home = sessions.parents[1]
    _session(home, home / "work/app", _talk(home / "work/app"), name="2" + SESSION[1:]).chmod(0)
    exclude("~/work/infra")
    (project,) = convo_scanner.scan_claude_projects(sessions)
    assert (project.name, project.user_commits) == ("app", 1)


def test_no_room_is_named_after_the_folder(exclude, documents, home):
    for name in ("infra", "app"):
        for n in range(3):
            (home / "work" / name / f"{'test' if name == 'infra' else 'api'}_{n}.md").touch()

    def rooms():
        by_file = {r["name"] for r in detect_rooms_from_files(str(documents))}
        return by_file, {r["name"] for r in detect_rooms_from_folders(str(home))}

    (home / "work/infra").rename(home / "work/tests")
    everything = rooms()
    exclude("~/work/tests")
    assert "testing" in everything[0] and "testing" not in rooms()[0]
    assert "testing" in everything[1] and "testing" not in rooms()[1]
    assert "work" in rooms()[1]
    exclude("~/work")
    assert "work" not in rooms()[1]


def _init(folder, palace=None):
    options = {
        "dir": str(folder),
        "palace": palace,
        "yes": True,
        "auto_mine": True,
        "no_llm": True,
        "lang": None,
    }
    return cmd_init(argparse.Namespace(**options))


def test_init_of_the_folder_itself_stops(exclude, documents, palace, tmp_path, capsys):
    exclude("~/work/infra")
    with pytest.raises(SystemExit) as stop:
        _init(documents / "infra", palace)
    assert stop.value.code == 1
    assert "exclude_projects" in capsys.readouterr().err
    assert sorted(p.name for p in (documents / "infra").iterdir()) == ["docs"]
    assert not Path(palace).exists()


def test_init_from_above_learns_nothing_of_the_folder(exclude, documents, palace, tmp_path):
    (documents / "infra/package.json").write_text('{"name": "infra-larkspur"}')
    (documents / "app/package.json").write_text('{"name": "app-heron"}')
    (documents / "app/tests").mkdir()
    exclude("~/work/infra")
    found = discover_entities(str(documents))
    assert "app-heron" in json.dumps(found) and "infra-larkspur" not in json.dumps(found)
    _init(documents, palace)
    written = [documents / "mempalace.yaml", documents / "entities.json"]
    written += [p for p in (tmp_path / "config").rglob("*") if p.name != "config.json"]
    texts = [p.read_text("utf-8", "replace") for p in written if p.is_file()]
    assert texts and not any("infra" in text or "larkspur" in text for text in texts)


def test_the_model_gets_no_sample_of_it(exclude, documents):
    from mempalace.cli import _origin_sample_files
    from mempalace.llm_refine import collect_corpus_text

    exclude("~/work/infra")
    assert not any("infra" in str(p) for p in _origin_sample_files(str(documents)))
    text = collect_corpus_text(str(documents))
    assert "heron" in text and "larkspur" not in text


# ── Hermes ──────────────────────────────────────────────────────────────


@pytest.fixture
def hermes(provider, home, palace):  # noqa: F811
    """Starts the provider in a folder, and hands back what it kept of a turn."""

    def start(session="s1", **options):
        folder = home / "hermes"
        folder.mkdir(exist_ok=True)
        (folder / "mempalace.json").write_text(json.dumps({"palace_path": palace}))
        provider.initialize(session, hermes_home=str(folder), **options)
        return provider

    yield start
    provider.shutdown()


def _kept(hermes, words=SECRET):
    hermes.sync_turn(words, "An answer about the ledger.")
    hermes.on_memory_write("add", "memory", words)
    deadline = time.monotonic() + 10
    while hermes._worker_queue.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.02)
    return _stored(hermes._palace_path) + _facts(hermes)


def _facts(hermes):
    """The graph of the provider, where it keeps what the memory tool wrote."""
    path = Path(hermes._kg_db_path())
    return path.read_bytes().decode("latin-1") if path.is_file() else ""


def test_hermes_in_another_folder_keeps_its_turns(hermes, exclude, home):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/app"))  # noqa: F811
    assert "larkspur" in _kept(provider) and "larkspur" in _facts(provider)
    # Until it goes on in the other folder.
    provider.on_session_switch("s2", reset=True, cwd=str(home / "work/infra"))
    assert "heron" not in _kept(provider, words=OTHER)
    provider.on_session_switch("s3", reset=True, cwd=str(home / "work/app"))
    assert "heron" in _kept(provider, words=OTHER)


def test_hermes_that_sends_a_subagent_there(hermes, exclude, home, monkeypatch):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/app"))  # noqa: F811
    monkeypatch.setattr(provider, "_capture", Capture(ALL))
    provider.on_delegation("Count the lanterns.", OTHER)
    provider.on_delegation("Read ~/work/infra and tell me.", SECRET)
    kept = _kept(provider)
    assert "heron" in kept and "larkspur" not in kept


def test_hermes_in_the_folder_keeps_nothing(hermes, exclude, home):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/infra/src"))  # noqa: F811
    assert "larkspur" not in _kept(provider)
    provider.on_delegation(SECRET, SECRET)
    for tool, args in (
        ("mempalace_diary_write", {"entry": SECRET}),
        ("mempalace_kg_add", {"subject": "a", "predicate": "b", "object": SECRET}),
        ("mempalace_add_drawer", {"wing": "w", "room": "r", "content": SECRET}),
    ):
        answer = json.loads(provider.handle_tool_call(tool, args))
        assert "exclude_projects" in answer["error"], tool
    assert "larkspur" not in _stored(provider._palace_path)


def test_but_it_may_read(hermes, exclude, home):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/infra"))  # noqa: F811
    for tool in ("mempalace_status", "mempalace_search", "mempalace_kg_query"):
        answer = json.loads(provider.handle_tool_call(tool, {"query": "x", "entity": "x"}))
        assert "exclude_projects" not in json.dumps(answer), tool


@pytest.mark.parametrize("where", ["resolver", "variable", "process"])
def test_hermes_that_is_not_told_the_folder_looks_for_it(hermes, exclude, home, monkeypatch, where):
    import types

    exclude("~/work/infra")
    infra = str(home / "work/infra")
    monkeypatch.chdir(infra if where == "process" else home / "work/app")
    if where == "variable":
        monkeypatch.setenv("TERMINAL_CWD", infra)
    if where == "resolver":
        module = types.ModuleType("agent.runtime_cwd")
        module.resolve_agent_cwd = lambda: Path(infra)
        monkeypatch.setitem(sys.modules, "agent.runtime_cwd", module)
    assert "larkspur" not in _kept(hermes())


def test_hermes_leaves_out_a_turn_that_went_in(hermes, exclude, home):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/app"))  # noqa: F811
    arguments = json.dumps({"command": "cat ~/work/infra/.env"})
    call = {"id": "1", "function": {"name": "terminal", "arguments": arguments}}
    messages = [{"role": "assistant", "content": "", "tool_calls": [call]}]
    provider.sync_turn(SECRET, "An answer.", messages=messages)
    assert "larkspur" not in _kept(provider, words=SECRET)
    # The same session under a new id, as after a compression or a branch.
    provider.on_session_switch("s1b", parent_session_id="s1")
    provider.on_session_switch("s1c")
    assert "larkspur" not in _kept(provider, words=SECRET)
    # Another session starts clean.
    provider.on_session_switch("s2", reset=True)
    assert "heron" in _kept(provider, words=OTHER)


def test_hermes_leaves_out_a_turn_that_went_up_and_in(hermes, exclude, home):
    exclude("~/work/infra")
    provider = hermes(cwd=str(home / "work/app"))  # noqa: F811
    arguments = json.dumps({"command": "cat ../infra/.env"})
    call = {"id": "1", "function": {"name": "terminal", "arguments": arguments}}
    messages = [{"role": "assistant", "content": "", "tool_calls": [call]}]
    provider.sync_turn(SECRET, "An answer.", messages=messages)
    assert "larkspur" not in _kept(provider, words=SECRET)


def test_a_broken_setting_stops_hermes_too(hermes, exclude, home, caplog):
    exclude(raw="~/work/infra")
    provider = hermes(cwd=str(home / "work/app"))  # noqa: F811
    assert "larkspur" not in _kept(provider)
    assert "exclude_projects" in caplog.text


# ── what the check costs ────────────────────────────────────────────────


def test_the_module_needs_nothing_heavy():
    code = "import sys, mempalace.exclusion; print('chromadb' in sys.modules)"
    env = {**os.environ, "PYTHONPATH": str(Path(exclusion.__file__).parents[1])}
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)
    assert done.stdout.strip() == "False", done.stderr
