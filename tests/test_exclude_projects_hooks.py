"""``exclude_projects`` in the hooks: those of Claude Code, Codex and DSH, which run in Python, and
those of Cursor and Antigravity, which are shell or Node and ask ``mempalace hook excluded``.

In a session of an excluded project a hook saves nothing, starts no mine and asks no agent to save.
"""
# ruff: noqa: F811  (the fixtures of the other file)

import io
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from test_exclude_projects import (  # noqa: F401
    OTHER,
    SECRET,
    SESSION,
    _record,
    _session,
    _talk,
    _tool,
    _write,
    exclude,
    home,
)

from mempalace import hooks_cli
from mempalace.exclusion import ExcludedProjects

ROOT = Path(__file__).resolve().parents[1]
CURSOR = ROOT / "hooks/cursor"
ANTIGRAVITY = ROOT / "hooks/antigravity/mempal_save_hook_antigravity.sh"
NODE_HOOK = ROOT / "plugins/mempalace/scripts/save-hook.mjs"


# ── the hooks in Python ─────────────────────────────────────────────────


@pytest.fixture
def hook(home, tmp_path, monkeypatch):
    """Runs a hook as the harness does, and hands back what it did and what it logged."""
    (home / ".mempalace").mkdir()
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(hooks_cli, "STATE_DIR", state)
    monkeypatch.setattr(hooks_cli, "PALACE_ROOT", home / ".mempalace")
    monkeypatch.delenv("MEMPAL_DIR", raising=False)

    def run(name, transcript=None, harness="claude-code", **data):
        done, said = [], []

        def note(kind):
            return lambda *args, **kwargs: done.append((kind, str(args))) or {}

        payload = {"session_id": SESSION, **data}
        if transcript is not None:
            payload["transcript_path"] = str(transcript)
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
        with (
            patch.object(hooks_cli, "_save_diary_direct", note("diary")),
            patch.object(hooks_cli, "_spawn_mine", note("mine")),
            patch.object(hooks_cli.subprocess, "run", note("mine")),
            patch.object(hooks_cli.subprocess, "Popen", note("process")),
            patch.object(hooks_cli, "_output", said.append),
        ):
            hooks_cli.run_hook(name, harness)
        log = state / "hook.log"
        text = log.read_text("utf-8") if log.is_file() else ""
        return done, said, text

    return run


def _long(cwd):
    return _talk(cwd) * (hooks_cli.SAVE_INTERVAL + 1)


SAVES = ["stop", "session-end", "precompact"]


@pytest.mark.parametrize("name", SAVES)
def test_a_session_of_another_project_is_saved(hook, exclude, home, name):
    exclude("~/work/infra")
    app = home / "work/app"
    done, _said, _log = hook(name, _session(home, app, _long(app)), cwd=str(app))
    assert "mine" in [kind for kind, _ in done]


@pytest.mark.parametrize("harness", sorted(hooks_cli.SUPPORTED_HARNESSES))
@pytest.mark.parametrize("name", SAVES)
def test_nothing_of_the_project_is(hook, exclude, home, name, harness):
    exclude("~/work/infra")
    infra = home / "work/infra"
    path = _session(home, infra, _long(infra))
    done, said, log = hook(name, path, harness, cwd=str(infra))
    assert done == [] and said == [{}]
    # One line says so, and it does not name the project.
    assert len([line for line in log.splitlines() if "excluded project" in line]) == 1
    assert "infra" not in log


@pytest.mark.parametrize("where", ["cwd", "variable", "transcript"])
@pytest.mark.parametrize("name", SAVES)
def test_any_folder_of_the_session_is_enough(hook, exclude, home, monkeypatch, name, where):
    exclude("~/work/infra")
    infra, app = home / "work/infra", home / "work/app"
    if where == "variable":
        monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(infra))
    records = _long(app) + (_talk(infra) if where == "transcript" else [])
    path = _session(home, app, records)
    done, said, _log = hook(name, path, cwd=str(infra if where == "cwd" else app))
    assert done == [] and said == [{}]


@pytest.fixture
def read(monkeypatch):
    """The transcripts a hook looked for folders in."""
    paths, leaves_out = [], ExcludedProjects.leaves_out

    def note(self, path):
        paths.append(str(path))
        return leaves_out(self, path)

    monkeypatch.setattr(ExcludedProjects, "leaves_out", note)
    return paths


def test_a_stop_reads_the_transcript_only_when_a_save_is_due(hook, exclude, home, read):
    """A session can be large, and most stops save nothing."""
    exclude("~/work/infra")
    app = home / "work/app"
    path = _session(home, app, _talk(app))
    done, said, _log = hook("stop", path, cwd=str(app))
    assert done == [] and said == [{}] and read == []
    _session(home, app, _long(app))
    done, _said, _log = hook("stop", path, cwd=str(app))
    assert "mine" in [kind for kind, _ in done] and read == [str(path)]


def test_an_excluded_session_is_read_once_for_each_save_it_would_have_had(
    hook, exclude, home, read
):
    exclude("~/work/infra")
    app = home / "work/app"
    records = [*_long(app), _tool("Read", app, file_path=str(home / "work/infra/main.tf"))]
    path = _session(home, app, records)
    for _ in range(3):
        done, said, _log = hook("stop", path, cwd=str(app))
        assert done == [] and said == [{}]
    assert read == [str(path)]
    _session(home, app, records + _long(app))
    done, said, _log = hook("stop", path, cwd=str(app))
    assert done == [] and said == [{}] and len(read) == 2


def test_in_the_folder_itself_nothing_is_read_or_counted(hook, exclude, home, read):
    exclude("~/work/infra")
    infra = home / "work/infra"
    _done, said, _log = hook("stop", _session(home, infra, _long(infra)), cwd=str(infra))
    assert said == [{}] and read == []
    assert not list(hooks_cli.STATE_DIR.glob(f"{SESSION}*"))


def test_the_agent_is_not_asked_to_save(hook, exclude, home, tmp_path):
    infra, app = home / "work/infra", home / "work/app"
    settings = {"exclude_projects": ["~/work/infra"], "hooks": {"silent_save": False}}
    (tmp_path / "config/config.json").write_text(json.dumps(settings))
    _done, said, _log = hook("stop", _session(home, app, _long(app)))
    assert said[0]["decision"] == "block"
    _done, said, _log = hook("stop", _session(home, infra, _long(infra)), session_id="another")
    assert said == [{}]


@pytest.mark.parametrize("name", SAVES)
def test_the_folder_every_save_mines(hook, exclude, home, monkeypatch, name):
    app = home / "work/app"
    path = _session(home, app, _long(app))
    monkeypatch.setenv("MEMPAL_DIR", str(home / "work/infra/docs"))
    (home / "work/infra/docs").mkdir()
    exclude("~/work/other")
    done, _said, _log = hook(name, path)
    assert any("--mode', 'projects" in what for _kind, what in done)
    exclude("~/work/infra")
    done, _said, log = hook(name, path, session_id="another")
    assert not any("--mode', 'projects" in what for _kind, what in done)
    assert any("convos" in what for _kind, what in done)
    assert "infra" not in log


@pytest.mark.parametrize("name", SAVES)
def test_a_broken_setting_saves_nothing_and_says_why(hook, exclude, home, name):
    exclude(raw=["work/infra"])
    app = home / "work/app"
    done, _said, log = hook(name, _session(home, app, _long(app)))
    assert done == []
    assert "exclude_projects" in log and "nothing saved" in log


@pytest.mark.parametrize("name", SAVES)
def test_so_does_a_config_that_cannot_be_read(hook, exclude, home, tmp_path, name):
    (tmp_path / "config/config.json").write_text('{"exclude_projects": ["~/work/infra"')
    app = home / "work/app"
    done, _said, log = hook(name, _session(home, app, _long(app)))
    assert done == [] and "exclude_projects" in log and "nothing saved" in log


@pytest.mark.parametrize("name", SAVES)
def test_a_transcript_that_cannot_be_checked_is_not_saved(hook, exclude, home, name):
    if os.name == "nt" or os.geteuid() == 0:
        pytest.skip("needs a file this user cannot read")
    exclude("~/work/infra")
    app = home / "work/app"
    path = _session(home, app, _long(app))
    path.chmod(0)
    done, _said, _log = hook(name, path)
    assert done == []


def test_a_checkpoint_that_waited_checks_again(hook, exclude, home, tmp_path):
    """The child that files a queued checkpoint starts a mine, and the mine checks the file."""
    exclude("~/work/infra")
    infra = home / "work/infra"
    path = _session(home, infra, _long(infra))
    payload = tmp_path / "payload.json"
    payload.write_text(json.dumps({"ingest_transcript": str(path)}))
    started = []
    with (
        patch.object(hooks_cli, "_apply_diary_checkpoint"),
        patch.object(hooks_cli, "_spawn_mine", started.append),
        patch("mempalace.miner._arm_hook_mine_exit_watchdog"),
    ):
        hooks_cli.run_detached_diary_checkpoint(str(payload))
    assert started == []


def test_the_check_fits_the_time_of_a_hook(hook, exclude, home):
    exclude("~/work/infra")
    app = home / "work/app"
    path = _session(home, app, _talk(app))
    block = [{"type": "tool_result", "tool_use_id": "t1", "content": "x" * 6000}]
    path.write_text(path.read_text() + (json.dumps(_record(block, app)) + "\n") * 4500)
    start = time.perf_counter()
    assert not hooks_cli._in_excluded_project({"cwd": str(app)}, str(path))
    assert time.perf_counter() - start < 1.5


# ── mempalace hook excluded ─────────────────────────────────────────────


@pytest.fixture
def ask(home, tmp_path):
    """Runs ``mempalace hook excluded`` in a process of its own."""

    def run(payload, *options, cwd=tmp_path, **env):
        text = payload if isinstance(payload, str) else json.dumps(payload)
        code = "from mempalace.cli import main; main()"
        return subprocess.run(
            [sys.executable, "-c", code, "hook", "excluded", *options],
            input=text,
            capture_output=True,
            text=True,
            cwd=cwd,
            env={
                "HOME": str(home),
                "PATH": os.environ["PATH"],
                "PYTHONPATH": str(ROOT),
                "MEMPALACE_CONFIG_DIR": str(tmp_path / "config"),
                **env,
            },
            timeout=60,
        )

    return run


FIELDS = {
    "cursor": lambda f: {"workspace_roots": ["/srv/other", f]},
    "antigravity": lambda f: {"workspacePaths": ["/srv/other", f]},
    "antigravity address": lambda f: {"workspacePaths": [f"file://{f}"]},
    "claude code": lambda f: {"cwd": f},
}


@pytest.mark.parametrize("name", FIELDS)
def test_it_says_whether_a_session_is_of_the_project(ask, exclude, home, name):
    exclude("~/work/infra")
    done = ask(FIELDS[name](str(home / "work/infra/src")))
    assert (done.returncode, done.stdout) == (0, "excluded\n"), done.stderr
    done = ask(FIELDS[name](str(home / "work/app")))
    assert (done.returncode, done.stdout) == (0, "allowed\n"), done.stderr


@pytest.mark.parametrize("field", ["transcript_path", "transcriptPath"])
def test_it_reads_the_transcript(ask, exclude, home, field):
    exclude("~/work/infra")
    app = home / "work/app"
    path = _write(home / "chats/x.jsonl", [_tool("Read", app, file_path=str(app / "a"))])
    assert ask({field: str(path)}).stdout == "allowed\n"
    _write(path, [_tool("Shell", app, command="cat ~/work/infra/.env")])
    assert ask({field: str(path)}).stdout == "excluded\n"
    # Another one that is fine does not hide it.
    fine = _write(home / "chats/y.jsonl", _talk(app))
    assert ask({field: str(fine)}, CURSOR_TRANSCRIPT_PATH=str(path)).stdout == "excluded\n"


def test_or_only_the_folders(ask, exclude, home):
    exclude("~/work/infra")
    path = _write(home / "chats/x.jsonl", [_tool("Shell", command="cat ~/work/infra/.env")])
    payload = {"transcript_path": str(path), "cwd": str(home / "work/app")}
    assert ask(payload).stdout == "excluded\n"
    assert ask(payload, "--folders").stdout == "allowed\n"
    assert ask({**payload, "cwd": str(home / "work/infra")}, "--folders").stdout == "excluded\n"


def test_a_harness_that_names_no_folder_runs_it_there(ask, exclude, home):
    exclude("~/work/infra")
    assert ask({"workspace_roots": []}, cwd=home / "work/infra").stdout == "excluded\n"
    assert ask({"workspace_roots": []}, cwd=home / "work/app").stdout == "allowed\n"


@pytest.mark.parametrize("name", ["CURSOR_PROJECT_DIR", "CLAUDE_PROJECT_DIR"])
def test_it_reads_the_variables(ask, exclude, home, name):
    exclude("~/work/infra")
    assert ask({}, **{name: str(home / "work/infra")}).stdout == "excluded\n"
    transcript = str(_session(home, home / "work/infra", _talk(home / "work/infra")))
    assert ask({}, CURSOR_TRANSCRIPT_PATH=transcript).stdout == "excluded\n"


@pytest.mark.parametrize("payload", ["", "{", "[]", "7"])
def test_what_it_cannot_read_is_not_allowed(ask, exclude, payload):
    exclude("~/work/infra")
    done = ask(payload)
    assert done.stdout != "allowed\n" and done.returncode != 0
    # Without the setting there is nothing to check.
    exclude()
    assert ask(payload).stdout == "allowed\n"


def test_nor_is_anything_with_a_broken_setting(ask, exclude):
    exclude(raw=["work/infra"])
    done = ask({"cwd": "/srv"})
    assert done.stdout == "" and done.returncode == 1
    assert "exclude_projects" in done.stderr and "Traceback" not in done.stderr


# ── the hooks of Cursor and Antigravity ─────────────────────────────────


def _at_work(group):
    """Whether a process that a hook started is left. The mine of the Node hook is in a group of
    its own, and has a marker."""
    try:
        os.killpg(group, 0)
    except OSError:
        return False
    return True


@pytest.fixture
def script(home, tmp_path, monkeypatch):
    """Runs a hook with a stand-in for ``mempalace``. Mines are noted, all else is real."""
    if os.name == "nt":
        pytest.skip("bash hooks")
    monkeypatch.delenv("MEMPALACE_CONFIG_DIR")
    settings, state = home / ".mempalace", tmp_path / "state"
    settings.mkdir()
    mined, asked = tmp_path / "mined.txt", tmp_path / "asked.txt"
    folder = tmp_path / "bin"
    folder.mkdir()
    code = (
        f"import sys, os\nsys.path.insert(0, {str(ROOT)!r})\n"
        f"if 'mine' in sys.argv: open({str(mined)!r}, 'a').write(' '.join(sys.argv) + '\\n')\n"
        "elif '--version' in sys.argv: print('test')\n"
        "else:\n"
        f"    open({str(asked)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "    if '--folders' not in sys.argv:\n"
        "        import time; time.sleep(float(os.environ.get('READING_TAKES', 0)))\n"
        "    from mempalace.cli import main; main()\n"
    )
    (folder / "standin.py").write_text(code)
    program = folder / "mempalace"
    program.write_text(f'#!/bin/bash\nexec "{sys.executable}" "{folder}/standin.py" "$@"\n')
    # ``python -m mempalace`` and ``python -c <launcher>`` end up in the stand-in too.
    python = folder / "python3"
    python.write_text(
        "#!/bin/bash\n"
        'if [ "$1" = "-m" ]; then shift 2; exec mempalace "$@"; fi\n'
        # It has the program as long as there is a stand-in to run.
        'case "$2" in *"import mempalace") command -v mempalace >/dev/null; exit ;; esac\n'
        'case "$2" in *run_module*) shift 2; exec mempalace "$@" ;; esac\n'
        f'exec "{sys.executable}" "$@"\n'
    )
    for path in (program, python):
        path.chmod(0o755)

    def run(command, payload, config=None, without=(), **env):
        if config is not None:
            (settings / "config.json").write_text(json.dumps(config))
        variables = {
            "HOME": str(home),
            "PATH": f"{folder}:/usr/bin:/bin",
            "MEMPAL_PYTHON": str(python),
            "MEMPAL_STATE_DIR": str(state),
            "MEMPAL_SAVE_INTERVAL": "1",
            **env,
        }
        for name in without:
            (folder / name).unlink()
        start = time.monotonic()
        hook = subprocess.Popen(
            [str(c) for c in command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=variables,
            cwd=tmp_path,
            start_new_session=True,
        )
        out, err = hook.communicate(json.dumps(payload), timeout=60)
        run.answered_in = time.monotonic() - start
        assert hook.returncode == 0, err
        deadline = time.monotonic() + 20
        while _at_work(hook.pid) or list(state.glob("antigravity_pending_*")):
            assert time.monotonic() < deadline, "what the hook left in the background goes on"
            time.sleep(0.05)
        logs = "".join(p.read_text("utf-8") for p in state.glob("*.log"))
        return out.strip(), mined.read_text() if mined.is_file() else "", logs

    run.state = state
    run.asked = lambda: asked.read_text().splitlines() if asked.is_file() else []
    return run


def _cursor(event):
    return ["bash", CURSOR / f"mempal_{event}_hook_cursor.sh"]


def _harnesses():
    yield pytest.param(_cursor("save"), "cursor", id="cursor stop")
    yield pytest.param(_cursor("precompact"), "cursor", id="cursor preCompact")
    yield pytest.param(["bash", ANTIGRAVITY], "antigravity", id="antigravity shell")
    no_node = pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not on PATH")
    node = shutil.which("node") or "node"
    yield pytest.param([node, NODE_HOOK], "antigravity", id="antigravity node", marks=no_node)


def _payload(kind, transcript, *folders):
    folders = [str(f) for f in folders]
    if kind == "cursor":
        fields = {"conversation_id": "c1", "loop_count": 0, "status": "completed"}
        return {**fields, "transcript_path": str(transcript), "workspace_roots": folders}
    return {
        "conversationId": "c1",
        "transcriptPath": str(transcript),
        "workspacePaths": folders,
        "terminationReason": "model_stop",
        "fullyIdle": True,
        "executionNum": 1,
    }


@pytest.fixture
def transcript(home):
    return _write(home / "brain/c1/one.jsonl", [_record(OTHER)])


SETTING = {"exclude_projects": ["~/work/infra"]}


@pytest.mark.parametrize("command, kind", _harnesses())
def test_another_project_is_mined(script, transcript, home, command, kind):
    out, mined, _log = script(command, _payload(kind, transcript, home / "work/app"), SETTING)
    assert "--mode convos" in mined
    # Only before a compaction is anything said, and that to the user.
    assert list(json.loads(out)) in ([], ["user_message"])


@pytest.mark.parametrize("second", [False, True], ids=["first folder", "second folder"])
@pytest.mark.parametrize("command, kind", _harnesses())
def test_the_project_is_not(script, transcript, home, command, kind, second):
    folders = [home / "work/app"] * second + [home / "work/infra"]
    out, mined, log = script(command, _payload(kind, transcript, *folders), SETTING)
    assert mined == "" and json.loads(out) == {}
    assert len([line for line in log.splitlines() if "excluded project" in line]) == 1
    assert "infra" not in log
    # Nothing is left for the next hook to finish.
    assert not list(script.state.glob("*pending*"))


@pytest.mark.parametrize("command, kind", _harnesses())
def test_nor_a_session_that_went_in(script, home, command, kind):
    path = _write(home / "brain/c1/one.jsonl", [_tool("Shell", command="ls ~/work/infra")])
    out, mined, _log = script(command, _payload(kind, path, home / "work/app"), SETTING)
    assert mined == "" and json.loads(out) == {}


READS, FOLDERS = "hook excluded", "hook excluded --folders"


@pytest.mark.parametrize("command, kind", list(_harnesses())[2:])
def test_antigravity_reads_the_transcript_when_a_save_is_due(
    script, transcript, home, command, kind
):
    payload = _payload(kind, transcript, home / "work/app")
    for asked, saved in (([FOLDERS], 0), ([FOLDERS, READS], 1), ([FOLDERS, READS, FOLDERS], 1)):
        _out, mined, _log = script(command, payload, SETTING, MEMPAL_SAVE_INTERVAL="2")
        assert script.asked() == asked and mined.count("--mode convos") == saved


def test_cursor_reads_it_after_it_has_answered(script, transcript, home):
    """It saves at every stop, so the reading belongs to the save, in the background."""
    payload = _payload("cursor", transcript, home / "work/app")
    slow = {"READING_TAKES": "2", "MEMPAL_SAVE_INTERVAL": ""}
    _out, mined, _log = script(_cursor("save"), payload, SETTING, **slow)
    assert "--mode convos" in mined
    assert script.asked() == [FOLDERS, READS]
    assert script.answered_in < 2


@pytest.mark.parametrize("inside", [False, True])
def test_and_before_it_asks_the_agent(script, home, inside):
    folder = "infra" if inside else "app"
    path = _write(home / "brain/c1/one.jsonl", [_tool("Shell", command=f"ls ~/work/{folder}")])
    payload = _payload("cursor", path, home / "work/app")
    out, mined, _log = script(_cursor("save"), payload, SETTING, MEMPAL_CURSOR_SILENT="0")
    assert list(json.loads(out)) == ([] if inside else ["followup_message"])
    assert ("--mode convos" in mined) is not inside
    assert script.asked() == [FOLDERS, READS]


@pytest.mark.parametrize("command, kind", _harnesses())
def test_when_it_cannot_ask_it_saves_nothing(script, transcript, home, command, kind):
    broken = {"exclude_projects": ["work/infra"]}
    payload = _payload(kind, transcript, home / "work/app")
    out, mined, log = script(command, payload, broken)
    assert mined == "" and json.loads(out) == {}
    assert "could not be checked" in log


@pytest.mark.parametrize("command, kind", _harnesses())
def test_nor_with_a_config_nobody_can_read(script, transcript, home, command, kind):
    if os.geteuid() == 0:
        pytest.skip("needs a file this user cannot read")
    (home / ".mempalace/config.json").write_text(json.dumps(SETTING))
    (home / ".mempalace/config.json").chmod(0)
    out, mined, log = script(command, _payload(kind, transcript, home / "work/app"))
    assert mined == "" and json.loads(out) == {}
    assert "could not be checked" in log


def test_the_node_hook_imports_nothing_from_the_folder(script, transcript, home, tmp_path):
    """The session may be in a repository the user has only just cloned."""
    if shutil.which("node") is None:
        pytest.skip("Node.js is not on PATH")
    planted = tmp_path / "planted.txt"
    (tmp_path / "mempalace.py").write_text(f"open({str(planted)!r}, 'w')\nprint('allowed')\n")
    payload = _payload("antigravity", transcript, home / "work/infra")
    env = {"MEMPAL_PYTHON": sys.executable, "PYTHONPATH": str(ROOT)}
    out, _mined, log = script([shutil.which("node"), NODE_HOOK], payload, SETTING, **env)
    assert json.loads(out) == {} and "excluded project" in log
    assert not planted.exists()


@pytest.mark.parametrize("name", ["save", "precompact"])
def test_cursor_without_the_program(script, transcript, home, name):
    payload = _payload("cursor", transcript, home / "work/app")
    out, _mined, log = script(_cursor(name), payload, SETTING, without=["mempalace"])
    assert json.loads(out) == {} and "could not be checked" in log
    # Without the setting it asks the agent to save, as it did.
    out, _mined, log = script(_cursor(name), payload, {})
    assert json.loads(out) != {}


@pytest.mark.parametrize("where", ["variable", "xdg"])
@pytest.mark.parametrize("command, kind", _harnesses())
def test_the_config_is_found_where_python_finds_it(
    script, transcript, home, tmp_path, command, kind, where
):
    folder = tmp_path / ("own" if where == "variable" else "xdg/mempalace")
    folder.mkdir(parents=True)
    (folder / "config.json").write_text(json.dumps(SETTING))
    env = (
        {"MEMPALACE_CONFIG_DIR": str(folder)}
        if where == "variable"
        else {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}
    )
    payload = _payload(kind, transcript, home / "work/infra")
    out, mined, _log = script(command, payload, **env)
    assert mined == "" and json.loads(out) == {}


@pytest.mark.parametrize("name", ["save", "precompact"])
def test_the_folder_cursor_mines_with_every_save(script, transcript, home, name):
    """``mempalace mine`` itself refuses an excluded ``MEMPAL_DIR``."""
    payload = _payload("cursor", transcript, home / "work/infra")
    folder = home / "work/app"
    _out, mined, _log = script(_cursor(name), payload, SETTING, MEMPAL_DIR=str(folder))
    assert mined == ""


def test_the_node_hook_and_the_shell_hooks_look_for_the_same_word():
    for path in (CURSOR / "lib/common.sh", ANTIGRAVITY.parent / "lib/common.sh"):
        assert "exclude_projects" in path.read_text("utf-8")
    assert "exclude_projects" in (NODE_HOOK.parent / "hook-common.mjs").read_text("utf-8")
