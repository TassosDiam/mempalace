"""The Cursor hooks save without a word: when they do, what they store, and when they still ask.

``mempalace`` is a stand-in here that notes how it was called and answers what the test says. The rest
of the contract of the hooks is in ``test_cursor_hooks_shell.py``.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mempalace.palace import mine_palace_lock

HOOKS = Path(__file__).resolve().parent.parent / "hooks" / "cursor"
COMMON = HOOKS / "lib" / "common.sh"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="bash hook scripts are POSIX-only")

STORED = "  + [   1/   1] c1.jsonl +2\n  Drawers filed: 2"
UNKNOWN = "  Files of unknown format, not stored: 1\n  Drawers filed: 0"
EXCLUDED = "  Files of excluded projects, not stored: 1\n  Drawers filed: 0"
BUSY = "mempalace: palace /p is held by pid 7; wait for it to finish or stop the holder before retrying"

NEVER = [{"MEMPAL_CURSOR_SILENT": v} for v in ("1", "true", "yes", "on")] + [
    {"MEMPAL_VERBOSE": v} for v in ("false", "0", "no", "off")
]
ALWAYS = [{"MEMPAL_CURSOR_SILENT": v} for v in ("0", "false", "no", "off")] + [
    {"MEMPAL_VERBOSE": v} for v in ("true", "1", "yes", "on")
]


def _named(settings):
    return [pytest.param(s, id=" ".join(f"{k}={v}" for k, v in s.items())) for s in settings]


class Cursor:
    """One conversation, the hooks that run in it and the stand-ins on their PATH."""

    def __init__(self, base: Path):
        self.home, self.bin, self.state = base / "home", base / "bin", base / "state"
        self.calls, self.pauses = base / "calls.txt", base / "pauses.txt"
        self.workspace, self.running = "/srv/My-Shop", []
        self.transcript = base / "projects/srv-My-Shop/agent-transcripts/c1/c1.jsonl"
        self.transcript.parent.mkdir(parents=True)
        self.transcript.write_text("{}\n")
        self.home.mkdir()
        self.bin.mkdir()
        # A path without ``mempalace``, whatever is installed where the tests run.
        for tool in "bash cat chmod cut date dirname find grep head mkdir mv rm sed tr".split():
            found = next(p for d in ("/usr/bin", "/bin") if (p := Path(d) / tool).exists())
            (self.bin / tool).symlink_to(found)
        self._script("sleep", f'echo "$1" >> "{self.pauses}"')
        # One that only reads the input: with ``mempalace`` in it, that one would run.
        self._script("python-of-the-hooks", f'exec "{sys.executable}" -S "$@"')
        self.answers()

    def _script(self, name, body):
        (self.bin / name).write_text(f"#!/bin/bash\n{body}\n")
        (self.bin / name).chmod(0o755)

    def answers(self, *answers, before=""):
        """What the mines say and exit with, in turn. The last one is for all that follow."""
        folder = self.bin.parent / "answers"
        folder.mkdir(exist_ok=True)
        answers = answers or ((STORED, 0),)
        for n, (text, code) in enumerate(answers, 1):
            (folder / f"{n}.txt").write_text(text + "\n")
            (folder / f"{n}.code").write_text(str(code))
        self.calls.unlink(missing_ok=True)
        self._script(
            "mempalace",
            f'echo "start $*" >> "{self.calls}"\n'
            f'n=$(grep -c "^start" "{self.calls}"); [ "$n" -le {len(answers)} ] || n={len(answers)}\n'
            f'{before}\ncat "{folder}/$n.txt"\n'
            f'echo "end $*" >> "{self.calls}"\nexit "$(cat "{folder}/$n.code")"',
        )

    def run(self, name, env=None, **fields):
        payload = {
            "conversation_id": "c1",
            "transcript_path": str(self.transcript),
            "workspace_roots": [self.workspace],
            **fields,
        }
        end, held = os.pipe()
        self.running.append(end)
        done = subprocess.run(
            [self.bin / "bash", HOOKS / f"mempal_{name}_hook_cursor.sh"],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=30,
            pass_fds=[held],
            env={
                "HOME": str(self.home),
                "PATH": str(self.bin),
                "MEMPAL_PYTHON": str(self.bin / "python-of-the-hooks"),
                "MEMPAL_STATE_DIR": str(self.state),
                **(env or {}),
            },
        )
        os.close(held)
        assert done.returncode == 0 and done.stderr == ""
        return json.loads(done.stdout)

    def stop(self, env=None, **fields):
        """A turn is over. Waits until the save it started, if any, is over too."""
        said = self.run("save", env, **{"loop_count": 0, "status": "completed", **fields})
        self.settle()
        return said

    def turns(self, number, conv="c1"):
        """As if so many turns were over."""
        self.state.mkdir(exist_ok=True)
        (self.state / f"cursor_{conv}.count").write_text(str(number))

    def settle(self):
        """Every process the hooks started is over: they held the other end of these pipes."""
        while self.running:
            end = self.running.pop()
            assert select.select([end], [], [], 20)[0], "a save of the hook did not end"
            os.close(end)

    @property
    def mines(self):
        """How each mine was called, less what they all have: they go the way of the other hooks."""
        lines = self.calls.read_text().splitlines() if self.calls.exists() else []
        started = [line[len("start ") :] for line in lines if line.startswith("start ")]
        assert all(line.startswith("mine --hook-routing ") for line in started)
        return [line.replace(" --hook-routing", "", 1) for line in started]

    @property
    def log(self):
        return (self.state / "cursor_hook.log").read_text()

    def asked(self, *args, **fields):
        said = self.stop(*args, **fields)
        assert said == {} or list(said) == ["followup_message"]
        return bool(said)


@pytest.fixture
def cursor(tmp_path):
    return Cursor(tmp_path)


# ── what a default install does ─────────────────────────────────────────


def test_a_turn_is_stored_without_a_word(cursor):
    assert cursor.stop() == {}
    assert cursor.mines == [f"mine {cursor.transcript} --mode convos --wing my_shop"]
    assert "Drawers filed: 2" in cursor.log


def test_every_turn_is_and_nobody_is_ever_asked(cursor):
    """No event says for certain that a conversation is over, and many end long before 15 turns."""
    assert [cursor.asked() for _ in range(16)] == [False] * 16
    assert len(cursor.mines) == 16


def test_it_goes_to_the_wing_the_next_session_is_told_to_search(cursor):
    cursor.stop()
    context = cursor.run("wake")["additional_context"]
    wing = cursor.mines[0].rpartition("--wing ")[2]
    assert f"wing={wing}," in context


def test_the_interval_makes_it_save_less_often(cursor):
    for _ in range(7):
        assert cursor.stop({"MEMPAL_SAVE_INTERVAL": "3"}) == {}
    assert len(cursor.mines) == 2


@pytest.mark.parametrize("value", ["", "0", "00", "often", "-2"])
def test_an_interval_that_is_no_number_is_no_interval(cursor, value):
    cursor.stop({"MEMPAL_SAVE_INTERVAL": value})
    assert len(cursor.mines) == 1


def test_the_agent_does_not_wait_for_the_mine(cursor, tmp_path):
    """Cursor reads the answer to its end, so the mine must not hold it open either."""
    release = tmp_path / "release"
    os.mkfifo(release)
    held = os.open(release, os.O_RDWR)
    cursor.answers(before=f'head -n 1 "{release}" >/dev/null')
    assert cursor.run("save", loop_count=0) == {}  # would time out
    assert "end" not in (cursor.calls.read_text() if cursor.calls.exists() else "")
    os.write(held, b"go\n")
    cursor.settle()
    os.close(held)
    assert "end" in cursor.calls.read_text()


def test_an_interval_may_start_with_a_zero(cursor):
    cursor.turns(6)
    for _ in range(2):
        cursor.stop({"MEMPAL_SAVE_INTERVAL": "08"})
    assert len(cursor.mines) == 1


# ── a conversation that cannot be stored ────────────────────────────────


def _no_program(cursor):
    (cursor.bin / "mempalace").unlink()


def _no_file(cursor):
    cursor.transcript.unlink()


@pytest.mark.parametrize("said", ["", "Usage: mempalace [command]"])
def test_a_mine_that_does_not_say_what_it_stored(cursor, said):
    """The exit code alone does not tell that there was one."""
    cursor.answers((said, 0))
    cursor.stop()
    assert "did not say what it stored" in cursor.log


def test_the_program_may_be_in_the_python_of_the_hooks_alone(cursor):
    """An install in an environment of its own, which is not on the PATH."""
    program = cursor.bin / "mempalace"
    program.rename(cursor.bin / "installed")
    cursor._script(
        "python-of-the-hooks",
        'case "$2" in\n'
        '*"import mempalace") exit 0 ;;\n'
        f'*run_module*) shift 2; exec "{cursor.bin}/installed" "$@" ;;\n'
        "esac\n"
        f'exec "{sys.executable}" -S "$@"',
    )
    assert cursor.stop() == {}
    assert cursor.mines == [f"mine {cursor.transcript} --mode convos --wing my_shop"]
    assert "Drawers filed: 2" in cursor.log


CANNOT = [
    pytest.param(_no_program, {}, "not on PATH", id="no program"),
    pytest.param(_no_file, {}, "no such transcript", id="no file"),
    pytest.param(lambda c: None, {"transcript_path": None}, "no transcript", id="switched off"),
    pytest.param(lambda c: None, {"transcript_path": "/x/notes.txt"}, "invalid", id="no jsonl"),
]


@pytest.mark.parametrize("break_it, fields, reason", CANNOT)
def test_then_the_agent_is_asked_as_before(cursor, break_it, fields, reason):
    break_it(cursor)
    cursor.turns(13)
    assert [cursor.asked(**fields) for _ in range(3)] == [False, True, False]
    assert cursor.mines == []
    assert reason in cursor.log


@pytest.mark.parametrize("answer", [(UNKNOWN, 0), ("Traceback", 1)], ids=["unknown", "failed"])
def test_a_mine_that_stored_nothing_is_found_out_by_the_next_turn(cursor, answer):
    env = {"MEMPAL_SAVE_INTERVAL": "1"}
    cursor.answers(answer, answer, (STORED, 0))
    assert not cursor.asked(env)
    assert "not stored" in cursor.log
    assert cursor.asked(env)
    assert cursor.asked(env)  # this one's mine stores it
    assert not cursor.asked(env)


def test_what_one_conversation_cannot_says_nothing_of_another(cursor):
    env = {"MEMPAL_SAVE_INTERVAL": "1"}
    cursor.answers((UNKNOWN, 0))
    cursor.stop(env)
    assert not cursor.asked(env, conversation_id="c2")


def test_nor_is_the_agent_asked_for_an_excluded_project(cursor):
    """The mine may see what the hook did not. The agent must not store it in its place."""
    env = {"MEMPAL_SAVE_INTERVAL": "1"}
    cursor.answers((EXCLUDED, 0))
    assert [cursor.asked(env) for _ in range(3)] == [False] * 3


@pytest.mark.parametrize("env", _named(NEVER))
@pytest.mark.parametrize("break_it, fields, reason", CANNOT)
def test_who_asked_for_silence_gets_it_always(cursor, env, break_it, fields, reason):
    break_it(cursor)
    assert not cursor.asked({"MEMPAL_SAVE_INTERVAL": "1", **env}, **fields)
    assert reason in cursor.log


def test_and_when_the_mine_stored_nothing(cursor):
    env = {"MEMPAL_SAVE_INTERVAL": "1", "MEMPAL_CURSOR_SILENT": "1"}
    cursor.answers((UNKNOWN, 0))
    assert [cursor.asked(env) for _ in range(3)] == [False] * 3


# ── the agent asked to save, by choice ──────────────────────────────────


@pytest.mark.parametrize("env", _named(ALWAYS))
def test_it_asks_every_15_turns_and_stores_every_turn(cursor, env):
    cursor.turns(13)
    assert [cursor.asked(env) for _ in range(3)] == [False, True, False]
    assert len(cursor.mines) == 3


def test_the_interval_is_for_both(cursor):
    env = {"MEMPAL_VERBOSE": "true", "MEMPAL_SAVE_INTERVAL": "2"}
    assert [cursor.asked(env) for _ in range(4)] == [False, True, False, True]
    assert len(cursor.mines) == 2


@pytest.mark.parametrize(
    "env",
    [
        {"MEMPAL_CURSOR_SILENT": "1", "MEMPAL_VERBOSE": "true"},
        {"MEMPAL_CURSOR_SILENT": "0", "MEMPAL_VERBOSE": "false"},
    ],
    ids=["silent wins", "not verbose wins"],
)
def test_of_two_that_disagree_the_silent_one_counts(cursor, env):
    assert not cursor.asked({"MEMPAL_SAVE_INTERVAL": "1", **env})


@pytest.mark.parametrize("value", [False, True, None])
def test_the_setting_of_the_other_agents_counts_too(cursor, value):
    """``hooks.silent_save``, which ``mempalace_hook_settings`` writes."""
    folder = cursor.home / ".mempalace"
    folder.mkdir()
    settings = {"hooks": {} if value is None else {"silent_save": value}}
    (folder / "config.json").write_text(json.dumps(settings))
    env = {"MEMPAL_SAVE_INTERVAL": "1"}
    assert cursor.asked(env) is (value is False)
    assert not cursor.asked({**env, "MEMPAL_CURSOR_SILENT": "1"})


# ── another writer has the palace ───────────────────────────────────────


def test_it_waits_for_its_turn(cursor):
    cursor.answers((BUSY, 1), (BUSY, 1), (STORED, 0))
    cursor.stop()
    assert len(cursor.mines) == 3
    first, second = map(int, cursor.pauses.read_text().split())
    assert 2 <= first < 4 <= second < 8
    # Waiting is not failing.
    assert not cursor.asked({"MEMPAL_SAVE_INTERVAL": "1"})


def test_not_for_ever(cursor):
    cursor.answers((BUSY, 1))
    cursor.stop()
    pauses = [int(p) for p in cursor.pauses.read_text().split()]
    assert len(cursor.mines) == len(pauses) + 1 and 400 < sum(pauses) < 1000
    assert "still busy" in cursor.log
    assert not cursor.asked({"MEMPAL_SAVE_INTERVAL": "1"})


def test_two_that_meet_at_the_lock_do_not_keep_meeting(cursor):
    cursor.answers((BUSY, 1))
    waits = set()
    for n in range(4):
        cursor.stop(conversation_id=f"c{n}")
        waits.add(tuple(cursor.pauses.read_text().split()))
        cursor.pauses.unlink()
    assert len(waits) == 4


@pytest.mark.parametrize("interval, later, mines", [("1", 2, 1), ("3", 5, 9), ("3", 6, 1)])
def test_a_later_save_takes_over(cursor, interval, later, mines):
    """Of a file the last mine reads all, so the ones that still wait have nothing to add."""
    cursor.answers((BUSY, 1))
    cursor.turns(int(interval) - 1)
    cursor._script("sleep", f'printf {later} > "{cursor.state}/cursor_c1.count"')
    cursor.stop({"MEMPAL_SAVE_INTERVAL": interval})
    assert len(cursor.mines) == mines


def test_what_mempalace_says_when_it_is_busy(tmp_path):
    """The words the hooks look for are those of the lock itself."""
    palace = tmp_path / "palace"
    code = f"from mempalace.palace import mine_palace_lock as m\nwith m({str(palace)!r}): pass"
    with mine_palace_lock(str(palace)):
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.returncode
    check = '. "$1"; mempal_says_busy "$2" && echo busy'
    env = {**os.environ, "HOME": str(tmp_path), "MEMPAL_STATE_DIR": str(tmp_path / "state")}
    said = subprocess.run(
        ["bash", "-c", check, "bash", COMMON, done.stderr], capture_output=True, text=True, env=env
    )
    assert said.stdout == "busy\n"


# ── before a compaction ─────────────────────────────────────────────────


def test_a_compaction_stores_the_conversation_first(cursor):
    said = cursor.run("precompact")["user_message"]
    assert cursor.mines == [f"mine {cursor.transcript} --mode convos --wing my_shop"]
    assert "before compaction" in said and "nudge" not in said


@pytest.mark.parametrize("answer", [(BUSY, 1), ("Traceback", 1), (UNKNOWN, 0)])
def test_and_says_so_if_it_did_not(cursor, answer):
    cursor.answers(answer)
    said = cursor.run("precompact")["user_message"]
    assert "not saved" in said and "cursor_hook.log" in said
    assert len(cursor.mines) == 1  # Cursor waits for this one


@pytest.mark.parametrize("break_it, fields, reason", CANNOT)
def test_nor_when_there_is_nothing_to_store_it_with(cursor, break_it, fields, reason):
    break_it(cursor)
    assert "not saved" in cursor.run("precompact", **fields)["user_message"]
    assert reason in cursor.log


def test_it_tells_of_the_question_to_who_wants_it(cursor):
    said = cursor.run("precompact", {"MEMPAL_VERBOSE": "true"})["user_message"]
    assert "nudge" in said


def test_the_turn_after_it_saves_whatever_the_interval(cursor):
    env = {"MEMPAL_SAVE_INTERVAL": "1000"}
    cursor.run("precompact", env)
    assert not cursor.asked(env) and len(cursor.mines) == 2
    assert not cursor.asked(env) and len(cursor.mines) == 2


def test_and_asks_if_the_conversation_is_not_stored(cursor):
    env = {"MEMPAL_SAVE_INTERVAL": "1000"}
    cursor.answers((UNKNOWN, 0))
    cursor.run("precompact", env)
    assert cursor.asked(env) and not cursor.asked(env)


# ── MEMPAL_DIR ──────────────────────────────────────────────────────────


def test_the_folder_is_mined_every_15_turns_after_the_conversation(cursor, tmp_path):
    """One after the other: the palace takes one writer at a time and refuses the second."""
    folder = tmp_path / "notes"
    folder.mkdir()
    cursor.turns(13)
    for _ in range(2):
        cursor.stop({"MEMPAL_DIR": str(folder)})
    assert len(cursor.mines) == 3
    last = [line.split()[0] for line in cursor.calls.read_text().splitlines()[-4:]]
    assert last == ["start", "end", "start", "end"]
    assert cursor.mines[-1] == f"mine {folder} --mode projects"


def test_the_folder_does_not_need_a_transcript(cursor, tmp_path):
    env = {"MEMPAL_DIR": str(tmp_path), "MEMPAL_SAVE_INTERVAL": "1"}
    cursor.stop(env, transcript_path=None)
    assert cursor.mines == [f"mine {tmp_path} --mode projects"]


# ── what is left behind ─────────────────────────────────────────────────


def test_the_note_of_a_conversation_not_stored_is_private_and_swept(cursor):
    cursor.answers((UNKNOWN, 0))
    cursor.stop()
    (note,) = cursor.state.glob("cursor_c1.unsaved")
    assert note.stat().st_mode & 0o777 == 0o600
    old = time.time() - 40 * 86400
    os.utime(note, (old, old))
    (cursor.state / "cursor_last_sweep").unlink()
    cursor.stop(conversation_id="c2")
    assert not note.exists()
