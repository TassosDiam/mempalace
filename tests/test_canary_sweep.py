"""No fake secret fed into the palace is left in any file on disk.

Each case runs one way content enters the palace (a transcript mine, a project
mine, a group of MCP write tools, the session-end hook) under a fresh HOME, then
reads every file under that HOME, under the input folder and under the HOME
the suite set up in conftest, and looks for pieces of the fake secrets it fed
in. The sweep does not need to know which stores exist: a file that holds a
secret is found wherever it was written, including the ``-wal`` file of a
SQLite database.

With redaction turned off the same paths must leave the secrets on disk. That
proves the sweep can see them, so a clean sweep means something.

The fake secrets are random on every run and built at run time, so no file in
the repository holds one and no file another test left behind can match.
"""

from __future__ import annotations

import json
import os
import secrets
import string
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest

# The HOME conftest set up for the whole session. Some modules fix their paths
# under it at import time, so it is swept too.
_SESSION_HOME = os.environ.get("HOME", "")

_ALNUM = string.ascii_letters + string.digits
_UPPER_DIGITS = string.ascii_uppercase + string.digits


def _random(n: int, alphabet: str = _ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


@dataclass(frozen=True)
class Canary:
    name: str
    text: str
    # Random runs of the secret. A run, or a 10-character window of one, found
    # in any case means the secret leaked, even cut short or lower-cased.
    runs: tuple[str, ...]

    @property
    def needles(self) -> tuple[bytes, ...]:
        out = []
        for run in self.runs:
            for start in (0, (len(run) - 10) // 2, len(run) - 10):
                out.append(run[start : start + 10].lower().encode())
        return tuple(out)


def _make_canaries() -> dict[str, Canary]:
    github = _random(36)
    aws = _random(16, _UPPER_DIGITS)
    password = _random(24)
    # Lower case and digits only: no shape rule takes it, only its name does.
    loose = _random(24, string.ascii_lowercase + string.digits)
    # Exported to the process: no shape and no name beside it, so only its value is known.
    exported = _random(24, string.ascii_lowercase + string.digits)
    pem_lines = [_random(64) for _ in range(4)] + [_random(24)]
    pem = (
        "-----BEGIN OPENSSH "
        + "PRIVATE KEY-----\n"
        + "\n".join(pem_lines)
        + "\n-----END OPENSSH "
        + "PRIVATE KEY-----"
    )
    return {
        "github": Canary("github", "gh" + "p_" + github, (github,)),
        "aws": Canary("aws", "AK" + "IA" + aws, (aws,)),
        "assignment": Canary("assignment", "DB_PASSWORD=" + password, (password,)),
        "loose": Canary("loose", "password: " + loose, (loose,)),
        "pem": Canary("pem", pem, tuple(pem_lines)),
        "env": Canary("env", "the deploy ran with " + exported, (exported,)),
    }


@dataclass
class SweepEnv:
    root: Path
    home: Path
    inputs: Path
    config_dir: Path
    palace: Path
    canaries: dict[str, Canary] = field(repr=False)
    input_files: set[str] = field(default_factory=set, repr=False)

    def write_input(self, rel: str, text: str) -> Path:
        path = self.inputs / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.input_files.add(str(path))
        return path

    def all_secrets(self) -> str:
        return "\n".join(c.text for c in self.canaries.values())

    def sweep(self) -> list[tuple[str, str]]:
        """(file, canary name) for every file holding a piece of a canary."""
        roots = [self.home, self.inputs]
        if _SESSION_HOME and os.path.isdir(_SESSION_HOME):
            roots.append(Path(_SESSION_HOME))
        found = []
        for root in roots:
            for dirpath, _dirs, files in os.walk(root):
                for name in files:
                    path = os.path.join(dirpath, name)
                    if path in self.input_files:
                        continue
                    try:
                        with open(path, "rb") as fh:
                            data = fh.read().lower()
                    except OSError:
                        continue
                    for canary in self.canaries.values():
                        if any(n in data for n in canary.needles):
                            found.append((self._show(path), canary.name))
        return sorted(set(found))

    def _show(self, path: str) -> str:
        for label, root in (("HOME", self.home), ("inputs", self.inputs)):
            try:
                return f"{label}/{Path(path).relative_to(root).as_posix()}"
            except ValueError:
                pass
        return f"session-HOME/{Path(path).relative_to(_SESSION_HOME).as_posix()}"


def _make_env(tmp_path: Path, monkeypatch, *, redact: bool) -> SweepEnv:
    from mempalace import hooks_cli, mcp_server
    from mempalace.config import MempalaceConfig
    from mempalace.knowledge_graph import KnowledgeGraph

    home = tmp_path / "home"
    config_dir = home / ".mempalace"
    palace = config_dir / "palace"
    palace.mkdir(parents=True)
    (home / "tmp").mkdir()
    inputs = tmp_path / "inputs"
    inputs.mkdir()

    settings = {"palace_path": str(palace)}
    if not redact:
        settings["redact_secrets"] = False
    (config_dir / "config.json").write_text(json.dumps(settings), encoding="utf-8")

    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("TMPDIR", str(home / "tmp"))
    monkeypatch.setattr(tempfile, "tempdir", str(home / "tmp"))

    monkeypatch.setattr(hooks_cli, "PALACE_ROOT", config_dir)
    monkeypatch.setattr(hooks_cli, "STATE_DIR", config_dir / "hook_state")
    monkeypatch.setattr(hooks_cli, "_state_dir_initialized", False)

    config = MempalaceConfig(config_dir=str(config_dir))
    kg = KnowledgeGraph(db_path=str(palace / "knowledge_graph.sqlite3"))
    monkeypatch.setattr(mcp_server, "_config", config)
    monkeypatch.setattr(mcp_server, "_get_kg", lambda *a, **kw: kg)
    monkeypatch.setattr(mcp_server, "_taxonomy_cache", None)
    monkeypatch.setattr(mcp_server, "_taxonomy_cache_time", 0.0)
    monkeypatch.setattr(mcp_server, "_graph_rows_cache", None)
    from mempalace.palace_graph import invalidate_graph_cache

    invalidate_graph_cache()

    canaries = _make_canaries()
    monkeypatch.setenv("CANARY_DEPLOY_TOKEN", canaries["env"].runs[0])
    env = SweepEnv(tmp_path, home, inputs, config_dir, palace, canaries)
    env._kg = kg  # closed by the fixture
    return env


@pytest.fixture
def make_sweep_env(tmp_path, monkeypatch):
    made = []

    def make(*, redact: bool = True) -> SweepEnv:
        env = _make_env(tmp_path, monkeypatch, redact=redact)
        made.append(env)
        return env

    yield make
    for env in made:
        env._kg.close()


# ── Transcripts ───────────────────────────────────────────────────────────


def _user(content):
    return {"type": "user", "message": {"role": "user", "content": content}}


def _assistant(content):
    return {"type": "assistant", "message": {"role": "assistant", "content": content}}


def _claude_code_transcript(env: SweepEnv) -> str:
    c = env.canaries
    entries = [
        _user(f"Set up the deploy. My GitHub token is {c['github'].text} and nothing else."),
        _assistant(
            [
                {"type": "text", "text": "Let me read the environment file first."},
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "cat .env"}},
            ]
        ),
        _user(
            [
                {
                    "type": "tool_result",
                    "tool_use_id": "t1",
                    "content": (
                        f"{c['assignment'].text}\n"
                        f"AWS_ACCESS_KEY_ID={c['aws'].text}\n"
                        f"{c['pem'].text}\n"
                    ),
                }
            ]
        ),
        _assistant(
            [{"type": "text", "text": f"The file holds the key {c['aws'].text} and a deploy key."}]
        ),
        _user("Thanks, now write the deploy script for the staging host."),
        _assistant([{"type": "text", "text": "Writing the deploy script for staging now."}]),
    ]
    return "\n".join(json.dumps(e) for e in entries) + "\n"


# ── Ingest paths ──────────────────────────────────────────────────────────


def _run_convo_mine(env: SweepEnv) -> None:
    from mempalace.convo_miner import mine_convos

    env.write_input("convos/session.jsonl", _claude_code_transcript(env))
    mine_convos(str(env.inputs / "convos"), str(env.palace), wing="canary")


def _run_convo_mine_cut(env: SweepEnv) -> None:
    """A chat whose chunk boundary falls between a secret's name and its value."""
    from mempalace.config import MempalaceConfig
    from mempalace.convo_miner import mine_convos

    size = MempalaceConfig().chunk_size
    user = "> Where does the staging service read its database settings from?"
    name = " password:"
    # The splitter cuts after the last blank in the back half of a window. A run with no blank
    # up to the name puts that cut right after "password: ", ten characters before the limit.
    filler = "a1-" * size
    filler = filler[: size - 10 - len(user) - 1 - len(name)]
    value = env.canaries["loose"].runs[0]
    answer = f"{filler}{name} {value} and the rest of the answer explains the settings file."
    turns = [
        f"{user}\n{answer}\n",
        "> And who rotates it?\nThe platform team rotates it every quarter.\n",
        "> Anything else?\nNothing else needs to change for staging this week.\n",
    ]
    env.write_input("chats/chat.txt", "\n".join(turns))
    mine_convos(str(env.inputs / "chats"), str(env.palace), wing="canary")


def _run_project_mine(env: SweepEnv) -> None:
    from mempalace.miner import mine

    c = env.canaries
    env.write_input(
        "project/settings.yaml",
        "service:\n"
        f"  github_token: {c['github'].text}\n"
        f"  aws_access_key_id: {c['aws'].text}\n"
        "  region: eu-central-1\n",
    )
    env.write_input(
        "project/notes.md",
        "# Deploy notes\n\nThe staging host reads its settings from the environment.\n\n"
        f"```\n{c['assignment'].text}\n{c['pem'].text}\n```\n\n"
        "Rotate the deploy key after every release of the staging service.\n",
    )
    mine(str(env.inputs / "project"), str(env.palace), wing_override="canary")


def _call(name: str, arguments: dict) -> dict:
    from mempalace import mcp_server

    response = mcp_server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert "error" not in response, (name, response.get("error"))
    payload = json.loads(response["result"]["content"][0]["text"])
    assert not (isinstance(payload, dict) and payload.get("success") is False), (name, payload)
    return payload


def _run_mcp_drawers(env: SweepEnv) -> None:
    c = env.canaries
    added = _call(
        "mempalace_add_drawer",
        {"wing": "canary", "room": "deploy", "content": f"Deploy uses {c['github'].text} today."},
    )
    _call(
        "mempalace_update_drawer",
        {"drawer_id": added["drawer_id"], "content": f"Deploy now uses {c['aws'].text} instead."},
    )
    doomed = _call(
        "mempalace_add_drawer",
        {"wing": "canary", "room": "deploy", "content": f"Old staging notes: {c['pem'].text}"},
    )
    _call("mempalace_delete_drawer", {"drawer_id": doomed["drawer_id"]})
    _call(
        "mempalace_checkpoint",
        {
            "items": [
                {"wing": "canary", "room": "deploy", "content": f"Staging: {c['assignment'].text}"}
            ]
        },
    )
    _call("mempalace_check_duplicate", {"content": f"Deploy uses {c['github'].text} today."})
    _call("mempalace_search", {"query": f"which deploy uses {c['aws'].text}"})


def _run_mcp_diary(env: SweepEnv) -> None:
    _call(
        "mempalace_diary_write",
        {"agent_name": "claude", "entry": f"Configured the deploy with {env.all_secrets()}"},
    )


def _run_mcp_kg(env: SweepEnv) -> None:
    c = env.canaries
    _call(
        "mempalace_kg_add",
        {"subject": "staging deploy", "predicate": "uses_token", "object": c["github"].text},
    )
    _call(
        "mempalace_kg_supersede",
        {
            "subject": "staging deploy",
            "predicate": "uses_token",
            "old_object": c["github"].text,
            "new_object": c["aws"].text,
        },
    )
    _call(
        "mempalace_kg_add",
        {"subject": c["assignment"].text, "predicate": "configures", "object": "staging"},
    )
    _call(
        "mempalace_kg_invalidate",
        {"subject": c["assignment"].text, "predicate": "configures", "object": "staging"},
    )


def _run_mcp_tunnels(env: SweepEnv) -> None:
    _call(
        "mempalace_create_tunnel",
        {
            "source_wing": "canary",
            "source_room": "deploy",
            "target_wing": "infra",
            "target_room": "keys",
            "label": f"shares {env.canaries['github'].text}",
        },
    )


def _run_mcp_logstream(env: SweepEnv) -> None:
    c = env.canaries
    event = _call(
        "mempalace_event_append",
        {
            "type": "note",
            "stream": "project/canary",
            "room": "deploy",
            "from_agent": "claude",
            "topic": f"token {c['github'].text}",
            "body": f"Use {c['aws'].text} for the upload.",
        },
    )
    _call(
        "mempalace_event_ack",
        {"event_id": event["event"]["id"], "from_agent": "codex", "body": c["pem"].text},
    )
    _call(
        "mempalace_artifact_put",
        {"kind": "file", "content": c["assignment"].text, "created_by": "claude"},
    )
    _call(
        "mempalace_task_create",
        {
            "project": "canary",
            "from_agent": "claude",
            "to_agent": "codex",
            "goal": f"Rotate {c['github'].text}",
            "branch": "main",
            "base_commit": "0" * 40,
            "done": "the key is rotated",
        },
    )
    _call(
        "mempalace_patch_submit",
        {"content": f"+{c['assignment'].text}\n", "from_agent": "claude", "stream": "p/canary"},
    )


def _run_session_end_hook(env: SweepEnv) -> None:
    from mempalace import hooks_cli

    transcript = env.write_input(
        "hook/session.jsonl",
        "".join(
            json.dumps({"message": {"role": "user", "content": f"step {i}: {env.all_secrets()}"}})
            + "\n"
            for i in range(5)
        ),
    )
    spawned = []

    def fake_popen(cmd, **_kwargs):
        spawned.append(list(cmd))

        class _Proc:
            pid = os.getpid()

        return _Proc()

    with (
        patch("mempalace.hooks_cli._ingest_transcript"),
        patch("mempalace.hooks_cli._maybe_auto_ingest"),
        patch("mempalace.hooks_cli.subprocess.Popen", fake_popen),
    ):
        hooks_cli.hook_session_end(
            {"session_id": "canary", "transcript_path": str(transcript)}, "claude-code"
        )
        # The sweep runs while the detached child's payload is still on disk,
        # then once more after the child has filed it.
        payload_leaks = env.sweep()
        diary = [cmd for cmd in spawned if "run_detached_diary_checkpoint" in " ".join(cmd)]
        assert diary, spawned
        hooks_cli.run_detached_diary_checkpoint(diary[0][-1])
    env.payload_leaks = payload_leaks


PATHS = {
    "convo_mine": _run_convo_mine,
    "convo_mine_cut": _run_convo_mine_cut,
    "project_mine": _run_project_mine,
    "mcp_drawers": _run_mcp_drawers,
    "mcp_diary": _run_mcp_diary,
    "mcp_kg": _run_mcp_kg,
    "mcp_tunnels": _run_mcp_tunnels,
    "mcp_logstream": _run_mcp_logstream,
    "session_end_hook": _run_session_end_hook,
}


def _report(leaks) -> str:
    return "fake secrets left on disk (file, secret kind):\n" + "\n".join(
        f"  {path}: {name}" for path, name in leaks
    )


@pytest.mark.parametrize("path", list(PATHS))
def test_no_fake_secret_reaches_disk(path, make_sweep_env):
    env = make_sweep_env()
    PATHS[path](env)
    leaks = env.sweep() + getattr(env, "payload_leaks", [])
    assert not leaks, _report(leaks)


@pytest.mark.parametrize("path", list(PATHS))
def test_the_sweep_finds_the_secrets_with_redaction_off(path, make_sweep_env):
    env = make_sweep_env(redact=False)
    PATHS[path](env)
    leaks = env.sweep() + getattr(env, "payload_leaks", [])
    assert leaks, f"{path}: nothing found with redaction off, so the sweep proves nothing"


def test_the_exported_value_reaches_disk_with_redaction_off(make_sweep_env):
    # Only the environment gives this canary away, so the sweep must see it when nothing redacts.
    env = make_sweep_env(redact=False)
    PATHS["mcp_diary"](env)
    assert any(name == "env" for _file, name in env.sweep())


# ── Fail closed ───────────────────────────────────────────────────────────


def _break_the_detector(env: SweepEnv) -> None:
    settings = json.loads((env.config_dir / "config.json").read_text())
    settings["secret_patterns"] = ["("]  # does not compile
    (env.config_dir / "config.json").write_text(json.dumps(settings))


@pytest.mark.parametrize("path", list(PATHS))
def test_nothing_reaches_disk_when_the_detector_cannot_load(path, make_sweep_env):
    env = make_sweep_env()
    _break_the_detector(env)
    try:
        PATHS[path](env)
    except Exception:
        pass  # the write was refused; what matters is what reached the disk
    assert env.sweep() + getattr(env, "payload_leaks", []) == []


def test_the_hook_ends_normally_when_the_detector_cannot_load(make_sweep_env, monkeypatch, capsys):
    import io

    from mempalace import hooks_cli

    env = make_sweep_env()
    _break_the_detector(env)
    transcript = env.write_input(
        "hook/broken.jsonl",
        json.dumps({"message": {"role": "user", "content": f"deploy: {env.all_secrets()}"}}) + "\n",
    )
    stdin = json.dumps({"session_id": "broken", "transcript_path": str(transcript)})
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    with (
        patch("mempalace.hooks_cli._ingest_transcript"),
        patch("mempalace.hooks_cli._maybe_auto_ingest"),
    ):
        hooks_cli.run_hook("session-end", "claude-code")
    log = (env.config_dir / "hook_state" / "hook.log").read_text()
    assert "secret redaction is unavailable" in log
    assert env.sweep() == []
    assert "secret redaction" not in capsys.readouterr().out


def _crash_the_detector(monkeypatch) -> None:
    """The detector raises on any text, with the text in its message, as a bug in a rule would."""
    from mempalace import redact

    def fail(text, *args, **kwargs):
        raise ValueError(f"could not scan {text!r}")

    monkeypatch.setattr(redact, "redact", fail)


@pytest.mark.parametrize("path", list(PATHS))
def test_nothing_reaches_disk_when_the_detector_raises(path, make_sweep_env, monkeypatch):
    env = make_sweep_env()
    _crash_the_detector(monkeypatch)
    try:
        PATHS[path](env)
    except Exception:
        pass  # the write was refused; what matters is what reached the disk
    assert env.sweep() + getattr(env, "payload_leaks", []) == []


def test_the_hook_ends_normally_when_the_detector_raises(make_sweep_env, monkeypatch, capsys):
    import io

    from mempalace import hooks_cli

    env = make_sweep_env()
    _crash_the_detector(monkeypatch)
    transcript = env.write_input(
        "hook/crash.jsonl",
        json.dumps({"message": {"role": "user", "content": f"deploy: {env.all_secrets()}"}}) + "\n",
    )
    stdin = json.dumps({"session_id": "crash", "transcript_path": str(transcript)})
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    with (
        patch("mempalace.hooks_cli._ingest_transcript"),
        patch("mempalace.hooks_cli._maybe_auto_ingest"),
    ):
        hooks_cli.run_hook("session-end", "claude-code")
    log = (env.config_dir / "hook_state" / "hook.log").read_text()
    assert "the secret detector raised ValueError; nothing saved" in log
    assert "config.json" not in log and "could not scan" not in log
    assert env.sweep() == []
    assert "secret detector" not in capsys.readouterr().out
