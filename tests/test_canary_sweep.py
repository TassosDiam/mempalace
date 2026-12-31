"""No fake secret fed into the palace is left in any file on disk.

Each case runs one way content enters the palace (the miners, the MCP write
tools, the hooks, the daemon, a hub, the Hermes provider, a source adapter, an
older knowledge graph, a peer) under a fresh HOME, then reads every file under that HOME, under the input
folder and under the HOME the suite set up in conftest, and looks for pieces of
the fake secrets it fed in. The sweep does not need to know which stores exist:
a file that holds a secret is found wherever it was written, including the
``-wal`` file of a SQLite database. What leaves the process (a hub, a peer, a
model, an embedding endpoint) is written to a file under HOME by a stand-in, so
the same sweep reads it, even text that is sent and never stored, such as a
search query.

A path that starts a child process (the hooks) has the child's command held and
run in this process, in the order the children would have run.

With redaction turned off the same paths must leave the secrets on disk. That
proves the sweep can see them, so a clean sweep means something.

The fake secrets are random on every run and built at run time, so no file in
the repository holds one and no file another test left behind can match.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import string
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from _mcp_server_helpers import _keep_server_command_line_state

from mempalace import embedding as _embedding
from mempalace.backends import chroma as _chroma, embedding_wrapper as _embedding_wrapper

# The HOME conftest set up for the whole session. Some modules fix their paths
# under it at import time, so it is swept too.
_SESSION_HOME = os.environ.get("HOME", "")

# The real embedding hooks, read at import, before conftest puts its stable test
# function in their place for every test. The path that sends text to an embedding
# endpoint puts them back.
_REAL_EMBEDDING_HOOKS = (
    (_embedding, "get_embedding_function", _embedding.get_embedding_function),
    (
        _chroma.ChromaBackend,
        "_resolve_embedding_function",
        _chroma.ChromaBackend.__dict__["_resolve_embedding_function"],
    ),
    (_embedding_wrapper, "_embed_texts", _embedding_wrapper._embed_texts),
)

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
    monkeypatch: Any = field(default=None, repr=False)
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

    # With the output of tools, so the detector meets every secret a transcript can hold.
    settings = {"palace_path": str(palace), "convo": {"capture": "all"}}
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
    monkeypatch.setattr(hooks_cli, "_MINE_PID_DIR", config_dir / "hook_state" / "mine_pids")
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
    # The daemon, the CLI and Hermes point the server at their palace for the rest of the process.
    _keep_server_command_line_state(monkeypatch)

    canaries = _make_canaries()
    monkeypatch.setenv("CANARY_DEPLOY_TOKEN", canaries["env"].runs[0])
    env = SweepEnv(tmp_path, home, inputs, config_dir, palace, canaries, monkeypatch)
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


def _cli(*argv: str) -> None:
    """Run ``mempalace <argv>`` in this process, as the console script would."""
    from mempalace.cli import main

    # main() drops PYTHONPATH from the environment; the rest of the session keeps it.
    with patch.object(sys, "argv", ["mempalace", *argv]), patch.dict(os.environ):
        try:
            main()
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise AssertionError(f"mempalace {argv[0]} exited with {exc.code}") from None


def _project_files(env: SweepEnv, rel: str) -> Path:
    """A small project whose settings and notes hold every canary."""
    c = env.canaries
    env.write_input(
        f"{rel}/settings.yaml",
        "service:\n"
        f"  github_token: {c['github'].text}\n"
        f"  aws_access_key_id: {c['aws'].text}\n"
        "  region: eu-central-1\n",
    )
    env.write_input(
        f"{rel}/notes.md",
        "# Deploy notes\n\nAlice Johnson and Bob Stone run the Orion deploy. "
        "Alice Johnson said the staging host reads its settings from the environment.\n\n"
        f"```\n{c['assignment'].text}\n{c['loose'].text}\n{c['pem'].text}\n```\n\n"
        "Rotate the deploy key after every release of the staging service.\n",
    )
    return env.inputs / rel


def _run_format_mine(env: SweepEnv) -> None:
    """An office document. Its converter is a stand-in: the optional readers are not installed."""
    from mempalace import format_miner

    c = env.canaries
    filler = "Rotate the deploy key after every release of the staging service. " * 8
    env.write_input(
        "formats/handover.docx",
        "Handover notes for the staging deploy.\n\n"
        f"{c['assignment'].text}\nGITHUB_TOKEN={c['github'].text}\n{c['pem'].text}\n\n{filler}",
    )
    with patch.object(
        format_miner,
        "_extract_via_markitdown",
        lambda path: Path(path).read_text(encoding="utf-8"),
    ):
        format_miner.mine_formats(str(env.inputs / "formats"), str(env.palace), wing="canary")


def _run_diary_ingest(env: SweepEnv) -> None:
    from mempalace.diary_ingest import ingest_diaries

    c = env.canaries
    env.write_input(
        "diary/2026-12-18.md",
        "# 2026-12-18\n\n## Deploy\n\n"
        + "Worked on the staging deploy all morning. " * 4
        + f"\n\nThe token was {c['github'].text} and the env had {c['assignment'].text}.\n\n"
        + f"{c['pem'].text}\n",
    )
    ingest_diaries(str(env.inputs / "diary"), str(env.palace), wing="canary")


def _run_sweeper(env: SweepEnv) -> None:
    from mempalace.sweeper import sweep

    records = []
    for i, line in enumerate(_claude_code_transcript(env).splitlines()):
        record = json.loads(line)
        record.update(
            uuid=f"00000000-0000-4000-8000-{i:012d}",
            timestamp=f"2026-12-18T10:00:{i:02d}Z",
            sessionId="canary",
        )
        records.append(json.dumps(record))
    path = env.write_input("sweep/session.jsonl", "\n".join(records) + "\n")
    sweep(str(path), str(env.palace))


def _run_source_adapter(env: SweepEnv) -> None:
    """A third-party source adapter run by ``mempalace mine --source``."""
    from mempalace.sources import (
        AdapterSchema,
        BaseSourceAdapter,
        DrawerRecord,
        register,
        unregister,
    )

    c = env.canaries

    class CanaryAdapter(BaseSourceAdapter):
        name = "canary"
        adapter_version = "1.0.0"

        @classmethod
        def egress_targets(cls):
            return ()

        def ingest(self, *, source, palace):
            palace.knowledge_graph.add_triple("staging deploy", "uses_token", c["github"].text)
            yield DrawerRecord(
                content=f"Ticket: rotate the deploy key.\n{c['assignment'].text}\n{c['pem'].text}",
                source_file="canary://tickets/1",
                metadata={"title": f"key {c['aws'].text}"},
            )

        def describe_schema(self):
            return AdapterSchema(version="1.0", fields={})

    register("canary", CanaryAdapter)
    try:
        _cli("mine", str(env.inputs), "--source", "canary", "--wing", "canary")
    finally:
        unregister("canary")


def _run_daemon_queue(env: SweepEnv) -> None:
    """Jobs a palace daemon takes from its queue and runs.

    They arrive unredacted, as from a client that skipped the MCP gate, so the
    daemon's own queue and the tools it runs are what keep the secrets out.
    """
    from mempalace import daemon

    c = env.canaries
    transcript = env.write_input("daemon/session.jsonl", _claude_code_transcript(env))
    runtime = daemon.DaemonRuntime(str(env.palace))
    store = runtime.store
    jobs = [
        store.enqueue(
            "mcp_tool",
            {
                "name": "mempalace_add_drawer",
                "arguments": {
                    "wing": "canary",
                    "room": "deploy",
                    "content": f"Deploy uses {c['github'].text} today.",
                },
            },
        ),
        store.enqueue(
            "mcp_tool",
            {
                "name": "mempalace_kg_add",
                "arguments": {
                    "subject": "staging deploy",
                    "predicate": "uses_key",
                    "object": c["aws"].text,
                },
            },
        ),
        store.enqueue(
            "diary_write",
            {"agent_name": "claude", "entry": f"Configured the deploy with {env.all_secrets()}"},
        ),
        # What a hook submits when the daemon owns the palace.
        store.enqueue("mine", {"source": str(transcript), "mode": "convos", "wing": "canary"}),
    ]
    runtime.start_worker()
    try:
        deadline = time.monotonic() + 120
        while any(store.get(job.id).state not in daemon.TERMINAL_STATES for job in jobs):
            assert time.monotonic() < deadline, "the daemon did not finish its jobs"
            time.sleep(0.05)
        states = [store.get(job.id).state for job in jobs]
        assert states == ["succeeded"] * len(jobs), states
    finally:
        runtime.shutdown_event.set()
        runtime.worker_wake.set()
        runtime.worker_thread.join(timeout=30)


def _run_hub_forward(env: SweepEnv) -> None:
    """A live hub serving the palace, reached by the hook's diary checkpoint and the stdio proxy.

    The hub is a stand-in that appends every request it receives to a file of
    its own, as the real one stores what it is sent.
    """
    from mempalace import hooks_cli, mcp_proxy, server_registry
    from tests._hub_fakes import LISTENER_KEY, ProvingHub

    c = env.canaries
    received = env.home / "hub-host" / "received.jsonl"
    received.parent.mkdir()
    tool_result = {"success": True, "entry_id": "diary_canary"}
    reply = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": json.dumps(tool_result)}]},
        }
    ).encode()

    def answer(_token, body):
        with open(received, "ab") as fh:
            fh.write(body + b"\n")
        return 200, reply

    hub = ProvingHub(answer)
    try:
        path = server_registry.write_serverinfo(
            str(env.palace),
            host="127.0.0.1",
            port=hub.port,
            scheme="http",
            read_only=False,
            listener_key=LISTENER_KEY,
        )
        # A client never dials a record with its own pid: that is the hub itself.
        record = json.loads(Path(path).read_text())
        record["pid"] = os.getppid()
        Path(path).write_text(json.dumps(record))

        hooks_cli._apply_diary_checkpoint(
            {
                "entry": f"Checkpoint: {env.all_secrets()}",
                "agent_name": "claude",
                "wing": "canary",
                "session_id": "hub",
            }
        )
        mcp_proxy._handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "mempalace_add_drawer",
                    "arguments": {
                        "wing": "canary",
                        "room": "deploy",
                        "content": f"Deploy uses {c['github'].text} and {c['aws'].text}.",
                    },
                },
            },
            str(env.palace),
            mcp_proxy._LocalServer(),
        )
        # Both went to the hub; neither was written here instead.
        assert len(received.read_bytes().splitlines()) == 2
    finally:
        hub.stop()


class _HeldSubprocess:
    """``subprocess`` as the hook module sees it: the processes it starts are only recorded.

    Only the hook module's own name is replaced, so a child run here (a mine and
    its integrity check) still starts real processes.
    """

    def __init__(self):
        self.spawned: list[list[str]] = []

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def Popen(self, cmd, **_kwargs):
        self.spawned.append(list(cmd))
        return type("_Proc", (), {"pid": os.getpid()})()

    def run(self, cmd, **_kwargs):
        self.spawned.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0)


@contextlib.contextmanager
def _held_children():
    """Hold every process a hook starts; ``_run_held`` runs them here, in order."""
    held = _HeldSubprocess()
    with patch("mempalace.hooks_cli.subprocess", held):
        yield held.spawned


def _run_held(spawned: list[list[str]]) -> list[str]:
    """Run the held children, and those they start, in order; name each one that ran."""
    from mempalace import hooks_cli

    ran = []
    while spawned:
        cmd = spawned.pop(0)
        if "run_detached_diary_checkpoint" in cmd[2]:
            ran.append("checkpoint")
            hooks_cli.run_detached_diary_checkpoint(cmd[-1])
        else:
            assert cmd[2] == hooks_cli._SAFE_MAIN, cmd[:3]
            ran.append(f"mine --mode {cmd[cmd.index('--mode') + 1]}")
            _cli(*cmd[3:])
    return ran


def _hook_transcript(env: SweepEnv, rel: str) -> Path:
    """A Claude Code session long enough for the Stop hook to save it."""
    from mempalace import hooks_cli

    c = env.canaries
    asks = [c["github"].text, c["assignment"].text, f"the key {c['aws'].text}", c["pem"].text]
    lines = _claude_code_transcript(env).splitlines()
    for i in range(hooks_cli.SAVE_INTERVAL):
        lines.append(json.dumps(_user(f"Step {i}: run the deploy with {asks[i % len(asks)]}.")))
        lines.append(json.dumps(_assistant([{"type": "text", "text": f"Step {i} is done."}])))
    return env.write_input(rel, "\n".join(lines) + "\n")


def _run_stop_hook(env: SweepEnv) -> None:
    """The Stop hook: its checkpoint, the transcript mine and the MEMPAL_DIR mine it starts."""
    from mempalace import hooks_cli

    transcript = _hook_transcript(env, "hook/stop.jsonl")
    project = _project_files(env, "mempal_dir")
    with patch.dict(os.environ, {"MEMPAL_DIR": str(project)}), _held_children() as spawned:
        hooks_cli.hook_stop(
            {"session_id": "canary-stop", "transcript_path": str(transcript)}, "claude-code"
        )
        # The checkpoint payload waits on disk for its child: sweep it before the child files it.
        env.payload_leaks = env.sweep()
        ran = _run_held(spawned)
    assert sorted(ran) == ["checkpoint", "mine --mode convos", "mine --mode projects"], ran


def _run_precompact_hook(env: SweepEnv) -> None:
    """The PreCompact hook: the transcript mine it starts and its synchronous MEMPAL_DIR mine."""
    from mempalace import hooks_cli

    transcript = _hook_transcript(env, "hook/precompact.jsonl")
    project = _project_files(env, "mempal_dir")
    with patch.dict(os.environ, {"MEMPAL_DIR": str(project)}), _held_children() as spawned:
        hooks_cli.hook_precompact(
            {"session_id": "canary-precompact", "transcript_path": str(transcript)},
            "claude-code",
        )
        ran = _run_held(spawned)
    assert sorted(ran) == ["mine --mode convos", "mine --mode projects"], ran


def _codex_message(role: str, text: str) -> str:
    kind = "input_text" if role == "user" else "output_text"
    payload = {"type": "message", "role": role, "content": [{"type": kind, "text": text}]}
    return json.dumps({"type": "response_item", "payload": payload})


def _run_codex_stop_hook(env: SweepEnv) -> None:
    """The Stop hook on a Codex session whose turns are only ``response_item`` records. What was
    asked is cut short for the checkpoint, and each cut falls inside a secret."""
    from mempalace import hooks_cli

    c = env.canaries
    fill = "Deploy the staging service again and tell me when the whole release is done"
    asks = []
    for secret in (c["github"], c["aws"], c["loose"]):
        # The checkpoint takes 80 characters of a message, here with the first ten of the value:
        # enough to find, too few for a rule.
        start = 80 - 10 - secret.text.index(secret.runs[0])
        asks.append(f"{fill[: start - 1]} {secret.text} please.")
    lines = [json.dumps({"type": "session_meta", "payload": {"id": "canary-codex"}})]
    for i in range(hooks_cli.SAVE_INTERVAL + 1):
        lines.append(_codex_message("user", asks[i % len(asks)]))
        lines.append(_codex_message("assistant", f"Step {i} ran with {c['assignment'].text}."))
    transcript = env.write_input("hook/rollout-canary.jsonl", "\n".join(lines) + "\n")
    with _held_children() as spawned:
        hooks_cli.hook_stop(
            {"session_id": "canary-codex", "transcript_path": str(transcript)}, "codex"
        )
        env.payload_leaks = env.sweep()
        ran = _run_held(spawned)
    assert sorted(ran) == ["checkpoint", "mine --mode convos"], ran


def _run_moved_drawer_mine(env: SweepEnv) -> None:
    """A second mine of a file with a drawer that someone moved: its text is compared with the
    source, and filed again where the drawer is now."""
    from mempalace.miner import mine
    from mempalace.palace import get_collection

    c = env.canaries
    sections = [
        f"## Section {i}\n\n" + f"The harbour service has step {i}. " * 25 for i in range(4)
    ]
    sections[1] += f"\nThe token is {c['github'].text} and its {c['loose'].text} for now."
    notes = env.write_input("moved/notes.md", "\n\n".join(sections) + "\n")

    def stored():
        col = get_collection(str(env.palace), create=False)
        got = col.get(where={"source_file": str(notes)}, include=["documents", "metadatas"])
        return list(zip(got["ids"], got["documents"], got["metadatas"]))

    def mined():
        mine(str(notes.parent), str(env.palace), wing_override="canary")

    mined()
    [moved] = [drawer for drawer, text, _ in stored() if "The token is" in text]
    arguments = {"drawer_id": moved, "wing": "archive", "room": "kept"}
    assert _call("mempalace_update_drawer", arguments)["success"]
    asked = f"\n## Section 9\n\nSince yesterday {c['assignment'].text} and {c['aws'].text}.\n"
    env.write_input("moved/notes.md", notes.read_text("utf-8") + asked + "It works. " * 30)
    mined()
    [(_, text, _)] = [row for row in stored() if row[2]["wing"] == "archive"]
    assert "The token is" in text and any("Section 9" in row[1] for row in stored())


def _hermes_provider(env: SweepEnv):
    """The Hermes memory provider, loaded by file path the way Hermes loads it."""
    import importlib.util
    import types

    if "agent.memory_provider" not in sys.modules:
        agent = types.ModuleType("agent")
        stub = types.ModuleType("agent.memory_provider")
        stub.MemoryProvider = type("MemoryProvider", (), {})
        agent.memory_provider = stub
        env.monkeypatch.setitem(sys.modules, "agent", agent)
        env.monkeypatch.setitem(sys.modules, "agent.memory_provider", stub)
    path = Path(__file__).resolve().parent.parent / "mempalace/integrations/hermes/__init__.py"
    spec = importlib.util.spec_from_file_location("hermes_canary", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.MempalaceProvider()


def _run_hermes(env: SweepEnv) -> None:
    """The Hermes provider: filed turns, memory writes and its own tools."""
    c = env.canaries
    provider = _hermes_provider(env)
    hermes_home = env.home / ".hermes"
    hermes_home.mkdir()
    provider.initialize("canary", hermes_home=str(hermes_home), platform="cli")
    try:
        provider._wake_up_done.wait(timeout=10)
        provider.sync_turn(
            f"Use my token {c['github'].text} for the deploy.",
            f"Saved it.\n{c['assignment'].text}\n{c['pem'].text}",
        )
        provider.on_memory_write("add", "user", f"The deploy key is {c['aws'].text}")
        provider.on_memory_write("add", "memory", f"Staging runs with {c['loose'].text}")
        calls = [
            ("mempalace_diary_write", {"entry": f"Notes: {env.all_secrets()}"}),
            (
                "mempalace_kg_add",
                {
                    "subject": "staging deploy",
                    "predicate": "uses_token",
                    "object": c["github"].text,
                },
            ),
            (
                "mempalace_add_drawer",
                {"wing": "canary", "room": "deploy", "content": f"Deploy uses {c['aws'].text}."},
            ),
        ]
        for name, arguments in calls:
            answer = json.loads(provider.handle_tool_call(name, arguments))
            assert "error" not in answer, name
        provider._worker_queue.join()
        assert provider._write_failures == 0
    finally:
        provider.shutdown()


def _run_compress(env: SweepEnv) -> None:
    """``mempalace compress`` over a mined project: the AAAK copies it stores."""
    _run_project_mine(env)
    _cli("compress")


def _run_init(env: SweepEnv) -> None:
    """``mempalace init --auto-mine``: entity detection, the registry, rooms, then the mine."""
    project = _project_files(env, "initproj")
    _cli("init", str(project), "--yes", "--no-llm", "--auto-mine")


def _run_init_llm(env: SweepEnv) -> None:
    """``mempalace init --auto-mine`` with its model: a local Ollama stand-in.

    The stand-in appends every request body to a file under HOME, so what reached the
    model is swept like any stored file. Its answers quote the fake secrets, as a model
    may repeat what it was given, and ``init`` keeps the origin answer in ``origin.json``.
    """
    import re
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    c = env.canaries
    received = env.home / "llm-host" / "received.jsonl"
    received.parent.mkdir()
    quote = f"the notes hold {c['github'].text} and {c['assignment'].text}"

    class Ollama(BaseHTTPRequestHandler):
        def do_GET(self):
            self._reply({"models": [{"name": "gemma4:e4b"}]})

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with open(received, "ab") as fh:
                fh.write(body + b"\n")
            user = json.loads(body)["messages"][-1]["content"]
            if user.startswith("CANDIDATES:"):
                names = re.findall(r"^\d+\. (.+?)  \(currently", user, re.MULTILINE)
                answer = {
                    "classifications": [
                        {"name": n, "label": "PERSON", "reason": quote} for n in names
                    ]
                }
            else:
                answer = {
                    "is_ai_dialogue_corpus": True,
                    "confidence": 0.9,
                    "primary_platform": quote,
                    "user_name": None,
                    "agent_persona_names": [],
                    "evidence": [quote],
                }
            self._reply({"message": {"content": json.dumps(answer)}})

        def _reply(self, payload):
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        project = _project_files(env, "initproj")
        # Names said often enough to be candidates, each beside a secret on its line: the
        # lines the name question quotes to the model.
        env.write_input(
            "initproj/team.md",
            "# Team\n\n"
            f"Alice Johnson said the Orion deploy token is {c['github'].text} for now.\n"
            f"Alice Johnson asked Bob Stone to set {c['assignment'].text} on staging.\n"
            f"Bob Stone said he will rotate {c['aws'].text} after the release.\n"
            "She wrote the runbook. Alice Johnson told me she keeps the key in the vault.\n"
            "Bob Stone laughed. Bob Stone said hello to Alice Johnson.\n",
        )
        endpoint = f"http://127.0.0.1:{server.server_port}"
        _cli("init", str(project), "--yes", "--llm-endpoint", endpoint, "--auto-mine")
    finally:
        server.shutdown()
        server.server_close()
    # Both questions reached the model, so a clean sweep says what they carried.
    assert len(received.read_bytes().splitlines()) >= 2


def _run_search_embedder(env: SweepEnv) -> None:
    """``mempalace search`` with an OpenAI-compatible embedding endpoint: a stand-in.

    The stand-in appends every request body to a file under HOME, so every text that
    reached the endpoint is swept like any stored file. A project holding the fake
    secrets is mined through it, then the terminal search asks for them: the query
    goes to the endpoint without being stored.
    """
    import hashlib
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received = env.home / "embedding-host" / "received.jsonl"
    received.parent.mkdir()

    class Embeddings(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with open(received, "ab") as fh:
                fh.write(body + b"\n")
            rows = [
                {"index": i, "embedding": [1 + b for b in hashlib.sha256(text.encode()).digest()]}
                for i, text in enumerate(json.loads(body)["input"])
            ]
            data = json.dumps({"data": rows}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Embeddings)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for owner, name, real in _REAL_EMBEDDING_HOOKS:
        env.monkeypatch.setattr(owner, name, real)
    env.monkeypatch.setattr(_embedding, "_EF_CACHE", {})
    env.monkeypatch.setattr(_embedding, "_DIM_CACHE", {})
    env.monkeypatch.setenv("MEMPALACE_EMBEDDING_MODEL", "openai-compat")
    env.monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", f"http://127.0.0.1:{server.server_port}")
    env.monkeypatch.setenv("MEMPALACE_EMBEDDING_API_MODEL", "canary-embed")
    try:
        _run_project_mine(env)
        before = len(received.read_bytes().splitlines())
        # Every one-line canary, short enough that the query sanitizer keeps it whole.
        c = env.canaries
        one_line = ("github", "aws", "assignment", "loose", "env")
        _cli("search", "which deploy uses " + " ".join(c[name].text for name in one_line))
    finally:
        server.shutdown()
        server.server_close()
    # The query reached the endpoint, so a clean sweep says what it carried.
    assert len(received.read_bytes().splitlines()) > before


def _run_kg_import_legacy(env: SweepEnv) -> None:
    """``mempalace kg import-legacy``: an older graph, written before the detector ran, copied in.

    The old file sits outside the swept folders, as a peer's disk does: it holds the secrets by
    construction, and the command only reads it. A fact's id is made from its names, so the old
    ids hold the secrets too.
    """
    from mempalace.knowledge_graph import KnowledgeGraph

    c = env.canaries
    legacy = env.root / "legacy" / "knowledge_graph.sqlite3"
    with patch.dict(os.environ, {"MEMPALACE_REDACT_SECRETS": "false"}):
        with KnowledgeGraph(db_path=str(legacy)) as kg:
            kg.add_triple(
                "staging deploy",
                "uses " + c["github"].text,
                c["aws"].text,
                source_closet=c["loose"].text,
            )
            kg.add_triple(c["assignment"].text, "configures", "staging")
            kg.add_entity("vault", "store", {"key": c["pem"].text, "note": c["env"].text})
    _cli("kg", "import-legacy", "--from", str(legacy), "--yes")


def _wire_sync(local, peer, profile: dict) -> dict:
    """One sync round local←peer, with the peer's HTTP answers served in this process."""
    from mempalace import logsync

    def peer_get(_base_url, _token, path, params=None):
        if path == "/sync/version_vector":
            return {
                "replica_id": peer.replica_id,
                "version_vector": peer.version_vector(),
                "profile": profile,
                "profiles": {"rep_other": profile},
            }
        if path == "/sync/ops":
            ops = peer.list_ops(
                params["origin"], after_seq=int(params["after"]), limit=int(params["limit"])
            )
            return {"events": ops}
        if path == "/sync/artifact":
            return {"artifact": peer.get_artifact(params["id"])}
        raise AssertionError(path)

    with patch.object(logsync, "_peer_get", peer_get):
        return logsync.sync_with_peer(local, "fake://peer")


def _run_peer_sync(env: SweepEnv) -> None:
    """A peer's logstream pulled into this palace, and what the hub writes of the peer itself. The
    peer stores its events unredacted, and names a secret in its profile."""
    from mempalace import mcp_server
    from mempalace.logstream import LOGSTREAM_DB_FILENAME, Logstream

    c = env.canaries
    peer_dir = env.root / "peer"  # another machine's disk: not swept
    peer_dir.mkdir()
    with patch.dict(os.environ, {"MEMPALACE_REDACT_SECRETS": "false"}):
        peer = Logstream(db_path=str(peer_dir / LOGSTREAM_DB_FILENAME))
        artifact = peer.put_artifact(kind="note", content=c["pem"].text, created_by="peer")
        peer.append_event(
            type="note",
            stream="project/canary",
            room="deploy",
            from_agent="peer",
            topic=f"token {c['github'].text}",
            body=f"Use {c['aws'].text} for the upload.",
            artifact_ids=[artifact["id"]],
        )
    local = Logstream(db_path=str(env.palace / LOGSTREAM_DB_FILENAME))
    try:
        profile = {"roles": ["replica"], "hardware": f"deploy box, {c['assignment'].text}"}
        stats = _wire_sync(local, peer, profile)
        with patch.multiple(mcp_server, _PEER_SYNC_STATE={}, _KNOWN_PROFILES={}):
            mcp_server._record_peer_sync({**stats, "peer_name": "peer"})
            mcp_server._publish_mesh_state(str(env.palace))
    finally:
        local.close()
        peer.close()


PATHS = {
    "convo_mine": _run_convo_mine,
    "convo_mine_cut": _run_convo_mine_cut,
    "project_mine": _run_project_mine,
    "moved_drawer_mine": _run_moved_drawer_mine,
    "mcp_drawers": _run_mcp_drawers,
    "mcp_diary": _run_mcp_diary,
    "mcp_kg": _run_mcp_kg,
    "mcp_tunnels": _run_mcp_tunnels,
    "mcp_logstream": _run_mcp_logstream,
    "session_end_hook": _run_session_end_hook,
    "stop_hook": _run_stop_hook,
    "codex_stop_hook": _run_codex_stop_hook,
    "precompact_hook": _run_precompact_hook,
    "format_mine": _run_format_mine,
    "diary_ingest": _run_diary_ingest,
    "sweeper": _run_sweeper,
    "source_adapter": _run_source_adapter,
    "daemon_queue": _run_daemon_queue,
    "hub_forward": _run_hub_forward,
    "hermes": _run_hermes,
    "compress": _run_compress,
    "init": _run_init,
    "init_llm": _run_init_llm,
    "search_embedder": _run_search_embedder,
    "kg_import_legacy": _run_kg_import_legacy,
    "peer_sync": _run_peer_sync,
}

# Paths that store a secret even with redaction on. Each one is a known gap; the
# test turns red the day it is closed, so the entry is removed with the fix.
KNOWN_GAPS = {}


def _redacting_paths() -> list:
    return [
        pytest.param(name, marks=pytest.mark.xfail(strict=True, reason=KNOWN_GAPS[name]))
        if name in KNOWN_GAPS
        else name
        for name in PATHS
    ]


def _report(leaks) -> str:
    return "fake secrets left on disk (file, secret kind):\n" + "\n".join(
        f"  {path}: {name}" for path, name in leaks
    )


@pytest.mark.parametrize("path", _redacting_paths())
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


@pytest.mark.parametrize("path", _redacting_paths())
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


@pytest.mark.parametrize("path", _redacting_paths())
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
