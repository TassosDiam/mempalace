"""What a command prints, writes to a file or sends to a model holds no secret, also from a palace
that was filled before the gates of the stores, and no name of the personal list while
``redact_personal`` is on: an agent runs these commands too.
"""
# ruff: noqa: F811  (the fixtures of the old palace)

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import sys
from types import SimpleNamespace

import pytest
from _old_palace import (  # noqa: F401  (the fixtures too)
    BROKEN,
    KINDS,
    NAMED,
    WORDS,
    _password,
    _token,
    _words,
    hidden_names,
    names_in,
    old,
    settings,
)

from mempalace import cli, closet_llm, daemon, layers, redact, redact_gates, rooms
from mempalace.config import MempalaceConfig
from mempalace.daemon import DaemonError


@pytest.fixture(scope="module")
def filled(old):
    """The old palace, with what only the commands read."""
    from mempalace.knowledge_graph import KnowledgeGraph
    from mempalace.logstream import Logstream
    from mempalace.palace import get_collection

    path, planted, ids = str(old.folder / "palace"), old.planted, old.ids
    with pytest.MonkeyPatch.context() as mp:
        for name, value in (
            ("MEMPALACE_CONFIG_DIR", str(old.folder / "palace-config")),
            ("MEMPALACE_PALACE_PATH", path),
            ("MEMPALACE_REDACT_SECRETS", "0"),
            ("MEMPALACE_REDACT_OUTPUT", "0"),
        ):
            mp.setenv(name, value)
        ids["entity"] = planted.bare("hallway.entity")
        ids["said"] = {
            "succeeded": {
                "result": {
                    "success": True,
                    "stdout": planted.text("job.stdout", "password") + f"\n{NAMED}\n",
                    "stderr": planted.text("job.stderr", "url") + f"\n{NAMED}\n",
                }
            },
            "failed": {"error": {"message": f"{planted.text('job.error', 'password')} {NAMED}"}},
        }
        project = old.folder / "project"
        ignored = project / planted.bare("removed.folder") / "gone.md"
        ignored.parent.mkdir(parents=True)
        ignored.write_text("A line.")
        (project / ".gitignore").write_text("gone.md\n")
        rows = {
            "chats": f"/home/a/.claude/projects/-srv-{planted.bare('project.key')}/s.jsonl",
            "gone": str(ignored),
        }
        named = {
            "chats": "/home/jqzorva/.claude/projects/-home-jqzorva-zyblonkraft/s.jsonl",
            "gone": str(project / "zyblonkraft" / "vrendolak.md"),
            "kzostas_vrendolak": "/home/jqzorva/quaymazt-box/plan.md",
            "quaymazt_box": "/srv/quaymazt-box/plan.md",
        }
        get_collection(path).add(
            ids=[f"row_{wing}" for wing in rows],
            documents=[planted.text(f"line of {wing}", "password") for wing in rows],
            metadatas=[
                {"wing": wing, "room": "general", "source_file": source, "added_by": "mempalace"}
                for wing, source in rows.items()
            ],
        )
        get_collection(path).add(
            ids=[f"named_{wing}" for wing in named],
            documents=[NAMED] * len(named),
            metadatas=[
                {"wing": wing, "room": "general", "source_file": source, "added_by": "mempalace"}
                for wing, source in named.items()
            ],
        )
        legacy = KnowledgeGraph(db_path=str(old.folder / "legacy.sqlite3"))
        here = KnowledgeGraph(db_path=str(old.folder / "palace" / "knowledge_graph.sqlite3"))
        for graph in (legacy, here):
            graph.add_triple("Lantern", "hangs_in", planted.text("kg.conflict", "password"))
            graph.add_triple("Kzostas", "leads", "Zyblonkraft" if graph is here else "Zwixplum")
            graph.close()
        with Logstream(db_path=str(old.folder / "palace" / "logstream.sqlite3")) as stream:
            ids["patch"] = stream.put_artifact(
                kind="patch",
                content=f"+++ b/.env\n+{planted.text('artifact.patch', 'password')}\n",
                created_by="a",
            )["id"]
            ids["named"] = stream.put_artifact(
                kind="patch", content=f"+++ b/who.md\n+{NAMED}\n", created_by="kzostas"
            )["id"]
            ids["plain"] = stream.put_artifact(
                kind="patch", content="+++ b/a\r\n+caf\u00e9\n", created_by="a"
            )["id"]
    return old


@pytest.fixture
def terminal(monkeypatch, capsysbinary, filled, settings, tmp_path):
    """Runs a command on the old palace and returns its exit code and what it printed."""
    from mempalace import daemon, hallways

    home, path = tmp_path / "home", str(filled.folder / "palace")
    (home / ".mempalace").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", path)
    monkeypatch.setenv("COLUMNS", "100")
    (home / ".mempalace" / "identity.txt").write_text(
        f"I am Atlas, for Kzostas.\n{filled.planted.text('identity', 'password')}\n{NAMED}"
    )
    entity = filled.ids["entity"]
    hallways._save_hallways(
        [
            {
                "id": f"hallway_{wing}",
                "wing": wing,
                "entity_a": entity,
                "entity_b": "Lantern",
                "co_occurrence_count": 9,
                "label": f"{entity} <-> Lantern (9)",
                "rooms": ["general"],
            }
            for wing in ("shop", "other")
        ]
        + [
            {
                "id": f"named_{wing}",
                "wing": wing,
                "entity_a": "Kzostas Vrendolak",
                "entity_b": "Zyblonkraft",
                "co_occurrence_count": 12,
                "label": "Kzostas Vrendolak <-> Zyblonkraft (12)",
                "rooms": ["zyblonkraft-notes"],
            }
            for wing in ("kzostas_vrendolak", "quaymazt_box")
        ],
        MempalaceConfig(palace_path=path),
    )
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_SECRETS", "0")
        store = daemon.QueueStore(daemon.queue_path(path))
        for state, said in filled.ids["said"].items():
            job = store.enqueue("sync", {"dir": None})
            store.finish(job.id, state=state, **said)
            filled.ids[f"job {state}"] = job.id

    def run(*argv):
        argv = [filled.ids.get(word, word) for word in map(str, argv)]
        monkeypatch.setattr(sys, "argv", ["mempalace", *argv])
        code = 0
        try:
            cli.main()
        except SystemExit as stopped:
            code = stopped.code or 0
        out, err = capsysbinary.readouterr()
        return SimpleNamespace(code=code, bytes=out, out=out.decode(), err=err.decode())

    run.old, run.home = filled, home
    return run


class Model:
    """An LLM provider that keeps what it was sent."""

    name, model, endpoint, is_external_service = "fake", "fake", "http://127.0.0.1", False

    def __init__(self, answer):
        self.answer, self.prompts = answer, []

    def classify(self, system, user, **_):
        self.prompts.append(user)
        return SimpleNamespace(text=json.dumps(self.answer(user)))


def _rooms(_prompt):
    rooms = ("lanterns", "bridges")
    return {
        "rooms": [
            {"name": n, "description": f"What is said of {n}", "keywords": []} for n in rooms
        ],
        "assignments": [{"excerpt": n, "room": rooms[n % 2]} for n in range(1, 40)],
    }


def _facts(_prompt):
    # It repeats what it read, as such a model does.
    lines = [line for line in _prompt.splitlines() if line[:1].isdigit()]
    return {
        "facts": [
            {
                "index": n,
                "predicate": "relates_to",
                "object": line.split("object=")[1].strip("'\""),
            }
            for n, line in enumerate(lines, 1)
        ]
    }


@pytest.fixture
def model(monkeypatch):
    models = {"rooms": Model(_rooms), "kg": Model(_facts)}

    def provider(args):
        return models[args.command]

    monkeypatch.setattr(cli, "_rooms_llm_provider", provider)
    return models


# ── Every command ────────────────────────────────────────────────────────

SHOP = "project/shop"
# What each command that shows stored text is run with, so that there is some in what it prints.
RUN = {
    "search": [
        ("search", "harbour lantern", "--results", "60"),
        ("search", "long folder", "--results", "60"),
        ("search", "lantern", "--wing", "quaymazt-box"),
    ],
    "wake-up": [("wake-up",), ("wake-up", "--wing", "shop"), ("wake-up", "--wing", "quaymazt-box")],
    "status": [("status",)],
    "hallways": [("hallways",), ("hallways", "--rebuild")],
    "audit": [("audit",), ("audit", "--json")],
    "compress": [("compress", "--dry-run"), ("compress", "--wing", "shop")],
    "sync": [
        ("sync", "--dry-run", "--direct"),
        ("sync", "--dry-run", "--direct", "--wing", "gone"),
    ],
    "migrate-wings": [("migrate-wings", "--dry-run")],
    "migrate": [("migrate", "--dry-run")],
    "tunnels propose": [("tunnels", "propose")],
    "tunnels prune": [("tunnels", "prune")],
    "rooms propose": [("rooms", "propose", "--wing", "shop")],
    "rooms apply": [
        ("rooms", "propose", "--wing", "shop"),
        ("rooms", "apply", "--wing", "shop", "--from", "all", "--threshold", "0", "--show", "40"),
        ("rooms", "propose", "--wing", "chats"),
        ("rooms", "apply", "--wing", "chats", "--from", "all", "--threshold", "0", "--show", "40"),
    ],
    "wings split": [
        ("wings", "split", "--wing", "chats"),
        ("wings", "split", "--wing", "quaymazt_box"),
    ],
    "kg normalize": [("kg", "normalize", "--vocabulary", "relates_to")],
    "kg import-legacy": [("kg", "import-legacy", "--from", "LEGACY")],
    "export": [("export", "EXPORT")],
    "logstream append": [
        ("logstream", "append", "--type", "note.posted", "--stream", SHOP, "--from-agent", "a")
        + ("--room", "general", "--body", "a plain body", *json_flag)
        for json_flag in ((), ("--json",))
    ],
    "logstream ack": [("logstream", "ack", "event", "--from-agent", "a")],
    "logstream list": [
        ("logstream", "list", "--limit", "200", *more)
        for more in ((), ("--json",), ("--order", "desc"))
    ],
    "logstream wait": [
        ("logstream", "wait", "--stream", SHOP, "--timeout-ms", "50", "--limit", "200", *more)
        for more in ((), ("--json",))
    ],
    "logstream watch": [
        ("logstream", "watch", "--from-start", "--idle-exit-ms", "50", *more)
        for more in ((), ("--json",))
    ],
    "artifact get": [
        ("artifact", "get", "patch"),
        ("artifact", "get", "patch", "--allow-redacted"),
        ("artifact", "get", "patch", "--allow-redacted", "--json"),
        ("artifact", "get", "artifact token", "--allow-redacted", "--json"),
        ("artifact", "get", "named", "--allow-redacted"),
        ("artifact", "get", "named", "--allow-redacted", "--json"),
    ],
    "artifact put": [
        ("artifact", "put", "--kind", "note", "--created-by", "a", "--content", "plain", "--json")
    ],
    "task create": [
        ("task", "create", "--project", "shop", "--from-agent", "a", "--to-agent", "b-claude")
        + ("--goal", "Move the lantern", "--branch", "main", "--base-commit", "a" * 40)
        + ("--done", "It hangs there", *json_flag)
        for json_flag in ((), ("--json",))
    ],
    "daemon wait": [("daemon", "wait", "job succeeded"), ("daemon", "wait", "job failed")],
}
# These print what they were given a moment ago, counts, or states: with the filter off there is no
# secret of the old palace to see.
NOTHING_OLD = {
    "tunnels prune",
    "migrate",
    "migrate-wings",
    "logstream append",
    "logstream ack",
    "artifact put",
    "task create",
}
# These print no stored text.
SHOWS_NONE = {
    "daemon jobs": "ids, states, kinds and times of jobs",
    "daemon start": "the port and the path of the palace",
    "daemon status": "the same, and counts",
    "daemon stop": "one word",
    "hook excluded": "one word",
    "hook run": "fixed text, and what a host gave the hook a moment ago",
    "init": "what it finds in a project, before any of it is stored",
    "instructions": "fixed text",
    "integrity-check": "states of files",
    "logstream sync": "counts, names of rules, and names of peers from peers.json",
    "mcp": "a setup command",
    "mine": "the names of the files it reads; through a hub or the daemon, the same",
    "palace set-embedder": "names of models",
    "personal add": "stand-ins, never the name it was given",
    "personal init": "what this machine says of its user, to the user alone",
    "personal list": "stand-ins and counts; the user's own list with --show, to the user alone",
    "personal remove": "the stand-in it was given",
    "privacy check": "counts and kinds of what is found, never a value",
    "privacy scan": "the same, and ids and names, which it reads with the detector itself",
    "repair": "ids, counts and paths: it must run also when the detector does not",
    "repair-status": "counts",
    "rules": "fixed text",
    "serve": "the address and the token of the server, for whoever starts it",
    "split": "names of transcript files, which are not stored text",
    "sweep": "counts and names of transcript files",
    "task launch": "the id and the agent of a task, hidden here and not in the prompt it starts",
    "update check": "versions",
    "update configure": "a setting",
    "update plan": "commands",
}


def _commands():
    """Every command of the parser, as it is typed."""
    found = []

    def walk(parser, words):
        below = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        if not below or words == ("instructions",):
            found.append(" ".join(words))
        for action in below if words != ("instructions",) else ():
            for name, sub in action.choices.items():
                walk(sub, (*words, name))

    def stop(parser, *_args, **_kwargs):
        walk(parser, ())
        raise SystemExit(0)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(argparse.ArgumentParser, "parse_args", stop)
        mp.setattr(sys, "argv", ["mempalace"])
        with pytest.raises(SystemExit):
            cli.main()
    return found


def test_every_command_of_the_parser_is_declared():
    """A new one fails here until it says what it shows."""
    commands = _commands()
    assert len(commands) > 45 and len(set(commands)) == len(commands)
    assert set(commands) == set(RUN) | set(SHOWS_NONE)
    assert not set(RUN) & set(SHOWS_NONE) and NOTHING_OLD <= set(RUN)


def _run(terminal, tmp_path, command):
    """All that ``command`` shows: what it prints and what it writes for a person to read."""
    exported = tmp_path / "exported"
    folder = terminal.old.folder
    places = {
        "EXPORT": exported,
        "LEGACY": folder / "legacy.sqlite3",
        "PROJECT": folder / "project",
    }
    said = ""
    for argv in RUN[command]:
        done = terminal(*(places.get(word, word) for word in argv))
        assert "Traceback" not in done.err
        refused = argv == ("artifact", "get", "patch") and redact_gates.output_enabled()
        assert done.code == (refused or argv[-1] == "job failed"), (argv, done.err)
        said += done.out + done.err
    for file in exported.rglob("*") if exported.exists() else ():
        said += str(file.relative_to(exported)) + (file.read_text() if file.is_file() else "")
    return said


@pytest.mark.parametrize("gates", ["1", "0"])
@pytest.mark.parametrize("command", RUN)
def test_no_command_shows_a_secret_or_a_piece_of_one(
    terminal, model, tmp_path, monkeypatch, command, gates
):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", gates)
    said = _run(terminal, tmp_path, command)
    assert said and terminal.old.planted.left_in(said) == []
    sent = "".join(p for m in model.values() for p in m.prompts)
    assert terminal.old.planted.left_in(sent) == []


@pytest.mark.parametrize("command", RUN)
def test_no_command_shows_a_listed_name_or_a_piece_of_one(
    terminal, hidden_names, model, tmp_path, command
):
    said = _run(terminal, tmp_path, command)
    assert said and names_in(said) == []
    assert names_in("".join(p for m in model.values() for p in m.prompts)) == []


@pytest.mark.parametrize("command", sorted(set(RUN) - NOTHING_OLD))
def test_the_same_command_shows_the_names_with_the_switch_off(terminal, model, tmp_path, command):
    said = _run(terminal, tmp_path, command)
    if command in ("rooms propose", "kg normalize"):
        said = "".join(p for m in model.values() for p in m.prompts)
    assert names_in(said)


# The commands that show no stored text still print files, folders, machines and what they were given.
ALSO = {
    "daemon jobs": [("daemon", "jobs")],
    "daemon status": [("daemon", "status")],
    "hook excluded": [("hook", "excluded", "--folders", "{}")],
    "init": [("init", "WORK", "--yes", "--no-llm", "--auto-mine")],
    "instructions": [("instructions", "status")],
    "integrity-check": [("integrity-check",)],
    "logstream sync": [("logstream", "sync")],
    "mcp": [("mcp",)],
    "mine": [
        ("mine", "WORK", "--wing", "quaymazt_box"),
        ("mine", "WORK", "--dry-run"),
        ("mine", "CHATS", "--mode", "convos", "--wing", "zyblonkraft"),
        ("mine", "NOWHERE"),
    ],
    "palace set-embedder": [("palace", "set-embedder", "--model", "minilm")],
    "privacy check": [("privacy", "check", "WORK", "--samples"), ("privacy", "check", "CHATS")],
    "privacy scan": [("privacy", "scan", "--ids"), ("privacy", "scan", "--ids", "--json")],
    "repair": [("repair", "--dry-run"), ("repair", "--mode", "status")],
    "repair-status": [("repair-status",)],
    "rules": [("rules", "--project", "zyblonkraft", "--host", "quaymazt-box")],
    "split": [("split", "CHATS", "--dry-run")],
    "sweep": [("sweep", "CHATS")],
    "update plan": [("update", "plan")],
}
# These are not run here.
NOT_RUN = {
    "daemon start": "a process that stays; it prints what daemon status does",
    "daemon stop": "one word",
    "hook run": "tests/test_personal_doors.py reads what a hook says",
    "personal add": "tests/test_cli_personal.py",
    "personal init": "tests/test_cli_personal.py: to the user alone",
    "personal list": "tests/test_cli_personal.py: the names to the user alone",
    "personal remove": "tests/test_cli_personal.py",
    "serve": "a process that stays; what it prints first passes the screen of every command",
    "task launch": "it starts an agent",
    "update check": "it asks the network",
    "update configure": "it changes a setting",
}


@pytest.fixture
def work(tmp_path, terminal, monkeypatch):
    """Files that are called by names, in a palace of its own."""
    client = terminal.home / "zyblonkraft"
    chats = client / "chats"
    chats.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(client / "quaymazt_box" / "palace"))
    for name in ("vrendolak.md", "kzostas_plan.md"):
        (client / name).write_text(f"{NAMED}\nKzostas said that the lantern hangs there.\n" * 20)
    turn = {"sessionId": "s1", "cwd": str(client), "timestamp": "2026-12-01T10:00:00Z"}
    lines = [
        {**turn, "type": who, "uuid": f"u{n}", "message": {"role": who, "content": NAMED}}
        for n, who in enumerate(("user", "assistant") * 2)
    ]
    (chats / "kzostas.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
    palace = client / "quaymazt_box" / "palace"
    palace.mkdir(parents=True)
    peers = [{"name": "quaymazt-box", "url": "http://10.77.3.41:1"}]
    (palace / "peers.json").write_text(json.dumps({"peers": peers}))
    queue = daemon.QueueStore(daemon.queue_path(str(palace)))
    queue.enqueue("mine", {"source": str(client)})
    return {"WORK": client, "CHATS": chats, "NOWHERE": client / "vrendolak"}


def test_every_command_is_run_or_says_why_not():
    assert set(ALSO) | set(NOT_RUN) == set(SHOWS_NONE) and not set(ALSO) & set(NOT_RUN)


def _all_that_it_says(terminal, work, command):
    said = ""
    for argv in ALSO[command]:
        done = terminal(*(work.get(word, word) for word in argv))
        said += done.out + done.err
    return said


@pytest.mark.parametrize("command", ALSO)
def test_a_command_that_shows_no_stored_text_says_no_listed_name(
    terminal, hidden_names, work, command
):
    terminal("mine", work["WORK"], "--wing", "quaymazt_box")
    said = _all_that_it_says(terminal, work, command)
    assert said and "Traceback" not in said
    assert names_in(said) == [] and str(terminal.home) not in said


@pytest.mark.parametrize("command", ["init", "mine", "privacy check", "sweep", "logstream sync"])
def test_it_says_them_with_the_switch_off(terminal, work, command):
    assert names_in(_all_that_it_says(terminal, work, command))


@pytest.mark.parametrize("gates", ["1", "0"])
@pytest.mark.parametrize("more", [(), ("--json",)])
def test_the_scan_shows_none_also_with_the_filter_off(terminal, monkeypatch, gates, more):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", gates)
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", gates)
    done = terminal("privacy", "scan", "--ids", "--jobs", "1", *more)
    assert done.code == 0 and "[redacted" in done.out, done.err
    assert terminal.old.planted.left_in(done.out + done.err) == []


@pytest.mark.parametrize("command", sorted(set(RUN) - NOTHING_OLD))
def test_the_same_command_shows_them_with_the_filter_off(
    terminal, model, tmp_path, monkeypatch, command
):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    said = _run(terminal, tmp_path, command)
    if command in ("rooms propose", "kg normalize"):
        said = "".join(p for m in model.values() for p in m.prompts)
    assert terminal.old.planted.left_in(said)


# ── Cuts ─────────────────────────────────────────────────────────────────


def _story_line(text):
    return layers.shown_snippet(text, 200)


def _result_line(text):
    return layers.shown_snippet(text, 300)


def _event_line(text):
    event = {"id": "e", "created_at": "t", "type": "note.posted", "from_agent": "a", "body": text}
    event |= dict.fromkeys(("to_agent", "correlation_id", "topic", "status", "stream", "room"), "")
    with contextlib.redirect_stdout(io.StringIO()) as out:
        cli._print_event_line({**event, "artifact_ids": []})
    return out.getvalue()


class _Rows:
    """A collection of one drawer."""

    def __init__(self, text):
        self.text = text

    def get(self, include=(), offset=0, **_):
        found = {"ids": ["d"], "metadatas": [{"wing": "shop", "room": "r"}]}
        if offset:
            return {"ids": [], "metadatas": [], "documents": []}
        return {**found, "documents": [self.text]} if "documents" in include else found


def _room_sample(text):
    return rooms.sample_drawers(_Rows(text), "shop", 1)[0]["excerpt"]


def _room_example(text):
    plan = rooms.RoomPlan("shop", 1, [], {}, 0, 0, 0, {}, {"lanterns": [("d", 0.5)]})
    return plan.example_excerpts(_Rows(text))["lanterns"][0]


def _closet_prompt(text):
    sent = []
    config = closet_llm.LLMConfig(endpoint="http://127.0.0.1:1/v1", model="m")
    reply = {"choices": [{"message": {"content": '{"topics": []}'}}]}
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(closet_llm, "post_json", lambda _u, body, *_a, **_k: sent.append(body) or reply)
        closet_llm._call_llm(config, "/srv/a.md", "shop", "general", text)
    return sent[0]["messages"][0]["content"]


# What cuts a stored text to how many characters.
PLACES = {
    "wake-up": (_story_line, 200),
    "recall": (_result_line, 300),
    "event line": (_event_line, 80),
    "room sample": (_room_sample, 700),
    "room example": (_room_example, 160),
    "closet prompt": (_closet_prompt, 30000),
}


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("place", PLACES)
def test_a_cut_inside_a_secret_leaves_no_piece_of_it(settings, place, kind):
    show, limit = PLACES[place]
    value = _token() if kind == "token" else _password()
    secret, hidden = KINDS[kind](value), 0
    for start in range(limit - len(secret) - 6, limit + 1, 1 if limit < 1000 else 7):
        shown = show(f"{_words(start)} {secret} {_words(200)}")
        pieces = [value[i : i + 6] for i in range(len(value) - 5)]
        assert not [piece for piece in pieces if piece in shown], start
        hidden += "[redacted" in shown
    assert hidden >= 3


@pytest.mark.parametrize("place", PLACES)
def test_a_cut_of_plain_text_is_where_it_was(settings, monkeypatch, place):
    show, limit = PLACES[place]
    for text in (_words(limit - 1), _words(limit), _words(limit + 1), _words(limit + 900)):
        shown = show(text)
        monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
        assert show(text) == shown
        monkeypatch.delenv("MEMPALACE_REDACT_OUTPUT")
        assert text.strip()[: limit - 3].strip() in shown
        assert len(text) <= limit or text[: limit + 1] not in shown


def test_an_excerpt_is_whole_or_ends_with_its_mark(settings):
    text = _words(120)
    assert redact_gates.output_excerpt(text, 120) == text
    assert redact_gates.output_excerpt(text, 119) == text[:116] + "..."
    assert redact_gates.output_excerpt(text, 119, end="") == text[:119]


# ── The layers ───────────────────────────────────────────────────────────


def _asked_of_the_layers(path):
    stack = layers.MemoryStack(palace_path=path)
    return {
        "recall": stack.recall(wing="shop", n_results=60),
        "search": stack.search("harbour lantern", n_results=60),
        "raw": json.dumps(stack.l3.search_raw("harbour lantern", n_results=60)),
        "identity": stack.l0.render(),
    }


def test_no_layer_shows_a_secret(terminal, monkeypatch):
    path = str(terminal.old.folder / "palace")
    shown = _asked_of_the_layers(path)
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    for layer, raw in _asked_of_the_layers(path).items():
        assert terminal.old.planted.left_in(shown[layer]) == [], layer
        assert terminal.old.planted.left_in(raw), layer


def test_no_layer_shows_a_listed_name(terminal, hidden_names, monkeypatch):
    path = str(terminal.old.folder / "palace")
    shown = _asked_of_the_layers(path)
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    for layer, raw in _asked_of_the_layers(path).items():
        assert names_in(shown[layer]) == [], layer
        assert names_in(raw), layer


@pytest.mark.parametrize("setting", BROKEN)
def test_the_layers_say_why_they_show_nothing(terminal, settings, capsysbinary, setting):
    settings(**BROKEN[setting])
    stack = layers.MemoryStack(palace_path=str(terminal.old.folder / "palace"))
    line = f"ecret redaction is unavailable (fix {setting} in config.json): no stored text is shown"
    for text in (stack.recall(), stack.search("harbour lantern"), stack.wake_up()):
        assert line in text and len(text.splitlines()) == 1
    stack.l0.render = lambda: "I am Atlas."  # the settings broke after it
    assert line in stack.wake_up() and len(stack.wake_up().splitlines()) == 1
    assert stack.l3.search_raw("harbour lantern") == []
    assert line in capsysbinary.readouterr().err.decode()
    assert stack.status()["total_drawers"] > 10


# ── The content of an artifact ───────────────────────────────────────────


def test_an_artifact_with_a_secret_is_not_given_for_the_exact_one(terminal, tmp_path):
    out = tmp_path / "a.patch"
    for more in ((), ("--out", out)):
        done = terminal("artifact", "get", "patch", *more)
        assert (done.code, done.bytes) == (1, b"") and not out.exists()
        assert "1 secret(s)" in done.err and "--allow-redacted" in done.err
    done = terminal("artifact", "get", "patch", "--json")
    assert done.code == 1 and set(json.loads(done.out)) == {"error"}
    assert "--allow-redacted" in json.loads(done.out)["error"]


def test_it_is_given_with_a_warning_to_who_asks_for_it(terminal, tmp_path):
    out = tmp_path / "a.patch"
    ask = ("artifact", "get", "patch", "--allow-redacted")
    done = terminal(*ask)
    assert done.code == 0 and done.out == "+++ b/.env\n+DB_PASSWORD=[redacted assignment]\n"
    assert "Warning: secrets in the content are hidden" in done.err
    written = terminal(*ask, "--out", out)
    assert out.read_bytes() == done.bytes
    assert f"Wrote {len(done.bytes)} bytes" in written.out and "of the stored one" in written.out
    document = json.loads(terminal(*ask, "--json").out)
    assert document["content"] == done.out and "sha256" in document["redacted"]
    document = json.loads(terminal(*ask, "--json", "--out", out).out)
    assert "content" not in document and "sha256" in document["redacted"]


def test_an_artifact_with_nothing_to_hide_is_exact(terminal, tmp_path):
    exact = "+++ b/a\r\n+caf\u00e9\n".encode()
    out = tmp_path / "a.patch"
    for more in ((), ("--allow-redacted",)):
        done = terminal("artifact", "get", "plain", *more)
        assert (done.code, done.bytes, done.err) == (0, exact, "")
        written = terminal("artifact", "get", "plain", "--out", out, *more)
        assert out.read_bytes() == exact
        assert f"sha256={hashlib.sha256(exact).hexdigest()}\n" in written.out
        document = json.loads(terminal("artifact", "get", "plain", "--json", *more).out)
        assert document["content"].encode() == exact and "redacted" not in document


def test_a_patch_that_lost_a_secret_when_it_was_stored_says_so(terminal, tmp_path):
    # It is exact as stored, so nothing is hidden now, and git apply writes the placeholder.
    value, patch = _token(), tmp_path / "in.patch"
    patch.write_text(f"--- a/c.py\n+++ b/c.py\n@@ -1 +1,2 @@\n a\n+KEY = '{value}'\n")
    put = ("artifact", "put", "--created-by", "a", "--file", patch, "--json")
    stored = terminal(*put, "--kind=patch")
    record = json.loads(stored.out)
    assert stored.code == 0 and "1 placeholder" in record["warnings"][0]
    assert "Warning: " + record["warnings"][0] in stored.err
    got = terminal("artifact", "get", record["id"])
    assert got.code == 0 and "KEY = '[redacted github" in got.out and value not in got.out
    assert hashlib.sha256(got.bytes).hexdigest() == record["sha256"]
    assert got.err == f"Warning: {record['warnings'][0]}\n"
    shown = json.loads(terminal("artifact", "get", record["id"], "--json").out)
    assert shown["warnings"] == record["warnings"] and shown["content"] == got.out
    # A note is read, not applied.
    note = json.loads(terminal(*put, "--kind=note").out)
    assert "warnings" not in note and terminal("artifact", "get", note["id"]).err == ""


# ── A palace with nothing to hide ────────────────────────────────────────

READS = [
    ("search", "harbour token store"),
    ("wake-up",),
    ("status",),
    ("audit",),
    ("compress", "--dry-run"),
    ("hallways",),
    ("wings", "split", "--wing", "passwords"),
    ("logstream", "list"),
    ("logstream", "list", "--json"),
    ("logstream", "watch", "--from-start", "--idle-exit-ms", "50", "--json"),
]


@pytest.fixture
def tidy(terminal, tmp_path, monkeypatch):
    """Another palace, with no secret in it and names that sound like one."""
    from mempalace.logstream import Logstream
    from mempalace.palace import get_collection

    path = tmp_path / "tidy"
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(path))
    (terminal.home / ".mempalace" / "identity.txt").write_text("I am Atlas, the token keeper.")
    names = ("api-keys", "token-store", "secrets")
    get_collection(str(path), create=True).add(
        ids=[f"drawer_{room}" for room in names],
        documents=[
            f"{WORDS}\nself.api_key = api_key\nsee /srv/shop/token_store/{n}.md, \u00e9 \u2603"
            for n in names
        ],
        metadatas=[
            {
                "wing": "passwords",
                "room": room,
                "source_file": f"/srv/token_store/{room}.md",
                "added_by": "token-bot",
                "filed_at": "2026-12-01T10:00:00Z",
            }
            for room in names
        ],
    )
    with Logstream(db_path=str(path / "logstream.sqlite3")) as stream:
        stream.append_event(
            type="note.posted", stream=SHOP, room="secrets", from_agent="token-bot", body=WORDS
        )
    return terminal


@pytest.mark.parametrize("command", READS, ids=" ".join)
def test_a_command_on_clean_text_prints_the_same(tidy, monkeypatch, command):
    done = tidy(*command)
    assert done.code == 0 and "redacted" not in done.out
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    raw = tidy(*command)
    off = redact_gates.output_off_notice()
    assert off and done.out == raw.out.replace(f"\n  Note: {off}\n", "")
    assert command[0] == "status" or done.out == raw.out


def test_an_export_of_clean_text_is_the_same_files(tidy, tmp_path, monkeypatch):
    def files(name):
        assert tidy("export", tmp_path / name).code == 0
        folder = tmp_path / name
        return {str(f.relative_to(folder)): f.read_text() for f in folder.rglob("*.md")}

    shown = files("on")
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    raw = files("off")
    assert len(shown) == 4 and shown == raw


# ── The files of an export ───────────────────────────────────────────────


def test_an_export_names_the_file_of_a_drawer_and_counts_what_it_hid(terminal, tmp_path):
    folder = tmp_path / "exported"
    done = terminal("export", folder)
    assert done.code == 0
    hidden = int(re.search(r"Hidden: (\d+) secret", done.out)[1])
    text = "".join(f.read_text() for f in folder.rglob("*.md"))
    assert hidden >= 10 and text.count("[redacted") >= 10
    assert "token.md" in text and "notes.md" in text
    assert "/srv/" not in text and str(terminal.old.folder) not in text


def test_a_windows_path_gives_the_name_of_its_file_too(tidy, tmp_path, monkeypatch):
    from mempalace.palace import get_collection

    source = "C:\\Users\\Alice\\Private Folder\\plan.md"
    get_collection(os.environ["MEMPALACE_PALACE_PATH"]).add(
        ids=["w"], documents=["x"], metadatas=[{"wing": "w", "room": "r", "source_file": source}]
    )
    tidy("export", tmp_path / "out")
    text = (tmp_path / "out" / "w" / "r.md").read_text()
    assert "plan.md" in text and "Alice" not in text and "Private Folder" not in text


# ── A detector that does not work ────────────────────────────────────────

ANSWERS = {"status", "wake-up", "migrate"}


@pytest.mark.parametrize("gates", ["1", "0"])
@pytest.mark.parametrize("setting", BROKEN)
@pytest.mark.parametrize("command", RUN)
def test_a_command_says_which_setting_to_fix(
    terminal, model, settings, tmp_path, monkeypatch, command, setting, gates
):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", gates)
    if command == "rooms apply":  # it needs a room set
        terminal("rooms", "propose", "--wing", "shop")
        terminal("rooms", "propose", "--wing", "chats")
        for sent in model.values():
            sent.prompts.clear()
    settings(**BROKEN[setting])
    places = {"EXPORT": tmp_path / "exported", "LEGACY": terminal.old.folder / "legacy.sqlite3"}
    for argv in RUN[command]:
        done = terminal(*(places.get(word, word) for word in argv))
        said = done.out + done.err
        assert terminal.old.planted.left_in(said) == [] and "stone bridge" not in said
        assert "hunter2" not in said and "Traceback" not in said
        if command == "migrate":
            continue
        assert f"ecret redaction is unavailable (fix {setting} in config.json)" in said, argv
        if command in ANSWERS or argv[-1] == "job succeeded":  # the job ran
            assert done.code == 0
        else:
            assert done.code == 1, argv
            if "--json" in argv and command != "audit":
                assert set(json.loads(done.out)) == {"error"}
            else:  # it stopped before it did or said anything
                assert done.out == "", argv
    assert not (tmp_path / "exported").exists()
    assert not [prompt for sent in model.values() for prompt in sent.prompts]


# These store text or read files, so they stop, or leave a part out, and say why in their own words.
STORES = {
    "mine": [("mine", "NOTES"), ("mine", "NOTES", "--dry-run")],
    "mine --mode convos": [("mine", "CHATS", "--mode", "convos")],
    "mine --mode extract": [("mine", "NOTES", "--mode", "extract")],
    "sweep": [("sweep", "CHATS")],
    "init": [("init", "NOTES", "--yes", "--no-llm", "--auto-mine")],
}


@pytest.fixture
def folders(tmp_path):
    notes, chats = tmp_path / "notes", tmp_path / "chats"
    notes.mkdir(), chats.mkdir()
    text = "The harbour lantern was moved near the old stone bridge by Alice.\n"
    (notes / "notes.md").write_text(text * 30)
    (notes / "plan.docx").write_bytes(b"PK")
    turn = {"sessionId": "s1", "cwd": str(notes), "timestamp": "2026-12-01T10:00:00Z"}
    lines = [
        {**turn, "type": who, "uuid": f"u{n}", "message": {"role": who, "content": text * 3}}
        for n, who in enumerate(("user", "assistant") * 2)
    ]
    (chats / "s1.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
    return {"NOTES": notes, "CHATS": chats}


@pytest.mark.parametrize("command", STORES)
def test_a_command_that_stores_never_quotes_a_configured_pattern(
    terminal, folders, settings, tmp_path, monkeypatch, caplog, command
):
    palace = tmp_path / "own"
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    monkeypatch.setattr("mempalace.format_miner._extract_via_markitdown", lambda _: "A line. " * 99)
    settings(**BROKEN["secret_patterns"])
    for argv in STORES[command]:
        done = terminal(*(folders.get(word, word) for word in argv))
        said = done.out + done.err + caplog.text
        assert "hunter2" not in said, argv
        assert "fix secret_patterns in config.json" in said, argv


@pytest.mark.parametrize(
    "module, argv",
    [
        ("closet_llm", ("--palace", "PALACE", "--dry-run", "--model", "m")),
        ("diary_ingest", ("--palace", "PALACE", "--dir", "NOTES")),
        ("layers", ("wake-up", "--palace=PALACE")),
        ("entity_detector", ("NOTES",)),
        ("project_scanner", ("NOTES",)),
        ("normalize", ("CHATS/s1.jsonl",)),
        ("fact_checker", ("Alice moved the lantern.", "--palace", "PALACE")),
        ("dialect", ("NOTES/2026-12-01.md",)),
        ("general_extractor", ("NOTES/2026-12-01.md",)),
        ("split_mega_files", ("--source", "NOTES", "--dry-run")),
        ("repair", ("status", "--palace", "PALACE")),
    ],
)
def test_nor_does_a_module_that_is_run_alone(filled, folders, settings, module, argv):
    import subprocess

    (folders["NOTES"] / "notes.md").rename(folders["NOTES"] / "2026-12-01.md")
    settings(**BROKEN["secret_patterns"])
    places = {**{k: str(v) for k, v in folders.items()}, "PALACE": str(filled.folder / "palace")}
    argv = [re.sub("NOTES|CHATS|PALACE", lambda m: places[m[0]], word) for word in argv]
    env = {**os.environ, "MEMPALACE_LLM_ENDPOINT": "http://127.0.0.1:1/v1"}
    done = subprocess.run(
        [sys.executable, "-m", f"mempalace.{module}", *argv],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=100,
    )
    said = done.stdout + done.stderr
    assert "hunter2" not in said and "SecretPatternsUnavailable" not in said
    if module in ("closet_llm", "diary_ingest"):
        assert done.returncode == 1 and "Traceback" not in said
        assert "secret redaction is unavailable (fix secret_patterns in config.json)" in said


def test_the_status_still_counts(terminal, settings):
    settings(**BROKEN["secret_shapes"])
    said = terminal("status").out
    assert re.search(r"\d+ wings, \d+ rooms", said) and "WING:" not in said


def test_the_wake_up_is_one_line(terminal, settings):
    settings(**BROKEN["secret_shapes"])
    said = terminal("wake-up").out
    assert said.count("no stored text is shown until that is fixed") == 1
    assert "Atlas" not in said and "L1" not in said


def test_a_watcher_does_not_pass_the_events_it_could_not_show(terminal, settings, tmp_path):
    state = tmp_path / "cursor.json"
    watch = ("logstream", "watch", "--from-start", "--idle-exit-ms", "50", "--state-file", state)
    settings(**BROKEN["secret_shapes"])
    assert terminal(*watch).code == 1 and not state.exists()
    settings()
    assert "note.posted" in terminal(*watch).out and state.exists()


def test_with_the_filter_off_the_detector_is_not_asked(terminal, settings, monkeypatch):
    settings(**BROKEN["secret_shapes"])
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    done = terminal("logstream", "list", "--limit", "200")
    assert done.code == 0 and terminal.old.planted.left_in(done.out)


# ── A hub ────────────────────────────────────────────────────────────────


@pytest.fixture
def hub(terminal, monkeypatch):
    """A hub of a version with no filter: it answers what the test puts in ``answers``."""

    class Hub:
        pid, base_url, read_only, info = 1, "http://127.0.0.1:9", False, {}
        capabilities = ["search_cli_compatible"]
        answers: dict = {}

        def healthy(self):
            return True

        def call_tool(self, name, _arguments, **_):
            told = self.answers[name]
            if "refused" in told:
                return {"error": {"message": told["refused"]}}
            text = json.dumps(told)
            return {"result": {"content": [{"type": "text", "text": text}]}}

    found = Hub()
    find = SimpleNamespace(discover=lambda *_a, **_k: found)
    monkeypatch.setattr(cli, "HubClient", find)
    monkeypatch.setattr(cli, "search_fingerprint_matches", lambda *_: True)
    return found


SEARCH, MINE, SYNC = (("search", "lantern"), ("mine", "PROJECT"), ("sync", "--dry-run"))
_COUNTS = dict.fromkeys(
    ("scanned", "kept", "gitignored", "missing", "unresolved", "no_source", "out_of_scope"), 1
)


@pytest.mark.parametrize(
    "argv, answer",
    [
        (SEARCH, lambda t: {"results": [{"wing": "w", "room": "r", "text": t, "similarity": 1}]}),
        (SEARCH, lambda t: {"cli_output": f"  {t}\n", "cli_error_output": f"note: {t}\n"}),
        (SEARCH, lambda t: {"error": "no", "details": t}),
        (SEARCH, lambda t: {"refused": t}),
        (MINE, lambda t: {"success": True, "output": f"Filed {t}"}),
        (MINE, lambda t: {"success": False, "error": t}),
        (MINE, lambda t: {"refused": t}),
        (SYNC, lambda t: {"success": True, **_COUNTS, "by_source": {f"/srv/{t}": 1}}),
        (SYNC, lambda t: {"success": False, "error": t}),
        (SYNC, lambda t: {"refused": t}),
    ],
    ids=lambda value: value[0] if isinstance(value, tuple) else "",
)
def test_what_an_old_hub_answers(terminal, hub, tmp_path, argv, answer):
    value = _token()
    hub.answers = {f"mempalace_{argv[0]}": answer(f"see {value}")}
    done = terminal(*(tmp_path if word == "PROJECT" else word for word in argv))
    said = done.out + done.err
    assert "Traceback" not in said and value not in said
    assert "[redacted github" in said


# ── What goes wrong, and what is rare ────────────────────────────────────


def _fails(kind, text):
    def fail(*_args, **_kwargs):
        raise kind(text)

    return fail


FAILURES = {
    "a vocabulary the model breaks": (
        ("kg", "normalize"),
        "mempalace.kg_normalize.plan_normalize",
        ValueError,
    ),
    "a plan of the graph": (
        ("kg", "normalize", "--yes"),
        "mempalace.kg_normalize.load_normalize_plan",
        ValueError,
    ),
    "a model that gives no rooms": (
        ("rooms", "propose", "--wing", "shop"),
        "mempalace.rooms.propose_rooms",
        ValueError,
    ),
    "a room set": (
        ("rooms", "apply", "--wing", "shop"),
        "mempalace.rooms.load_room_set",
        ValueError,
    ),
    "a plan of tunnels": (
        ("tunnels", "propose", "--yes"),
        "mempalace.tunnels_tool.load_proposal",
        ValueError,
    ),
    "a plan of wings": (
        ("wings", "split", "--wing", "chats", "--yes"),
        "mempalace.wing_split.load_split_plan",
        ValueError,
    ),
    "a folder of a sync": (("sync", "--direct"), "mempalace.sync.sync_palace", ValueError),
    "a sync": (("sync", "--direct"), "mempalace.sync.sync_palace", OSError),
    "a compress that reads": (
        ("compress", "--dry-run"),
        "mempalace.palace._open_collection_or_explain",
        None,
    ),
    "a compress that writes": (
        ("compress",),
        "mempalace.palace.move_aaak_out_of_closets",
        OSError,
    ),
    "an event": (("logstream", "list"), "mempalace.logstream.Logstream.list_events", ValueError),
    "the queue of the daemon": (("sync", "--daemon"), "mempalace.daemon.submit_job", DaemonError),
}


@pytest.mark.parametrize("failure", FAILURES)
def test_what_a_command_says_when_it_fails(terminal, model, monkeypatch, failure):
    argv, where, kind = FAILURES[failure]
    value = _password()
    fail = _fails(kind or OSError, f"cannot read DB_PASSWORD={value} here")
    monkeypatch.setattr(where, fail if kind else lambda *_a, **_k: SimpleNamespace(get=fail))
    done = terminal(*argv)
    said = done.out + done.err
    assert done.code in (1, 2) and "Traceback" not in said
    assert "cannot read DB_PASSWORD=[redacted assignment] here" in said and value not in said


def test_an_answer_of_the_daemon_that_breaks_off(terminal, monkeypatch):
    """What it held of old jobs is not quoted: a cut in it leaves half a value, which no rule knows."""
    from mempalace import daemon

    value = _token()
    body = json.dumps({"jobs": [{"note": f"{_words(150)} pasted {value} there"}]})[:-3].encode()
    at = body.index(value.encode())
    assert at < 200 < at + len(value)
    answer = SimpleNamespace(status=200, read=lambda: body)
    line = SimpleNamespace(
        request=lambda *_, **__: None, getresponse=lambda: answer, close=lambda: None
    )
    client = daemon.DaemonClient.__new__(daemon.DaemonClient)
    client.token = "t"
    monkeypatch.setattr(client, "_verified_connection", lambda _timeout, _is_work: line)
    with pytest.raises(DaemonError, match="non-JSON") as raised:
        client.request("GET", "/jobs")

    def fail(*_, **__):
        raise raised.value

    monkeypatch.setattr("mempalace.daemon.submit_job", fail)
    done = terminal("sync", "--daemon")
    assert done.code == 1 and "non-JSON" in done.err
    assert not any(value[i : i + 6] in done.err for i in range(len(value) - 5))


@pytest.mark.parametrize("state", ["failed", "queued"])
def test_a_job_of_the_daemon_that_does_not_end_well(terminal, monkeypatch, state):
    value = _password()
    job = {"id": "job_1", "state": state, "error": {"message": f"DB_PASSWORD={value}"}}
    monkeypatch.setattr("mempalace.daemon.submit_job", lambda *_a, **_k: job)
    monkeypatch.setattr("mempalace.daemon.job_deferred_by_lock", lambda _job: state == "queued")
    done = terminal("sync", "--daemon")
    assert done.code == 1 and "DB_PASSWORD=[redacted assignment]" in done.err
    assert value not in done.out + done.err


def test_a_split_that_goes_on_with_another_plan(terminal, monkeypatch):
    from mempalace import wing_split

    value = _password()
    monkeypatch.setattr(wing_split, "load_split_plan", lambda *_: {"projects": {}, "unresolved": 0})
    monkeypatch.setattr(wing_split, "split_pending_path", lambda *_: str(terminal.home))
    fail = _fails(ValueError, f"not the plan of DB_PASSWORD={value}")
    monkeypatch.setattr(wing_split, "assert_split_pending_matches_plan", fail)
    done = terminal("wings", "split", "--wing", "chats", "--yes")
    assert done.code == 1 and "not the plan of DB_PASSWORD=[redacted assignment]" in done.out
    assert value not in done.out + done.err


@pytest.mark.parametrize("layer, reads", [("recall", "_get_drawer_rows"), ("search", "_query")])
def test_what_a_layer_says_when_it_fails(terminal, monkeypatch, layer, reads):
    value = _password()
    name = "_query_drawer_rows" if reads == "_query" else reads
    monkeypatch.setattr(layers, name, _fails(OSError, f"cannot read DB_PASSWORD={value}"))
    monkeypatch.setattr(layers, "_keyword_hits", lambda *_: None)  # they cannot answer either
    stack = layers.MemoryStack(palace_path=str(terminal.old.folder / "palace"))
    said = stack.recall(wing="shop") if layer == "recall" else stack.search("lantern")
    assert said.endswith(" error: cannot read DB_PASSWORD=[redacted assignment]")


@pytest.mark.parametrize("query", ["lantern", "wing with a long name", "note of the shop"])
def test_the_keyword_matches_of_a_broken_index(terminal, monkeypatch, query):
    """What a search falls back to is read from the same drawers, in the same wings and rooms."""
    monkeypatch.setattr(layers, "_query_drawer_rows", _fails(OSError, "the index is gone"))
    stack = layers.MemoryStack(palace_path=str(terminal.old.folder / "palace"))
    said = stack.search(query, n_results=50)
    assert "Keyword matches only" in said and "[1] " in said and "[redacted" in said
    assert terminal.old.planted.left_in(said) == []
    assert str(terminal.old.folder) not in said


@pytest.mark.parametrize(
    "argv",
    [
        ("logstream", "append", "--type", "note.posted", "--stream", SHOP, "--room", "r")
        + ("--body", "x", "--from-agent", "VALUE"),
        ("logstream", "ack", "event", "--from-agent", "VALUE"),
        ("artifact", "put", "--kind", "note", "--content", "x", "--created-by", "VALUE"),
        ("task", "create", "--project", "shop", "--from-agent", "VALUE", "--to-agent", "b-claude")
        + ("--goal", "g", "--branch", "main", "--base-commit", "a" * 40, "--done", "d"),
    ],
    ids=lambda argv: " ".join(argv[:2]),
)
def test_what_was_just_stored_is_shown_as_it_will_be(terminal, monkeypatch, argv):
    """With the gates of the stores off it is stored as it is."""
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    value = _token()
    done = terminal(*(value if word == "VALUE" else word for word in argv), "--json")
    assert done.code == 0 and value not in done.out and "[redacted github" in done.out


def test_the_launch_of_a_task(terminal, monkeypatch, tmp_path):
    """Its agent is a name out of the log. The line that is printed hides the secret in it. The agent
    that is launched gets the name and the id as they are stored, or it could not claim the task."""
    value, ran = _token(), []
    task = {"correlation_id": "c1", "to_agent": f"{value}-claude"}
    file = tmp_path / "task.json"
    file.write_text(json.dumps(task))
    monkeypatch.setattr("mempalace.tasks.validate_task_request", lambda *_a, **_k: task)
    monkeypatch.setattr(cli, "_validate_task_workspace", lambda *_: None)
    done_well = SimpleNamespace(returncode=0)
    monkeypatch.setattr("subprocess.run", lambda *a, **_k: ran.append(a) or done_well)
    asked = ("task", "launch", "--task-file", file, "--runner", "claude", "--workspace", tmp_path)
    done = terminal(*asked)
    assert ran and "as [redacted github" in done.out and value not in done.out
    [(command, *_)] = ran
    assert any(f"task c1 as {value}-claude." in word for word in command)


def test_every_line_of_an_import_that_needs_a_review(terminal, monkeypatch):
    from mempalace.knowledge_graph import entity_id_for_name

    values = [_password().lower() for _ in range(10)]
    names = [f"db_password={value}" for value in values]
    ids = [entity_id_for_name(name) for name in names]
    numbers = {"added": 1, "present": 0, "redacted": 0}
    clash = {"subject": ids[0], "predicate": names[1], "object": ids[2], "current_object": ids[3]}
    clash["id"] = "t"
    counts = {
        "entities": {
            **numbers,
            "conflicts": [{"name": names[4], "id": ids[5], "target_names": [names[6], names[7]]}],
        },
        "triples": {
            **numbers,
            "conflicts": [clash],
            "entity_conflicts": [ids[8]],
            "id_conflicts": [ids[9]],
        },
    }
    monkeypatch.setattr("mempalace.knowledge_graph.import_graph_rows", lambda *_a, **_k: counts)
    argv = ("kg", "import-legacy", "--from", terminal.old.folder / "legacy.sqlite3")
    done = terminal(*argv)
    assert done.code == 0 and done.out.count("[redacted assignment]") == len(values)
    assert not [value for value in values if value in done.out]
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    raw = terminal(*argv).out
    assert all(value in raw for value in values)


def test_a_room_that_is_named_by_a_secret(terminal, model):
    """The model may give back a name that is there already, and says what it likes of it."""
    fields = terminal.old.planted.fields
    name = next(
        v for v, field in fields.items() if field.startswith("room.name") and v != v.lower()
    )
    said = f"The harbour lantern near the old stone bridge. DB_PASSWORD={_password()}"
    model["rooms"].answer = lambda _prompt: {
        "rooms": [
            {"name": name, "description": said, "keywords": []},
            {"name": "recipes", "description": "Pasta, sauce and cheese", "keywords": []},
        ],
        "assignments": [],
    }
    proposed = terminal("rooms", "propose", "--wing", "shop")
    assert proposed.code == 0 and "DB_PASSWORD=[redacted assignment]" in proposed.out
    applied = terminal("rooms", "apply", "--wing", "shop", "--from", "all", "--threshold", "0")
    assert applied.code == 0 and applied.out.count("[redacted github") >= 2
    assert terminal.old.planted.left_in(proposed.out + applied.out) == []


def test_the_spellings_of_a_hallway(terminal, monkeypatch):
    value = _token()
    report = {"total": 2, "self_links": 1, "duplicates": 1, "removed": 0}
    report |= {"by_wing": {value: 2}, "sample": [f"{value} <-> Lantern"]}
    monkeypatch.setattr("mempalace.hallways.prune_spelling_hallways", lambda **_: report)
    done = terminal("hallways", "--prune-spellings")
    assert done.out.count("[redacted github") == 2 and value not in done.out


def test_the_plan_of_a_migration_of_wings(terminal, monkeypatch):
    value = _token()
    rows = [("a", {"wing": f"-{value}-"})]
    monkeypatch.setattr("mempalace.migrate._iter_collection_items", lambda *_: rows)
    done = terminal("migrate-wings", "--dry-run")
    assert "-> '[redacted github" in done.out and value.lower() not in done.out.lower()


def test_closets_made_by_a_model(tmp_path, settings, capsys, monkeypatch):
    from mempalace.palace import get_collection

    names = [_token(), _token(), _token()]
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    get_collection(str(tmp_path / "p"), create=True).add(
        ids=["a"],
        documents=["The lantern."],
        metadatas=[{"wing": names[0], "room": names[1], "source_file": f"/srv/{names[2]}.md"}],
    )
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")
    sent = []
    reply = {"choices": [{"message": {"content": '{"topics": ["lantern"]}'}}]}
    monkeypatch.setattr(
        closet_llm, "post_json", lambda _u, body, *_a, **_k: sent.append(json.dumps(body)) or reply
    )
    config = closet_llm.LLMConfig(endpoint="http://127.0.0.1:1/v1", model="m")
    for dry_run in (True, False):
        closet_llm.regenerate_closets(str(tmp_path / "p"), dry_run=dry_run, cfg=config)
        assert "[redacted github" in capsys.readouterr().out
    assert len(sent) == 1 and sent[0].count("[redacted github") == 3
    assert "/srv" not in sent[0]
    monkeypatch.setattr(closet_llm, "post_json", _fails(OSError, "no model"))
    closet_llm.regenerate_closets(str(tmp_path / "p"), cfg=config)
    said = capsys.readouterr().out
    assert "[FAIL] [redacted github" in said and not [n for n in names if n in said + sent[0]]
    settings(**BROKEN["secret_shapes"])
    with pytest.raises(redact.SecretPatternsUnavailable):
        closet_llm.regenerate_closets(str(tmp_path / "p"), dry_run=True, cfg=config)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "source, name",
    [
        ("/home/alice/Private Folder/plan.md", "plan.md"),
        ("C:\\Users\\Alice\\Private Folder\\plan.md", "plan.md"),
        ("diary", "diary"),
        ("", ""),
    ],
)
def test_the_model_of_the_closets_is_given_the_name_of_the_file_alone(
    settings, monkeypatch, source, name
):
    sent = []
    monkeypatch.setattr(closet_llm, "post_json", lambda _u, body, *_a, **_k: sent.append(body))
    config = closet_llm.LLMConfig(endpoint="http://127.0.0.1:1/v1", model="m")
    closet_llm._call_llm(config, source, "ops", "general", "The lantern.")
    prompt = sent[0]["messages"][0]["content"]
    assert f"Source: {name}\n" in prompt and "lice" not in prompt and "Private" not in prompt


# ── The rest ─────────────────────────────────────────────────────────────


def test_a_peer_that_fails_does_not_give_away_the_password_of_its_address(
    terminal, tmp_path, monkeypatch, caplog
):
    from mempalace import logsync

    value, palace = _password(), tmp_path / "own"
    palace.mkdir()
    address = f"http://sync:{value}@peer.example:9"
    peers = [{"name": "harbour", "url": address}, {"url": address}]
    (palace / "peers.json").write_text(json.dumps({"peers": peers}))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    monkeypatch.setattr(logsync, "_peer_get", _fails(OSError, f"{address}/sync: refused"))
    for more in ((), ("--json",)):
        done = terminal("logstream", "sync", *more)
        assert done.code == 1 and value not in done.out + done.err + caplog.text
        assert done.out.count("refused") == 2 and "harbour" in done.out
        assert "peer.example" in done.out and caplog.text.count("refused") >= 2


def test_a_round_of_peers_ends_when_the_detector_cannot_work(settings, monkeypatch, caplog):
    # What the hub runs in the background: no line of it is read by a filter.
    from mempalace import logsync

    value = _password()
    address = f"http://sync:{value}@peer.example:9"
    peers = [{"name": "harbour", "url": address}, {"url": address}]
    monkeypatch.setattr(logsync, "_peer_get", _fails(OSError, f"{address}/sync: refused"))
    settings(**BROKEN["secret_patterns"])
    results = logsync.sync_all(None, "unused", SimpleNamespace(peers=lambda: peers))
    assert len(results) == 2 and results[0]["peer_name"] == "harbour"
    for stats in results:
        assert stats["error"].startswith("OSError, not shown: secret redaction is unavailable")
        assert value not in stats["peer_name"] + stats["error"]
    assert value not in caplog.text and "hunter2" not in caplog.text


def test_a_model_that_helps_init_is_not_asked_and_the_pattern_not_quoted(
    folders, settings, tmp_path, capsys
):
    from mempalace.cli import _run_pass_zero
    from mempalace.project_scanner import discover_entities

    provider = SimpleNamespace(classify=_fails(AssertionError, "the model was asked"))
    settings(**BROKEN["secret_patterns"])
    notes = str(folders["NOTES"])
    assert _run_pass_zero(notes, str(tmp_path / "own"), provider) is None
    discover_entities(notes, llm_provider=provider, show_progress=False)
    captured = capsys.readouterr()
    why = "secret redaction is unavailable (fix secret_patterns in config.json)"
    assert "hunter2" not in captured.out + captured.err
    assert f"Skipping the LLM corpus-origin tier: {why}" in captured.out
    assert f"origin.json: {why}" in captured.err and f"LLM refine skipped: {why}" in captured.err


def test_a_search_that_includes_pictures(terminal, monkeypatch):
    from mempalace import searcher

    value = _password()
    hit = {"source_file": "a.png", "path": f"/srv/{_token()}/a.png", "similarity": 0.5}
    hit |= {"media_type": "image/png", "result_type": "asset", "available": True}
    hit |= {"text": f"DB_PASSWORD={value}"}
    monkeypatch.setattr(searcher, "search_memories", lambda *_a, **_k: {"results": [hit]})
    done = terminal("search", "lantern", "--include-media")
    assert done.code == 0 and "a.png" in done.out and "/srv/[redacted github" in done.out
    assert value not in done.out


def test_a_search_without_vectors(terminal, capsysbinary):
    from mempalace import searcher

    path = str(terminal.old.folder / "palace")
    searcher._print_search_results_bm25_only("harbour lantern", path, None, None, 60)
    said = capsysbinary.readouterr().out.decode()
    assert "[redacted" in said and terminal.old.planted.left_in(said) == []


@pytest.mark.parametrize("setting", [None, "secret_shapes"])
def test_the_summary_of_a_migration(terminal, settings, monkeypatch, setting, tmp_path):
    """The names of the wings, or how many there are: the drawers move as they are."""
    from mempalace import migrate

    name = _token()
    rows = [{"id": "a", "document": "x", "metadata": {"wing": name, "room": "r"}}]
    monkeypatch.setattr(migrate, "extract_drawers_from_sqlite", lambda *_: rows)
    monkeypatch.setattr(migrate, "_verify_collection_writable", _raise, raising=False)
    monkeypatch.setattr("chromadb.PersistentClient", _raise)
    if setting:
        settings(**BROKEN[setting])
    done = terminal("migrate", "--dry-run")
    said = done.out + done.err
    assert "Summary:" in said and name not in said
    assert ("1 wings. Secret redaction is unavailable" if setting else "WING: [redacted") in said


def _raise(*_args, **_kwargs):
    raise RuntimeError("not readable")


def test_an_id_of_the_graph_is_read_as_the_names_it_was_made_from(settings):
    from mempalace import knowledge_graph

    value = _password().lower()
    stored = knowledge_graph.entity_id_for_name(f"db_password={value} 100%")
    assert "%5F" in stored and "%25" in stored and value in stored
    assert knowledge_graph.id_as_spelled(stored) == f"db_password={value}_100%"
    plain = knowledge_graph.entity_id_for_name("token_store 100%")
    assert knowledge_graph._redact_ids(stored, plain, None) == [
        "db_password=[redacted assignment]",
        plain,
        None,
    ]
    assert value not in cli._shown_id(stored) and cli._shown_id(plain) == plain


def test_an_error_text_never_quotes_the_settings(settings):
    settings(**BROKEN["secret_patterns"])
    with pytest.raises(redact.SecretPatternsUnavailable) as broken:
        redact_gates.check_output()
    for exc in (broken.value, "any text"):
        assert "fix secret_patterns" in cli._error_text(exc)
        assert "hunter2" not in cli._error_text(exc)


NEEDS_THE_KEY = {"compress", "kg import-legacy", "kg normalize"}  # to store what they make


@pytest.mark.parametrize("command", sorted(set(RUN) - NEEDS_THE_KEY - NOTHING_OLD))
def test_a_command_that_reads_needs_no_key(terminal, model, settings, tmp_path, command):
    """The hash of a placeholder only tells two values apart."""
    (settings.folder / "redaction.key").write_text("not a key")
    said = _run(terminal, tmp_path, command)
    if command == "rooms propose":
        said += model["rooms"].prompts[0]
    assert terminal.old.planted.left_in(said) == []
    assert "[redacted" in said
    if not command.startswith("logstream"):  # an event of another test here was stored with one
        assert "hmac:" not in said


def test_nor_does_the_question_of_a_search(terminal, settings):
    (settings.folder / "redaction.key").write_text("not a key")
    value = _token()
    done = terminal("search", f"harbour lantern {value}")
    assert done.code == 0 and value not in done.out + done.err
