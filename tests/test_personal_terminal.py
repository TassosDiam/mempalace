"""What is given to a command with a stand-in in it: it is stored and looked for with the name, and the
command prints the stand-in. An agent runs these commands, and a user copies what an agent showed."""
# ruff: noqa: F811  (the fixtures of the other doors)

from __future__ import annotations

import argparse
import json
import runpy
import sys
from types import SimpleNamespace

import pytest
from test_personal_doors import _drawers, _stream, cfg, run  # noqa: F401

from mempalace import cli, redact_gates as gates
from mempalace.personal import commands, entries, reveal, terminal

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία",),
    "PERSON_3": ('Zoe "Lamp" Arden',),
    "HOST_1": ("harbour-box",),
}
SAID = ("kostas", "vren", "μαρί", "harbour", "arden")
NOTE = ("logstream", "append", "--type", "note.posted", "--stream", "project/shop")
NOTE += ("--room", "general")


@pytest.fixture(autouse=True)
def listed(cfg):
    entries.save(LIST)
    return cfg


@pytest.fixture
def clean(run):
    """Run a command, and look that it says no name."""

    def command(*argv, **given):
        done = run(*argv, **given)
        for name in SAID:
            assert name not in (done.out + done.err).lower(), (name, argv)
        return done

    return command


def _events(cfg):
    with _stream(cfg) as stream:
        return stream.list_events(limit=50)


def _metadatas(cfg):
    from mempalace.palace import get_collection

    return get_collection(str(cfg.palace), create=False).get(include=["metadatas"])["metadatas"]


# ── Every argument says what it holds ────────────────────────────────────


class _Stop(Exception):
    pass


@pytest.fixture(scope="module")
def given():
    """The arguments of every command that take a value."""
    found = []

    def grab(parser, *_args, **_kwargs):
        found.append(parser)
        raise _Stop

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(argparse.ArgumentParser, "parse_args", grab)
        patch.setattr(sys, "argv", ["mempalace", "status"])
        with pytest.raises(_Stop):
            cli._run_command()
    out = {}

    def walk(parser, path):
        own, below = set(), []
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                below += action.choices.items()
            elif action.nargs != 0 and action.dest != "help":
                own.add(action.dest)
        out[" ".join(path)] = own
        for name, inner in below:
            walk(inner, [*path, name])

    walk(found[0], [])
    return out


def _declared(command):
    return {name for names in commands.HOLDS.get(command, {}).values() for name in names.split()}


def test_every_argument_that_takes_a_value_is_declared(given):
    assert len(given) > 60
    everywhere = given[""] | {"backend"}
    assert everywhere == _declared("")
    left = {
        command: names - _declared(command) - everywhere
        for command, names in given.items()
        if command.partition(" ")[0] not in commands.NEVER
    }
    assert {command: names for command, names in left.items() if names} == {}


def test_nothing_else_is_declared(given):
    alone = {name for name in commands.HOLDS if name.startswith("python -m ")}
    assert commands.HOLDS.keys() - alone <= given.keys()
    for command in commands.HOLDS.keys() - alone:
        assert _declared(command) <= given[command] | {"backend"}, command
    assert {kind for holds in commands.HOLDS.values() for kind in holds} <= reveal.KINDS


def test_a_command_that_only_reads_is_one_that_there_is(given):
    assert commands.READS <= given.keys()


# ── What a command stores ────────────────────────────────────────────────


def test_an_event_is_stored_with_the_names(cfg, clean):
    done = clean(
        *NOTE[:-3], "project/[HOST_1]", "--room", "[PERSON_1]", "--from-agent", "[PERSON_2]",
        "--to-agent", "[HOST_1]", "--topic", "[PERSON_1]", "--correlation-id", "task_[PERSON_1]_a",
        "--body", "ask [PERSON_1] of ~/shop",
        "--metadata", '{"by": "[PERSON_3]", "of": ["[HOST_1]"]}',
    )  # fmt: skip
    (event,) = _events(cfg)
    assert done.code == 0 and "ask [PERSON_1] of ~/shop" in done.out
    assert event["stream"] == "project/harbour-box" and event["room"] == "Kostas Vren"
    assert (event["from_agent"], event["to_agent"]) == ("Μαρία", "harbour-box")
    assert event["topic"] == "Kostas Vren" and event["correlation_id"] == "task_Kostas Vren_a"
    assert event["body"] == "ask Kostas Vren of ~/shop"
    assert event["metadata"] == {"by": 'Zoe "Lamp" Arden', "of": ["harbour-box"]}


def test_a_text_from_a_file_is_stored_with_the_names_too(cfg, clean):
    file = cfg.all / "note.md"
    file.write_bytes("by [PERSON_1]\r\n".encode())
    assert clean(*NOTE, "--from-agent", "a", "--body-file", file).code == 0
    assert clean(*NOTE, "--from-agent", "a", "--body-file", "-", stdin="by [HOST_1]\n").code == 0
    assert {event["body"] for event in _events(cfg)} == {"by Kostas Vren\r\n", "by harbour-box\n"}


def test_an_answer_to_an_event_is_stored_with_the_names(cfg, clean):
    assert clean(*NOTE, "--from-agent", "a", "--body", "x").code == 0
    (event,) = _events(cfg)
    done = clean(
        "logstream", "ack", event["id"], "--from-agent", "[PERSON_1]", "--body", "[HOST_1]"
    )
    ack = next(one for one in _events(cfg) if one["id"] != event["id"])
    assert done.code == 0 and (ack["from_agent"], ack["body"]) == ("Kostas Vren", "harbour-box")


TASK = ("task", "create", "--from-agent", "a", "--to-agent", "b-claude", "--branch", "main")
TASK += ("--base-commit", "a" * 40)


def test_a_task_is_stored_with_the_names(cfg, clean):
    file = cfg.all / "done.md"
    file.write_text("[PERSON_2] says so")
    said = clean(
        *TASK, "--project", "[HOST_1]", "--goal", "Ask [PERSON_1]", "--done-file", file, "--json"
    )
    (event,) = _events(cfg)
    assert said.code == 0 and "Kostas Vren" in event["body"] and "Μαρία says so" in event["body"]
    assert event["stream"] == "project/harbour_box"
    told = json.loads(said.out)
    assert told["task"]["correlation_id"] in told["handoff"]


def test_an_artifact_is_stored_as_it_is_written_and_that_is_said(cfg, clean):
    put = ("artifact", "put", "--kind", "note", "--created-by", "[PERSON_1]")
    done = clean(*put, "--content", "+ [HOST_1]", "--json")
    stored = json.loads(done.out)
    assert "[HOST_1]" in done.err and "as it is written" in done.err
    file = cfg.all / "a.patch"
    file.write_text("+ [PERSON_2]")
    assert "[PERSON_2]" in clean(*put, "--file", file).err
    with _stream(cfg) as stream:
        artifact = stream.get_artifact(stored["id"])
    assert (artifact["content"], artifact["created_by"]) == ("+ [HOST_1]", "Kostas Vren")
    done = clean(*put, "--file", "-", "--json", stdin="+ [PERSON_1]")
    assert "[PERSON_1]" in done.err
    done = clean(*put, "--json", stdin="+ [PERSON_1]")
    assert "[PERSON_1]" in done.err
    with _stream(cfg) as stream:
        assert stream.get_artifact(json.loads(done.out)["id"])["content"] == "+ [PERSON_1]"
    assert "as it is written" not in clean(*put, "--content", "plain").err


def test_a_mine_goes_to_the_wing_of_the_name(cfg, clean):
    folder = cfg.all / "harbour-box" / "plans"
    folder.mkdir(parents=True)
    (folder / "a.md").write_text("The lantern hangs in the window all winter long.\n" * 9)
    shown = str(folder).replace("harbour-box", "[HOST_1]")
    done = clean("mine", shown, "--wing", "[PERSON_1]", "--agent", "[PERSON_2]")
    assert done.code == 0, done.err
    assert {(m["wing"], m["added_by"]) for m in _metadatas(cfg)} == {("kostas_vren", "Μαρία")}


def test_what_was_kept_as_it_is_written_is_said_once(cfg, clean):
    done = clean(*NOTE, "--from-agent", "a", "--body", "[PERSON_1], [PERSON_9] and [PERSON_9]")
    assert done.code == 0 and done.err.count("[PERSON_9]") == 1 and "[PERSON_1]" not in done.err
    assert _events(cfg)[0]["body"] == "Kostas Vren, [PERSON_9] and [PERSON_9]"


@pytest.mark.parametrize("code, said", [(0, True), (None, True), (1, False), ("why", False)])
def test_it_is_said_when_a_command_ends_well(capsys, code, said):
    with pytest.raises(SystemExit), terminal.opened("logstream append", {"body": "[PERSON_9]"}):
        sys.exit(code)
    assert ("[PERSON_9]" in capsys.readouterr().err) is said


def test_a_command_that_answers_calls_is_not_one_call():
    """Else what one agent was shown would be hidden, and said, in the answers to every other."""
    with terminal.opened("serve", {"host": "127.0.0.1"}):
        with gates.one_call() as first:
            pass
        with gates.one_call() as second:
            assert second is not first
    with terminal.opened("logstream append", {"body": "x"}):
        with gates.one_call() as first:
            pass
        with gates.one_call() as second:
            assert second is first


def test_a_folder_that_is_called_so_is_that_folder(cfg, run):
    """The one who typed it sees its name."""
    folder = cfg.all / "[PERSON_1]"
    folder.mkdir()
    (folder / "a.md").write_text("The lantern hangs in the window all winter long.\n" * 9)
    assert run("mine", folder, "--wing", "shop").code == 0
    assert {m["source_file"] for m in _metadatas(cfg)} == {str(folder / "a.md")}


# ── What stops it ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "command",
    [
        (*NOTE, "--from-agent", "[PERSON_7]", "--body", "x"),
        (*NOTE, "--from-agent", "a", "--status", "[PERSON_1]"),  # it takes no name
        ("mine", "FOLDER", "--wing", "[PERSON_7]"),
        ("search", "lantern", "--wing", "[PERSON_7]"),
        ("artifact", "get", "art_[PERSON_7]"),
        ("--palace", "/srv/[HOST_1]", *NOTE, "--from-agent", "a", "--body", "x"),
        ("--palace", "/srv/[HOST_1]", "status"),
        ("--palace", "/srv/[HOST_1]", "search", "lantern"),
    ],
)
def test_a_command_that_cannot_put_it_back_does_nothing(cfg, clean, command):
    done = clean(*(str(cfg.all) if word == "FOLDER" else word for word in command))
    assert done.code == 1 and done.out == "" and len(done.err.splitlines()) == 1
    assert "not run" in done.err and ("[PERSON_" in done.err or "[HOST_1]" in done.err)
    assert _events(cfg) == [] and not (cfg.palace / "chroma.sqlite3").exists()


def test_a_command_that_answers_in_json_says_so_in_it(cfg, clean):
    done = clean(*NOTE, "--from-agent", "[PERSON_7]", "--body", "x", "--json")
    assert done.code == 1 and "[PERSON_7]" in json.loads(done.out)["error"]


def test_with_the_list_lost_a_mine_goes_on_and_one_with_a_stand_in_does_not(cfg, run):
    folder = cfg.all / "plans"
    folder.mkdir()
    (folder / "a.md").write_text("The lantern hangs in the window all winter long.\n" * 9)
    cfg.list.write_text("{")
    assert run("mine", folder, "--wing", "[PERSON_1]").code == 1
    assert not (cfg.palace / "chroma.sqlite3").exists()
    assert run("mine", folder, "--wing", "shop").code == 0
    assert {m["wing"] for m in _metadatas(cfg)} == {"shop"}


def test_with_the_switch_off_it_is_a_text_like_any_other(cfg, run, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    done = run(*NOTE, "--from-agent", "[PERSON_1]", "--body", "by [PERSON_1]")
    (event,) = _events(cfg)
    assert done.code == 0 and done.err == ""
    assert (event["from_agent"], event["body"]) == ("[PERSON_1]", "by [PERSON_1]")


def test_a_command_without_one_does_not_look_for_any(cfg, clean, monkeypatch):
    """The hooks start these, and have no time for it."""
    monkeypatch.setattr(gates, "reveal_arguments", lambda *_, **__: 1 / 0)
    assert clean(*NOTE, "--from-agent", "a", "--body", "x").code == 0


@pytest.mark.parametrize("command", sorted(commands.NEVER))
def test_what_the_user_says_of_the_list_is_never_opened(command):
    with terminal.opened(command, {"entry": "[PERSON_1]"}, None) as (given, why):
        assert given == {"entry": "[PERSON_1]"} and why is None


# ── What a command looks for ─────────────────────────────────────────────


def test_a_search_looks_for_the_name_in_its_wing(cfg, clean, monkeypatch):
    from mempalace import searcher

    asked = []
    monkeypatch.setattr(searcher, "search", lambda **given: asked.append(given) or print(given))
    done = clean("search", "where is [PERSON_1]", "--wing", "[PERSON_1]", "--room", "[HOST_1]")
    ((one),) = asked
    assert done.code == 0
    assert (one["query"], one["wing"], one["room"]) == (
        "where is Kostas Vren",
        "kostas_vren",
        "harbour-box",
    )


def test_a_long_question_is_cut_before_the_names_are_put_in(cfg, clean, monkeypatch):
    from mempalace import searcher

    asked = []
    monkeypatch.setattr(searcher, "search", lambda **given: asked.append(given["query"]))
    done = clean("search", "You are a helpful assistant. " * 40 + "Where is [PERSON_1]?")
    assert asked == ["Where is Kostas Vren"]
    shown = "Where is [PERSON_1]"
    assert f"{len(shown)} chars; searching for: {shown}" in done.err


def test_a_search_in_a_hub_is_sent_with_the_names(cfg, clean, monkeypatch):
    sent = []

    def call_tool(tool, arguments, **how):
        sent.append((tool, arguments, how.get("as_written", False)))
        text = json.dumps({"cli_output": "  Results for: [PERSON_1]\n"})
        return {"result": {"content": [{"type": "text", "text": text}]}}

    hub = SimpleNamespace(
        capabilities=["search_cli_compatible"], info={}, pid=1, base_url="http://127.0.0.1:1"
    )
    hub.healthy, hub.call_tool = (lambda: True), call_tool
    monkeypatch.setattr(cli.HubClient, "discover", lambda *_, **__: hub)
    monkeypatch.setattr(cli, "search_fingerprint_matches", lambda *_: True)
    assert clean("search", "where is [PERSON_1]", "--wing", "[PERSON_1]").code == 0
    ((tool, arguments, as_written),) = sent
    assert (arguments["query"], arguments["wing"]) == ("where is Kostas Vren", "kostas_vren")
    # so the hub is still asked whether it hides the same names
    assert tool == "mempalace_search" and not as_written


def test_events_are_found_by_what_was_shown(cfg, clean):
    with _stream(cfg) as stream:
        for who, task in (
            ("Kostas Vren", "task_kostas_vren_0a1b2c3d4e5f"),
            ("kostas-vren", "b"),
            (f"{cfg.home}/shop", "c"),
        ):
            stream.append_event(
                type="note.posted", stream="project/shop", room="general", from_agent=who,
                correlation_id=task, body="x",
            )  # fmt: skip
    shown = json.loads(clean("logstream", "list", "--json").out)["events"]
    assert len({event["from_agent"] for event in shown}) == 3
    assert any(event["from_agent"].startswith("~/shop~") for event in shown)
    for event in shown:
        for key in ("from_agent", "correlation_id"):
            flag = f"--{key.replace('_', '-')}"
            found = json.loads(clean("logstream", "list", "--json", flag, event[key]).out)["events"]
            assert [one["id"] for one in found] == [event["id"]], event[key]


def test_rooms_are_taken_from_a_list_of_them(cfg):
    with terminal.opened(
        "rooms apply", {"from_rooms": "[HOST_1],general, [PERSON_1]"}, None
    ) as got:
        assert got == ({"from_rooms": "harbour-box,general,Kostas Vren"}, None)


def test_the_next_command_that_is_shown_finds_the_same_wing(cfg, clean):
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace), create=True).add(
        ids=["d"], documents=["a lantern"], metadatas=[{"wing": "Kostas Vren", "room": "general"}]
    )
    done = clean("rooms", "apply", "--wing", "Kostas Vren")
    shown = done.out.rpartition("--wing ")[2].strip()
    assert done.code == 1 and shown.startswith("[PERSON_1]~")
    again = clean("rooms", "apply", "--wing", shown)
    assert again.out == done.out


def test_what_a_command_put_back_is_hidden_in_what_it_prints(cfg, run, monkeypatch):
    """A word that is listed in one case is hidden in every case where the command put it."""
    entries.save({**LIST, "PERSON_4": ("=Mark",)})
    monkeypatch.setattr(cli, "cmd_hallways", lambda args: print(f"none in {args.wing}"))
    assert run("hallways", "--wing", "[PERSON_4]").out == "none in [PERSON_4]\n"


# ── A module that is run alone ───────────────────────────────────────────


def _alone(monkeypatch, module, *argv, **fakes):
    """Run ``module`` as ``python -m`` does, with its own functions as they are."""
    monkeypatch.setattr(sys, "argv", [module, *map(str, argv)])
    streams = sys.stdout, sys.stderr
    try:
        with gates.one_call():  # so what it opened does not go on to the next test
            runpy.run_module(f"mempalace.{module}", run_name="__main__", alter_sys=False)
    finally:
        sys.stdout.flush()
        sys.stdout, sys.stderr = streams


def test_a_diary_that_is_filed_alone_goes_to_the_wing_of_the_name(cfg, monkeypatch, capsys):
    days = cfg.all / "days"
    days.mkdir()
    (days / "2026-12-01.md").write_text("## A day\n\n" + "The lantern hangs in the window.\n" * 9)
    _alone(
        monkeypatch, "diary_ingest", "--dir", days, "--palace", cfg.palace, "--wing", "[PERSON_1]"
    )
    assert {m["wing"] for m in _metadatas(cfg)} == {"kostas_vren"}
    assert "kostas" not in capsys.readouterr().out.lower()


def test_closets_are_written_alone_for_the_wing_of_the_name(cfg, monkeypatch, capsys):
    _drawers(cfg, "a lantern")
    argv = ("--dry-run", "--endpoint", "http://127.0.0.1:1/v1", "--model", "m", "--wing")
    _alone(monkeypatch, "closet_llm", "--palace", cfg.palace, *argv, "shop")
    assert "for 1 source files" in capsys.readouterr().out
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace)).update(ids=["d0"], metadatas=[{"wing": "kostas_vren"}])
    _alone(monkeypatch, "closet_llm", "--palace", cfg.palace, *argv, "[PERSON_1]")
    assert "for 1 source files" in capsys.readouterr().out


def test_the_layers_are_asked_alone_with_the_names(cfg, monkeypatch, capsys):
    _drawers(cfg, "Kostas Vren hangs a lantern")
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace)).update(ids=["d0"], metadatas=[{"wing": "kostas_vren"}])
    _alone(monkeypatch, "layers", "recall", f"--palace={cfg.palace}", "--wing=[PERSON_1]")
    assert "[PERSON_1] hangs a lantern" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="PERSON_7"):
        _alone(monkeypatch, "layers", "recall", f"--palace={cfg.palace}", "--wing=[PERSON_7]")


def test_the_layers_search_alone_for_the_names(cfg, monkeypatch, capsys):
    from mempalace.backends.embedding_wrapper import EmbeddingCollection

    _drawers(cfg, "a lantern")
    asked, query = [], EmbeddingCollection.query
    monkeypatch.setattr(
        EmbeddingCollection, "query", lambda *a, **given: asked.append(given) or query(*a, **given)
    )
    _alone(monkeypatch, "layers", "search", "where is [PERSON_1]", f"--palace={cfg.palace}")
    assert asked[0]["query_texts"] == ["where is Kostas Vren"]
    said = capsys.readouterr().out
    assert 'RESULTS for "where is [PERSON_1]"' in said and "Kostas" not in said


def test_a_palace_is_scanned_alone_for_the_wing_of_the_name(cfg, monkeypatch, capsys):
    _drawers(cfg, "a lantern", "a hook")
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace)).update(ids=["d0"], metadatas=[{"wing": "kostas_vren"}])
    _alone(monkeypatch, "repair", "scan", "--palace", cfg.palace, "--wing", "[PERSON_1]")
    said = capsys.readouterr().out
    assert "Found 1 IDs" in said and "Scanning wing: [PERSON_1]" in said


def test_a_text_is_checked_alone_with_the_names(cfg, monkeypatch, capsys):
    from mempalace import paths
    from mempalace.knowledge_graph import KnowledgeGraph

    graph = KnowledgeGraph(db_path=paths.knowledge_graph_path(str(cfg.palace), explicit=True))
    graph.add_triple("Kostas", "husband", "Zoe")
    graph.close()
    with pytest.raises(SystemExit):
        _alone(monkeypatch, "fact_checker", "[PERSON_1.2] is Zoe's brother", "--palace", cfg.palace)
    said = capsys.readouterr().out
    assert "relationship_mismatch" in said and "[PERSON_1.2]" in said and "Kostas" not in said


# ── Every argument of every command ──────────────────────────────────────

ARGUMENTS = [
    (command, kind, name)
    for command, holds in commands.HOLDS.items()
    for kind, names in holds.items()
    for name in names.split()
    if command and kind != "query"
]


@pytest.mark.parametrize("command, kind, name", ARGUMENTS, ids=map(" ".join, ARGUMENTS))
def test_each_is_opened_as_it_says(command, kind, name):
    value, opened = "[HOST_1]", "harbour-box"
    if name == "wing":
        opened = "harbour_box"  # as the tools write one
    if name in ("include_ignored", "artifact_id") and command != "artifact get":
        value, opened = [value, "x"], [opened, "x"]
    given = {name: value, "other": 3, "palace": None}
    with terminal.opened(command, given) as (found, why):
        if kind == "plain" and command not in commands.READS:
            assert "takes no name" in why and found == given
        else:
            assert why is None
            assert found == {**given, name: value if kind in ("plain", "exact") else opened}
