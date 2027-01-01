"""Each door with the switch of the personal list on: what it lets in, and what it shows where the
functions that every answer passes are not enough."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import runpy
import sys
import threading
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from _old_palace import unknown_fields

from mempalace import cli, mcp_server
from mempalace.logstream import LOGSTREAM_DB_FILENAME, Logstream
from mempalace.personal import entries, palace_record, terminal

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "HOST_1": ("harbour-box",),
    "USER_1": ("=zoeuser",),
}
STAND_IN = "stands for a value that is hidden from agents"


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, home, palace = tmp_path / "config", tmp_path / "home" / "zoeuser", tmp_path / "palace"
    for made in (folder, home, palace):
        made.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    for name in ("MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS"):
        monkeypatch.delenv(name, raising=False)
    entries.save(LIST)
    return SimpleNamespace(list=folder / "personal.json", home=home, palace=palace, all=tmp_path)


@pytest.fixture
def run(monkeypatch, capsysbinary):
    def command(*argv, stdin=None):
        monkeypatch.setattr(sys, "argv", ["mempalace", *map(str, argv)])
        if stdin is not None:
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin.encode())))
        code = 0
        try:
            cli.main()
        except SystemExit as stopped:
            code = stopped.code or 0
        out, err = capsysbinary.readouterr()
        return SimpleNamespace(code=code, bytes=out, out=out.decode(), err=err.decode())

    return command


def _stream(cfg):
    return Logstream(db_path=str(cfg.palace / LOGSTREAM_DB_FILENAME))


# ── A stand-in that is given to the terminal ─────────────────────────────

NOTE = ("logstream", "append", "--type", "note.posted", "--stream", "project/shop")
NOTE += ("--room", "general")
WRITES = {
    "append": (*NOTE, "--from-agent", "a", "--body", "ask [PERSON_1]"),
    "append, a name": (*NOTE, "--from-agent", "[PERSON_1]", "--body", "x"),
    "append, metadata": (*NOTE, "--from-agent", "a", "--metadata", '{"by": "[PERSON_1]"}'),
    "append, a file": (*NOTE, "--from-agent", "a", "--body-file", "FILE"),
    "ack": ("logstream", "ack", "EVENT", "--from-agent", "b", "--body", "told [PERSON_1]"),
    "artifact": ("artifact", "put", "--kind", "note", "--created-by", "a", "--content", "[HOST_1]"),
    "artifact, a file": ("artifact", "put", "--kind", "n", "--created-by", "a", "--file", "FILE"),
    "artifact, stdin": ("artifact", "put", "--kind", "note", "--created-by", "a"),
    "task": ("task", "create", "--project", "shop", "--from-agent", "a", "--to-agent", "b-claude")
    + ("--goal", "Ask [PERSON_1]", "--done", "x", "--branch", "main", "--base-commit", "a" * 40),
    "mine": ("mine", "FOLDER", "--wing", "[PERSON_1]"),
}


@pytest.mark.parametrize("command", WRITES)
@pytest.mark.parametrize("on", [True, False])
def test_a_command_that_writes_refuses_a_stand_in(cfg, run, monkeypatch, command, on):
    file, folder = cfg.all / "note.md", cfg.all / "project"
    file.write_text("by [PERSON_1]\n")
    folder.mkdir()
    with _stream(cfg) as stream:
        event = stream.append_event(
            type="note.posted", stream="project/shop", room="general", from_agent="a", body="x"
        )
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1" if on else "0")
    places = {"FILE": file, "FOLDER": folder, "EVENT": event["id"]}
    done = run(*(places.get(word, word) for word in WRITES[command]), stdin="by [PERSON_1]\n")
    assert (STAND_IN in done.err) is on, done.err
    if on:
        assert done.code == 1
        with _stream(cfg) as stream:
            assert len(stream.list_events(limit=10)) == 1


def test_a_command_that_reads_takes_one(cfg, run):
    done = run("logstream", "list", "--stream", "[PERSON_1]")
    assert done.code == 0 and STAND_IN not in done.err


def test_the_palace_of_the_command_counts_for_the_list(cfg, run):
    # another palace has seen a longer list: the one that stands here has lost entries
    other = cfg.all / "other"
    other.mkdir()
    palace_record.remember(str(other), {**LIST, "HOST_2": ("north-box",)})
    read = ("logstream", "list")
    assert run(*read).code == 0
    done = run("--palace", other, *read)
    assert done.code == 1 and "personal list of 4 entries" in done.err


# ── What a command prints ────────────────────────────────────────────────


def _project(cfg):
    """A folder and a file that are called by names, as the files of a client are."""
    folder = cfg.all / "harbour-box" / "plans"
    folder.mkdir(parents=True)
    (folder / "kostas_vren.md").write_text(
        "The lantern hangs in the harbour all winter long.\n" * 9
    )
    return folder


def _chats(cfg):
    folder = cfg.all / "harbour-box" / "chats"
    folder.mkdir(parents=True)
    turn = {"sessionId": "s1", "cwd": str(folder), "timestamp": "2026-12-01T10:00:00Z"}
    lines = [
        {**turn, "type": who, "uuid": f"u{n}", "message": {"role": who, "content": "lantern " * 30}}
        for n, who in enumerate(("user", "assistant") * 2)
    ]
    (folder / "s1.jsonl").write_text("".join(json.dumps(line) + "\n" for line in lines))
    return folder


def test_a_command_prints_no_name_of_a_file_or_of_what_it_was_given(cfg, run):
    done = run("mine", _project(cfg), "--wing", "harbour_box", "--agent", "zoeuser")
    said = done.out + done.err
    assert done.code == 0 and "[PERSON_1].md" in said and "[HOST_1]" in said
    for name in ("kostas", "vren", "harbour", "zoeuser"):
        assert name not in said.lower(), name


def test_it_prints_them_with_the_switch_off(cfg, run, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    done = run("mine", _project(cfg), "--wing", "harbour_box")
    assert "kostas_vren.md" in done.out and "harbour_box" in done.out


def _failing(monkeypatch, error):
    def fail(_args):
        raise error

    monkeypatch.setattr(cli, "cmd_repair_status", fail)


def test_what_a_command_stops_with_has_no_name(cfg, run, monkeypatch):
    _failing(monkeypatch, SystemExit("nothing at /srv/harbour-box"))
    done = run("repair-status")
    assert (done.code, done.err) == (1, "nothing at /srv/[HOST_1]\n")
    _failing(monkeypatch, KeyError("Kostas Vren"))
    done = run("repair-status")
    assert done.code == 1 and "KeyError: '[PERSON_1]'" in done.err and "Vren" not in done.err


def test_what_a_command_prints_last_is_there_without_the_end_of_its_line(cfg, run, monkeypatch):
    monkeypatch.setattr(cli, "cmd_repair_status", lambda _args: print("on harbour-box", end=""))
    assert run("repair-status").out == "on [HOST_1]"


def test_with_the_switch_off_an_error_is_the_one_of_the_command(cfg, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    monkeypatch.setattr(sys, "argv", ["mempalace", "repair-status"])
    _failing(monkeypatch, KeyError("Kostas Vren"))
    with pytest.raises(KeyError):
        cli.main()


def test_the_terminal_is_as_it_was_after_a_command(cfg, run, monkeypatch):
    streams = sys.stdout, sys.stderr
    run("status")
    _failing(monkeypatch, KeyError("x"))
    run("repair-status")
    assert (sys.stdout, sys.stderr) == streams


LOST = {
    "damaged": lambda cfg: cfg.list.write_text("{"),
    "missing": lambda cfg: cfg.list.unlink(),
}


@pytest.mark.parametrize("lost", LOST)
def test_with_no_list_a_command_stops_before_it_does_anything(cfg, run, lost):
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    done = run(*NOTE, "--from-agent", "a", "--body", "x")
    assert done.code == 1 and done.out == "" and "the command stopped there" in done.err
    assert "personal" in done.err and not (cfg.palace / LOGSTREAM_DB_FILENAME).exists()


@pytest.mark.parametrize("lost", LOST)
@pytest.mark.parametrize("command", ["mine", "sweep"])
def test_what_keeps_a_session_goes_on_and_prints_no_more(cfg, run, monkeypatch, lost, command):
    """The hooks start these, and the host deletes a session in time."""
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    if command == "mine":
        where, more = _project(cfg), ()
    else:
        where, more = _chats(cfg), ()
    done = run(command, where, *more)
    assert done.code == 0 and done.out == ""
    (line,) = done.err.splitlines()
    assert "personal" in line and "goes on" in line and "harbour" not in line
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert re.search(r"Status -- [1-9]\d* drawers", run("status").out)


def test_what_fails_in_it_says_so_with_the_exit_code(cfg, run, monkeypatch):
    LOST["damaged"](cfg)
    done = run("mine", _project(cfg), "--wing", "[PERSON_1]")
    assert done.code == 1 and "goes on" in done.err and "PERSON" not in done.err + done.out


@pytest.mark.parametrize("lost", LOST)
@pytest.mark.parametrize("command", [("status",), ("wake-up",), ("personal", "list")], ids=" ".join)
def test_what_says_why_still_runs(cfg, run, lost, command):
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    done = run(*command)
    said = done.out + done.err
    assert "the command stopped there" not in said and "personal" in said
    assert str(cfg.home) not in said


@pytest.mark.parametrize("lost", LOST)
def test_a_server_starts_without_the_list(cfg, monkeypatch, capsys, lost):
    """Its answers say what is wrong, and a hub that does not start says nothing."""
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    with terminal.put_back():
        terminal.hide("serve")
        print(f"serving {cfg.home}/palace")
    assert capsys.readouterr().out == "serving ~/palace\n"


# Started with "python -m". These answer through the output filter, or are the command itself.
NOT_ALONE = {
    "mempalace",
    "mempalace.cli",
    "mempalace.daemon",
    "mempalace.mcp_light_server",
    "mempalace.mcp_server",
}


def _modules_that_run():
    package = Path(cli.__file__).parent.parent
    for path in sorted(package.rglob("*.py")):
        name = ".".join(path.relative_to(package.parent).with_suffix("").parts)
        if path.name == "__main__.py" or '\nif __name__ == "__main__":' in path.read_text("utf-8"):
            yield name.removesuffix(".__main__")


def _alone(monkeypatch, module, *argv):
    monkeypatch.setattr(sys, "argv", [module, *map(str, argv)])
    monkeypatch.setattr("mempalace.egress.install_guard", lambda: None)
    monkeypatch.setattr("mempalace._freed_memory.overwrite_freed_memory", lambda: None)
    monkeypatch.delitem(sys.modules, module, raising=False)
    runpy.run_module(module, run_name="__main__")


@pytest.mark.parametrize(
    "module", sorted(set(_modules_that_run()) - NOT_ALONE - {"mempalace._mine_exit_watchdog"})
)
def test_a_module_that_runs_alone_hides_what_it_prints_from_the_start(monkeypatch, module):
    class Hidden(BaseException):
        pass

    def hide():
        raise Hidden

    monkeypatch.setattr(terminal, "hide_alone", hide, raising=False)
    with pytest.raises(Hidden):
        _alone(monkeypatch, module)


@pytest.mark.parametrize("lost", [None, *LOST])
def test_what_it_prints(cfg, monkeypatch, capfd, lost):
    notes = cfg.all / "harbour-box.txt"
    notes.write_text("> who keeps it?\nKostas Vren keeps the lantern on harbour-box.\n" * 4)
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    if lost:
        palace_record.remember(str(cfg.palace), LIST)
        LOST[lost](cfg)
        with pytest.raises(SystemExit, match="personal .*; the command stopped there"):
            _alone(monkeypatch, "mempalace.normalize", notes)
        said = capfd.readouterr()
        assert said.out == ""
        return
    _alone(monkeypatch, "mempalace.normalize", notes)
    sys.stdout.flush()
    said = capfd.readouterr().out
    assert "[PERSON_1]" in said and "[HOST_1]" in said
    assert "Kostas" not in said and "harbour-box" not in said


# ── What a hub says of itself ────────────────────────────────────────────


def _statusz(**headers):
    server = mcp_server._build_http_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/statusz"
        for _ in range(2):  # the first is a client only to the second
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers)) as answer:
                said = json.load(answer)
        return said
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_the_state_of_a_hub_names_no_client(cfg, monkeypatch, tokenless_http_hub):
    monkeypatch.setattr(mcp_server, "_sqlite_integrity_payload", lambda: {"ok": True})
    who = {"User-Agent": "kostas on harbour_box"}
    said = _statusz(**who)
    assert said["ok"] is True and said["server"]["name"] == "mempalace"
    assert said["clients"]["recent"][0]["user_agent"] == "[PERSON_1.2] on [HOST_1]"
    assert unknown_fields({**said, "requests": None}) == set()  # those have codes for keys
    cfg.list.write_text("{")
    said = _statusz(**who)
    assert "personal list" in said.pop("redaction") and said == {"ok": True}


# ── The content of an artifact ───────────────────────────────────────────

PATCH = "+++ b/who.md\r\n+Kostas Vren keeps caf\u00e9 on harbour-box\n"
SHOWN = "+++ b/who.md\r\n+[PERSON_1] keeps caf\u00e9 on [HOST_1]\n"
SECRET = "+DB_PASSWORD=" + "gr7-uneven" + "Kettle48x\n"


@pytest.fixture
def artifact(cfg, monkeypatch):
    """Stores a patch as it is, and gives its id."""

    def put(content):
        with monkeypatch.context() as mp:
            mp.setenv("MEMPALACE_REDACT_SECRETS", "0")
            with _stream(cfg) as stream:
                return stream.put_artifact(kind="patch", content=content, created_by="Kostas")["id"]

    return put


@pytest.mark.parametrize("more", [(), ("--json",), ("--allow-redacted",)])
def test_a_file_gets_the_exact_content_when_only_names_are_in_it(cfg, run, artifact, more):
    out = cfg.all / "who.patch"
    done = run("artifact", "get", artifact(PATCH), "--out", out, *more)
    assert done.code == 0 and out.read_bytes() == PATCH.encode() and done.err == ""
    assert "Kostas" not in done.out and "of the stored one" not in done.out
    assert hashlib.sha256(PATCH.encode()).hexdigest() in done.out


def test_it_is_not_printed_with_the_names_nor_in_part(cfg, run, artifact):
    known = artifact(PATCH)
    for more in ((), ("--json",), ("--out", "/dev/stdout"), ("--out", "/dev/null")):
        done = run("artifact", "get", known, *more)
        said = json.loads(done.out)["error"] if "--json" in more else done.err
        assert done.code == 1 and f"mempalace artifact get {known} --out FILE" in said, more
        printed = (done.out + done.err).replace(known, "")  # its digits can spell a part of a word
        assert "--allow-redacted" in said and "caf" not in printed


def test_a_file_that_is_the_output_of_the_command_is_no_file(cfg, run, artifact, monkeypatch):
    """A shell of an agent can keep what it prints in one."""
    known, log = artifact(PATCH), cfg.all / "log"
    with open(log, "wb") as out:
        real = os.fstat
        monkeypatch.setattr(os, "fstat", lambda fd: real(out.fileno() if fd == 1 else fd))
        done = run("artifact", "get", known, "--out", log)
    assert done.code == 1 and log.read_bytes() == b""


def test_who_asks_for_it_reads_it_with_stand_ins(cfg, run, artifact):
    ask = ("artifact", "get", artifact(PATCH), "--allow-redacted")
    done = run(*ask)
    assert (done.code, done.bytes) == (0, SHOWN.encode())
    assert "Warning: personal data in the content is hidden" in done.err and "ecret" not in done.err
    document = json.loads(run(*ask, "--json").out)
    assert document["content"] == SHOWN and "personal data" in document["redacted"]
    assert document["created_by"] == "[PERSON_1.2]"


def test_a_secret_in_it_is_refused_to_a_file_too(cfg, run, artifact):
    known, out = artifact(PATCH + SECRET), cfg.all / "who.patch"
    done = run("artifact", "get", known, "--out", out)
    assert done.code == 1 and "1 secret(s)" in done.err and not out.exists()
    assert "--out FILE" not in done.err  # it would be refused again
    done = run("artifact", "get", known, "--out", out, "--allow-redacted")
    assert done.code == 0 and out.read_bytes().startswith(SHOWN.encode())
    assert "secrets and personal data in the content are hidden" in done.err
    assert b"[redacted" in out.read_bytes() and b"Kettle" not in out.read_bytes()


@pytest.mark.parametrize(
    "content, hidden, way_out",
    [
        (PATCH, "Personal data in the content is hidden", True),
        (SECRET, "Secrets in the content are hidden", False),
        (PATCH + SECRET, "Secrets and personal data in the content are hidden", False),
        ("+a lantern", None, False),
    ],
)
def test_the_tool_says_what_it_hid(cfg, artifact, content, hidden, way_out):
    known = artifact(content)
    request = {"name": "mempalace_artifact_get", "arguments": {"artifact_id": known}}
    answer = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": request}
    )
    blocks = [json.loads(block["text"]) for block in answer["result"]["content"]]
    said = blocks[0].get("redacted")
    assert (said is None) if hidden is None else said.startswith(hidden) and "sha256" in said
    assert (f"mempalace artifact get {known} --out FILE" in (said or "")) is way_out
    # The count of secrets is that of the whole answer.
    assert [block["redacted_on_read"] for block in blocks[1:]] == [1] * (SECRET in content)


# ── What a hook says ─────────────────────────────────────────────────────

BLOCK = {"decision": "block", "reason": "Write the diary entry to wing=harbour_box for Kostas."}


@pytest.mark.parametrize(
    "said, shown",
    [
        ({}, {}),
        ({"systemMessage": "1 checkpoint \u2014 kostas, lantern"},) * 2,
        (BLOCK, {**BLOCK, "reason": "Write the diary entry to wing=[HOST_1] for [PERSON_1.2]."}),
    ],
)
def test_what_a_hook_tells_its_host_has_no_name(capfd, monkeypatch, said, shown):
    from mempalace import hooks_cli

    monkeypatch.setattr(mcp_server, "_REAL_STDOUT_FD", None)
    hooks_cli._output(said)
    expected = json.loads(json.dumps(shown).replace("kostas", "[PERSON_1.2]"))
    assert json.loads(capfd.readouterr().out) == expected


def test_a_hook_says_why_when_the_list_is_lost(cfg, capfd, monkeypatch):
    from mempalace import hooks_cli

    monkeypatch.setattr(mcp_server, "_REAL_STDOUT_FD", None)
    cfg.list.write_text("{")
    hooks_cli._output({})
    assert json.loads(capfd.readouterr().out) == {}
    hooks_cli._output(BLOCK)
    said = json.loads(capfd.readouterr().out)
    assert set(said) == {"systemMessage"} and "personal.json" in said["systemMessage"]


# ── The screen ───────────────────────────────────────────────────────────


@pytest.fixture
def screen():
    from mempalace.personal import mask, terminal

    raw = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True)
    screen = terminal.Screen(raw, mask.current())
    return screen, lambda: raw.buffer.getvalue().decode()


def test_a_line_is_read_whole(screen):
    out, shown = screen
    print("Kostas", "Vren", "at", "harbour", sep=" ", end="-", file=out)
    assert shown() == ""
    print("box\nand", end="", file=out)
    assert shown() == "[PERSON_1] at [HOST_1]\n"
    out.flush()
    assert shown() == "[PERSON_1] at [HOST_1]\nand"


@pytest.mark.parametrize(
    "line, shown",
    [
        ("wing harbour_box", "wing [HOST_1]"),
        ("[harbour_box/kostas.notes]", "[[HOST_1]/[PERSON_1.2].notes]"),
        ("drawer_harbour_box_x1", "drawer_[HOST_1]_x1"),
        ("drawer_ZoeUser_x1", "drawer_[USER_1]_x1"),
        ("[PERSON_1] and [HOST_1]", "[PERSON_1] and [HOST_1]"),
        ("/home/zoeuser/x, and ZoeUser said", "/home/[USER_1]/x, and ZoeUser said"),
        ('{"a": "\\u039a", "b": "harbour_box"}', '{"a": "\\u039a", "b": "[HOST_1]"}'),
    ],
)
def test_a_line_is_read_for_names_of_wings_too(screen, line, shown):
    out, said = screen
    print(line, file=out)
    assert said() == shown + "\n"


def test_bytes_go_as_they_are_after_what_was_printed(screen):
    out, shown = screen
    print("Kostas: ", end="", file=out)
    out.buffer.write(b"Kostas\n")
    assert shown() == "[PERSON_1.2]: Kostas\n" and out.encoding == "utf-8" and not out.isatty()


def test_a_long_line_takes_no_longer_than_it_is_long(screen):
    out, _ = screen
    began = time.process_time()
    out.write("a" * 400_000 + "\n" + "a_" * 200_000 + "\n" + "[a_" * 130_000)
    for _ in range(20_000):
        out.write("x")
    out.flush()
    assert time.process_time() - began < 3


# ── Text for a model, and what it answers ────────────────────────────────


def _drawers(cfg, *texts, source="/srv/notes.md"):
    """Fill the palace with the pieces of one file, as a mine leaves them."""
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace), create=True).add(
        ids=[f"d{n}" for n in range(len(texts))],
        documents=list(texts),
        metadatas=[
            {"wing": "shop", "room": "general", "source_file": source, "chunk_index": n}
            for n in range(len(texts))
        ],
    )


def _closets_by(monkeypatch, cfg, said):
    """Regenerate the closets with a model that answers ``said``: the prompts, and what is stored."""
    from mempalace import closet_llm
    from mempalace.palace import get_closets_collection

    sent = []

    def post(_url, body, *_args, **_kwargs):
        sent.append(body["messages"][0]["content"])
        return {"choices": [{"message": {"content": json.dumps(said)}}]}

    monkeypatch.setattr(closet_llm, "post_json", post)
    config = closet_llm.LLMConfig(endpoint="http://127.0.0.1:1/v1", model="m")
    done = closet_llm.regenerate_closets(str(cfg.palace), cfg=config)
    stored = get_closets_collection(str(cfg.palace)).get(include=["documents"])["documents"]
    return done, sent, "\n".join(stored)


def test_the_pieces_of_a_file_that_a_model_reads_have_no_part_of_a_name(cfg, monkeypatch):
    _drawers(cfg, "The lantern of Kos", "tas Vren hangs there. Ask harbour", "-box about it.")
    done, sent, _ = _closets_by(monkeypatch, cfg, {"topics": ["a lantern"]})
    assert done["processed"] == 1 and len(sent) == 1
    for piece in ("Kos", "tas", "Vren", "harbour", "-box"):
        assert piece not in sent[0], piece
    assert "The lantern of [PERSON_1" in sent[0] and "hangs there" in sent[0]


def test_what_a_model_says_of_a_hidden_name_is_not_filed_in_a_closet(cfg, monkeypatch):
    _drawers(cfg, "The lantern of Kostas hangs there.")
    said = {"topics": ["a lantern", "[PERSON_1.2] and it"], "quotes": ["of [PERSON_1]"]}
    done, _, stored = _closets_by(monkeypatch, cfg, {**said, "summary": "A lantern hangs."})
    assert done["processed"] == 1
    assert "a lantern|" in stored and "A lantern hangs.|" in stored and "[PERSON" not in stored


def test_a_closet_stays_when_all_that_a_model_says_is_of_hidden_names(cfg, monkeypatch):
    _drawers(cfg, "The lantern of Kostas hangs there.")
    assert "a lantern|" in _closets_by(monkeypatch, cfg, {"topics": ["a lantern"]})[2]
    done, _, stored = _closets_by(monkeypatch, cfg, {"topics": ["[PERSON_1.2]"]})
    assert (done["processed"], done["failed"]) == (0, 1) and "a lantern|" in stored


class _Model:
    name = model = "fake"

    def __init__(self, *answers):
        self.answers, self.prompts = list(answers), []

    def classify(self, system, user, **_):
        self.prompts.append(user)
        return SimpleNamespace(text=json.dumps(self.answers.pop(0)))


def test_a_fact_that_a_model_wrote_with_a_hidden_name_is_left_out_of_the_plan():
    from mempalace import kg_normalize

    row = {"predicate": "hung_by", "valid_from": None, "subject": "lantern"}
    facts = [{**row, "id": "1", "object": "Kostas Vren"}, {**row, "id": "2", "object": "a hook"}]
    answer = {"predicate": "relates_to", "object": "hung by [PERSON_1]"}
    model = _Model(
        {"facts": [{**answer, "index": 1}, {**answer, "index": 2, "object": "hung by a hook"}]}
    )
    plan = kg_normalize.plan_normalize(facts, model, ["relates_to"])
    assert "Kostas" not in model.prompts[0] and "object='[PERSON_1]'" in model.prompts[0]
    assert [row["id"] for row in plan["facts"]] == ["2"] and plan["rejected"] == 1


SAMPLES = [{"id": f"d{n}", "room": "kostas-notes", "excerpt": "a lantern"} for n in range(3)]
ROOM = {"name": "lanterns", "description": "Lanterns that hang", "keywords": ["lantern"]}


@pytest.mark.parametrize(
    "room",
    [
        {**ROOM, "name": "[PERSON_1]-notes"},
        {**ROOM, "description": "What [PERSON_1] hangs"},
        {**ROOM, "keywords": ["[PERSON_1.2]"]},
    ],
)
def test_a_room_that_a_model_called_by_a_hidden_name_is_refused(room):
    from mempalace import rooms

    with pytest.raises(ValueError, match="stands for a value that is hidden"):
        rooms.propose_rooms("shop", SAMPLES, _Model({"rooms": [ROOM, room]}))


def test_an_excerpt_goes_to_a_room_by_the_name_the_model_was_shown():
    from mempalace import rooms

    names = "kostas-notes", "harbour-box-plans", "harbour.box-plans"
    found = rooms.RoomSet.from_dict({"wing": "shop", "rooms": [{**ROOM, "name": n} for n in names]})
    prompt = rooms._assign_user_prompt("shop", found, SAMPLES)
    assert "kostas" not in prompt and "harbour" not in prompt
    notes, *plans = re.findall(r"^  (\S+): ", prompt, re.M)
    assert notes.startswith("[PERSON_1.2]-notes~") and len({*plans}) == 2

    def filed(room):
        for spec in found.rooms:
            spec.exemplars = []
        rooms._record_exemplars(found, SAMPLES, [{"excerpt": 1, "room": room}])
        return [spec.name for spec in found.rooms if spec.exemplars]

    for said in (notes, "[PERSON_1.2]-notes", "kostas-notes"):
        assert filed(said) == ["kostas-notes"]
    assert [filed(said) for said in plans] == [["harbour-box-plans"], ["harbour.box-plans"]]


def test_what_is_read_around_a_hit_has_no_part_of_a_name():
    from mempalace import searcher

    chunks = [(0, "Kept by Kos"), (1, "the hit"), (2, "tas at the harbour-b")]
    context = searcher._neighbor_context(chunks, 1)
    assert context == "Kept by [PERSON_1]\n\n[PERSON_1.2] at the [HOST_1]"


def _candidates(*names):
    return {"people": [{"name": n, "type": "person", "signals": []} for n in names], "projects": []}


def test_init_asks_a_model_about_stand_ins_and_files_the_names(monkeypatch):
    from mempalace import llm_refine

    monkeypatch.setattr(llm_refine, "CONTEXT_WINDOW_CHARS", 40)
    said = [
        {"name": "[PERSON_1.2]", "label": "PROJECT", "reason": "[PERSON_1] is one"},
        {"name": "Lantern", "label": "TOPIC", "reason": "it hangs"},
    ]
    model = _Model({"classifications": said})
    corpus = "Kostas met Lantern under the old bridge of Kostas\nLantern is of harbour-box"
    origin = {"likely_ai_dialogue": True, "user_name": "Kostas Vren", "agent_persona_names": []}
    systems = []
    monkeypatch.setattr(
        model, "classify", lambda s, u, **k: systems.append(s) or _Model.classify(model, s, u)
    )
    found = llm_refine.refine_entities(
        _candidates("Kostas", "Lantern"),
        corpus,
        model,
        show_progress=False,
        corpus_origin={"result": origin},
    )
    sent = systems[0] + model.prompts[0]
    for piece in ("Kos", "Vren", "harbour"):
        assert piece not in sent, piece
    assert "[PERSON_1.2]  (currently" in sent and "named '[PERSON_1]'" in sent
    filed = {e["name"]: e for bucket in found.merged.values() for e in bucket}
    assert found.reclassified == 2 and filed["Kostas"]["type"] == "project"
    assert filed["Kostas"]["signals"] == ["LLM: project"]
    assert filed["Lantern"]["signals"] == ["LLM: topic \u2014 it hangs"]


def test_what_a_model_says_of_where_a_text_is_from_files_no_stand_in():
    from mempalace import corpus_origin

    answer = {"is_ai_dialogue_corpus": True, "confidence": 0.9, "user_name": "[PERSON_1]"}
    answer |= {"agent_persona_names": ["Atlas", "[PERSON_1.2]"]}
    answer |= {"evidence": ["it has turns", "[PERSON_1] asks"]}
    model = _Model(answer)
    found = corpus_origin.detect_origin_llm(
        ["Kostas Vren asks " + "x" * 777 + " harbour-box"], model
    )
    assert "[PERSON_1] asks" in model.prompts[0] and "harb" not in model.prompts[0]
    assert (found.user_name, found.agent_persona_names) == (None, ["Atlas"])
    assert found.evidence == ["it has turns"]
