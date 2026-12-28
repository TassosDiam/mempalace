"""What a server answers holds no secret, also from a palace that was filled before the gates of the
stores. The filter stands where an answer leaves: the full server, the light one, both proxies to a
hub and the event stream.

Every value here is random and made at run time.
"""

import base64
import contextlib
import http.client
import json
import os
import random
import string
import threading
import time
from types import SimpleNamespace

import pytest

from mempalace import (
    hub_client,
    mcp_light_server as light,
    mcp_proxy,
    mcp_server,
    redact,
    redact_gates,
)
from mempalace.config import MempalaceConfig
from mempalace.knowledge_graph import KnowledgeGraph
from mempalace.output_filter import Clean, answer
from mempalace.palace_graph import invalidate_graph_cache

_rng = random.Random(281226)
_ALNUM = string.ascii_letters + string.digits
WORDS = "the harbour lantern was moved near old stone bridge before winter and nobody asked why"


def _rand(n, alphabet=_ALNUM):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _token():
    return "gh" + "p_" + _rand(36)


def _password():
    return _rand(5, string.ascii_lowercase) + "-" + _rand(9)


def _words(n):
    out = ""
    while len(out) < n:
        out += _rng.choice(WORDS.split()) + " "
    return out[:n]


# How each kind of secret stands in a text. The second gives away nothing without its label.
KINDS = {
    "token": lambda value: f"Alice pasted {value}",
    "password": lambda value: f"DB_PASSWORD={value}",
    "url": lambda value: f"postgres://app:{value}@db.internal:5432/shop",
}


class Planted:
    """The secrets of the old palace, each with the field it was stored in."""

    def __init__(self):
        self.fields = {}

    def text(self, field, kind):
        value = _token() if kind == "token" else _password()
        self.fields[value] = f"{field} ({kind})"
        return KINDS[kind](value)

    def body(self, field, kind):
        # The value begins a little before 200, so that a cut there falls inside it.
        return f"{_words(165 + _rng.randrange(15))}\n{self.text(field, kind)}\n{_words(200)}"

    def bare(self, field):
        value = _token()
        self.fields[value] = self.fields[value.lower()] = f"{field} (bare)"
        return value

    def left_in(self, text, piece=8):
        """The fields with a piece of their secret in ``text``."""
        text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
        windows = {text[i : i + piece] for i in range(len(text) - piece + 1)}
        return sorted(
            {
                field
                for value, field in self.fields.items()
                if any(value[i : i + piece] in windows for i in range(len(value) - piece + 1))
            }
        )


def _serve(mp, folder):
    """Point the server at the palace in ``folder``; closes what it opened."""
    config = MempalaceConfig(config_dir=str(folder / "palace-config"))
    kg = KnowledgeGraph(db_path=str(folder / "kg.sqlite3"))
    mp.setattr(mcp_server, "_config", config)
    mp.setattr(mcp_server, "_get_kg", lambda *a, **k: kg)
    mp.setattr(mcp_server, "_taxonomy_cache", None)
    mp.setattr(mcp_server, "_taxonomy_cache_time", 0.0)
    mp.setattr(mcp_server, "_graph_rows_cache", None)
    mp.setattr(mcp_server, "_logstream_by_path", {})
    invalidate_graph_cache()
    return kg


def _close(kg):
    for stream in mcp_server._logstream_by_path.values():
        stream.close()
    kg.close()


def _call(name, arguments=None, door=None):
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }
    return (door or mcp_server.handle_request)(request)


def _json(answer, block=0):
    assert "error" not in answer, answer
    return json.loads(answer["result"]["content"][block]["text"])


@pytest.fixture(scope="module")
def old(tmp_path_factory):
    """A palace filled with the gates of the stores off: a secret of each kind in each field."""
    folder = tmp_path_factory.mktemp("old")
    (folder / "palace-config").mkdir()
    (folder / "palace").mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    planted, ids = Planted(), {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_CONFIG_DIR", str(folder / "palace-config"))
        mp.setenv("MEMPALACE_REDACT_SECRETS", "0")
        mp.setenv("MEMPALACE_REDACT_OUTPUT", "0")
        kg = _serve(mp, folder)
        put = lambda name, **arguments: _json(_call(name, arguments))  # noqa: E731
        for kind in KINDS:
            text, body = planted.text, planted.body
            ids[kind] = put(
                "mempalace_add_drawer",
                wing="shop",
                room=f"room-{kind}",
                content=body("drawer.content", kind),
                source_file=f"/srv/shop/{kind}.md",
            )["drawer_id"]
            put(
                "mempalace_diary_write",
                agent_name="claude",
                entry=body("diary.entry", kind),
                wing="shop",
            )
            put(
                "mempalace_kg_add",
                subject=f"service-{kind}",
                predicate="uses",
                object=text("kg.object", kind),
            )
            put(
                "mempalace_kg_add",
                subject=text("kg.subject", kind),
                predicate="serves",
                object=f"shop-{kind}",
            )
            put(
                "mempalace_event_append",
                type="note.posted",
                stream="project/shop",
                room="general",
                from_agent="a",
                body=body("event.body", kind),
                metadata={"note": text("event.metadata", kind)},
            )
            ids[f"artifact {kind}"] = put(
                "mempalace_artifact_put",
                kind="note",
                content=body("artifact.content", kind),
                created_by="a",
                metadata={"note": text("artifact.metadata", kind)},
            )["artifact"]["id"]
            put("mempalace_add_drawer", wing="other", room=f"door-{kind}", content="A plain note.")
            put(
                "mempalace_create_tunnel",
                source_wing="other",
                source_room=f"door-{kind}",
                target_wing="shop",
                target_room=f"room-{kind}",
                label=text("tunnel.label", kind),
                target_drawer_id=ids[kind],
            )
        room = planted.bare("room.name")
        for wing in ("shop", "other"):  # in two wings, so that it is a tunnel between them
            put("mempalace_add_drawer", wing=wing, room=room, content=f"A note of the {wing}.")
        put(
            "mempalace_add_drawer",
            wing=planted.bare("wing.name"),
            room="general",
            content="In a wing with a long name.",
        )
        ids["path"] = put(
            "mempalace_add_drawer",
            wing="shop",
            room="paths",
            content="From a file under a long folder.",
            source_file=f"/srv/{planted.bare('source_file.folder')}/notes.md",
        )["drawer_id"]
        put(
            "mempalace_event_append",
            type="note.posted",
            stream="project/shop",
            room="general",
            from_agent=planted.bare("event.from_agent"),
            topic=planted.bare("event.topic"),
            branch=planted.bare("event.branch"),
            body="plain",
        )
        ids["event"] = put("mempalace_event_list", stream="project/shop")["events"][0]["id"]
        _close(kg)
    return SimpleNamespace(folder=folder, planted=planted, ids=ids)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """The config folder of the detector, and what writes ``config.json`` there."""
    folder = tmp_path / "settings"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("MEMPALACE_REDACT_SECRETS", "MEMPALACE_REDACT_OUTPUT"):
        monkeypatch.delenv(name, raising=False)

    def write(text=None, **values):
        (folder / "config.json").write_text(json.dumps(values) if text is None else text)

    write.folder = folder
    return write


@pytest.fixture
def server(monkeypatch, old, settings):
    """The server on the old palace, with the gates and the filter as they are by default."""
    # The tunnels are beside the palace that the settings name.
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(old.folder / "palace"))
    kg = _serve(monkeypatch, old.folder)
    yield old
    _close(kg)


# ── Every tool ───────────────────────────────────────────────────────────

# What each tool is asked, so that its answer has stored text in it when it returns any.
ASKED = {
    "mempalace_status": [{}],
    "mempalace_list_wings": [{}],
    "mempalace_list_rooms": [{}],
    "mempalace_get_taxonomy": [{}],
    "mempalace_get_aaak_spec": [{}],
    "mempalace_kg_query": [
        {"entity": f"{name}-{k}"} for k in KINDS for name in ("service", "shop")
    ],
    "mempalace_kg_timeline": [{}],
    "mempalace_kg_stats": [{}],
    "mempalace_traverse": [{"start_room": f"room-{k}"} for k in KINDS],
    "mempalace_find_tunnels": [{}, {"wing_a": "other", "wing_b": "shop"}],
    "mempalace_graph_stats": [{}],
    "mempalace_mesh_peers": [{}],
    "mempalace_list_tunnels": [{}],
    "mempalace_list_hallways": [{}],
    "mempalace_follow_tunnels": [{"wing": "other", "room": f"door-{k}"} for k in KINDS],
    "mempalace_search": [
        {"query": "harbour lantern", "limit": 50},
        {"query": "long folder", "limit": 50, "candidate_strategy": "union"},
        {"query": "harbour lantern", "limit": 50, "candidate_strategy": "lexical"},
    ],
    "mempalace_check_duplicate": [{"content": WORDS, "threshold": 0.0}],
    "mempalace_get_drawer": [{"drawer_id": k} for k in (*KINDS, "path")],
    "mempalace_get_drawers": [{"drawer_ids": [*KINDS, "path"]}],
    "mempalace_list_drawers": [{"limit": 100}, {"limit": 100, "include_content": True}],
    "mempalace_diary_read": [{"agent_name": "claude", "last_n": 50}],
    "mempalace_event_list": [{"limit": 100}, {"limit": 100, "preview": True}],
    "mempalace_event_wait": [{"stream": "project/shop", "timeout_ms": 10}],
    "mempalace_artifact_get": [{"artifact_id": f"artifact {k}"} for k in KINDS],
}
# These read nothing that anyone stored.
NOTHING_STORED = {"mempalace_get_aaak_spec", "mempalace_mesh_peers", "mempalace_list_hallways"}


def _ask(server, tool, door=None):
    def known(value):
        if isinstance(value, list):
            return [known(v) for v in value]
        return server.ids.get(value, value) if isinstance(value, str) else value

    answers = [_call(tool, {k: known(v) for k, v in asked.items()}, door) for asked in ASKED[tool]]
    assert not any("error" in given for given in answers), answers
    return json.dumps(answers, ensure_ascii=False)


def test_every_tool_that_reads_is_asked():
    """A new one fails here until it is asked something that has stored text in the answer."""
    from mempalace.tool_capabilities import READ_TOOLS

    assert set(ASKED) == READ_TOOLS == {t for t in mcp_server.TOOLS if t in READ_TOOLS}


@pytest.mark.parametrize("tool", ASKED)
def test_no_tool_shows_a_secret_or_a_piece_of_one(server, tool):
    assert server.planted.left_in(_ask(server, tool)) == []


@pytest.mark.parametrize("tool", sorted(set(ASKED) - NOTHING_STORED))
def test_the_same_question_shows_them_with_the_filter_off(server, tool, monkeypatch):
    if tool in ("mempalace_kg_stats", "mempalace_graph_stats"):
        pytest.skip("counts, and names of kinds")
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert server.planted.left_in(_ask(server, tool))


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("mempalace_delete_by_source", {"source_file": "/srv/shop/token.md", "dry_run": True}),
        ("mempalace_event_ack", {"event_id": "event", "from_agent": "b"}),
        ("mempalace_add_drawer", {"wing": "shop", "room": "new", "content": "a new note"}),
    ],
)
def test_nor_one_that_writes(server, tool, arguments):
    arguments = {k: server.ids.get(v, v) if k == "event_id" else v for k, v in arguments.items()}
    answer = _call(tool, arguments)
    assert "error" not in answer and server.planted.left_in(answer) == []


# ── What is not changed ──────────────────────────────────────────────────


@pytest.fixture
def clean(monkeypatch, tmp_path, settings):
    """A server on a palace with no secret in it, and names that sound like one."""
    folder = tmp_path / "clean"
    (folder / "palace-config").mkdir(parents=True)
    (folder / "palace").mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    kg = _serve(monkeypatch, folder)
    ids = []
    for n, room in enumerate(("api-keys", "token-store", "secrets")):
        text = f"{WORDS}\nself.api_key = api_key\nsee /srv/shop/token_store/readme{n}.md, é ☃"
        got = _json(_call("mempalace_add_drawer", dict(wing="passwords", room=room, content=text)))
        ids.append(got["drawer_id"])
        _call("mempalace_diary_write", dict(agent_name="token-bot", entry=text, wing="passwords"))
    _call("mempalace_kg_add", dict(subject="token-bot", predicate="reads", object="api-keys"))
    _call(
        "mempalace_event_append",
        dict(type="note.posted", stream="project/shop", room="secrets", from_agent="a", body=WORDS),
    )
    yield ids
    _close(kg)


CLEAN_READS = [
    ("mempalace_status", {}),
    ("mempalace_list_wings", {}),
    ("mempalace_get_taxonomy", {}),
    ("mempalace_get_aaak_spec", {}),
    ("mempalace_search", {"query": "harbour token store", "limit": 20}),
    ("mempalace_list_drawers", {"limit": 50, "include_content": True}),
    ("mempalace_diary_read", {"agent_name": "token-bot"}),
    ("mempalace_kg_query", {"entity": "token-bot"}),
    ("mempalace_event_list", {"limit": 50}),
]


@pytest.mark.parametrize("tool, arguments", CLEAN_READS)
def test_a_clean_answer_is_the_same_text(clean, monkeypatch, tool, arguments):
    filtered = _call(tool, arguments)
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    plain = _call(tool, arguments)
    if tool == "mempalace_status":  # it says that the filter is off
        plain = _json(plain)
        assert plain.pop("redaction")
        assert _json(filtered) == plain
    else:
        assert filtered == plain
    assert len(filtered["result"]["content"]) == 1


def test_the_id_of_the_request_is_the_client_s(server):
    """It can look like anything, and an answer with another id is lost."""
    for name in (_token(), _rand(32, "0123456789abcdef")):
        request = {"jsonrpc": "2.0", "id": name, "method": "tools/call"}
        assert mcp_server.handle_request({**request, "params": {}})["id"] == name
        params = {"name": "mempalace_status", "arguments": {}}
        assert mcp_server.handle_request({**request, "params": params})["id"] == name


def test_order_scores_and_ids_of_a_search_stay(server, monkeypatch):
    def hits():
        found = _json(_call("mempalace_search", {"query": "harbour lantern", "limit": 50}))
        keys = ("drawer_id", "similarity", "distance", "bm25_score", "room")
        return [[hit.get(k) for k in keys] for hit in found["results"]]

    filtered = hits()
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    raw = hits()
    assert len(raw) == len(filtered) > 5
    assert [row[1:4] for row in raw] == [row[1:4] for row in filtered]
    # An id and a room keep their names, but for one that is a secret itself.
    for before, after in zip(raw, filtered):
        assert before == after or server.planted.left_in(before)


# ── The switch ───────────────────────────────────────────────────────────


def _shows(server):
    return bool(server.planted.left_in(_ask(server, "mempalace_get_drawers")))


@pytest.mark.parametrize("by", ["config", "environment"])
def test_the_filter_is_on_when_the_gates_of_the_stores_are_off(server, settings, monkeypatch, by):
    if by == "config":
        settings(redact_secrets=False)
    else:
        monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    assert not redact_gates.enabled() and redact_gates.output_enabled()
    assert not _shows(server)


@pytest.mark.parametrize("value, shows", [(False, True), (True, False), ("off", False), (0, False)])
def test_only_false_in_the_config_turns_it_off(server, settings, value, shows):
    settings(redact_output=value)
    assert _shows(server) is shows
    assert redact_gates.enabled()  # the stores have their own


@pytest.mark.parametrize("word, shows", [("0", True), ("off", True), ("1", False), ("what", False)])
def test_the_variable_wins_over_the_config(server, settings, monkeypatch, word, shows):
    settings(redact_output=not shows)
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", word)
    assert _shows(server) is shows


def test_the_status_says_that_it_is_off(server, settings):
    assert "redaction" not in _json(_call("mempalace_status"))
    settings(redact_output=False)
    said = _json(_call("mempalace_status"))["redaction"]
    assert said == (
        "Output redaction is off (redact_output is false in config.json):"
        " secrets in stored text are shown as they are."
    )
    settings(redact_output=False, redact_secrets=False)
    said = _json(_call("mempalace_status"))["redaction"]
    assert "Secret redaction is off" in said and "Output redaction is off" in said


# ── The count ────────────────────────────────────────────────────────────


def _count(answer):
    """What the second block of an answer says was hidden, 0 without one."""
    blocks = answer["result"]["content"]
    assert len(blocks) in (1, 2)
    if len(blocks) == 1:
        return 0
    said = json.loads(blocks[1]["text"])
    assert set(said) == {"redacted_on_read"} and blocks[1]["type"] == "text"
    return said["redacted_on_read"]


def test_an_answer_says_how_many_values_were_hidden(server):
    ids = [server.ids[k] for k in KINDS]
    assert _count(_call("mempalace_get_drawers", {"drawer_ids": ids})) == len(KINDS)
    assert _count(_call("mempalace_get_drawer", {"drawer_id": ids[0]})) == 1
    assert _count(_call("mempalace_get_aaak_spec")) == 0


def test_also_one_that_is_a_list(server):
    answer = _call("mempalace_follow_tunnels", {"wing": "other", "room": "door-token"})
    assert isinstance(_json(answer), list)
    assert _count(answer) == 2  # the label, and the drawer it leads to


def test_and_those_hidden_before_a_cut(server):
    listed = {"stream": "project/shop", "limit": 100}
    whole = _count(_call("mempalace_event_list", listed))
    assert whole == _count(_call("mempalace_event_list", {**listed, "preview": True})) > 3


def test_a_placeholder_that_was_stored_is_not_counted(clean):
    text = f"Alice pasted {_token()}"
    got = _json(_call("mempalace_add_drawer", dict(wing="w", room="r", content=text)))
    answer = _call("mempalace_get_drawer", {"drawer_id": got["drawer_id"]})
    assert "[redacted github hmac:" in _json(answer)["content"] and _count(answer) == 0


# ── The ways out of the full server ──────────────────────────────────────


def test_a_write_that_ran_in_the_daemon(server, monkeypatch):
    """It leaves call_tool before the handler, and before anything that is added to a result."""
    value = _token()
    refused = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "busy"}}
    monkeypatch.setattr(mcp_server, "_mcp_tool_preflight_refusal", lambda *a, **k: refused)
    monkeypatch.setattr(
        mcp_server, "_forward_peer_refused_write", lambda *a: (None, {"note": f"pasted {value}"})
    )
    answer = _call("mempalace_add_drawer", dict(wing="w", room="r", content="x"))
    assert "[redacted github" in _json(answer)["note"] and value not in json.dumps(answer)


@pytest.mark.parametrize("where", ["message", "data"])
def test_an_error(server, monkeypatch, where):
    value = _password()
    text = f"cannot open postgres://app:{value}@db.internal/shop"

    def fail(**_):
        raise ValueError(text)

    if where == "data":
        monkeypatch.setitem(mcp_server.TOOLS["mempalace_kg_stats"], "handler", lambda: fail())
        answer = _call("mempalace_kg_stats")
        assert answer["error"]["data"]["error_class"] == "ValueError"
        assert "db.internal/shop" in answer["error"]["data"]["message"]
    else:
        answer = _call(f"password={value}")
        assert answer["error"]["code"] == -32601
    assert value not in json.dumps(answer)


def test_a_method_that_calls_no_tool(server):
    value = _token()
    answer = mcp_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": f"x {value}"})
    assert answer["error"]["code"] == -32601 and value not in json.dumps(answer)


def test_the_handshake_is_the_same(server, monkeypatch):
    for method in ("initialize", "ping", "tools/list"):
        for door in (mcp_server.handle_request, light.handle_light_request):
            request = {"jsonrpc": "2.0", "id": 1, "method": method}
            filtered = door(request)
            monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
            assert door(request) == filtered
            monkeypatch.delenv("MEMPALACE_REDACT_OUTPUT")
    assert mcp_server.handle_request({"jsonrpc": "2.0", "method": "notifications/x"}) is None


def test_an_answer_that_is_no_json(server):
    value = _token()
    block = lambda text: {"result": {"content": [{"type": "text", "text": text}]}}  # noqa: E731
    for text in (f"pasted {value}", f'{{"broken": "{value}', "[" * 100000 + value):
        out = answer({}, lambda _, text=text: block(text))
        assert value not in json.dumps(out) and _count(out) == 1


def test_nothing_in_an_answer_is_passed_over(settings):
    """Shapes that no tool of this package gives, and a newer hub may."""
    said = f"pasted {(value := _token())}"
    blocks = ({"type": "resource", "text": said}, {"type": "text", "text": "x", "note": said})
    blocks += ({"type": "image", "about": said}, said, [said])
    answers = [{"result": {"content": [block]}} for block in blocks]
    answers += [{"result": {"content": [], "about": said}}, {"result": said}, {"error": said}]
    answers += [{"error": {"code": 1, "message": Clean("ours"), "data": {"note": said}}}]
    for given in answers:
        out = json.dumps(answer({}, lambda _, given=given: given))
        assert value not in out and "[redacted github" in out, given


def test_an_error_of_the_handshake(settings):
    value = _password()
    failed = {"error": {"code": -32000, "message": f"no hub at http://u:{value}@h/mcp"}}
    assert value not in json.dumps(answer({"method": "initialize"}, lambda _: failed))


def test_a_client_that_reads_one_block_finds_the_result_in_it(server):
    """As a proxy older than the count does."""
    given = _call("mempalace_get_drawer", {"drawer_id": server.ids["token"]})
    assert _count(given) == 1
    assert hub_client.tool_result(given)["drawer_id"] == server.ids["token"]


# ── Text that is cut ─────────────────────────────────────────────────────


@pytest.fixture
def stored(monkeypatch, tmp_path, settings):
    """A server on an empty palace, and a call that stores text as it is."""
    folder = tmp_path / "cuts"
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(folder / "palace"))
    (folder / "palace-config").mkdir(parents=True)
    (folder / "palace").mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    kg = _serve(monkeypatch, folder)

    def put(name, **arguments):
        monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
        try:
            return _json(_call(name, arguments))
        finally:
            monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")

    yield put
    _close(kg)


def _pieces(value, text, n=6):
    return [value[i : i + n] for i in range(len(value) - n + 1) if value[i : i + n] in text]


def _preview_of_an_event(put, text):
    put(
        "mempalace_event_append",
        type="note.posted",
        stream="project/shop",
        room="general",
        from_agent="a",
        body=text,
    )
    event = _json(_call("mempalace_event_list", {"preview": True}))["events"][0]
    assert event["body_truncated"] and event["body_length"] == len(text)
    return event["body"]


def _drawer(put, text):
    return put("mempalace_add_drawer", wing="shop", room="lamp", content=text)["drawer_id"]


def _preview_in_a_list(put, text):
    _drawer(put, text)
    return _json(_call("mempalace_list_drawers"))["drawers"][0]["content_preview"]


def _preview_of_a_duplicate(put, text):
    _drawer(put, text)
    found = _json(_call("mempalace_check_duplicate", {"content": text, "threshold": 0.0}))
    return found["matches"][0]["content"]


def _preview_behind_a_tunnel(put, text):
    drawer = _drawer(put, text)
    put("mempalace_add_drawer", wing="other", room="door", content="A plain note.")
    put(
        "mempalace_create_tunnel",
        source_wing="other",
        source_room="door",
        target_wing="shop",
        target_room="lamp",
        target_drawer_id=drawer,
    )
    asked = {"wing": "other", "room": "door"}
    return _json(_call("mempalace_follow_tunnels", asked))[0]["drawer_preview"]


PREVIEWS = {
    "event": (_preview_of_an_event, 200),
    "list": (_preview_in_a_list, 200),
    "duplicate": (_preview_of_a_duplicate, 200),
    "tunnel": (_preview_behind_a_tunnel, 300),
}


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("place", PREVIEWS)
def test_no_half_of_a_value_is_left_where_a_preview_ends(stored, place, kind):
    show, limit = PREVIEWS[place]
    value = _token() if kind == "token" else _password()
    secret = KINDS[kind](value)
    # The cut falls in the middle of the value.
    start = limit - secret.index(value) - len(value) // 2
    text = f"{_words(start - 1)} {secret} {_words(400)}"
    shown = show(stored, text)
    assert not _pieces(value, shown) and "[redacted" in shown and shown.startswith(text[:100])


@pytest.mark.parametrize("place", PREVIEWS)
def test_a_preview_with_no_secret_is_as_long_as_before(stored, place):
    show, limit = PREVIEWS[place]
    text = _words(700)
    end = "..." if place in ("list", "duplicate") else ""
    assert show(stored, text) == text[:limit] + end


def test_the_text_a_closet_and_its_neighbours_add_to_a_hit(stored, tmp_path, monkeypatch):
    """The cuts of a search: 200 characters of a closet, 10,000 of the chunks beside the hit."""
    from mempalace import searcher

    value = _password()
    closet = f"{_words(170)} DB_PASSWORD={value} {_words(100)}"
    entry = searcher._closet_preview(closet)
    assert not _pieces(value, entry) and "[redacted" in entry

    start = searcher._MAX_HYDRATION_CHARS - len("DB_PASSWORD=") - 7
    chunks = [(0, "the hit"), (1, f"{_words(start)}DB_PASSWORD={value} {_words(300)}")]
    context = searcher._neighbor_context(chunks, 0)
    assert not _pieces(value, context) and "[...truncated. 2 total drawers." in context


def test_the_end_of_what_a_mine_said(stored, monkeypatch, tmp_path):
    """Only the last 4,000 characters are returned, and a value can stand where they start."""
    from mempalace import miner

    value = _password()
    end = "the end of it\n" * 285
    said = f"{_words(9000)}\nDB_PASSWORD={value}\n{end}"
    assert len(end) < 4000 < len(end) + len(value)
    monkeypatch.setattr(miner, "mine", lambda *a, **k: print(said, end=""))
    source = tmp_path / "source"
    source.mkdir()
    answer = _json(_call("mempalace_mine", {"source": str(source), "dry_run": True}))
    assert answer["output_truncated"] and answer["output"].endswith(end)
    assert not _pieces(value, answer["output"])


def _pem(lines=120):
    begin, stop = ("-----" + word + " RSA PRIVATE KEY-----" for word in ("BEGIN", "END"))
    return "\n".join([begin, *(_rand(64) for _ in range(lines)), stop])


def test_what_was_read_past_a_preview_is_not_shown(settings):
    """A long value leaves room for what comes after it, up to where the reading stopped. There a
    phrase can be cut in two, and its first words are no phrase."""
    key, phrase = (
        _pem(31),
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    text = f"{key}\n{_words(60)}\nseed phrase: {phrase} {_words(500)}"
    assert "legal" not in redact.redact(text)
    assert text.index("winner") < 2200 < text.index("yellow")
    shown = redact_gates.output_preview(text, 200)
    assert shown.startswith("[redacted pem hmac:") and "legal" not in shown


def test_nor_what_was_read_before_the_end_of_a_text(settings):
    """The reading began inside a value, whose other half no rule knows."""
    value, key = _password(), _pem(308)
    end = _words(200 + redact_gates._BEHIND - len(key) - 2 - len(value) // 2)
    text = f"{_words(3000)}\nDB_PASSWORD={value}\n{key}\n{end}"
    assert 0 < len(end) < 150
    shown = redact_gates.output_tail(text, 200)
    assert not _pieces(value, shown, 5)


def test_what_a_cut_hides_is_counted(settings):
    text = f"{_words(150)} {_token()} {_words(100)} {_token()} {_words(100)}"
    for read, count in ((redact_gates.output_preview, 1), (redact_gates.output_tail, 1)):
        with redact_gates.counting_hidden() as hidden:
            read(text, 160)
        assert hidden.count == count, read


def test_a_value_that_takes_a_placeholder_with_it_is_counted(settings):
    text = f'password="{redact.redact(_token())} {_password()}"'
    with redact_gates.counting_hidden() as hidden:
        assert redact_gates.output_value(text).count("[redacted") == 1
    assert hidden.count == 1


LONG = {
    "a key over many lines": _pem,
    "a JWT": lambda: f"eyJ{_rand(17)}.eyJ{_rand(9000)}.{_rand(342)}",
    "a signed address": lambda: (
        f"https://x.s3.amazonaws.com/f?X-Amz-Security-Token={_rand(9000)}"
        f"&X-Amz-Signature={_rand(64, '0123456789abcdef')}"
    ),
}


@pytest.mark.parametrize("long", LONG)
def test_a_value_longer_than_what_is_read_past_a_preview(settings, long):
    value = LONG[long]()
    text = f"{_words(150)} {value} {_words(100)}"
    whole = redact_gates.output_value(text)
    assert whole != text
    shown = redact_gates.output_preview(text, 200)
    assert shown == whole[: len(shown)] or "hmac:" in shown
    assert not _pieces(value.rpartition("Token=")[2], shown, 12)


def test_a_preview_of_a_long_text_reads_little_of_it(settings, monkeypatch):
    read = []
    real = redact.redact
    monkeypatch.setattr(redact, "redact", lambda t, **k: read.append(len(t)) or real(t, **k))
    assert redact_gates.output_preview(_words(500_000), 200).strip()
    assert read and max(read) < 10_000
    read.clear()
    redact_gates.output_preview("x" * 5_000_000, 200)
    assert max(read) < 200_000


def test_a_preview_keeps_a_placeholder_whole(settings):
    size = len(redact.redact(value := _token()))
    for before in range(200 - size, 201, 7):
        shown = redact_gates.output_preview(f"{'x' * (before - 1)} {value} {'y ' * 99}", 200)
        assert "[redacted" not in shown or "]" in shown
        shown = redact_gates.output_tail(f"{'y ' * 99} {value} {'x' * (before - 1)}", 200)
        assert not _pieces(value, shown) and ("hmac" not in shown or "[redacted" in shown)
        assert shown.endswith("x" * (before - 1))


# Where these files cut something else than the text of an answer.
_LIST = "a list"
_WAL = "for the WAL, which has a gate of its own"
CUTS = {
    "mcp_server/tools_diary.py": {"entry[:200]": _WAL},
    "mcp_server/tools_write.py": {
        "content[:200]": _WAL,
        "record['content'][:200]": _WAL,
        "new_doc[:200]": _WAL,
        "_result.failed_files[:20]": _LIST,
    },
    "palace_graph.py": {
        "results[:50]": _LIST,
        "scored[:n]": _LIST,
        "tunnels[:50]": _LIST,
    },
    "searcher/candidates.py": {
        "_fold_copies_across_sources(_dedupe_rendered_hits(ranked),"
        " _search_hit_source, _search_hit_ref)[:n_results]": _LIST,
    },
    "searcher/cli_search.py": {"hits[:n_results]": _LIST},
    "searcher/media_search.py": {"candidates[:n_results]": _LIST},
    "searcher/query.py": {"scored[:pre_enrichment_limit]": _LIST},
    "searcher/ranking.py": {"ids[:document_count]": _LIST},
    "searcher/sqlite_bm25.py": {
        "_fold_copies_across_sources(candidates,"
        " _search_hit_source, _search_hit_ref)[:n_results]": _LIST,
    },
}


def _slices(path):
    """The source of each ``x[:n]`` and ``x[-n:]`` in a file, with ``n`` a number or a constant."""
    import ast

    def limit(node):
        node = node.operand if isinstance(node, ast.UnaryOp) else node
        name = isinstance(node, (ast.Name, ast.Attribute))
        return name or (isinstance(node, ast.Constant) and (node.value or 0) >= 20)

    def nothing(node):
        return node is None or (isinstance(node, ast.Constant) and node.value == 0)

    source = path.read_text("utf-8")
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            low, high = node.slice.lower, node.slice.upper
            from_the_end = isinstance(low, ast.UnaryOp) and high is None and limit(low)
            if from_the_end or (nothing(low) and limit(high)):
                yield ast.unparse(node)


def test_no_new_cut_of_stored_text():
    """A cut before the filter leaves half a value, which no rule knows. Use output_preview, or
    say above why the text does not leave."""
    from pathlib import Path

    root = Path(mcp_server.__file__).parents[1]
    files = [*root.glob("mcp_server/tools_*.py"), *root.glob("searcher/*.py")]
    files += [root / "palace_graph.py", root / "mcp_light_server.py"]
    listed = {f: set(cuts) for f, cuts in CUTS.items()}
    found = {}
    for path in files:
        if cuts := set(_slices(path)):
            found[str(path.relative_to(root)).replace(os.sep, "/")] = cuts
    assert found == listed


# ── The bytes of a file ──────────────────────────────────────────────────


def _latin(tmp_path, text):
    from mempalace.miner import mine

    folder = tmp_path / "latin"
    folder.mkdir()
    (folder / "note.txt").write_bytes(text.encode("latin-1"))
    (folder / "mempalace.yaml").write_text(
        "wing: latin\nrooms:\n  - name: general\n    description: all\n"
    )
    with contextlib.redirect_stdout(open(os.devnull, "w")):
        mine(str(folder), mcp_server._config.palace_path)
    listed = _json(_call("mempalace_list_drawers", {"wing": "latin"}))["drawers"]
    asked = {"drawer_id": listed[0]["drawer_id"], "include_source_bytes": True}
    return _call("mempalace_get_drawer", asked)


def test_the_bytes_of_a_file_are_those_of_the_text_that_is_shown(stored, tmp_path, monkeypatch):
    value = _password()
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    answer = _latin(tmp_path, f"caf\u00e9 {_words(90)}\nDB_PASSWORD={value}\n{_words(90)}")
    drawer = _json(answer)
    raw = base64.b64decode(drawer["source_bytes_base64"])
    assert raw.startswith(b"caf\xe9 ") and b"[redacted assignment]" in raw
    assert value.encode() not in raw and raw.decode("latin-1") == drawer["content"]
    assert "not the exact bytes" in drawer["source_bytes_note"]
    assert _count(answer) == 1


def test_and_exact_with_nothing_to_hide(stored, tmp_path):
    text = f"caf\u00e9 {_words(90)}\n{_words(90).strip()}"
    answer = _latin(tmp_path, text)
    drawer = _json(answer)
    assert base64.b64decode(drawer["source_bytes_base64"]).decode("latin-1") == text
    assert "source_bytes_note" not in drawer and _count(answer) == 0


def test_an_artifact_says_that_it_is_not_what_was_stored(server):
    for kind in KINDS:
        artifact = _json(
            _call("mempalace_artifact_get", {"artifact_id": server.ids[f"artifact {kind}"]})
        )
        assert "[redacted" in artifact["artifact"]["content"]
        assert "sha256" in artifact["redacted"] and "git apply" in artifact["redacted"]


def test_and_says_nothing_when_it_is(clean):
    put = _json(_call("mempalace_artifact_put", dict(kind="note", content=WORDS, created_by="a")))
    got = _json(_call("mempalace_artifact_get", {"artifact_id": put["artifact"]["id"]}))
    assert got["artifact"]["content"] == WORDS and "redacted" not in got


# ── A detector that does not work ────────────────────────────────────────

# A configured pattern can be a password that someone wrote as it is.
_PATTERN = "hunter2" + "pass("
BROKEN = {
    "secret_patterns": {"secret_patterns": [_PATTERN]},
    "secret_rules_off": {"secret_rules_off": ["no-such-rule"]},
    "secret_shapes": {"secret_shapes": "some"},
    "secret_env_names": {"secret_env_names": "MY_NAME"},
}


@pytest.mark.parametrize("setting", BROKEN)
def test_a_tool_says_which_setting_to_fix(server, settings, setting):
    settings(**BROKEN[setting])
    answer = _call("mempalace_get_drawer", {"drawer_id": server.ids["token"]})
    said = answer["error"]["message"]
    assert f"secret redaction is unavailable (fix {setting} in config.json)" in said
    assert "hunter2" not in json.dumps(answer) and server.planted.left_in(answer) == []
    assert "the call was not run" in said


@pytest.mark.parametrize("tool", ["mempalace_list_wings", "mempalace_get_taxonomy"])
def test_also_one_that_was_asked_with_no_arguments(server, settings, tool):
    settings("{not json")
    answer = _call(tool)
    assert "secret redaction is unavailable (fix config.json)" in answer["error"]["message"]
    assert "not shown" in answer["error"]["message"]
    assert server.planted.left_in(answer) == [] and "shop" not in json.dumps(answer)


def test_a_write_that_ran_is_not_called_refused(server, settings, monkeypatch):
    """With the gates of the stores off a write goes on, so its agent must not do it again."""
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    settings(**BROKEN["secret_patterns"])
    answer = _call("mempalace_event_append", dict(
        type="note.posted", stream="project/x", room="general", from_agent="a", body="plain"
    ))  # fmt: skip
    said = answer["error"]["message"]
    assert "may have run" in said and "was not run" not in said


def test_the_text_of_an_error_is_held_back_too(server, settings, monkeypatch):
    value = _password()

    def fail():
        settings("{not json")
        raise ValueError(f"DB_PASSWORD={value}")

    monkeypatch.setitem(mcp_server.TOOLS["mempalace_kg_stats"], "handler", fail)
    answer = _call("mempalace_kg_stats")
    assert answer["error"]["code"] == -32000 and value not in json.dumps(answer)
    assert "secret redaction is unavailable (fix config.json)" in answer["error"]["message"]


def test_an_error_inside_the_detector(server, monkeypatch):
    def fail(*_, **__):
        raise RuntimeError(f"bad text {next(iter(server.planted.fields))}")

    monkeypatch.setattr(redact, "redact", fail)
    answer = _call("mempalace_kg_timeline")
    assert "the secret detector raised RuntimeError" in answer["error"]["message"]
    assert server.planted.left_in(answer) == []


@pytest.mark.parametrize("door", ["full", "light"])
def test_the_status_answers_with_the_reason_and_numbers(server, settings, door):
    settings(**BROKEN["secret_patterns"])
    if door == "full":
        status = _json(_call("mempalace_status"))
    else:
        status = _json(
            _call("palace_query", {"query": "STATUS"}, light.dispatch_light_stdio_request)
        )
    why = status.pop("redaction")
    assert "ecret redaction is unavailable (fix secret_patterns in config.json)" in why
    assert "hunter2" not in why
    assert status["total_drawers"] > 5 and status["wings"] >= 3 and status["rooms"] >= 5
    assert all(isinstance(v, (int, float)) for v in status.values())


def test_a_client_can_still_connect(server, settings):
    settings("{not json")
    for door in (mcp_server.handle_request, light.handle_light_request):
        for method, key in (("initialize", "serverInfo"), ("tools/list", "tools"), ("ping", None)):
            answer = door({"jsonrpc": "2.0", "id": 1, "method": method})
            assert key is None or answer["result"][key]


# ── No key for the hash ──────────────────────────────────────────────────


@pytest.fixture(params=["no folder to write to", "damaged", "a folder in its place"])
def no_key(request, settings):
    key = settings.folder / redact.KEY_FILE
    if request.param == "damaged":
        key.write_text("not a key")
    elif request.param == "a folder in its place":
        key.mkdir()
    else:
        if os.name == "nt" or os.geteuid() == 0:
            pytest.skip("this user can write anywhere")
        settings.folder.chmod(0o500)
    yield request.param
    settings.folder.chmod(0o700)


def test_an_answer_needs_no_key(server, no_key):
    """The hash only tells two values apart; what is hidden does not depend on it."""
    text = _ask(server, "mempalace_get_drawers")
    assert server.planted.left_in(text) == []
    assert "[redacted github]" in text and "hmac:" not in text


def test_nor_does_a_question_with_a_secret_in_it(server, no_key):
    answer = _call("mempalace_search", {"query": f"harbour {_token()}"})
    assert _json(answer)["results"] and server.planted.left_in(answer) == []


def test_a_write_still_does(server, no_key):
    """There the placeholder stays, so the value would never be told apart again."""
    text = f"Alice pasted {_token()}"
    answer = _call("mempalace_add_drawer", dict(wing="w", room="r", content=text))
    assert "redaction key" in answer["error"]["message"]
    assert "the call was not run" in answer["error"]["message"]


def test_a_placeholder_with_no_hash_is_one(settings):
    """Text that an agent stores again after it read it so."""
    for kind in ("github", "token", "pem", "ethkey", "encoded"):
        text = f"password: [redacted {kind}] and token=[redacted {kind}]"
        assert redact.redact(text) == text
    assert "[redacted hunter]" not in redact.redact("password=[redacted hunter]")


# ── The other doors ──────────────────────────────────────────────────────


class _Hub:
    """A hub whose filter is off, or that is older than it."""

    base_url = "http://127.0.0.1:9"
    info = {}

    def __init__(self, results):
        self.results, self.asked = results, []

    def post(self, request, **_):
        params = request.get("params") or {}
        name = params.get("name") or request["method"]
        self.asked.append(name)
        result = self.results.get(name, {"tools": []})
        if isinstance(result, tuple):
            blocks = [{"type": "text", "text": json.dumps(r)} for r in result]
            result = {"content": blocks}
        return {"jsonrpc": "2.0", "id": request.get("id"), "result": result}


@pytest.fixture(params=["thin proxy", "full server", "light proxy"])
def proxy(request, server, monkeypatch, old):
    """A call through each of the three proxies, to a hub that answers ``results``."""

    def through(results):
        hub = _Hub(results)
        if request.param == "thin proxy":
            find = SimpleNamespace(discover=lambda palace: hub)
            monkeypatch.setattr(mcp_proxy, "HubClient", find)
            local = SimpleNamespace(note_forwarded_request=lambda: None)
            return lambda r: mcp_proxy._handle(r, "/p", local)
        if request.param == "full server":
            monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
            return mcp_server._dispatch_stdio_request
        return light._LightHubProxy(hub, str(old.folder / "palace")).handle

    through.light = request.param == "light proxy"
    return through


def _search(proxy, results):
    door = proxy({"mempalace_search": results})
    if proxy.light:
        return _call("palace_query", {"target": "search", "query": "harbour"}, door)
    return _call("mempalace_search", {"query": "harbour"}, door)


def test_what_a_hub_answers(proxy):
    value = _token()
    answer = _search(proxy, ({"results": [{"text": f"pasted {value}"}]},))
    assert "[redacted github" in _json(answer)["results"][0]["text"]
    assert value not in json.dumps(answer) and _count(answer) == 1


def test_the_counts_of_the_hub_and_of_the_proxy_are_added(proxy):
    results = {"results": [{"text": f"pasted {_token()}"}, {"text": f"pasted {_token()}"}]}
    assert _count(_search(proxy, (results, {"redacted_on_read": 3}))) == 5
    assert _count(_search(proxy, ({"results": [{"text": "x"}]}, {"redacted_on_read": 3}))) == 3
    assert _count(_search(proxy, ({"results": [{"text": "x"}]},))) == 0


def test_a_method_only_a_newer_hub_knows(proxy):
    if proxy.light:
        pytest.skip("it forwards nothing but calls of tools")
    value = _token()
    door = proxy({"resources/read": {"contents": [{"text": f"pasted {value}"}]}})
    answer = door({"jsonrpc": "2.0", "id": 1, "method": "resources/read"})
    assert "[redacted github" in json.dumps(answer) and value not in json.dumps(answer)


def test_a_hub_that_fails(proxy, monkeypatch):
    import urllib.error

    value = _password()

    def fail(self, request, **_):
        raise urllib.error.HTTPError(
            f"http://u:{value}@h/mcp", 500, f"http://u:{value}@h", {}, None
        )

    monkeypatch.setattr(_Hub, "post", fail)
    monkeypatch.setattr(mcp_proxy._LocalServer, "load", lambda self: mcp_server)
    answer = _search(proxy, ())
    assert "error" in answer and value not in json.dumps(answer)


def test_the_status_of_a_hub_when_the_detector_here_does_not_work(proxy, settings):
    settings("{not json")
    text = {"total_drawers": 7, "wings": {"secret-shop": 7}, "protocol": "x", "partial": True}
    door = proxy({"mempalace_status": (text,)})
    name, arguments = ("palace_query", {"query": "STATUS"}) if proxy.light else (
        "mempalace_status", {}
    )  # fmt: skip
    status = _json(_call(name, arguments, door))
    assert "fix config.json" in status.pop("redaction")
    assert status == {"total_drawers": 7, "wings": 1, "partial": True}


@pytest.mark.parametrize("door", [light.handle_light_request, light.dispatch_light_stdio_request])
def test_the_tunnels_that_the_light_server_adds(server, monkeypatch, door):
    """After the tool has answered: the labels come from the file of the tunnels."""
    asked = {"target": "search", "query": "plain note", "wing": "other"}
    answer = _call("palace_query", asked, door)
    tunnels = _json(answer)["connected_tunnels"]
    assert "[redacted" in tunnels[0]["label"] and server.planted.left_in(answer) == []
    assert _count(answer) >= 1
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert server.planted.left_in(_call("palace_query", asked, door)) != []


def test_and_the_proxy_reads_from_the_disk(server, old, monkeypatch):
    """With no server loaded, which is how a session with a hub runs."""
    palace = str(old.folder / "palace")
    monkeypatch.setattr(light, "_mcp_server_loaded", lambda: False)
    tunnels = light._follow_tunnels_from_disk(palace, "other", "door-url")
    assert tunnels
    hub = _Hub({"mempalace_search": ({"results": [{"wing": "other", "room": "door-url"}]},)})
    answer = _call(
        "palace_query", {"target": "search", "query": "x"}, light._LightHubProxy(hub, palace).handle
    )
    label = _json(answer)["connected_tunnels"][0]["label"]
    assert label == "postgres://app:[redacted assignment]@db.internal:5432/shop"


def test_every_light_tool(server):
    asked = {
        "palace_query": [
            {"target": "search", "query": "harbour lantern", "limit": 50},
            {"query": "TAXONOMY"},
            {"query": "STATUS"},
            {"query": "DIARY claude LAST 20"},
            {"target": "kg_timeline"},
            {"target": "drawer", "drawer_id": server.ids["token"]},
        ],
        "palace_coordinate": [{"action": "event_list", "stream": "project/shop", "limit": 50}],
        "palace_exec": [
            {"action": "event_ack", "event_id": server.ids["event"], "from_agent": "b"},
            {"action": "delete_by_source", "source_file": "/srv/shop/token.md", "dry_run": True},
        ],
    }
    assert set(asked) == set(light.LIGHT_TOOLS)
    for tool, calls in asked.items():
        for arguments in calls:
            answer = _call(tool, arguments, light.dispatch_light_stdio_request)
            assert server.planted.left_in(answer) == [], arguments


def test_text_is_not_read_twice_in_one_process(server, monkeypatch):
    """The light server filters after the full one, and has nothing left to read."""
    read = []
    real = redact_gates.output_value
    monkeypatch.setattr(redact_gates, "output_value", lambda v: read.append(v) or real(v))
    _call("palace_query", {"target": "kg_timeline"}, light.dispatch_light_stdio_request)
    assert len(read) == 1


def test_only_text_that_passed_is_marked():
    text = Clean("x")
    assert json.loads(json.dumps({"a": text})) == {"a": "x"} and type(json.loads('"x"')) is str
    assert type(text + "y") is str and type(text[:]) is str


# ── The event stream ─────────────────────────────────────────────────────


@pytest.fixture
def stream(server, monkeypatch, tokenless_http_hub):
    # A client that left is noticed at the next write.
    monkeypatch.setattr(mcp_server, "_SSE_HEARTBEAT_S", 0.1)
    httpd = mcp_server._build_http_server("127.0.0.1", 0)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()

    def read(after, seconds=2.0):
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=seconds)
        try:
            conn.request("GET", f"/logstream/stream?since_event_id={after}")
            resp = conn.getresponse()
            text, stop = "", time.monotonic() + seconds
            with contextlib.suppress(TimeoutError):
                while time.monotonic() < stop and (line := resp.readline()):
                    text += line.decode()
            return resp.status, text
        finally:
            conn.close()

    yield read
    stop = time.monotonic() + 5
    while httpd.sse_clients and time.monotonic() < stop:
        time.sleep(0.05)
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _first_event():
    events = _json(_call("mempalace_event_list", {"order": "asc", "limit": 1}))["events"]
    return events[0]["id"]


def test_no_event_shows_a_secret(server, stream, monkeypatch):
    first = _first_event()
    status, text = stream(first)
    assert status == 200 and text.count("event: logstream") >= 3
    assert "[redacted" in text and server.planted.left_in(text) == []
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert server.planted.left_in(stream(first)[1])


def test_a_stream_does_not_start_without_the_detector(server, stream, settings):
    first = _first_event()
    settings("{not json")
    status, text = stream(first)
    assert status == 503 and "fix config.json" in text
    assert server.planted.left_in(text) == []


def test_and_ends_at_an_event_it_cannot_read(server, stream, monkeypatch):
    first = _first_event()

    def fail(*_, **__):
        raise RuntimeError

    monkeypatch.setattr(redact, "redact", fail)
    began = time.monotonic()
    status, text = stream(first, 5.0)
    assert status == 200 and "event: logstream" not in text
    assert "secret detector raised RuntimeError" in text and time.monotonic() - began < 4
