"""What a server answers holds no secret, also from a palace that was filled before the gates of the
stores, and no name of the personal list while ``redact_personal`` is on. The filter stands where an
answer leaves: the full server, the light one, both proxies to a hub and the event stream.
"""
# ruff: noqa: F811  (the fixtures of the old palace)

import base64
import contextlib
import http.client
import json
import os
import threading
import time
from types import SimpleNamespace

import pytest
from _old_palace import (  # noqa: F401  (the fixtures too)
    BROKEN,
    EACH,
    KINDS,
    NAMED,
    WORDS,
    _call,
    _close,
    _json,
    _password,
    _rand,
    _serve,
    _token,
    _words,
    hidden_names,
    lost_list,
    names_in,
    old,
    server,
    settings,
    unknown_fields,
)

from mempalace import (
    hub_client,
    mcp_light_server as light,
    mcp_proxy,
    mcp_server,
    redact,
    redact_gates,
)
from mempalace.output_filter import Clean, answer

# ── Every tool ───────────────────────────────────────────────────────────

# What each tool is asked, so that its answer has stored text in it when it returns any.
ASKED = {
    "mempalace_status": [{}],
    "mempalace_list_wings": [{}],
    "mempalace_list_rooms": [{}],
    "mempalace_get_taxonomy": [{}],
    "mempalace_get_aaak_spec": [{}],
    "mempalace_kg_query": [{"entity": f"{name}-{k}"} for k in EACH for name in ("service", "shop")]
    + [{"entity": "kzostas"}],
    "mempalace_kg_timeline": [{}],
    "mempalace_kg_stats": [{}],
    "mempalace_traverse": [{"start_room": f"room-{k}"} for k in EACH],
    "mempalace_find_tunnels": [{}, {"wing_a": "other", "wing_b": "shop"}],
    "mempalace_graph_stats": [{}],
    "mempalace_mesh_peers": [{}],
    "mempalace_list_tunnels": [{}],
    "mempalace_list_hallways": [{}],
    "mempalace_follow_tunnels": [{"wing": "other", "room": f"door-{k}"} for k in EACH],
    "mempalace_search": [
        {"query": "harbour lantern", "limit": 50},
        {"query": "long folder", "limit": 50, "candidate_strategy": "union"},
        {"query": "harbour lantern", "limit": 50, "candidate_strategy": "lexical"},
    ],
    "mempalace_check_duplicate": [
        {"content": WORDS, "threshold": 0.0},
        {"content": NAMED, "threshold": 0.0},
    ],
    "mempalace_get_drawer": [{"drawer_id": k} for k in (*EACH, "path", "long")],
    "mempalace_get_drawers": [{"drawer_ids": [*EACH, "path", "long"]}],
    "mempalace_list_drawers": [{"limit": 100}, {"limit": 100, "include_content": True}],
    "mempalace_diary_read": [
        {"agent_name": "claude", "last_n": 50},
        {"agent_name": "kzostas", "last_n": 50},
    ],
    "mempalace_event_list": [{"limit": 100}, {"limit": 100, "preview": True}],
    "mempalace_event_wait": [{"stream": "project/shop", "timeout_ms": 10}],
    "mempalace_artifact_get": [{"artifact_id": f"artifact {k}"} for k in EACH],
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


def _blocks(answer):
    return [b for b in answer["result"]["content"] if b["text"].startswith(("{", "["))]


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


@pytest.mark.parametrize("tool", ASKED)
def test_no_tool_shows_a_listed_name_or_a_piece_of_one(server, hidden_names, tool):
    assert names_in(_ask(server, tool)) == []


@pytest.mark.parametrize("tool", sorted(set(ASKED) - NOTHING_STORED))
def test_the_same_question_shows_the_names_with_the_switch_off(server, tool):
    if tool == "mempalace_kg_stats":
        pytest.skip("counts, and names of kinds")
    assert names_in(_ask(server, tool))


@pytest.mark.parametrize("tool", ASKED)
def test_every_field_of_an_answer_is_known(server, tool):
    """One that is not in the list is read as the name of a wing, and can be hidden as one."""
    for given in json.loads(_ask(server, tool)):
        said = [_json({"result": {"content": [block]}}) for block in _blocks(given)]
        assert unknown_fields(given) == unknown_fields(said) == set()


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
    assert set(said) == {"redacted_on_read", "hint"} and blocks[1]["type"] == "text"
    assert "`mempalace privacy scan`" in said["hint"]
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


def test_the_handshake_says_nothing_of_the_palace(server, monkeypatch, tmp_path):
    """No filter reads it, also when a hub gives it: a client has to connect while the detector does
    not work. So it is the same whatever the palace holds, and whatever was asked before."""
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: None)
    doors = (
        mcp_server.handle_request,
        mcp_server._dispatch_stdio_request,
        light.handle_light_request,
        light.dispatch_light_stdio_request,
    )

    def said():
        for tool in ("mempalace_status", "mempalace_get_taxonomy", "mempalace_kg_stats"):
            _json(_call(tool))
        methods = ("initialize", "ping", "tools/list")
        ask = lambda method: {"jsonrpc": "2.0", "id": 1, "method": method}  # noqa: E731
        return {(n, m): door(ask(m)) for n, door in enumerate(doors) for m in methods}

    of_the_full_one = said()
    folder = tmp_path / "empty"
    (folder / "palace-config").mkdir(parents=True)
    (folder / "palace").mkdir()
    settings = {"palace_path": str(folder / "palace")}
    (folder / "palace-config" / "config.json").write_text(json.dumps(settings))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(folder / "palace"))
    kg = _serve(monkeypatch, folder)
    try:
        assert _json(_call("mempalace_status")).get("total_drawers", 0) == 0
        assert said() == of_the_full_one
    finally:
        _close(kg)
    assert all("result" in answer for answer in of_the_full_one.values())
    assert server.planted.left_in(of_the_full_one[0, "initialize"]) == []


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


@pytest.mark.parametrize("mark", ["...", "\u2026"])
@pytest.mark.parametrize(
    "name", ["DB_PASSWORD=", "DB_PASSWORD: ", "token = ", "- password: ", "  "]
)
def test_the_mark_of_a_cut_after_a_placeholder_is_no_value(settings, name, mark):
    for hidden in ("[redacted assignment]", redact.redact(_token())):
        for text in (f"{name}{hidden}{mark}", f"a line\n{name}{hidden}{mark}\nand one more"):
            assert redact.redact(text) == text
        # What goes on after the mark is a value.
        assert "x9Kq2" not in redact.redact(f"DB_PASSWORD={hidden}{mark}x9Kq2")


@pytest.mark.parametrize("copied", ["...", "\u2026", ".", "..", "......", "\u2026..."])
def test_a_preview_that_was_copied_can_be_cut_inside_its_mark(settings, copied):
    # An agent stores a preview it saw; a later preview ends inside its dots and gets its own.
    from mempalace.redact_gates import counting_hidden, output_value

    text = f"DB_PASSWORD=[redacted assignment]{copied}"
    for value in (text, f"{text}...", f"{text} and the lantern"):
        assert redact.redact(value) == value
        with counting_hidden() as hidden:
            assert output_value({"content_preview": value})["content_preview"] == value
        assert hidden.count == 0
    # What goes on after the dots is no mark.
    assert "kettle9" not in redact.redact(f"{text}kettle9orchard")


@pytest.mark.parametrize("beside", ["", "an old one: "], ids=["alone", "beside a secret"])
def test_a_preview_keeps_a_placeholder_that_was_stored(settings, beside):
    """Half of one is no placeholder to whoever reads the answer after the cut, so it would be
    hidden once more, and counted as a secret that the palace holds."""
    stored = f"DB_PASSWORD={(mark := '[redacted assignment]')}"
    for before in range(200 - len(stored) - 4, 204):
        start = f"{beside}{_token()} " if beside else ""
        text = f"{start}{_words(before - len(start) - 1)} {stored} {_words(300)}"
        with redact_gates.counting_hidden() as hidden:
            shown = redact_gates.output_preview(text, 200)
            assert redact_gates.output_value(f"{shown}...") == f"{shown}..."
        assert hidden.count == bool(beside), before
        assert "[" not in shown or mark in shown.partition("DB_")[2] or beside, before
        text = f"{_words(300)} {stored} {_words(before - 1)}"
        with redact_gates.counting_hidden() as hidden:
            shown = redact_gates.output_tail(text, 200)
        assert not hidden.count and (mark in shown or "]" not in shown), before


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


def test_a_patch_that_lost_a_secret_when_it_was_stored_says_what_applying_it_does(clean):
    text = f"--- a/c.py\n+++ b/c.py\n@@ -1 +1,2 @@\n a\n+KEY = '{_token()}'\n"
    for kind in ("patch", "note"):
        put = _json(_call("mempalace_artifact_put", dict(kind=kind, content=text, created_by="a")))
        answer = _call("mempalace_artifact_get", {"artifact_id": put["artifact"]["id"]})
        got = _json(answer)
        assert "KEY = '[redacted github" in got["artifact"]["content"] and "redacted" not in got
        assert _count(answer) == 0
        said = got["artifact"].get("warnings", [])
        assert said == put["artifact"].get("warnings", []) and len(said) == (kind == "patch")
        assert all("1 placeholder" in line and "git apply" in line for line in said)


# ── A detector that does not work ────────────────────────────────────────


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


@pytest.fixture
def no_list(server, lost_list):
    palace = server.folder / "palace"
    before = {path.name for path in palace.iterdir()}
    lost_list(palace)
    yield
    for path in palace.iterdir():
        if path.name not in before:  # the palace is there for the other tests too
            path.unlink()


def test_no_tool_answers_when_the_list_is_lost(server, no_list):
    for tool in sorted(set(ASKED) - {"mempalace_status"}):
        for arguments in ASKED[tool]:
            arguments = {
                k: server.ids.get(v, v) if isinstance(v, str) else v for k, v in arguments.items()
            }
            answer = _call(tool, arguments)
            assert "personal list" in answer["error"]["message"], tool
            assert names_in(answer) == [] and "stone bridge" not in json.dumps(answer), tool
    for asked, given in _light_answers(server).items():
        said = json.dumps(given)
        assert "personal list" in said, asked
        assert ("error" in given) is (asked != '{"query": "STATUS"}')
        assert names_in(given) == [] and "stone bridge" not in said, asked
    status = _json(_call("mempalace_status"))
    assert "personal list" in status.pop("redaction")
    assert all(isinstance(value, (int, float)) for value in status.values())


def test_a_write_that_ran_is_not_called_refused(server, settings, monkeypatch):
    """With the gates of the stores off a write goes on, so its agent must not do it again."""
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    settings(**BROKEN["secret_patterns"])
    answer = _call("mempalace_event_append", dict(
        type="note.posted", stream="project/x", room="general", from_agent="a", body="plain"
    ))  # fmt: skip
    said = answer["error"]["message"]
    assert "the call ran, but its answer is not shown" in said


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


def test_what_a_hub_answers_with_a_listed_name(proxy, hidden_names):
    found = {"results": [{"text": NAMED, "wing": "kzostas_vrendolak", "room": "general"}]}
    hit = _json(_search(proxy, (found,)))["results"][0]
    assert names_in(hit) == [] and hit["wing"] == "[PERSON_1]" and "[CLIENT_1]" in hit["text"]


def test_what_a_hub_answers(proxy):
    value = _token()
    answer = _search(proxy, ({"results": [{"text": f"pasted {value}"}]},))
    assert "[redacted github" in _json(answer)["results"][0]["text"]
    assert value not in json.dumps(answer) and _count(answer) == 1


@pytest.mark.parametrize("hint", ({}, {"hint": "what a hub of another version says"}))
def test_the_counts_of_the_hub_and_of_the_proxy_are_added(proxy, hint):
    results = {"results": [{"text": f"pasted {_token()}"}, {"text": f"pasted {_token()}"}]}
    said = {"redacted_on_read": 3, **hint}
    assert _count(_search(proxy, (results, said))) == 5
    assert _count(_search(proxy, ({"results": [{"text": "x"}]}, said))) == 3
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
    asked = {"target": "search", "query": "plain note", "wing": "other", "room": "door-url"}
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


def _light_answers(server):
    asked = {
        "palace_query": [
            {"target": "search", "query": "harbour lantern", "limit": 50},
            {"query": "TAXONOMY"},
            {"query": "STATUS"},
            {"query": "DIARY claude LAST 20"},
            {"target": "kg_timeline"},
            {"target": "drawer", "drawer_id": server.ids["token"]},
            {"target": "drawer", "drawer_id": server.ids["long"]},
            {"query": "TAXONOMY WHERE wing = 'kzostas vrendolak'"},
            {"target": "search", "query": "keep", "wing": "kzostas vrendolak"},
        ],
        "palace_coordinate": [
            {"action": "event_list", "stream": "project/shop", "limit": 50},
            {"action": "event_list", "stream": "project/zyblonkraft", "limit": 50},
            {"action": "event_ack", "event_id": server.ids["event"], "from_agent": "b"},
        ],
        "palace_exec": [
            {"action": "delete_by_source", "source_file": "/srv/shop/token.md", "dry_run": True},
        ],
    }
    assert set(asked) == set(light.LIGHT_TOOLS)
    return {
        json.dumps(arguments): _call(tool, arguments, light.dispatch_light_stdio_request)
        for tool, calls in asked.items()
        for arguments in calls
    }


def test_no_light_tool_shows_a_secret(server):
    for asked, given in _light_answers(server).items():
        assert server.planted.left_in(given) == [], asked


def test_nor_a_listed_name(server, hidden_names, monkeypatch):
    for asked, given in _light_answers(server).items():
        assert names_in(given) == [], asked
        assert "error" not in given, asked
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert names_in(list(_light_answers(server).values()))


def _through_the_light_server(server, monkeypatch, door):
    """A door of the light server on the palace: its own two, one to a hub that hides names as this
    one does, and one to a hub that hides nothing."""
    if door in ("direct", "stdio"):
        return getattr(
            light, "handle_light_request" if door == "direct" else "dispatch_light_stdio_request"
        )
    hub = _Hub({})

    def post(request, **_):
        with monkeypatch.context() as mp:
            if door == "a hub with no filter":
                mp.setenv("MEMPALACE_REDACT_OUTPUT", "0")
            return json.loads(json.dumps(mcp_server.handle_request(request)))

    monkeypatch.setattr(hub, "post", post)
    if door == "a server with a hub":
        monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: hub)
        return light.dispatch_light_stdio_request
    monkeypatch.setattr(light, "_mcp_server_loaded", lambda: False)
    return light._LightHubProxy(hub, str(server.folder / "palace")).handle


LIGHT_DOORS = ["direct", "stdio", "a server with a hub", "a hub", "a hub with no filter"]


@pytest.mark.parametrize("door", LIGHT_DOORS)
def test_what_the_light_server_adds_it_finds_by_the_names_that_are_hidden(
    server, hidden_names, monkeypatch, door
):
    """It looks for the tunnels of a hit, and cuts the taxonomy, after the names were hidden."""
    door = _through_the_light_server(server, monkeypatch, door)
    asked = {"target": "search", "query": "keep", "wing": "kzostas_vrendolak"}
    asked["room"] = "zyblonkraft-notes"
    found = _json(_call("palace_query", asked, door))
    assert found["results"][0]["wing"] == "[PERSON_1]"
    assert [to["connected_room"] for to in found["connected_tunnels"]] == ["long"]
    for wing in ("kzostas_vrendolak", "[PERSON_1]"):
        cut = _json(_call("palace_query", {"target": "taxonomy", "wing": wing}, door))
        assert list(cut["taxonomy"]) == ["[PERSON_1]"], wing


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


def test_no_event_shows_a_listed_name(server, hidden_names, stream, monkeypatch):
    first = _first_event()
    text = stream(first)[1]
    assert "[PERSON_1]" in text and names_in(text) == []
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert names_in(stream(first)[1])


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
