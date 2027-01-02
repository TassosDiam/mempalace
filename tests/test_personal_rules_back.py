"""The way back of what a rule hid: an agent gives a tool ``[EMAIL_c5658306]``, and the process that
showed it knows what it stands for."""
# ruff: noqa: F811  (the fixtures of the old palace)

import contextlib
import io
import json
import re
import sys

import pytest
from _old_palace import BY_FORM, WITH_A_WORD, _call, hidden_names, names_in, settings  # noqa: F401
from test_personal_answers import palace  # noqa: F401

from mempalace import hub_client, mcp_server, redact_gates
from mempalace.mcp_server import StandInRefused, validate_tool_arguments
from mempalace.personal import entries, given, mask, rules

WHERE = {"wing": "shop", "room": "general"}
VALUES = {kind: value for kind, (value, _) in {**BY_FORM, **WITH_A_WORD}.items()}
MAIL, IP = VALUES["EMAIL"], VALUES["IP"]
NOBODY = "[EMAIL_00000000]"


@pytest.fixture(autouse=True)
def _a_list(palace, hidden_names):
    """Every test has a palace, and a list."""


def _said(answer):
    return json.loads(answer["result"]["content"][0]["text"])


def _raw(monkeypatch, tool="mempalace_list_drawers", given=None):
    """What is stored, as nobody is shown it."""
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        answer = _call(tool, given or {"include_content": True, "limit": 50})
        return json.dumps(_said(answer), ensure_ascii=False)


def _add(text):
    return _call("mempalace_add_drawer", {**WHERE, "content": text})


def _drawer_with(monkeypatch, text):
    """A drawer that has the real value, as a mine writes it, and how an agent sees it."""
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        drawer = _said(_add(text))["drawer_id"]
    return drawer, _said(_call("mempalace_get_drawer", {"drawer_id": drawer}))["content"]


def _without_a_key(monkeypatch):
    def unusable():
        raise rules._redact.RedactionKeyUnusable("no key")

    monkeypatch.setattr(rules._redact, "_hash_key", unusable)


# ── It is opened ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", VALUES)
def test_a_text_is_stored_with_the_value_that_was_shown(monkeypatch, kind):
    _, shown = _drawer_with(monkeypatch, f"the keys: {VALUES[kind]}, at noon")
    assert names_in(shown) == [] and shown.endswith("], at noon")
    answer = _add(shown.replace("the keys", "a new note"))
    assert len(answer["result"]["content"]) == 1  # nothing is said to have stayed
    assert f"a new note: {VALUES[kind]}, at noon" in _raw(monkeypatch)


@pytest.mark.parametrize("kind", VALUES)
def test_an_entity_is_the_one_it_stands_for(monkeypatch, kind):
    """What is known with a word keeps it in the name of an entity too."""
    name = mask.current().text(VALUES[kind])
    fact = {"subject": name, "predicate": "belongs_to", "object": "the inn"}
    assert "error" not in _said(_call("mempalace_kg_add", fact))
    assert VALUES[kind] in _raw(monkeypatch, "mempalace_kg_query", {"entity": VALUES[kind]})
    for asked in (name, re.sub(r"[\[\]]", "", name)):
        answer = _call("mempalace_kg_query", {"entity": asked})
        assert "the inn" in json.dumps(answer) and names_in(answer) == []


@pytest.fixture
def asked(monkeypatch):
    """What the search was asked for."""
    queries, search = [], mcp_server.search_memories

    def asks(query, **more):
        queries.append(query)
        return search(query, **more)

    monkeypatch.setattr(mcp_server, "search_memories", asks)
    return queries


@pytest.mark.parametrize("bare", [False, True])
def test_a_question_is_asked_with_it(monkeypatch, asked, bare):
    _drawer_with(monkeypatch, f"the lamp belongs to {MAIL}")
    name = mask.current().text(MAIL)
    query = f"who is {name.strip('[]') if bare else name}"
    answer = _call("mempalace_search", {"query": query})
    assert asked == [f"who is {MAIL}"]
    assert "the lamp belongs to" in json.dumps(answer) and names_in(answer) == []


def test_the_place_of_a_file_is_opened():
    name = mask.current().text(MAIL)
    given = {"source": f"/srv/{name}/notes", "dry_run": True}
    assert validate_tool_arguments("mempalace_mine", given)["source"] == f"/srv/{MAIL}/notes"


def test_an_edit_leaves_it_as_it_was(monkeypatch):
    drawer, shown = _drawer_with(monkeypatch, f"the keys: {MAIL} and {IP}")
    given = {"drawer_id": drawer, "content": shown + ", at noon"}
    assert _said(_call("mempalace_update_drawer", given))["success"]
    assert f"the keys: {MAIL} and {IP}, at noon" in _raw(monkeypatch)


@pytest.mark.parametrize(
    "text",
    ["{}.gr", "x{}", "{}x", "9{}", "{}.9", "a\\n{}", "{}{}", "git@{}", "Chrome/{}", "version {}"],
)
@pytest.mark.parametrize("kind", VALUES)
def test_beside_what_makes_another_of_it_no_value_is_shown(monkeypatch, kind, text):
    """It is put back only where it is hidden again, and with that stays what it was."""
    name = mask.current().text(VALUES[kind])
    _add("a stone " + text.replace("{}", name))
    listed = _call("mempalace_list_drawers", {"include_content": True, "limit": 50})
    assert names_in(listed) == []


# ── It is not ────────────────────────────────────────────────────────────


def _forgotten(name):
    given.clear()  # the process began anew
    return name


@pytest.mark.parametrize("name", [NOBODY, "[IP_0a1b2c3d]", "[CARD_ffffffff]"])
def test_one_that_was_not_shown_here_stays_in_a_text_and_the_answer_says_so(monkeypatch, name):
    answer = _add(f"ask {name} first")
    said = " ".join(one["text"] for one in answer["result"]["content"][1:])
    assert name in said
    assert f"ask {name} first" in _raw(monkeypatch)


def test_nor_is_one_of_before_the_process_began(monkeypatch):
    name = _forgotten(mask.current().text(MAIL))
    assert name in " ".join(one["text"] for one in _add(f"a {name}")["result"]["content"][1:])
    fact = {"subject": name, "predicate": "leads", "object": "the inn"}
    with pytest.raises(StandInRefused, match="stands for nothing known here"):
        validate_tool_arguments("mempalace_kg_add", fact)


@pytest.mark.parametrize(
    "part, whole",
    [("write to maria.k@fir", "write to maria.k@fir, ok"), ("85.72.14", "85.72.14, ok")],
)
def test_a_part_of_one_in_a_drawer_goes_back_as_it_was(monkeypatch, part, whole):
    """Nothing says what it is a part of."""
    drawer, shown = _drawer_with(monkeypatch, f"a stone. {part}")
    assert part not in shown
    _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown + ", ok"})
    assert f"a stone. {whole}" in _raw(monkeypatch)


def test_but_what_an_edit_leaves_is_known_without_it(monkeypatch):
    """The stored text says what it was."""
    drawer, shown = _drawer_with(monkeypatch, f"the keys: {MAIL} and {IP}")
    given.clear()
    answer = _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown + ", ok"})
    assert len(answer["result"]["content"]) == 1, answer
    assert f"the keys: {MAIL} and {IP}, ok" in _raw(monkeypatch)


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("add_drawer", {"wing": "<>", "room": "general", "content": "a stone"}),
        ("diary_write", {"agent_name": "<>", "entry": "a stone"}),
        (
            "task_create",
            {
                **{"project": "<>", "from_agent": "bob", "to_agent": "eve", "branch": "main"},
                **{"goal": "nobody", "base_commit": "abc1234", "done": "nobody"},
            },
        ),
    ],
)
@pytest.mark.parametrize("value", [MAIL, "+49 30 23125 047"])
def test_a_name_that_is_written_without_its_marks_is_refused(tool, arguments, value):
    """A wing has no "@" and no "+", and nothing says then what it was."""
    name = mask.current().text(value)
    given = {key: value.replace("<>", name) for key, value in arguments.items()}
    with pytest.raises(StandInRefused, match="a word of its own"):
        validate_tool_arguments(f"mempalace_{tool}", given)


def test_without_a_key_none_is_opened_and_none_is_lost(monkeypatch):
    _without_a_key(monkeypatch)
    drawer, shown = _drawer_with(monkeypatch, f"the keys: {MAIL} and {IP}")
    assert shown == "the keys: [EMAIL] and [IP]"
    answer = _add("ask [EMAIL] first")
    assert "[EMAIL]" in answer["result"]["content"][1]["text"]
    fact = {"subject": "[EMAIL]", "predicate": "leads", "object": "the inn"}
    with pytest.raises(StandInRefused):
        validate_tool_arguments("mempalace_kg_add", fact)
    _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown + ", at noon"})
    assert f"the keys: {MAIL} and {IP}, at noon" in _raw(monkeypatch)


def test_the_kind_in_brackets_is_a_text_where_none_was_shown(monkeypatch):
    assert len(_add("write [EMAIL] here, and [TODO]")["result"]["content"]) == 1
    assert "write [EMAIL] here, and [TODO]" in _raw(monkeypatch)


def test_without_a_list_one_of_a_rule_counts_as_one_and_no_word_in_brackets():
    entries.save({})
    assert redact_gates.stand_in_in({"a": "ask [EMAIL_00000000]"}) == NOBODY
    assert redact_gates.stand_in_in({"a": "[TODO] ask [EMAIL]"}) is None


def test_without_a_list_it_is_opened_all_the_same(monkeypatch, asked):
    entries.save({})
    name = mask.current().text(MAIL)
    _call("mempalace_search", {"query": name})
    assert asked == [MAIL]
    assert len(_add(f"a stone of {name}")["result"]["content"]) == 1
    assert f"a stone of {MAIL}" in _raw(monkeypatch)


# ── Through a hub ────────────────────────────────────────────────────────


def _sent(name, arguments, **more):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    request["params"] = {"name": name, "arguments": arguments, **more}
    return hub_client._redact_request(request)["params"]["arguments"]


def test_what_this_process_showed_is_opened_before_it_is_sent():
    name = mask.current().text(MAIL)
    text = f"[PERSON_1] is {name}, not {NOBODY}, at ~/a"
    sent = _sent("mempalace_add_drawer", {**WHERE, "content": text})
    assert sent == {**WHERE, "content": f"[PERSON_1] is {MAIL}, not {NOBODY}, at ~/a"}
    assert _sent("mempalace_search", {"query": f"who is {name.strip('[]')}"})["query"] == (
        f"who is {MAIL}"
    )
    over = {"drawer_id": "drawer_a", "content": f"new {name}"}
    assert _sent("mempalace_update_drawer", over) == {**over, "content": f"new {MAIL}"}


def test_what_is_to_be_stored_as_it_is_written_is_sent_so():
    asked = {**WHERE, "content": f"a {mask.current().text(MAIL)}"}
    as_written = {"_meta": {hub_client.AS_WRITTEN: True}}
    assert _sent("mempalace_add_drawer", asked, **as_written) == asked


@pytest.fixture
def hub(monkeypatch):
    """A hub that answers with what it was sent, in a word of its own, and hides nothing."""
    sent = []

    @contextlib.contextmanager
    def takes(self, url, body, timeout, check=None):
        sent.append(json.loads(body)["params"]["arguments"])
        said = json.dumps({"id": f"id{sent[-1]['content']}a"})
        answer = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": said}]},
        }
        yield io.BytesIO(json.dumps(answer).encode())

    monkeypatch.setattr(hub_client.HubClient, "_open", takes)
    there = object.__new__(hub_client.HubClient)
    there.base_url, there.info = "http://127.0.0.1:1", {}
    monkeypatch.setattr(mcp_server, "_hub_proxy_target", lambda: there)
    return sent


def test_post_sends_the_value_and_the_answer_does_not_say_it_also_glued(hub):
    """No rule finds it in "id4539148803436467a": it is known because the call opened it."""
    card = "4539148803436467"
    assert mask.current().text(f"id{card}a", names=True) == f"id{card}a"
    name = mask.current().text(card)
    session = mcp_server._dispatch_stdio_request
    answer = _call("mempalace_add_drawer", {**WHERE, "content": name}, session)
    assert hub == [{**WHERE, "content": card}]
    assert card not in json.dumps(answer) and name in json.dumps(answer)


def test_what_cannot_be_opened_is_for_the_hub_to_refuse():
    name = mask.current().text(MAIL)
    asked = {**WHERE, "wing": name, "content": f"a {name}"}
    assert _sent("mempalace_add_drawer", asked) == {**asked, "content": f"a {MAIL}"}


def test_a_process_that_showed_nothing_sends_what_it_was_given(monkeypatch):
    name = _forgotten(mask.current().text(MAIL))
    asked = {**WHERE, "content": f"a {name}"}
    assert _sent("mempalace_add_drawer", asked) == asked


def test_a_thin_proxy_does_not_load_the_tools_for_it(monkeypatch):
    name = mask.current().text(MAIL)
    monkeypatch.delitem(sys.modules, "mempalace.mcp_server")
    asked = {**WHERE, "content": f"a {name}"}
    assert _sent("mempalace_add_drawer", asked) == asked
    assert "mempalace.mcp_server" not in sys.modules


def test_the_hub_says_none_of_it_back_and_neither_does_the_session(monkeypatch):
    """The hub answers through its own filter, and the session reads the answer once more."""
    name = mask.current().text(MAIL)
    sent = _sent("mempalace_add_drawer", {**WHERE, "content": f"a {name}"})
    given.clear()  # the hub is another process
    answer = mcp_server.handle_request(
        {
            **{"jsonrpc": "2.0", "id": 1, "method": "tools/call"},
            "params": {"name": "mempalace_add_drawer", "arguments": sent},
        }
    )
    assert names_in(answer) == []
    assert f"a {MAIL}" in _raw(monkeypatch)
