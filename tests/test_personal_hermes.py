"""The memory provider of Hermes with the switch of the personal list on: what an agent writes with a
stand-in is stored with the name, and what it asks with one is looked for by the name."""
# ruff: noqa: F811  (the fixtures of the provider)

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from test_hermes_integration import (  # noqa: F401
    _isolate_palace_env,
    initialized_provider,
    integration_module,
    provider,
)

from mempalace.personal import entries

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία",),
    "HOST_1": ("harbour-box",),
}
RULE = "Names like [PERSON_1] and [EMAIL_3f9ac001] stand for real values that are hidden from you."


@pytest.fixture
def hermes(request, tmp_path_factory, monkeypatch):
    # The list is there before the provider starts, and no other test has left one.
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path_factory.mktemp("settings")))
    entries.save(LIST)
    return request.getfixturevalue("initialized_provider")


@pytest.fixture
def call(hermes):
    def run(tool, **arguments):
        said = hermes.handle_tool_call(f"mempalace_{tool}", arguments)
        for name in ("Kostas", "Vren", "Μαρί", "harbour"):
            assert name not in json.loads(json.dumps(said)), (tool, name)
            assert name not in json.dumps(json.loads(said), ensure_ascii=False), (tool, name)
        return json.loads(said)

    return run


def _facts(hermes):
    db = sqlite3.connect(hermes._kg_db_path())
    try:
        return db.execute(
            "SELECT s.name, t.predicate, o.name, t.valid_to IS NULL FROM triples t "
            "JOIN entities s ON s.id = t.subject JOIN entities o ON o.id = t.object"
        ).fetchall()
    finally:
        db.close()


def _stored(hermes):
    """Each drawer's text, by its wing and room."""
    with hermes._collection_lock:
        got = hermes._collection.get(include=["documents", "metadatas"])
    return {(m["wing"], m["room"]): d for d, m in zip(got["documents"], got["metadatas"])}


# ── Every argument says what it holds ────────────────────────────────────


def test_every_argument_of_every_tool_is_declared(integration_module):
    from mempalace.mcp_server import TOOLS

    own, left = integration_module._HOLDS, []
    for schema in integration_module.TOOL_SCHEMAS:
        name, given = schema["name"], schema["parameters"]["properties"]
        holds = own.get(name) or TOOLS[name].get("holds", {})
        declared = {word for names in holds.values() for word in names.split()}
        left += [(name, argument) for argument in given if argument not in declared]
    assert left == []


def test_what_is_declared_here_is_of_a_tool_that_is_offered(integration_module):
    offered = {
        schema["name"]: set(schema["parameters"]["properties"])
        for schema in integration_module.TOOL_SCHEMAS
    }
    for name, holds in integration_module._HOLDS.items():
        declared = {word for names in holds.values() for word in names.split()}
        assert declared == offered[name], name


# ── What it writes ───────────────────────────────────────────────────────


def test_a_fact_is_stored_with_the_name_and_found_by_the_stand_in(hermes, call):
    said = call("kg_add", subject="[PERSON_1]", predicate="works_on", object="[HOST_1]")
    assert said["status"] == "ok" and said["triple"] == ["[PERSON_1]", "works_on", "[HOST_1]"]
    assert _facts(hermes) == [("Kostas Vren", "works_on", "harbour-box", 1)]
    (found,) = call("kg_query", entity="[PERSON_1]")["relations"]
    assert found["object"] == "[HOST_1]"
    assert call("kg_timeline", entity="[PERSON_1]").get("error") is None
    call("kg_invalidate", subject="[PERSON_1]", predicate="works_on", object="[HOST_1]")
    assert _facts(hermes) == [("Kostas Vren", "works_on", "harbour-box", 0)]


def test_a_drawer_is_stored_with_the_names_and_updated_over_them(hermes, call):
    filed = call("add_drawer", wing="[PERSON_1]", room="[HOST_1]", content="by [PERSON_2] here")
    assert filed.get("success"), filed
    assert _stored(hermes) == {("kostas_vren", "harbour-box"): "by Μαρία here"}
    with hermes._collection_lock:
        got = hermes._collection.get()
        hermes._collection.update(ids=got["ids"], documents=["το φανάρι της Μαρίας εδώ"])
    (drawer,) = call("list_drawers", wing="[PERSON_1]")["drawers"]
    shown = call("get_drawer", drawer_id=drawer["drawer_id"])["content"]
    assert shown == "το φανάρι της [PERSON_2] εδώ"
    done = call("update_drawer", drawer_id=drawer["drawer_id"], content=f"{shown}, and more")
    assert done.get("success"), done
    assert list(_stored(hermes).values()) == ["το φανάρι της Μαρίας εδώ, and more"]


def test_a_diary_entry_is_stored_with_the_name(hermes, call):
    assert call("diary_write", entry="met [PERSON_1] today")["success"]
    assert "met Kostas Vren today" in "".join(_stored(hermes).values())


def test_a_long_entry_of_the_diary_shows_no_part_of_a_name(hermes, call):
    """Each of its pieces is an entry there, and one of them ends in the middle of a name."""
    assert call("diary_write", entry="w" * 795 + " Kostas Vren met them")["success"]
    said = sorted(entry["entry"] for entry in call("diary_read")["entries"])
    assert said == ["[PERSON_1] met them", "w" * 795 + " [PERSON_1]"]


def test_nor_is_one_cut_in_the_name_that_a_stand_in_is_for(hermes, call):
    assert call("diary_write", entry="w" * 795 + " [PERSON_1] met them")["success"]
    said = sorted(entry["entry"] for entry in call("diary_read")["entries"])
    assert said == ["[PERSON_1] met them", "w" * 795 + " "]


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("kg_add", {"subject": "[PERSON_7]", "predicate": "is", "object": "here"}),
        ("kg_add", {"subject": "a", "predicate": "[PERSON_1]", "object": "here"}),
        ("add_drawer", {"wing": "[PERSON_1]~0000", "room": "r", "content": "x"}),
        ("list_rooms", {"wing": "[PERSON_7]"}),
    ],
)
def test_a_name_that_cannot_be_put_back_stops_the_call(hermes, call, tool, arguments):
    said = call(tool, **arguments)
    assert said["error"].endswith("The call was not run")
    assert _stored(hermes) == {} and not Path(hermes._kg_db_path()).exists()


def test_what_was_kept_as_it_is_written_is_said(hermes, call):
    said = call("diary_write", entry="[PERSON_1] asked of [PERSON_9]")
    assert said["success"] and said["kept_as_text"] == ["[PERSON_9]"] and said["hint"]
    assert "kept_as_text" not in call("diary_write", entry="[PERSON_1] asked")
    assert "kept_as_text" not in call("search", query="")


def test_with_the_list_lost_a_call_with_a_stand_in_is_not_run(hermes, call):
    entries.file().write_text("{")
    said = call("kg_add", subject="[PERSON_1]", predicate="is", object="here")
    assert "the call was not run" in said["error"].lower()
    assert not Path(hermes._kg_db_path()).exists()


def test_when_nothing_can_be_read_to_open_it_a_call_is_not_run(
    hermes, integration_module, monkeypatch
):
    from mempalace.redact import SecretPatternsUnavailable

    def broken(*_args, **_kwargs):
        raise SecretPatternsUnavailable("no patterns")

    monkeypatch.setattr(integration_module, "reveal_arguments", broken)
    given = {"subject": "[PERSON_1]", "predicate": "is", "object": "here"}
    args, why = hermes._opened("mempalace_kg_add", given)
    assert args is given and why.endswith("the call was not run")


def test_the_arguments_that_only_this_provider_has_are_opened(hermes, call, monkeypatch):
    seen = []
    monkeypatch.setattr(
        hermes, "_dispatch_mcp_passthrough", lambda tool, args: seen.append(args) or {"ok": True}
    )
    ends = {"wing_a": "[PERSON_1]", "room_a": "[HOST_1]", "wing_b": "inn", "room_b": "r"}
    assert call("create_tunnel", **ends, description="of [PERSON_2]") == {"ok": True}
    opened = {"wing_a": "kostas_vren", "room_a": "harbour-box", "description": "of Μαρία"}
    assert seen == [{**ends, **opened}]


def test_of_a_call_that_failed_nothing_is_said_to_be_kept(hermes, call, monkeypatch):
    monkeypatch.setattr(hermes, "_tool_diary_write", lambda *_, **__: {"error": "no room"})
    assert call("diary_write", entry="of [PERSON_9]") == {"error": "no room"}


# ── What it asks ─────────────────────────────────────────────────────────


@pytest.fixture
def asked(integration_module, monkeypatch):
    seen = []

    def search(query, **where):
        seen.append((query, where.get("wing"), where.get("room")))
        return {"results": [{"wing": "kostas_vren", "room": "general", "text": f"{query}!"}]}

    monkeypatch.setattr(integration_module, "search_memories", search)
    return seen


def test_a_search_looks_for_the_names(hermes, call, asked):
    said = call("search", query="where is [PERSON_1]", wing="[PERSON_1]", room="[HOST_1]")
    assert asked == [("where is Kostas Vren", "kostas_vren", "harbour-box")]
    assert said["results"][0]["text"] == "where is [PERSON_1]!"


def test_a_long_question_is_cut_before_the_names_are_put_in(hermes, call, asked):
    """What is said of the cut is of the question as the agent wrote it."""
    question = "You are a helpful assistant. " * 40 + "Where is [PERSON_1]?"
    said = call("search", query=question)
    assert asked == [("Where is Kostas Vren", "", "")]
    assert str(len(question)) in json.dumps(said)
    assert f'"clean_length": {len("Where is [PERSON_1]")}' in json.dumps(said)


def test_what_is_recalled_before_a_turn_is_looked_for_by_the_names(hermes, asked):
    shown = hermes.prefetch("where is [PERSON_1]")
    assert [query for query, *_ in asked] == ["where is Kostas Vren"]
    assert "where is [PERSON_1]!" in shown and "Kostas" not in shown


def test_what_a_call_opened_is_hidden_in_its_answer(hermes, asked):
    """A word that the list hides only as a name is hidden where the call put it."""
    # A list with fewer entries than the palace was used with is taken for a lost one.
    entries.save({**LIST, "PERSON_4": ("=Mark",)})
    said = json.loads(
        hermes.handle_tool_call("mempalace_search", {"query": "a", "wing": "[PERSON_4]"})
    )
    assert asked == [("a", "mark", "")] and "error" not in said


# ── The memory tool of Hermes, and what it hears ─────────────────────────


def test_an_entry_of_the_memory_tool_is_mirrored_with_the_names(hermes, caplog):
    with caplog.at_level("WARNING"):
        hermes.on_memory_write("add", "memory", "ask [PERSON_1] first")
        hermes.on_memory_write("add", "memory", "ask [PERSON_9] too")
    hermes._worker_queue.join()
    assert [row[2] for row in _facts(hermes)] == ["ask Kostas Vren first", "ask [PERSON_9] too"]
    assert "[PERSON_9]" in caplog.text and "Kostas" not in caplog.text


def test_an_entry_with_a_stand_in_is_left_out_when_the_list_is_lost(hermes, caplog):
    entries.file().write_text("{")
    with caplog.at_level("WARNING"):
        hermes.on_memory_write("add", "memory", "ask [PERSON_1] first")
        hermes.on_memory_write("add", "memory", "ask first")
    hermes._worker_queue.join()
    assert "left out" in caplog.text
    assert [row[2] for row in _facts(hermes)] == ["ask first"]


def test_a_turn_is_stored_as_it_was_said(hermes):
    """It is a conversation, and a stand-in in it is what the agent wrote."""
    hermes.sync_turn("who is [PERSON_1]", "[PERSON_1] is a name", session_id="test-session-1")
    hermes._worker_queue.join()
    texts = "".join(_stored(hermes).values())
    assert "who is [PERSON_1]" in texts and "Kostas" not in texts


# ── What it is told ──────────────────────────────────────────────────────


def test_the_agent_is_told_of_stand_ins(hermes, monkeypatch):
    for identity, story in (("", ""), ("I am a keeper", "## L1"), ("", "## L1")):
        hermes._identity, hermes._wake_up_cache = identity, story
        block = hermes.system_prompt_block()
        assert block.count(RULE) == 1 and identity in block and story in block
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert "PERSON" not in hermes.system_prompt_block()
    hermes._wake_up_cache = ""
    assert hermes.system_prompt_block() == ""
