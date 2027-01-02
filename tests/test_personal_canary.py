"""A stand-in in every argument of every tool, in every place where one can be: no answer says what it
stands for, and nothing that was stored shows it when it is read again."""
# ruff: noqa: F811  (the fixtures of the old palace)

import itertools
import json

import pytest
from _old_palace import (  # noqa: F401
    BY_FORM,
    LISTED,
    WITH_A_WORD,
    _call,
    hidden_names,
    names_in,
    settings,
)
from test_personal_answers import palace  # noqa: F401

from mempalace import mcp_light_server as light
from mempalace.mcp_server import TOOLS, StandInRefused, validate_tool_arguments
from mempalace.personal import entries, mask

WHERE = {"wing": "shop", "room": "general"}
WHO = {"stream": "project/shop", "room": "general", "from_agent": "bob"}
ENDS = {
    **{"source_wing": "shop", "source_room": "general"},
    **{"target_wing": "inn", "target_room": "general"},
}
FACT = {"subject": "Bob", "predicate": "leads", "object": "the inn"}
# What each tool needs, so that it does its work and the argument with the stand-in is all that is
# odd. ``<drawer>`` and the like are of what is there.
NEEDS = {
    "kg_query": {"entity": "Bob"},
    "kg_add": FACT,
    "kg_supersede": {
        **{"subject": "Bob", "predicate": "leads"},
        **{"old_object": "the inn", "new_object": "the shop"},
    },
    "kg_invalidate": {**FACT, "object": "the shop"},
    "traverse": {"start_room": "general"},
    "create_tunnel": ENDS,
    "follow_tunnels": WHERE,
    "search": {"query": "who keeps the keys"},
    "check_duplicate": {"content": "who keeps the keys"},
    "add_drawer": {**WHERE, "content": "nobody"},
    "checkpoint": {"items": [{**WHERE, "content": "nobody"}]},
    "mine": {"source": "<folder>", "dry_run": True},
    "delete_by_source": {"source_file": "<folder>/vrendolak.md"},
    "sync": {"project_dir": "<folder>"},
    "get_drawer": {"drawer_id": "<drawer>"},
    "get_drawers": {"drawer_ids": ["<drawer>"]},
    "update_drawer": {"drawer_id": "<drawer>"},
    "diary_write": {"agent_name": "bob", "entry": "nobody"},
    "diary_read": {"agent_name": "bob"},
    "event_append": {**WHO, "type": "note.posted"},
    "task_create": {
        **{"project": "shop", "from_agent": "bob", "to_agent": "eve", "branch": "main"},
        **{"goal": "nobody", "base_commit": "abc1234", "done": "nobody"},
    },
    "event_wait": {"timeout_ms": 1},
    "event_ack": {"event_id": "<event>", "from_agent": "bob"},
    "artifact_put": {"kind": "note", "content": "nobody", "created_by": "bob"},
    "artifact_get": {"artifact_id": "<artifact>"},
    "patch_submit": {"content": "+++ b/a\n+b\n", "stream": "s", "from_agent": "bob"},
    "delete_tunnel": {"tunnel_id": "<tunnel>"},
    "delete_hallway": {"hallway_id": "a"},
    "delete_drawer": {"drawer_id": "<drawer>"},
    "delete_drawers": {"drawer_ids": ["<drawer>"]},
}
DIARY = {"agent_name": "bob", "entry": "nobody"}

FORMS = [
    *("{}", "a\n{}", "a\t{}", "a\x0b{}", "{}\n", "a\x1b{}", "x{}", "{}es", "see {} there", "{}/a"),
    *("'{}'", "a_{}", "a\\{}", "%41{}", "{}%41", "&#65;{}", "{}…", "~/{}/a.md", "/srv/{}/a.md"),
]
# Each text is cut somewhere: an id, a title, a label, a preview, the limit of a name.
LENGTHS = [*range(24, 42, 2), *range(104, 132, 3), *range(186, 202, 2), 238, 244, 250, 490, 1990]
FORMS += ["a stone " * 300 + "{}"] + [("old stone " * 200)[: n - 1] + " {}" for n in LENGTHS]
STAND_INS = [f"[{name}]" for name in (*LISTED, "PERSON_1.2", "PERSON_1.3")]


def _stand_ins():
    """Those of the list, and the ones that were shown for what no list has."""
    shown = mask.current()
    given = [shown.text(value) for value, _ in BY_FORM.values()]
    given += [shown.text(value).split()[-1] for value, _ in WITH_A_WORD.values()]
    assert all(one.startswith("[") and one.endswith("]") for one in given)
    return [one for pair in itertools.zip_longest(given, STAND_INS) for one in pair if one]


def _places(schema, before=()):
    """Where a text can be in the arguments of a tool: the keys that lead to it."""
    for name, of in schema.get("properties", {}).items():
        inner = of.get("items", {})
        if of.get("type") == "object" and not of.get("properties"):
            yield (*before, name, "note")
        elif of.get("properties") or inner.get("properties"):
            yield from _places(of if of.get("properties") else inner, (*before, name))
        elif "string" in (of.get("type"), inner.get("type")) and "enum" not in of:
            yield (*before, name)


def _needs(tool, there=()):
    needs = json.dumps(NEEDS.get(tool.removeprefix("mempalace_"), {}))
    for name, value in dict(there).items():
        needs = needs.replace(f"<{name}>", value)
    return json.loads(needs)


def _given(tool, place, text, there=()):
    """The arguments of ``tool`` with ``text`` at ``place``."""
    given = _needs(tool, there)
    kind = TOOLS[tool]["input_schema"]["properties"][place[0]]["type"]
    if len(place) == 1:
        given[place[0]] = [text] if kind == "array" else text
    elif kind == "array":
        given[place[0]] = [{**given[place[0]][0], place[1]: text}]
    else:
        given[place[0]] = {**(DIARY if place[0] == "diary" else {}), place[1]: text}
    return given


ARGUMENTS = [(tool, place) for tool in TOOLS for place in _places(TOOLS[tool]["input_schema"])]


def _named(value):
    return value if isinstance(value, str) else ".".join(value)


def _kind(tool, place):
    holds = {name: kind for kind, names in TOOLS[tool]["holds"].items() for name in names.split()}
    return holds.get(".".join(place)) or holds[place[0]]


def test_it_looks_at_every_tool_with_a_text_in_its_arguments():
    assert len(ARGUMENTS) > 120
    no_text = {"status", "list_wings", "get_taxonomy", "get_aaak_spec", "kg_stats", "graph_stats"}
    no_text |= {"mesh_peers", "hook_settings", "memories_filed_away", "reconnect"}
    assert {tool.removeprefix("mempalace_") for tool in TOOLS} - no_text == {
        tool.removeprefix("mempalace_") for tool, _ in ARGUMENTS
    }


@pytest.mark.parametrize("tool, place", ARGUMENTS, ids=_named)
def test_each_is_opened_as_it_says(hidden_names, tool, place):
    given = _given(tool, place, "see [PERSON_1] there")
    kind = _kind(tool, place)
    try:
        opened = validate_tool_arguments(tool, given)
    except StandInRefused:
        assert kind == "plain"
        return
    assert bool(names_in(opened)) == (kind in ("text", "over", "name", "id", "path")), kind


@pytest.fixture
def there(palace, hidden_names):
    """What the calls find."""

    def made(name, given, key):
        value = json.loads(_call(f"mempalace_{name}", given)["result"]["content"][0]["text"])
        return next(
            of[key] for of in (value, *value.values()) if isinstance(of, dict) and key in of
        )

    drawer = made("add_drawer", {**WHERE, "content": "a stone"}, "drawer_id")
    made("add_drawer", {"wing": "inn", "room": "general", "content": "a lamp"}, "drawer_id")
    return {
        "drawer": drawer,
        "folder": str(palace),
        "event": made("event_append", NEEDS["event_append"], "id"),
        "artifact": made("artifact_put", NEEDS["artifact_put"], "id"),
        "tunnel": made("create_tunnel", ENDS, "id"),
    }


def test_every_tool_does_its_work_without_one(there):
    """Else a call below would end before it comes to the argument."""
    for tool in NEEDS:
        answer = _call(f"mempalace_{tool}", _needs(tool, there))
        said = json.loads(answer["result"]["content"][0]["text"])
        failed = isinstance(said, dict) and (said.get("error") or said.get("success") is False)
        assert not failed, (tool, answer)


def _light(name, arguments):
    """A door of the light server for the tool ``name``, or None where that has no such tool."""
    for tool, key, named in (
        ("palace_query", "target", light._QUERY_TARGET_TO_TOOL),
        ("palace_exec", "action", light._EXEC_ACTION_TO_TOOL),
        ("palace_coordinate", "action", light._COORD_ACTION_TO_TOOL),
    ):
        for said, behind in named.items():
            if behind == name:
                return _call(tool, {key: said, **arguments}, light.dispatch_light_stdio_request)
    return None


READERS = [
    *(("list_wings", {}), ("get_taxonomy", {}), ("kg_timeline", {}), ("list_tunnels", {})),
    *(("list_rooms", {}), ("graph_stats", {}), ("status", {}), ("event_list", {"limit": 200})),
    *(("list_hallways", {}), ("list_drawers", {"limit": 100, "include_content": True})),
    *(("diary_read", {"agent_name": "bob"}), ("search", {"query": "stone", "limit": 100})),
]


@pytest.mark.parametrize("door", ["full", "light"])
@pytest.mark.parametrize("tool, place", ARGUMENTS, ids=_named)
def test_no_answer_says_what_it_stands_for(there, tool, place, door):
    stand_ins = _stand_ins()
    for n, form in enumerate(FORMS):
        given = _given(tool, place, form.format(stand_ins[n % len(stand_ins)]), there)
        answer = (_call if door == "full" else _light)(tool, given)
        if answer is None:
            assert door == "light"
            return
        assert names_in(answer) == [], (form, answer)
    for reader, given in READERS:
        answer = _call(f"mempalace_{reader}", given)
        assert names_in(answer) == [], (reader, answer)


NAMES = [(tool, place) for tool, place in ARGUMENTS if _kind(tool, place) == "name"]


@pytest.mark.parametrize("tool, place", NAMES, ids=_named)
def test_a_name_that_is_listed_in_one_case_is_said_in_none(there, tool, place):
    """The tools write most names in small letters, and the list has it as "=Jqzorva"."""
    entries.save({**LISTED, "USER_7": ("=Jqzorva",)})
    for form in ("{}", "{} and bob", "the-{}", "{}_2", "a.{}", "{}'s"):
        answer = _call(tool, _given(tool, place, form.format("[USER_7]"), there))
        assert "qzorva" not in json.dumps(answer).casefold(), (form, answer)
    for reader, given in READERS:
        answer = _call(f"mempalace_{reader}", given)
        assert "qzorva" not in json.dumps(answer).casefold(), (reader, answer)


# ── And it finds what it stands for ──────────────────────────────────────

STORED = [
    ("add_drawer", {"wing": "[PERSON_1]", "room": "general", "content": "[PERSON_2] has the keys"}),
    ("kg_add", {"subject": "[PERSON_1]", "predicate": "leads", "object": "[CLIENT_1]"}),
    ("diary_write", {"agent_name": "[PERSON_1.2]", "entry": "met [PERSON_2]"}),
    ("create_tunnel", {**ENDS, "label": "by [PERSON_2]"}),
    ("event_append", {**WHO, "type": "a.b", "from_agent": "[PERSON_1]", "body": "[HOST_1]"}),
]
FOUND = [
    ("list_rooms", {"wing": "[PERSON_1]"}, "general"),
    ("list_drawers", {"wing": "[PERSON_1]"}, "[PERSON_2]"),
    ("get_taxonomy", {}, "[PERSON_1]"),
    ("search", {"query": "keys", "wing": "[PERSON_1]"}, "[PERSON_2] has the keys"),
    ("check_duplicate", {"content": "[PERSON_2] has the keys"}, '"is_duplicate": true'),
    ("kg_query", {"entity": "[PERSON_1]"}, "[CLIENT_1]"),
    ("kg_query", {"entity": "PERSON_1"}, "[CLIENT_1]"),
    ("kg_timeline", {"entity": "[CLIENT_1]"}, "[PERSON_1]"),
    ("diary_read", {"agent_name": "[PERSON_1.2]"}, "met [PERSON_2]"),
    ("list_tunnels", {"wing": "shop"}, "by [PERSON_2]"),
    ("event_list", {"writer": "[PERSON_1]"}, "[HOST_1]"),
]


@pytest.mark.parametrize("door", ["full", "light"])
def test_what_is_stored_and_asked_with_it_is_the_name(there, monkeypatch, door):
    ask = _call if door == "full" else _light
    for tool, given in STORED:
        answer = ask(f"mempalace_{tool}", given)
        assert len(answer["result"]["content"]) == 1, answer  # nothing was kept as text
        assert "error" not in json.loads(answer["result"]["content"][0]["text"]), answer
    for tool, given, found in FOUND:
        answer = ask(f"mempalace_{tool}", given)
        assert found in answer["result"]["content"][0]["text"], (tool, given, answer)
        assert names_in(answer) == [], tool
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    wings = _call("mempalace_list_wings")["result"]["content"][0]["text"]
    assert "kzostas_vrendolak" in wings and "PERSON" not in wings
    texts = _call("mempalace_list_drawers", {"include_content": True, "limit": 50})
    assert "Ξένια Δρακοζύγου has the keys" in texts["result"]["content"][0]["text"]


def test_the_light_server_cuts_the_taxonomy_to_it(there):
    """It does that itself: the tool gives the whole of it."""
    _call("mempalace_add_drawer", {"wing": "[PERSON_1]", "room": "general", "content": "a"})
    for target in ("taxonomy", "wings"):
        given = {"target": target, "wing": "[PERSON_1]"}
        answer = _call("palace_query", given, light.dispatch_light_stdio_request)
        said = json.loads(answer["result"]["content"][0]["text"])
        assert "[PERSON_1]" in json.dumps(said), (target, said)
    given = {"target": "taxonomy", "wing": "[PERSON_1]"}
    answer = _call("palace_query", given, light.dispatch_light_stdio_request)
    assert list(json.loads(answer["result"]["content"][0]["text"])["taxonomy"]) == ["[PERSON_1]"]
