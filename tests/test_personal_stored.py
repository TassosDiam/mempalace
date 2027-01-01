"""Every name and id that an agent was shown finds its own in the palace when it is given back."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import time
from types import SimpleNamespace
from urllib.parse import unquote

import pytest
from _old_palace import _call, _close, _json, _serve

from mempalace import (
    exporter,
    hallways,
    mcp_light_server as light,
    mcp_server,
    palace_graph,
    redact_gates as gates,
)
from mempalace.config import MempalaceConfig
from mempalace.knowledge_graph import KnowledgeGraph, entity_id_for_name
from mempalace.logstream import LOGSTREAM_DB_FILENAME, Logstream
from mempalace.mcp_server import TOOLS, ToolArgumentError, validate_tool_arguments
from mempalace.palace import get_closets_collection
from mempalace.personal import entries, lookup, mask, names, opened, palace_record, stored
from mempalace.personal.fields import AGENT, ENTITY, ID, kind_of
from mempalace.session_scope import Scope
from mempalace.session_wings import SessionWings

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία",),
    "PERSON_3": ("=Mark",),
    "HOST_1": ("harbour-box",),
}
HEX = "0a1b2c3d4e5f60718293a4b"
WINGS = [
    *("kostas_vren", "Kostas Vren", "kostas-vren", "kostas", "wing_kostas", "μαρία", "μαρίας"),
    *("harbour-box", "harbour_box", "mark", "shop"),
]
ROOMS = ["Kostas Vren", "kostas-vren", "kostas_vren", "harbour-box", "Harbour Box", "notes"]
AGENTS = ["kostas vren", "kostas-vren", "mark", "claude"]
ENTITIES = ["Kostas Vren", "kostas_vren", "Kostas", "Μαρίας", "harbour box", "Lantern"]
STREAMS = ["project/kostas_vren", "project/Kostas Vren", "project/kostas-vren", "project/shop"]
WHO = ["Kostas Vren", "kostas-vren", "kostas vren", "claude"]
TASKS = ["task_ask_kostas_to_go_1a2b3c4d", "kostas-review", "Kostas-review", "plain-1"]


def drawer_id(wing, room, n=0):
    return f"drawer_{wing}_{room}_{HEX}{WINGS.index(wing):x}"[: -n or None]


def rows():
    """(id, text, metadata) of each drawer: one in every wing, and one in every room."""
    for n, wing in enumerate(WINGS):
        room = ROOMS[n % len(ROOMS)]
        meta = {"wing": wing, "room": room, "source_file": f"/srv/{n}.md", "chunk_index": 0}
        meta.update(added_by=WHO[n % len(WHO)], topic=ROOMS[n % 3], filed_at="2026-05-01T10:00:00")
        yield drawer_id(wing, room), f"the lantern {n} of {wing}", meta
    parent = f"drawer_kostas-vren_kostas_log_{HEX}f"
    meta = {"wing": "kostas-vren", "room": "kostas_log", "parent_drawer_id": parent}
    for n in range(2):
        meta = {**meta, "chunk_index": n, "total_chunks": 2, "source_file": "/srv/long.md"}
        yield f"{parent}_chunk_{n:06d}", f"part {n} of the long lantern", meta
    for n, agent in enumerate(AGENTS):
        wing = f"wing_{agent.replace(' ', '_')}"
        meta = {"wing": wing, "room": "diary", "agent": agent, "type": "diary_entry"}
        meta.update(topic="general", date="2026-05-01", filed_at=f"2026-05-01T10:00:0{n}")
        yield f"diary_{wing}_20260501_100000_{HEX[:11]}{n}", f"a day of the lantern {n}", meta


def fill(folder):
    palace = folder / "palace"
    col = mcp_server._get_collection(create=True)
    ids, texts, metas = zip(*rows())
    col.upsert(ids=list(ids), documents=list(texts), metadatas=list(metas))
    with sqlite3.connect(palace / "knowledge_graph.sqlite3") as conn:
        for n, name in enumerate(ENTITIES):
            entity = entity_id_for_name(name)
            conn.execute("INSERT INTO entities (id, name) VALUES (?, ?)", (entity, name))
            conn.execute(
                "INSERT INTO triples (id, subject, predicate, object) VALUES (?, ?, 'keeps', ?)",
                (f"t_{entity}_keeps_lantern_{HEX[:11]}{n}", entity, entity_id_for_name("Lantern")),
            )
    rooms = [ROOMS[n % len(ROOMS)] for n in range(len(WINGS))]
    for wing, room in zip(WINGS[:-1], rooms):
        palace_graph.create_tunnel(wing, room, WINGS[-1], rooms[-1], label=f"way from {room}")
    hallways._save_hallways(
        [
            {
                "id": hallways._hallway_id(wing, "Kostas", "Lantern"),
                "wing": wing,
                "entity_a": "Kostas",
                "entity_b": "Lantern",
                "co_occurrence_count": 3,
                "rooms": ["notes"],
            }
            for wing in WINGS
        ]
    )
    log = Logstream(str(palace / LOGSTREAM_DB_FILENAME))
    for stream in STREAMS:
        for who in WHO:
            event = {"type": "a.b", "stream": stream, "from_agent": who, "to_agent": who}
            task = TASKS[WHO.index(who)]
            log.append_event(**event, room=ROOMS[0], topic=ROOMS[1], correlation_id=task, body="x")
    for who in WHO:
        log.put_artifact("note", f"of {WHO.index(who)}", who)
    log.close()


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    folder = tmp_path_factory.mktemp("stored")
    for made in ("palace-config", "palace", "home"):
        (folder / made).mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_CONFIG_DIR", str(folder / "palace-config"))
        mp.setenv("MEMPALACE_PALACE_PATH", str(folder / "palace"))
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        kg = _serve(mp, folder)
        fill(folder)
        _close(kg)
        mcp_server.tool_reconnect()
    return folder


@pytest.fixture
def palace(built, tmp_path, monkeypatch):
    """A copy of it with the switch on."""
    folder = tmp_path / "copy"
    shutil.copytree(built, folder)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder / "palace-config"))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(folder / "palace"))
    monkeypatch.setenv("HOME", str(folder / "home"))
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    for name in ("MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS"):
        monkeypatch.delenv(name, raising=False)
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    entries.save(LIST)
    kg = _serve(monkeypatch, folder)
    yield SimpleNamespace(folder=folder, path=folder / "palace")
    _close(kg)
    mcp_server.tool_reconnect()


def shown(key, name):
    return gates.output_value({key: name})[key]


def put(where, value):
    """The arguments of a call that has ``value`` at ``where``, as ``items.wing``."""
    outer, _, inner = where.rpartition(".")
    if outer:
        value = {inner: value}
        return {outer: [value] if outer == "items" else value}
    return {where: [value] if where.endswith("_ids") else value}


def taken(tool, where, value):
    """What ``tool`` is given at ``where`` when an agent gives it ``value``."""
    found = validate_tool_arguments(tool, put(where, value))
    for part in where.split("."):
        found = found[part]
        found = found[0] if isinstance(found, list) else found
    return found


# ── Every tool, every name ───────────────────────────────────────────────

ARGUMENTS = [
    (tool, where)
    for tool, schema in TOOLS.items()
    for kind in ("name", "id")
    for where in schema.get("holds", {}).get(kind, "").split()
]
OF_KEY = {
    "wing": WINGS,
    "room": ROOMS,
    "agent_name": AGENTS,
    "agent": AGENTS,
    "stream": STREAMS,
    "topic": ROOMS[:3],
    "correlation_id": TASKS,
    "hallway_id": [hallways._hallway_id(wing, "Kostas", "Lantern") for wing in WINGS],
    **dict.fromkeys("entity subject object old_object new_object".split(), ENTITIES),
    **dict.fromkeys("added_by created_by from_agent to_agent writer".split(), WHO),
}


def names_of(where):
    """Names that were stored, as the argument ``where`` takes them."""
    key = where.rpartition(".")[2]
    found = OF_KEY.get(key) or OF_KEY.get(key.rpartition("_")[2])
    if found is None and key.startswith("wing_"):
        return WINGS
    if found is None and kind_of(key) == ID and "drawer" in key:
        parents = (meta.get("parent_drawer_id") for _, _, meta in rows())
        return [*(name for name, _, _ in rows()), *dict.fromkeys(filter(None, parents))]
    return found


def test_the_names_of_every_tool_are_tried():
    without = {where for _, where in ARGUMENTS if not names_of(where)}
    # These are made of a time and of digits, or are what a caller says.
    assert without <= set(
        "tunnel_id event_id artifact_id artifact_ids since_event_id before_event_id source_closet "
        "project".split()
    )
    assert len(ARGUMENTS) > 70


def test_what_was_shown_is_taken_for_what_is_stored(palace):
    wrong = []
    for tool, where in ARGUMENTS:
        key = where.rpartition(".")[2]
        same = {ENTITY: entity_id_for_name, AGENT: str.lower}.get(kind_of(key), str)
        for name in names_of(where) or ():
            told = shown(key, name)
            try:
                found = taken(tool, where, told)
            except ToolArgumentError as exc:
                found = str(exc)
            if same(found) != same(name):
                wrong.append((tool, where, name, told, found))
    assert wrong == []


# ── What the tools answer ────────────────────────────────────────────────


def answer(tool, **arguments):
    return _json(_call(tool, arguments))


READS = [
    *(("mempalace_list_drawers", "wing", name) for name in WINGS),
    *(("mempalace_list_drawers", "room", name) for name in ROOMS),
    *(("mempalace_list_rooms", "wing", name) for name in WINGS),
    *(("mempalace_list_tunnels", "wing", name) for name in WINGS),
    *(("mempalace_list_hallways", "wing", name) for name in WINGS),
    *(("mempalace_find_tunnels", "wing_a", name) for name in WINGS),
    *(("mempalace_traverse", "start_room", name) for name in ROOMS),
    *(("mempalace_diary_read", "agent_name", name) for name in AGENTS),
    *(("mempalace_kg_query", "entity", name) for name in ENTITIES),
    *(("mempalace_kg_timeline", "entity", name) for name in ENTITIES),
    *(("mempalace_event_list", "stream", name) for name in STREAMS),
    *(("mempalace_event_list", "from_agent", name) for name in WHO),
    *(("mempalace_event_list", "correlation_id", name) for name in TASKS),
    *(("mempalace_get_drawer", "drawer_id", name) for name in names_of("drawer_id")),
]


def test_a_tool_answers_as_to_the_name_itself(palace):
    for tool, key, name in READS:
        told = shown(key, name)
        ours, real = answer(tool, **{key: told}), answer(tool, **{key: name})
        assert ours == real, (tool, told)
        assert "error" not in ours and "ostas" not in json.dumps(ours), (tool, told)


@pytest.mark.parametrize("key, all_of", [("wing", WINGS), ("room", ROOMS)])
def test_a_search_looks_where_it_is_told(palace, key, all_of):
    for name in all_of:
        ours = answer("mempalace_search", query="lantern", **{key: shown(key, name)})
        real = answer("mempalace_search", query="lantern", **{key: name})
        assert ours["results"] and ours["results"] == real["results"]


def test_a_wing_from_the_list_of_wings_holds_what_the_list_says(palace):
    wings = answer("mempalace_list_wings")["wings"]
    assert len(wings) == len({*WINGS, *(meta["wing"] for _, _, meta in rows())})
    every = answer("mempalace_list_drawers", limit=100)["drawers"]
    for wing in wings:
        there = answer("mempalace_list_drawers", wing=wing, limit=100)["drawers"]
        assert wing in {drawer["wing"] for drawer in there}
        assert [d for d in every if d["wing"] == wing] == [d for d in there if d["wing"] == wing]


def test_every_id_in_a_list_is_found(palace):
    found = answer("mempalace_list_drawers", limit=100)["drawers"]
    ids = [drawer["drawer_id"] for drawer in found]
    assert len(set(ids)) == len(ids) > 12
    got = answer("mempalace_get_drawers", drawer_ids=ids)
    assert got["errors"] == 0 and [drawer["drawer_id"] for drawer in got["results"]] == ids
    for hallway in answer("mempalace_list_hallways", limit=100)["hallways"]:
        assert answer("mempalace_delete_hallway", hallway_id=hallway["id"])["deleted"]
    assert answer("mempalace_list_hallways")["total"] == 0


def test_a_drawer_goes_to_the_wing_and_room_that_were_shown(palace):
    given = {"wing": shown("wing", "harbour-box"), "room": shown("room", "Harbour Box")}
    told = answer("mempalace_add_drawer", **given, content="A new lantern", added_by="claude")
    assert told["wing"] == "[HOST_1]" and told["room"] == given["room"]
    with gates_off():
        kept = answer("mempalace_list_drawers", room="Harbour Box", limit=100)["drawers"]
    assert {drawer["wing"] for drawer in kept} >= {"harbour_box"}


def test_a_wing_that_is_new_is_written_as_the_tools_write_one(palace):
    answer("mempalace_add_drawer", wing="[PERSON_2]", room="new", content="A lantern of its own")
    ends = {"target_wing": "shop", "target_room": "[HOST_1]" + names.mark("Harbour Box")}
    answer("mempalace_create_tunnel", source_wing="[PERSON_2]", source_room="new", **ends)
    made = [[t["source"], t["target"]] for t in palace_graph._load_tunnels()]
    (made,) = [pair for pair in made if any(end["room"] == "new" for end in pair)]
    assert {(end["wing"], end["room"]) for end in made} == {
        ("μαρία", "new"),
        ("shop", "Harbour Box"),
    }
    assert taken("mempalace_search", "wing", "=[PERSON_1]") == "=kostas_vren"
    assert taken("mempalace_mine", "wing", "[PERSON_2]") == "μαρία"


class gates_off:
    def __enter__(self):
        self.patch = pytest.MonkeyPatch()
        self.patch.setenv("MEMPALACE_REDACT_PERSONAL", "0")

    def __exit__(self, *exc):
        self.patch.undo()


# ── What is not found ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "tool, where, told",
    [
        ("mempalace_search", "wing", "[PERSON_1]~0000"),
        ("mempalace_add_drawer", "room", "[PERSON_1]~0000"),
        ("mempalace_kg_query", "entity", "[PERSON_2]~0000"),
        ("mempalace_get_drawer", "drawer_id", f"drawer_[PERSON_1]_notes_{HEX}9"),
        ("mempalace_event_list", "correlation_id", "[PERSON_1.2]-review~0000"),
    ],
)
def test_a_name_that_nothing_has_stops_the_call(palace, tool, where, told):
    with pytest.raises(ToolArgumentError, match="nothing that is stored") as caught:
        taken(tool, where, told)
    assert told not in str(caught.value) and "ostas" not in str(caught.value)


def test_a_mark_is_not_enough_without_the_same_stand_in(palace):
    mark = names.mark("kostas-vren")
    assert taken("mempalace_search", "wing", f"[PERSON_1]{mark}") == "kostas-vren"
    for other in (f"[PERSON_1.2]{mark}", f"[PERSON_1]-2{mark}", f"wing_[PERSON_1]{mark}"):
        with pytest.raises(ToolArgumentError, match="nothing that is stored"):
            taken("mempalace_search", "wing", other)
    with pytest.raises(ToolArgumentError, match="nothing that is stored"):
        taken("mempalace_get_drawer", "drawer_id", f"drawer_[PERSON_1]_other_{HEX}2")


def test_two_names_with_one_mark_stop_the_call(palace, monkeypatch):
    monkeypatch.setattr(names, "_made", lambda key, name: "~0000")
    with pytest.raises(ToolArgumentError, match="more than one"):
        taken("mempalace_search", "wing", "[PERSON_1]~0000")


def test_without_a_key_the_reason_is_said(palace):
    (palace.folder / "palace-config" / "redaction.key").write_text("not a key")
    told = shown("wing", "kostas-vren")
    assert told == "[PERSON_1]~?"
    with pytest.raises(ToolArgumentError, match=r"redaction\.key"):
        taken("mempalace_search", "wing", told)
    assert taken("mempalace_search", "wing", "[PERSON_1]") == "kostas_vren"
    assert taken("mempalace_get_drawer", "drawer_id", shown("drawer_id", names_of("drawer_id")[1]))


def test_a_store_that_cannot_be_read_stops_the_call(palace, monkeypatch):
    def broken(*args, **kwargs):
        raise sqlite3.DatabaseError("malformed")

    told = shown("wing", "kostas-vren")
    monkeypatch.setattr(stored, "_rows", broken)
    with pytest.raises(ToolArgumentError, match="cannot be read") as caught:
        taken("mempalace_search", "wing", told)
    assert "malformed" not in str(caught.value)


def test_a_palace_without_any_store_has_no_names(tmp_path):
    nothing = stored.Stored(str(tmp_path / "none"), str(tmp_path / "none" / "graph"))
    assert list(nothing.names()) == [] and list(nothing.ids()) == []
    assert not (tmp_path / "none").exists()


def test_a_name_with_nothing_but_the_home_folder_hidden_is_found(palace, monkeypatch):
    monkeypatch.setenv("HOME", "/srv/zoe")
    name = "/srv/zoe/shop"
    told = add_entity(name)
    with gates.one_call():
        assert told.startswith("~/shop~") and taken("mempalace_kg_query", "entity", told) == name
        said = gates.output_value({"error": f"no {name} in srv-zoe"})["error"]
        assert said == "no ~/shop in srv-zoe"  # and no "[~]"
    (palace.folder / "palace-config" / "personal.json").write_text("{")
    assert taken("mempalace_kg_query", "entity", told) == told


def test_a_name_from_an_answer_that_hides_more_is_found(palace):
    """In the answer of a call the names that it opened are hidden in other words too."""
    with gates_off():
        fact = {"subject": "mykostas-vrenbox", "predicate": "keeps", "object": "Lantern"}
        assert answer("mempalace_kg_add", **fact)["success"]
    assert shown("entity", "mykostas-vrenbox") == "mykostas-vrenbox"
    with gates.one_call():
        taken("mempalace_kg_query", "entity", "[PERSON_1]")
        told = shown("entity", "mykostas-vrenbox")
    assert names.parted(told)[0] == "my[PERSON_1]box"
    assert taken("mempalace_kg_query", "entity", told) == "mykostas-vrenbox"


def test_a_name_with_an_owner_that_is_to_be_read_is_found(palace):
    entries.save({**LIST, "ACCOUNT_1": ("zoecodes",)})
    told = add_entity("zoecodes/kostas-vren")
    assert names.parted(told)[0] == "zoecodes/[PERSON_1]"
    assert taken("mempalace_kg_query", "entity", told) == "zoecodes/kostas-vren"


def test_without_a_palace_no_name_is_known(palace):
    for told, is_id in (
        (shown("wing", "μαρίας"), False),
        (shown("id", drawer_id("mark", "a")), True),
    ):
        with pytest.raises(lookup.NotFound, match="it is not known here"):
            lookup.Lookup(mask.current(), None).one(told, is_id, [])


def test_a_name_with_a_mark_of_its_own_is_left_alone(palace):
    for name in ("shop~0000", "~/shop~0000", "a~b"):
        assert taken("mempalace_search", "room", name) == name


# ── A name or an id in a text ────────────────────────────────────────────


def kept(text):
    """What a drawer with ``text`` in it would hold, and the stand-ins that stay in it."""
    with gates.one_call() as call:
        return taken("mempalace_add_drawer", "content", text), list(call.kept)


IN_A_TEXT = [
    *(("drawer_id", name) for name in names_of("drawer_id")),
    *(("hallway_id", name) for name in OF_KEY["hallway_id"]),
    *(("correlation_id", name) for name in TASKS),
    *(("wing", name) for name in ("kostas-vren", "Kostas Vren", "μαρίας", "shop")),
    *(("stream", name) for name in STREAMS),
    *(("entity", name) for name in ENTITIES),
]


# In a text "=Mark" is found only as it is spelled, and "harbour-box" not with a blank in it.
SHOWN_IN_A_TEXT = re.compile("mark|[Hh]arbour [Bb]ox")


def test_one_that_is_written_in_a_text_is_the_stored_one(palace):
    wrong = []
    for key, name in IN_A_TEXT:
        if SHOWN_IN_A_TEXT.search(name):
            continue
        told = shown(key, name)
        if key == "entity" and names.MARK.search(told) is None:
            name = told.replace("[PERSON_1]", "Kostas Vren").replace("[PERSON_1.2]", "Kostas")
        for text in ("see {}.", "{}", 'a\n"{}" and [PERSON_2] too', "`{}`, {} of [PERSON_1]"):
            out, closed = kept(text.replace("{}", told))
            real = text.replace("{}", name).replace("[PERSON_2]", "Μαρία")
            if out != real.replace("[PERSON_1]", "Kostas Vren") or closed:
                wrong.append((told, out, closed))
    assert wrong == [] and len(IN_A_TEXT) > 35


def test_an_id_that_a_text_would_show_stays_closed(palace):
    left = [name for _, name in IN_A_TEXT if SHOWN_IN_A_TEXT.search(name)]
    assert len(left) > 5
    for name in left:
        told = shown("drawer_id", name)
        out, closed = kept(f"[PERSON_2]: {told}, [PERSON_2]")
        assert out == f"Μαρία: {told}, Μαρία" and closed


@pytest.mark.parametrize(
    "text, out",
    [
        ("[PERSON_1]~0000 or [PERSON_2]", "[PERSON_1]~0000 or Μαρία"),
        (f"drawer_[PERSON_1]_a_{HEX}9, [PERSON_2]", f"drawer_[PERSON_1]_a_{HEX}9, Μαρία"),
        ("about ~1234 of [PERSON_2]", "about ~1234 of Μαρία"),
        (f"a_{HEX}9 is no id of [PERSON_2]", f"a_{HEX}9 is no id of Μαρία"),
        ("[PERSON_2]~1234567 is no mark", "Μαρία~1234567 is no mark"),
        ("x-[PERSON_2]_0a1b2c3d is no id", "x-Μαρία_0a1b2c3d is no id"),
    ],
)
def test_one_that_is_not_found_stays_as_it_is_written(palace, text, out):
    assert kept(text) == (out, ["[PERSON_1]"] if "[PERSON_1]" in text else [])


def test_one_that_a_text_would_show_stays_closed(palace):
    told = shown("room", "mark")  # "=Mark" is found in a text only as it is spelled
    with gates_off():
        answer("mempalace_add_drawer", wing="shop", room="mark", content="of a room", added_by="a")
    assert names.parted(told)[0] == "[PERSON_3]"
    assert kept(f"in {told}, [PERSON_3]") == (f"in {told}, Mark", ["[PERSON_3]"])


def add_entity(name):
    with gates_off():
        fact = {"subject": name, "predicate": "keeps", "object": "Lantern"}
        assert answer("mempalace_kg_add", **fact)["success"]
    return shown("entity", name)


def test_one_that_ends_as_a_mark_does_is_opened_whole(palace):
    with_a_mark = "kostas-vren" + names.mark("kostas-vren")
    for name in ("kostas-vren~7bf0", "μαρίας ~7bf0", with_a_mark, "7bf0 kostas-vren"):
        told = add_entity(name)
        assert kept(f"[PERSON_2] is {told}, [PERSON_2]") == (f"Μαρία is {name}, Μαρία", [])
        # What is before it is not a part of it, and one that is not known stays closed.
        assert kept(f"[PERSON_2].{told}") == (f"Μαρία.{name}", [])
        assert kept(f"a[PERSON_1]~0000.{told}") == (f"a[PERSON_1]~0000.{name}", ["[PERSON_1]"])
        assert kept(f"{told}.[PERSON_1]~0000") == (f"{name}.[PERSON_1]~0000", ["[PERSON_1]"])


def test_two_names_with_one_mark_stay_closed_in_a_text(palace, monkeypatch):
    monkeypatch.setattr(names, "_made", lambda key, name: "~0a0a")
    add_entity("the kostas.vren")
    assert kept("for [PERSON_1]~0a0a, [PERSON_2]") == (
        "for [PERSON_1]~0a0a, Μαρία",
        ["[PERSON_1]"],
    )
    # The longest is the one that is meant.
    assert kept("the [PERSON_1]~0a0a, [PERSON_2]") == ("the kostas.vren, Μαρία", [])


def test_one_is_opened_in_a_text_as_a_whole_or_not_at_all(palace):
    """Where a letter is beside a stand-in its words would be shown, so that one stays closed."""
    both = add_entity("kostas-vren of μαρίας")
    assert names.parted(both)[0] == "[PERSON_1] of [PERSON_2]"
    for told in (both, shown("room", "kostas-vren")):
        alone = ["[PERSON_1]", "[PERSON_2]"] if told == both else ["[PERSON_1]"]
        assert kept(f"x{told}, [PERSON_2] {told}")[0] == (
            f"x{told}, Μαρία " + {both: "kostas-vren of μαρίας"}.get(told, "kostas-vren")
        )
        assert kept(f"x{told}") == (f"x{told}", alone)


def test_a_mark_behind_a_name_that_is_not_hidden_is_left(palace):
    text = f"shop{names.mark('shop')}"
    assert kept(f"[PERSON_2]: {text}") == (f"Μαρία: {text}", [])


def test_a_text_is_stored_when_the_names_cannot_be_read(palace, monkeypatch):
    told = shown("wing", "kostas-vren")
    monkeypatch.setattr(stored.Stored, "names", lambda self: 1 / 0)
    assert kept(f"[PERSON_2]: {told}") == (f"Μαρία: {told}", ["[PERSON_1]"])


def test_one_that_a_text_cannot_hold_stays_closed_as_a_whole(palace, monkeypatch):
    """The home folder is not put back in a text, and "[PERSON_1]" is not where somebody wrote it."""
    monkeypatch.setenv("HOME", "/srv/zoe")
    for name in ("kostas of /srv/zoe/shop", "[PERSON_1] of kostas"):
        told = add_entity(name)
        assert taken("mempalace_kg_query", "entity", told) == name
        out, closed = kept(f"[PERSON_2] is {told}, [PERSON_2]")
        assert out == f"Μαρία is {told}, Μαρία" and closed[-1] == "[PERSON_1.2]"
    told = add_entity("/srv/zoe/shop")
    assert kept(f"[PERSON_2] in {told}, [PERSON_2]") == (f"Μαρία in {told}, Μαρία", [])


def test_what_was_found_is_hidden_in_the_answer(palace):
    told = shown("wing", "μαρίας")
    made = answer("mempalace_add_drawer", wing=told, room="a room", content=f"of {told}")
    assert "μαρ" not in json.dumps(made, ensure_ascii=False).lower()
    with gates.one_call():  # a text that says "mark" is not about "=Mark", but this one is
        assert taken("mempalace_add_drawer", "content", "[PERSON_3]") == "Mark"
        assert taken("mempalace_list_drawers", "room", shown("room", "mark")) == "mark"
        assert gates.output_value({"error": "no mark here"}) == {"error": "no [PERSON_3] here"}


def test_every_spelling_that_was_opened_is_hidden(palace):
    both = opened.Opened()
    for words in ("Ξένια Δρακοζύγου", "Ξένιας Δρακοζύγου"):
        both.add("[PERSON_2]", words)
    hidden = mask.current().after(both)
    for word in ("αξένια_δρακοζύγουα", "αξένιας_δρακοζύγουα"):
        assert hidden.text(f"no {word}") == "no α[PERSON_2]α"


def test_a_question_has_no_mark(palace):
    with gates.one_call():
        ask = gates.reveal_query
        assert ask("[PERSON_1]-plans~0a1b and [PERSON_2]~?") == "Kostas Vren-plans and Μαρία"
        assert ask("a~0a1b of [PERSON_2]") == "a~0a1b of Μαρία"
        assert ask("PERSON_1~0a1b") == "Kostas Vren"


def test_a_text_full_of_names_and_ids_takes_little_time(palace):
    told = shown("wing", "kostas-vren"), shown("drawer_id", names_of("drawer_id")[1])
    text = " ".join(told * 2_000)
    begun = time.perf_counter()
    out, closed = kept(text)
    assert time.perf_counter() - begun < 8
    assert closed == [] and out.count("kostas-vren") == 4_000 and "[" not in out
    for hard in (
        "~0a1b" * 20_000 + "[PERSON_1]",
        "[PERSON_1]" + "_0a1b2c3d" * 10_000,
        "[PERSON_1]" + "~0a1b," * 8_000,
    ):
        begun = time.perf_counter()
        kept(hard)
        assert time.perf_counter() - begun < 4


# ── What is read, and how long it takes ──────────────────────────────────


def test_the_names_and_ids_of_every_store_are_there(palace):
    found = stored.Stored(str(palace.path), str(palace.path / "knowledge_graph.sqlite3"))
    there = set(found.names())
    assert there >= {*WINGS, *ROOMS, *AGENTS, *ENTITIES, *STREAMS, *WHO}
    ids = {*names_of("drawer_id"), *OF_KEY["hallway_id"], *TASKS}
    assert set(found.ids()) >= ids
    for name in ids:
        digits = names.own_digits(name)
        assert not digits or name in set(found.ids([digits]))
    assert set(found.ids([HEX + "0", HEX + "1"])) == {*names_of("drawer_id")[:2]}
    others = [f"{n:024x}" for n in range(1_200)]
    assert list(found.ids([*others, HEX + "1"])) == [names_of("drawer_id")[1]]


def test_each_store_is_read_for_what_only_it_has(palace):
    graph = palace.path / "knowledge_graph.sqlite3"
    found = stored.Stored(str(palace.path), str(graph))
    ends = {"wing": "a wing", "room": "a room"}, {"wing": "b wing", "room": "b room"}
    ends[0]["drawer_id"] = "drawer_of_a_tunnel"
    palace_graph._save_tunnels([{"id": "0a", "source": ends[0], "target": ends[1]}])
    hallways._save_hallways([{"id": "h", "wing": "a hall", "entity_a": "A", "entity_b": "B"}])
    assert set(found.names()) >= {"a wing", "a room", "b wing", "b room", "a hall", "A", "B"}
    with sqlite3.connect(graph) as conn:
        facts = {name for (name,) in conn.execute("SELECT id FROM triples")}
    assert len(facts) == len(ENTITIES) and set(found.ids()) >= {*facts, "drawer_of_a_tunnel", "h"}
    for name in facts:
        assert name in found.ids([names.own_digits(name)])


def test_an_older_store_is_read_for_what_it_has(tmp_path):
    for file, table in (
        (LOGSTREAM_DB_FILENAME, "events (id, stream)"),
        ("graph", "entities (name)"),
    ):
        with sqlite3.connect(tmp_path / file) as conn:
            conn.execute(f"CREATE TABLE {table}")
            conn.execute(
                f"INSERT INTO {table} VALUES ({', '.join('?' * (table.count(',') + 1))})",
                ("e1", "a stream")[-table.count(",") - 1 :],
            )
    found = stored.Stored(str(tmp_path), str(tmp_path / "graph"))
    assert list(found.names()) == ["a stream", "a stream"] and list(found.ids()) == ["e1"]


def test_what_is_stored_as_an_escape_is_read_back(palace):
    col = mcp_server._get_collection(create=True)
    meta = {"wing": "shop", "room": "kostas \ud800", "chunk_index": 0}
    col.upsert(ids=["odd"], documents=["of it"], metadatas=[meta])
    assert meta["room"] in stored.Stored(str(palace.path), str(palace.path / "no-graph")).names()


def test_reading_them_changes_nothing(palace):
    before = {path: path.stat().st_mtime_ns for path in palace.path.glob("*.sqlite3")}
    found = stored.Stored(str(palace.path), str(palace.path / "knowledge_graph.sqlite3"))
    assert len(before) > 2 and list(found.names()) and list(found.ids())
    assert {path: path.stat().st_mtime_ns for path in before} == before


def test_another_backend_is_read_through_its_collections(palace, monkeypatch):
    class Collection:
        def get_all_rows(self, where=None, include=None):
            ids, _, metas = zip(*rows())
            return SimpleNamespace(ids=list(ids), metadatas=list(metas))

    graph = str(palace.path / "no-graph")
    found = stored.Stored(str(palace.path), graph, collections=lambda: [Collection()])
    assert set(found.names()) >= {*WINGS, *ROOMS, *AGENTS}
    assert set(found.ids([HEX + "0", HEX + "f"])) == {
        names_of("drawer_id")[0],
        names_of("drawer_id")[-1],
    }


def test_a_tool_looks_in_a_palace_of_another_backend(palace, tmp_path, monkeypatch):
    path = tmp_path / "exact"
    path.mkdir()
    config = {"palace_path": str(path), "backend": "sqlite_exact"}
    (palace.folder / "palace-config" / "config.json").write_text(json.dumps(config))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(path))
    config = MempalaceConfig(config_dir=str(palace.folder / "palace-config"))
    monkeypatch.setattr(mcp_server, "_config", config)
    mcp_server.tool_reconnect()
    with gates_off():
        made = answer("mempalace_add_drawer", wing="shop", room="kostas-vren", content="a lantern")
        closets = get_closets_collection(str(path), create=True)
        closet = f"closet_kostas-vren_a_{HEX}0_1"
        meta = {"wing": "shop", "room": "kostas vren"}
        closets.upsert(ids=[closet], documents=["a|b|→c"], metadatas=[meta])
    assert made["success"] and not (path / stored.CHROMA).exists()
    for key, tool, name in (
        ("room", "mempalace_list_drawers", "kostas-vren"),
        ("room", "mempalace_list_drawers", "kostas vren"),
        ("drawer_id", "mempalace_get_drawer", made["drawer_id"]),
        ("source_of_drawer", "mempalace_search", closet),
    ):
        assert taken(tool, key, shown(key, name)) == name
    found = answer("mempalace_list_drawers", room=shown("room", "kostas-vren"))["drawers"]
    assert len(found) == 1


def test_a_call_without_a_stand_in_reads_no_names(palace, monkeypatch):
    monkeypatch.setattr(stored.Stored, "names", None)
    monkeypatch.setattr(stored.Stored, "ids", None)
    assert taken("mempalace_search", "wing", "shop") == "shop"
    assert taken("mempalace_search", "wing", "[PERSON_1]") == "kostas_vren"
    assert taken("mempalace_get_drawer", "drawer_id", f"drawer_shop_notes_{HEX}a")


def test_many_ids_are_looked_for_at_once(palace, monkeypatch):
    reads, ids = [], stored.Stored.ids
    monkeypatch.setattr(stored.Stored, "ids", lambda *given: reads.append(given) or ids(*given))
    real = names_of("drawer_id")
    given = {"drawer_ids": [shown("drawer_id", name) for name in (*real, *real[:2])] + ["plain"]}
    found = validate_tool_arguments("mempalace_get_drawers", given)["drawer_ids"]
    assert found == [*real, *real[:2], "plain"] and len(reads) == 1
    given["drawer_ids"][0] = f"drawer_[PERSON_1]_a_{'e' * 24}"
    with pytest.raises(ToolArgumentError, match="nothing that is stored is shown so"):
        validate_tool_arguments("mempalace_get_drawers", given)
    monkeypatch.setattr(stored.Stored, "ids", lambda *given: 1 / 0)
    with pytest.raises(ToolArgumentError, match="cannot be read"):
        validate_tool_arguments("mempalace_get_drawers", given)


def test_a_log_of_many_events_is_read_in_time(tmp_path):
    log = Logstream(str(tmp_path / LOGSTREAM_DB_FILENAME))
    log.close()
    with sqlite3.connect(tmp_path / LOGSTREAM_DB_FILENAME) as conn:
        conn.executemany(
            "INSERT INTO events (id, type, stream, room, from_agent, created_at, correlation_id)"
            " VALUES (?, 'a', ?, 'r', ?, 't', ?)",
            ((f"e{n}", f"s{n % 50}", f"a{n % 9}", f"c{n}") for n in range(100_000)),
        )
    begun = time.perf_counter()
    found = set(stored.Stored(str(tmp_path), str(tmp_path / "graph")).names())
    assert {"s49", "a8", "r"} <= found and time.perf_counter() - begun < 2


def test_the_graph_keeps_one_name_of_an_entity(tmp_path):
    graph = KnowledgeGraph(db_path=str(tmp_path / "graph.sqlite3"))
    graph.add_triple("Kostas Vren", "keeps", "Lantern")
    graph.close()
    found = stored.Stored(str(tmp_path), str(tmp_path / "graph.sqlite3"))
    assert set(found.names()) == {"Kostas Vren", "Lantern"}


# ── An export ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("key", ["5e" * 32, "not a key"])
def test_an_export_has_a_folder_for_every_wing_and_a_file_for_every_room(
    palace, tmp_path, key, capsys
):
    (palace.folder / "palace-config" / "redaction.key").write_text(key)
    out = tmp_path / "out"
    stats = exporter.export_palace(str(palace.path), str(out))
    there = {(meta["wing"], meta["room"]) for _, _, meta in rows()}
    assert stats == {"wings": len(dict(there)), "rooms": len(there), "drawers": len(list(rows()))}
    files = sorted(out.glob("*/*.md"))
    assert len(files) == len(there) and len(list(out.iterdir())) == len(dict(there)) + 1
    text = "\n".join([*map(str, files), *(file.read_text() for file in (*files, out / "index.md"))])
    assert not re.search("ostas|μαρ|arbour", text, re.IGNORECASE)
    index = re.findall(
        r"^\| \[(.+)\]\((.+)/\) \| (\d+) \| (\d+) \|$", (out / "index.md").read_text(), re.M
    )
    assert len(index) == len(dict(there))
    told = [name for name, *_ in index]
    assert told == sorted(told)
    said = capsys.readouterr().out
    assert all(f"  {name}: " in said for name in told) and "ostas" not in said
    for name, link, n_rooms, n_drawers in index:
        folder = out / unquote(link)
        heads = [file.read_text().partition("\n")[0] for file in folder.iterdir()]
        assert len(heads) == int(n_rooms) and all(h.startswith(f"# {name} / ") for h in heads)
        drawers = sum(file.read_text().count("\n| Source | ") for file in folder.iterdir())
        assert drawers == int(n_drawers)


def test_the_names_in_an_export_find_their_own(palace, tmp_path):
    exporter.export_palace(str(palace.path), str(tmp_path / "out"))
    for file in (tmp_path / "out").glob("*/*.md"):
        text = file.read_text()
        wing, _, room = text.partition("\n")[0].removeprefix("# ").partition(" / ")
        found = answer("mempalace_list_drawers", wing=wing, room=room, limit=100)["drawers"]
        ids = re.findall("^## (.+)$", text, re.M)
        assert ids and {re.sub("_chunk_.*", "", name) for name in ids} <= {
            drawer["drawer_id"] for drawer in found
        }
        assert len(answer("mempalace_get_drawers", drawer_ids=ids)["results"]) == len(ids)


# ── A session, and the light server ──────────────────────────────────────


@pytest.fixture
def by_project(palace, monkeypatch):
    monkeypatch.delenv("MEMPALACE_SEARCH_SCOPE", raising=False)


def in_session(names_of_wings, name, arguments, known=True):
    """The result of a call in a session of a project, and what the session says beside it."""
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    request["params"] = {"name": name, "arguments": arguments}
    wings = SessionWings(tuple(names_of_wings), known)
    answer = Scope(wings).run(request, mcp_server.handle_request)
    said = {}
    for block in answer["result"]["content"][1:]:
        said.update(json.loads(block["text"]))
    return _json(answer), said


def test_a_session_knows_the_wings_of_its_project_as_they_are_shown(by_project):
    given = {"room": "notes", "content": "A lantern of the project"}
    _, said = in_session(["kostas_vren"], "mempalace_add_drawer", {**given, "wing": "[PERSON_1]"})
    assert "outside_this_project" not in said
    given["content"] = "Another lantern"
    _, said = in_session(["kostas_vren"], "mempalace_add_drawer", {**given, "wing": "[PERSON_2]"})
    assert said["outside_this_project"] == ["[PERSON_2]"]
    wings = SessionWings(("kostas_vren",), False)
    for name in ("kostas_vren", "kostas-vren"):
        assert wings.holds(name) and wings.holds(shown("wing", name))
    for name in ("kostas", "μαρία", "shop"):
        assert not wings.holds(shown("wing", name))
    with gates_off():
        assert not wings.holds("[PERSON_1]")
    # Nothing but a wing with its name says that this folder is a project.
    found, said = in_session(["kostas_vren"], "mempalace_list_drawers", {}, known=False)
    assert found["drawers"] and "Nothing is stored" not in said["note"]


def test_a_diary_without_a_wing_is_that_of_the_agent_that_was_shown(by_project):
    for agent in AGENTS:
        told = shown("agent_name", agent)
        found, _ = in_session([], "mempalace_diary_read", {"agent_name": told}, known=False)
        real, _ = in_session([], "mempalace_diary_read", {"agent_name": agent}, known=False)
        assert found["entries"] and found["entries"] == real["entries"], told


def light_answer(**given):
    return _json(_call("palace_query", given, light.dispatch_light_stdio_request))


def test_the_light_server_finds_what_was_shown(palace):
    for wing in WINGS:
        told = shown("wing", wing)
        ours = light_answer(target="search", query="lantern", wing=told)
        assert (
            ours["results"] == light_answer(target="search", query="lantern", wing=wing)["results"]
        )
        for query in ("SEARCH lantern IN {}", "DRAWERS IN {}", "ROOMS {}"):
            ours = light_answer(query=query.format(told))
            assert ours == light_answer(query=query.format(f"'{wing}'")), told
        assert list(light_answer(target="taxonomy", wing=told)["taxonomy"]) == [told]
        # As a hub answers, which has hidden the names already.
        of_a_hub = {"taxonomy": {told: {"a": 1}, "another": {}}}
        assert light._filter_taxonomy_payload(of_a_hub, wing) == {"taxonomy": {told: {"a": 1}}}
    for name in names_of("drawer_id"):
        told = shown("drawer_id", name)
        assert light_answer(query=f"DRAWER {told}")["drawer_id"] == told


def test_the_light_server_follows_the_tunnels_of_a_hidden_wing(palace):
    follow = light._follow_tunnels_from_disk
    for n, wing in enumerate(WINGS):
        room = ROOMS[n % len(ROOMS)]
        real = follow(str(palace.path), wing, room)
        assert real and follow(str(palace.path), shown("wing", wing), shown("room", room)) == real
    assert follow(str(palace.path), "[PERSON_1]", shown("room", "kostas-vren")) == follow(
        str(palace.path), "kostas_vren", "kostas-vren"
    )
    assert follow(str(palace.path), "[PERSON_1]~0000", "[PERSON_1]") == []


def test_a_wing_is_matched_by_its_end_as_it_is_shown():
    match = light._match_fuzzy_wing
    assert match("shop", ["[PERSON_1]_shop~7bf0", "notes"]) == "[PERSON_1]_shop~7bf0"
    assert match("Shop", ["[PERSON_1]_shop", "[PERSON_2]_shop~7bf0"]) == "Shop"
