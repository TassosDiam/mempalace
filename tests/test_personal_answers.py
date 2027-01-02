"""With the switch on, no tool that writes says a name of the personal list back, and every field of
an answer is one that :mod:`mempalace.personal.fields` knows."""
# ruff: noqa: F811  (the fixtures of the old palace)

import json

import pytest
from _old_palace import (  # noqa: F401  (the fixtures too)
    NAMED,
    _call,
    _close,
    _json,
    _serve,
    hidden_names,
    lost_list,
    names_in,
    settings,
    unknown_fields,
)

from mempalace import mcp_server
from mempalace.tool_capabilities import READ_TOOLS

WING = {"wing": "kzostas_vrendolak", "room": "zyblonkraft-notes"}
WHO = {"from_agent": "kzostas-claude"}
STREAM = {"stream": "project/zyblonkraft", "room": "quaymazt-box"}
# Every tool that writes, in an order in which each finds what it needs. ``<name>`` is an id that an
# earlier one answered with, and ``SOURCE`` a folder.
WRITES = [
    ("mempalace_add_drawer", {**WING, "content": NAMED, "source_file": "SOURCE/kzostas.md"}),
    ("mempalace_add_drawer", {**WING, "content": NAMED, "source_file": "SOURCE/kzostas.md"}),
    ("mempalace_add_drawer", {**WING, "content": f"Zwixplum of {NAMED}", "added_by": "zwixplum"}),
    ("mempalace_update_drawer", {"drawer_id": "<drawer_id>", "room": "vrendolak"}),
    (
        "mempalace_checkpoint",
        {
            "items": [{**WING, "content": NAMED}, {**WING, "content": f"Later, {NAMED}"}],
            "diary": {"agent_name": "kzostas", "entry": NAMED, "wing": "zyblonkraft"},
        },
    ),
    ("mempalace_diary_write", {"agent_name": "kzostas", "entry": NAMED, "topic": "zyblonkraft"}),
    (
        "mempalace_create_tunnel",
        {
            "source_wing": WING["wing"],
            "source_room": WING["room"],
            "target_wing": "zyblonkraft",
            "target_room": "quaymazt-box",
            "label": NAMED,
        },
    ),
    ("mempalace_delete_tunnel", {"tunnel_id": "<id>"}),
    ("mempalace_delete_hallway", {"hallway_id": "kzostas_vrendolak/zyblonkraft"}),
    ("mempalace_kg_add", {"subject": "Kzostas", "predicate": "leads", "object": "Zyblonkraft"}),
    (
        "mempalace_kg_supersede",
        {
            "subject": "Kzostas",
            "predicate": "leads",
            "old_object": "Zyblonkraft",
            "new_object": "Zwixplum",
        },
    ),
    ("mempalace_kg_invalidate", {"subject": "Kzostas", "predicate": "leads", "object": "Zwixplum"}),
    ("mempalace_event_append", {**STREAM, **WHO, "type": "note.posted", "body": NAMED}),
    ("mempalace_event_ack", {**WHO, "event_id": "<event_id>", "topic": "zyblonkraft"}),
    ("mempalace_artifact_put", {"kind": "note", "content": NAMED, "created_by": "kzostas"}),
    ("mempalace_patch_submit", {**STREAM, **WHO, "content": f"+++ b/a\n+{NAMED}\n"}),
    (
        "mempalace_task_create",
        {
            **WHO,
            "project": "zyblonkraft",
            "to_agent": "zwixplum",
            "goal": NAMED,
            "branch": "kzostas/fix",
            "base_commit": "abc1234",
            "done": NAMED,
        },
    ),
    ("mempalace_mine", {"source": "SOURCE", "dry_run": True}),
    ("mempalace_mine", {"source": "SOURCE", "wing": "quaymazt_box"}),
    ("mempalace_sync", {"project_dir": "SOURCE"}),
    ("mempalace_sync", {"project_dir": "SOURCE", "apply": True}),
    ("mempalace_delete_by_source", {"source_file": "SOURCE/kzostas.md", "dry_run": True}),
    ("mempalace_delete_drawer", {"drawer_id": "<drawer_id>"}),
    ("mempalace_delete_drawers", {"drawer_ids": ["<drawer_id>", "no-such-zyblonkraft"]}),
    ("mempalace_hook_settings", {"silent_save": True}),
    ("mempalace_memories_filed_away", {}),
    ("mempalace_reconnect", {}),
]


LONG = "kzostas vrendolak " * 20  # over the limit of a name
# What is refused, or is not there: each says what it was given.
WRONG = [
    ("mempalace_get_drawer", {"drawer_id": "drawer_kzostas_vrendolak_quaymazt_box_1"}),
    ("mempalace_get_drawers", {"drawer_ids": ["drawer_kzostas_vrendolak_quaymazt_box_1"]}),
    ("mempalace_update_drawer", {"drawer_id": "drawer_quaymazt_box_1", "content": NAMED}),
    ("mempalace_delete_drawer", {"drawer_id": "drawer_quaymazt_box_1"}),
    ("mempalace_delete_drawers", {"drawer_ids": ["drawer_quaymazt_box_1"]}),
    ("mempalace_search", {"query": NAMED, "wing": "quaymazt_box", "room": "zyblonkraft"}),
    ("mempalace_search", {"query": NAMED, "wing": "Kzostas/Vrendolak"}),
    ("mempalace_search", {"query": NAMED, "since": "Kzostas"}),
    ("mempalace_add_drawer", {"wing": "../kzostas", "room": "a", "content": NAMED}),
    ("mempalace_add_drawer", {"wing": LONG, "room": "a", "content": NAMED}),
    ("mempalace_list_rooms", {"wing": "quaymazt_box"}),
    ("mempalace_list_drawers", {"wing": "quaymazt_box", "room": "kzostas_plan"}),
    ("mempalace_traverse", {"start_room": "zyblonkraft-room"}),
    ("mempalace_find_tunnels", {"wing_a": "quaymazt_box", "wing_b": "zyblonkraft"}),
    ("mempalace_follow_tunnels", {"wing": "quaymazt_box", "room": "zyblonkraft-room"}),
    ("mempalace_delete_tunnel", {"tunnel_id": "zyblonkraft_1"}),
    ("mempalace_delete_hallway", {"hallway_id": "zyblonkraft_1"}),
    ("mempalace_kg_query", {"entity": "Kzostas", "as_of": "the day of Zyblonkraft"}),
    ("mempalace_kg_query", {"entity": "Kzostas", "direction": "zyblonkraft"}),
    ("mempalace_kg_add", {"subject": "Kzostas", "predicate": LONG, "object": "Zyblonkraft"}),
    ("mempalace_kg_invalidate", {"subject": "Kzostas", "predicate": "a", "object": "Zwixplum"}),
    (
        "mempalace_kg_supersede",
        {"subject": "Kzostas", "predicate": "a", "old_object": "Zwixplum", "new_object": "b"},
    ),
    ("mempalace_mine", {"source": "/srv/quaymazt_box/kzostas_plan"}),
    ("mempalace_mine", {"source": "SOURCE", "mode": "zyblonkraft"}),
    ("mempalace_sync", {"project_dir": "/srv/quaymazt_box/kzostas_plan"}),
    ("mempalace_sync", {"wing": "quaymazt_box"}),
    ("mempalace_delete_by_source", {"source_file": "/srv/quaymazt_box/kzostas_plan.md"}),
    ("mempalace_delete_by_source", {"source_of_drawer": "drawer_quaymazt_box_1"}),
    ("mempalace_diary_read", {"agent_name": "kzostas", "wing": "quaymazt_box"}),
    ("mempalace_event_ack", {"event_id": "evt_zyblonkraft_1", "from_agent": "kzostas"}),
    ("mempalace_event_append", {**STREAM, **WHO, "type": "Zyblonkraft!", "body": NAMED}),
    ("mempalace_event_append", {**WHO, "type": "a.b", "stream": "Zyblonkraft!", "room": "a"}),
    (
        "mempalace_event_append",
        {**STREAM, **WHO, "type": "a.b", "artifact_ids": ["art_zyblonkraft_1"]},
    ),
    ("mempalace_event_wait", {**STREAM, "timeout_ms": 5, "since_event_id": "evt_zyblonkraft_1"}),
    ("mempalace_artifact_get", {"artifact_id": "art_zyblonkraft_1"}),
    ("mempalace_artifact_put", {"kind": "zyblonkraft", "content": NAMED, "created_by": "a"}),
    ("mempalace_search", {"query": NAMED, "limit": "Zyblonkraft"}),
    ("mempalace_search", {"query": NAMED, "zyblonkraft": "Kzostas"}),
    ("mempalace_zyblonkraft", {"kzostas": "Zyblonkraft"}),
]


@pytest.fixture
def palace(monkeypatch, tmp_path, settings):
    folder = tmp_path / "zyblonkraft"
    (folder / "palace-config").mkdir(parents=True)
    (folder / "palace").mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(folder / "palace"))
    source = folder / "quaymazt_box"
    source.mkdir()
    (source / "vrendolak.md").write_text(f"{NAMED}\nKzostas keeps the lantern there.\n" * 30)
    kg = _serve(monkeypatch, folder)
    yield source
    _close(kg)


def _write_all(source, monkeypatch):
    """What each tool of ``WRITES`` answers. The ids that one answers with are read with the switch
    off, as they are stored."""
    known = {}

    def filled(value):
        if isinstance(value, dict):
            return {key: filled(item) for key, item in value.items()}
        if isinstance(value, list):
            return [filled(item) for item in value]
        if isinstance(value, str):
            value = value.replace("SOURCE", str(source))
            return known.get(value, value)
        return value

    for tool, arguments in WRITES:
        answer = _call(tool, filled(arguments))
        assert "error" not in answer, (tool, answer)
        said = _json(answer)
        yield tool, answer, said
        with monkeypatch.context() as mp:
            mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
            for reader, rows in (
                ("mempalace_list_drawers", "drawers"),
                ("mempalace_event_list", "events"),
            ):
                for row in _json(_call(reader, {"limit": 1}))[rows]:
                    known.update({f"<{key}>": row[key] for key in ("drawer_id",) if key in row})
                    if rows == "events":
                        known["<event_id>"] = row["id"]
            for row in _json(_call("mempalace_list_tunnels", {})) or []:
                known["<id>"] = row["id"]


def test_every_tool_that_writes_is_asked():
    assert {tool for tool, _ in WRITES} == set(mcp_server.TOOLS) - set(READ_TOOLS)


def test_no_tool_that_writes_says_a_listed_name_back(palace, hidden_names, monkeypatch):
    for tool, answer, _said in _write_all(palace, monkeypatch):
        assert (tool, names_in(answer)) == (tool, [])


def test_every_field_of_their_answers_is_known(palace, monkeypatch):
    unknown = {tool: unknown_fields(said) for tool, _, said in _write_all(palace, monkeypatch)}
    assert {tool: fields for tool, fields in unknown.items() if fields} == {}


@pytest.mark.parametrize("n", range(len(WRONG)))
def test_no_tool_says_a_listed_name_back_in_what_it_refuses(palace, hidden_names, n):
    tool, arguments = WRONG[n]
    arguments = {k: str(palace) if v == "SOURCE" else v for k, v in arguments.items()}
    answer = _call(tool, arguments)
    assert names_in(answer) == [], answer


def test_it_does_with_the_switch_off(palace):
    said = [_call(tool, arguments) for tool, arguments in WRONG]
    assert len([answer for answer in said if names_in(answer)]) > len(WRONG) / 2


def test_a_tool_that_writes_still_does_when_the_list_is_lost(palace, lost_list, monkeypatch):
    """And says that it did, and nothing else."""
    lost_list(palace.parent / "palace")
    for tool, arguments in WRITES:
        arguments = json.loads(json.dumps(arguments).replace("SOURCE", str(palace)))
        said = _call(tool, arguments)["error"]["message"]
        assert "personal list" in said and names_in(said) == [], tool
        assert "the call ran" in said or "the call failed" in said, tool
        if tool in ("mempalace_add_drawer", "mempalace_mine", "mempalace_event_append"):
            assert "the call ran" in said, tool
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    wings = _json(_call("mempalace_list_wings"))["wings"]
    assert set(wings) >= {"kzostas_vrendolak", "quaymazt_box"}
    assert len(_json(_call("mempalace_event_list", {}))["events"]) >= 2


def test_a_name_that_a_mine_cut_is_hidden_on_both_sides(palace, hidden_names, monkeypatch):
    """A file is cut where a chunk is full, which here is inside a name as often as not."""
    text = " ".join(f"{'x' * (n % 7)} {NAMED}" for n in range(200))
    (palace / "long.md").write_text(text)
    _json(_call("mempalace_mine", {"source": str(palace), "wing": "shop"}))
    asked = {"wing": "shop", "limit": 100, "include_content": True}

    def texts():
        listed = _json(_call("mempalace_list_drawers", asked))["drawers"]
        ids = [row["drawer_id"] for row in listed]
        names = NAMED.partition(";")[0]
        found = _json(_call("mempalace_search", {"query": names, "wing": "shop", "limit": 50}))
        return listed, _json(_call("mempalace_get_drawers", {"drawer_ids": ids})), found

    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        raw = [row["content"] for row in texts()[0]]
    cut = [text for text in raw if not text.endswith((".", "6467"))]
    assert len(raw) > 20 and len(cut) > 10
    for answer in texts():
        assert names_in(answer) == []


def test_an_identity_keeps_the_first_name_and_hides_the_whole(palace, settings, monkeypatch):
    """What the user wrote so that an agent can call them by it."""
    from mempalace.layers import Layer0
    from mempalace.personal import entries

    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    entries.save({"PERSON_1": ("Kzostas Vrendolak",), "USER_1": ("=kzostas",)})
    identity = palace / "identity.txt"
    identity.write_text("I am Atlas. I work with Kzostas (Kzostas Vrendolak, login kzostas).")
    shown = Layer0(identity_path=str(identity)).render()
    assert "I work with Kzostas ([PERSON_1], login [USER_1])." in shown
