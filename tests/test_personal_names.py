"""How a hidden name is shown: two names never look the same, and what is shown says which one it is."""

from __future__ import annotations

import itertools
import json
import re
from types import SimpleNamespace

import pytest

from mempalace import redact, redact_gates as gates
from mempalace.config import normalize_wing_name
from mempalace.knowledge_graph import entity_id_for_name
from mempalace.personal import entries, fields, mask, names, palace_record

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία",),
    "PERSON_3": ("=Mark",),
    "HOST_1": ("harbour-box",),
    "IP_1": ("85.72.14.9",),
    "ACCOUNT_1": ("zoecodes",),
    "USER_1": ("=zoeuser",),
}
MARKED = re.compile(r"(.+)~[0-9a-f]{4}")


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
    # With a key of its own every run would have other marks, and now and then two that are equal.
    (folder / "redaction.key").write_text("5e" * 32)
    return SimpleNamespace(folder=folder, home=home)


def shown(key, name):
    return gates.output_value({key: name})[key]


def unmarked(text):
    found = MARKED.fullmatch(text)
    assert found, f"{text} has no mark"
    return found[1]


# ── A mark is there where the stand-in would not bring the name back ─────


@pytest.mark.parametrize(
    "wing, seen",
    [
        ("kostas_vren", "[PERSON_1]"),
        ("kostas", "[PERSON_1.2]"),
        ("wing_kostas_vren", "wing_[PERSON_1]"),
        ("kostas_vren_shop", "[PERSON_1]_shop"),
        ("μαρία", "[PERSON_2]"),
        ("mark", "[PERSON_3]"),  # the tools write a wing in small letters
        ("harbour_box", "[HOST_1]"),
        ("85.72.14.9", "[IP_1]"),
        ("shop", "shop"),
    ],
)
def test_a_wing_that_the_tools_would_write_so_has_no_mark(wing, seen):
    assert shown("wing", wing) == seen


@pytest.mark.parametrize(
    "wing, seen",
    [
        ("Kostas Vren", "[PERSON_1]"),
        ("kostas-vren", "[PERSON_1]"),
        ("Kostas", "[PERSON_1.2]"),
        ("μαριας", "[PERSON_2]"),
        ("μαρια", "[PERSON_2]"),
        ("Mark", "[PERSON_3]"),
        ("harbour-box", "[HOST_1]"),
        ("85_72_14_9", "[IP_1]"),
        ("zoeuser-shop", "[USER_1]-shop"),
    ],
)
def test_a_wing_that_was_written_in_another_way_has_one(wing, seen):
    assert unmarked(shown("wing", wing)) == seen


@pytest.mark.parametrize("key", ["room", "stream", "topic", "from_agent", "to_agent", "added_by"])
def test_a_name_that_is_kept_as_it_is_given_has_none_only_as_the_list_has_it(key):
    assert shown(key, "Kostas Vren") == "[PERSON_1]"
    assert shown(key, "the Kostas room") == "the [PERSON_1.2] room"
    assert shown(key, "Mark") == "[PERSON_3]"
    for other in ("kostas vren", "kostas_vren", "KOSTAS VREN"):
        assert unmarked(shown(key, other)) == "[PERSON_1]"
    assert unmarked(shown(key, "mark")) == "[PERSON_3]"
    assert shown("stream", "project/Kostas Vren") == "project/[PERSON_1]"


@pytest.mark.parametrize("key", ["agent", "agent_name"])
def test_the_diary_writes_its_agent_in_small_letters(key):
    assert shown(key, "kostas vren") == "[PERSON_1]"
    assert shown(key, "mark") == "[PERSON_3]"
    assert unmarked(shown(key, "Kostas Vren")) == "[PERSON_1]"
    assert unmarked(shown(key, "kostas_vren")) == "[PERSON_1]"


@pytest.mark.parametrize("key", ["entity", "subject", "object", "old_object", "new_object", "name"])
def test_the_graph_takes_an_entity_in_any_case(key):
    for same in ("Kostas Vren", "kostas vren", "KOSTAS  VREN"):
        assert shown(key, same) == "[PERSON_1]"
    for other in ("kostas_vren", "Kostas-Vren"):
        assert unmarked(shown(key, other)) == "[PERSON_1]"
    assert shown(key, "mark") == "[PERSON_3]"
    assert unmarked(shown(key, "Μαρίας")) == "[PERSON_2]"


def test_a_name_with_a_part_that_cannot_be_put_back_has_one(cfg):
    assert unmarked(shown("entity", f"{cfg.home}/shop")) == "~/shop"
    # The owner of a repository is seen there, so nothing is put in its place.
    assert shown("entity", "zoecodes/shop") == "zoecodes/shop"


def test_a_repository_with_a_hidden_name_is_shown_the_same_by_a_second_reading():
    once = shown("entity", "zoecodes/harbour-box")
    assert once == "zoecodes/[HOST_1]" and shown("entity", once) == once
    once = shown("entity", "zoecodes/kostas_vren")
    assert unmarked(once) == "zoecodes/[PERSON_1]" and shown("entity", once) == once


def test_a_name_with_a_stand_in_of_its_own_has_one():
    """Somebody wrote it so. Alone it would be taken for the words of the list."""
    for key in ("wing", "room", "entity"):
        assert unmarked(shown(key, "[PERSON_1] of harbour-box")) == "[PERSON_1] of [HOST_1]"
    assert shown("room", "[RFC_3] of Kostas") == "[RFC_3] of [PERSON_1.2]"


# ── What the mark is ─────────────────────────────────────────────────────


def test_the_mark_is_of_the_name_alone(cfg, monkeypatch):
    one = shown("wing", "Kostas Vren")
    assert shown("room", "kostas-vren") != one
    assert shown("stream", "kostas-vren") == shown("wing", "kostas-vren")
    assert gates.output_value({"wings": {"Kostas Vren": 1}}) == {"wings": {one: 1}}
    assert gates.output_value({"wings": ["Kostas Vren", "shop"]}) == {"wings": [one, "shop"]}
    monkeypatch.setitem(redact._key_cache, "sig", None)  # as another process reads it
    assert shown("wing", "Kostas Vren") == one
    (cfg.folder / "redaction.key").write_text("ab" * 32)
    other = shown("wing", "Kostas Vren")
    assert other != one and unmarked(other) == "[PERSON_1]"


def test_it_is_no_digest_that_can_be_made_without_the_key(cfg):
    digits = {name: shown("wing", name)[-4:] for name in ("Kostas Vren", "kostas-vren", "Kostas")}
    assert len(set(digits.values())) == 3
    with redact.reading():
        for name, ours in digits.items():
            assert ours not in redact._placeholder("custom", name)


def test_a_name_that_is_no_valid_text_has_one_too():
    assert unmarked(shown("room", "kostas-vren \ud800")) == "[PERSON_1] \ud800"


def test_a_second_reading_adds_nothing():
    for key, name in itertools.product(("wing", "room", "entity"), ("Kostas Vren", "kostas-vren")):
        once = gates.output_value({key: name})
        assert gates.output_value(once) == once
        assert gates.output_value(json.loads(json.dumps(once))) == once
    keys = gates.output_value({"wings": {"Kostas Vren": 1, "kostas-vren": 2}})
    assert gates.output_value(keys) == keys


def test_without_a_key_it_says_that_it_does_not_know(cfg):
    (cfg.folder / "redaction.key").write_text("not a key")
    assert shown("wing", "Kostas Vren") == "[PERSON_1]~?"
    assert shown("wing", "kostas_vren") == "[PERSON_1]"
    wings = gates.output_value({"wings": {"Kostas Vren": 1, "kostas-vren": 2, "kostas_vren": 3}})
    assert sorted(wings["wings"].values()) == [1, 2, 3]  # and no count is lost


def test_nothing_is_marked_where_names_are_shown(monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert shown("wing", "Kostas Vren") == "Kostas Vren"


# ── Two names never look the same ────────────────────────────────────────

SPELLED = sorted(
    {
        pre + word + post
        for pre, post in (("", ""), ("wing_", ""), ("", "_shop"), ("the ", ""), ("", "-2"))
        for form in ("Kostas Vren", "Kostas", "Μαρία", "Μαρίας", "Mark", "harbour-box", "zoeuser")
        for spaced in (form, form.replace(" ", "_"), form.replace(" ", "-"), form.replace("-", "_"))
        for word in (spaced, spaced.lower(), spaced.upper(), spaced.replace("ί", "ι"))
    }
)
SAME = {**dict.fromkeys(("entity", "subject", "object"), entity_id_for_name)}


@pytest.mark.parametrize("key", ["wing", "room", "agent", "entity", "stream", "id"])
def test_no_two_names_are_shown_alike(key):
    seen = {}
    for name in SPELLED:
        seen.setdefault(shown(key, name), set()).add(SAME.get(key, str)(name))
    assert len(SPELLED) > 140
    assert {look: found for look, found in seen.items() if len(found) > 1} == {}


OF_FILES = {"by_source", "preserved_by_source", "unresolved_by_source"}


@pytest.mark.parametrize("key", sorted(fields.KEYED_BY_NAMES.keys() - OF_FILES))
def test_keys_that_are_names_are_told_apart(key):
    wings = {name: n for n, name in enumerate(SPELLED)}
    out = gates.output_value({key: wings})[key]
    assert len(out) == len(wings) and set(out.values()) == set(wings.values())
    assert not [name for name in out if re.search(r" \(\d+\)\Z", name)]


@pytest.mark.parametrize("key", sorted(OF_FILES))
def test_the_place_of_a_file_has_no_mark(cfg, key):
    """It is given back as a path is, where "~" is the home folder."""
    files = {f"{cfg.home}/kostas/a.md": 1, "/srv/kostas-vren/b.md": 2, "/srv/Kostas Vren/b.md": 3}
    assert gates.output_value({key: files})[key] == {
        "~/[PERSON_1.2]/a.md": 1,
        "/srv/[PERSON_1]/b.md": 2,
        "/srv/[PERSON_1]/b.md (2)": 3,
    }


def test_the_keys_of_a_taxonomy_are_wings_and_then_rooms():
    out = gates.output_value({"taxonomy": {"kostas_vren": {"kostas_vren": 1, "Kostas Vren": 2}}})
    ((wing, rooms),) = out["taxonomy"].items()
    assert wing == "[PERSON_1]"
    assert rooms.pop("[PERSON_1]") == 2
    ((room, n),) = rooms.items()
    assert (unmarked(room), n) == ("[PERSON_1]", 1)
    assert unmarked(*gates.output_value({"rooms": {"kostas_vren": 1}})["rooms"]) == "[PERSON_1]"
    for name in ("wings", "taxonomy", "by_wing"):  # a wing can have the name of a field
        out = gates.output_value({"taxonomy": {name: {"kostas_vren": 1}}})["taxonomy"]
        assert unmarked(*out[name]) == "[PERSON_1]"


def test_a_wing_keeps_its_name_when_another_goes():
    wings = {"kostas_vren": 1, "Kostas Vren": 2, "kostas-vren": 3}
    before = gates.output_value({"wings": wings})["wings"]
    del wings["kostas_vren"], wings["Kostas Vren"]
    ((name, _),) = gates.output_value({"wings": wings})["wings"].items()
    assert before[name] == 3


# ── Ids ──────────────────────────────────────────────────────────────────

HEX = "0a1b2c3d4e5f60718293a4b5"
OWN = [
    f"drawer_kostas_vren_desk_{HEX}",
    f"drawer_kostas_vren_desk_{HEX}_chunk_000001",
    f"drawer_kostas-vren_desk_{HEX[:16]}",
    f"diary_wing_kostas_20270101_023719111928_{HEX[:12]}",
    f"diary_kostas_checkpoint_{HEX * 2}",
    f"closet_kostas_vren_desk_{HEX}_01",
    f"t_kostas%5Fvren_leads_shop_{HEX[:12]}",
    f"task_ask_kostas_about_it_{HEX[:8]}",
    f"hallway_shop_Kostas Vren_tea_{HEX[:8]}",
]


@pytest.mark.parametrize("stored", OWN)
def test_an_id_that_ends_with_digits_of_its_own_needs_no_mark(stored):
    seen = shown("drawer_id", stored)
    assert names.MARK.search(seen) is None
    assert "ostas" not in seen and seen[-8:] == stored[-8:]


@pytest.mark.parametrize(
    "stored", ["kostas-review", "kostas_20270101", "drawer_kostas_1", "kostas"]
)
def test_an_id_that_somebody_made_up_is_marked_as_a_name_is(stored):
    assert "[PERSON_1.2]" in unmarked(shown("correlation_id", stored))
    assert shown("correlation_id", "Kostas-review") == "[PERSON_1.2]-review"


# ── It costs little ──────────────────────────────────────────────────────


def test_a_name_that_was_shown_is_not_tried_again(monkeypatch):
    shown("wing", "Kostas Vren")
    monkeypatch.setattr(names, "_comes_back", None)  # raises when it is called
    assert unmarked(shown("wing", "Kostas Vren")) == "[PERSON_1]"
    entries.save({**LIST, "PERSON_9": ("nobody",)})
    with pytest.raises(redact.SecretRedactionFailed, match="TypeError"):
        shown("wing", "Kostas Vren")


def test_the_store_of_what_was_shown_does_not_grow_for_ever(monkeypatch):
    monkeypatch.setattr(names, "_KEPT", 50)
    for n in range(200):
        shown("wing", f"Kostas {n}")
    assert len(mask.current()._known.marked) <= 50


def test_what_a_wing_is_written_as_is_what_the_tools_write():
    for name in SPELLED:
        seen = shown("wing", name)
        if name != seen and names.MARK.search(seen) is None:
            assert normalize_wing_name(name) == name
