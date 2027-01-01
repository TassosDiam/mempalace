"""A model reads stand-ins, and what is kept of its answer has the real words: in a closet, in the
plan of the graph, in the rooms of a wing and in what ``init`` finds."""
# ruff: noqa: F811  (the fixture of the other doors)

from __future__ import annotations

import json
import re
import time

import pytest
from test_personal_doors import _closets_by, _drawers, _Model, cfg  # noqa: F401

from mempalace import kg_normalize, redact_gates as gates, rooms
from mempalace.personal import entries

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία",),
    "PERSON_3": ("=Mark",),
    "HOST_1": ("harbour-box",),
}


@pytest.fixture(autouse=True)
def listed(cfg):
    entries.save(LIST)
    return cfg


# ── What a model said of a text ──────────────────────────────────────────

READ = "Της Μαρίας το φανάρι. KOSTAS VREN hung it, and /home/zoe/shop has a [PERSON_9] of x."


@pytest.mark.parametrize(
    "said, stored",
    [
        ("a lantern", "a lantern"),
        ("Της [PERSON_2] το φανάρι", "Της Μαρίας το φανάρι"),
        ("[Speaker] [PERSON_1] hung it", "[Speaker] KOSTAS VREN hung it"),
        ("[PERSON_2] and [HOST_1]", "Μαρία and harbour-box"),  # of no place in the text
        ("[PERSON_1.2] again", "Kostas again"),
        ("x[PERSON_1]y", None),  # it would be shown
        ("[PERSON_7] hung it", None),  # nobody
        ("[PERSON_1]~7bf0", None),
        ("~5 lanterns", "~5 lanterns"),
        ("PERSON_1 hung it", "KOSTAS VREN hung it"),  # a model can leave the brackets out
        ("PERSON_1.2 and HOST_1", "Kostas and harbour-box"),
        ("PERSON_7, MY_HOST_1, HOST_1_A", "PERSON_7, MY_HOST_1, HOST_1_A"),
    ],
)
def test_the_stand_ins_in_it_are_opened(said, stored):
    assert gates.model_answers(READ)(said) == stored


def test_a_stand_in_that_was_in_the_text_stays_one():
    entries.save({**LIST, "PERSON_9": ("Nobody Else",)})
    assert gates.model_answers(READ)("has a [PERSON_9] of x") == "has a [PERSON_9] of x"


def test_a_word_of_the_text_that_looks_like_one_stays():
    opened = gates.model_answers("export HOST_1=lantern for Kostas Vren")
    assert opened("set HOST_1 for PERSON_1") == "set HOST_1 for Kostas Vren"


def test_the_home_folder_comes_back_before_the_same_path(cfg):
    read = f"The lantern is in {cfg.home}/shop/a.md, they say."
    opened = gates.model_answers(read)
    assert opened("it is in ~/shop/a.md") == f"it is in {cfg.home}/shop/a.md"
    assert opened("it is in ~/inn/b.md") == "it is in ~/inn/b.md"


def test_a_part_of_a_name_at_the_end_of_a_drawer_is_no_part_of_an_answer():
    """There it is hidden because the drawer ends, and a line of a closet goes on."""
    opened = gates.model_answers("tas Vren hangs the lantern", "The lantern of Kos")
    assert opened("[PERSON_1] hangs the lantern") == "Kostas Vren hangs the lantern"
    assert "Kos;" not in (opened("The lantern of [PERSON_1]; and more") or "")


def test_a_word_there_that_was_not_cut_is_what_it_was(cfg):
    """It can be of somebody else, and a fact about that one is none about the name."""
    entries.save({"PERSON_1": ("Kostas Vren",)})
    opened = gates.model_answers("The keys are with Kostas", "Vren is a street")
    assert opened("the keys: with [PERSON_1], they say") == "the keys: with Kostas, they say"
    assert opened("[PERSON_1] is a street, they say") == "Vren is a street, they say"


def test_every_text_that_it_read_counts():
    opened = gates.model_answers("the first drawer", "η λάμπα της Μαρίας εδώ")
    assert opened("η λάμπα της [PERSON_2] εδώ") == "η λάμπα της Μαρίας εδώ"


def test_with_the_switch_off_nothing_changes(monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    assert gates.model_answers(READ)("x[PERSON_1]y") == "x[PERSON_1]y"
    assert gates.model_answers(READ)("by Kostas Vren", 9) == "by Kostas"


@pytest.mark.parametrize(
    "length, kept",
    [(30, "ask Kostas Vren of it"), (15, "ask Kostas Vren"), (14, "ask"), (3, "ask")],
)
def test_an_answer_is_cut_in_no_name(length, kept):
    assert gates.model_answers()("ask [PERSON_1] of it", length) == kept


def test_it_takes_as_long_as_the_text():
    read = "Της Μαρίας το φανάρι, and Kostas Vren hung it on harbour-box. " * 500
    start = time.process_time()
    opened = gates.model_answers(read)
    for n in range(20):
        assert (
            opened(f"{n} [PERSON_1] hung it on [HOST_1]")
            == f"{n} Kostas Vren hung it on harbour-box"
        )
    assert time.process_time() - start < 2


# ── Closets ──────────────────────────────────────────────────────────────


def test_a_closet_has_the_words_of_the_drawer(cfg, monkeypatch):
    _drawers(cfg, "Το φανάρι της Μαρίας κρέμεται.", "Kostas Vren moved it to harbour-box.")
    said = {
        "topics": ["φανάρι", "lantern of [PERSON_1]", "x[PERSON_1]x"],
        "quotes": ["[Narrator] Το φανάρι της [PERSON_2] κρέμεται."],
        "summary": "[PERSON_1] moved it to [HOST_1].",
    }
    done, (prompt,), stored = _closets_by(monkeypatch, cfg, said)
    assert "φανάρι της [PERSON_2] κρέμεται" in prompt and "Vren" not in prompt
    topics = [line.partition("|")[0] for line in stored.splitlines()]
    assert topics == [
        "φανάρι",
        "lantern of Kostas Vren",
        "[Narrator] Το φανάρι της Μαρίας κρέμεται.",
        "Kostas Vren moved it to harbour-box.",
    ]
    assert done["processed"] == 1


@pytest.mark.parametrize("before, kept", [(180, "Kostas Vren moved i"), (190, "")])
def test_the_summary_is_cut_after_it_was_opened_and_in_no_name(cfg, monkeypatch, before, kept):
    """A cut before it would leave a half of a stand-in, and half of a name is hidden by nothing."""
    _drawers(cfg, "Kostas Vren moved the lantern.")
    summary = "a" * before + " [PERSON_1] moved it there"
    _, _, stored = _closets_by(monkeypatch, cfg, {"topics": ["a"], "summary": summary})
    assert stored.splitlines()[1].partition("|")[0] == f"{'a' * before} {kept}".rstrip()


def test_the_last_drawer_that_it_was_given_a_part_of_counts(cfg, monkeypatch):
    from mempalace import closet_llm

    monkeypatch.setattr(closet_llm, "MAX_CONTENT_CHARS", 60)
    _drawers(cfg, "a lantern " * 3, "hangs by ΜΑΡΊΑΣ " * 9, "and by της μαρίας")
    _, (prompt,), stored = _closets_by(monkeypatch, cfg, {"topics": ["hangs by [PERSON_2]"]})
    assert "hangs by [PERSON_2]" in prompt and stored.startswith("hangs by ΜΑΡΊΑΣ|")


def test_the_names_over_a_text_have_no_mark_for_a_model(cfg, monkeypatch):
    """It gives none of them to a tool."""
    from mempalace.palace import get_collection

    get_collection(str(cfg.palace), create=True).add(
        ids=["d"],
        documents=["a lantern hangs"],
        metadatas=[{"wing": "kostas-vren", "room": "Harbour Box", "source_file": "/srv/kostas.md"}],
    )
    _, (prompt,), _ = _closets_by(monkeypatch, cfg, {"topics": ["a lantern"]})
    assert "Wing: [PERSON_1] | Room: [HOST_1]\n" in prompt and "Source: [PERSON_1.2].md" in prompt


# ── The plan of the graph ────────────────────────────────────────────────


def _plan(*rows):
    """What is planned for facts with these objects, each with what the model makes of it."""
    fact = {"predicate": "hung_by", "valid_from": None, "subject": "Kostas Vren"}
    facts = [{**fact, "id": str(n), "object": was} for n, (was, _) in enumerate(rows)]
    said = [{"index": n, "predicate": "uses", "object": new} for n, (_, new) in enumerate(rows, 1)]
    model = _Model({"facts": said})
    return kg_normalize.plan_normalize(facts, model, ["uses"]), model.prompts[0]


@pytest.mark.parametrize(
    "was, said, stored",
    [
        ("Kostas Vren", "hung by [PERSON_1]", "hung by Kostas Vren"),
        ("the box of Μαρίας", "the box of [PERSON_2]", "the box of Μαρίας"),
        ("the box of Μαρίας", "hung on the box of [PERSON_2]", "hung on the box of Μαρίας"),
        ("mark", "[PERSON_3]", "mark"),
        ("kostas-vren", "[PERSON_1]", "kostas-vren"),
        ("kostas-vren", "hung by [PERSON_1]", "hung by Kostas Vren"),
        ("a hook", "a hook of [HOST_1]", "a hook of harbour-box"),
    ],
)
def test_a_fact_keeps_the_words_of_the_graph(was, said, stored):
    plan, prompt = _plan((was, said))
    assert [row["object"] for row in plan["facts"]] == [stored] and plan["rejected"] == 0
    assert plan["facts"][0]["old_object"] == was and plan["facts"][0]["subject"] == "Kostas Vren"
    assert "subject='[PERSON_1]'" in prompt and "~" not in prompt


def test_each_fact_has_its_own_words():
    plan, _ = _plan(("a hook", "a hook"), ("kostas-vren", "[PERSON_1]"))
    assert [row["object"] for row in plan["facts"]] == ["a hook", "kostas-vren"]


def test_a_fact_that_cannot_be_opened_is_left_out():
    plan, _ = _plan(("Kostas Vren", "by x[PERSON_1]x"), ("a hook", "by [PERSON_7]"), ("b", "b it"))
    assert [row["object"] for row in plan["facts"]] == ["b it"] and plan["rejected"] == 2


def test_a_predicate_with_a_name_is_not_repeated_in_the_object():
    fact = {"id": "1", "subject": "lantern", "predicate": "kostas_moved_to", "object": "the inn"}
    said = {"index": 1, "predicate": "status", "object": "[PERSON_1.2]_moved_to the inn"}
    plan = kg_normalize.plan_normalize([fact], _Model({"facts": [said]}), ["status"])
    assert [row["object"] for row in plan["facts"]] == ["kostas moved to the inn"]


def test_the_plan_that_was_written_has_no_stand_in(cfg, run_plan):
    path, text = run_plan
    assert "hung by Kostas Vren" in text and "[PERSON" not in text


@pytest.fixture
def run_plan(cfg):
    from mempalace.config import MempalaceConfig

    plan, _ = _plan(("Kostas Vren", "hung by [PERSON_1]"))
    path = kg_normalize.save_normalize_plan(MempalaceConfig(palace_path=str(cfg.palace)), plan)
    with open(path, encoding="utf-8") as file:
        return path, file.read()


# ── The rooms of a wing ──────────────────────────────────────────────────

SAMPLES = [{"id": f"d{n}", "room": "kostas-notes", "excerpt": "a lantern"} for n in range(3)]
ROOM = {"name": "lanterns", "description": "Lanterns that hang", "keywords": ["lantern"]}


def _filed(found):
    return {room.name: room.exemplars for room in found.rooms if room.exemplars}


def test_a_room_says_in_real_words_what_belongs_in_it():
    room = {**ROOM, "description": "What [PERSON_1] hangs", "keywords": ["[HOST_1]", "lamp"]}
    filed = {"assignments": [{"excerpt": n, "room": 1} for n in (1, 2, 3)]}
    (found,) = rooms.propose_rooms("shop", SAMPLES, _Model({"rooms": [room]}, filed)).rooms
    assert found.description == "What Kostas Vren hangs"
    assert found.keywords == ["harbour-box", "lamp"]


def test_a_room_that_is_called_by_a_hidden_name_is_refused():
    room = {**ROOM, "name": "[PERSON_1]-notes"}
    with pytest.raises(ValueError, match=r"named a room .*\[PERSON_1\]"):
        rooms.propose_rooms("shop", SAMPLES, _Model({"rooms": [ROOM, room]}))


@pytest.mark.parametrize("name", ["person-1-notes", "notes-of-PERSON_1", "person-1-2-plans"])
def test_a_room_that_is_called_by_a_stand_in_in_small_letters_is_refused(name):
    """The model is asked for names of small letters, and it read ``[PERSON_1]``."""
    read = [{**SAMPLES[0], "excerpt": "[PERSON_1] and [PERSON_1.2]"}]
    with pytest.raises(ValueError, match=r"named a room .*\[PERSON_1"):
        rooms.propose_rooms("shop", read, _Model({"rooms": [{**ROOM, "name": name}]}))


@pytest.mark.parametrize("name", ["host-1-setup", "person-10-notes", "salesperson-1"])
def test_a_room_that_only_looks_so_is_taken(name):
    read = [{**SAMPLES[0], "excerpt": "[PERSON_1] came"}]
    answer = {"rooms": [{**ROOM, "name": name}], "assignments": [{"excerpt": 1, "room": name}]}
    assert rooms.propose_rooms("shop", read, _Model(answer)).names() == [name]


def test_an_excerpt_goes_to_a_room_by_its_number():
    names = "kostas-notes", "harbour-box-plans", "harbour.box-plans"
    found = rooms.RoomSet.from_dict({"wing": "shop", "rooms": [{**ROOM, "name": n} for n in names]})
    prompt = rooms._assign_user_prompt("shop", found, SAMPLES)
    shown = re.findall(r"^  (\d)\. (\S+): Lanterns that hang$", prompt, re.M)
    assert shown == [("1", "[PERSON_1.2]-notes"), ("2", "[HOST_1]-plans"), ("3", "[HOST_1]-plans")]
    said = [{"excerpt": 1, "room": 3}, {"excerpt": 2, "room": "1"}, {"excerpt": 3, "room": 4}]
    assert rooms._record_exemplars(found, SAMPLES, said) == 2
    assert _filed(found) == {"harbour.box-plans": ["d0"], "kostas-notes": ["d1"]}


@pytest.mark.parametrize(
    "said", ["[PERSON_1.2]-notes", "[HOST_1]-plans", True, 0, -1, "0", None, 1.5]
)
def test_what_is_no_number_of_a_room_files_nothing(said):
    names = "kostas-notes", "harbour-box-plans"
    found = rooms.RoomSet.from_dict({"wing": "shop", "rooms": [{**ROOM, "name": n} for n in names]})
    assert rooms._record_exemplars(found, SAMPLES, [{"excerpt": 1, "room": said}]) == 0


def test_a_room_that_has_a_number_for_a_name_is_still_found_by_it():
    found = rooms.RoomSet.from_dict({"wing": "shop", "rooms": [{**ROOM, "name": "2026"}]})
    assert rooms._record_exemplars(found, SAMPLES, [{"excerpt": 1, "room": "2026"}]) == 1


# ── What init finds ──────────────────────────────────────────────────────


def test_where_a_text_is_from_is_said_with_the_real_names():
    from mempalace import corpus_origin

    answer = {"is_ai_dialogue_corpus": True, "confidence": 0.9, "user_name": "[PERSON_1]"}
    answer |= {"agent_persona_names": ["Atlas", "[PERSON_1]", "[PERSON_2]", "[PERSON_7]", 7]}
    answer |= {"evidence": ["it has turns", "the lantern of [PERSON_2] is there", "x[PERSON_1]x"]}
    read = ["Kostas Vren asks. The lantern of Μαρίας is there."]
    found = corpus_origin.detect_origin_llm(read, _Model(answer))
    assert found.user_name == "Kostas Vren"
    assert found.agent_persona_names == ["Atlas", "Μαρία"]
    assert found.evidence == ["it has turns", "the lantern of Μαρίας is there"]


@pytest.mark.parametrize(
    "said, kept",
    [
        ("[PERSON_1] is one", "Kostas Vren is one"),
        ("x[PERSON_1]x", ""),
        ("it hangs", "it hangs"),
        ("b" * 105 + " [PERSON_1] is it", "b" * 105 + " Kostas Vren is"),
        ("b" * 110 + " [PERSON_1] is it", "b" * 110),
    ],
)
def test_a_reason_is_kept_with_the_real_names(said, kept):
    from mempalace import llm_refine

    text = {"classifications": [{"name": "Lantern", "label": "TOPIC", "reason": said}]}
    assert llm_refine._parse_response(json.dumps(text), ["Lantern"]) == {"Lantern": ("TOPIC", kept)}


# ── A plan that was changed by hand ──────────────────────────────────────


def _written(path, content):
    import os

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        json.dump(content, file)


@pytest.fixture
def config(cfg):
    from mempalace.config import MempalaceConfig

    return MempalaceConfig(palace_path=str(cfg.palace))


def test_a_plan_of_facts_with_a_stand_in_is_refused(config):
    row = {"id": "1", "subject": "a", "old_predicate": "b", "old_object": "has [PERSON_1]"}
    row |= {"predicate": "uses", "object": "has [PERSON_1] now"}
    plan = {"vocabulary": ["uses"], "facts": [row]}
    _written(kg_normalize.normalize_plan_path(config), plan)
    assert kg_normalize.load_normalize_plan(config)["facts"] == [row]  # it was stored so
    row["object"] = "has [PERSON_1] by [HOST_1]"
    _written(kg_normalize.normalize_plan_path(config), plan)
    with pytest.raises(ValueError, match=r"\[HOST_1\] stands for"):
        kg_normalize.load_normalize_plan(config)


@pytest.mark.parametrize(
    "change",
    [{"name": "[PERSON_1]-notes"}, {"description": "of [HOST_1]"}, {"keywords": ["[HOST_1]"]}],
)
def test_rooms_with_a_stand_in_are_refused(config, change):
    path = rooms.room_set_path(config, "shop")
    _written(path, {"wing": "shop", "rooms": [ROOM]})
    assert rooms.load_room_set(config, "shop").names() == ["lanterns"]
    _written(path, {"wing": "shop", "rooms": [{**ROOM, **change}]})
    with pytest.raises(ValueError, match="stands for"):
        rooms.load_room_set(config, "shop")


def test_a_split_to_a_wing_with_a_stand_in_is_refused(config):
    from mempalace import wing_split

    plan = {"wing": "shop", "projects": {"p": {"target": "inn", "drawers": 1, "how": "x"}}}
    path = wing_split.split_plan_path(config, "shop")
    _written(path, plan)
    wing_split.load_split_plan(config, "shop")
    plan["projects"]["p"]["target"] = "[PERSON_1]"
    _written(path, plan)
    with pytest.raises(ValueError, match="stands for"):
        wing_split.load_split_plan(config, "shop")
