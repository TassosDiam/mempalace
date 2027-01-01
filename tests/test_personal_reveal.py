"""What an agent gives a tool with a stand-in in it gets the real words back, where it can be told
that they are hidden again in all that is shown of it."""

from __future__ import annotations

import json
import random
import string
import time
from types import SimpleNamespace

import pytest

from mempalace import mcp_server, output_filter, redact_gates as gates
from mempalace.mcp_server import TOOLS, StandInRefused, validate_tool_arguments
from mempalace.personal import entries, mask, palace_record, reveal
from mempalace.personal.opened import Opened
from mempalace.tool_capabilities import READ_TOOLS, TOOL_CAPABILITIES

_rng = random.Random(20270102)
TOKEN = "gh" + "p_" + "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(36))
LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": (),
    "PERSON_3": ("=Mark",),
    "PERSON_4": ("Ann",),
    "PERSON_5": ("Ξένια Δρακοζύγου",),
    "HOST_1": ("harbour-box",),
    "IP_1": ("10.77.3.41",),
    "ACCOUNT_1": ("zoecodes",),
    "KEY_1": (TOKEN,),
}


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


def _text(text):
    """What a drawer with ``text`` would hold."""
    given = {"wing": "shop", "room": "general", "content": text}
    return validate_tool_arguments("mempalace_add_drawer", given)["content"]


def _why(tool, arguments):
    with pytest.raises(StandInRefused) as refused:
        validate_tool_arguments(tool, arguments)
    return str(refused.value)


# ── Every argument says what it holds ────────────────────────────────────


def _arguments(schema, before=""):
    """Every argument of a tool, and every field in one that is an object or a list of them."""
    for name, of in schema.get("properties", {}).items():
        yield before + name
        for inner in (of, of.get("items", {})):
            yield from _arguments(inner, f"{before}{name}.")


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_every_argument_says_what_it_holds(tool):
    said = [name for names in TOOLS[tool].get("holds", {}).values() for name in names.split()]
    assert sorted(said) == sorted(_arguments(TOOLS[tool]["input_schema"]))
    assert set(TOOLS[tool].get("holds", {})) <= reveal.KINDS


def test_a_client_is_not_told_what_they_hold():
    listed = mcp_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    for tool in listed["result"]["tools"]:
        assert "holds" not in json.dumps({**tool, "description": ""}).replace("holds ", ""), tool


# ── A text ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "given, stored",
    [
        ("ask [PERSON_1] first", "ask Kostas Vren first"),
        ("ask [PERSON_1.2], then [PERSON_1]", "ask Kostas, then Kostas Vren"),
        ("[PERSON_1]", "Kostas Vren"),
        (
            "a\n[PERSON_1]\t[HOST_1]\x0b[PERSON_5]",
            "a\nKostas Vren\tharbour-box\x0bΞένια Δρακοζύγου",
        ),
        ("ping [IP_1].", "ping 10.77.3.41."),
        ("[PERSON_3] said so", "Mark said so"),  # without the "=" that says how it is found
        ('{"by": "[PERSON_1.2]"}', '{"by": "Kostas"}'),
        ("see [HOST_1]/notes and _[PERSON_1.2]_", "see harbour-box/notes and _Kostas_"),
        ("nothing in here", "nothing in here"),
        ("~/notes.md", "~/notes.md"),  # only the place of a file is opened
    ],
)
def test_a_text_gets_the_words_back(given, stored):
    assert _text(given) == stored


@pytest.mark.parametrize(
    "given, stored",
    [
        ("x[PERSON_1]y", "x[PERSON_1]y"),
        ("x[PERSON_1]y and [PERSON_1]", "x[PERSON_1]y and Kostas Vren"),
        ("[PERSON_1]s", "[PERSON_1]s"),
        ("[IP_1]2", "[IP_1]2"),
        ("[ACCOUNT_1]/lantern is public", "[ACCOUNT_1]/lantern is public"),
        ("[ACCOUNT_1]/lantern, by [PERSON_1]", "[ACCOUNT_1]/lantern, by Kostas Vren"),
    ],
)
def test_what_would_be_shown_stays_a_stand_in(given, stored):
    assert _text(given) == stored


@pytest.mark.parametrize(
    "given",
    ["http://a:[EMAIL_1]/", "see http://a:[EMAIL_1]/x and [EMAIL_1]", "ftp://u:[EMAIL_1]:21/"],
)
def test_one_that_a_secret_would_take_a_part_of_stays(given):
    """What comes before the "@" is a password there, and what is after it would be read."""
    entries.save({**LIST, "EMAIL_1": ("pluvnik@zyrqof.example",)})
    stored = _text(given)
    assert "zyrqof" not in gates.output_value(stored)
    assert "zyrqof" not in gates.output_value({"error": repr(stored)})["error"]
    assert _text("mail [EMAIL_1]; DB_PASSWORD=" + TOKEN[:20]).startswith(
        "mail pluvnik@zyrqof.example;"
    )


ODD = {
    "PERSON_6": ("Sean O'Brien",),
    "PERSON_7": ("Örvzyk-Plümk",),
    "EMAIL_1": ("pluvnik@zyrqof.example",),
}


@pytest.mark.parametrize(
    "given",
    [
        *(
            "[PERSON_7]%41",
            "%41[PERSON_7]",
            "[PERSON_6]&#65;'\"/",
            "'&#65;[PERSON_6]\"",
            "[PERSON_7]\\x41",
        ),
        *('"\u0301[EMAIL_1]%41', "\t:\x0b\\[EMAIL_1]", "\\u0041[PERSON_5]", "\\e[PERSON_5]"),
    ],
)
def test_one_beside_a_letter_that_is_written_as_an_escape_stays(given):
    """In one reading the letter is there, and in another the words are: in none both are right."""
    entries.save({**LIST, **ODD})
    stored = _text(given)
    for write in (str, repr, json.dumps, lambda text: json.dumps(json.dumps(text))):
        shown = gates.output_value({"error": write(stored)})["error"].casefold()
        for part in ("brien", "zyk", "mk", "zyrqof", "pluvnik", "δρακοζ", "\\u03b6"):
            assert part not in shown, (write, shown)


def test_nor_does_one_that_is_the_name_of_something():
    entries.save({**LIST, **ODD})
    for tool, key in (("mempalace_list_rooms", "wing"), ("mempalace_kg_query", "entity")):
        assert "[EMAIL_1]" in _why(tool, {key: "C:\\[EMAIL_1]"})


def test_many_are_judged_for_secrets_in_little_time():
    entries.save({**LIST, **ODD})
    given = "ask [PERSON_1] or [EMAIL_1]; API_KEY=" + TOKEN + "\n"
    started = time.perf_counter()
    stored = _text(given * 2_000)
    assert time.perf_counter() - started < 8
    assert stored.count("pluvnik@zyrqof.example") == stored.count("Kostas Vren") == 2_000


def test_an_escape_that_is_no_letter_is_no_hindrance():
    entries.save({**LIST, **ODD})
    for given in ("a%20[PERSON_7]%2Fb", "\\n[PERSON_6]\\t", "&lt;[PERSON_5]&gt;", "'[PERSON_6]'"):
        assert "[" not in _text(given), given


def test_closing_one_closes_the_one_that_it_hid(cfg):
    """The second is hidden only as a part of what both of them make."""
    entries.save({"PERSON_1": ("Kostas Vren",), "PERSON_2": ("Vren",), "HOST_1": ("lamp-box",)})
    shown = _text("[PERSON_1][PERSON_2] on [HOST_1]")
    assert gates.output_value(shown).count("Vren") == 0


@pytest.mark.parametrize(
    "given", ["ask [PERSON_9]", "ask [PERSON_2]", "ask [PERSON_1.7]", "[RFC_3]"]
)
def test_one_that_stands_for_nothing_stays(given):
    assert _text(given) == given


def test_a_text_is_judged_for_secrets_as_it_is_stored():
    assert TOKEN not in _text("the key is [KEY_1], keep it")
    assert "[redacted" in _text("the key is [KEY_1], keep it")


def test_what_was_opened_is_hidden_when_it_is_read(cfg):
    """Whatever stands around it."""
    around = [*" \n\t\\\"'%_-.,:/@#n0aΑς[]()~=\x0b\x1b\u0301", "%41", "&#65;", "\\u0041", "\\n"]
    names = [f"[{name}]" for name in ("PERSON_1", "PERSON_1.2", "PERSON_5", "HOST_1", "IP_1")]
    opened = 0
    for _ in range(3_000):
        text = "".join(
            _rng.choice(names) if n % 3 == 1 else _rng.choice(around)
            for n in range(_rng.randrange(2, 9))
        )
        stored = _text(text)
        opened += stored != text
        for shown in (gates.output_value(stored), gates.output_value(repr(stored))):
            folded = shown.casefold()
            for piece in ("kost", "vren", "ξενι", "ξένι", "δρακ", "harbour", "77.3"):
                assert piece not in folded, (text, stored, shown)
    assert opened > 1_000


def test_many_take_no_longer_than_there_are():
    def took(text):
        started = time.perf_counter()
        opened = _text(text)
        return time.perf_counter() - started, opened

    line = "ask [PERSON_1] about the lantern on [HOST_1], x[PERSON_1.2]y\n"
    _text(line)
    short, _ = took(line * 1_000)
    long, opened = took(line * 2_000)
    assert opened.count("Kostas Vren") == 2_000 and opened.count("x[PERSON_1.2]y") == 2_000
    assert short < 2 and long < max(4 * short, 1)


def test_one_that_closes_only_after_another_is_no_way_to_make_it_slow(cfg):
    chain = {f"PERSON_{n}": (f"ab{n}x cd{n}x",) for n in range(1, 400)}
    entries.save(chain)
    text = "".join(f"[PERSON_{n}]" for n in range(1, 400)) * 8
    started = time.perf_counter()
    stored = _text(text)
    assert time.perf_counter() - started < 1
    assert "cd7x" not in gates.output_value(stored)


# ── A name, an id, the place of a file ───────────────────────────────────


@pytest.mark.parametrize(
    "tool, arguments, key, opened",
    [
        ("mempalace_list_rooms", {"wing": "[PERSON_1]"}, "wing", "kostas_vren"),
        ("mempalace_list_rooms", {"wing": "[PERSON_1.2]_notes"}, "wing", "kostas_notes"),
        ("mempalace_list_rooms", {"wing": "[PERSON_3]"}, "wing", "mark"),
        ("mempalace_list_rooms", {"wing": "=[PERSON_1]"}, "wing", "=kostas_vren"),
        ("mempalace_list_drawers", {"room": "[PERSON_1]"}, "room", "Kostas Vren"),
        ("mempalace_kg_query", {"entity": "[PERSON_5]"}, "entity", "Ξένια Δρακοζύγου"),
        ("mempalace_kg_query", {"entity": "PERSON_1"}, "entity", "Kostas Vren"),
        ("mempalace_kg_query", {"entity": "PERSON_1.2"}, "entity", "Kostas"),
        ("mempalace_kg_query", {"entity": "PERSON_9"}, "entity", "PERSON_9"),
        ("mempalace_kg_query", {"entity": "MY_PERSON_1"}, "entity", "MY_PERSON_1"),
        ("mempalace_list_rooms", {"wing": "PERSON_1"}, "wing", "PERSON_1"),
        ("mempalace_list_rooms", {"wing": "planning [PERSON_4]"}, "wing", "planning_ann"),
        ("mempalace_list_rooms", {"wing": "[RFC_003] draft"}, "wing", "[RFC_003] draft"),
        ("mempalace_event_list", {"stream": "project/[HOST_1]"}, "stream", "project/harbour-box"),
    ],
)
def test_a_name_is_opened(tool, arguments, key, opened):
    assert validate_tool_arguments(tool, arguments)[key] == opened


@pytest.mark.parametrize("tool", ["mempalace_kg_query", "mempalace_kg_timeline"])
@pytest.mark.parametrize(
    "given",
    [
        "[PERSON_9]",  # nobody
        "[PERSON_2]",  # no form is left
        "[PERSON_1.7]",
        "x\n[PERSON_1]",
        "x\t[PERSON_1]",
        "[PERSON_1]\x0b",
        "x[PERSON_1]",
        "[PERSON_1]s",
        "[ACCOUNT_1]/lantern",  # an answer shows the account there
    ],
)
def test_a_name_that_cannot_be_opened_stops_the_call(tool, given):
    why = _why(tool, {"entity": given})
    assert "'entity'" in why and "[" + given.split("[")[1].split("]")[0] + "]" in why
    assert "Kostas" not in why and "zoecodes" not in why


def test_a_control_character_in_a_name_without_one_is_for_the_tool_to_judge():
    assert validate_tool_arguments("mempalace_kg_query", {"entity": "x\ny"}) == {"entity": "x\ny"}


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("mempalace_get_drawer", {"drawer_id": "drawer_[PERSON_1]_desk_0a1b2c3d"}),
        ("mempalace_get_drawers", {"drawer_ids": ["drawer_a", "drawer_[PERSON_1]_a_0a1b2c3d"]}),
        ("mempalace_delete_drawer", {"drawer_id": "drawer_[PERSON_1]_desk_0a1b2c3d"}),
        ("mempalace_search", {"query": "a", "source_of_drawer": "drawer_[PERSON_1]_a_0a1b2c3d_1"}),
        ("mempalace_event_list", {"correlation_id": "task_ask_[PERSON_1]_0a1b2c3d"}),
    ],
)
def test_an_id_that_nothing_has_stops_the_call(tool, arguments):
    assert "is an id that was hidden from agents, and nothing that is stored" in _why(
        tool, arguments
    )


def test_an_id_that_somebody_made_up_is_taken_as_a_name_is():
    given = {"correlation_id": "[PERSON_1.2]-review"}
    assert validate_tool_arguments("mempalace_event_list", given) == {
        "correlation_id": "Kostas-review"
    }


def test_the_place_of_a_file_is_opened(cfg):
    def path(given, tool="mempalace_search", key="source_file"):
        more = {"query": "a"} if tool == "mempalace_search" else {}
        return validate_tool_arguments(tool, {**more, key: given})[key]

    assert path("~/notes/[PERSON_1.2].md") == f"{cfg.home}/notes/Kostas.md"
    assert path("~") == str(cfg.home)
    assert path("/srv/[HOST_1]/a.md") == "/srv/harbour-box/a.md"
    assert path("a~/b") == "a~/b" and path("~zoe/b") == "~zoe/b"
    assert path("~/shop", "mempalace_sync", "project_dir") == f"{cfg.home}/shop"
    assert path("~/shop", "mempalace_mine", "source") == f"{cfg.home}/shop"
    assert "'source_file'" in _why(
        "mempalace_search", {"query": "a", "source_file": "/x[PERSON_1]"}
    )
    assert "'source'" in _why("mempalace_mine", {"source": "/srv/\n[PERSON_1]"})


# ── What is never opened ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("mempalace_artifact_put", {"kind": "note", "content": "by [PERSON_1]", "created_by": "a"}),
        (
            "mempalace_patch_submit",
            {"content": "+++ b/a\n+by [PERSON_1]\n", "from_agent": "a", "stream": "project/a"},
        ),
    ],
)
def test_the_exact_content_of_an_artifact_stays(tool, arguments):
    """Its checksum is of what was given, and a patch is code."""
    assert validate_tool_arguments(tool, arguments) == arguments


def test_what_is_stored_over_other_words_waits():
    """A stand-in can stand for another case of a name than the one that the list has."""
    given = {"drawer_id": "drawer_a", "content": "ask [PERSON_1]"}
    assert "update_drawer" in _why("mempalace_update_drawer", given)
    given = {"drawer_id": "drawer_a", "room": "[PERSON_1]"}
    assert validate_tool_arguments("mempalace_update_drawer", given)["room"] == "Kostas Vren"


@pytest.mark.parametrize(
    "tool, arguments, key",
    [
        ("mempalace_kg_add", {"subject": "a", "predicate": "by_[HOST_1]", "object": "b"}, "predicate"),
        ("mempalace_kg_add", {"subject": "a", "predicate": "b", "object": "c", "valid_from": "[PERSON_1]"}, "valid_from"),
        ("mempalace_event_ack", {"event_id": "evt_1", "from_agent": "a", "status": "[PERSON_1]"}, "status"),
    ],
)  # fmt: skip
def test_an_argument_that_holds_no_name_takes_no_stand_in(tool, arguments, key):
    assert f"'{key}'" in _why(tool, arguments)


def test_in_a_question_it_is_for_the_tool_to_judge():
    given = {"query": "a", "since": "[PERSON_1]", "context": "of [PERSON_1]"}
    assert validate_tool_arguments("mempalace_search", given) == given


@pytest.mark.parametrize("tool", sorted(TOOL_CAPABILITIES))
def test_an_argument_that_says_nothing_is_not_opened(tool):
    given = {"a name of no argument": {"deep": ["by [HOST_1]"]}}
    if tool in READ_TOOLS:
        assert validate_tool_arguments(tool, given) == given
    else:
        assert "[HOST_1]" in _why(tool, given)


def test_the_gate_for_secrets_opens_nothing():
    """A session passes it before it sends a call to a hub."""
    for tool in TOOL_CAPABILITIES:
        given = {"content": "ask [PERSON_1]", "wing": "[PERSON_1]", "source_file": "~/a"}
        assert gates.redact_tool_arguments(tool, given) == given


# ── One argument in another ──────────────────────────────────────────────


def test_the_fields_of_an_object_are_opened_as_each_says():
    given = {
        "items": [
            {"wing": "[PERSON_1.2]", "room": "general", "content": "ask x[PERSON_1]y, [PERSON_1]"},
            {"wing": "shop", "room": "[HOST_1]", "content": "b"},
        ],
        "diary": {"agent_name": "[PERSON_1]", "entry": "met [PERSON_1.2]", "topic": "[HOST_1]"},
    }
    assert validate_tool_arguments("mempalace_checkpoint", given) == {
        "items": [
            {"wing": "kostas", "room": "general", "content": "ask x[PERSON_1]y, Kostas Vren"},
            {"wing": "shop", "room": "harbour-box", "content": "b"},
        ],
        "diary": {"agent_name": "Kostas Vren", "entry": "met Kostas", "topic": "harbour-box"},
    }
    assert "'items.wing'" in _why("mempalace_checkpoint", {"items": [{"wing": "x[PERSON_1]"}]})
    given = {"items": json.dumps([{"wing": "a", "room": "b", "content": "[PERSON_1.2]"}])}
    assert validate_tool_arguments("mempalace_checkpoint", given)["items"][0]["content"] == "Kostas"


def test_what_an_agent_adds_to_an_event_is_text():
    of = {"note": "by [PERSON_1]", "more": [{"host": "[HOST_1]"}, 3], "by [PERSON_1]": True}
    given = {"type": "a.b", "stream": "s", "room": "r", "from_agent": "a", "metadata": of}
    assert validate_tool_arguments("mempalace_event_append", given)["metadata"] == {
        "note": "by Kostas Vren",
        "more": [{"host": "harbour-box"}, 3],
        "by [PERSON_1]": True,
    }


def test_what_has_none_is_the_same_object():
    given = {"items": [{"wing": "a", "room": "b", "content": "[c]"}]}
    opened, why = gates.reveal_arguments("mempalace_checkpoint", given, {"text": "items.content"})
    assert opened is given and why is None


# ── A question ───────────────────────────────────────────────────────────


@pytest.fixture
def asked(monkeypatch):
    """What the search was asked for."""
    queries = []

    def search(query, **_):
        queries.append(query)
        return {"query": query, "results": []}

    monkeypatch.setattr(mcp_server, "search_memories", search)
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
    return queries


def _call(name, arguments, door=None, **more):
    params = {"name": name, "arguments": arguments, **more}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    return (door or mcp_server.handle_request)(request)


def _search(query):
    answer = _call("mempalace_search", {"query": query})
    return json.loads(answer["result"]["content"][0]["text"])


@pytest.mark.parametrize(
    "query, looked_for",
    [
        ("who is [PERSON_1]?", "who is Kostas Vren?"),
        ("who is PERSON_1?", "who is Kostas Vren?"),
        ("PERSON_1.2 and [HOST_1]", "Kostas and harbour-box"),
        ("MY_PERSON_1 or PERSON_9", "MY_PERSON_1 or PERSON_9"),
        ("x[PERSON_1]y", "x[PERSON_1]y"),
        ("x_PERSON_1", "x_PERSON_1"),
    ],
)
def test_a_question_is_asked_with_the_name(asked, query, looked_for):
    assert _search(query)["query"] == query  # as it was given
    assert asked == [looked_for]


def test_a_secret_that_a_question_opened_is_looked_for_as_it_is_stored(asked):
    _search("the key [KEY_1]")
    assert TOKEN not in asked[0] and "[redacted" in asked[0]


@pytest.mark.parametrize("before", ["", "w " * 20, "Rules of the house.\n" * 6])
def test_what_cuts_a_question_reads_it_as_it_was_given(asked, before):
    """Else it cuts in the middle of a name, and says how long that is."""
    query = ("[PERSON_1] " + before + "w " * 125)[:239] + " [PERSON_5]"
    assert len(query) == 250
    said = _search(query)
    assert said["sanitizer"]["original_length"] == 250
    shown = json.dumps(said, ensure_ascii=False)
    for piece in ("ost", "Vren", "ρακο"):
        assert piece not in shown
    assert asked[0].endswith("Ξένια Δρακοζύγου") and not asked[0].startswith(("ostas", "Vren"))


def test_the_search_of_the_terminal_through_a_hub_is_asked_with_it_too(monkeypatch):
    queries = []

    def search(query, **_):
        queries.append(query)
        print(f'Results for: "{query}"')

    monkeypatch.setattr(mcp_server, "cli_search", search)
    monkeypatch.setattr(mcp_server, "_vector_disabled", True)
    monkeypatch.setattr(mcp_server, "_refresh_vector_disabled_flag", lambda: None)
    given = {"query": "who is [PERSON_1]?", "cli_compatible": True}
    said = _call("mempalace_search", given)["result"]["content"][0]["text"]
    assert queries == ["who is Kostas Vren?"]
    assert "Vren" not in said and json.loads(said)["query"] == given["query"]


# ── What is said of it ───────────────────────────────────────────────────


def _answered(tool, arguments, result):
    """What leaves a server when ``tool`` answers with ``result`` of its opened arguments."""

    def run(_request):
        opened = validate_tool_arguments(tool, arguments)
        said = result(opened) if callable(result) else result
        text = said if isinstance(said, str) else json.dumps(said, ensure_ascii=False)
        return {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}}

    request = {"id": 1, "method": "tools/call", "params": {"name": tool}}
    return [block["text"] for block in output_filter.answer(request, run)["result"]["content"]]


DRAWER = {"wing": "shop", "room": "general", "content": "ask [PERSON_1] first"}


@pytest.mark.parametrize(
    "glued", ["x{}y", "no{}", "{}7", "%{}", "\\q{}", "in{}.md", "{}es keep it"], ids=range(7)
)
@pytest.mark.parametrize("spelled", ["Kostas Vren", "kostas_vren", "KOSTAS-VREN", "kostas%20vren"])
def test_what_a_call_opened_is_not_said_back_also_in_another_word(glued, spelled):
    said = glued.format(spelled)
    for value in ({"error": said}, {"note": [said]}, {said: 1}, said):
        (text,) = _answered("mempalace_add_drawer", DRAWER, value)
        assert "[PERSON_1]" in text
        assert "vren" not in text.casefold() and "kostas" not in text.casefold(), text


@pytest.mark.parametrize(
    "said",
    ["no drawer shop_kostas", "goal: kostas vr", "task_ask_kostas_vre_0a1b2c3d", "Kostas V…"],
)
def test_nor_is_a_part_of_it_where_a_text_was_cut(cfg, said):
    entries.save({"PERSON_1": ("Kostas Vren",)})
    (text,) = _answered("mempalace_add_drawer", DRAWER, {"hint": said})
    assert "ostas" not in text and "[PERSON_1]" in text


def test_one_long_word_is_enough():
    given = {**DRAWER, "content": "by [ACCOUNT_1]"}
    (text,) = _answered(
        "mempalace_add_drawer", given, {"error": "no file byzoecodes2, nor ZOECODESx"}
    )
    assert json.loads(text)["error"] == "no file by[ACCOUNT_1]2, nor [ACCOUNT_1]x"


def test_a_short_name_is_not_looked_for_in_other_words():
    """In "cannot" a stand-in would say which name it stands for."""
    said = {"error": "the channel cannot be read, and planning is off. Ann was told", "n": "ann"}
    given = {**DRAWER, "content": "ask [PERSON_4] about [PERSON_3]"}
    (text,) = _answered("mempalace_add_drawer", given, {**said, "hint": "mark it as done"})
    shown = json.loads(text)
    assert shown["error"] == "the channel cannot be read, and planning is off. [PERSON_4] was told"
    assert shown["hint"] == "mark it as done"


def test_a_name_that_was_asked_for_is_said_back_in_no_case():
    """The tools write the name of a wing in small letters, and "=Mark" is not "mark" in a text."""

    def said(arguments, text):
        def run(_):
            validate_tool_arguments("mempalace_list_rooms", arguments)
            answer = {"error": text, "content": text}
            return {"id": 1, "result": {"content": [{"type": "text", "text": json.dumps(answer)}]}}

        request = {"id": 1, "method": "tools/call", "params": {"name": "mempalace_list_rooms"}}
        answer = output_filter.answer(request, run)["result"]["content"][0]["text"]
        return json.loads(answer)

    text = "no wing mark, nor MARK_2"
    asked = said({"wing": "[PERSON_3]"}, text)
    assert asked == {"error": "no wing [PERSON_3], nor [PERSON_3]_2", "content": text}
    assert said({"wing": "[PERSON_1]"}, text)["content"] == text
    entries.save({**LIST, "PERSON_6": ("=Mark Oldfield", "=Oldfield")})
    asked = said({"wing": "[PERSON_6]"}, "no wing oldfield")  # another form of the same
    assert asked["error"] == "no wing [PERSON_6.2]"
    assert said({"wing": "[PERSON_1]"}, "no wing mark")["error"] == "no wing mark"


def test_a_call_within_a_call_is_the_same_one():
    """The light server runs a tool of the full one, and adds to its answer."""
    with gates.one_call() as outer:
        with gates.one_call() as inner:
            gates.reveal_arguments("mempalace_add_drawer", DRAWER, {"text": "content"})
        assert inner is outer and outer.opened is not None
        assert gates.output_value("xKostas Vreny") == "x[PERSON_1]y"
    assert gates.output_value("xKostas Vreny") == "xKostas Vreny"


def test_many_opened_words_are_looked_for_in_little_time():
    words = [f"Zo{chr(97 + n % 26)}rn{chr(97 + n // 26 % 26)}vik Dal{n}" for n in range(1_000)]
    net = Opened()
    for n, name in enumerate(words, 1):
        net.add(f"[PERSON_{n}]", name, is_name=True)
    entries.save({f"PERSON_{n}": (name,) for n, name in enumerate(words, 1)})
    text = "the lantern was moved near the old bridge " * 5_000 + "x" + words[6]
    started = time.perf_counter()
    shown = mask.current(net).text(text, said=True)
    assert time.perf_counter() - started < 3
    assert shown.endswith("bridge x[PERSON_7]")


def test_what_another_call_opened_is_of_no_interest():
    _answered("mempalace_add_drawer", DRAWER, {"ok": True})
    other = {**DRAWER, "content": "a"}
    (text,) = _answered("mempalace_add_drawer", other, {"error": "xKostas Vreny"})
    assert "xKostas Vreny" in text


def test_a_name_in_quotes_is_read_as_one_whatever_its_case():
    """A tool says "no wing 'mark'" of the wing that it was asked for."""
    shown = gates.output_value({"error": "no wing 'mark' or \"MARK\"; mark it", "text": "'mark'"})
    assert shown["error"] == "no wing '[PERSON_3]' or \"[PERSON_3]\"; mark it"
    assert shown["text"] == "'mark'"


# ── What stayed a stand-in is said ───────────────────────────────────────


KEPT = {
    **DRAWER,
    "content": "x[PERSON_1]y, [PERSON_9], [EMAIL_c5658306], [RFC_3], [PERSON_0]; [PERSON_1]",
}


@pytest.mark.parametrize("result", [{"success": True}, [1, 2], "done"])
def test_an_answer_says_what_was_taken_as_it_is_written(result):
    said, more = _answered("mempalace_add_drawer", KEPT, result)
    kept = json.loads(more)
    assert kept["kept_as_text"] == ["[PERSON_1]", "[PERSON_9]", "[EMAIL_c5658306]", "[PERSON_0]"]
    assert "as it is written" in kept["hint"]


@pytest.mark.parametrize("result", [{"success": False}, {"error": "no such room"}])
def test_nothing_was_taken_by_a_call_that_failed(result):
    assert len(_answered("mempalace_add_drawer", KEPT, result)) == 1


def test_a_tool_that_reads_takes_nothing():
    given = {"content": "ask [PERSON_9]"}
    assert len(_answered("mempalace_check_duplicate", given, {"ok": True})) == 1


def test_it_says_so_of_every_place():
    given = {"items": [{"wing": "a", "room": "b", "content": "[PERSON_9]"}] * 3}
    more = _answered("mempalace_checkpoint", given, {"ok": True})[1]
    assert json.loads(more)["kept_as_text"] == ["[PERSON_9]"]
    given = {"kind": "note", "content": "by [PERSON_1]", "created_by": "a"}
    more = _answered("mempalace_artifact_put", given, {"ok": True})[1]
    assert json.loads(more)["kept_as_text"] == ["[PERSON_1]"]
    of = {"deep": {"by [PERSON_1]": 1}}
    given = {"type": "a.b", "stream": "s", "room": "r", "from_agent": "a", "metadata": of}
    more = _answered("mempalace_event_append", given, {"ok": True})[1]
    assert json.loads(more)["kept_as_text"] == ["[PERSON_1]"]


def test_many_are_said_in_short():
    given = {**DRAWER, "content": " ".join(f"[PERSON_{n}]" for n in range(900, 1000))}
    kept = json.loads(_answered("mempalace_add_drawer", given, {"ok": True})[1])
    assert len(kept["kept_as_text"]) == 20 and kept["more"] == 80


def test_an_answer_that_passes_two_servers_says_it_once():
    def inner(request):
        return output_filter.answer(request, lambda _: run())

    def run():
        validate_tool_arguments("mempalace_add_drawer", KEPT)
        return {"id": 1, "result": {"content": [{"type": "text", "text": "xKostas Vreny"}]}}

    request = {"id": 1, "method": "tools/call", "params": {"name": "mempalace_add_drawer"}}
    blocks = output_filter.answer(request, inner)["result"]["content"]
    assert len(blocks) == 2 and "Vren" not in blocks[0]["text"]


# ── A list that cannot be used, and a switch that is off ─────────────────


LOST = {
    "damaged": lambda cfg: cfg.list.write_text("{"),
    "missing": lambda cfg: cfg.list.unlink(),
    "shorter": lambda cfg: entries.save({"PERSON_1": LIST["PERSON_1"]}),
}


@pytest.mark.parametrize("lost", LOST)
def test_without_the_list_what_is_written_as_a_stand_in_stops_a_write(cfg, lost):
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    assert "[PERSON_1]" in _why("mempalace_add_drawer", DRAWER)
    assert "[PERSON_7777]" in _why("mempalace_add_drawer", {**DRAWER, "content": "[PERSON_7777]"})
    assert "[PERSON_1]" in _why(
        "mempalace_add_drawer", {**DRAWER, "content": "", "room": "[PERSON_1]"}
    )
    answer = _call("mempalace_add_drawer", DRAWER)
    assert "[PERSON_1]" in answer["error"]["message"]  # nothing else is shown then
    plain = {**DRAWER, "content": "nobody [x]", "source_file": "~/a"}
    stored = validate_tool_arguments("mempalace_add_drawer", plain)
    assert stored == {**plain, "source_file": f"{cfg.home}/a"}


@pytest.mark.parametrize("lost", LOST)
def test_a_question_runs_then_and_opens_nothing(cfg, asked, lost):
    palace_record.remember(str(cfg.palace), LIST)
    LOST[lost](cfg)
    answer = _call("mempalace_search", {"query": "who is [PERSON_1]?", "wing": "[PERSON_1]"})
    assert "the call" in answer["error"]["message"] and "Kostas" not in json.dumps(answer)
    assert asked in ([], ["who is [PERSON_1]?"])


@pytest.mark.parametrize("switch", ["MEMPALACE_REDACT_PERSONAL", "MEMPALACE_REDACT_OUTPUT"])
def test_with_the_switch_off_a_stand_in_is_a_text(monkeypatch, asked, switch):
    monkeypatch.setenv(switch, "0")
    given = {**DRAWER, "wing": "[PERSON_1]", "source_file": "~/a"}
    assert validate_tool_arguments("mempalace_add_drawer", given) == given
    assert len(_answered("mempalace_add_drawer", KEPT, {"error": "xKostas Vreny"})) == 1
    _search("who is [PERSON_1]?")
    assert asked == ["who is [PERSON_1]?"]
