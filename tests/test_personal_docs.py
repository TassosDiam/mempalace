"""What the docs say about personal data, checked against the code."""
# ruff: noqa: F811  (the fixtures of the old palace)

import argparse
import json
import re
from unittest.mock import patch

import pytest
from _old_palace import _call, _json, settings  # noqa: F401
from test_network_docs import ROOT, _anchors, _blocks, _doc
from test_personal_answers import palace  # noqa: F401
from test_redaction_docs import _settings, _table, _variables

from mempalace import output_filter, redact_gates
from mempalace.personal import countries, entries, palace_record, rules

GUIDE = "website/guide/personal-data.md"
HOME = "/home/zoe"
LIST = {
    "PERSON_1": ("Maria Lanari", "Maria"),
    "HOST_1": ("harbour-box",),
    "ACCOUNT_1": ("zoecodes",),
}
_DIGITS = re.compile(r"_[0-9a-f]{8}\]")


def _page() -> str:
    return _doc(GUIDE)


def _section(title: str) -> str:
    return _page().split(f"\n## {title}\n", 1)[1].split("\n## ", 1)[0]


def _shown(text: str) -> str:
    return _DIGITS.sub("]", redact_gates.output_value({"content": text})["content"])


@pytest.fixture
def listed(settings, monkeypatch):
    """Names are hidden, by the list that the examples of the page are made with."""
    monkeypatch.delenv("MEMPALACE_REDACT_PERSONAL")
    monkeypatch.setenv("HOME", HOME)
    monkeypatch.setenv("USERPROFILE", HOME)
    entries.save(LIST)
    return settings


# ── What is shown ────────────────────────────────────────────────────────


def test_the_examples_are_what_an_agent_sees(listed):
    rows = _table(_section("What an Agent Sees"), "| Stored | Shown |")
    assert len(rows) >= 4
    for stored, shown in rows:
        assert _shown(stored) == _DIGITS.sub("]", shown) != stored


def test_every_kind_is_shown_as_the_page_says(listed):
    rows = _table(_section("Known by Its Form"), "| Rule | Stored | Shown |")
    assert [name for name, _, _ in rows] == list(rules.KINDS)
    for name, stored, shown in rows:
        assert _shown(stored) == _DIGITS.sub("]", shown)
        assert f"[{name.upper()}_" in shown


def test_the_kinds_that_need_no_word_come_first_and_are_as_many_as_it_says():
    assert "**The first six need no word" in _page()
    assert list(rules.RULES) == list(rules.KINDS)[:6]


def test_the_kinds_of_each_country_are_named():
    line = next(x for x in _page().split("\n") if x.startswith("- **Each country has its own"))
    assert list(countries.COUNTRIES) == ["GR"] and "Greece" in line
    of_greece = {form.kind for form in countries.COUNTRIES["GR"]}
    assert set(re.findall("`([a-z]+)`", line)) == of_greece - {"phone"}
    assert "a phone without the code" in line


def test_what_belongs_to_nobody_stays(listed):
    for nobodys in ("no-reply@kettle.gr", "git@kettle.gr", "192.168.1.5", "8.8.8.8"):
        assert _shown(nobodys) == nobodys
        assert f"`{nobodys.partition('kettle')[0]}`" in _section("Known by Its Form")


def test_a_room_that_is_written_otherwise_has_the_mark(listed):
    assert "`harbour-box` and `Harbour Box`" in _page()
    assert re.search(r"`\[HOST_1\]~[0-9a-f]{4}`", _page())
    plain, other = (
        redact_gates.output_value({"room": name})["room"] for name in ("harbour-box", "Harbour Box")
    )
    assert plain == "[HOST_1]" and re.fullmatch(r"\[HOST_1\]~[0-9a-f]{4}", other)


def test_how_a_name_of_the_list_is_found(listed):
    assert "So `Maria Lanari` also hides `maria_lanari`." in _page()
    assert _shown("maria_lanari") == "[PERSON_1]"
    assert "With only `Maria Lanari` in the list, `Maria` alone stays." in _page()
    entries.save({"PERSON_1": ("Maria Lanari",)})
    assert _shown("Maria came") == "Maria came"
    entries.save({"ACCOUNT_1": ("=zoe",)})
    assert _shown("Zoe and zoe") == "Zoe and [ACCOUNT_1]"


# What the page says of each text that it has as a limit. None: it stays as it is.
LIMITS = {
    "/home/nikos/plan.md": None,
    "Maria Pappa": "[PERSON_1.2] Pappa",
    "094019245 is the ΑΦΜ": None,
    "ID: 123987": None,
    "call me at 694 731 5528": None,
    "born 19840312": None,
    "37°58'45\"N": None,
}


def test_what_it_does_not_find_is_as_the_page_says(listed):
    section = _section("What It Does Not Do")
    for text, shown in LIMITS.items():
        assert f"`{text}`" in section, text
        assert _shown(text) == (shown or text)
        assert shown is None or f"`{shown}`" in section
    # With a word of a place beside it too, and a word that is in the line above.
    for text in ("gps 37°58'45\"N", "ΑΦΜ\n094019245", "| ΑΦΜ | name |\n| 094019245 | shop |"):
        assert _shown(text) == text


def test_what_it_hides_too_much_of_is_as_the_page_says(listed):
    assert _shown("born in Patras, the shop opened 12/03/1984").endswith("opened [BIRTH]")
    assert _shown("see https://zoecodes.github.io/plan") == "see https://[ACCOUNT_1].github.io/plan"
    assert _shown("zoecodes/harbour-tools") == "zoecodes/harbour-tools"


# ── What an agent writes ─────────────────────────────────────────────────


@pytest.fixture
def served(palace, listed, monkeypatch, tmp_path):
    """A palace behind a server, with the names of the page hidden."""
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))  # the server keeps its locks there
    return listed


def _stored(monkeypatch, tool="mempalace_list_drawers", **given):
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        return _call(tool, given or {"include_content": True})["result"]["content"][0]["text"]


def test_what_an_agent_writes_is_stored_as_the_page_says(served, monkeypatch):
    section = _section("What an Agent Writes")
    for text in ("x[PERSON_1]y", "the docs show [PERSON_1]", "[PERSON_n]"):
        assert f"`{text}`" in section
    answer = _call(
        "mempalace_add_drawer",
        {
            "wing": "shop",
            "room": "general",
            "content": "x[PERSON_1]y, and the docs show [PERSON_1] and [PERSON_n]",
        },
    )
    assert f"`{output_filter.KEPT_KEY}`" in section
    assert _json(answer, 1)[output_filter.KEPT_KEY] == ["[PERSON_1]"]
    assert "x[PERSON_1]y, and the docs show Maria Lanari and [PERSON_n]" in _stored(monkeypatch)


def _add_and_read(monkeypatch, content):
    """The id of a new drawer with the real words in it, and how an agent reads it."""
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        given = {"wing": "shop", "room": "general", "content": content}
        drawer = _json(_call("mempalace_add_drawer", given))["drawer_id"]
    return drawer, _json(_call("mempalace_get_drawer", {"drawer_id": drawer}))["content"]


def test_a_long_text_is_not_cut_in_a_value(served, monkeypatch):
    section = _section("What an Agent Writes")
    assert "never inside a value that was put back" in section
    _, shown = _add_and_read(monkeypatch, "the office is 85.72.14.9")
    content = f"{'a lamp ' * 112}{shown}"
    asked = {"wing": "shop", "room": "general", "content": content}
    pieces = _json(_call("mempalace_add_drawer", asked))["chunk_ids"]
    read = [_json(_call("mempalace_get_drawer", {"drawer_id": one}))["content"] for one in pieces]
    assert len(read) == 2 and "".join(read) == content
    assert "a value that needs a word needs it beside each place" in section
    _, shown = _add_and_read(monkeypatch, "ΑΦΜ 094019245")
    name = shown.partition(" ")[2]
    answer = _call(
        "mempalace_add_drawer", {**asked, "content": f"{shown}\n{'a lamp ' * 120}\n{name}"}
    )
    assert _json(answer, 1)[output_filter.KEPT_KEY] == [name]


def test_who_has_the_tools_can_try_a_guess(served, monkeypatch):
    section = _section("What It Does Not Do")
    assert "**Keep a guess from being tried.**" in section and "`born 12/03/1984`" in section
    _, shown = _add_and_read(monkeypatch, "the owner was born 12/03/1984")
    name = shown.rpartition(" ")[2]
    for day, is_it in (("12/03/1984", True), ("13/03/1984", False)):
        said = _call("mempalace_kg_query", {"entity": f"born {day}"})
        assert (name in json.dumps(said)) is is_it
    scores = []
    for day in ("12/03/1984", "05/07/1961"):
        found = _json(_call("mempalace_search", {"query": day, "wing": "shop"}))["results"]
        scores.append(found[0]["bm25_score"])
    assert scores[0] > 0 == scores[1]


def test_without_the_key_a_drawer_can_still_be_changed(served, monkeypatch):
    section = _section("When It Cannot Work")
    assert "goes back where the words beside it say which value it was" in section
    monkeypatch.setattr(rules, "caller", lambda: lambda kind, value: kind)
    was = "Maria: maria@kettle.gr. Shop: shop@kettle.gr. Thanks"
    drawer, shown = _add_and_read(monkeypatch, was)
    assert shown == "[PERSON_1.2]: [EMAIL]. Shop: [EMAIL]. Thanks"
    asked = {"drawer_id": drawer, "content": "Shop: [EMAIL]. Thanks"}
    _call("mempalace_update_drawer", asked)
    assert "Shop: shop@kettle.gr. Thanks" in _stored(monkeypatch)
    was = f"At home. {was}"
    drawer, _ = _add_and_read(monkeypatch, was)
    asked = {"drawer_id": drawer, "content": "Write to [EMAIL]. Thanks"}
    answer = _call("mempalace_update_drawer", asked)
    assert answer["error"]["message"].endswith("The call was not run")
    assert was in _stored(monkeypatch)


def test_a_call_about_a_name_that_nobody_knows_is_refused(served):
    answer = _call("mempalace_list_drawers", {"wing": "[PERSON_9]"})
    assert "stands for nothing known here. The call was not run" in answer["error"]["message"]


def test_the_python_interface_gives_what_is_stored(served, palace):
    from mempalace.searcher import search_memories

    _call(
        "mempalace_add_drawer",
        {"wing": "shop", "room": "general", "content": "[PERSON_1] has the lantern"},
    )
    found = search_memories("who has the lantern", str(palace.parent / "palace"))["results"]
    assert found[0]["text"] == "Maria Lanari has the lantern"
    assert "(/guide/personal-data) included" in _doc("website/reference/python-api.md")
    assert "`search_memories`" in _section("Who Gets What")


# ── Settings, and what stops it ──────────────────────────────────────────


@pytest.mark.parametrize("page", [GUIDE, "website/guide/configuration.md"])
def test_every_setting_and_variable_is_described(page):
    text = _doc(page)
    keys = {name for name in _settings() if "personal" in name}
    assert keys == {"redact_personal", rules.SETTING, rules.COUNTRIES_SETTING}
    assert not [name for name in sorted(keys) if f"\n| `{name}` | " not in text]
    assert not [name for name in _variables() if "PERSONAL" in name and name not in text]


def test_the_example_settings_do_what_they_say(listed):
    config = json.loads(_blocks("json", _section("Settings"))[0])
    assert set(config) <= _settings()
    assert _shown("the office is 85.72.14.9") == "the office is [IP]"
    listed(**config)
    assert _shown("the office is 85.72.14.9") == "the office is 85.72.14.9"
    assert _shown("ΑΦΜ 094019245") == "ΑΦΜ [AFM]"
    listed(personal_countries=[])
    assert _shown("ΑΦΜ 094019245") == "ΑΦΜ 094019245"


def test_the_status_it_quotes_is_the_one_that_is_printed(tmp_path, monkeypatch, capsys):
    from mempalace.cli import cmd_status

    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    for name in ("PERSONAL", "OUTPUT"):
        monkeypatch.delenv(f"MEMPALACE_REDACT_{name}", raising=False)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / ".config" / "mempalace"))
    entries.save(LIST)
    with patch("mempalace.miner.status"):
        cmd_status(argparse.Namespace(palace=str(tmp_path / "palace")))
    quoted = _blocks("text", _section("Getting Started"))[0]
    assert quoted.replace("/", "\\") in capsys.readouterr().out.replace("/", "\\")


WRONG = {"a name of no rule": ("config.json", {rules.SETTING: ["telephone"]})}
WRONG["a name of no country"] = ("config.json", {rules.COUNTRIES_SETTING: ["XX"]})
WRONG["a damaged list"] = ("personal.json", "{")


@pytest.mark.parametrize("name, holds", WRONG.values(), ids=list(WRONG))
def test_without_the_list_a_write_runs_and_nothing_is_shown(served, monkeypatch, name, holds):
    section = _section("When It Cannot Work")
    assert f"`{rules.SETTING}` or `{rules.COUNTRIES_SETTING}`" in section
    assert "is told that the call ran and that its answer is not shown" in section
    path = served.folder / name
    before = path.read_text() if path.exists() else "{}"
    path.write_text(holds if isinstance(holds, str) else json.dumps(holds))
    where = {"wing": "shop", "room": "general"}
    said = _call("mempalace_add_drawer", {**where, "content": "The kettle was mended."})
    assert said["error"]["message"].endswith("the call ran, but its answer is not shown")
    said = _call("mempalace_search", {"query": "kettle", "wing": "*"})
    assert "is not shown" in said["error"]["message"]
    said = _call("mempalace_add_drawer", {**where, "content": "[PERSON_1] mended it."})
    assert said["error"]["message"].endswith("The call was not run")
    path.write_text(before)
    stored = _stored(monkeypatch)
    assert "The kettle was mended." in stored and "mended it" not in stored


def test_the_file_that_a_new_list_needs_gone_is_named():
    at = palace_record.path("palace")
    assert f"`{at.parent.name}/{at.name}`" in _section("When It Cannot Work")


# ── The pages ────────────────────────────────────────────────────────────


def test_the_page_can_be_found():
    assert "link: '/guide/personal-data'" in _doc("website/.vitepress/config.mts")
    for page in (
        "README.md",
        "website/guide/configuration.md",
        "website/guide/network.md",
        "website/guide/redaction.md",
        "website/guide/remote-server.md",
        "website/guide/searching.md",
        "website/guide/shared-brain.md",
        "website/reference/cli.md",
        "website/reference/mcp-tools.md",
        "website/reference/python-api.md",
    ):
        assert "guide/personal-data" in _doc(page), page


def test_every_link_from_and_to_the_two_pages_leads_to_a_heading():
    both = {GUIDE, "website/guide/redaction.md"}
    pages = {GUIDE, *(str(p.relative_to(ROOT)) for p in (ROOT / "website").rglob("*.md"))}
    followed = 0
    for page in {p for p in pages if "node_modules" not in p}:
        for target, anchor in re.findall(r"\]\((/[a-z/-]+)?(?:#([\w-]+))?\)", _doc(page)):
            there = f"website{target}.md" if target else page
            if not both & {page, there}:
                continue
            followed += 1
            assert (ROOT / there).is_file(), (page, target)
            assert not anchor or anchor in _anchors(there), (page, target, anchor)
    assert followed > 20
