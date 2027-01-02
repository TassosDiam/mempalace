"""A text that an agent puts over the one of a drawer keeps the words that were stored there: what it
left as it was shown is byte for byte what it was."""

from __future__ import annotations

import base64
import json
import random
import time
from types import SimpleNamespace

import pytest
from _old_palace import _call, _close, _serve

from mempalace import mcp_light_server as light, mcp_server, redact_gates as gates
from mempalace.config import MempalaceConfig
from mempalace.mcp_server import StandInRefused, validate_tool_arguments
from mempalace.palace import get_closets_collection
from mempalace.personal import before, entries, mask, palace_record, reveal

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία Λανάρη", "Μαρία"),
    "PERSON_3": ("=Mark",),
    "PERSON_4": (),
    "HOST_1": ("harbour-box",),
    "ACCOUNT_1": ("zoecodes",),
    "EMAIL_1": ("keeper@vren.example",),
}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, palace = tmp_path / "palace-config", tmp_path / "palace"
    for made in (folder, palace):
        made.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "/srv/zoe")
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    for name in ("MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS"):
        monkeypatch.delenv(name, raising=False)
    entries.save(LIST)
    return SimpleNamespace(folder=folder, palace=palace)


def _shown(text):
    """What an agent that reads a drawer with ``text`` sees of it."""
    return gates.output_value({"wing": "shop", "room": "general", "content": text})["content"]


def _way(was, stored=None):
    return reveal.Arguments(
        {"id": "drawer_id", "over": "content", "name": "wing room"},
        writes=True,
        stored=stored or (lambda: SimpleNamespace(text=lambda drawer: was, names=list, ids=list)),
    )


def _over(was, text):
    """What is stored when ``text`` is put over ``was``."""
    return _way(was).of({"drawer_id": "d", "content": text})["content"]


# ── What was shown comes back ────────────────────────────────────────────

TEXTS = [
    "Η ΜΑΡΙΑ, η Μαρία, της Μαρίας και της Μαρίας Λανάρη.",
    "kostas-vren, kostas_vren, KOSTAS VREN, Kostas  Vren, Kostas\nVren and kostas",
    "In /srv/zoe/shop, about ~5 days, and ~/other too. cd /srv/zoe && ls ~",
    "Mark asked mark. A mark of MARK.",
    '{"by": "Kostas", "said": "\\nKostas Vren\\t\\u039c\\u03b1\\u03c1\\u03af\\u03b1"}',
    "%CE%9C%CE%B1%CF%81%CE%AF%CE%B1 and &#924;αρία and Μαρι\u0301ας",
    "a literal [PERSON_1] beside Kostas Vren, and x[PERSON_2]y by Μαρίας",
    "drawer_kostas_vren_notes_0a1b2c3d4e5f60718293a4b5 and ~7bf0, kostas~1234",
    "by KOSTAS%CE%9C, beside a letter that is an escape, and &#65;kostas_vren",
    "github.com/zoecodes/lantern by zoecodes, on HARBOUR_BOX and harbour-box.",
    "zoecodes/harbour-box, a fork of zoecodes/zoecodes, is beside ZoeCodes/Harbour_Box-kostas.",
    "Kostas",
    "  Kostas\r\n\r\n\tKOSTAS  \n",
    "KOSTAS\n" * 40 + "Kostas\n" * 40,
    "nobody in here, and ~ alone",
]
# A piece of a longer text, that was cut in the middle of a name or of the home folder.
CUT = [
    "Vren came first, and the last is Kostas Vr",
    "ren met Kostas Vre",
    "the shop is in /srv/zo",
    "oe/shop is in /srv/zoe",
]


@pytest.mark.parametrize("was", TEXTS + CUT)
def test_what_was_shown_is_stored_as_it_was(was):
    assert _shown(was) != was or "nobody" in was
    assert _over(was, _shown(was)) == was


@pytest.mark.parametrize("was", TEXTS + CUT)
def test_a_second_reading_shows_the_same(was):
    """A session in front of a hub reads what the hub has read."""
    assert _shown(_shown(was)) == _shown(was)


@pytest.mark.parametrize("was", TEXTS)
def test_what_an_agent_adds_changes_nothing_else(was):
    """It is read as another text, so each name is looked for."""
    assert _over(was, _shown(was) + "\n\nA line that is new.") == was + "\n\nA line that is new."
    assert _over(was, "A line that is new.\n\n" + _shown(was)) == "A line that is new.\n\n" + was


@pytest.mark.parametrize("was", TEXTS + CUT)
def test_it_is_known_as_every_reader_shows_it(was):
    assert before.Before(mask.current(), was).shown == _shown(was)


CHANGES = [
    # One word, far from a name and beside one.
    ("Η ΜΑΡΙΑ και της Μαρίας το σπίτι", "και", "ή"),
    ("Είδα τη ΜΑΡΙΑ χτες", "χτες", "σήμερα"),
    ("Saw KOSTAS today", "today", "yesterday"),
    ("Saw KOSTAS today", "Saw", "Met"),
    ("deploy kostas-vren-prod at 5", "deploy", "stop"),
    # A name before, between and behind those that are there.
    ("KOSTAS and kostas.", "KOSTAS and", "KOSTAS, Eve and"),
    ("The KOSTAS meeting. The kostas call.", "The KOSTAS meeting. ", ""),
    ("call KOSTAS ok. meet kostas ok.", " meet kostas ok.", ""),
    ("Μίλησα με τη Μαρία για το σπίτι της Μαρίας. Μετά πήγα.", " για το σπίτι της Μαρίας", ""),
    # Lines.
    ("- KOSTAS: 1\n- kostas: 2\n- Kostas: 3\n", "- KOSTAS: 1\n", ""),
    ("- KOSTAS: 1\n- kostas: 2\n- Kostas: 3\n", "- kostas: 2\n", ""),
    ("- KOSTAS: 1\n- kostas: 2\n- Kostas: 3\n", "- kostas: 2\n", "- Eve: 7\n- kostas: 4\n"),
    ("- KOSTAS\n- kostas\n- Kostas\n", "", "- Eve\n"),
    ("# One\nby KOSTAS\n# Two\nby kostas\n", "# One", "# First"),
    ("| KOSTAS | 1 |\n| kostas | 2 |\n| Kostas | 3 |", "| 2 |", "| 5 |"),
    # The home folder.
    ("In /srv/zoe/shop for ~5 days", "5", "6"),
    ("cd /srv/zoe && ls", "ls", "pwd"),
    ("see /srv/zoe/a.md, /srv/zoe/b.md.", "see", "read"),
]


@pytest.mark.parametrize("was, old, new", CHANGES)
def test_one_change_leaves_the_other_words(was, old, new):
    """The same change, made in what is stored and in what was shown of it."""
    assert was.count(old) == 1 or not old
    assert _over(was, _shown(was).replace(_shown(old) if old else "", new, 1)) == was.replace(
        old, new, 1
    )


@pytest.mark.parametrize(
    "was, text, stored",
    [
        # Two lines in another order, and one of them twice.
        (
            "To KOSTAS a lamp.\nFrom kostas two keys.",
            "From [PERSON_1.2] two keys.\nTo [PERSON_1.2] a lamp.",
            "From kostas two keys.\nTo KOSTAS a lamp.",
        ),
        ("To KOSTAS a lamp.", "To [PERSON_1.2] a lamp.\n" * 2, "To KOSTAS a lamp.\n" * 2),
        # White space is not what tells where it stood.
        ("To  KOSTAS\ta lamp.", "To [PERSON_1.2] a lamp.", "To KOSTAS a lamp."),
        # One same word is enough where no other one is known to be it.
        ("we met KOSTAS today", "They met [PERSON_1.2] then", "They met KOSTAS then"),
        ("we met KOSTAS today", "we met [PERSON_1.2] today. They met [PERSON_1.2] then", "we met KOSTAS today. They met Kostas then"),
        ("so met KOSTAS. or met kostas.", "I met [PERSON_1.2] - you met [PERSON_1.2] -", "I met KOSTAS - you met kostas -"),
        ("To KOSTAS a\r\nlamp.", "To [PERSON_1.2] a\nlamp.", "To KOSTAS a\nlamp."),
        ("kostas\n\nlamp\nKOSTAS\n\nkey", "New\n[PERSON_1.2]\nkey", "New\nKOSTAS\nkey"),
        # The end of a text is the end of a line.
        ("kostas lamp\nKOSTAS", "[PERSON_1.2]\nA new line", "KOSTAS\nA new line"),
        # Two lines that are the same are told apart by the next one.
        ("- kostas has it\none\n- KOSTAS has it\ntwo", "- [PERSON_1.2] has it\ntwo", "- KOSTAS has it\ntwo"),
        # Two same words are enough where it stands already, and one is not.
        ("old the KOSTAS key now", "old the [PERSON_1.2] key now\nred the [PERSON_1.2] key blue", "old the KOSTAS key now\nred the KOSTAS key blue"),
    ],
)  # fmt: skip
def test_words_are_found_where_their_text_went(was, text, stored):
    assert _over(was, text) == stored


@pytest.mark.parametrize(
    "was, text, stored",
    [
        ("Nothing of it.", "Ask [PERSON_1] and [PERSON_2.2].", "Ask Kostas Vren and Μαρία."),
        # The same stand-in in a text with nothing else of the old one.
        ("η κόρη της ΜΑΡΙΑΣ ήρθε", "Μια νέα πρόταση για [PERSON_2.2] εδώ", "Μια νέα πρόταση για Μαρία εδώ"),
        ("ο Κώστας και ΜΑΡΙΑΣ φίλοι", "Έφυγε [PERSON_2.2] μαζί", "Έφυγε Μαρία μαζί"),
        ("the KOSTAS lamp", "the [PERSON_1.2] lamp, and of [PERSON_1.2]", "the KOSTAS lamp, and of Kostas"),
        ("the KOSTAS lamp", "the [PERSON_1] lamp", "the Kostas Vren lamp"),  # another form of it
    ],
)  # fmt: skip
def test_one_that_is_new_is_opened_from_the_list(was, text, stored):
    assert _over(was, text) == stored


@pytest.mark.parametrize(
    "was, text, stored",
    [
        ("In /srv/zoe/shop, for a day.", "Look into ~/shop.", "Look into /srv/zoe/shop."),
        ("In /srv/zoe/shop, for a day.", "In ~/shop, for ~5 days.", "In /srv/zoe/shop, for ~5 days."),
        ("In /srv/zoe/shop, for a day.", "In ~/store, for a day.", "In ~/store, for a day."),
        ("In ~/shop and /srv/zoe/inn", "In ~/shop or ~/inn", "In ~/shop or /srv/zoe/inn"),
        ("In ~/shop and by /srv/zoe/shop", "In ~/shop or by ~/shop", "In ~/shop or by /srv/zoe/shop"),
        ("go to /srv/zoe now", "It costs ~ 5", "It costs ~ 5"),
        ("- /srv/zoe", "- ~ 5 days", "- ~ 5 days"),  # a path says more than the start of a line
        ("go to /srv/zoe now", "go to ~ then", "go to /srv/zoe then"),
        ("go to /srv/zoe/shop", "go to x~/shop", "go to x~/shop"),  # it would be shown
        ("/srv/zoe/kostas/a.md is old", "~/[PERSON_1.2]/a.md is new", "/srv/zoe/kostas/a.md is new"),
    ],
)  # fmt: skip
def test_a_tilde_is_the_home_folder_before_the_same_path(was, text, stored):
    assert _over(was, text) == stored


# ── And nothing else is ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "was, text, stored, kept",
    [
        ("Ask KOSTAS in a day.", "Ask x[PERSON_1.2]y in a day.", "Ask x[PERSON_1.2]y in a day.", 1),
        ("Ask KOSTAS in a day.", "Ask [PERSON_1.2]2 in a day.", "Ask [PERSON_1.2]2 in a day.", 1),
        ("Ask KOSTAS in a day.", "Ask &#65;[PERSON_1.2] in a day.", "Ask &#65;[PERSON_1.2] in a day.", 1),
        ("a literal [PERSON_1] here", "a literal [PERSON_1] there", "a literal [PERSON_1] there", 1),
        ("by KOSTAS and of [PERSON_1.2]", "by [PERSON_1.2] or of [PERSON_1.2]", "by KOSTAS or of [PERSON_1.2]", 1),
        ("by KOSTAS", "by [PERSON_1.2], not [PERSON_4]", "by KOSTAS, not [PERSON_4]", 1),
        ("by KOSTAS", "by [PERSON_1.2], not http://a:[EMAIL_1]/", "by KOSTAS, not http://a:[EMAIL_1]/", 1),
        # In quotes, as in an error, this is a user and a password.
        ("by KOSTAS", "by [PERSON_1.2] in C:\\[EMAIL_1]", "by KOSTAS in C:\\[EMAIL_1]", 1),
        ("by keeper@vren_example", "by C:\\[EMAIL_1]", "by C:\\[EMAIL_1]", 1),
        ("go to /srv/zoe/shop", "go to x~/shop", "go to x~/shop", 0),  # nobody takes it for a name
        # It is beside a letter that is an escape. As it was stored it stays, also behind a line break,
        # which is a letter in quotes.
        ("a KOSTAS key", "a [PERSON_1.2]%CE%91 key", "a [PERSON_1.2]%CE%91 key", 1),
        ("a KOSTAS%CE%91 key", "a\n[PERSON_1.2]%CE%91 key", "a\n[PERSON_1.2]%CE%91 key", 1),
        ("a\nKOSTAS%CE%91 key", "a\n[PERSON_1.2]%CE%91 key or two", "a\nKOSTAS%CE%91 key or two", 0),
        ("by KOSTAS", "by [PERSON_1.2], not [RFC_3]", "by KOSTAS, not [RFC_3]", 0),
        ("the KEEPER@vren.example id", "the http://a:[EMAIL_1]/ id", None, 1),  # its first part is a password
    ],
)  # fmt: skip
def test_what_would_be_shown_stays_and_is_said(was, text, stored, kept):
    way = _way(was)
    out = way.of({"drawer_id": "d", "content": text})["content"]
    assert out == (text if stored is None else stored)
    assert len(way.kept) == kept


def test_a_name_that_was_cut_is_whole_where_more_comes_behind_it():
    was = "the last is Kostas Vr"
    assert _shown(was) == "the last is [PERSON_1]"
    assert _over(was, "the very last is [PERSON_1]") == "the very last is Kostas Vr"
    assert _over(was, "the last is [PERSON_1] of them") == "the last is Kostas Vren of them"
    was = "ren has the keys"
    assert _over(was, "[PERSON_1] has the lamp") == "ren has the lamp"
    assert _over(was, "[PERSON_1], has the keys") == "ren, has the keys"
    assert _over(was, "Now [PERSON_1] has the keys") == "Now Kostas Vren has the keys"


WHOLE = {
    "PERSON_1": ("Kostas Vren",),
    "PERSON_2": ("Μαρία Λανάρη",),
    "PERSON_3": ("Κώστας Βρεν",),
    "HOST_1": ("harbour-box", "85.72.14.9"),
}


@pytest.mark.parametrize(
    "was, shown",
    [
        ("We walked down to the harbour", "We walked down to the [HOST_1]"),
        ("The keys are with Kostas", "The keys are with [PERSON_1]"),
        ("The keys are with KOSTAS", "The keys are with [PERSON_1]"),
        ("Το είπε η Μαρία", "Το είπε η [PERSON_2]"),
        ("Το είπε η Μαρίας", "Το είπε η [PERSON_2]"),  # in another case
        ("Μίλησα με τον Κώστα", "Μίλησα με τον [PERSON_3]"),  # and one that is shorter
    ],
)  # fmt: skip
def test_a_word_that_is_also_the_start_of_a_name_stays_where_more_comes_behind_it(cfg, was, shown):
    """It was not cut, so nothing says that it was the name."""
    entries.save(WHOLE)
    assert _shown(was) == shown
    way = _way(was)
    text = way.of({"drawer_id": "d", "content": shown + ". Then we went home."})["content"]
    assert text == was + ". Then we went home." and not way.kept
    assert _over(was, "Late. " + shown) == "Late. " + was


@pytest.mark.parametrize(
    "was, shown",
    [
        ("box of nails on the shelf", "[HOST_1] of nails on the shelf"),
        ("Vren is also the name of a street", "[PERSON_1] is also the name of a street"),
        ("Λανάρη λέγεται", "[PERSON_2] λέγεται"),
    ],
)  # fmt: skip
def test_and_one_that_is_the_end_of_a_name_where_more_comes_before_it(cfg, was, shown):
    entries.save(WHOLE)
    assert _shown(was) == shown
    way = _way(was)
    text = way.of({"drawer_id": "d", "content": "For later. " + shown})["content"]
    assert text == "For later. " + was and not way.kept


@pytest.mark.parametrize(
    "was, text, stored",
    [
        # Cut inside a word, or inside an address, where every number looks whole.
        ("it is Kostas Vr", "it is [PERSON_1] now", "it is Kostas Vren now"),
        ("it is Kost", "it is [PERSON_1] now", "it is Kostas Vren now"),
        ("ren has it", "So [PERSON_1] has it", "So Kostas Vren has it"),
        ("the box is 85.72.14", "the box is [HOST_1.2] now", "the box is 85.72.14.9 now"),
        # A word that stays where it was, and one that comes beside the rest of the name.
        ("it is with Kostas", "it was with [PERSON_1]", "it was with Kostas"),
        ("it is with Kostas", "it is with [PERSON_1] Vren", "it is with Kostas Vren"),
    ],
)
def test_what_was_cut_is_still_the_whole_name(cfg, was, text, stored):
    entries.save(WHOLE)
    assert _over(was, text) == stored


def test_such_a_word_is_not_put_back_where_it_would_be_a_part_of_another(cfg):
    entries.save(WHOLE)
    way = _way("it is with Kostas")
    text = "it is with [PERSON_1]s"
    assert way.of({"drawer_id": "d", "content": text})["content"] == text
    assert list(way.kept) == ["[PERSON_1]"]


def test_a_new_name_that_ends_as_another_begins_is_opened(cfg):
    """As in any text, whatever else there is in this one."""
    entries.save({**LIST, "PERSON_5": ("Anna Maria Kostas Lamp",)})
    text = "by [PERSON_1.2] here\nAsk Anna Maria [PERSON_1.2]"
    assert _over("by KOSTAS here", text) == "by KOSTAS here\nAsk Anna Maria Kostas"
    # But not where it would be taken for a secret in quotes.
    entries.save({**LIST, "PERSON_5": ("C:\\keeper@vren.example Lamp",)})
    text = "by [PERSON_1.2] here\nAsk C:\\[EMAIL_1]"
    assert _over("by KOSTAS here", text) == "by KOSTAS here\nAsk C:\\[EMAIL_1]"


def test_what_was_put_back_is_not_said_in_the_answer():
    way = _way("by KOSTAS_VREN in /srv/zoe/a")
    way.of({"drawer_id": "d", "content": "by [PERSON_1] and [PERSON_2] in ~/a"})
    assert set(way.opened) == {("[PERSON_1]", "KOSTAS_VREN"), ("[PERSON_2]", "Μαρία Λανάρη")}
    way = _way("by KOSTAS_VREN in /srv/zoe/a")
    way.of({"drawer_id": "d", "content": "by [PERSON_1] in ~/a"})
    assert set(way.opened) == {("[PERSON_1]", "KOSTAS_VREN")}


def _token(seed=5):
    letters = random.Random(seed).choices("abcdefghkmnpqrstuvwxyz0123456789", k=36)
    return "gh" + "p_" + "".join(letters)


def test_a_secret_that_was_stored_stays_out():
    token = _token()
    was = f"KOSTAS pasted {token} for kostas"
    shown = _shown(was)
    assert token not in shown
    for text in (shown, shown + " again"):
        out = _over(was, text)
        assert token not in out
        assert out.startswith("KOSTAS pasted [redacted ")
        assert " for kostas" in out


@pytest.mark.parametrize("key", [None, "not a key"])
def test_a_secret_is_beside_a_name_as_it_was_shown(cfg, key):
    if key:
        (cfg.folder / "redaction.key").write_text(key)
    was = f"{_token(1)} KOSTAS {_token(2)}"
    shown = _shown(was)
    assert _over(was, "x " + shown + " y") == "x " + shown.replace("[PERSON_1.2]", "KOSTAS") + " y"


# ── Names with a mark, and ids ───────────────────────────────────────────

ID = "drawer_kostas_vren_notes_0a1b2c3d4e5f60718293a4b5"
OTHER_ID = "drawer_kostas-vren_notes_1a1b2c3d4e5f60718293a4b5"


def _with_ids(was):
    def ids(endings=None):
        return [one for one in (ID, OTHER_ID) if not endings or one.endswith(tuple(endings))]

    return _way(was, lambda: SimpleNamespace(text=lambda drawer: was, names=list, ids=ids))


@pytest.mark.parametrize(
    "was, text, stored",
    [
        (f"see {ID} first", "see {0} last", f"see {ID} last"),
        # It was not written as the id is, and nobody changed it.
        (f"see {ID.replace('kostas_vren', 'Kostas_Vren')} first", "see {0} last", None),
        # Another one in its place is looked for.
        (f"see {ID.replace('kostas_vren', 'Kostas_Vren')} first", "see {1} first", f"see {OTHER_ID} first"),
        ("nothing", "see {0} and {1}", f"see {ID} and {OTHER_ID}"),
    ],
)  # fmt: skip
def test_an_id_in_the_text(was, text, stored):
    given = text.format(_shown(ID), _shown(OTHER_ID))
    out = _with_ids(was).of({"drawer_id": "d", "content": given})["content"]
    assert out == (stored or was.replace("first", "last"))


# ── The drawer ───────────────────────────────────────────────────────────


def test_the_drawer_is_the_one_whose_id_was_opened():
    """The order of the arguments does not matter."""
    asked = []

    def text(drawer):
        asked.append(drawer)
        return "by KOSTAS"

    there = SimpleNamespace(text=text, names=list, ids=lambda endings=None: [ID])
    given = {"content": "by [PERSON_1.2]", "room": "a", "drawer_id": _shown(ID)}
    out = _way("", lambda: there).of(given)
    assert list(out) == list(given)
    assert out == {"content": "by KOSTAS", "room": "a", "drawer_id": ID}
    assert asked == [ID]


@pytest.mark.parametrize("text", ["a text without one", "an [RFC_3] and [x]"])
def test_a_text_with_nothing_hidden_reads_no_drawer(text):
    def stored():
        raise AssertionError("read")

    given = {"drawer_id": "d", "content": text}
    assert _way("", stored).of(given) is given


def test_a_drawer_that_is_not_there_has_no_words():
    """The tool says so, and until then it is a text like any other."""
    assert _over(None, "by [PERSON_1] in ~/a") == "by Kostas Vren in ~/a"
    for given in ({}, {"drawer_id": 5}):  # nothing that a drawer could be looked for by
        way = _way("", lambda: SimpleNamespace(text=str.lower, names=list, ids=list))
        assert way.of({**given, "content": "by [PERSON_1]"})["content"] == "by Kostas Vren"


@pytest.mark.parametrize("text", ["by [PERSON_1]", "in ~/a"])
def test_a_drawer_that_cannot_be_read_stops_the_call(text):
    def broken(drawer):
        raise OSError("disk of Kostas")

    for stored in (lambda: SimpleNamespace(text=broken), None):
        way = reveal.Arguments({"id": "drawer_id", "over": "content"}, True, None, stored)
        with pytest.raises(reveal.NotOpened) as why:
            way.of({"drawer_id": "d", "content": text})
        assert "'content'" in str(why.value) and "Kostas" not in str(why.value)


def test_a_list_that_cannot_be_used_stops_the_call(cfg):
    (cfg.folder / "personal.json").write_text("{")
    with pytest.raises(StandInRefused):
        validate_tool_arguments(
            "mempalace_update_drawer", {"drawer_id": "d", "content": "[PERSON_1]"}
        )


# ── Time ─────────────────────────────────────────────────────────────────


def _took(was, text):
    """Of this process, for others can run beside it."""
    times = []
    for _ in range(3):
        begins = time.process_time()
        _over(was, text)
        times.append(time.process_time() - begins)
    return min(times)


LONG = [
    ("KOSTAS and kostas_vren in /srv/zoe/shop, by Μαρίας. ", "[PERSON_9] "),
    ("KOSTAS\n", ""),
    ("KOSTAS ", "x "),
    ("/srv/zoe ~ ", ""),
    ("~", "/srv/zoe "),
]


@pytest.mark.parametrize("line, first", LONG, ids=range(len(LONG)))
def test_a_long_text_takes_no_longer_than_its_length(line, first):
    def texts(length):
        was = first + line * (length // len(line))
        return was, "New. " + _shown(was).replace("and", "or", 1) + " More."

    short, long = (_took(*texts(length)) for length in (25_000, 100_000))
    assert long < 4
    assert long < 8 * max(short, 0.01)


# ── Through the tools ────────────────────────────────────────────────────


@pytest.fixture
def served(cfg, monkeypatch):
    (cfg.folder / "config.json").write_text(json.dumps({"palace_path": str(cfg.palace)}))
    home = cfg.palace.parent / "zoe"  # the locks of a writer are in it
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    kg = _serve(monkeypatch, cfg.palace.parent)
    yield cfg.palace
    _close(kg)
    mcp_server.tool_reconnect()


def _said(answer):
    return json.loads(answer["result"]["content"][0]["text"])


def _rows():
    found = mcp_server._get_collection().get(include=["documents", "metadatas"])
    return dict(zip(found["ids"], found["documents"]))


def _fill(*texts, **meta):
    """Stored as they are, each in a drawer of its own."""
    col = mcp_server._get_collection(create=True)
    ids = [f"drawer_shop_general_{n:024x}" for n in range(len(texts))]
    metas = [{"wing": "shop", "room": "general", "chunk_index": 0, **meta} for _ in texts]
    col.upsert(ids=ids, documents=list(texts), metadatas=metas)
    return ids


def _light(tool, given):
    action = {"mempalace_update_drawer": ("palace_exec", "action", "update_drawer")}
    action["mempalace_get_drawer"] = ("palace_query", "target", "drawer")
    action["mempalace_diary_read"] = ("palace_query", "target", "diary_read")
    name, key, said = action[tool]
    return _call(name, {key: said, **given}, light.dispatch_light_stdio_request)


@pytest.mark.parametrize("ask", [_call, _light], ids=["full", "light"])
def test_what_every_drawer_shows_can_be_written_back(served, ask):
    home = str(served.parent / "zo")
    texts = [text.replace("/srv/zo", home) for text in TEXTS + CUT]
    ids = _fill(*texts)
    for drawer in ids:
        shown = _said(ask("mempalace_get_drawer", {"drawer_id": drawer}))["content"]
        answer = _said(ask("mempalace_update_drawer", {"drawer_id": drawer, "content": shown}))
        assert answer["success"] is True, answer
    assert list(_rows().values()) == texts


# Two words of a text that are no name there, as the list has them with a "-". An answer hides them
# where a tool says them of what it was given.
NO_NAME = "The Harbour Box stands by harbour-box, and xharbour_boxy too"
NO_NAME_SHOWN = "The Harbour Box stands by [HOST_1], and xharbour_boxy too"


def _in_a_wing_with_a_name(text=NO_NAME, **meta):
    """A drawer with a name in its id, which a call that gives the id opens."""
    col = mcp_server._get_collection(create=True)
    made = {"wing": "harbour-box", "room": "general", "chunk_index": 0, **meta}
    col.upsert(ids=[f"drawer_harbour-box_general_{1:024x}"], documents=[text], metadatas=[made])
    (listed,) = _said(_call("mempalace_list_drawers", {}))["drawers"]
    assert listed["drawer_id"].startswith("drawer_[HOST_1]_general_")
    return listed["drawer_id"]


READERS = {
    "by its id": lambda drawer: _said(_call("mempalace_get_drawer", {"drawer_id": drawer})),
    "with others": lambda drawer: _said(_call("mempalace_get_drawers", {"drawer_ids": [drawer]}))[
        "results"
    ][0],
    "light": lambda drawer: _said(_light("mempalace_get_drawer", {"drawer_id": drawer})),
    "in a wing": lambda drawer: _said(
        _call("mempalace_list_drawers", {"wing": "[HOST_1]", "include_content": True})
    )["drawers"][0],
    "in the diary": lambda drawer: _said(
        _call("mempalace_diary_read", {"agent_name": "bob", "wing": "[HOST_1]"})
    )["entries"][0],
}


@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_drawer_shows_the_same_text_whatever_the_call_opened(served, read):
    drawer = _in_a_wing_with_a_name(room="diary", agent="bob")
    shown = read(drawer)["content"]
    assert shown == NO_NAME_SHOWN == _shown(NO_NAME)
    for text, stored in ((shown, NO_NAME), (shown + "\nA line.", NO_NAME + "\nA line.")):
        _call("mempalace_update_drawer", {"drawer_id": drawer, "content": text})
        assert list(_rows().values()) == [stored]


# ── And so does the first part of a long one ─────────────────────────────

LONG = f"ren saw it. {NO_NAME}" + ", beside a lamp" * 500
LONG_SHOWN = f"[PERSON_1] saw it. {NO_NAME_SHOWN}, beside a lamp, beside"


def _of_a_list(drawer, palace):
    asked = {"wing": "[HOST_1]", "include_content": True}
    return _said(_call("mempalace_list_drawers", asked))["drawers"][0]["content_preview"]


def _of_a_duplicate(drawer, palace):
    asked = {"content": f"[HOST_1] {LONG[:300]}", "threshold": 0.0}
    return _said(_call("mempalace_check_duplicate", asked))["matches"][0]["content"]


def _behind_a_tunnel(drawer, palace):
    made = {"wing": "[HOST_1]", "room": "door", "content": "A plain note."}
    assert _said(_call("mempalace_add_drawer", made))["success"]
    ends = {"source_wing": "[HOST_1]", "source_room": "door", "target_wing": "[HOST_1]"}
    ends.update(target_room="lamps", target_drawer_id=drawer)
    assert "error" not in _said(_call("mempalace_create_tunnel", ends))
    asked = {"wing": "[HOST_1]", "room": "door"}
    return _said(_call("mempalace_follow_tunnels", asked))[0]["drawer_preview"]


def _found(palace, field):
    """What a search gives of the closet of a file, and of the drawers beside the one it found."""
    meta = {"wing": "harbour_box", "room": "lamps", "source_file": "/srv/lamp.md"}
    texts = ["a lantern of brass", LONG, LONG]
    ids = [f"drawer_harbour-box_general_{n + 2:024x}" for n in range(3)]
    metas = [{**meta, "chunk_index": n} for n in (1, 0, 2)]
    mcp_server._get_collection(create=True).upsert(ids=ids, documents=texts, metadatas=metas)
    closets = get_closets_collection(str(palace), create=True)
    closets.upsert(ids=["closet_1"], documents=[f"{LONG}, a lantern of brass"], metadatas=[meta])
    asked = {"query": "a lantern of brass", "wing": "[HOST_1]", "limit": 5}
    hits = _said(_call("mempalace_search", asked))["results"]
    (hit,) = [hit for hit in hits if hit["text"] == texts[0]]
    return hit[field]


PREVIEWS = {
    "in a list": (_of_a_list, 200),
    "of a duplicate": (_of_a_duplicate, 200),
    "behind a tunnel": (_behind_a_tunnel, 300),
    "of a closet": (lambda drawer, palace: _found(palace, "closet_preview"), 200),
    "beside a result": (lambda drawer, palace: _found(palace, "context"), 10_000),
}


@pytest.mark.parametrize("show, length", PREVIEWS.values(), ids=PREVIEWS)
def test_a_preview_shows_what_the_drawer_shows(served, show, length):
    """Its first words are those of a drawer, where a part of a name is hidden too."""
    shown = show(_in_a_wing_with_a_name(LONG, wing="harbour_box", room="lamps"), served)
    assert shown.startswith(LONG_SHOWN) and len(shown) < length + 150


def test_its_bytes_are_those_of_that_text(served):
    drawer = _in_a_wing_with_a_name(source_encoding="windows-1252")
    asked = {"drawer_id": drawer, "include_source_bytes": True}
    said = _said(_call("mempalace_get_drawer", asked))
    assert said["content"] == NO_NAME_SHOWN
    assert base64.b64decode(said["source_bytes_base64"]).decode("windows-1252") == NO_NAME_SHOWN


def test_what_a_tool_says_of_its_arguments_still_hides_them():
    with gates.one_call() as call:
        gates.reveal_arguments("mempalace_add_drawer", {"content": "[HOST_1]"}, {"text": "content"})
        assert call.opened is not None
        said = gates.output_value({"drawer_id": "d", "content": NO_NAME, "error": NO_NAME})
    assert said["content"] == NO_NAME_SHOWN
    assert said["error"] == "The [HOST_1] stands by [HOST_1], and x[HOST_1]y too"


def test_a_drawer_in_many_pieces_is_written_back_as_a_whole(served):
    """A piece ends in the middle of a name."""
    text = "w" * 792 + " KOSTAS VREN and kostas_vren, " + "a lamp " * 100 + "of Μαρίας here"
    given = {"wing": "shop", "room": "general", "content": text}
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        made = _said(_call("mempalace_add_drawer", given))
    drawer = made["drawer_id"]
    stored = _rows()
    assert len(stored) > 1
    shown = _said(_call("mempalace_get_drawer", {"drawer_id": drawer}))["content"]
    assert "[PERSON_1]" in shown and "KOSTAS" not in shown
    _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown})
    assert "".join(_rows().values()) == text and _rows().keys() == stored.keys()
    changed = shown.replace("a lamp of", "a key of")
    _call("mempalace_update_drawer", {"drawer_id": drawer, "content": changed})
    assert "".join(_rows().values()) == text.replace("a lamp of", "a key of")
    # And so is one of its pieces, which begins or ends with a part of the name.
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        _call("mempalace_update_drawer", {"drawer_id": drawer, "content": text})
    assert _rows() == stored
    for piece, was in stored.items():
        shown = _said(_call("mempalace_get_drawer", {"drawer_id": piece}))["content"]
        _call("mempalace_update_drawer", {"drawer_id": piece, "content": shown})
        assert was in _rows().values()


@pytest.mark.parametrize("ask", [_call, _light], ids=["full", "light"])
def test_a_long_entry_of_the_diary_shows_no_part_of_a_name(served, ask):
    """Each of its pieces is an entry there, and one of them ends in the middle of a name."""
    entry = "w" * 795 + " Kostas Vren met them. " + "a lamp " * 100
    given = {"agent_name": "bob", "entry": entry}
    assert _said(_call("mempalace_diary_write", given))["chunks"] == 2
    assert sorted(text[:8] for text in _rows().values()) == ["as Vren ", "w" * 8]
    said = _said(ask("mempalace_diary_read", {"agent_name": "bob"}))["entries"]
    shown = sorted(entry["content"] for entry in said)
    assert shown[0].startswith("[PERSON_1] met them.") and shown[1] == "w" * 795 + " [PERSON_1]"


def test_an_entry_with_a_stand_in_is_not_cut_in_the_name(served):
    given = {"agent_name": "bob", "entry": "w" * 795 + " [PERSON_1] met them. " + "a lamp " * 100}
    assert _said(_call("mempalace_diary_write", given))["chunks"] == 2
    assert sorted(text[:12] for text in _rows().values()) == ["Kostas Vren ", "w" * 12]


def test_the_answer_says_what_stayed_and_none_of_the_words(served):
    (drawer,) = _fill("KOSTAS_VREN has the key")
    given = {"drawer_id": drawer, "content": "[PERSON_1] has no key, nor x[PERSON_2]y"}
    answer = _call("mempalace_update_drawer", given)
    assert json.loads(answer["result"]["content"][-1]["text"])["kept_as_text"] == ["[PERSON_2]"]
    assert "vren" not in json.dumps(answer).lower()
    assert list(_rows().values()) == ["KOSTAS_VREN has no key, nor x[PERSON_2]y"]


def test_a_drawer_that_goes_to_another_wing_keeps_its_text(served):
    (drawer,) = _fill("KOSTAS has the key")
    given = {"drawer_id": drawer, "wing": "[PERSON_1]", "content": "[PERSON_1.2] has the key"}
    assert _said(_call("mempalace_update_drawer", given))["wing"] == "[PERSON_1]"
    assert list(_rows().values()) == ["KOSTAS has the key"]


def test_what_a_session_opened_is_not_opened_again(served):
    """The daemon runs the call as the session wrote it."""
    (drawer,) = _fill("KOSTAS has the key")
    given = {"drawer_id": drawer, "content": "[PERSON_1.2] has the key"}
    assert validate_tool_arguments("mempalace_update_drawer", given, True) == given


def test_with_names_shown_it_is_a_text_like_any_other(served, monkeypatch):
    (drawer,) = _fill("KOSTAS has the key")
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    given = {"drawer_id": drawer, "content": "[PERSON_1.2] has the key in ~/a"}
    _call("mempalace_update_drawer", given)
    assert list(_rows().values()) == ["[PERSON_1.2] has the key in ~/a"]


def test_a_drawer_of_another_backend_is_read(cfg, served, monkeypatch):
    path = served.parent / "exact"
    path.mkdir()
    config = {"palace_path": str(path), "backend": "sqlite_exact"}
    (cfg.folder / "config.json").write_text(json.dumps(config))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(path))
    monkeypatch.setattr(mcp_server, "_config", MempalaceConfig(config_dir=str(cfg.folder)))
    mcp_server.tool_reconnect()
    made = {"wing": "shop", "room": "general", "content": "KOSTAS has the key"}
    drawer = _said(_call("mempalace_add_drawer", made))["drawer_id"]
    assert list(_rows().values()) == ["KOSTAS has the key"]
    given = {"drawer_id": drawer, "content": "[PERSON_1.2] has the key\nand a lamp"}
    assert _said(_call("mempalace_update_drawer", given))["success"] is True
    assert list(_rows().values()) == ["KOSTAS has the key\nand a lamp"]


def test_a_drawer_that_is_not_in_the_palace_is_said_to_be_missing(served):
    _fill("KOSTAS has the key")
    given = {"drawer_id": "drawer_shop_general_none", "content": "[PERSON_1.2] has the lamp"}
    answer = _said(_call("mempalace_update_drawer", given))
    assert answer["success"] is False and "not found" in answer["error"]


@pytest.mark.parametrize(
    "text, shown, hidden",
    [
        ("caf\u00e9, and the last is Kostas Vr", "caf\u00e9, and the last is [PERSON_1]", True),
        ("ren took the caf\u00e9 lamp", "[PERSON_1] took the caf\u00e9 lamp", True),
        ("the caf\u00e9 of Kostas Vren is shut", "the caf\u00e9 of [PERSON_1] is shut", True),
        ("the caf\u00e9 is shut", "the caf\u00e9 is shut", False),
        ("caf\u00e9 is zoecodes/harbour-box", "caf\u00e9 is zoecodes/[HOST_1]", True),
    ],
)
def test_the_bytes_of_a_piece_are_those_of_what_is_shown(served, text, shown, hidden):
    """Nobody can read a name in base64 but the one who asked for it."""
    _fill(text, source_encoding="windows-1252")
    (drawer_id,) = _rows()
    asked = {"drawer_id": drawer_id, "include_source_bytes": True}
    drawer = _said(_call("mempalace_get_drawer", asked))
    assert drawer["content"] == shown
    assert base64.b64decode(drawer["source_bytes_base64"]).decode("windows-1252") == shown
    assert ("source_bytes_note" in drawer) is hidden
    if hidden:
        assert drawer["source_bytes_note"].startswith("personal data in the content is hidden")
