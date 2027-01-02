"""What an agent sees in place of a form of the personal list and of the home folder."""

from __future__ import annotations

import json
import random
import re
import time

import pytest
from _old_palace import LISTED, NAMED, names_in

from mempalace.personal import mask, names
from mempalace.personal.listed import Listed

LIST = {
    "PERSON_1": ("Μαρία Λανάρη", "Μαρία", "Maria Lanari"),
    "PERSON_2": ("Kostas Vren", "Kostas"),
    "PERSON_3": (),
    "PERSON_4": ("=Mark",),
    "USER_1": ("=zoeuser",),
    "ACCOUNT_1": ("zoecodes",),
    "HOST_1": ("85.72.14.9", "harbour-box"),
    "PHONE_1": ("+30 694 000 1234",),
}
HOME = "/home/zoeuser"


def over(entries=LIST, homes=(HOME,)):
    return mask.Mask(mask.Known(entries, Listed(entries), homes))


def shown(text, entries=LIST, homes=(HOME,), **how):
    return over(entries, homes).text(text, **how)


# ── A text ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, out",
    [
        ("ask Kostas Vren or Kostas", "ask [PERSON_2] or [PERSON_2.2]"),
        ("της Μαρίας Λανάρη", "της [PERSON_1]"),
        ("ssh zoeuser@85.72.14.9", "ssh [USER_1]@[HOST_1]"),
        ("in /home/zoeuser/shop/a.py", "in ~/shop/a.py"),
        ("file:///home/zoeuser/shop", "file://~/shop"),
        ("cd /home/zoeuser", "cd ~"),
        ("cd /home/zoeuser.", "cd ~."),
        (r"{\"cwd\": \"/home/zoeuser/shop\"}", r"{\"cwd\": \"~/shop\"}"),
        ("open?path=%2Fhome%2Fzoeuser%2Fshop", "open?path=~%2Fshop"),
        ("-home-zoeuser-shop", "-home-[USER_1]-shop"),
        ("a mark in the margin", "a mark in the margin"),
        ("", ""),
    ],
)  # fmt: skip
def test_a_value_is_shown_as_its_stand_in(text, out):
    assert shown(text) == out


def test_a_text_with_nothing_in_it_is_the_same_object():
    text = "".join(["a plain ", "note"])
    assert shown(text) is text


def test_what_is_hidden_is_counted():
    masked = over()
    masked.text("Kostas Vren, Kostas and /home/zoeuser/x")
    masked.text("nobody")
    assert masked.hidden == 3


@pytest.mark.parametrize(
    "kept",
    [
        "[PERSON_2]",
        "[PERSON_2.2]",
        "[PERSON_3]",  # it was somebody once
        "[redacted token hmac:12ab34cd]",
        "[redacted assignment]",
        "[redacted env KOSTAS_TOKEN]",
    ],
)
def test_a_stand_in_and_a_placeholder_are_left_as_they_are(kept):
    listed = {**LIST, "HOST_2": ("person", "token", "assignment")}
    assert shown(f"{kept}, {kept}", listed) == f"{kept}, {kept}"


@pytest.mark.parametrize(
    "text, out",
    [
        ("[redacted at the request of Kostas Vren]", "[redacted at the request of [PERSON_2]]"),
        ("[KOSTAS_1]", "[[PERSON_2.2]_1]"),  # no entry has that name, so it is a text
        ("[PERSON_2] Kostas", "[PERSON_2] [PERSON_2.2]"),
    ],
)
def test_what_only_looks_like_one_is_read(text, out):
    assert shown(text) == out


def test_a_second_pass_changes_nothing():
    rng = random.Random(7)
    words = [f for forms in LIST.values() for f in forms] + [
        *(
            "the",
            "harbour",
            "[PERSON_1]",
            "/home/zoeuser/a",
            "~",
            "/",
            ".",
            "\n",
            "%20",
            r"\n",
            "_",
        ),
        *("zoecodes/shop", "https://github.com/zoecodes/shop", "[redacted token]", "'", "[", "]"),
        *("zoecodes/", "zoecodes/my-"),
    ]
    for _ in range(2000):
        text = "".join(rng.choice(words) + rng.choice(["", " ", "-"]) for _ in range(6))
        once = shown(text)
        assert shown(once) == once, text


def test_a_root_folder_is_no_home():
    assert shown("/srv/a", homes=("/",)) == "/srv/a"


def test_the_home_folder_is_hidden_without_a_list():
    assert shown("/home/zoeuser/a by Kostas", {}) == "~/a by Kostas"


@pytest.mark.parametrize("text", ["/home/zoeuser2/a", "/srv/home/zoeuser/b", "/home/zoeuser.old/c"])
def test_another_folder_is_not_the_home_folder(text):
    assert shown(text, {}) == text


# ── Cuts ─────────────────────────────────────────────────────────────────

LINE = "then Μαρία Λανάρη met Kostas Vren at 85.72.14.9 in /home/zoeuser/shop, she said"


def _left(text, least=3):
    """The pieces of a value in ``text``: of a word ``least`` letters, of an address two numbers."""
    values = ("Λανάρη", "Μαρία", "Kostas", "Vren", "zoeuser")
    pieces = {v[i : i + least] for v in values for i in range(len(v) - least + 1)}
    pieces |= {"85.72", "72.14", "14.9"}
    return sorted(p for p in pieces if p in text)


@pytest.mark.parametrize("length", range(len(LINE) + 1))
def test_a_cut_shows_a_whole_stand_in_or_none(length):
    first, last = over().first(LINE, length), over().last(LINE, length)
    for part in (first, last):
        assert _left(part) == []
        assert not re.search(r"\[[A-Z_0-9.]*\Z|\A[A-Z_0-9.]*\]", part)
    assert shown(LINE).startswith(first) and shown(LINE).endswith(last)


def test_what_is_outside_the_part_is_not_counted():
    masked = over()
    assert masked.first(LINE, 8) == "then [PERSON_1]"
    assert masked.hidden == 1
    masked = over()
    assert masked.last(LINE, 10) == ", she said"
    assert masked.hidden == 0


# ── The edges of a piece ─────────────────────────────────────────────────


@pytest.mark.parametrize("length", range(len(LINE) + 1))
def test_a_piece_of_a_text_shows_no_part_of_a_value(length):
    """A stored chunk ends where the text was cut, and the next one begins there."""
    for part in (LINE[:length], LINE[length:]):
        for spaced in (part, part.strip()):
            assert _left(shown(spaced, piece=True)) == [], spaced


@pytest.mark.parametrize(
    "text, out",
    [
        # the end of a piece
        ("she met Kostas Vr", "she met [PERSON_2]"),
        ("she met Kos", "she met [PERSON_2]"),
        ("she met Ko", "she met Ko"),
        ("at 85.72.", "at [HOST_1]"),
        ("at 85.72", "at [HOST_1]"),
        ("at 85", "at 85"),
        ("on harb", "on [HOST_1.2]"),
        ("on harbour-", "on [HOST_1.2]"),
        ("on harbour_", "on [HOST_1.2]"),
        ("at 85-72-", "at [HOST_1]"),
        ("by maria_", "by [PERSON_1.3]"),
        ("της Μαρίας Λαν", "της [PERSON_1]"),
        ("by Maria Lan", "by [PERSON_1.3]"),
        ("call +30 694", "call +[PHONE_1]"),
        ("in /home/zo", "in ~"),
        ("in /home/", "in /home/"),
        ("in /home", "in /home"),
        # the start of one
        ("ren said so", "[PERSON_2] said so"),
        ("en said so", "en said so"),
        ("tas Vren said so", "[PERSON_2] said so"),
        ("νάρης είπε", "[PERSON_1] είπε"),
        ("14.9 answers", "[HOST_1] answers"),
        (".14.9 answers", "[HOST_1] answers"),
        ("9 answers", "9 answers"),
        ("box answers", "[HOST_1.2] answers"),
        ("-box answers", "[HOST_1.2] answers"),
        ("_box answers", "[HOST_1.2] answers"),
        ("000 1234 rings", "[PHONE_1] rings"),
        ("user/shop/a.py", "~/shop/a.py"),
        ("ome/zoeuser/shop", "~/shop"),
        ("/zoeuser/shop", "~/shop"),
        # neither
        ("the harb was full", "the harb was full"),
        ("their Vr", "their Vr"),
        ("hekos", "hekos"),
        ("renown", "renown"),
    ],
)
def test_the_edge_of_a_piece(text, out):
    assert shown(text, piece=True) == out


MAIL = {"EMAIL_1": ("pluvnik@zyrqof.example",), "PERSON_1": ("Kostas Vren",)}


@pytest.mark.parametrize(
    "text, out",
    [
        ("http://a:[redacted assignment]@zyrqof.example/", "http://a:[redacted assignment][EMAIL_1]/"),
        ("C:[redacted assignment]@zyrqof.example_x", "C:[redacted assignment][EMAIL_1]_x"),
        ("to pluvnik@[redacted custom] now", "to [EMAIL_1][redacted custom] now"),
        ("by Kostas.Vr[redacted custom]", "by [PERSON_1][redacted custom]"),
        ("[redacted code]vnik@zyrqof.example", "[redacted code][EMAIL_1]"),
        ("[redacted custom]ren, [redacted code]", "[redacted custom][PERSON_1], [redacted code]"),
        ("KEY=[redacted assignment] example, Kostas", None),
        ("Kostas [redacted assignment]; Kostas: [redacted custom]", None),
        ('"[redacted assignment]", "example"', None),
        ("[redacted assignment]/vren [redacted custom]:example", None),
        ("[redacted custom]en [redacted custom]", None),
        ("[redacted custom]\\nren", None),
    ],
)  # fmt: skip
def test_what_a_secret_took_a_part_of_is_hidden_whole(text, out):
    """A value of the list can be a password too, or end in one."""
    assert shown(text, MAIL) == (out or text)


def test_a_text_of_secrets_alone_is_read_in_little_time():
    text = "http://a:[redacted assignment]@zyrqof.example/" * 10_000
    started = time.perf_counter()
    assert "zyrqof" not in shown(text, MAIL)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("text", ["she met Kos", "ren said so", "in /home/zo", "14.9 answers"])
def test_the_end_of_a_whole_text_is_no_edge(text):
    assert shown(text) is text


@pytest.mark.parametrize(
    "text",
    [
        "on the Kot",  # as many letters as of a name, and not its
        "she asked (Kos)",
        "she asked Kos!",
        "(ren) said so",
        "in the harbour.",
        "in the harb_",
        "at 193",  # one number of an address says nothing
        "204 answers",
    ],
)
def test_what_is_no_edge(text):
    entries = {**LIST, "HOST_2": ("193.184.41.204",)}
    assert shown(text, entries, piece=True) == text


def test_both_edges_and_what_is_between_them():
    assert (
        shown("ren told Kostas of harb", piece=True) == "[PERSON_2] told [PERSON_2.2] of [HOST_1.2]"
    )


def test_an_edge_behind_an_escape():
    assert shown(r"end\nKost", piece=True) == r"end\n[PERSON_2]"
    assert shown("q=%CE%9C%CE%B1%CF%81", piece=True) == "q=[PERSON_1]"


def test_the_last_letter_of_a_greek_name_can_be_what_is_cut():
    entries = {"PERSON_1": ("Ξένια Δρακοζύγου",), "PERSON_2": ("Νίκου",)}
    assert shown("με την Ξένια Δρακοζύγο", entries, piece=True) == "με την [PERSON_1]"
    assert shown("του Νίκο", entries, piece=True) == "του [PERSON_2]"
    for other in ("της Νίκη", "Νίκη είπε", "του Νίκο."):
        assert shown(other, entries, piece=True) == other


@pytest.mark.parametrize("text", [NAMED, NAMED.casefold(), re.sub(r"(?<=\w) (?=\w)", "_", NAMED)])
def test_no_cut_of_a_text_leaves_four_letters_of_a_name(text):
    """A row of forms of every kind, cut at each place, seen from both sides."""
    masked = over({entry: tuple(forms) for entry, forms in LISTED.items()})
    for n in range(len(text) + 1):
        for piece in (text[:n], text[n:]):
            assert names_in(masked.text(piece, piece=True)) == [], piece


def test_an_edge_of_which_every_letter_is_written_as_six():
    name = "Papakonstantinou"
    written = "".join(f"\\u{ord(c):04x}" for c in name)
    entries = {"PERSON_1": (name,)}
    assert shown("by " + written[:-6], entries, piece=True) == "by [PERSON_1]"
    assert shown(written[6:] + " said", entries, piece=True) == "[PERSON_1] said"


def test_an_owner_at_the_edge_is_shown_as_anywhere_else():
    assert shown("zoecodes/shop", piece=True) == "zoecodes/shop"


@pytest.mark.parametrize("length", range(len(LINE) + 1))
def test_a_cut_piece(length):
    """A preview of a chunk: it is cut once more, and its first words are an edge."""
    assert (
        over().first("tas Vren and " + LINE, length + 12, piece=True).startswith("[PERSON_2] and")
    )
    assert over().last(LINE + " by Kosta", length + 9, piece=True).endswith("by [PERSON_2]")


# ── What the package wrote itself ─────────────────────────────────────────


def test_in_what_the_package_wrote_a_word_that_was_joined_is_a_name():
    """A wing or a file, where a form with "=" is found in every case as in a field."""
    text = "no wing mark_notes, a mark, and [PERSON_4]_notes"
    assert shown(text) == text
    assert shown(text, said=True) == "no wing [PERSON_4]_notes, a mark, and [PERSON_4]_notes"
    assert shown(r"no wing\nmark_notes", said=True) == r"no wing\n[PERSON_4]_notes"
    assert over().last(f"{text} mark_2", 6, said=True) == "[PERSON_4]_2"
    assert over().last("wing mark_2", 3, said=True) == "[PERSON_4]_2"


@pytest.mark.parametrize("key", ["output", "cli_output", "cli_error_output", "error", "hint"])
def test_such_a_field_is_read_so(key):
    assert value({key: "no wing mark_notes"}) == {key: "no wing [PERSON_4]_notes"}
    assert value({"content": "no wing mark_notes"}) == {"content": "no wing mark_notes"}


# ── An answer ────────────────────────────────────────────────────────────


def value(given, entries=LIST):
    return over(entries).value(given)


def bare(shown):
    """``shown`` without the mark that says which name it is."""
    return names.parted(shown)[0]


@pytest.mark.parametrize("key", sorted(mask.NAMES))
def test_a_name_is_found_however_the_tools_spelled_it(key):
    """A form with "=" is found in every case where a tool lowered it, and behind any mark."""
    assert bare(value({key: "mark"})[key]) == "[PERSON_4]"
    shown = value({key: ["mark", "kostas--vren"]})[key]
    assert list(map(bare, shown)) == ["[PERSON_4]", "[PERSON_2]"]


@pytest.mark.parametrize("key", ["wing", "room", "agent", "entity", "drawer_id", "subject"])
def test_an_old_id_without_its_apostrophe_is_a_name(key):
    entries = {"PERSON_1": ("Sean O'Brien",)}
    assert bare(value({key: "sean_obrien"}, entries)[key]) == "[PERSON_1]"


def test_another_text_is_read_as_a_text():
    given = {"body": "a mark", "source_file": "/srv/mark/a.md", "type": "mark.read"}
    assert value(given) is given


@pytest.mark.parametrize(
    "text, out",
    [
        ("zoecodes/harbour-box", "zoecodes/[HOST_1.2]"),
        ("zoecodes/harbour-box-notes.", "zoecodes/[HOST_1.2]-notes."),
        ("zoecodes/my-harbour-box, kostas", "zoecodes/my-[HOST_1.2], [PERSON_2.2]"),
        ("zoecodes/kostas-85.72.14.9", "zoecodes/[PERSON_2.2]-[HOST_1]"),
        ("github.com/zoecodes/zoecodes", "github.com/zoecodes/[ACCOUNT_1]"),
        ("zoecodes/harbour-box/src", "[ACCOUNT_1]/[HOST_1.2]/src"),
        ("zoecodes/my-harbour-box/src", "[ACCOUNT_1]/my-[HOST_1.2]/src"),
        ("zoecodes/Kostas Vren/src", "zoecodes/[PERSON_2]/src"),  # "zoecodes/Kostas" and more
        ("zoecodes/my-Kostas Vren-/src", "zoecodes/my-[PERSON_2]-/src"),
        ("zoecodes/[Kostas]", "[ACCOUNT_1]/[[PERSON_2.2]]"),
    ],
)
def test_the_name_of_a_repository_can_be_hidden_beside_its_owner(text, out):
    assert shown(text) == out
    assert shown(out) == out


def test_the_owner_of_a_repository_stays_in_the_graph():
    assert value({"object": "zoecodes/shop", "subject": "zoecodes"}) == {
        "object": "zoecodes/shop",
        "subject": "[ACCOUNT_1]",
    }


def test_the_names_of_wings_and_rooms_are_hidden_as_keys_too():
    given = {
        "wings": {"kostas": 2, "shop": 1},
        "taxonomy": {"kostas": {"Mark": 1, "general": 2}},
        "rooms_per_wing": {"shop": 3, "maria_lanari": 1},
    }
    assert value(given) == {
        "wings": {"[PERSON_2.2]": 2, "shop": 1},
        "taxonomy": {"[PERSON_2.2]": {"[PERSON_4]": 1, "general": 2}},
        "rooms_per_wing": {"shop": 3, "[PERSON_1.3]": 1},
    }


def test_a_field_of_an_answer_keeps_its_name():
    """A machine can be called "server", and an answer without that field is another answer."""
    named = {"HOST_1": ("server", "results", "general")}
    given = {"results": [{"server": "the server"}], "other server": 1}
    assert value(given, named) == {"results": [{"server": "the [HOST_1]"}], "other [HOST_1]": 1}
    # But a wing of that name is a name.
    assert value({"wings": {"server": 1, "general": 2}}, named) == {
        "wings": {"[HOST_1]": 1, "[HOST_1.3]": 2}
    }


KEYED = """
    by_source by_wing entity_conflicts passive_tunnel_rooms per_room per_wing
    preserved_by_source relationship_types rooms rooms_per_wing taxonomy unresolved_by_source
    wings
""".split()


@pytest.mark.parametrize("key", KEYED)
def test_a_wing_can_be_called_as_a_field_is(key):
    """What is under these has names for keys down to the last, and a record in a list has fields."""
    named = {"HOST_1": ("server",)}
    assert value({key: {"shop": {"server": 3}}}, named) == {key: {"shop": {"[HOST_1]": 3}}}
    fields = {key: {"shop": [{"server": 3}]}}
    assert value(fields, named) is fields


def test_two_keys_that_look_the_same_are_both_kept(monkeypatch):
    monkeypatch.setattr(names, "_made", lambda key, name: "~0000")
    given = {"wings": {"kostas-vren": 1, "Kostas_Vren": 2, "[PERSON_2]~0000 (2)": 3}}
    assert value(given) == {
        "wings": {"[PERSON_2]~0000": 1, "[PERSON_2]~0000 (3)": 2, "[PERSON_2]~0000 (2)": 3}
    }


PIECE = {"drawer_id": "d1", "wing": "shop"}


@pytest.mark.parametrize("key", sorted(mask.PIECES))
def test_the_text_of_a_drawer_has_edges(key):
    assert value({**PIECE, key: "so said Kos"}) == {**PIECE, key: "so said [PERSON_2]"}
    alone = {key: "so said Kos"}
    assert value(alone) is alone


def test_a_record_with_a_wing_and_a_room_is_a_drawer():
    given = {"wing": "shop", "room": "general", "text": "so said Kos"}
    assert value(given)["text"] == "so said [PERSON_2]"


def test_an_event_that_a_hub_cut_has_edges():
    """A hub that is older, or has its switch off, cuts the text before it is read here."""
    event = {"id": "e1", "room": "general", "body": "so said Kos"}
    assert value({**event, "body_truncated": True})["body"] == "so said [PERSON_2]"
    assert value(event) is event


def test_other_fields_of_a_drawer_have_none():
    given = {**PIECE, "label": "so said Kos", "metadata": {"text": "so said Kos"}}
    assert value(given) is given


def test_an_answer_with_nothing_to_hide_is_the_same_object():
    given = {"results": [{"text": "a note", "n": 1, "none": None}], "t": ("a", 2)}
    assert value(given) is given
    changed = value({**given, "by": "Kostas"})
    assert changed["results"] is given["results"] and changed["by"] == "[PERSON_2.2]"


def test_other_types_come_back_as_they_are():
    given = {"a": [1, 2.5, None, True, ("Kostas", 3)], 7: "Kostas"}
    assert value(given) == {"a": [1, 2.5, None, True, ("[PERSON_2.2]", 3)], 7: "[PERSON_2.2]"}
    assert value("Kostas") == "[PERSON_2.2]" and value(None) is None and value(4) == 4


def test_an_answer_is_json_before_and_after():
    given = {"text": 'a "Kostas" \\ \n \x1b[1mΜαρία\x1b[0m', "wing": "kostas"}
    assert json.loads(json.dumps(value(given))) == value(given)


# ── Time ─────────────────────────────────────────────────────────────────


def _many(n):
    rng = random.Random(3)
    letters = "abcdefghijklmnopqrstuvwxyz"
    word = lambda: "".join(rng.choice(letters) for _ in range(rng.randint(4, 9)))  # noqa: E731
    return {f"PERSON_{i}": (f"{word()} {word()}", word()) for i in range(1, n + 1)}


def test_the_time_follows_the_length():
    entries = _many(200)
    forms = [f for forms in entries.values() for f in forms]
    text = " ".join(
        random.Random(1).choice([*forms[:20], "harbour", "the", "/home/zoeuser/a", "lantern"])
        for _ in range(60_000)
    )
    known = mask.Known(entries, Listed(entries), (HOME,))
    times = []
    for part in (text[: len(text) // 4], text):
        began = time.perf_counter()
        mask.Mask(known).text(part, piece=True)
        times.append(time.perf_counter() - began)
    assert times[1] < 3 and times[1] < 12 * times[0] + 0.1


def test_many_short_texts_are_read_in_little_time():
    known = mask.Known(_many(200), Listed(_many(200)), (HOME,))
    began = time.perf_counter()
    for i in range(3_000):
        mask.Mask(known).text(f"a short note, number {i}", piece=True)
    assert time.perf_counter() - began < 2
