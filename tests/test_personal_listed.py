"""How a form of the personal list is found in a text, and what its stand-in opens to."""

from __future__ import annotations

import json
import random
import time
import unicodedata
import urllib.parse

import pytest

from mempalace.knowledge_graph import legacy_entity_id
from mempalace.personal.listed import Listed
from mempalace.personal.spans import widest

OWNER = {
    "PERSON_1": ("Μαρία Λανάρη", "Μαρία", "Λανάρη", "Maria Lanari"),
    "PERSON_2": ("Kostas Vren", "Kostas"),
    "PERSON_3": ("Νίκος",),
    "PERSON_4": ("=Mark",),
    "USER_1": ("=zoeuser",),
    "ACCOUNT_1": ("zoecodes",),
    "HOST_1": ("85.72.14.9", "harbour-box"),
}


def found(text, entries=OWNER, names=False):
    """What is found, as (the text there, the stand-in)."""
    hits = widest(Listed(entries).hits(text, names=names), len(text))
    return [(text[h.start : h.end], h.name) for h in hits]


def shown(text, entries=OWNER, names=False):
    out, at = [], 0
    for h in widest(Listed(entries).hits(text, names=names), len(text)):
        out += [text[at : h.start], f"[{h.name}]"]
        at = h.end
    return "".join(out) + text[at:]


# ── One form of every kind ───────────────────────────────────────────────

KINDS = [
    ("PERSON_1", "Sean O'Brien"),
    ("EMAIL_1", "zoe@lantern.example.gr"),
    ("HOST_1", "85.72.14.9"),
    ("HOST_2", "2a02:587:1::7"),
    ("MAC_1", "aa:bb:cc:dd:ee:ff"),
    ("PERSON_2", "Jean-Luc Picard"),
    ("TAILNET_1", "tail1a2b.ts.net"),
    ("PHONE_1", "+30 694 000 1234"),
    ("PERSON_3", "Μαρία-Ελένη"),
    ("CLIENT_1", "Vren & Sons"),
    ("CLIENT_2", "Lantern Inc."),
    ("ACCOUNT_1", "zoe+work"),
    ("ACCOUNT_2", "@harbourlight"),
    ("WALLET_1", "0x" + "ab12" * 10),
    ("PLACE_1", "Οδός Λεύκας 14, Πάτρα"),
]


@pytest.mark.parametrize("name, form", KINDS)
def test_a_form_of_every_kind_is_found_and_opens_as_it_was_written(name, form):
    everything = Listed({n: (f,) for n, f in KINDS})
    text = f"see {form}, or ({form})"
    hits = widest(everything.hits(text), len(text))
    assert [(text[h.start : h.end], h.name) for h in hits] == [(form, name)] * 2
    assert everything.form(name) == form


def test_a_stand_in_says_which_form_it_stands_for():
    assert shown("Μαρία Λανάρη, Μαρία, Maria Lanari") == "[PERSON_1], [PERSON_1.2], [PERSON_1.4]"
    listed = Listed(OWNER)
    assert listed.form("PERSON_1") == "Μαρία Λανάρη"
    assert listed.form("PERSON_1.2") == "Μαρία"
    assert listed.form("PERSON_4") == "Mark"  # the "=" says how it is found, not how it is spelled


@pytest.mark.parametrize(
    "name", ["PERSON_1.1", "PERSON_1.5", "PERSON_9", "PERSON_5", "HOST_1.0", ""]
)
def test_a_stand_in_that_stands_for_nothing_opens_to_nothing(name):
    assert Listed({**OWNER, "PERSON_5": ()}).form(name) is None


def test_a_form_that_was_taken_out_leaves_the_place_of_the_others():
    listed = {"PERSON_1": ("Μαρία Λανάρη", "", "Λανάρη"), "PERSON_2": ()}
    assert found("η Μαρία, η Λανάρη", listed) == [("Λανάρη", "PERSON_1.3")]
    assert Listed(listed).form("PERSON_1.2") is None


# ── What a word is ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text",
    [
        "-home-zoeuser-shop",
        "zoeuser_notes",
        "(zoeuser)",
        "zoeuser@box",
        "/home/zoeuser/x",
        "zoeuser.",
    ],
)
def test_everything_but_a_letter_or_a_digit_ends_a_word(text):
    assert found(text) == [("zoeuser", "USER_1")]


@pytest.mark.parametrize(
    "text", ["zoeusers", "azoeuser", "zoeuser2", "Kostasville", "185.72.14.9", "85.72.14.90"]
)
def test_a_part_of_a_longer_word_is_another_word(text):
    assert found(text) == []
    assert found(f"{text}, zoeuser") == [("zoeuser", "USER_1")]


@pytest.mark.parametrize(
    "text",
    [
        "Kostas_Vren",
        "Kostas-Vren",
        "Kostas.Vren",
        "Kostas  Vren",
        "Kostas\nVren",
        "Kostas\n        Vren",
    ],
)
def test_the_blank_in_a_form_is_also_a_mark_or_a_line_break(text):
    assert found(text) == [(text, "PERSON_2")]


def test_two_words_with_another_between_them_are_not_the_form():
    assert found("Kostas and Vren") == [("Kostas", "PERSON_2.2")]


@pytest.mark.parametrize("text", ["KOSTAS VREN", "kostas vren", "Kóstas Vrén"])
def test_case_and_accents_do_not_count(text):
    assert found(text) == [(text, "PERSON_2")]


def test_a_mark_is_matched_as_it_was_written():
    listed = {"PERSON_1": ("Sean O'Brien",), "CLIENT_1": ("Vren & Sons",)}
    assert found("Sean O’Brien", listed) == [("Sean O’Brien", "PERSON_1")]
    assert found("Sean O'Brien", {"PERSON_1": ("Sean O’Brien",)}) == [("Sean O'Brien", "PERSON_1")]
    assert found("Vren&Sons", listed) == [("Vren&Sons", "CLIENT_1")]
    assert found("Sean O Brien, Vren and Sons", listed) == []


@pytest.mark.parametrize(
    "form, text",
    [
        ("harbour-box", "harbour_box"),  # a wing, by the folder it was made of
        ("harbour-box", "harbour.box"),
        ("Vren & Sons", "vren_sons"),
        ("Vren & Sons", "vren-sons"),
        ("Vren & Sons", "Vren---Sons"),  # as an agent names the folder of a project
        ("Sean O'Brien", "sean_o_brien"),
        ("aa:bb:cc:00:11:22", "aa-bb-cc-00-11-22"),
    ],
)
def test_a_mark_in_a_form_is_also_one_that_joins_words(form, text):
    assert found(f"in /srv/{text}/a.md", {"PERSON_1": (form,)}) == [(text, "PERSON_1")]
    assert found(f"in /srv/{text}/a.md", {"PERSON_1": (f"={form}",)}) == []


def test_a_mark_at_the_end_of_a_form_is_taken_with_it_where_it_stands():
    listed = {"CLIENT_1": ("Lantern Inc.",), "ACCOUNT_1": ("@harbourlight",)}
    assert shown("by Lantern Inc. today", listed) == "by [CLIENT_1] today"
    assert shown("by LANTERN INC today", listed) == "by [CLIENT_1] today"
    assert shown("ask @harbourlight or harbourlight", listed) == "ask [ACCOUNT_1] or [ACCOUNT_1]"


def test_a_form_that_was_written_with_accents_of_their_own():
    """As macOS gives the name of a file."""
    form = unicodedata.normalize("NFD", "Μαρία Λανάρη")
    assert found("η Μαρία Λανάρη", {"PERSON_1": (form,)}) == [("Μαρία Λανάρη", "PERSON_1")]
    assert Listed({"PERSON_1": (form,)}).form("PERSON_1") == form


# ── Addresses ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, there",
    [
        ("http://85.72.14.9:8080/x", "85.72.14.9"),
        ("[::ffff:85.72.14.9]", "85.72.14.9"),
        ("ec2-85-72-14-9.eu-west-1.compute.amazonaws.com", "85-72-14-9"),
        ("wing 85_72_14_9", "85_72_14_9"),
        ("IP 85.72.14.9.443 > 10.0.0.2.51234", "85.72.14.9"),
    ],
)
def test_an_address_is_found_with_other_marks_for_its_dots(text, there):
    assert found(text) == [(there, "HOST_1")]


def test_four_numbers_are_no_address():
    assert found("85 72 14 9, 85:72:14:9, 85/72/14/9") == []


# ── Greek endings ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "form, same, other",
    [
        ("Νίκος", ["Νίκο", "Νίκου", "Νίκε", "ΝΙΚΟΣ", "νικος"], ["Νικόλαος", "Νίκη", "Νικ"]),
        ("Μαρία", ["Μαρίας", "ΜΑΡΙΑΣ"], ["Μαριανός", "Μαρίνα", "Μάριος"]),
        ("Λανάρη", ["Λανάρης", "ΛΑΝΑΡΗ"], ["Λανάρι", "Λαναρά"]),
        ("Λανάρης", ["Λανάρη"], ["Λανάρα"]),
        ("Γιάννης", ["Γιάννη"], ["Γιάννα"]),
        ("Φρόσω", ["Φρόσως"], ["Φρόσα"]),
        ("Άννα", ["Άννας", "ΑΝΝΑΣ"], ["Άννυ"]),
        ("Κώστας Βρέντος", ["Κώστα Βρέντο", "Κώστα Βρέντου"], ["Κώστα Βρεντάκη"]),
    ],
)
def test_the_endings_of_a_greek_name(form, same, other):
    for text in [form, *same]:
        assert found(f"ο {text}.", {"PERSON_1": (form,)}) == [(text, "PERSON_1")], text
    for text in other:
        assert found(f"ο {text}.", {"PERSON_1": (form,)}) == [], text


def test_a_short_greek_word_has_no_endings():
    assert found("ο Λίας, ο Λία", {"PERSON_1": ("Λία",)}) == [("Λία", "PERSON_1")]


# ── "=": only as it is spelled ───────────────────────────────────────────


def test_an_exact_form_is_found_only_as_it_is_spelled():
    assert found("Mark said: mark it, MARK it, Marks") == [("Mark", "PERSON_4")]
    assert found("zoeuser, Zoeuser") == [("zoeuser", "USER_1")]
    assert found("ο Νίκος, του Νίκου", {"PERSON_1": ("=Νίκος",)}) == [("Νίκος", "PERSON_1")]
    small = {"PERSON_1": ("=νικος βρεντος",)}
    assert found("νικος βρεντος, νικος βρεντου", small) == [("νικος βρεντος", "PERSON_1")]


def test_an_exact_form_keeps_the_marks_at_its_ends():
    assert found("@zoe and zoe", {"ACCOUNT_1": ("=@zoe",)}) == [("@zoe", "ACCOUNT_1")]
    client = {"CLIENT_1": ("=Lantern Inc.",)}
    assert found("Lantern Inc. or Lantern Inc", client) == [("Lantern Inc.", "CLIENT_1")]


def test_in_a_name_an_exact_form_is_found_in_every_case():
    """The tools put wings and agents in small letters."""
    assert found("mark") == []
    assert found("mark", names=True) == [("mark", "PERSON_4")]
    assert found("wing_mark", names=True) == [("mark", "PERSON_4")]
    assert found("marks", names=True) == []
    exact = {"PERSON_1": ("=Μαρία Λανάρη",)}
    assert found("μαρια_λαναρη, μαρια_λαναρης", exact, names=True) == [("μαρια_λαναρη", "PERSON_1")]


def test_in_a_name_every_mark_of_a_form_can_be_another():
    listed = {"PERSON_1": ("Sean O'Brien",), "HOST_1": ("harbour-box",)}
    assert found("sean_o_brien", listed, names=True) == [("sean_o_brien", "PERSON_1")]
    assert found("harbour_box", listed, names=True) == [("harbour_box", "HOST_1")]
    listed = {"CLIENT_1": ("Vren & Sons",), "CLIENT_2": ("=Lantern Inc.",), "ACCOUNT_1": ("=@zoe",)}
    assert found("vren_&_sons", listed, names=True) == [("vren_&_sons", "CLIENT_1")]
    assert found("lantern_inc", listed, names=True) == [("lantern_inc", "CLIENT_2")]
    assert found("wing_zoe", listed, names=True) == [("zoe", "ACCOUNT_1")]
    assert found("sean_obrien", {"PERSON_1": ("Sean O Brien",)}, names=True) == []


@pytest.mark.parametrize("form", ["Sean O'Brien", "Sean O’Brien", "=Sean O'Brien"])
def test_an_old_id_of_an_entity_has_no_apostrophe(form):
    entity = legacy_entity_id("Sean O'Brien")
    assert entity == "sean_obrien"
    assert found(f"t_{entity}_likes", {"PERSON_1": (form,)}, names=True) == [(entity, "PERSON_1")]
    alone = {"PERSON_1": (form.replace("Sean ", ""),)}
    assert found("t_obrien_likes", alone, names=True) == [("obrien", "PERSON_1")]
    assert found("Sean OBrien", {"PERSON_1": (form,)}) == []  # in a text it is another spelling


# ── The name of an account in a repository ───────────────────────────────


@pytest.mark.parametrize(
    "text",
    [
        "zoecodes/shop",
        "see zoecodes/shop.",
        "github.com/zoecodes",
        "git@github.com:zoecodes",
        "git@github.com:zoecodes/shop.git",
        "https://gitlab.com/zoecodes/shop/-/issues",
        "https://codeberg.org/zoecodes",
        "https://bitbucket.org/zoecodes/shop",
    ],
)
def test_an_account_stays_where_it_names_a_repository(text):
    assert found(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "zoecodes",
        "~/code/zoecodes/shop",
        "@zoecodes/shop",
        "zoecodes/shop/src",
        "zoecodes@example.org",
        "12345+zoecodes@users.noreply.github.com",
        "notgithub.community/zoecodes",
        "notgithub.com/zoecodes",
        "my-github.com/zoecodes",
        "zoecodes.github.io",
    ],
)
def test_an_account_is_found_everywhere_else(text):
    assert found(text) == [("zoecodes", "ACCOUNT_1")]


def test_only_an_account_stays_in_a_repository():
    assert found("harbour-box/shop") == [("harbour-box", "HOST_1.2")]


def test_a_name_is_no_repository():
    assert found("zoecodes/shop", names=True) == [("zoecodes", "ACCOUNT_1")]


# ── Written escapes ──────────────────────────────────────────────────────

LEADS = (
    "\\n", "\\t", "\\r", "\\b", "\\x1b[01;32m", "\x1b[32m", "\\u001b[1m", "\\033[1m", "\\e[32m", "%2F", "%5Cn", "%5cb", "%2F%5Cn",
    "%20", "\\u0020", "\\x20", "&nbsp;", "&#160;", "&quot;", '{"a":"\\n', "\\\\n", "_", "-", "(",
)  # fmt: skip
OCTAL = "octal, as git writes the name of a file"
SPELLINGS = {
    "as it is": str,
    "decomposed": lambda s: unicodedata.normalize("NFD", s),
    "percent": urllib.parse.quote,
    "json": lambda s: json.dumps(s)[1:-1],
    "html": lambda s: "".join(c if c.isascii() else f"&#{ord(c)};" for c in s),
    "html, hex": lambda s: "".join(c if c.isascii() else f"&#x{ord(c):x};" for c in s),
    OCTAL: lambda s: "".join(
        c if c.isascii() else "".join(f"\\{b:03o}" for b in c.encode()) for c in s
    ),
    "JSON in JSON": lambda s: json.dumps(json.dumps(s)[1:-1])[1:-1],
    "octal in JSON": lambda s: json.dumps(SPELLINGS[OCTAL](s))[1:-1],
    "bytes, twice": lambda s: "".join(
        c if c.isascii() else "".join(f"\\\\\\\\x{b:02x}" for b in c.encode()) for c in s
    ),
    "capitals": str.upper,
}


@pytest.mark.parametrize("spelling", SPELLINGS)
def test_a_name_is_found_behind_every_written_escape(spelling):
    for real, name in (("Kostas Vren", "PERSON_2"), ("Μαρία Λανάρη", "PERSON_1"), ("85.72.14.9", "HOST_1"), ("harbour-box", "HOST_1.2")):  # fmt: skip
        for lead in LEADS:
            spelled = SPELLINGS[spelling](real)
            assert found(f"x {lead}{spelled} end") == [(spelled, name)], (lead, spelled)


@pytest.mark.parametrize("times", [1, 2, 3, 4])
def test_an_escape_can_be_escaped_again(times):
    spelled = "Μαρία"
    for _ in range(times):
        spelled = urllib.parse.quote(spelled)
    assert found(f"x {spelled} end") == [(spelled, "PERSON_1.2")]


@pytest.mark.parametrize("folders", ["Users\\", "a\\b\\\\", "C:\\", "\\\\box\\"])
@pytest.mark.parametrize("name", ["Μαρία Λανάρη", "Kostas Vren"])
def test_a_backslash_before_an_escape_stays_out_of_it(folders, name):
    """The one of a folder of Windows, in JSON and in JSON in JSON."""
    before, spelled = f"in {folders}", name
    for _ in range(4):
        before, spelled = json.dumps(before)[1:-1], json.dumps(spelled)[1:-1]
        ((where, _),) = found(f"{before}{spelled} end")
        assert where == spelled, before


def test_a_backslash_before_another_letter_is_no_escape():
    assert found("C:\\Kostas", {"PERSON_1": ("ostas",)}) == []


@pytest.mark.parametrize("before", ["\\" * n for n in (1, 2, 3, 7, 15)])
def test_a_quote_in_a_name_is_found_behind_its_backslash(before):
    """``repr`` writes one so where the text holds the other quote too."""
    listed = {"PERSON_1": ("Sean O'Brien",), "CLIENT_1": ('The "Lantern" Ltd',)}
    for real, name in (("Sean O'Brien", "PERSON_1"), ('The "Lantern" Ltd', "CLIENT_1")):
        spelled = real.replace("'", before + "'").replace('"', before + '"')
        assert found(f"x {spelled} end", listed) == [(spelled, name)]
        assert found(f"x {before}'{spelled}{before}\" end", listed) == [(spelled, name)]


def test_a_long_row_of_backslashes_is_read_once():
    started = time.perf_counter()
    assert found("\\" * 200_000 + " Sean", {"PERSON_1": ("Sean",)}) == [("Sean", "PERSON_1")]
    assert time.perf_counter() - started < 2


def test_an_entity_in_the_middle_of_a_name_is_read():
    listed = {"PERSON_1": ("Sean O'Brien",), "CLIENT_1": ("Vren & Sons",)}
    assert found("<b>Sean O&#39;Brien</b>", listed) == [("Sean O&#39;Brien", "PERSON_1")]
    assert found("<b>Vren &amp; Sons</b>", listed) == [("Vren &amp; Sons", "CLIENT_1")]


@pytest.mark.parametrize(
    "text", ["%", "%5C", "%5Cb", "%ff%fe", "%CE", "\\", "\\u12", "\\ud83d", "&", "&#;", "&#99999999;", "&#9999999;", "&#x110000;", "&bogus;", "&bne;", "́", "\x1b["]
)  # fmt: skip
def test_a_broken_escape_is_text(text):
    assert found(text + " Kostas " + text) == [("Kostas", "PERSON_2.2")]
    # Found only with the escapes undone, so the place is counted over the broken one.
    assert found(text + " %4Bostas " + text) == [("%4Bostas", "PERSON_2.2")]
    assert found(text) == []


def test_what_is_found_is_where_it_stands_in_the_text_itself():
    """The second reading of a text is shorter than the text."""
    rng = random.Random(7)
    parts = [
        "Kostas",
        "%CE%9C%CE%B1%CF%81%CE%AF%CE%B1",
        "\\n",
        "x ",
        "&amp;",
        " ",
        "é",
        "85-72-14-9",
    ]
    real = {
        "Kostas": "PERSON_2.2",
        "%CE%9C%CE%B1%CF%81%CE%AF%CE%B1": "PERSON_1.2",
        "85-72-14-9": "HOST_1",
    }
    for _ in range(300):
        picked = [rng.choice(parts) for _ in range(12)]
        text = " ".join(picked)
        assert found(text) == [(p, real[p]) for p in picked if p in real], text


# ── Two that overlap ─────────────────────────────────────────────────────


def test_the_wider_one_stays_and_what_fits_beside_it():
    listed = {"PERSON_1": ("Kostas Vren", "Kostas"), "CLIENT_1": ("Vren and Sons Ltd",)}
    assert shown("Kostas Vren and Sons Ltd called", listed) == "[PERSON_1.2] [CLIENT_1] called"


def test_of_two_as_wide_the_one_that_is_spelled_so():
    listed = {"PERSON_1": ("Μαρία", "Μαρίας"), "PERSON_2": ("=zoe",), "PERSON_3": ("ZOE",)}
    assert shown("Μαρία, Μαρίας, ΜΑΡΙΑ", listed) == "[PERSON_1], [PERSON_1.2], [PERSON_1]"
    assert shown("ΜΑΡΙΑΣ", listed) == "[PERSON_1.2]"
    assert shown("zoe, Zoe", listed) == "[PERSON_2], [PERSON_3]"


def test_nothing_that_is_found_overlaps():
    rng = random.Random(3)
    words = ["a1", "b2", "c3", "d4"]
    for _ in range(200):
        forms = {" ".join(rng.choices(words, k=rng.randint(1, 4))) for _ in range(6)}
        listed = {f"PERSON_{n}": (form,) for n, form in enumerate(sorted(forms), 1)}
        text = " ".join(rng.choices(words, k=12))
        hits = widest(Listed(listed).hits(text), len(text))
        assert all(a.end <= b.start for a, b in zip(hits, hits[1:])), (listed, text)
        alone = {form for form in forms if " " not in form}
        left = text
        for h in reversed(hits):
            left = left[: h.start] + "|" + left[h.end :]
        assert not alone & set(left.replace("|", " ").split()), (listed, text)


# ── Cost ─────────────────────────────────────────────────────────────────


def _seconds(listed, text):
    took = []
    for _ in range(3):
        start = time.perf_counter()
        widest(listed.hits(text), len(text))
        took.append(time.perf_counter() - start)
    return min(took)


@pytest.mark.parametrize("escapes", [False, True])
def test_a_long_list_over_a_long_text(escapes):
    rng = random.Random(5)
    words = (
        "the harbour lantern was moved near old stone bridge before winter and nobody asked".split()
    )
    text = " ".join(rng.choices(words, k=90_000))
    if escapes:
        text = text.replace(" the ", "\\nthe ")
    people = Listed({f"PERSON_{i}": (f"Name{i} Sur{i}", f"Name{i}") for i in range(1, 201)})
    assert _seconds(people, text) < 1.0


@pytest.mark.parametrize(
    "piece",
    [
        "Kostas ",
        "Kostas_",
        "%41",
        "\\u039c",
        "a_",
        "&amp;",
        "Kostas" + " " * 400,
        "é",
        "\x1b[",
        "Kostas Vren and ",
    ],
)
def test_twice_the_text_takes_twice_the_time(piece):
    listed = Listed({**OWNER, "CLIENT_1": ("Vren and Kostas",)})
    size = 60_000 // len(piece)
    short, long = _seconds(listed, piece * size), _seconds(listed, piece * size * 4)
    assert long < max(0.05, short * 10)
