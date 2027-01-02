"""Personal data that is known with a word beside it: what has the form of one country, a date of
birth and a place. Every value here is invented."""

from __future__ import annotations

import json
import re
import time

import pytest

from mempalace import redact
from mempalace.personal import countries, mask, rules
from mempalace.personal.listed import Listed
from mempalace.redact import PersonalListUnavailable

AFM, AMKA = "094019245", "01017012343"
ONE_OF_EACH = {
    "phone": ("τηλ. ", "694 123 7850"),
    "afm": ("ΑΦΜ ", AFM),
    "amka": ("ΑΜΚΑ ", AMKA),
    "idcard": ("ταυτότητα ", "ΑΒ 123987"),
    "passport": ("διαβατήριο ", "AK1239875"),
    "plate": ("πινακίδα ", "ΙΖΧ-4821"),
    "birth": ("γεννήθηκε ", "12/03/1984"),
    "place": ("gps ", "37.98381, 23.72754"),
}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, home = tmp_path / "config", tmp_path / "home" / "zoeuser"
    for made in (folder, home):
        made.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return folder


def over(off=()):
    return mask.Mask(mask.Known({}, Listed({}), (), frozenset(off)))


def kinds(text, off=(), **how):
    """``text`` as it is shown, with the kind of a stand-in alone: ``[AFM]``."""
    return re.sub(r"\[([A-Z]+)_[0-9a-f]{8}\]", r"[\1]", over(off).text(text, **how))


# ── With its word ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, out",
    [
        ("τηλ. 6941237850", "τηλ. [PHONE]"),
        ("Τηλέφωνο επικοινωνίας: 210 765 4981.", "Τηλέφωνο επικοινωνίας: [PHONE]."),
        ("κιν. 694-123-7850, σταθερό 2310 765498", "κιν. [PHONE], σταθερό [PHONE]"),
        ("tel: (210) 7654981", "tel: [PHONE]"),
        ("[TEL] 6941237850", "[TEL] [PHONE]"),
        ("τηλ. 69 41 23 78 50", "τηλ. [PHONE]"),
        ("τηλ. 6941237851, ΑΦΜ:094019245,6941237850", "τηλ. [PHONE], ΑΦΜ:[AFM],[PHONE]"),
        ("ΤΗΛ 210/7654981 ΦΑΞ 210/7654982", "ΤΗΛ [PHONE] ΦΑΞ [PHONE]"),
        ('{"phone": "6941237850"}', '{"phone": "[PHONE]"}'),
        ('{"customerPhone": "6941237850"}', '{"customerPhone": "[PHONE]"}'),
        ("mobile_number=306941237850", "mobile_number=[PHONE]"),
        ("WhatsApp: 6941237850, T: 2107654981, Τ. 2107654982", "WhatsApp: [PHONE], T: [PHONE], Τ. [PHONE]"),
        ("mob. 6941237850\ncellphone 6941237851\nσταθ. 2107654981\ncontact number 2107654982", "mob. [PHONE]\ncellphone [PHONE]\nσταθ. [PHONE]\ncontact number [PHONE]"),
        ("ΑΦΜ 094019245", "ΑΦΜ [AFM]"),
        ("φίληphone: 6941237850, abcαφμ 094019245", "φίληphone: [PHONE], abcαφμ [AFM]"),
        ("Α.Φ.Μ.: 094019245, Δ.Ο.Υ. Χ", "Α.Φ.Μ.: [AFM], Δ.Ο.Υ. Χ"),
        ("VAT EL094019245", "VAT EL[AFM]"),
        ("ΑΦΜ 094 019 245", "ΑΦΜ [AFM]"),
        ("Αριθμός Φορολογικού Μητρώου 094019245", "Αριθμός Φορολογικού Μητρώου [AFM]"),
        ("Π.Α. A12094019245", "Π.Α. [AFM]"),
        ("vat_number: 094019245", "vat_number: [AFM]"),
        ("Προσωπικός Αριθμός A12094019245", "Προσωπικός Αριθμός [AFM]"),
        ("ο ΑΜΚΑ μου είναι 01017012343", "ο ΑΜΚΑ μου είναι [AMKA]"),
        ("Α.Μ.Κ.Α. 010170 12343", "Α.Μ.Κ.Α. [AMKA]"),
        ("Α.Δ.Τ. ΑΒ 123987", "Α.Δ.Τ. [IDCARD]"),
        ("αρ. ταυτότητας Σ-123987", "αρ. ταυτότητας [IDCARD]"),
        ("Αρ. Ταυτ. ΑΒ 123987, Αρ. Διαβ. ΑΚ1239875", "Αρ. Ταυτ. [IDCARD], Αρ. Διαβ. [PASSPORT]"),
        ("identity card AB123987", "identity card [IDCARD]"),
        ("id number: ab123987, plate izx-4821", "id number: [IDCARD], plate [PLATE]"),
        ("αρ. διαβατηρίου AK1239875", "αρ. διαβατηρίου [PASSPORT]"),
        ("διαβατήριο ΑΚ 1239875", "διαβατήριο [PASSPORT]"),  # in Greek letters
        ("πινακίδα ΙΖΧ-4821, plate: IZX 4821", "πινακίδα [PLATE], plate: [PLATE]"),
        ("plate izx-482", "plate [PLATE]"),
        ("Αρ. κυκλ. ΙΖΧ-4821\nτο όχημα ΙΖΧ-4822\ncar reg IZX 4823", "Αρ. κυκλ. [PLATE]\nτο όχημα [PLATE]\ncar reg [PLATE]"),
        ("γεννήθηκε στις 12/03/1984", "γεννήθηκε στις [BIRTH]"),
        ("Date of birth: 1984-03-12", "Date of birth: [BIRTH]"),
        ("dob=12.3.1984", "dob=[BIRTH]"),
        ("DoB 12/03/1984", "DoB [BIRTH]"),
        ("D.O.B. 03/25/1984", "D.O.B. [BIRTH]"),  # the month first
        ("γεννήθηκε 12/3/84", "γεννήθηκε [BIRTH]"),
        ('"birthDate": "1984-03-12T00:00:00Z"', '"birthDate": "[BIRTH]T00:00:00Z"'),
        ("ημ. γέννησης 12 Μαρτίου 1984", "ημ. γέννησης [BIRTH]"),
        ("born March 12, 1984 in Volos", "born [BIRTH] in Volos"),
        ("η κόρη γεννήθηκε 2 Μαΐου 2019", "η κόρη γεννήθηκε [BIRTH]"),
        ("συντεταγμένες 37.98381, 23.72754", "συντεταγμένες [PLACE]"),
        ("maps?q=37.98381,-23.72754", "maps?q=[PLACE]"),
        ("/maps/place/the+old+shop+by+the+harbour+and+the+sea/@37.98381,23.72754,15z", "/maps/place/the+old+shop+by+the+harbour+and+the+sea/@[PLACE],15z"),
        ('{"lat": 37.98381, "lon": 23.72754}', '{"lat": [PLACE], "lon": [PLACE]}'),
        ("longitude=23.72754 latitude=37.98381", "longitude=[PLACE] latitude=[PLACE]"),
        ("lat 37.98381 lng 23.72754, gps 37.98382 23.72755", "lat [PLACE] lng [PLACE], gps [PLACE]"),
        ("https://m.example/?q=37.98381,23.72754", "https://m.example/?q=[PLACE]"),
        ("τοποθεσία: 37.98381, 23.72754", "τοποθεσία: [PLACE]"),
        (r"{\"afm\": \"094019245\"}", r"{\"afm\": \"[AFM]\"}"),
        (r"\u0391\u03a6\u039c 094019245", r"\u0391\u03a6\u039c [AFM]"),
    ],
)  # fmt: skip
def test_a_value_is_known_with_its_word(text, out):
    assert kinds(text) == out


@pytest.mark.parametrize(
    "text",
    [
        # no word, or none near it
        "6941237850 094019245 01017012343 ΑΒ 123987 AK1239875 ΙΖΧ-4821 12/03/1984 37.98381, 23.72754",
        "ΑΦΜ\n094019245",
        "το ΑΦΜ είναι γνωστό σε όλους όσους το ζήτησαν, 094019245",
        "hotel 6941237850, latin 37.98381, 23.72754, newborns 12/03/1984",
        # the word of another kind
        "ΑΜΚΑ 094019245\nΑΦΜ 01017012343\nτηλ 094019245\nborn 37.98381, 23.72754",
        # wrong digits, a part of something else, or digits for any number
        "ΑΦΜ 094019246, ΑΦΜ 000000000, ΑΦΜ 0940192451, ΑΦΜ x094019245",
        "ΑΦΜ 094 019 246, ΑΦΜ 1 094 019 245, ΑΦΜ 094 019.245",
        "ΑΦΜ 1.094019245, ΑΦΜ 094019245.5, tel 0.2107654981, tel 2107654981.5",
        "ΑΜΚΑ 01017012345, ΑΜΚΑ 32137012343",
        "tel 6941237850123, tel 7941237850, tel 21.76549812, tel 6900000000, tel 2101234567",
        "id card no 123987, ταυτότητα 123987, the plate is 4821, plate no 4821",
        "plate IZX-0821, plate DFG-4821, passport A1239875, id card ABC123987",
        "born 99/99/1984, born 1784-03-12, born 1984-03-12-77, born 77-1984-03-12, born 12/03/1984x",
        "born 3.12.4, born 1/12/10/84, born 12/10/84/3, born 99/12/84, born 1984-03-12x, born 25/25/1984",
        "gps 137.98381, 23.72754, gps 1.2, 3.4, lat=0.00341 ms",
        "gps 95.98381, 23.72754 or 37.98381, 203.72754",
        "gps 1.37.98381, 23.72754",
        "flat: 37.98381, lon: 23.72754",
        f"hotel{' ' * 37}6941237850",  # "tel" is where the 40 characters begin
        "[PHONE_0123abcd] 6941237850",  # a stand-in is no word for the next one
        f"[PHONE_0123abcd]{' ' * 24}6941237850",  # also where the 40 characters begin in it
        f"[PHONE_0123abcd]{' ' * 25}6941237850",
    ],
)
def test_without_it_or_with_other_digits_it_stays(text):
    assert over().text(text) is text


def test_the_same_value_is_hidden_where_it_has_no_word_too():
    text = f"ΑΦΜ {AFM}.\nΤο {AFM} ξανά, και 999863881."
    assert kinds(text) == "ΑΦΜ [AFM].\nΤο [AFM] ξανά, και 999863881."
    assert kinds("τηλ. 694 123 7850\n6941237850\n6941237851") == "τηλ. [PHONE]\n[PHONE]\n6941237851"
    assert kinds("passport AK1239875\nak1239875") == "passport [PASSPORT]\n[PASSPORT]"


def test_a_long_text_is_looked_at_near_its_numbers():
    far, word = " a b" * 200 + " ", " " * 30
    values = (
        f"ΑΦΜ{word}{AFM}",
        f"born{word}12 Μαρτίου 1984",
        '"lat": 37.98381,\n  "lon": 23.72754',
        AFM,
    )
    shown = (f"ΑΦΜ{word}[AFM]", f"born{word}[BIRTH]", '"lat": [PLACE],\n  "lon": [PLACE]', "[AFM]")
    assert kinds(far.join(("", *values, ""))) == far.join(("", *shown, ""))


@pytest.mark.parametrize(
    "name, out",
    [
        ("afm_094019245", "afm_[AFM]"),
        ("t_tel_694_123_7850_of_bob_0123456789ab", "t_tel_[PHONE]_of_bob_0123456789ab"),
        ("dob_1984_03_12", "dob_[BIRTH]"),
        ("passport_ak1239875", "passport_[PASSPORT]"),
        ("gps_37.98381,_23.72754", "gps_[PLACE]"),
        ("gps_37.98381__23.72754", "gps_[PLACE]"),
    ],
)
def test_also_in_a_name(name, out):
    assert kinds(name, names=True) == out


# ── Where a text was cut ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text, out",
    [
        ("ΑΦΜ 0940", "ΑΦΜ [AFM]"),
        ("τηλ. 694 123", "τηλ. [PHONE]"),
        ("ΑΜΚΑ 010170", "ΑΜΚΑ [AMKA]"),
        ("ταυτότητα ΑΒ 1239", "ταυτότητα [IDCARD]"),
        ("γεννήθηκε 12/03/19", "γεννήθηκε [BIRTH]"),
        ("gps 37.98381, 23.", "gps [PLACE]"),
        ("ΑΦΜ 094019245 2027", "ΑΦΜ [AFM] 2027"),  # the year is none
        # Its word can be in the piece before this one, also with its first letters alone.
        ("ob=1984-03-12 and", "ob=[BIRTH] and"),
        ("=094019245", "=[AFM]"),
        ('": "094019245", "a"', '": "[AFM]", "a"'),
        ("094019245 είναι το ΑΦΜ", "[AFM] είναι το ΑΦΜ"),
        ("μου είναι 01017012343.", "μου είναι [AMKA]."),
        ("694 123 7850, το κινητό", "[PHONE], το κινητό"),
        ("ΑΒ 123987, εκδόθηκε", "[IDCARD], εκδόθηκε"),
        ("στις 12/03/1984 στον Βόλο", "στις [BIRTH] στον Βόλο"),
        ("είναι 37.98381, 23.72754.", "είναι [PLACE]."),
    ],
)
def test_a_part_of_one_at_the_edge_of_a_piece_is_hidden(text, out):
    assert kinds(text, piece=True) == out


@pytest.mark.parametrize(
    "text",
    [
        *("ΑΦΜ 094", "ΑΦΜ 094019246", "ΑΦΜ 0940 και", "see 0940", "12/03/2026 it ran", "gps 37.9"),
        "a\n094019245",
        "ΑΦΜ [AFM_0123abcd] 2027",
        "ΑΜΚΑ 3.12.4",
        "0.12345 0.98765 and 12/3/84",
        "τηλ 2027",
        "a/094019245/b, [094019245, 1], 094019245-1",
        *(f"{'word ' * 10}{AFM} there", f"{'word ' * 10}{AFM}"),
    ],
)
def test_what_is_no_part_of_one(text):
    assert over().text(text, piece=True) is text


def test_where_a_long_piece_is_read_in_two_is_no_edge():
    text = "a b " * 499 + "afm 0940" + "19246 " + "a b " * 900
    assert over().text(text, piece=True) is text
    text = "a b " * 20 + f"{AFM} a b " * 400
    assert over().text(text, piece=True) is text


# ── The settings ─────────────────────────────────────────────────────────


def _set(cfg, **settings):
    (cfg / "config.json").write_text(json.dumps(settings))


@pytest.mark.parametrize("kind", ONE_OF_EACH)
def test_each_kind_can_be_turned_off(kind):
    text = "".join(ONE_OF_EACH[kind])
    assert kinds(text) == f"{ONE_OF_EACH[kind][0]}[{kind.upper()}]"
    assert kinds(text, off=[kind]) == kinds(text, off=[kind], piece=True) == text
    assert kinds(text, off=set(rules.KINDS) - {kind}) != text


def test_the_setting_says_which_countries_are_looked_for(cfg):
    afm, birth = f"ΑΦΜ {AFM}", "born 1984-03-12"
    assert AFM not in mask.current().text(afm)
    _set(cfg, personal_countries=[])
    assert mask.current().text(afm) == afm
    assert "1984" not in mask.current().text(birth)  # of no country
    assert "694" not in mask.current().text("+30 694 123 7850")  # its code says what it is
    _set(cfg, personal_countries=["GR"])
    assert AFM not in mask.current().text(afm)
    _set(cfg, personal_countries=None)
    assert AFM not in mask.current().text(afm)


@pytest.mark.parametrize("value", [["GREECE"], "GR", [30], {"GR": True}, ["GR", "hunter2"]])
def test_one_that_is_wrong_stops_what_is_shown(cfg, value):
    _set(cfg, personal_countries=value)
    with pytest.raises(PersonalListUnavailable) as raised:
        mask.current()
    why = redact.why_unavailable(raised.value)
    assert "personal_countries" in why and "GR" in why and "hunter2" not in why


def test_every_form_has_a_kind_and_a_country():
    assert {form.kind for form in rules.FORMS} == set(ONE_OF_EACH)
    assert {form.country for form in rules.FORMS} == {"", *countries.COUNTRIES}
    assert set(rules.KINDS) == {*rules.RULES, *ONE_OF_EACH}
    assert all(name.isalpha() and name.islower() for name in rules.KINDS)


def test_the_check_digits():
    for right in (AFM, "999863881", "100000090"):  # the last is for a rest of ten
        assert countries.is_afm(right)
        assert not any(countries.is_afm(right[:-1] + d) for d in "0123456789" if d != right[-1])


# ── Time ─────────────────────────────────────────────────────────────────

SLOW = {
    "afm": "094019245 " * 40_000,
    "named": "afm 094019245 " * 30_000,
    "phones": "694 123 7850 " * 30_000,
    "dates": "1984-03-12 " * 40_000,
    "days": "12/03/1984 " * 40_000,
    "pairs": "37.98381, 23.72754 " * 20_000,
    "lats": "lat: 37.98381, " * 25_000,
    "words": "tel afm gps born " * 25_000,
    "digits": "0" * 400_000,
    "years": "1984" * 100_000,
    "letters": "ΑΒ" * 200_000,
}


@pytest.mark.parametrize("name", SLOW)
def test_no_text_makes_it_slow(name):
    hides = over()
    begins = time.process_time()
    hides.text(SLOW[name], piece=True)
    assert time.process_time() - begins < 2
