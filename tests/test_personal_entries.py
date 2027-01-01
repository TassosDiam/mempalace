"""``personal.json``: how it is read, what makes it unusable, and how an entry is changed."""

from __future__ import annotations

import json
import os
import stat

import pytest

from mempalace import paths
from mempalace.personal import edit, entries

LIST = {
    "PERSON_1": ["Μαρία Λανάρη", "Μαρία"],
    "PERSON_2": ["=Mark"],
    "HOST_1": ["85.72.14.9", "harbour-box"],
    "PERSON_3": [],
}


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    return folder


def _write(cfg, content):
    path = cfg / "personal.json"
    text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


# ── Reading ──────────────────────────────────────────────────────────────


def test_the_list_is_beside_the_settings(cfg):
    _write(cfg, LIST)
    personal = entries.current()
    assert personal.entries == {name: tuple(forms) for name, forms in LIST.items()}
    assert personal.listed.form("HOST_1.2") == "harbour-box"


def test_no_file_is_an_empty_list(cfg):
    assert entries.current().entries == {}
    assert not (cfg / "personal.json").exists()


def test_a_form_that_was_taken_out_is_no_damage(cfg):
    _write(cfg, {"PERSON_1": ["Μαρία Λανάρη", "", "Λανάρη"]})
    assert entries.current().listed.form("PERSON_1.3") == "Λανάρη"


def test_a_change_of_the_file_is_read(cfg):
    path = _write(cfg, LIST)
    first = entries.current()
    assert entries.current() is first
    _write(cfg, {"PERSON_1": ["Kostas Vren"]})
    assert entries.current().listed.form("PERSON_1") == "Kostas Vren"
    path.unlink()
    assert entries.current().entries == {}


def test_another_config_folder_has_another_list(cfg, tmp_path, monkeypatch):
    _write(cfg, LIST)
    assert entries.current().entries
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "other"))
    assert entries.current().entries == {}


def test_a_file_that_an_editor_gave_a_mark_at_its_start(cfg):
    (cfg / "personal.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(LIST).encode())
    assert len(entries.current().entries) == 4


BROKEN = [
    ('{"PERSON_1": ["Kostas Vren",]}', "line 1"),
    ('{\n "PERSON_1": ["Kostas Vren"]\n "PERSON_2": []\n}', "line 3"),
    ("", "line 1"),
    ('["Kostas Vren"]', "object"),
    ('"Kostas Vren"', "object"),
    ('{"PERSON_1": ["Kostas Vren"], "PERSON_1": ["Vren"]}', "PERSON_1"),
    ('{"Kostas Vren": [], "Kostas Vren": []}', "twice"),
    ('{"Kostas Vren": "PERSON_1"}', "entry 1"),
    ('{"HOST_1": [], "kostas_1": ["Kostas Vren"]}', "entry 2"),
    ('{"PERSON_0": ["Kostas Vren"]}', "entry 1"),
    ('{"PERSON_01": ["Kostas Vren"]}', "entry 1"),
    ('{"PERSON_12345": ["Kostas Vren"]}', "entry 1"),
    ('{"PERSON_1\\n": ["Kostas Vren"]}', "entry 1"),
    ('{"PERSON_1": "Kostas Vren"}', "PERSON_1"),
    ('{"PERSON_1": {"Kostas Vren": 1}}', "PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", 5]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", null]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "--"]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "="]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "  "]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "V"]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "PERSON_1"]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "Kostas\\nVren"]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "[HOST_1.2]"]}', "form 2 of PERSON_1"),
    ('{"PERSON_1": ["Kostas Vren", "' + "Vren " * 60 + '"]}', "form 2 of PERSON_1"),
]


@pytest.mark.parametrize("content, where", BROKEN)
def test_a_damaged_list_says_where_and_repeats_nothing(cfg, content, where):
    path = _write(cfg, content)
    for _ in range(2):  # it is no less damaged the second time
        with pytest.raises(entries.PersonalListUnusable) as caught:
            entries.current()
        said = str(caught.value)
        assert str(path) in said and where in said
        assert "ostas" not in said and "Vren" not in said
        # A traceback prints what an error was raised from, and a JSON error holds the whole text.
        assert caught.value.__cause__ is None and caught.value.__context__ is None


def test_a_damaged_list_is_not_the_one_before_it(cfg):
    _write(cfg, LIST)
    entries.current()
    _write(cfg, "{")
    with pytest.raises(entries.PersonalListUnusable):
        entries.current()
    _write(cfg, LIST)
    assert len(entries.current().entries) == 4


def test_bytes_that_are_no_text(cfg):
    (cfg / "personal.json").write_bytes(b'{"PERSON_1": ["\xff\xfe"]}')
    with pytest.raises(entries.PersonalListUnusable, match="UTF-8"):
        entries.current()


def test_a_list_nested_too_deep(cfg):
    _write(cfg, "[" * 200_000)
    with pytest.raises(entries.PersonalListUnusable):
        entries.current()


def test_a_folder_in_the_place_of_the_list(cfg):
    (cfg / "personal.json").mkdir()
    with pytest.raises(entries.PersonalListUnusable, match="regular file"):
        entries.current()


@pytest.mark.skipif(os.name == "nt", reason="no pipes with a name")
def test_a_pipe_in_the_place_of_the_list_does_not_wait(cfg):
    os.mkfifo(cfg / "personal.json")
    with pytest.raises(entries.PersonalListUnusable, match="regular file"):
        entries.current()


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes that hold")
def test_a_list_that_cannot_be_opened(cfg):
    path = _write(cfg, LIST)
    path.chmod(0)
    with pytest.raises(entries.PersonalListUnusable, match="PermissionError"):
        entries.current()


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a right there")
def test_a_link_is_followed_and_one_to_nowhere_is_no_empty_list(cfg, tmp_path):
    kept = tmp_path / "disk" / "personal.json"
    (cfg / "personal.json").symlink_to(kept)
    with pytest.raises(entries.PersonalListUnusable, match="link"):
        entries.current()
    kept.parent.mkdir()
    kept.write_text(json.dumps(LIST), encoding="utf-8")
    kept.chmod(0o644)
    assert len(entries.current().entries) == 4
    assert stat.S_IMODE(kept.stat().st_mode) == 0o644  # who linked it there says who can read it


@pytest.mark.skipif(os.name == "nt", reason="no file modes")
def test_a_list_that_others_can_read_is_closed_to_them(cfg):
    path = _write(cfg, LIST)
    path.chmod(0o644)
    entries.current()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


# ── Writing ──────────────────────────────────────────────────────────────


def test_what_is_saved_is_what_is_read(cfg):
    path = entries.save({name: tuple(forms) for name, forms in LIST.items()})
    assert path == cfg / "personal.json"
    assert json.loads(path.read_text(encoding="utf-8")) == LIST
    assert "Μαρία" in path.read_text(encoding="utf-8")  # the user reads this file
    assert entries.current().entries == {name: tuple(forms) for name, forms in LIST.items()}
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_the_first_save_makes_the_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "new" / "config"))
    path = entries.save({"PERSON_1": ("Kostas Vren",)})
    if os.name != "nt":
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert entries.current().listed.form("PERSON_1") == "Kostas Vren"


def test_nothing_is_saved_that_could_not_be_read(cfg):
    _write(cfg, LIST)
    with pytest.raises(entries.PersonalListUnusable):
        entries.save({"PERSON_1": ("--",)})
    assert len(entries.current().entries) == 4


# ── A new form ───────────────────────────────────────────────────────────

OWN = {name: tuple(forms) for name, forms in LIST.items()}


def test_a_kind_makes_a_new_entry_with_a_number_of_its_own():
    after, name = edit.add(OWN, "person", "Kostas Vren")
    assert name == "PERSON_4"  # the number of one that left is not given again
    assert after["PERSON_4"] == ("Kostas Vren",) and OWN.keys() == set(LIST)
    assert edit.add(OWN, "CLIENT", "Lantern Inc.")[1] == "CLIENT_1"


def test_a_name_takes_another_form_at_its_end():
    after, name = edit.add(OWN, "PERSON_1", "Λανάρη")
    assert name == "PERSON_1.3" and after["PERSON_1"] == ("Μαρία Λανάρη", "Μαρία", "Λανάρη")
    gap = {"PERSON_1": ("Μαρία Λανάρη", "", "Λανάρη")}
    assert edit.add(gap, "person_1", "Μαρία")[1] == "PERSON_1.4"


@pytest.mark.parametrize(
    "where, form, why",
    [
        ("PERSON_9", "Kostas Vren", "no PERSON_9"),
        ("PERSON_3", "Kostas Vren", "PERSON_3 was removed"),
        ("PERSON_1.2", "Kostas Vren", "PERSON_1"),
        ("per son", "Kostas Vren", "letters"),
        ("P", "Kostas Vren", "letters"),
        ("", "Kostas Vren", "letters"),
        ("ΠΡΟΣΩΠΟ", "Kostas Vren", "letters"),
        ("PERSON", "", "letters or digits"),
        ("PERSON", "  ", "letters or digits"),
        ("PERSON", "=", "letters or digits"),
        ("PERSON", "V", "letters or digits"),
        ("PERSON", "PERSON_2", "stand-in"),
        ("PERSON", "[PERSON_7.2]", "stand-in"),
        ("PERSON", "Vren " * 60, "200"),
        ("PERSON", "Kostas\nVren", "line"),
        ("PERSON", "Kostas\x1b[1mVren", "line"),
    ],
)
def test_a_form_that_cannot_be_taken(where, form, why):
    with pytest.raises(edit.NotTaken) as caught:
        edit.add(OWN, where, form)
    assert why in str(caught.value)
    assert "Kostas" not in str(caught.value) and "Vren" not in str(caught.value)


@pytest.mark.parametrize(
    "form, owner",
    [
        ("Μαρία", "PERSON_1.2"),
        ("ΜΑΡΙΑΣ", "PERSON_1.2"),
        ("maria", None),
        ("μαρία_λανάρη", "PERSON_1"),
        ("Μαρία Παππά", None),
        ("Παππά Μαρία", None),
        ("Mark", "PERSON_2"),
        ("=Mark", "PERSON_2"),
        ("mark", "PERSON_2"),
        ("=mark", None),
        ("=Μαρία", "PERSON_1.2"),
        ("85-72-14-9", "HOST_1"),
    ],
)
def test_a_form_belongs_to_one_entry(form, owner):
    if owner is None:
        assert edit.add(OWN, "PERSON", form)[1] == "PERSON_4"
        return
    with pytest.raises(edit.NotTaken) as caught:
        edit.add(OWN, "PERSON", form)
    assert f"{owner} " in str(caught.value) and form not in str(caught.value)


def test_a_new_form_that_would_find_another_is_the_form_of_that_one():
    listed = {"PERSON_1": ("Kostas Vren", "=Mark")}
    with pytest.raises(edit.NotTaken, match="PERSON_1.2 is"):
        edit.add(listed, "PERSON", "mark")


def test_a_form_that_its_own_entry_has_is_no_second_one():
    for form in ("Μαρία", "ΜΑΡΙΑ", "Μαρίας", "=Μαρία"):
        with pytest.raises(edit.AlreadyThere) as caught:
            edit.add(OWN, "PERSON_1", form)
        assert caught.value.name == "PERSON_1.2"
    # One that is found more widely than the "=" form is new.
    assert edit.add(OWN, "PERSON_2", "Mark")[1] == "PERSON_2.2"


def test_blanks_around_a_form_are_not_part_of_it():
    assert edit.add({}, "PERSON", "  Kostas Vren ")[0] == {"PERSON_1": ("Kostas Vren",)}
    assert edit.add({}, "USER", "= zoe ")[0] == {"USER_1": ("=zoe",)}


def test_a_number_has_four_digits_at_most():
    with pytest.raises(edit.NotTaken, match="9999"):
        edit.add({"PERSON_9999": ()}, "PERSON", "Kostas Vren")


# ── What a form will also hide ───────────────────────────────────────────


@pytest.mark.parametrize(
    "where, form, says",
    [
        ("ACCOUNT", "zoecodes", "="),
        ("PERSON", "Liv", "="),
        ("HOST", "nas", "="),
        ("ACCOUNT", "=zoecodes", None),
        ("HOST", "harbour-box", None),
        ("HOST", "nx7", None),
        ("HOST", "85.72.14.9", None),
        ("PERSON", "Kostas Vren", None),
        ("PERSON", "Kostas", "same name"),
        ("PERSON", "=Kostas", None),
        ("PERSON", "Νίκος", "same name"),
        ("CLIENT", "Lanternworks", None),
        ("PERSON_1", "Λανάρη", None),
        ("PERSON_1", "Μαράκι", "same name"),
    ],
)
def test_what_a_short_form_would_hide_is_said(where, form, says):
    after, name = edit.add({"PERSON_1": ("Μαρία Λανάρη",)}, where, form)
    doubts = edit.doubts(after, name)
    if says is None:
        assert doubts == []
    else:
        assert len(doubts) == 1 and says in doubts[0] and form not in doubts[0]


@pytest.mark.parametrize("form", ["server", "=server", "Results"])
def test_a_form_that_is_also_a_field_of_an_answer_is_said_to_stay_visible(form):
    after, name = edit.add({}, "HOST", form)
    said = [line for line in edit.doubts(after, name) if "field" in line]
    assert len(said) == 1 and "visible" in said[0] and form.strip("=") not in said[0]


# ── One that leaves ──────────────────────────────────────────────────────


def test_an_entry_that_leaves_keeps_its_number():
    assert edit.remove(OWN, "person_1") == {**OWN, "PERSON_1": ()}


def test_a_form_that_leaves_keeps_its_place():
    assert edit.remove(OWN, "PERSON_1.2")["PERSON_1"] == ("Μαρία Λανάρη", "")
    assert edit.remove(OWN, "PERSON_1.1")["PERSON_1"] == ("", "Μαρία")  # the first form alone
    assert edit.remove(OWN, "HOST_1.2")["HOST_1"] == ("85.72.14.9", "")


@pytest.mark.parametrize(
    "name",
    [
        *("PERSON_9", "PERSON_3", "PERSON_1.3", "PERSON_1.0", "PERSON_1.01", "PERSON_1.²"),
        *("PERSON_4.2", "PERSON", "", "Μαρία"),
    ],
)
def test_what_is_not_there_cannot_leave(name):
    with pytest.raises(edit.NotTaken) as caught:
        edit.remove({**OWN, "PERSON_4": ("Kostas Vren", "")}, name)
    assert "Μαρία" not in str(caught.value)


def test_the_config_folder_is_told_by_its_list(tmp_path, monkeypatch):
    """As with the key: the first store in the old folder must not take the list away."""
    monkeypatch.delenv("MEMPALACE_CONFIG_DIR")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    entries.save({"PERSON_1": ("Kostas Vren",)})
    store = tmp_path / ".mempalace" / "palace" / "chroma.sqlite3"
    store.parent.mkdir(parents=True)
    store.touch()
    assert paths.config_dir() == tmp_path / ".config" / "mempalace"
    assert entries.current().listed.form("PERSON_1") == "Kostas Vren"
