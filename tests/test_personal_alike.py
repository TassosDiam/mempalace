"""Without a key two values of one kind are shown the same, ``[BIRTH]`` and ``[BIRTH]``. When an agent
writes their drawer anew, each goes back to where the words say, and none to where they do not."""
# ruff: noqa: F811  (the fixtures of the old palace)

import json
import random
import time

import pytest
from _old_palace import _call, hidden_names, settings  # noqa: F401
from test_personal_answers import palace  # noqa: F401
from test_personal_rules_back import _add, _drawer_with, _raw, _said, _without_a_key

from mempalace import redact_gates
from mempalace.mcp_server import StandInRefused, validate_tool_arguments
from mempalace.personal import given, mask
from mempalace.personal.before import Before
from mempalace.personal.spans import NotOpened

A, B, C = "1984-03-12", "1990-07-01", "1957-11-23"
OWNER = f"the owner of the boat was born {A} ; his sister was born {B} ; end"
CREW = (
    f"Nikos, who has the boat, was born {A}. Eleni, who has the shop, was born {B}. "
    f"Petros, who has the van, was born {C}."
)
LINES = f"Owner: born {A}\nSister: born {B}\nSon: born {C}\n"
WHICH = "do not say which"


@pytest.fixture(autouse=True)
def _no_key(palace, hidden_names, monkeypatch):
    """Every test has a palace, a list and no key."""
    _without_a_key(monkeypatch)


def _over(was, text):
    """What is stored when ``text`` is put over ``was``, and what the answer says stayed."""
    with pytest.MonkeyPatch.context() as mp:
        drawer, _ = _drawer_with(mp, was)
    answer = _call("mempalace_update_drawer", {"drawer_id": drawer, "content": text})
    assert "error" not in answer, answer
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        stored = _said(_call("mempalace_get_drawer", {"drawer_id": drawer}))["content"]
    told = answer["result"]["content"][1:]
    return stored, json.loads(told[0]["text"])["kept_as_text"] if told else []


def _refused(was, text):
    with pytest.MonkeyPatch.context() as mp:
        drawer, _ = _drawer_with(mp, was)
        with pytest.raises(StandInRefused, match=WHICH):
            asked = {"drawer_id": drawer, "content": text}
            validate_tool_arguments("mempalace_update_drawer", asked)
        assert was in _raw(mp).replace("\\n", "\n")
    return True


# ── The words say which ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "was, text",
    [
        (OWNER, "the owner of the boat was born {A} ; his sister was born {B} ; end\none more"),
        (OWNER, "a note.\nthe owner of the boat was born {A} ; his sister was born {B} ; end"),
        (OWNER, "his sister was born {B} ; the owner of the boat was born {A} ; end"),
        (OWNER, "his sister was born {B} ; end"),
        (OWNER, "His sister was born {B}. The owner was born 1985-01-02."),
        (OWNER, "the owner of the boat was born {A} ; end"),
        (OWNER, "the owner of the boat was born 1985-01-02 ; his sister was born {B} ; end"),
        (OWNER, "the owner of the boat was born {A} ; his sister was born 1991-02-03 ; end"),
        (OWNER, "born 1985-01-02 is the owner, and 1991-02-03 his sister"),
        (LINES, "Sister: born {B}\nOwner: born {A}\nSon: born {C}\n"),
        (LINES, "Son: born {C}\nSister: born {B}\n"),
        (LINES, "Family\n\nOwner: born {A}\n\nSister: born {B}\n\nSon: born {C}\n"),
        # one of them in other words: the others are in their places
        (OWNER, "the owner of the boat was born {A} ; Eleni was born on {B} ; end"),
        (OWNER, "the owner of the boat was born {A} ; his brother was born {B} ; end"),
        (LINES, "Owner: born {A}\nThe sister was born {B}\nSon: born {C}\n"),
        (f"Ann born {A}, in Rome. Bob born {B}, in Bern.", "Ann born {A}, in Rome. Bob born {B}, in Rome."),
        # only one of them is another day now, and nothing else tells them apart
        (f"born {A}\nborn {B}\nborn {C}\n", "born {A}\nborn 1999-01-02\nborn {C}\n"),
        # two more words, and one is gone
        (CREW, "Yes: Nikos, who has the boat, was born {A}, I think.\nEleni, who has the shop, was born {B}, as well."),
    ],
)  # fmt: skip
def test_each_goes_where_its_words_are(was, text):
    shown = text.format(**dict.fromkeys("ABC", "[BIRTH]"))
    assert _over(was, shown) == (text.format(A=A, B=B, C=C), [])


@pytest.mark.parametrize(
    "text", ["{} is his birthday", "(born {})", "He came in May. Born {}!", "Birthday: {}"]
)
def test_the_only_one_goes_back_in_any_words(text):
    was = f"the owner was born {A}, in the old town"
    assert _over(was, text.format("[BIRTH]")) == (text.format(A), [])


@pytest.mark.parametrize("text", ["Birthday: born\n{}", "born x{}"])
def test_it_is_not_lost_where_it_would_be_shown(monkeypatch, text):
    """As a text it would stand for nothing: nobody could put the value back."""
    drawer, _ = _drawer_with(monkeypatch, f"the owner was born {A}, in the old town")
    asked = {"drawer_id": drawer, "content": text.format("[BIRTH]")}
    with pytest.raises(StandInRefused, match="would be shown there"):
        validate_tool_arguments("mempalace_update_drawer", asked)


def test_so_do_two_that_are_the_same():
    was = f"Owner: born {A}. His twin: born {A}."
    text = "Two were born {0}, and that is {0}"
    assert _over(was, text.format("[BIRTH]")) == (text.format(A), [])


_TWO = pytest.mark.parametrize("kind, a, b", [
    ("EMAIL", "maria@firm.gr", "nikos@firm.gr"),
    ("IP", "85.72.14.9", "91.138.77.204"),
    ("PHONE", "+30 694 731 5528", "+30 210 765 4981"),
])  # fmt: skip


@_TWO
def test_it_is_the_same_for_every_kind(kind, a, b):
    was, name = f"To: {a}. Copy: {b}. Thanks", f"[{kind}]"
    text = f"Copy: {name}. To: {name}. Thanks"
    assert _over(was, text) == (f"Copy: {b}. To: {a}. Thanks", [])


@_TWO
def test_and_so_is_what_is_refused(kind, a, b):
    assert _refused(f"To: {a}. Copy: {b}. Thanks", f"First [{kind}], then [{kind}] ok")


# ── They do not ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "was, text",
    [
        (OWNER, "Sister: born {}. Owner: born {}."),
        (OWNER, "Owner: born {}. Sister: born {}."),
        (OWNER, "Eleni, born {} ; end"),
        (OWNER, "born {}"),
        (OWNER, "{}"),
        (LINES, "Owner: born {}\nThe sister was born {}\nThe son was born {}\n"),
        (LINES, "Daughter: born {}\n"),
        (f"Owner: born {A}. Sister: born {B}.", "The boat's owner was born {}."),
        # the words of the one are now beside the other
        (f"Ann born {A}, in Rome, Italy. Bob born {B}, in Bern.", "Bob born {}, in Rome, Italy."),
        # nobody can say which line is gone
        (f"born {A}\nborn {B}\nborn {C}\n", "born {}\nborn {}\n"),
        (f"born {A} is the owner ; born {B} is his sister", "born {} is his sister ; born {} is his sister"),
        # the place is that of the sister, and the words are those of the owner
        (OWNER, "the owner of the boat was born {} ; the owner of the boat was born {} ; end"),
        (OWNER, "the owner of the boat was born {} ; a copy: the owner of the boat was born {} ; end"),
        # one in the place of two
        (f"Owner: born {A}.", "He was born {}. She was born {}."),
    ],
)  # fmt: skip
def test_the_call_is_refused_where_they_do_not_say_it(was, text):
    assert _refused(was, text.replace("{}", "[BIRTH]"))


def test_which_of_three_in_a_row_is_gone_is_not_said():
    was = "ask a1@firm.gr b2@firm.gr c3@firm.gr"
    assert _refused(was, "ask [EMAIL] [EMAIL]")


def test_nor_whose_one_without_words_is():
    """An empty line before it is no word that says so."""
    assert _refused("maria@firm.gr\nBoss: nikos@firm.gr\nend", "New boss.\n[EMAIL]\nok")


def test_it_says_what_to_do():
    with pytest.raises(StandInRefused) as refused, pytest.MonkeyPatch.context() as mp:
        drawer, _ = _drawer_with(mp, OWNER)
        asked = {"drawer_id": drawer, "content": "born [BIRTH], born [BIRTH]"}
        validate_tool_arguments("mempalace_update_drawer", asked)
    said = str(refused.value)
    assert "[BIRTH]" in said and "as they were shown" in said and "one at a time" in said
    assert A not in said and B not in said


# ── One more than there were ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "was, text",
    [
        (f"Owner: born {A}.", "Owner: born {}. Brother: born [BIRTH]."),
        (f"Owner: born {A}.", "Brother: born [BIRTH].\nOwner: born {}."),
        (f"Owner: born {A}.", "Owner: born {}. To repeat it, owner: born [BIRTH]."),
    ],
)
def test_it_can_be_of_another_drawer_and_stays_a_text(was, text):
    """An agent that copies it from somewhere else means another value than the one that is here."""
    assert _over(was, text.replace("{}", "[BIRTH]")) == (text.replace("{}", A), ["[BIRTH]"])


def test_so_does_one_in_a_drawer_that_had_none():
    with pytest.MonkeyPatch.context() as mp:
        _drawer_with(mp, OWNER)
    text = "Brother: born [BIRTH]."
    assert _over("nobody is here", text) == (text, ["[BIRTH]"])


def test_those_that_were_all_stored_as_a_text_can_be_moved_and_repeated():
    with pytest.MonkeyPatch.context() as mp:
        _drawer_with(mp, OWNER)
    text = "one [BIRTH], two [BIRTH] and [BIRTH]"
    assert _over("the docs show [BIRTH] ; end", text) == (text, ["[BIRTH]"])


def test_one_that_was_stored_as_a_text_stays_one():
    was = f"the docs show [BIRTH] ; the owner was born {A} ; end"
    shown = was.replace(A, "[BIRTH]")
    assert _over(was, shown + " ok") == (was + " ok", ["[BIRTH]"])
    assert _refused(was, "here is [BIRTH]")


# ── A process that showed none ───────────────────────────────────────────


@pytest.mark.parametrize("value, kind", [(A, "BIRTH"), ("maria@firm.gr", "EMAIL")])
def test_what_another_process_showed_goes_back(monkeypatch, value, kind):
    """A session began anew, and its agent has the text from before."""
    drawer, shown = _drawer_with(monkeypatch, f"born {value} in the old town")
    given.clear()
    answer = _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown + ", ok"})
    assert len(answer["result"]["content"]) == 1
    assert f"born {value} in the old town, ok" in _raw(monkeypatch)


def test_it_does_so_with_other_marks_beside_it_and_a_new_one_is_told(monkeypatch):
    drawer, _ = _drawer_with(monkeypatch, f"Owner: born {A}.")
    given.clear()
    text = "Owner: (born [BIRTH]). Brother: born [BIRTH]."
    answer = _call("mempalace_update_drawer", {"drawer_id": drawer, "content": text})
    assert "[BIRTH]" in answer["result"]["content"][1]["text"]
    assert f"Owner: (born {A}). Brother: born [BIRTH]." in _raw(monkeypatch)


def test_and_what_it_cannot_place_is_refused_there_too(monkeypatch):
    drawer, _ = _drawer_with(monkeypatch, OWNER)
    given.clear()
    asked = {"drawer_id": drawer, "content": "born [BIRTH] and born [BIRTH]"}
    with pytest.raises(StandInRefused, match=WHICH):
        validate_tool_arguments("mempalace_update_drawer", asked)


def test_a_word_in_brackets_is_a_text_where_the_drawer_hides_none(monkeypatch):
    given.clear()
    assert _over("a stone", "write [EMAIL] here") == ("write [EMAIL] here", [])


# ── Models ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "said, opened",
    [
        ("his sister was born [BIRTH]", f"his sister was born {B}"),
        ("one was born [BIRTH]", None),
        ("two: [BIRTH] and [BIRTH]", None),
    ],
)
def test_what_a_model_says_of_two_is_kept_where_it_says_which(said, opened):
    assert redact_gates.model_answers(OWNER)(said) == opened


# ── Long ones ────────────────────────────────────────────────────────────


def _people(count, seed=7):
    rng = random.Random(seed)
    names = ["".join(rng.choices("abdeiklmnorstu", k=7)) for _ in range(count)]
    days = [f"{rng.randrange(1930, 2011)}-{n % 12 + 1:02}-{n % 28 + 1:02}" for n in range(count)]
    return [f"{name}, born {day}\n" for name, day in zip(names, days)]


def _placed(was, text):
    before = Before(mask.current(), was)
    return {start: mark.words for start, mark in before.links(text).items()}


def test_many_go_back_and_a_line_that_is_gone_moves_none():
    lines = _people(300)
    shown = [line[: line.index("born ")] + "born [BIRTH]\n" for line in lines]
    del shown[150], lines[150]
    shown[20], shown[21] = shown[21], shown[20]
    lines[20], lines[21] = lines[21], lines[20]
    placed = _placed("".join(_people(300)), "".join(shown))
    days = [line.rpartition(" ")[2].strip() for line in lines]
    assert [words for _, words in sorted(placed.items())] == days


def test_a_list_of_nothing_else_can_be_added_to():
    was = "".join(f"- {line.rpartition(', ')[2]}" for line in _people(60))
    shown = mask.current().text(was)
    for text in (shown + "more", "Birthdays\n" + shown, shown.replace("\n", "\n", 1) + "\n"):
        placed = _placed(was, text)
        assert len(placed) == 60 and len(set(placed.values())) > 50


@pytest.mark.parametrize("line", ["born [BIRTH]\n", "a b c [BIRTH] d\n", "[BIRTH] "])
def test_it_takes_no_longer_than_it_may(line):
    """As many as a drawer can hold, and every one in other words than before."""
    was = "".join(f"born {line.rpartition(' ')[2]}" for line in _people(4_000))
    begun = time.process_time()
    with pytest.raises(NotOpened, match=WHICH):
        _placed(was, line * 3_999)
    assert time.process_time() - begun < 4


def test_a_drawer_with_them_is_written_back_as_it_was(monkeypatch):
    drawer, shown = _drawer_with(monkeypatch, OWNER)
    answer = _call("mempalace_update_drawer", {"drawer_id": drawer, "content": shown})
    assert len(answer["result"]["content"]) == 1
    assert OWNER in _raw(monkeypatch)


def test_in_a_new_drawer_it_is_a_text_and_the_answer_says_so(monkeypatch):
    _drawer_with(monkeypatch, OWNER)
    answer = _add("her twin was born [BIRTH]")
    assert "[BIRTH]" in answer["result"]["content"][1]["text"]
    assert "her twin was born [BIRTH]" in _raw(monkeypatch)
