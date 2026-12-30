"""The parts of ``mempalace privacy scan``: values looked for by pieces, a stored row judged by the
gate of its store, and the drawers of one file read as one text.

Every value here is random and made at run time.
"""

import json
import random
import re

import pytest
from _filled_home import _jwt, _private_key
from _old_palace import _password, _rand, _token, _words

from mempalace import redact, redact_gates
from mempalace.convo_miner import chunk_exchanges
from mempalace.miner import chunk_text
from mempalace.privacy_check import judge
from mempalace.privacy_check.known import _MIN_LENGTH
from mempalace.privacy_check.needles import (
    KEY,
    Needles,
    Search,
    _key_at,
    looked_for,
    says_something,
)

_rng = random.Random(291226)


# ── Values looked for by pieces ──────────────────────────────────────────


def _found(value, text):
    whole, part = Needles([value]).find(text.encode())
    return "whole" if whole else "part" if part else None


def test_a_value_is_found_whole_in_any_case():
    value = _token()
    assert _found(value, f"seen {value} here") == "whole"
    assert _found(value, f"seen {value.lower()} here") == "whole"
    assert _found(value, f"seen {_token()} here") is None


def test_a_value_is_found_in_the_forms_json_and_the_graph_write():
    value = 'pä"ss_' + _rand(9)
    assert _found(value, json.dumps({"a": value})) == "whole"
    assert _found(value, json.dumps({"a": value}, ensure_ascii=False)) == "whole"
    value = _password().replace("-", "_")
    assert _found(value, "t_db_uses_" + value.lower().replace("_", "%5F")) == "whole"


@pytest.mark.parametrize("cut", (5, 11, 20, 30))
def test_a_piece_of_a_cut_value_is_found(cut):
    value = _token()
    assert _found(value, value[:cut] + "\0\0page\0\0" + value[cut:]) == "part"


def test_the_half_of_a_value_of_sixteen_characters_is_found():
    value = _rand(18)
    assert _found(value, f"… {value[:9]}") == "part"
    short = "k7Tq2xB9wm4Rz8p"
    assert _found(short, f"… {short[7:]}") is None, "the halves of 15 characters say too little"


def test_a_value_of_many_lines_is_found_by_one_of_them():
    key = _private_key()
    lines = key.splitlines()
    assert _found(key, f"x{lines[7]}y") == "part"
    assert _found(key, lines[0] + "\n" + _rand(64) + "\n" + lines[-1]) is None
    assert _found(key, json.dumps(key)) == "whole"


def test_a_short_line_of_a_value_and_the_end_of_a_long_one_are_pieces():
    value = "k7Tq2-xB9w\nm4Rz8-pL1s"
    assert _found(value, "… k7Tq2-xB9w …") == "part"
    value = _rand(24) + "k7Tq2-xB9wm4Rz8p"
    assert _found(value, value[-20:]) == "part"


def test_a_piece_that_two_values_share_names_both():
    shared = "k7Tq2-xB9wm4Rz8p"
    one, two = shared + _rand(16), shared + _rand(16)
    needles = Needles([one, two])
    assert needles.find(shared.encode()) == (set(), {0, 1})
    assert needles.find(one.encode()) == ({0}, {1})


def test_the_words_of_a_phrase_are_no_piece_of_it():
    phrase = "lantern under the old harbour bridge 1987"
    assert _found(phrase, f"note: {phrase}") == "whole"
    assert _found(phrase, "the lantern under the old mill") is None


@pytest.mark.parametrize("half", ("gWBOLltjHq", "x7Kq29-bTz"))
def test_a_piece_with_letters_only_is_looked_for_when_it_is_no_word(half):
    assert _found(half + "harbourOld", f"… {half}") == "part"
    assert _found(half + "harbourOld", "the harbourOld") is None


def test_find_names_the_values_by_their_number():
    values = [_token(), _token(), _token()]
    needles = Needles(values)
    text = f"{values[2]} and {values[0][:25]}"
    assert needles.find(text.encode()) == ({2}, {0})


def test_a_file_is_searched_over_the_ends_of_its_blocks(tmp_path):
    value = _token()
    path = tmp_path / "store.bin"
    needles = Needles([value])
    for at in range(80, 120, 3):
        path.write_bytes(b"\0" * at + value.encode() + b"\0" * 200)
        found = [needles.find_in_file(str(path), start, 100) for start in range(0, 350, 100)]
        assert {0} in [whole for whole, _ in found], at


# ── Many strings in one pass ─────────────────────────────────────────────


def _one_by_one(strings, data):
    places = set()
    for text in strings:
        at = data.find(text)
        while at != -1:
            places.add((text, at))
            at = data.find(text, at + 1)
    return places


@pytest.mark.parametrize("size", (0, 7, 8, 9, 300, 3_000, 40_000))
def test_every_place_of_every_string_is_found(size):
    """Few letters, so that strings overlap, repeat and begin alike."""
    data = "".join(_rng.choice("abc") for _ in range(size)).encode()
    strings = {data[at : at + _rng.randrange(8, 40)] for at in range(0, size, 1 + size // 60)}
    strings = {text for text in strings if len(text) >= 8} | {b"abcabcabX", b"never in it"}
    if size >= 8:
        strings |= {data[:8], data[-8:]}
    found = list(Search(strings).places(data))
    assert len(found) == len(set(found)) and set(found) == _one_by_one(strings, data)


def test_a_string_is_found_over_the_ends_of_the_steps_of_the_pass():
    step = 1 << 20
    text = b"k7Tq2-xB9wm4Rz8p"
    search, size = Search([text]), 2 * step + len(text)
    for start in (0, *(n * step + near for n in (1, 2) for near in range(-20, 10)), 2 * step):
        data = b"\0" * start + text + b"\0" * (size - start - len(text))
        if start + len(text) <= size:
            assert list(search.places(data)) == [(text, start)], start


def test_strings_of_many_kinds_are_told_apart():
    tokens = [_token().lower().encode() for _ in range(3000)]
    data = b" ".join(tokens[::2])
    assert {text for text, _ in Search(tokens).places(data)} == set(tokens[::2])


def test_a_string_is_not_looked_up_by_its_dashes():
    """A key of dashes would stop at every line of a table; where it can, a string has another."""
    line = b"-" * 40
    for text in (line + b"kqzvw7Xk29", b"kqzvw7Xk29" + line, line + b"kqzvw7Xk29" + line):
        at = _key_at(text)
        assert len(set(text[at : at + KEY])) == KEY, text
        assert list(Search([text]).places(b"\n".join([line, text, line]))) == [(text, 41)]
    assert list(Search([line]).places(b"x" + line)) == [(line, 1)]


def test_a_value_or_a_piece_of_one_stands_over_a_cut():
    value = _password() + _rand(24)
    needles = Needles([value])
    assert needles.cut(f"x {value[:9]}", f"{value[9:]} x")
    assert not needles.cut(f"x {value}", "and more") and not needles.cut("and", f"{value} x")
    assert not needles.cut("and", "more")
    # The piece is the last 16 characters, and the rest of the value is gone.
    assert needles.cut(value[-16:-8], value[-8:])


def test_a_pass_with_nothing_to_look_for_finds_nothing():
    assert list(Search([]).places(b"x" * 5000)) == []
    assert Needles([]).find(b"x" * 5000) == (set(), set())


def test_no_value_is_shorter_than_what_a_pass_looks_up():
    assert KEY <= _MIN_LENGTH


def test_a_string_is_found_in_its_own_text_only():
    texts = [b"one kqzvw-Xk", b"29LmQpR", b"", b"kqzvw-Xk29LmQpR kqzvw-Xk29LmQpR", b"x"]
    assert set(Search([b"kqzvw-Xk29LmQpR"]).in_texts(texts)) == {(b"kqzvw-Xk29LmQpR", 3)}
    assert set(Search([b"29LmQpR" + b"k"]).in_texts(texts)) == set()


def test_many_values_cost_about_what_a_few_do():
    """One look at the text for each value took minutes with some thousand of them."""
    from time import perf_counter

    data = (_words(2_000_000)).encode()
    few, many = Needles([_token() for _ in range(5)]), Needles([_token() for _ in range(4000)])

    def best(needles):
        times = []
        for _ in range(3):
            began = perf_counter()
            needles.find(data)
            times.append(perf_counter() - began)
        return min(times)

    assert best(many) < 20 * best(few)


# ── Which values are looked for ──────────────────────────────────────────


@pytest.mark.parametrize(
    "value, plain, wanted",
    (
        ("kqzvw-Xk29LmQpR", False, True),
        ("correct-horse-battery", True, True),
        ("plum kettle harbour", True, True),
        ("my_pass", True, False),  # 7 characters
        ("read-only", True, True),
        ("ab-ab-ab", True, False),  # 3 different ones
        ("sunnymountains", True, False),
        ("sunnymountainlake", True, True),
        ("SunnyMountain", True, False),
        ("somewhere-", True, False),
        ("2026-12-30", True, False),
        ("4821 7733 9210 5543", True, False),
        ("/run/secrets/api_token", True, False),
        ("https://db.example.org/app", True, False),
        ("db.internal.example.org", True, False),
        ("db.internal.example.org:5432", True, False),
        ("registry-internal.example.org", True, False),
        ("10.20.30.40:5432", True, False),
        ("release-2026.12.30", True, False),
        ("kqzvw.Xk29LmQpR", False, True),
        ("Xk29LmQpR.kqzvw", False, True),
        ("abc.kqzvwXk29Lm:5432", False, True),
        ("https://example.org/some-long-path", True, False),
        ("", True, False),
    ),
)
def test_which_hidden_values_are_looked_for(value, plain, wanted):
    assert says_something(value) is not plain
    assert looked_for(value) is wanted


# ── Names ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value, name, shown",
    (
        ("kqzvw-Xk29LmQpR", "kqzvw-Xk29LmQpR", "<known secret>"),
        ("kqzvw-Xk29LmQpR", "a_kqzvw_xk29lmqpr_1", "a_<known secret>_1"),
        ("kqzvw-Xk29LmQpR", "KQZVW  xk29lmqpr", "<known secret>"),
        ("kq+zvw=Xk29LmQpR", "kq_zvw_xk29lmqpr", "<known secret>"),
        ("kqzvw-Xk29LmQpR7", "w_lmqpr7", "w_lmqpr7"),
        ("kqzvw7Xk29LmQpR7", "w_29lmqpr7_x", "w_<known secret>_x"),
        ("kqzvw7Xk29LmQpR7", "w_xk29lmqp_x", "w_<known secret>_x"),
        ("kqzvw7Xk29LmQpR7", "w_xk29lmq_x", "w_xk29lmq_x"),  # 7 characters
        (
            "kq7zvwXk29LmQpR4tB8nHs3Jy6Wd1Fg5Cx0Mv2Pz",
            "kq7zvwXk29LmQpR4tB8nHs3Jy6Wd1Fg5Cx0/a",
            "<known secret>/a",
        ),
        ("abcdef-Kq7mZpLwRt-uvxyz", "w-def-kq7mzplwrt-uvxyz", "w-<known secret>"),
        ("abcdef-Kq7mZpLwRt-uvxyz", "abcdef_kq7mzp/x", "<known secret>/x"),
        ("correct mountains battery 7", "mountains_app", "mountains_app"),
        ("correct mountains battery 7", "correct-mountains_app", "<known secret>_app"),
        ("kqzvw-Xk29LmQpR", "drawer_shop_general_12", "drawer_shop_general_12"),
        ("@@##kq$$%%^^&&zv", "w-@@##KQ$$%%^^&&zv.md", "w-<known secret>.md"),
        ("Κωδικός-7Ξενία", "φάκελος κωδικός_7ξενία τέλος", "φάκελος <known secret> τέλος"),
        ("kqzvw-Xk29LmQpR", "İİ kqzvw-xk29lmqpr İ", "İİ <known secret> İ"),
        ("kqzvw-Xk29LmQpR", "kqzvw-Xk29LmQpRkqzvw_xk29lmqpr", "<known secret>"),
        ("kqzvw-Xk29LmQpR", "", ""),
    ),
)
def test_a_name_shows_no_value_in_any_spelling(value, name, shown):
    assert Needles([value]).hide(name) == shown


def test_a_name_with_two_values_shows_neither():
    one, two = _token(), _password()
    shown = Needles([one, two]).hide(f"{one.lower()}/x/{two.upper()}")
    assert shown == "<known secret>/x/<known secret>"


def test_with_no_values_a_name_is_left_as_it_is():
    assert Needles([]).hide("drawer_shop_1") == "drawer_shop_1"


# ── One row judged by its gate ───────────────────────────────────────────


def test_a_row_is_judged_as_the_store_gate_reads_it():
    token, password = _token(), _password()
    judged = judge.judge("row", (f"Alice pasted {token}", {"wing": "shop", "password": password}))
    assert judged.kinds == {"github": 1, "assignment": 1}
    assert set(judged.values) == {token, password}
    assert token not in json.dumps(judged.clean) and password not in json.dumps(judged.clean)


def test_a_row_with_nothing_to_hide_has_no_kinds():
    row = ("A plain note.", {"wing": "shop", "chunk_index": 0})
    judged = judge.judge("row", row)
    assert not judged.kinds and judged.values == () and judged.clean == row


def test_the_metadata_of_a_row_is_read_as_the_gate_reads_it():
    token, password = _token(), _password()
    meta = {
        "source_file": f"/srv/{token}/a.md",
        "room": password,
        "note": [f"DB_PASSWORD={password}", 3],
        "api_key": password,
        token: "a key is text too",
        "content_hash": _rand(32, "0123456789abcdef"),
        "chunk_index": 4,
    }
    with redact.trial():
        hidden = redact_gates.redact_row("plain", meta)[1]
    clean = judge.judge("row", ("plain", meta)).clean[1]
    shape = lambda value: re.sub(r"hmac:\w+", "", json.dumps(value))  # noqa: E731
    assert shape(clean) == shape(hidden) and clean != meta
    assert judge.judge("row", ("plain", None)).clean == ("plain", None)


def test_what_was_hidden_already_is_not_counted_again():
    row = (f"Alice pasted {_token()}", {"wing": "shop", "password": _password()})
    clean = judge.judge("row", row).clean
    assert not judge.judge("row", clean).kinds


def test_a_private_span_in_the_graph_has_its_own_name():
    entity = {"id": "x", "name": "Alice <private>likes tea</private>", "type": "person"}
    assert judge.judge("entities", entity).kinds == {"private": 1}


def test_a_name_in_the_graph_is_read_as_text():
    password = _password()
    entity = {"id": f"db_password={password}", "name": f"DB_PASSWORD={password}", "type": "x"}
    judged = judge.judge("entities", entity)
    assert password in judged.values and password not in json.dumps(judged.clean)


def test_an_id_of_the_graph_with_a_token_is_found_without_its_name():
    token = _token()
    fact = {"id": f"t_a_uses_{token.lower()}_0123456789ab", "subject": "a", "object": "b"}
    assert judge.judge("triples", {**fact, "predicate": "uses"}).kinds


def test_an_error_of_the_detector_does_not_quote_the_text(monkeypatch):
    token = _token()

    def broken(text, *a, **k):
        raise ValueError(text)

    monkeypatch.setattr("mempalace.redact.redact", broken)
    with pytest.raises(Exception) as failed:
        judge.judge("row", (token, {}))
    assert token not in repr(failed.value) + repr(failed.value.__cause__)


# ── The drawers of a file as one text ────────────────────────────────────


def _rows(texts, **meta):
    return [
        judge.Drawer(f"d{i}", text, {"source_file": "/srv/a", "chunk_index": i, **meta})
        for i, text in enumerate(texts)
    ]


def _convo(secret):
    text = f"> What did we set up?\n{_words(_rng.randrange(300, 900))}\n{secret}\n{_words(600)}\n"
    return _rows([c["content"] for c in chunk_exchanges(text)], ingest_mode="convos")


def _file(secret):
    text = f"{_words(_rng.randrange(300, 900))}\n{secret}\n{_words(600)}"
    return _rows([c["content"] for c in chunk_text(text, "/srv/a")])


def _cut(drawers):
    series, gaps = judge.series(drawers)
    assert gaps == 0 and len(series) == 1
    return judge.judge_series(series[0])


def _holds(drawers, secret):
    """The drawers with a piece of ``secret`` that would be left in them, read one by one."""
    ids = set()
    for d in drawers:
        clean = judge.judge("row", (d.document, d.metadata)).clean[0]
        lines = [line for line in secret.splitlines() if "-----" not in line]
        if any(line[i : i + 8] in clean for line in lines for i in range(len(line) - 7)):
            ids.add(d.id)
    return ids


@pytest.mark.parametrize("make", (_convo, _file))
@pytest.mark.parametrize("secret", (_jwt, _private_key))
def test_a_secret_cut_by_the_end_of_a_drawer_is_found(make, secret):
    seen = 0
    for _ in range(12):
        value = secret()
        drawers = make(value)
        left = _holds(drawers, value)
        cut = _cut(drawers)
        assert left <= cut.ids
        assert bool(cut.kinds) == bool(cut.ids)
        seen += bool(left)
    assert seen, "no drawer was left with a piece, so the test shows nothing"


def test_a_label_and_its_value_in_two_drawers_are_read_together():
    password = _password()
    first = _words(780) + "DB_PASSWORD="
    cut = _cut(_rows([first, password + "\n" + _words(300)], parent_drawer_id="p"))
    assert cut.kinds == {"assignment": 1} and cut.ids == {"d1"} and cut.values == (password,)


def test_what_each_drawer_hides_alone_is_not_counted_again():
    drawers = _rows([f"Alice pasted {_token()}\n{_words(300)}", _words(200)], ingest_mode="convos")
    assert not _cut(drawers).kinds


def test_two_turns_are_not_glued_into_one_word():
    drawers = _rows(["> the DB_PASSWORD: ", "> hello-there9 is what I typed"], ingest_mode="convos")
    assert not _cut(drawers).kinds


def test_a_turn_that_begins_is_not_glued_to_the_one_before():
    drawers = _rows([f"> DB_PASSWORD={_password()}", "> thanks"], ingest_mode="convos")
    assert not _cut(drawers).kinds


def test_a_cut_after_a_blank_adds_no_line():
    password = _password()
    texts = [_words(790) + "xxxxxxxxxx", "and then DB_PASSWORD: ", f"{password}\n{_words(100)}"]
    assert _cut(_rows(texts, ingest_mode="convos")).values == (password,)


@pytest.mark.parametrize("indexes", ((0, 2), (1, 2), (0, 0), (0, "x")))
def test_drawers_with_a_gap_are_not_joined(indexes):
    drawers = [
        d._replace(metadata={**d.metadata, "chunk_index": i}) for d, i in zip(_rows("ab"), indexes)
    ]
    assert judge.series(drawers) == ([], 1)


def test_only_drawers_of_one_file_filed_one_way_are_joined():
    alone = [
        judge.Drawer("a", "x", {"source_file": "", "chunk_index": 0}),
        judge.Drawer("b", "x", {"source_file": "", "chunk_index": 1}),
        judge.Drawer("c", "x", {"chunk_index": 0}),
        judge.Drawer("d", "x", None),
        judge.Drawer("e", "x", {"source_file": "/srv/no-number"}),
    ]
    assert judge.series(alone) == ([], 0)
    alone.append(judge.Drawer("f", "x", {"source_file": "/srv/no-number"}))
    assert judge.series(alone) == ([], 0), "filed one by one, so none of them is missing"
    for key, values in {
        "ingest_mode": ("convos", "sweep"),
        "extract_mode": ("exchange", "general"),
        "normalize_version": (3, 4),
        "wing": ("a", "b"),
    }.items():
        drawers = [d for v in values for d in _rows("ab", **{key: v})]
        assert [len(s) for s in judge.series(drawers)[0]] == [2, 2], key


def test_a_drawer_with_no_number_beside_the_others_is_a_text_of_its_own():
    drawers = [*_rows("ab"), judge.Drawer("n", "x", {"source_file": "/srv/a"})]
    series, gaps = judge.series(drawers)
    assert [[d.id for d in one] for one in series] == [["d0", "d1"]] and gaps == 0


def test_the_parts_of_one_entry_are_joined_by_their_parent():
    drawers = [d for p in "pq" for d in _rows("ab", source_file="", parent_drawer_id=p)]
    assert [len(s) for s in judge.series(drawers)[0]] == [2, 2]


def test_bookkeeping_rows_are_in_no_series():
    drawers = _rows("ab")
    drawers.append(judge.Drawer("_reg_1", "", {"source_file": "/srv/a", "ingest_mode": "registry"}))
    sentinel = {"source_file": "/srv/a", "chunk_index": -1, "is_sentinel": True}
    drawers.append(judge.Drawer("s", "", sentinel))
    series, gaps = judge.series(drawers)
    assert [len(s) for s in series] == [2] and gaps == 0
