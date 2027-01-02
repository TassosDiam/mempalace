"""A long text is stored in pieces, and each of them is read by itself. What an agent wrote with a
stand-in is never cut so that a piece shows a part of the value, or a value without its word."""
# ruff: noqa: F811  (the fixtures of the old palace)

import itertools
import json
import time

import pytest
from _old_palace import BY_FORM, WITH_A_WORD, _call, hidden_names, names_in, settings  # noqa: F401
from test_personal_answers import palace  # noqa: F401
from test_personal_rules_back import WHERE, _add, _drawer_with, _raw, _said, _without_a_key

from mempalace import hub_client, mcp_server, redact_gates, service
from mempalace.mcp_server import StandInRefused, validate_tool_arguments
from mempalace.personal import cutting, mask

VALUES = {kind: value for kind, (value, _) in {**BY_FORM, **WITH_A_WORD}.items()}
# One of the list, and some that need what is beside them more than the others do.
VALUES |= {
    "NAME": "Kzostas Vrendolak",
    "HOME": "/home/jqzorva/quaymazt-box",
    "ESCAPED": "\\u0391\\u03a6\\u039c 094019245",
    "ESCAPED_FAR": "\\u0391\\u03a6\\u039c " + "\\u03b1" * 20 + " 094019245",
    "FAR": "ΑΦΜ of the shop near the old harbour: 094019245",
    "BY_NAME": '"lat": 37.98381, "lng": 23.72754',
}
# What of each has to be hidden, where that is not all of it.
PARTS = {
    **{kind: (value.partition(" ")[2],) for kind, (value, _) in WITH_A_WORD.items()},
    "HOME": ("/home/jqzorva", "quaymazt-box"),
    "ESCAPED": ("094019245",),
    "ESCAPED_FAR": ("094019245",),
    "FAR": ("094019245",),
    "BY_NAME": ("37.98381", "23.72754"),
}
SIZE = 800
WORDS = "the harbour lantern was moved near old stone bridge before winter and nobody asked why "


def _words(length):
    """So many characters of text, with a blank as the last."""
    return (WORDS * (length // len(WORDS) + 1))[: length - 1].rstrip().ljust(length - 1, "x") + " "


def _shown(piece):
    return mask.current().text(piece, piece=True)


def _is_whole_and_hidden(kind, pieces, shown=None):
    """Whether each part of the value is in one of ``pieces``, and an agent reads it in none. Half of
    one says nothing of itself, so to look for it in what is shown would find none."""
    shown = list(map(_shown, pieces)) if shown is None else shown
    return all(
        any(part in piece for piece in pieces) and not any(part in piece for piece in shown)
        for part in PARTS.get(kind, (VALUES[kind],))
    )


@pytest.fixture(autouse=True)
def _a_list(palace, hidden_names, monkeypatch):
    """Every test has a palace, and a list."""
    monkeypatch.setattr(mask.paths, "home_folders", lambda: ("/home/jqzorva",))


# ── Where it is cut ──────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", VALUES)
def test_no_piece_shows_a_part_of_a_value_wherever_it_is(kind):
    value, size = VALUES[kind], 200
    for before in range(size - len(value) - 8, size + 8):
        text = f"{_words(before)}{value}, at noon. {_words(300)}"
        pieces = cutting.pieces(mask.current(), text, size)
        assert "".join(pieces) == text and max(map(len, pieces)) <= size
        assert _is_whole_and_hidden(kind, pieces), (before, pieces[:2])


@pytest.mark.parametrize("day", ["12/03/2019", "2019-03-12", "12 March 2019"])
def test_a_value_is_not_cut_from_the_word_that_says_what_it_is(day):
    """A date of this century at the start of a piece is taken for one of something else."""
    for before in range(170, 205):
        text = f"{_words(before)}born on {day}, at noon. {_words(300)}"
        pieces = cutting.pieces(mask.current(), text, 200)
        assert "".join(pieces) == text and max(map(len, pieces)) <= 200
        assert any(day in piece for piece in pieces), before
        assert not any(day in _shown(piece) for piece in pieces), before


def _list_of_places(pairs, between=", "):
    """It, and the two halves of each place in it."""
    points = [(f"37.9{n:02}81", f"23.7{n:02}54") for n in range(pairs)]
    listed = between.join(f'"lat": {lat}, "lng": {lng}' for lat, lng in points)
    return listed, [half for point in points for half in point]


@pytest.mark.parametrize("between", [", ", " \n and ", ",\n"])
@pytest.mark.parametrize("pairs", [1, 2, 3, 7, 12, 30])
def test_a_list_of_places_shows_none_of_them(pairs, between):
    """A half of one is taken for one with the half of the next, and the last has no other half: it
    can be far from the cut."""
    listed, halves = _list_of_places(pairs, between)
    for before in range(350, 405, 3):
        text = f"{_words(before)}{listed} at noon. {_words(500)}"
        shown = "".join(map(_shown, cutting.pieces(mask.current(), text, 400)))
        assert not [half for half in halves if half in shown], before


@pytest.mark.parametrize(
    "first",
    [
        "gps 38.12345, 24.54321 or ",  # one that is no half
        f'"lat": 38.12345, "lng": 523.7275 {_words(700)}',  # a half with no other one
    ],
)
def test_what_is_before_such_a_list_is_no_half_of_it(first):
    listed, halves = _list_of_places(30)
    for before in range(340, 400, 3):
        text = f"{_words(before)}{first}{listed} at noon. {_words(500)}"
        shown = "".join(map(_shown, cutting.pieces(mask.current(), text, 400)))
        assert not [half for half in halves if half in shown], before


@pytest.mark.parametrize("value", ['"born":"12/03/2019"', '"lat":41.12345,"lng":24.54321'])
def test_nor_is_it_shown_where_nothing_is_apart(value):
    """JSON without blanks."""
    for length in range(150, 200):
        text = f'{{"a":"{"x" * length}",{value},"b":"{"y" * 300}"}}'
        shown = "".join(map(_shown, cutting.pieces(mask.current(), text, 200)))
        for part in ("12/03/2019", "41.12345", "24.54321"):
            assert part not in shown, length


def test_nor_where_the_line_begins_with_that_word():
    for before in range(180, 205):
        text = f"{_words(before)}\nborn on 12/03/2019, at noon. {_words(300)}"
        pieces = cutting.pieces(mask.current(), text, 200)
        assert not any("12/03/2019" in _shown(piece) for piece in pieces), before


def test_nor_where_what_is_between_them_is_written_as_escapes():
    """Each letter is six then, and the word is as far as it can be."""
    value = "born " + "\\u03b1" * 20 + " 12/03/2019"
    for before in range(210, 410, 5):
        text = f"{_words(before)}{value}, at noon. {_words(300)}"
        pieces = cutting.pieces(mask.current(), text, 400)
        assert any("12/03/2019" in piece for piece in pieces), before
        assert not any("12/03/2019" in _shown(piece) for piece in pieces), before


def test_nor_where_the_piece_has_just_begun():
    """The cut before it is as far away as its word can be, and there is no room to go back more."""
    start = "d8:bb:c1:0a:7e:52 and stone and born on 12/03/2019 "
    for between in range(2, 45):
        text = f"{start}{_words(between)}born on 13/05/2018, at noon. {_words(100)}"
        for size in range(70, 110, 3):
            pieces = cutting.pieces(mask.current(), text, size)
            shown = "".join(map(_shown, pieces))
            assert "12/03/2019" not in shown and "13/05/2018" not in shown, (between, size)


def test_nor_where_only_the_same_one_behind_it_would_hide_it():
    """The next cut comes between the two here: the day at it has the word that is before both."""
    day = "12/03/2019"
    for before in range(180, 200, 2):
        for between in range(150, 180, 2):
            text = f"{_words(before)}born on {day}, {_words(between)}born on {day} or 13/05/2018 "
            pieces = cutting.pieces(mask.current(), text + _words(300), 200)
            assert not any(day in _shown(piece) for piece in pieces), (before, between)


def test_where_a_value_and_its_word_fit_in_no_piece_it_is_cut_as_ever():
    text = "the harbour born on 12/03/2019 and so on"
    pieces = cutting.pieces(mask.current(), text, 15)
    assert pieces == ["the harbour bor", "n on 12/03/2019", " and so on"]
    pieces = cutting.pieces(mask.current(), text, 18)
    assert pieces == ["the harbour ", "born on 12/03/2019", " and so on"]


@pytest.mark.parametrize("size", [13, 14])
def test_a_cut_can_go_back_to_right_before_a_value(size):
    """Where the piece has only just begun, there is no other place for it."""
    pieces = cutting.pieces(mask.current(), "at 5.9.12.20:9650 and so on", size)
    assert pieces[0] == "at " and "5.9.12.20:" in pieces[1]


def test_nor_from_what_behind_it_says_so():
    """Small numbers are a version, but for the port behind them."""
    for before in range(170, 205):
        text = f"{_words(before)}5.9.12.20:9650 is up. {_words(300)}"
        pieces = cutting.pieces(mask.current(), text, 200)
        assert any("5.9.12.20" in piece for piece in pieces), before
        assert not any("5.9.12.20" in _shown(piece) for piece in pieces), before


FAR = "born 2015-03-12.\n{}2015-03-12 and "  # what a drawer from before can hold


def test_one_that_no_cut_can_hide_moves_none():
    """It is far from its word, so it is seen in any piece, and it is only not cut itself."""
    for before in range(300, 420, 3):
        text = FAR.format(_words(before)) + _words(300)
        value = text.rindex("2015-03-12")
        cut = value if value < 400 < value + 10 else 400
        pieces = cutting.pieces(mask.current(), text, 200)
        assert list(itertools.accumulate(map(len, pieces)))[:2] == [200, cut], before


@pytest.mark.parametrize("kind", ["PLATE", "AFM", "IP", "BIRTH"])
def test_and_takes_no_other_with_it(kind):
    for before in range(300, 420, 3):
        text = f"{FAR.format(_words(before))}{VALUES[kind]}, at noon. {_words(300)}"
        assert _is_whole_and_hidden(kind, cutting.pieces(mask.current(), text, 200)), before


def test_many_values_in_a_row_are_each_whole():
    text = "; ".join(VALUES.values()) + "; "
    for before in range(0, 120, 7):
        text_here = _words(before + 1) + text * 4
        pieces = cutting.pieces(mask.current(), text_here, 200)
        assert "".join(pieces) == text_here and max(map(len, pieces)) <= 200
        assert all(_is_whole_and_hidden(kind, pieces) for kind in VALUES), before


def test_a_text_is_cut_as_ever_where_no_value_is_near():
    text = _words(500) + VALUES["EMAIL"] + " " + _words(2_000)
    plain = [text[at : at + SIZE] for at in range(0, len(text), SIZE)]
    assert cutting.pieces(mask.current(), text, SIZE) == plain


@pytest.mark.parametrize("size", [1, 5, 20])
def test_what_is_longer_than_a_piece_is_cut_all_the_same(size):
    text = f"a {VALUES['IBAN']} b"
    pieces = cutting.pieces(mask.current(), text, size)
    assert "".join(pieces) == text and 0 < min(map(len, pieces)) and max(map(len, pieces)) <= size


@pytest.mark.parametrize("begins", ["", "born 12/03/2019. ΑΦΜ 094019245. "])
@pytest.mark.parametrize(
    "text", ["born 12/03/2019 ", "12/03/2019 ", "094019245 ", "a@b.gr", "ΑΦΜ ", "5.9.12.20:9650 "]
)
def test_it_takes_no_longer_than_the_text(begins, text):
    """Values at every place where it can be cut, also those that no cut can hide."""

    def took(length):
        long = begins + (text * (length // len(text) + 1))[:length]
        begun = time.process_time()
        cutting.pieces(mask.current(), long, SIZE)
        return time.process_time() - begun

    took(5_000)
    assert took(80_000) < 8 * took(20_000) + 0.2


# ── What the tools store ─────────────────────────────────────────────────


def _stand_in(kind):
    """The value of ``kind`` as an agent reads it, with its word."""
    return mask.current().text(VALUES[kind])


def _pieces_of(said):
    """What an agent reads of each piece that the answer ``said`` tells of."""
    read = [_call("mempalace_get_drawer", {"drawer_id": one}) for one in said["chunk_ids"]]
    return [_said(one)["content"] for one in read]


def _stored_pieces_of(said):
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        return _pieces_of(said)


def _is_hidden(kind, said):
    """:func:`_is_whole_and_hidden`, of what the answer ``said`` tells of."""
    return _is_whole_and_hidden(kind, _stored_pieces_of(said), _pieces_of(said))


def _by_add(text):
    return _said(_add(text))


def _by_update(text):
    drawer = _said(_add("a stone"))["drawer_id"]
    return _said(_call("mempalace_update_drawer", {"drawer_id": drawer, "content": text}))


def _by_diary(text):
    return _said(_call("mempalace_diary_write", {"agent_name": "bob", "entry": text}))


def _by_checkpoint(text):
    added = _said(_call("mempalace_checkpoint", {"items": [{**WHERE, "content": text}]}))["added"]
    drawer = _said(_call("mempalace_get_drawer", {"drawer_id": added[0]["drawer_id"]}))
    return {"chunk_ids": drawer["metadata"]["chunk_ids"]}


@pytest.mark.parametrize("write", [_by_add, _by_update, _by_diary, _by_checkpoint])
@pytest.mark.parametrize("kind", [kind for kind in VALUES if kind != "HOME"])
def test_an_agent_cannot_read_a_value_where_the_text_was_cut(write, kind):
    """Not the home folder: an agent writes "~", and means that."""
    value = VALUES[kind]
    part = PARTS.get(kind, (value,))[0]
    text = _words(SIZE - len(part) // 2 - value.index(part))  # the cut is in the middle of it
    said = write(text + _stand_in(kind) + ", at noon. " + _words(100))
    assert len(said["chunk_ids"]) == 2 and _is_hidden(kind, said)


def test_it_is_found_there_and_shown_by_no_search():
    text = _words(SIZE - 5) + _stand_in("IP") + ", at noon. " + _words(100)
    _add(text)
    found = _call("mempalace_search", {"query": "harbour lantern at noon", "limit": 10})
    assert "at noon" in json.dumps(found) and names_in(found) == []


def test_a_text_without_a_stand_in_is_cut_as_ever():
    text = _words(SIZE - 5) + VALUES["IP"] + ", at noon. " + _words(1_000)
    plain = [text[at : at + SIZE] for at in range(0, len(text), SIZE)]
    assert _stored_pieces_of(_said(_add(text))) == plain


def test_the_same_text_is_filed_once(monkeypatch):
    """It is known by its last piece, and where it was cut it can have one more."""
    ip = VALUES["IP"]
    written = _words(SIZE - 5) + "{} " + _words(SIZE + 4 - len(ip))
    first = _said(_add(written.replace("{}", _stand_in("IP"))))
    assert first["chunks"] == 3 and len(written.replace("{}", ip)) <= 2 * SIZE
    for again in (ip, _stand_in("IP")):
        said = _said(_add(written.replace("{}", again)))
        assert said["reason"] == "already_exists" and said["drawer_id"] == first["drawer_id"]


@pytest.mark.parametrize("change", [{"room": "attic"}, {"wing": "barn"}])
def test_a_drawer_that_only_goes_elsewhere_shows_no_more_than_before(change):
    text = _words(SIZE - 5) + _stand_in("IP") + ", at noon. " + _words(100)
    drawer = _said(_add(text))["drawer_id"]
    said = _said(_call("mempalace_update_drawer", {"drawer_id": drawer, **change}))
    assert said["success"] and _is_hidden("IP", said)


def test_nor_does_one_that_was_stored_in_one_piece(monkeypatch):
    """One from before, or from when a piece was longer."""
    text = _words(SIZE - 5) + VALUES["IP"] + ", at noon. " + _words(100)
    with monkeypatch.context() as mp:
        mp.setattr(type(mcp_server._config), "chunk_size", 5_000)
        drawer, shown = _drawer_with(mp, text)
    assert names_in(shown) == []
    said = _said(_call("mempalace_update_drawer", {"drawer_id": drawer, "room": "attic"}))
    assert len(said["chunk_ids"]) == 2 and _is_hidden("IP", said)


def test_it_goes_elsewhere_also_with_a_list_that_cannot_be_used(monkeypatch, palace):
    """Nothing of the answer is shown then, and no value is cut for a later one."""
    text = _words(SIZE - 5) + VALUES["IP"] + ", at noon. " + _words(100)
    with monkeypatch.context() as mp:
        mp.setenv("MEMPALACE_REDACT_PERSONAL", "0")
        drawer = _said(_add(text))["drawer_id"]
    with monkeypatch.context() as mp:

        def broken(opened=None):
            raise redact_gates._redact.PersonalListUnavailable("it is damaged")

        mp.setattr(mask, "current", broken)
        _call("mempalace_update_drawer", {"drawer_id": drawer, "room": "attic"})
    whole = _said(_call("mempalace_get_drawer", {"drawer_id": drawer}))
    assert whole["room"] == "attic"
    assert _is_hidden("IP", {"chunk_ids": whole["metadata"]["chunk_ids"]})


# ── A value far from its word ────────────────────────────────────────────

NEEDS_A_WORD = list(WITH_A_WORD)


def _apart(kind):
    """A stand-in with its word, and the same alone in the next piece."""
    shown = _stand_in(kind)
    return f"{shown}.\n{_words(900)}\n", shown[shown.index("[") :]


@pytest.mark.parametrize("kind", NEEDS_A_WORD)
def test_what_its_piece_would_show_stays_a_stand_in_and_the_answer_says_so(monkeypatch, kind):
    first, name = _apart(kind)
    answer = _add(f"{first}{name} again")
    assert names_in(_pieces_of(_said(answer))) == []
    assert name in answer["result"]["content"][1]["text"]
    assert f"{name} again" in _raw(monkeypatch)


def test_with_its_word_beside_it_it_is_stored(monkeypatch):
    first, name = _apart("AFM")
    answer = _add(f"{first}ΑΦΜ {name} again")
    assert len(answer["result"]["content"]) == 1
    assert names_in(_pieces_of(_said(answer))) == []
    assert "ΑΦΜ 094019245 again" in _raw(monkeypatch)


def test_in_a_text_of_one_piece_the_word_counts_for_all_of_it(monkeypatch):
    shown = _stand_in("AFM")
    answer = _add(f"{shown}. {_words(300)}{shown[shown.index('[') :]} again")
    assert len(answer["result"]["content"]) == 1
    assert "094019245 again" in _raw(monkeypatch)


def test_in_a_text_that_is_not_cut_it_counts_too():
    first, name = _apart("AFM")
    event = {"type": "note.posted", "stream": "project/shop", "room": "general"}
    given = {**event, "from_agent": "bob", "body": f"{first}{name} again"}
    body = validate_tool_arguments("mempalace_event_append", given)["body"]
    assert body.endswith("094019245 again")


@pytest.mark.parametrize("tool", [_by_diary, _by_checkpoint])
def test_nor_is_it_shown_by_another_tool(tool):
    first, name = _apart("AFM")
    assert names_in(_pieces_of(tool(f"{first}{name} again"))) == []


@pytest.mark.parametrize("secret", ["", "password=hunter2abc ", "<private>a</private>"])
def test_it_is_the_text_as_it_is_stored_that_counts(secret):
    """A placeholder is longer than what it stands for."""
    day = "12/03/2019"
    shown = mask.current().text(f"born {day}")
    name = shown[shown.index("[") :]
    for length in range(SIZE - 60, SIZE + 30, 3):
        begins = f"{shown}. {secret}"
        text = f"{begins}{_words(length - len(begins) - len(day))}{name}"
        said = _said(_add(text))
        if "chunk_ids" in said:
            assert not any(day in piece for piece in _pieces_of(said)), length


def test_a_change_that_would_move_it_from_its_word_is_refused(monkeypatch):
    """It is stored there, so a stand-in in its place would lose it."""
    was = f"ΑΦΜ 094019245. {_words(100)}094019245 again"
    drawer, shown = _drawer_with(monkeypatch, was)
    begins, _, ends = shown.partition("again")[0].rpartition("[")
    given = {"drawer_id": drawer, "content": f"{begins}\n{_words(900)}\n[{ends}again"}
    with pytest.raises(StandInRefused, match="far from the word"):
        validate_tool_arguments("mempalace_update_drawer", given)
    given["content"] = f"{begins}\n{_words(900)}\nΑΦΜ [{ends}again"
    said = _said(_call("mempalace_update_drawer", given))
    assert names_in(_pieces_of(said)) == []


ANOTHER = f"born 12/03/2019. {_words(900)}12/03/2019 too. "  # one that a piece shows


@pytest.mark.parametrize("more", [_words(900), "", ANOTHER])
def test_so_it_is_in_a_drawer_that_was_in_pieces_before(monkeypatch, more):
    """Both were in one of its pieces, and the word was enough for the two there."""
    was = f"ΑΦΜ 094019245. {_words(100)}094019245 again. {more}{_words(900)}"
    drawer, shown = _drawer_with(monkeypatch, was)
    begins, _, ends = shown.partition(" again")[0].rpartition("[")
    text = f"{begins}\n{_words(900)}\n[{ends} again"
    with pytest.raises(StandInRefused, match="far from the word"):
        validate_tool_arguments("mempalace_update_drawer", {"drawer_id": drawer, "content": text})


def test_but_one_that_was_so_before_stays_as_it_is(monkeypatch):
    """Its piece showed it already, and the text is the user's."""
    was = f"ΑΦΜ 094019245.\n{_words(900)}\n094019245 again"
    drawer, shown = _drawer_with(monkeypatch, was)
    given = {"drawer_id": drawer, "content": shown + ", ok"}
    assert len(_call("mempalace_update_drawer", given)["result"]["content"]) == 1
    assert "094019245 again, ok" in _raw(monkeypatch)


# ── Where another process cuts ───────────────────────────────────────────

LONG = _words(SIZE - 5) + "{}, at noon. " + _words(100)


def _request(text, **more):
    params = {"name": "mempalace_add_drawer", "arguments": {**WHERE, "content": text}, **more}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


@pytest.mark.parametrize("more", [{}, {"_meta": {"progressToken": 5}}])
def test_a_hub_hears_that_values_were_put_back(more):
    """The session opens what it alone knows, and the hub sees only the value."""
    sent = hub_client._redact_request(_request(LONG.replace("{}", _stand_in("IP")), **more))
    assert VALUES["IP"] in sent["params"]["arguments"]["content"]
    assert sent["params"]["_meta"] == {**more.get("_meta", {}), hub_client.PUT_BACK: True}
    assert _is_hidden("IP", _said(mcp_server.handle_request(sent)))


def test_and_nothing_where_none_was():
    request = _request(LONG.replace("{}", VALUES["IP"]))
    assert "_meta" not in hub_client._redact_request(request)["params"]


@pytest.mark.parametrize("name", ["IP", "NAME"])
def test_so_does_a_daemon(monkeypatch, name):
    jobs = []

    def forwards(_palace, _id, tool, arguments, _pid, **more):
        jobs.append({"name": tool, "arguments": dict(arguments), **more})
        return None, {"success": True}

    refused = {"error": {"code": -32000, "data": {"holder": "daemon", "holder_pid": 5}}}
    with monkeypatch.context() as mp:
        mp.setattr("mempalace.daemon_forward.forward_write", forwards)
        mp.setattr(mcp_server, "_mcp_tool_preflight_refusal", lambda *_a, **_k: refused)
        for text in (_stand_in(name), VALUES[name]):
            mcp_server.handle_request(_request(LONG.replace("{}", text)))
    assert [job["put_back"] for job in jobs] == [True, False]


def test_the_daemon_keeps_it_whole(monkeypatch, palace):
    payload = {"name": "mempalace_add_drawer", "mcp_reply": True, "put_back": True}
    arguments = {**WHERE, "content": LONG.replace("{}", VALUES["IP"])}
    monkeypatch.setattr(mcp_server, "_apply_server_flags", lambda **_: None)
    done = service.run_mcp_tool({**payload, "arguments": arguments})
    assert _is_hidden("IP", done["mcp_result"])


def test_without_a_key_it_is_cut_so_too(monkeypatch):
    _without_a_key(monkeypatch)
    drawer, shown = _drawer_with(monkeypatch, f"the office: {VALUES['IP']}.")
    given = {"drawer_id": drawer, "content": _words(SIZE - 18) + shown + _words(100)}
    said = _said(_call("mempalace_update_drawer", given))
    assert said["chunks"] == 2 and _is_hidden("IP", said)
