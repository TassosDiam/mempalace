"""Each mined exchange carries its own ``authored_at`` (#2468)."""

import importlib.util
import json
import random
import string
from pathlib import Path

import pytest

from mempalace import palace
from mempalace.convo_miner import _times_after_redaction, chunk_exchanges, ink_length, mine_convos
from mempalace.normalize import normalize_conversations, recording_transforms

# (user message, reply, day it was sent)
MYSQL = ("Which database do we use for billing?", "We use MySQL for the billing service.", 2)
DEPLOY = ("How do we deploy the billing service?", "With a rolling restart of all workers.", 5)
POSTGRES = ("Is that still the database we use?", "No, the billing service uses Postgres.", 9)


OLD_MINE = "2026-04-01T08:00:00"


def _sent(day, second=1):
    return f"2026-03-{day:02d}T09:00:{second:02d}Z"


def _claude(role, text, sent):
    return {"type": role, "timestamp": sent, "message": {"role": role, "content": text}}


def _codex(role, text, sent):
    kind = "user_message" if role == "user" else "agent_message"
    return {
        "type": "event_msg",
        "timestamp": sent,
        "payload": {"type": kind, "message": text},
    }


def _codex_response(role, text, sent):
    block = "input_text" if role == "user" else "output_text"
    return {
        "type": "response_item",
        "timestamp": sent,
        "payload": {"type": "message", "role": role, "content": [{"type": block, "text": text}]},
    }


def _gemini(role, text, sent):
    kind = "user" if role == "user" else "gemini"
    return {"type": kind, "timestamp": sent, "content": [{"text": text}]}


def _pi(role, text, sent):
    return {"type": "message", "timestamp": sent, "message": {"role": role, "content": text}}


CODEX_META = {"type": "session_meta", "timestamp": _sent(1), "payload": {"id": "s"}}
CLIENTS = {
    "claude": (None, _claude),
    "codex": (CODEX_META, _codex),
    "codex-response": (CODEX_META, _codex_response),
    "gemini": ({"type": "session_metadata", "timestamp": _sent(1)}, _gemini),
    "pi": ({"type": "session", "version": 3, "timestamp": _sent(1)}, _pi),
}


def _write(path, exchanges, client="claude"):
    header, message = CLIENTS[client]
    records = [header] if header else []
    for prompt, reply, day in exchanges:
        records.append(message("user", prompt, _sent(day, 0)))
        records.append(message("assistant", reply, _sent(day)))
    path.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")


def _mine(source, tmp_path, **kwargs):
    mine_convos(str(source), str(tmp_path / "palace"), wing="test", **kwargs)
    return _rows(tmp_path)


def _rows(tmp_path):
    """The conversation drawers in transcript order: ``(id, text, metadata)``."""
    stored = palace.get_collection(str(tmp_path / "palace")).get(
        where={"ingest_mode": "convos"}, include=["documents", "metadatas"]
    )
    rows = zip(stored["ids"], stored["documents"], stored["metadatas"])
    return sorted(rows, key=lambda row: row[2]["chunk_index"])


def _dates(rows):
    return [meta["authored_at"] for _, _, meta in rows]


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("count", [2, 3])
def test_each_exchange_keeps_its_own_date(tmp_path, client, count):
    source = tmp_path / "session.jsonl"
    exchanges = [MYSQL, DEPLOY, POSTGRES][:count]
    _write(source, exchanges, client)

    rows = _mine(source, tmp_path)

    # Two prompts go through the paragraph chunker, three through the exchange one.
    assert _dates(rows) == [_sent(day) for _, _, day in exchanges]
    for (_, text, _), (prompt, reply, _) in zip(rows, exchanges):
        assert prompt in text and reply in text


def test_an_appended_exchange_does_not_move_the_earlier_dates(tmp_path):
    source = tmp_path / "session.jsonl"
    _write(source, [MYSQL, DEPLOY, MYSQL])
    first = _mine(source, tmp_path)
    _write(source, [MYSQL, DEPLOY, MYSQL, POSTGRES])

    rows = _mine(source, tmp_path)

    assert _dates(rows) == [_sent(2), _sent(5), _sent(2), _sent(9)]
    # Not even refiled: the stored drawers are as the first mine left them.
    assert rows[:3] == first


def test_a_split_exchange_with_quotes_and_repeated_text_has_one_date(tmp_path):
    reply = "\n".join(["Same words again and again.", "> not a prompt, a quoted line", ""] * 60)
    source = tmp_path / "session.jsonl"
    _write(source, [("Say it at length", reply, 2), ("Say it at length", reply, 5), POSTGRES])

    rows = _mine(source, tmp_path)

    dates = _dates(rows)
    assert dates == sorted(dates)
    assert set(dates) == {_sent(2), _sent(5), _sent(9)}
    # The two long exchanges hold the same text, so they fill as many drawers.
    assert dates.count(_sent(2)) == dates.count(_sent(5)) > 2


@pytest.mark.parametrize("capture, ends", [("all", 9), ("messages", 5)])
def test_an_answer_written_over_several_records_counts_to_its_end(
    tmp_path, monkeypatch, capture, ends
):
    """To the end of what is stored of it: the result of a tool is not, by default."""
    monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", capture)
    source = tmp_path / "session.jsonl"
    result = [{"type": "tool_result", "tool_use_id": "t", "content": "3 passed"}]
    records = [
        _claude("user", "Run the billing tests please", _sent(2, 0)),
        _claude("assistant", "Running them now.", _sent(2, 5)),
        _claude("user", result, _sent(2, 9)),
        _claude("user", "And now deploy the service", _sent(3, 0)),
        _claude("assistant", "Deployed to production.", "not-a-date"),
        _claude("user", "Thanks, that is all for today", "not-a-date"),
        _claude("assistant", "Goodbye, see you next week.", None),
    ]
    source.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")

    rows = _mine(source, tmp_path)

    # No valid date in the last exchange: it falls back to the filing time and
    # does not take another exchange's.
    assert _dates(rows) == [_sent(2, ends), _sent(3, 0), rows[2][2]["filed_at"]]


def test_a_palace_with_file_wide_dates_is_corrected_without_embedding(tmp_path):
    source = tmp_path / "session.jsonl"
    _write(source, [MYSQL, DEPLOY, POSTGRES])
    filed = _mine(source, tmp_path)
    # Filed a while ago with the newest date in the file, as older versions did.
    stored = [{**row[2], "authored_at": _sent(9), "filed_at": OLD_MINE} for row in filed]
    col = palace.get_collection(str(tmp_path / "palace"))
    col.update(ids=[row[0] for row in filed], metadatas=stored)
    vectors = col.get(ids=[filed[0][0]], include=["embeddings"])["embeddings"]
    # The session goes on, so the next mine reads the file again.
    _write(source, [MYSQL, DEPLOY, POSTGRES, DEPLOY])

    rows = _mine(source, tmp_path)

    assert _dates(rows) == [_sent(2), _sent(5), _sent(9), _sent(5)]
    assert [row[1] for row in rows[:3]] == [row[1] for row in filed]
    # Only the date moves. A new ``filed_at`` would make --since return them as new.
    assert [row[2] for row in rows[:3]] == [
        {**meta, "authored_at": _sent(day)} for meta, day in zip(stored, (2, 5, 9))
    ]
    assert rows[3][2]["filed_at"] > OLD_MINE
    col = palace.get_collection(str(tmp_path / "palace"))
    after = col.get(ids=[filed[0][0]], include=["embeddings"])["embeddings"]
    assert [list(v) for v in after] == [list(v) for v in vectors]


def test_general_extraction_and_plain_text_keep_their_dates(tmp_path):
    source = tmp_path / "session.jsonl"
    decision = "We decided to use Postgres because MySQL kept locking the billing tables."
    _write(source, [(decision, decision, 2), POSTGRES])
    rows = _mine(source, tmp_path, extract_mode="general")
    assert rows and set(_dates(rows)) == {_sent(9)}

    plain = tmp_path / "chat.txt"
    plain.write_text("> one question here\nan answer\n\n" * 3, encoding="utf-8")
    rows = [row for row in _mine(plain, tmp_path) if row[2]["source_file"].endswith("chat.txt")]
    assert rows and all(meta["authored_at"] == meta["filed_at"] for _, _, meta in rows)


@pytest.mark.parametrize("chunk_size", [40, 97, 800])
@pytest.mark.parametrize("count", [1, 2, 6])
def test_chunks_are_dated_whatever_their_size(tmp_path, chunk_size, count):
    """Every chunk begins in the exchange whose unique word it holds first."""
    from mempalace.convo_miner import _date_chunks
    from mempalace.normalize import ink_length

    source = tmp_path / "session.jsonl"
    exchanges = [
        (f"d{day} ask", "\n\n".join([f"  d{day} word\u00a0\u3000 d{day}"] * day * 9), day)
        for day in range(1, count + 1)
    ]
    _write(source, exchanges)
    with recording_transforms() as run:
        (transcript,) = normalize_conversations(str(source))

    chunks = chunk_exchanges(transcript, chunk_size=chunk_size)
    _date_chunks(chunks, run.exchange_times)

    for chunk in chunks:
        words = [w for w in chunk["content"].split() if w[0] == "d"]
        assert chunk["authored_at"] == _sent(int(words[0][1:]))
    # The positions hold because chunking loses nothing but whitespace.
    assert sum(ink_length(chunk["content"]) for chunk in chunks) == ink_length(transcript)


@pytest.fixture
def backfill():
    script = Path(__file__).resolve().parents[1] / "scripts" / "backfill_authored_at.py"
    spec = importlib.util.spec_from_file_location("backfill_authored_at", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_backfill(backfill, tmp_path, sessions):
    col = palace.get_collection(str(tmp_path / "palace"))
    return backfill.backfill_authored_at(col, [str(sessions)], apply=True)["updated"]


def test_backfill_script_leaves_exchange_dates_alone(tmp_path, backfill):
    source = tmp_path / "session.jsonl"
    _write(source, [MYSQL, DEPLOY, POSTGRES])
    rows = _mine(source, tmp_path)
    col = palace.get_collection(str(tmp_path / "palace"))
    col.update(ids=[rows[0][0]], metadatas=[{**rows[0][2], "authored_at": ""}])

    assert _run_backfill(backfill, tmp_path, tmp_path) == 1
    assert _dates(_rows(tmp_path)) == [_sent(9), _sent(5), _sent(9)]


def test_backfill_script_leaves_a_partly_written_exchange_alone(tmp_path, backfill):
    source = tmp_path / "session.jsonl"
    long_reply = "\n".join(
        f"Step {n} of the rollout is a restart of worker {n}." for n in range(60)
    )
    records = [
        _claude("user", MYSQL[0], _sent(2, 0)),
        _claude("assistant", MYSQL[1], _sent(2)),
        _claude("user", POSTGRES[0], _sent(3, 0)),
        _claude("assistant", POSTGRES[1], _sent(3)),
        _claude("user", DEPLOY[0], _sent(5, 0)),
        _claude("assistant", long_reply, _sent(5, 10)),
    ]
    source.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    _mine(source, tmp_path)
    # The answer goes on after the first mine, and another exchange follows.
    records += [
        _claude("assistant", "\n".join([long_reply, "All workers are up."]), _sent(5, 50)),
        _claude("user", MYSQL[0], _sent(9, 0)),
        _claude("assistant", MYSQL[1], _sent(9)),
    ]
    source.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
    dates = _dates(_mine(source, tmp_path))
    assert {_sent(5, 10), _sent(5, 50)} < set(dates)

    assert _run_backfill(backfill, tmp_path, tmp_path) == 0
    assert _dates(_rows(tmp_path)) == dates


def test_backfill_script_keeps_dates_of_a_transcript_it_cannot_parse(
    tmp_path, backfill, monkeypatch
):
    source = tmp_path / "session.jsonl"
    _write(source, [MYSQL, DEPLOY, POSTGRES])
    rows = _mine(source, tmp_path)
    col = palace.get_collection(str(tmp_path / "palace"))
    col.update(ids=[rows[0][0]], metadatas=[{**rows[0][2], "authored_at": ""}])

    def unparsed(path):
        raise ValueError("unknown record")

    monkeypatch.setattr(backfill, "normalize", unparsed)

    # Only the drawer without a date gets the file's.
    assert _run_backfill(backfill, tmp_path, tmp_path) == 1
    assert _dates(_rows(tmp_path)) == [_sent(9), _sent(5), _sent(9)]


# ── The dates of text that is redacted before it is stored ──────────────


def _key():
    """An invented token, long enough that its placeholder moves what follows."""
    return "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))


@pytest.mark.parametrize("client", CLIENTS)
def test_a_secret_does_not_move_the_dates_after_it(tmp_path, client):
    source, key = tmp_path / "session.jsonl", _key()
    pasted = (f"Use {key} for billing " + f"and {key} " * 6, "Done, it is set in the vault.", 2)
    _write(source, [pasted, DEPLOY, POSTGRES], client)

    rows = _mine(source, tmp_path)

    assert _dates(rows) == [_sent(2), _sent(5), _sent(9)]
    assert key not in "".join(text for _, text, _ in rows)
    assert DEPLOY[0] in rows[1][1] and POSTGRES[0] in rows[2][1]


def test_nor_does_a_private_part(tmp_path):
    source = tmp_path / "session.jsonl"
    hidden = f"Mind the <private>{'hellebore ' * 40}</private> door", "I will mind it for you.", 2
    _write(source, [hidden, DEPLOY, POSTGRES])

    rows = _mine(source, tmp_path)

    assert _dates(rows) == [_sent(2), _sent(5), _sent(9)]
    assert "hellebore" not in rows[0][1]


def _moved(before, after, *starts):
    times = [(ink_length(before[: before.index(word)]), word) for word in starts]
    moved = _times_after_redaction(times, before, after)
    return [(after[_at_ink(after, start) :].split()[0], word) for start, word in moved]


def _at_ink(text, ink):
    """Where the character after so many that are not blank stands."""
    seen = [i for i, char in enumerate(text) if not char.isspace()]
    return seen[ink]


def test_each_exchange_begins_where_it_does_in_the_stored_text():
    mark = "[redacted github hmac:01234567]"
    before = "one AAAAAAAAAAAAAAAA two BBBB three four"
    after = f"one {mark} two {mark} three four"
    words = ("one", "two", "three", "four")
    assert _moved(before, after, *words) == [(word, word) for word in words]


def test_a_placeholder_that_was_there_already_moves_nothing():
    mark = "[redacted github hmac:01234567]"
    before = f"one {mark} two AAAAAAAA three"
    after = f"one {mark} two {mark} three"
    assert _moved(before, after, "one", "two", "three") == [
        (word, word) for word in ("one", "two", "three")
    ]


def test_an_exchange_that_begins_inside_a_value_begins_after_it():
    mark = "[redacted github hmac:01234567]"
    before = "one KEY-A KEY-B KEY-C two"
    after = f"one {mark} two"
    assert _moved(before, after, "one", "KEY-B", "two") == [
        ("one", "one"),
        ("two", "KEY-B"),
        ("two", "two"),
    ]


def test_an_exchange_that_begins_with_a_value_begins_with_its_placeholder():
    mark = "[redacted github hmac:01234567]"
    before, after = "one AAAAAAAA two", f"one {mark} two"
    assert _moved(before, after, "one", "AAAAAAAA", "two") == [
        ("one", "one"),
        ("[redacted", "AAAAAAAA"),
        ("two", "two"),
    ]


def test_text_that_does_not_line_up_has_no_dates():
    """The drawers then get the date of the file."""
    mark = "[redacted github hmac:01234567]"
    times = [(0, "a"), (3, "b")]
    assert _times_after_redaction(times, "one AAAA two", f"other {mark} two") == []
    assert _times_after_redaction(times, "one AAAA two", f"one {mark} three") == []
    assert _times_after_redaction(times, "one two", "one two") == times
