"""What a peer of the logstream is given: no row that holds a secret, nothing of another replica
after the first event that is missing here, and a version vector that promises no more than that.

Every value here is random and made at run time.
"""

# ruff: noqa: F811  (the tests name the fixtures that they import)

import json
import os
import sqlite3
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import pytest
import test_logsync_refusals as peers
from _old_palace import (  # noqa: F401  (two fixtures)
    BROKEN,
    NAMED,
    _call,
    _json,
    _password,
    _token,
    hidden_names,
    names_in,
    settings,
)
from test_logsync_refusals import (  # noqa: F401  (fixtures)
    AUTHOR,
    HARBOUR,
    IN_ARTIFACT,
    IN_EVENT,
    OTHER,
    PEER,
    PROFILE,
    Peer,
    _artifact,
    _gates,
    _held,
    _lower_token,
    _pull,
    _refused,
    _terminal,
    boom,
    hub,
    ls,
    own,
    wire,
)

from mempalace import logstream, logsync, redact, redact_gates
from mempalace.logstream import Logstream
from mempalace.transport import TransportError


def _event(seq, origin=AUTHOR, **changes):
    """An event of ``origin``, with an id that none of another origin has."""
    other = {AUTHOR: 0, OTHER: 1000}.get(origin, 2000)
    return peers._event(seq, origin, **{"id": peers._event(seq + other)["id"], **changes})


@pytest.fixture
def raw(monkeypatch):
    """Store events and artifacts as they are, as a log holds them from before the detector."""

    def store(ls, *events, artifacts=()):
        with monkeypatch.context() as off:
            off.setenv("MEMPALACE_REDACT_SECRETS", "0")
            for artifact in artifacts:
                assert ls.apply_remote_artifact(artifact)
            for event in events:
                assert ls.apply_remote_event(event)

    return store


def _mine(ls, *numbers):
    """Make the events of ``AUTHOR`` with these numbers, or all of them, this replica's own."""
    which = f" AND origin_seq IN ({', '.join(map(str, numbers))})" if numbers else ""
    with ls._conn() as conn:
        conn.execute(
            f"UPDATE events SET origin_replica = ? WHERE origin_replica = ?{which}",
            (ls.replica_id, AUTHOR),
        )


def _given(ls, origin=AUTHOR, after=0, limit=500):
    return [event["origin_seq"] for event in ls.served_ops(origin, after, limit)]


@pytest.fixture
def judged(monkeypatch):
    """What the detector was asked about, by the id in it."""
    seen, read = [], redact_gates.holds_secret

    def counted(value):
        if isinstance(value, list):
            seen.append(value[1]["id"])
        return read(value)

    monkeypatch.setattr(redact_gates, "holds_secret", counted)
    return seen


# ── No row with a secret ─────────────────────────────────────────────────


@pytest.mark.parametrize("field", IN_EVENT)
def test_an_event_of_ours_with_a_secret_in_any_field_is_left_out(ls, raw, field):
    secret = _lower_token() if field == "type" else _token()
    bad = _event(2, **IN_EVENT[field](secret))
    raw(ls, _event(1), bad, _event(3), artifacts=[_artifact(1, id=secret)])
    _mine(ls)
    given = ls.served_ops(ls.replica_id)
    assert [event["origin_seq"] for event in given] == [1, 3]
    assert secret not in json.dumps(given)
    assert ls.list_ops(ls.replica_id)[1]["origin_seq"] == 2  # it is still here


@pytest.mark.parametrize("field", IN_ARTIFACT)
def test_an_artifact_with_a_secret_is_not_given_nor_the_event_that_names_it(ls, raw, field):
    bad = _artifact(1, **IN_ARTIFACT[field](_token()))
    good = _artifact(2)
    names = [good["id"], bad["id"]]
    raw(ls, _event(1), _event(2, artifact_ids=names), _event(3), artifacts=[good, bad])
    _mine(ls)
    assert _given(ls, ls.replica_id) == [1, 3]
    assert ls.served_artifact(bad["id"]) is None
    assert ls.get_artifact(bad["id"])["content"] == bad["content"]
    assert ls.served_artifact(good["id"]) == ls.get_artifact(good["id"])


def test_an_artifact_is_judged_also_when_no_event_was_asked_for(ls, raw):
    bad, good = _artifact(1, content=f"key {_token()}\n"), _artifact(2)
    raw(ls, artifacts=[bad, good])
    assert ls.served_artifact(bad["id"]) is None
    assert ls.served_artifact(good["id"])["content"] == good["content"]
    assert ls.served_artifact("art_nope") is None
    with pytest.raises(ValueError):
        ls.served_artifact("")


def test_every_text_that_is_given_is_judged(ls, raw):
    """A field that is added to an event or an artifact later has to be named for the judge."""
    file = _artifact(1)
    raw(ls, _event(1, artifact_ids=[file["id"]]), artifacts=[file])
    (event,) = ls.list_ops(AUTHOR)
    numbers = {"seq", "origin_seq", "size_bytes"}
    checked = {"kind", "sha256"}  # one of five words, and hex that is computed
    for fields, record in (
        (logstream._EVENT_FIELDS, event),
        (logstream._ARTIFACT_FIELDS, ls.get_artifact(file["id"])),
    ):
        assert set(sum(fields, ())) == set(record) - numbers - checked


def test_what_was_written_with_the_detector_on_is_given_as_it_is(ls):
    file = ls.put_artifact("note", f"DB_PASSWORD={_password()}\n", "agent-a")
    ls.append_event(
        type="note",
        stream="project/falcon",
        room="token",
        from_agent=_token(),
        body=f"postgres://app:{_password()}@db.internal/shop and {_token()}",
        metadata={"password": _password()},
        artifact_ids=[file["id"]],
    )
    assert ls.served_ops(ls.replica_id) == ls.list_ops(ls.replica_id)
    assert "[redacted" in ls.served_artifact(file["id"])["content"]
    assert ls.served_vector() == ls.version_vector()


def test_a_page_that_would_be_empty_goes_on_to_the_next_event(ls, raw):
    raw(ls, *(_event(n, body=_token()) for n in range(1, 6)), _event(6), _event(7), _event(8))
    _mine(ls)
    for _ in range(2):  # judged now, and as it was kept
        assert _given(ls, ls.replica_id, limit=2) == [6, 7]
        assert _given(ls, ls.replica_id, after=7, limit=2) == [8]
        assert _given(ls, ls.replica_id, after=8) == []


def test_a_page_has_the_limits_it_had(ls, monkeypatch):
    monkeypatch.setattr(logstream, "MAX_LIST_LIMIT", 3)
    for _ in range(5):
        ls.append_event(type="note", stream="s", room="r", from_agent="a")
    assert _given(ls, ls.replica_id) == [1, 2, 3]
    assert _given(ls, ls.replica_id, limit=1) == [1]
    for wrong in ({"after_seq": -1}, {"after_seq": "1"}, {"limit": 0}, {"limit": "5"}):
        with pytest.raises(ValueError):
            ls.served_ops(ls.replica_id, **wrong)
    with pytest.raises(ValueError):
        ls.served_ops("")


# ── Which switch ─────────────────────────────────────────────────────────


def test_the_gates_of_what_is_stored_do_not_decide(ls, raw, monkeypatch):
    bad = _artifact(1, content=f"key {_token()}\n")
    raw(ls, _event(1, body=_token()), _event(2), artifacts=[bad])
    _mine(ls)
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    assert _given(ls, ls.replica_id) == [2] and ls.served_artifact(bad["id"]) is None


@pytest.mark.parametrize("off", ["variable", "config"])
def test_with_the_filter_of_what_is_shown_off_all_is_given(ls, raw, settings, monkeypatch, off):
    bad = _artifact(1, content=f"key {_token()}\n")
    raw(ls, _event(1), _event(2, body=_token()), _event(1, _token()), artifacts=[bad])
    assert _given(ls) == [1] and ls.served_vector() == {AUTHOR: 1}
    if off == "variable":
        monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    else:
        settings(redact_output=False)
    assert _given(ls) == [1, 2] and ls.served_vector() == ls.version_vector()
    assert ls.served_artifact(bad["id"])["content"] == bad["content"]


# ── A verdict is kept ────────────────────────────────────────────────────


def _verdicts(ls):
    with sqlite3.connect(ls.db_path) as db:
        return db.execute("SELECT what, id, withheld, rules FROM verdicts ORDER BY id").fetchall()


def test_a_row_is_judged_once(ls, raw, judged):
    files = [_artifact(1), _artifact(2, content=f"key {_token()}\n")]
    good, bad = (file["id"] for file in files)
    raw(
        ls,
        _event(1, artifact_ids=[good]),
        _event(2, artifact_ids=[good]),
        _event(3, artifact_ids=[good, bad]),
        _event(4, artifact_ids=[bad]),
        _event(5, body=_token()),
        artifacts=files,
    )
    _mine(ls)
    assert _given(ls, ls.replica_id) == [1, 2]
    # An event that names a withheld artifact is not read itself.
    assert sorted(judged) == sorted([good, bad, *(_event(n)["id"] for n in (1, 2, 5))])
    judged.clear()
    assert _given(ls, ls.replica_id) == [1, 2]
    assert ls.served_artifact(good) and ls.served_artifact(bad) is None
    assert ls.served_vector() == {ls.replica_id: 2} and judged == []
    rules = redact_gates.rules_fingerprint()
    assert ("artifact", bad, 1, rules) in _verdicts(ls) and len(_verdicts(ls)) == 7
    with Logstream(db_path=ls.db_path) as again:
        assert _given(again, ls.replica_id) == [1, 2] and judged == []


def test_a_change_of_the_rules_makes_a_verdict_old(ls, raw, settings, judged):
    bad = _artifact(1, content=f"key {_token()}\n")
    raw(ls, _event(1, body=_token()), _event(2, artifact_ids=[bad["id"]]), artifacts=[bad])
    _mine(ls)
    assert _given(ls, ls.replica_id) == [] and ls.served_vector() == {}
    settings(secret_rules_off=["github", "token"])
    assert ls.served_vector() == {ls.replica_id: 2} and _given(ls, ls.replica_id) == [1, 2]
    assert ls.served_artifact(bad["id"])
    assert len(_verdicts(ls)) == 3
    settings()
    judged.clear()
    assert _given(ls, ls.replica_id) == [] and len(judged) == 2


def test_an_event_and_an_artifact_with_one_id_have_a_verdict_each(ls, raw):
    bad = _artifact(1, content=f"key {_token()}\n")
    # The id of an event is what its author likes, so it can be the one of an artifact here.
    raw(ls, _event(1, id=bad["id"]), artifacts=[bad])
    assert _given(ls) == [1]
    assert ls.served_artifact(bad["id"]) is None and _given(ls) == [1]
    rules = redact_gates.rules_fingerprint()
    assert _verdicts(ls) == [("artifact", bad["id"], 1, rules), ("event", bad["id"], 0, rules)]
    assert _line(ls) is None


def test_an_event_whose_artifact_is_gone_is_given_as_before(ls):
    ls.apply_remote_artifact(_artifact(1))
    ls.apply_remote_event(_event(1, artifact_ids=[_artifact(1)["id"]]))
    with ls._conn() as conn:
        conn.execute("DELETE FROM artifacts")
    assert _given(ls) == [1] and ls.served_artifact(_artifact(1)["id"]) is None


@pytest.mark.parametrize(
    "meanwhile", [{"secret_rules_off": ["github", "token"]}, {"redact_output": False}]
)
@pytest.mark.parametrize("and_back", [False, True])
def test_a_verdict_is_not_kept_when_the_settings_changed_meanwhile(
    ls, raw, settings, monkeypatch, meanwhile, and_back
):
    raw(ls, _event(1, body=_token()))
    _mine(ls)
    read = redact_gates.holds_secret

    def changed(value):
        settings(**meanwhile)
        try:
            return read(value)
        finally:
            if and_back:
                settings()

    with monkeypatch.context() as during:
        during.setattr(redact_gates, "holds_secret", changed)
        ls.served_ops(ls.replica_id)
    settings()
    assert _verdicts(ls) == [] and _given(ls, ls.replica_id) == []


@pytest.mark.parametrize("switch", ["MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS"])
def test_a_verdict_does_not_ask_the_switches(monkeypatch, switch):
    monkeypatch.setenv(switch, "0")
    assert redact_gates.holds_secret([{"body": _token()}])
    assert not redact_gates.holds_secret([{"body": "patch 1 is ready"}])


def test_verdicts_that_cannot_be_kept_cost_only_time(ls, raw, caplog):
    raw(ls, _event(1), _event(2, body=_token()))
    _mine(ls)
    ls._conn().execute("PRAGMA busy_timeout = 20")
    other = sqlite3.connect(ls.db_path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        assert _given(ls, ls.replica_id) == [1] and _given(ls, ls.replica_id) == [1]
        assert ls.served_artifact("art_nope") is None
    finally:
        other.execute("ROLLBACK")
        other.close()
    assert "verdicts" in caplog.text and _verdicts(ls) == []
    assert _given(ls, ls.replica_id) == [1] and len(_verdicts(ls)) == 2


def test_a_log_from_before_the_verdicts(tmp_path):
    path = tmp_path / "logstream.sqlite3"
    with Logstream(db_path=str(path)) as old:
        old.append_event(type="note", stream="s", room="r", from_agent="a")
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE verdicts")
    assert logsync.kept_back_line(str(tmp_path)) is None
    with Logstream(db_path=str(path)) as now:
        assert _given(now, now.replica_id) == [1] and len(_verdicts(now)) == 1


# ── How long a request may judge ─────────────────────────────────────────


def test_each_request_judges_something_and_never_gives_what_it_did_not(
    ls, raw, monkeypatch, judged
):
    files = [_artifact(n) for n in range(1, 4)]
    names = [file["id"] for file in files]
    raw(ls, _event(1, artifact_ids=names), _event(2, body=_token()), _event(3), artifacts=files)
    _mine(ls)
    monkeypatch.setattr(logstream, "JUDGE_SECONDS", -1)
    pages = []
    for n in range(1, 7):
        pages.append(_given(ls, ls.replica_id))
        assert len(judged) == n
    assert judged == [*names, *(_event(n)["id"] for n in (1, 2, 3))]
    assert pages == [[], [], [], [1], [1], [1, 3]]
    assert _given(ls, ls.replica_id) == [1, 3] and len(judged) == 6


def test_the_time_of_a_request_is_bounded_and_a_pull_comes_to_the_end(
    ls, wire, tmp_path, monkeypatch
):
    read = redact_gates.holds_secret

    def slow(value):
        time.sleep(0.02)
        return read(value)

    monkeypatch.setattr(redact_gates, "holds_secret", slow)
    monkeypatch.setattr(logstream, "JUDGE_SECONDS", 0.1)
    for n in range(40):
        ls.append_event(type="note", stream="s", room="r", from_agent="a", body=f"{n}")
    started = time.monotonic()
    first = _given(ls, ls.replica_id)
    assert 0 < len(first) < 20 and time.monotonic() - started < 2
    with Logstream(db_path=str(tmp_path / "c" / "logstream.sqlite3")) as c:
        with monkeypatch.context() as fast:
            fast.setattr(redact_gates, "holds_secret", slow)
            stats = _pull(c, wire, _Serves(ls))
        assert stats["pulled_events"] == 40


def test_a_long_run_that_is_withheld_is_passed_at_once(ls):
    ls.append_event(type="note", stream="s", room="r", from_agent="a")
    rules, many = redact_gates.rules_fingerprint(), 50_000
    with ls._conn() as conn:
        conn.execute("UPDATE events SET origin_seq = ?", (many + 1,))
        conn.executemany(
            "INSERT INTO events (id, type, stream, room, from_agent, body, created_at,"
            " origin_replica, origin_seq, hlc) VALUES (?, 'note', 's', 'r', 'a', 'x', 't', ?, ?, 'h')",
            ((f"evt_{n}", ls.replica_id, n) for n in range(1, many + 1)),
        )
        conn.executemany(
            "INSERT INTO verdicts (what, id, withheld, rules) VALUES ('event', ?, 1, ?)",
            ((f"evt_{n}", rules) for n in range(1, many + 1)),
        )
    started = time.monotonic()
    assert _given(ls, ls.replica_id) == [many + 1]
    assert ls.served_vector() == {ls.replica_id: many + 1}
    assert time.monotonic() - started < 3


# ── What of another replica is handed on ─────────────────────────────────


class _Serves(Peer):
    """The routes of a hub on the log ``ls``, run in this process by the code that serves them."""

    def __init__(self, ls, profile=PROFILE):
        self.ls, self.profile, self.asked = ls, profile, []

    def answer(self, path, params=None):
        from mempalace import mcp_server as mcp

        answers = []
        handler = SimpleNamespace(
            path=path + ("?" + urlencode(params) if params else ""),
            _send_json=lambda status, payload, exact=False: answers.append(
                (status, json.loads(json.dumps(payload)))
            ),
        )
        with (
            patch.object(mcp, "_call_logstream", lambda op: op(self.ls)),
            patch.object(mcp, "_node_profile", lambda: self.profile),
        ):
            assert mcp._http_serve_sync(handler, path)
        (only,) = answers
        return only

    def get(self, url, token, path, params=None):
        self.asked.append((path, params))
        status, payload = self.answer(path, params)
        if status != 200:
            raise TransportError(f"{url}{path}: HTTP Error {status}")
        return payload


class _Upstream(Peer):
    """A hub with no detector: it gives all that its log holds."""

    def __init__(self, ls):
        self.ls, self.asked = ls, []

    def get(self, url, token, path, params=None):
        self.asked.append((path, params))
        if path == "/sync/version_vector":
            return {"replica_id": self.ls.replica_id, "version_vector": self.ls.version_vector()}
        if path == "/sync/ops":
            return {"events": self.ls.list_ops(params["origin"], params["after"], params["limit"])}
        return {"artifact": self.ls.get_artifact(params["id"])}


@pytest.fixture
def replicas(tmp_path, wire, monkeypatch):
    """A wrote three events with a secret in the second, and gives all. B is ``ls``, and C pulls."""
    (tmp_path / "a").mkdir()
    (tmp_path / "c").mkdir()
    with (
        Logstream(db_path=str(tmp_path / "a" / "logstream.sqlite3")) as a,
        Logstream(db_path=str(tmp_path / "c" / "logstream.sqlite3")) as c,
    ):
        with monkeypatch.context() as off:
            off.setenv("MEMPALACE_REDACT_SECRETS", "0")
            for body in ("one", _token(), "three"):
                a.append_event(type="note", stream="s", room="r", from_agent="a", body=body)
        wire["http://a"] = _Upstream(a)
        yield SimpleNamespace(a=a, c=c, origin=a.replica_id)


def _c_pulls(replicas, monkeypatch, *urls):
    """A round of C, which has no detector, with the peers in this order."""
    with monkeypatch.context() as off:
        off.setattr(logsync, "secret_kinds", lambda value: frozenset())
        off.setattr(logstream, "_refuse_secrets", lambda *_: None)
        return [logsync.sync_with_peer(replicas.c, url)["pulled_events"] for url in urls]


@pytest.mark.parametrize("why", ["refused", "held"])
def test_a_replica_behind_us_gets_the_rest_from_the_author(ls, wire, replicas, monkeypatch, why):
    if why == "refused":
        logsync.sync_with_peer(ls, "http://a")
        assert _refused(ls) == [(replicas.origin, 2)] and _held(ls, replicas.origin) == [1, 3]
    else:  # it was taken before we had the detector
        with monkeypatch.context() as off:
            off.setenv("MEMPALACE_REDACT_SECRETS", "0")
            logsync.sync_with_peer(ls, "http://a")
        assert _held(ls, replicas.origin) == [1, 2, 3]
    b = wire["http://b"] = _Serves(ls)
    assert _c_pulls(replicas, monkeypatch, "http://b", "http://a") == [1, 2]
    assert _held(replicas.c, replicas.origin) == [1, 2, 3]
    b.asked.clear()
    assert _c_pulls(replicas, monkeypatch, "http://b") == [0] and b.count("/sync/ops") == 0


def test_a_replica_that_has_only_us_waits_at_the_gap(ls, wire, replicas, monkeypatch, settings):
    logsync.sync_with_peer(ls, "http://a")
    b = wire["http://b"] = _Serves(ls)
    mine = ls.append_event(type="note", stream="s", room="r", from_agent="b")["origin_seq"]
    assert _c_pulls(replicas, monkeypatch, "http://b") == [2]
    assert replicas.c.version_vector() == {replicas.origin: 1, ls.replica_id: mine}
    b.asked.clear()
    assert _c_pulls(replicas, monkeypatch, "http://b") == [0] and b.count("/sync/ops") == 0
    # The gap closes when the event is stored.
    settings(secret_rules_off=["github", "token"])
    assert logsync.retry_refused(ls, [{"url": "http://a"}])["stored"] == 1
    assert _c_pulls(replicas, monkeypatch, "http://b") == [2]
    assert _held(replicas.c, replicas.origin) == [1, 2, 3]


def test_what_is_handed_on_ends_at_the_first_gap(ls, wire, raw):
    raw(ls, *(_event(n) for n in (1, 2, 4, 5)), _event(6, body=_token()), _event(7))
    raw(ls, *(_event(n, OTHER) for n in (1, 2)))
    assert ls.served_vector() == {AUTHOR: 7, OTHER: 2}  # nobody has judged them yet
    assert _given(ls) == [1, 2, 4, 5] and _given(ls, after=2, limit=1) == [4]
    assert ls.served_vector() == {AUTHOR: 5, OTHER: 2}
    ls.record_refusal(AUTHOR, 3, _event(3)["id"], "harbour", {"github"})
    assert _given(ls) == [1, 2] and _given(ls, after=2) == [] and _given(ls, after=6) == []
    assert ls.served_vector() == {AUTHOR: 2, OTHER: 2} and _given(ls, OTHER) == [1, 2]
    ls.record_refusal(OTHER, 1, "evt", "harbour", {"github"})  # held, so it is no gap
    ls.record_refusal(OTHER, 9, "evt", "harbour", {"github"})
    assert ls.served_vector() == {AUTHOR: 2, OTHER: 2}


def test_a_gap_of_one_origin_is_none_of_another(ls):
    for event in (_event(1), _event(2), _event(1, OTHER), _event(3, OTHER)):
        ls.apply_remote_event(event)
    ls.record_refusal(OTHER, 2, "evt", "harbour", {"github"})
    assert _given(ls) == [1, 2] and _given(ls, OTHER) == [1]
    assert ls.served_vector() == {AUTHOR: 2, OTHER: 1}


def test_an_origin_of_which_nothing_can_be_given_is_not_in_the_vector(ls):
    ls.record_refusal(AUTHOR, 1, _event(1)["id"], "harbour", {"github"})
    ls.apply_remote_event(_event(2))
    assert _given(ls) == [] and ls.served_vector() == {} and ls.version_vector() == {AUTHOR: 2}


def test_the_gap_of_what_was_refused_holds_with_the_filter_off(ls, monkeypatch):
    ls.apply_remote_event(_event(1))
    ls.record_refusal(AUTHOR, 2, _event(2)["id"], "harbour", {"github"})
    ls.apply_remote_event(_event(3))
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert _given(ls) == [1] and ls.served_vector() == {AUTHOR: 1}


def test_the_gap_and_the_events_are_read_at_one_moment(ls):
    """Another process can refuse one event and store the next between two reads."""
    ls.apply_remote_event(_event(1))
    said = []
    ls._conn().set_trace_callback(said.append)
    ls.served_ops(AUTHOR)
    ls.served_vector()
    ls._conn().set_trace_callback(None)
    reads = [text for text in said if "origin_seq >" in text or "DESC" in text]
    assert len(reads) >= 2 and all("refused_ops" in text for text in reads)


# ── The vector ───────────────────────────────────────────────────────────


def test_a_peer_does_not_ask_again_for_what_is_withheld_at_the_end(ls, raw, wire, tmp_path):
    raw(ls, *(_event(n) for n in range(1, 5)), *(_event(n, body=_token()) for n in (5, 6)))
    _mine(ls)
    b = _Serves(ls)
    with Logstream(db_path=str(tmp_path / "c" / "logstream.sqlite3")) as c:
        assert _pull(c, wire, b)["pulled_events"] == 4
        b.asked.clear()
        assert _pull(c, wire, b)["remote_version_vector"] == {ls.replica_id: 4}
        assert b.count("/sync/ops") == 0
    assert ls.version_vector() == {ls.replica_id: 6}


def test_the_vector_names_no_origin_whose_name_holds_a_secret(ls, raw):
    secret = _token()
    raw(ls, _event(1, secret), _event(1))
    assert ls.served_vector() == {AUTHOR: 1}  # also before the event is judged
    assert ls.served_ops(secret) == []


# ── The routes ───────────────────────────────────────────────────────────


def test_the_routes_give_what_is_served(ls, raw, hub):
    secret, bad = _token(), _artifact(1, content=f"key {_token()}\n")
    raw(ls, _event(1), _event(2, body=secret), _event(3), artifacts=[bad, _artifact(2)])
    _mine(ls)
    b = _Serves(ls)
    status, page = b.answer("/sync/ops", {"origin": ls.replica_id, "after": 0, "limit": 9})
    assert status == 200 and [event["origin_seq"] for event in page["events"]] == [1, 3]
    assert (page["origin"], page["count"]) == (ls.replica_id, 2)
    status, vector = b.answer("/sync/version_vector")
    assert (status, vector["replica_id"]) == (200, ls.replica_id)
    assert vector["version_vector"] == {ls.replica_id: 3}
    status, answer = b.answer("/sync/artifact", {"id": bad["id"]})
    assert status == 404 and answer == {"error": f"artifact {bad['id']!r} not found"}
    status, answer = b.answer("/sync/artifact", {"id": _artifact(2)["id"]})
    assert status == 200 and answer["artifact"]["content"] == _artifact(2)["content"]
    assert b.answer("/sync/ops", {"origin": ""})[0] == 400


def test_the_profiles_and_the_estate_are_given_without_secrets(ls, hub, palace_path):
    """The state of the mesh that an older hub wrote was not judged, and the address of a peer is
    as the user wrote it."""
    from mempalace import server_registry

    secrets = [_token(), _password(), _token()]
    state = {OTHER: {**PROFILE, "hardware": secrets[0]}, AUTHOR: PROFILE, secrets[2]: PROFILE}
    server_registry.write_mesh_state(palace_path, peers={}, profiles=state)
    with open(os.path.join(palace_path, "peers.json"), "w") as f:
        json.dump({"peers": [{"url": f"http://sync:{secrets[1]}@peer.example:9"}]}, f)
    b = _Serves(ls)
    status, vector = b.answer("/sync/version_vector")
    assert status == 200 and vector["profiles"][AUTHOR] == PROFILE == vector["profile"]
    mine = _Serves(ls, {**PROFILE, "hardware": secrets[0]}).answer("/sync/version_vector")[1]
    assert mine["profile"]["roles"] == PROFILE["roles"] and secrets[0] not in json.dumps(mine)
    status, estate = b.answer("/sync/peers")
    assert status == 200 and estate["origin_profiles"][AUTHOR] == PROFILE
    assert "peer.example:9" in estate["peers"][0]["url"]
    assert not any(secret in json.dumps([vector, estate]) for secret in secrets)


def test_a_peer_is_given_the_names_that_an_agent_is_not(ls, raw, hub, hidden_names, palace_path):
    """Another machine of the user finds this one by its real address, and keeps the real text."""
    raw(ls, _event(1, body=NAMED), artifacts=[_artifact(1, content=NAMED)])
    _mine(ls)
    peer = {"name": "quaymazt-box", "url": "http://10.77.3.41:8765"}
    with open(os.path.join(palace_path, "peers.json"), "w") as f:
        json.dump({"peers": [peer, {"url": peer["url"] + "/b"}]}, f)
    b = _Serves(ls, {**PROFILE, "hardware": "quaymazt-box"})
    estate = b.answer("/sync/peers")[1]["peers"]
    assert [known["name"] for known in estate] == ["quaymazt-box", peer["url"] + "/b"]
    assert estate[0]["url"] == peer["url"]
    vector = b.answer("/sync/version_vector")[1]
    assert vector["profile"]["hardware"] == "quaymazt-box"
    page = b.answer("/sync/ops", {"origin": ls.replica_id, "after": 0, "limit": 9})[1]
    assert page["events"][0]["body"] == NAMED
    assert b.answer("/sync/artifact", {"id": _artifact(1)["id"]})[1]["artifact"]["content"] == NAMED
    told = _call("mempalace_mesh_peers")
    assert _json(told)["peers"][0]["name"] == "[HOST_1]" and names_in(told) == []


def test_what_a_round_says_of_a_peer_has_its_real_name(hidden_names):
    """The state of the peers is what another machine is given, and every answer hides it itself."""
    assert logsync._shown("no answer from http://10.77.3.41:8765") == (
        "no answer from http://10.77.3.41:8765"
    )


ROUTES = {
    "/sync/version_vector": None,
    "/sync/ops": {"origin": AUTHOR},
    "/sync/artifact": {"id": _artifact(1)["id"]},
    "/sync/peers": None,
}


@pytest.mark.parametrize("setting", BROKEN)
def test_with_a_detector_that_does_not_work_nothing_is_given(
    ls, raw, hub, settings, setting, caplog, monkeypatch
):
    secret = _token()
    raw(ls, _event(1, body=secret), artifacts=[_artifact(1)])
    settings(**BROKEN[setting])
    b = _Serves(ls)
    for path, params in [*ROUTES.items()] * 2:
        status, answer = b.answer(path, params)
        assert status == 503 and list(answer) == ["error"]
        assert setting in answer["error"] and "hunter2" not in answer["error"]
    said = [r.getMessage() for r in caplog.records if "peers" in r.getMessage()]
    assert len(said) == 1 and setting in said[0] and "hunter2" not in caplog.text
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert all(b.answer(path, params)[0] == 200 for path, params in ROUTES.items())


def test_verdicts_that_were_kept_do_not_count_while_the_settings_cannot_be_read(ls, hub, settings):
    """Such a file and none at all make the same name for the rules."""
    ls.apply_remote_artifact(_artifact(1))
    ls.apply_remote_event(_event(1))
    b = _Serves(ls)
    assert all(b.answer(path, params)[0] == 200 for path, params in ROUTES.items())
    rules = redact_gates.rules_fingerprint()
    (settings.folder / "config.json").write_text("{")
    assert redact_gates.rules_fingerprint() == rules
    assert all(b.answer(path, params)[0] == 503 for path, params in ROUTES.items())


def test_a_key_that_cannot_be_used_does_not_stop_it(ls, raw, hub, settings):
    (settings.folder / "redaction.key").write_text("not a key")
    raw(ls, _event(1), _event(2, body=_token()))
    assert _given(ls) == [1]


def test_a_detector_that_breaks_gives_nothing_and_what_was_judged_is_kept(
    ls, raw, hub, monkeypatch
):
    raw(ls, _event(1), _event(2), _event(3))
    work, asked = redact_gates._structured, []

    def broken(value, spans=False):
        asked.append(value)
        if len(asked) > 1:
            raise ZeroDivisionError("with the text in it")
        return work(value, spans)

    monkeypatch.setattr(redact_gates, "_structured", broken)
    status, answer = _Serves(ls).answer("/sync/ops", {"origin": AUTHOR})
    assert status == 503 and "with the text" not in answer["error"]
    assert [row[1] for row in _verdicts(ls)] == [_event(1)["id"]]


def test_a_hub_over_the_wire(ls, raw, hub, tmp_path, monkeypatch, tokenless_http_hub):
    """The same through a real server and the puller's own request."""
    monkeypatch.setattr(hub, "_call_logstream", lambda op: op(ls))
    raw(ls, _event(1), _event(2, body=_token()), _event(3), _event(1, OTHER), _event(3, OTHER))
    _mine(ls)
    ls.record_refusal(OTHER, 2, "evt", "harbour", {"github"})
    httpd = hub._build_http_server("127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        with Logstream(db_path=str(tmp_path / "c" / "logstream.sqlite3")) as c:
            stats = logsync.sync_with_peer(c, f"http://127.0.0.1:{httpd.server_address[1]}")
            assert stats["pulled_events"] == 3
            assert c.version_vector() == {ls.replica_id: 3, OTHER: 1}
            assert _held(c, ls.replica_id) == [1, 3]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ── What the user sees ───────────────────────────────────────────────────


def _line(ls):
    return logsync.kept_back_line(os.path.dirname(ls.db_path))


def test_the_line_of_the_status(ls, raw, settings, tmp_path, monkeypatch):
    assert logsync.kept_back_line(str(tmp_path / "nothing")) is None
    assert logsync.kept_back_line(None) is None and logsync.kept_back_line("") is None
    assert not (tmp_path / "nothing").exists() and _line(ls) is None
    raw(ls, _event(1), _event(2, body=_token()), _event(3, body=_token()), _event(4))
    _mine(ls)
    assert _line(ls) is None  # nobody has asked for them
    ls.served_ops(ls.replica_id)
    line = _line(ls)
    assert "2 events of this replica" in line and "from number" not in line and "\n" not in line
    ls.record_refusal(AUTHOR, 7, "evt", "harbour", {"github"})
    raw(ls, *(_event(n, OTHER, body=_token()) for n in (4, 5)))
    ls.served_ops(OTHER)
    line = _line(ls)
    assert "2 events of this replica" in line
    assert f"{AUTHOR} from number 7" in line and f"{OTHER} from number 4" in line
    assert "more" not in line
    settings(secret_rules_off=["github", "token"])
    assert "this replica" not in _line(ls) and OTHER not in _line(ls)
    settings()
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert "this replica" not in _line(ls) and f"{AUTHOR} from number 7" in _line(ls)


def test_the_line_says_the_first_of_what_was_refused_and_what_is_withheld(ls, raw):
    for origin, held, refused in ((AUTHOR, 2, 4), (OTHER, 6, 3)):
        raw(ls, _event(held, origin, body=_token()))
        ls.served_ops(origin)
        ls.record_refusal(origin, refused, "evt", "harbour", {"github"})
    assert f"{AUTHOR} from number 2" in _line(ls) and f"{OTHER} from number 3" in _line(ls)


def test_one_event_and_many_origins_in_the_line(ls, raw):
    raw(ls, _event(1, body=_token()))
    _mine(ls)
    ls.served_ops(ls.replica_id)
    assert "1 event of this replica" in _line(ls)
    for n in range(5):
        ls.record_refusal(f"rep_{n:032x}", 1, "evt", "harbour", {"github"})
    line = _line(ls)
    assert line.count("from number 1") == 3 and "2 more" in line


def test_the_line_shows_no_secret_that_is_the_name_of_an_origin(ls, raw):
    secret = _token()
    raw(ls, _event(1, secret))
    ls.served_ops(secret)
    assert "from number 1" in _line(ls) and secret not in _line(ls)


@pytest.mark.parametrize("replica", [None, "{"])
def test_the_line_makes_no_replica_and_does_not_stop_at_a_broken_one(ls, replica):
    ls.record_refusal(AUTHOR, 1, "evt", "harbour", {"github"})
    file = os.path.join(os.path.dirname(ls.db_path), "replica.json")
    os.unlink(file)
    if replica:
        with open(file, "w") as f:
            f.write(replica)
    assert f"{AUTHOR} from number 1" in _line(ls)
    assert os.path.exists(file) is bool(replica)


def test_a_log_that_cannot_be_read_has_no_line(tmp_path):
    (tmp_path / "logstream.sqlite3").write_text("this is no database, only a text file")
    assert logsync.kept_back_line(str(tmp_path)) is None


def test_the_status_of_the_terminal_and_of_an_agent(ls, own, wire, hub, capsys):
    hub._config = SimpleNamespace(palace_path=own)
    assert "given to peers" not in _terminal(capsys, "status").out
    _pull(ls, wire, Peer(_event(1), _event(2, body=_token())))
    out = _terminal(capsys, "status").out
    said = hub._decorate_mcp_tool_result("mempalace_status", {})["sync"]
    for text in (out, said):
        assert "1 event from peers was refused" in text and f"{AUTHOR} from number 2" in text


# ── The rules of this process ────────────────────────────────────────────


def test_the_name_of_the_rules_is_of_the_source_that_was_loaded(tmp_path, monkeypatch):
    """A copy that is installed over it while a hub runs has rules that the hub does not have."""
    source = tmp_path / "redact.py"
    source.write_text("rules")
    monkeypatch.setattr(redact_gates._redact, "__file__", str(source))
    before = redact_gates.rules_fingerprint()
    source.write_text("other rules")
    assert redact_gates.rules_fingerprint() == before


def test_a_hub_names_its_rules_before_it_answers(hub, monkeypatch):
    order = []
    monkeypatch.setattr(redact_gates, "rules_fingerprint", lambda: order.append("rules"))

    def build(host, port):
        order.append("server")
        raise OSError("in use")

    monkeypatch.setattr(hub, "_build_http_server", build)
    with pytest.raises(SystemExit):
        hub._serve_http("127.0.0.1", 0)
    assert order == ["rules", "server"]


# ── What was exported since a row was judged ─────────────────────────────


@pytest.fixture(autouse=True)
def _nothing_exported(monkeypatch):
    """The secrets of whoever runs the tests make a request look through what is kept."""
    for name in list(os.environ):
        if redact._env_secret_name(name):
            monkeypatch.delenv(name)


@pytest.fixture
def exported(monkeypatch):
    """Export a password, which no rule knows by its shape, as the hub that starts again has it."""

    def export(value=None, name="DEPLOY_TOKEN"):
        value = value or _password()
        monkeypatch.setenv(name, value)
        return value

    return export


def _plain():
    """A value that the detector finds only in the environment."""
    value = _password()
    assert not redact_gates.holds_secret({"body": f"use {value} there"})
    return value


@pytest.mark.parametrize(
    "form",
    [
        lambda value: {"body": f"use {value} there"},
        lambda value: {"body": f"use {value[:4]}\x1b[32m{value[4:]} there"},
        lambda value: {"metadata": {"note": {"deep": [f"use {value}"]}}},
        lambda value: {"metadata": {f"use {value}": 1}},
        lambda value: {"topic": value},
        lambda value: {"id": f"evt_{value}"},
    ],
    ids=["body", "with a colour in it", "metadata", "a key of metadata", "topic", "id"],
)
def test_a_value_exported_since_is_not_given(ls, raw, exported, form):
    value = _plain()
    raw(ls, _event(1), _event(2, **form(value)), _event(3), *(_event(n, OTHER) for n in (1, 2)))
    twin = form(value) if "id" not in form(value) else {"id": f"evt2_{value}"}
    raw(ls, _event(3, OTHER, **twin), _event(4, OTHER))
    _mine(ls)
    assert _given(ls, ls.replica_id) == [1, 2, 3] and _given(ls, OTHER) == [1, 2, 3, 4]
    exported(value)
    assert _given(ls, ls.replica_id) == [1, 3] and _given(ls, OTHER) == [1, 2]
    # As with a row that is judged now for the first time, the verdict stays.
    assert ls.served_vector() == {ls.replica_id: 3, OTHER: 2}
    assert "1 event of this replica" in _line(ls) and f"{OTHER} from number 3" in _line(ls)


def test_an_artifact_with_a_value_exported_since(ls, raw, exported):
    value = _plain()
    bad, good = _artifact(1, content=f"use {value}\n"), _artifact(2)
    names = [good["id"], bad["id"]]
    raw(
        ls,
        _event(1, artifact_ids=[good["id"]]),
        _event(2, artifact_ids=names),
        _event(3),
        artifacts=[bad, good],
    )
    _mine(ls)
    assert _given(ls, ls.replica_id) == [1, 2, 3] and ls.served_artifact(bad["id"])
    exported(value)
    assert _given(ls, ls.replica_id) == [1, 3]
    assert ls.served_artifact(bad["id"]) is None and ls.served_artifact(good["id"])


def test_an_event_does_not_outlive_the_verdict_of_its_artifact(ls, raw, exported, monkeypatch):
    """The artifact is asked for alone. Later the variable is gone, and with it the reason to look
    at the event again, whose artifact would be answered with 404."""
    value = _plain()
    bad = _artifact(1, content=f"use {value}\n")
    namesake = _artifact(1, id=_event(1)["id"])  # a peer chooses the ids
    raw(
        ls,
        _event(1, artifact_ids=[bad["id"]]),
        _event(2),
        _event(3, artifact_ids=[bad["id"]], body=_token()),
        artifacts=[bad, namesake],
    )
    _mine(ls)
    assert _given(ls, ls.replica_id) == [1, 2] and ls.served_artifact(namesake["id"])
    before = {row[:3] for row in _verdicts(ls)}
    exported(value)
    assert ls.served_artifact(bad["id"]) is None
    assert before - {row[:3] for row in _verdicts(ls)} == {
        ("artifact", bad["id"], 0),
        ("event", _event(1)["id"], 0),
    }
    monkeypatch.delenv("DEPLOY_TOKEN")
    assert ls.served_artifact(bad["id"]) is None and _given(ls, ls.replica_id) == [2]


def test_a_value_that_is_only_in_a_placeholder_is_given(ls, raw, exported, judged):
    raw(ls, _event(1, body="use [redacted env deploy_door_9] there"), _event(2))
    assert _given(ls) == [1, 2]
    judged.clear()
    exported("redacted env")
    assert _given(ls) == [1, 2] and judged == [_event(1)["id"]]


def test_a_row_with_nothing_exported_in_it_is_not_judged_again(ls, raw, exported, judged):
    file = _artifact(1)
    raw(ls, *(_event(n, artifact_ids=[file["id"]]) for n in (1, 2, 3)), artifacts=[file])
    assert _given(ls) == [1, 2, 3]
    judged.clear()
    exported()
    read, asked = ls.get_artifact, []
    with patch.object(ls, "get_artifact", lambda id_: asked.append(id_) or read(id_)):
        assert _given(ls) == [1, 2, 3] and judged == []
    assert asked == [file["id"]]  # and for three events it is read once


def test_an_artifact_is_read_again_only_for_a_reason(ls, raw, exported):
    good, bad = _artifact(1), _artifact(2, content=f"key {_token()}\n")
    raw(ls, artifacts=[good, bad])
    assert ls.served_artifact(good["id"]) and ls.served_artifact(bad["id"]) is None
    read, asked = ls.get_artifact, []
    with patch.object(ls, "get_artifact", lambda id_: asked.append(id_) or read(id_)):
        assert ls.served_artifact(good["id"]) and asked == [good["id"]]  # to be given
        exported()
        assert ls.served_artifact(bad["id"]) is None and asked == [good["id"]]


@pytest.mark.parametrize("off", [{"secret_env": False}, {"secret_rules_off": ["env"]}])
def test_with_the_rule_off_an_exported_value_is_given(ls, raw, settings, exported, judged, off):
    value = _plain()
    raw(ls, _event(1, body=f"use {value}"))
    settings(**off)
    assert _given(ls) == [1]
    judged.clear()
    exported(value)
    assert _given(ls) == [1] and judged == []


def test_looking_for_what_was_exported_ends_with_the_time_of_a_request(
    ls, raw, exported, monkeypatch
):
    raw(ls, *(_event(n) for n in range(1, 4)))
    assert _given(ls) == [1, 2, 3]
    exported()
    monkeypatch.setattr(logstream, "JUDGE_SECONDS", -1)
    assert ls.served_page(AUTHOR) == (ls.list_ops(AUTHOR)[:1], True)  # one at least, or no end
    assert _given(ls, after=1) == [2] and ls.served_page(AUTHOR, 2) == (
        ls.list_ops(AUTHOR, 2),
        False,
    )


# ── A row that the detector cannot read ──────────────────────────────────


def _page(ls, origin=None):
    return _Serves(ls).answer("/sync/ops", {"origin": origin or ls.replica_id})


def test_a_row_that_cannot_be_read_is_withheld_and_the_page_is_given(ls, raw, hub, boom):
    file = _artifact(1, content="boom\n")
    raw(
        ls,
        _event(1),
        _event(2, body="boom"),
        _event(3, artifact_ids=[file["id"]]),
        _event(4),
        _event(5, body="boom"),
        artifacts=[file],
    )
    raw(ls, *(_event(n, OTHER, body="boom" if n == 2 else "x") for n in (1, 2, 3)))
    _mine(ls)
    for _ in range(2):  # judged now, and as it was kept
        status, page = _page(ls)
        assert status == 200 and [event["origin_seq"] for event in page["events"]] == [1, 4]
        assert page["more"] is False
        page = _page(ls, OTHER)[1]
        assert [event["origin_seq"] for event in page["events"]] == [1] and page["more"] is False
        assert _Serves(ls).answer("/sync/artifact", {"id": file["id"]})[0] == 404
    assert ls.served_vector() == {ls.replica_id: 4, OTHER: 1}


def test_what_cannot_be_read_is_said_in_the_status(ls, raw, boom):
    raw(ls, _event(1, body="boom"), _event(2, body=_token()), _event(3, body=_token()))
    _mine(ls)
    ls.served_ops(ls.replica_id)
    line = _line(ls)
    assert "2 events of this replica, for a secret" in line
    assert "1 event of this replica that the secret detector cannot read" in line


@pytest.mark.skipif(sys.version_info < (3, 12), reason="its JSON is not read at that depth")
def test_metadata_that_is_nested_too_deep_is_withheld(ls, raw, hub):
    raw(ls, _event(1), _event(2, metadata=peers._deep(3000)), _event(3))
    _mine(ls)
    status, page = _page(ls)
    assert status == 200 and [event["origin_seq"] for event in page["events"]] == [1, 3]


def test_an_event_whose_artifact_nobody_could_ask_for_is_withheld(ls, raw, hub):
    """A log can hold an id with a line break from before what comes in was checked."""
    raw(ls, _event(1), _event(2), _event(3))
    _mine(ls)
    with ls._conn() as conn:
        conn.execute("INSERT INTO event_artifacts VALUES (?, ?)", (_event(2)["id"], "art\nx"))
    status, page = _page(ls)
    assert status == 200 and [event["origin_seq"] for event in page["events"]] == [1, 3]
    assert _Serves(ls).answer("/sync/artifact", {"id": "art\nx"})[0] == 400
    assert "1 event of this replica that the secret detector cannot read" in _line(ls)


def test_the_vector_leaves_out_an_origin_that_cannot_be_read(ls, raw, boom):
    raw(ls, _event(1), _event(1, "rep_boom"))
    assert ls.served_vector() == {AUTHOR: 1}


@pytest.mark.parametrize("error", [MemoryError, OSError])
def test_an_error_that_passes_gives_nothing_and_no_verdict_is_kept_of_it(ls, raw, hub, boom, error):
    boom.error = error
    raw(ls, _event(1), _event(2, body="boom"), _event(3))
    status, answer = _page(ls, AUTHOR)
    assert status == 503 and "with the text" not in answer["error"]
    assert [row[1] for row in _verdicts(ls)] == [_event(1)["id"]]


# ── A page that ends for want of time ────────────────────────────────────


def test_the_page_says_that_there_is_more(ls, hub, monkeypatch, tmp_path, wire):
    for n in range(3):
        ls.append_event(type="note", stream="s", room="r", from_agent="a", body=f"{n}")
    monkeypatch.setattr(logstream, "JUDGE_SECONDS", -1)
    pages = [_page(ls)[1] for _ in range(3)]
    assert [(page["count"], page["more"]) for page in pages] == [(1, True), (2, True), (3, False)]


def test_a_pull_waits_for_a_long_run_that_is_withheld(ls, raw, wire, monkeypatch, tmp_path):
    raw(ls, *(_event(n, body=_token()) for n in range(1, 9)), _event(9))
    _mine(ls)
    monkeypatch.setattr(logstream, "JUDGE_SECONDS", -1)
    with Logstream(db_path=str(tmp_path / "c" / "logstream.sqlite3")) as c:
        stats = _pull(c, wire, _Serves(ls))
    assert (stats["pulled_events"], stats["unfinished"]) == (1, False)


def test_an_artifact_that_there_was_no_time_to_judge_is_not_given(ls):
    ls.apply_remote_artifact(_artifact(1))
    with patch.object(logstream._Judge, "artifact", lambda self, artifact_id: None):
        assert ls.served_artifact(_artifact(1)["id"]) is None
