"""What a peer sends is judged before it is stored: an event that holds a secret is refused whole,
written down without the secret, and never asked for again until the user says so.

Every value here is random and made at run time.
"""

# ruff: noqa: F811  (the tests name the fixtures that they import)

import json
import logging
import os
import sqlite3
import string
import sys
import threading
from collections import Counter
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from _old_palace import BROKEN, _password, _rand, _token, settings  # noqa: F401  (a fixture)

from mempalace import _once, cli, logsync, redact, redact_gates
from mempalace.hlc import render
from mempalace.logstream import HoldsSecret, Logstream
from mempalace.transport import TransportError

AUTHOR = "rep_" + "ab12" * 8
OTHER = "rep_" + "cd34" * 8
PEER = "https://peer.example:8765"


@pytest.fixture(autouse=True)
def _gates(settings):
    """The gates as they are by default, with a config folder of their own."""
    _once.reset()
    return settings


def _config_files(settings):
    return sorted(path.name for path in settings.folder.iterdir())


def _event(seq, origin=AUTHOR, **changes):
    return {
        "id": f"evt_20261230T000000_{seq:012x}",
        "seq": seq,
        "type": "patch.ready",
        "stream": "project/falcon",
        "room": "patches",
        "topic": "bridge",
        "from_agent": "agent-a",
        "to_agent": "agent-b",
        "correlation_id": f"task_{seq}",
        "branch": "fix/thing",
        "base_commit": "440d8c59b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6",
        "status": "ready",
        "body": f"patch {seq} is ready",
        "metadata": {"ack_of": f"evt_{seq}"},
        "artifact_ids": [],
        "created_at": "2026-12-30T00:00:00Z",
        "origin_replica": origin,
        "origin_seq": seq,
        "hlc": render(1_783_038_849_000 + seq, 0, origin),
        **changes,
    }


def _artifact(number, **changes):
    artifact = {
        "id": f"art_20261230T000000_{number:012x}",
        "kind": "patch",
        "content": f"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old {number}\n+new {number}\n",
        "created_by": "agent-a",
        "created_at": "2026-12-30T00:00:00Z",
        "origin_replica": AUTHOR,
        "metadata": {"task": f"t{number}"},
        **changes,
    }
    raw = artifact["content"].encode()
    return {**artifact, "sha256": sha256(raw).hexdigest(), "size_bytes": len(raw)}


class Peer:
    """The three routes of a peer that serves what it is given, as an upstream hub does."""

    def __init__(self, *events, artifacts=(), vector=None, **more):
        self.events, self.artifacts = list(events), {a["id"]: a for a in artifacts}
        self.vector, self.more, self.asked = vector, more, []

    def get(self, url, token, path, params=None):
        self.asked.append((path, params))
        if path == "/sync/version_vector":
            vector = self.vector
            if vector is None:
                vector = {}
                for event in self.events:
                    origin = event["origin_replica"]
                    vector[origin] = max(vector.get(origin, 0), event["origin_seq"])
            return {"replica_id": AUTHOR, "version_vector": vector, **self.more}
        if path == "/sync/ops":
            origin, after = params["origin"], params["after"]
            found = [
                event
                for event in self.events
                if event["origin_replica"] == origin and event["origin_seq"] > after
            ]
            return {"events": json.loads(json.dumps(found[: params["limit"]]))}
        if params["id"] not in self.artifacts:
            raise TransportError(f"{url}{path}: HTTP Error 404: Not Found")
        return {"artifact": self.artifacts[params["id"]]}

    def count(self, path):
        return sum(asked == path for asked, _ in self.asked)


@pytest.fixture
def wire(monkeypatch):
    """What answers at each address, in place of the network."""
    peers = {}

    def get(url, token, path, params=None):
        if url not in peers:
            raise TransportError(f"{url}{path}: Connection refused")
        return peers[url].get(url, token, path, params)

    monkeypatch.setattr(logsync, "_peer_get", get)
    return peers


@pytest.fixture
def ls(tmp_path):
    (tmp_path / "own").mkdir()
    with Logstream(db_path=str(tmp_path / "own" / "logstream.sqlite3")) as own:
        yield own


def _pull(ls, wire, peer, url=PEER, **more):
    wire[url] = peer
    return logsync.sync_with_peer(ls, url, **more)


def _held(ls, origin=AUTHOR):
    return [event["origin_seq"] for event in ls.list_ops(origin)]


def _refused(ls):
    return [(row["origin"], row["origin_seq"]) for row in ls.refused_ops()]


def _on_disk(ls):
    """All that the files of the log hold, as text."""
    folder = os.path.dirname(ls.db_path)
    names = [name for name in os.listdir(folder) if name.startswith("logstream")]
    return "".join(
        open(os.path.join(folder, name), "rb").read().decode("latin-1") for name in names
    )


# ── Each string that a peer chooses ──────────────────────────────────────


def _lower_token():
    """A token of the characters that the type of an event can have."""
    return "gh" + "p_" + _rand(36, string.ascii_lowercase + string.digits)


IN_EVENT = {
    **{
        field: lambda secret, field=field: {field: secret}
        for field in (
            "stream",
            "room",
            "topic",
            "from_agent",
            "to_agent",
            "correlation_id",
            "branch",
            "base_commit",
            "id",
        )
    },
    "type": lambda secret: {"type": secret},
    "body": lambda secret: {"body": f"the token is {secret}"},
    "a value of metadata": lambda secret: {"metadata": {"note": {"deep": [f"token {secret}"]}}},
    "a key of metadata": lambda secret: {"metadata": {secret: "x"}},
    "a part of the id": lambda secret: {"id": f"evt_20261230T000000_{secret}"},
    "created_at": lambda secret: {"created_at": f"2026-12-30T00:00:00Z {secret}"},
    "hlc": lambda secret: {"hlc": f"{render(1_783_038_849_002, 0, '')}{secret}"},
    "artifact_ids": lambda secret: {"artifact_ids": [secret]},
}
IN_ARTIFACT = {
    "id": lambda secret: {"id": secret},
    "created_by": lambda secret: {"created_by": secret},
    "created_at": lambda secret: {"created_at": f"2026-12-30T00:00:00Z {secret}"},
    "origin_replica": lambda secret: {"origin_replica": secret},
    "content": lambda secret: {"content": f"key {secret}\n"},
    "metadata": lambda secret: {"metadata": {"deep": [{"note": secret}]}},
}


@pytest.mark.parametrize("field", IN_EVENT)
def test_an_event_with_a_secret_in_any_field_is_refused_and_the_next_one_is_stored(ls, wire, field):
    secret = _lower_token() if field == "type" else _token()
    bad = _event(2, **IN_EVENT[field](secret))
    peer = Peer(_event(1), bad, _event(3), artifacts=[_artifact(1, id=secret)])
    stats = _pull(ls, wire, peer)
    assert _held(ls) == [1, 3]
    assert (stats["pulled_events"], stats["refused_events"]) == (2, 1)
    assert stats["refused_kinds"] == {"github": 1}
    assert _refused(ls) == [(AUTHOR, 2)]
    assert secret not in _on_disk(ls)
    # What an artifact holds is not asked for when the event is refused already.
    assert peer.count("/sync/artifact") == 0


@pytest.mark.parametrize("field", IN_ARTIFACT)
def test_an_artifact_with_a_secret_is_refused_with_the_event_that_names_it(ls, wire, field):
    secret = _token()
    bad = _artifact(1, **IN_ARTIFACT[field](secret))
    # Its own id is in the event too, except where the peer answers with another one.
    asked = _artifact(1)["id"]
    peer = Peer(_event(1), _event(2, artifact_ids=[asked]), _event(3))
    peer.artifacts[asked] = bad
    stats = _pull(ls, wire, peer)
    assert _held(ls) == [1, 3] and _refused(ls) == [(AUTHOR, 2)]
    assert (stats["pulled_artifacts"], stats["refused_kinds"]) == (0, {"github": 1})
    assert not ls.has_artifact(asked) and not ls.has_artifact(secret)
    assert secret not in _on_disk(ls)


def test_the_store_refuses_it_from_any_caller(ls):
    secret = _token()
    with pytest.raises(HoldsSecret) as refused:
        ls.apply_remote_event(_event(1, body=secret))
    assert refused.value.kinds == {"github"} and secret not in str(refused.value)
    with pytest.raises(HoldsSecret, match="github"):
        ls.apply_remote_artifact(_artifact(1, content=f"key {secret}\n"))
    assert ls.apply_remote_artifact(_artifact(1)) and ls.apply_remote_event(_event(1))


def test_an_op_of_our_own_that_comes_back_is_not_refused(ls):
    assert ls.apply_remote_event(_event(1, ls.replica_id, body=_token())) is False


def test_a_value_that_only_its_key_gives_away(ls, wire):
    peer = Peer(_event(1, metadata={"password": _password()}))
    assert _pull(ls, wire, peer)["refused_kinds"] == {"assignment": 1}


def test_what_an_honest_replica_writes_is_never_refused(tmp_path, ls, wire):
    with Logstream(db_path=str(tmp_path / "peer" / "logstream.sqlite3")) as author:
        for n in range(20):
            patch = author.put_artifact("patch", _artifact(n)["content"], "agent-a", {"task": n})
            event = author.append_event(
                type="patch.ready",
                stream="project/falcon",
                room="patches",
                topic="token",
                from_agent="mac:claude:falcon",
                to_agent="*",
                correlation_id=f"task_{n}",
                branch="fix/password-reset",
                base_commit="440d8c59b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6",
                status="ready",
                body=f"patch {n} is ready",
                artifact_ids=[patch["id"]],
            )
            author.ack_event(event["id"], from_agent="agent-b", status="applied")
        ops = author.list_ops(author.replica_id)
        files = [author.get_artifact(i) for event in ops for i in event["artifact_ids"]]
        stats = _pull(ls, wire, Peer(*ops, artifacts=files))
        assert (stats["pulled_events"], stats["pulled_artifacts"]) == (40, 20)
        assert stats["refused_events"] == 0 and ls.refused_ops() == []
        assert ls.version_vector() == author.version_vector()


def test_what_another_machine_of_ours_hid_is_taken(tmp_path, ls, wire, settings, monkeypatch):
    # It has a key of its own, so its placeholders are not the ones this machine would write.
    theirs = tmp_path / "theirs"
    theirs.mkdir()
    with monkeypatch.context() as there:
        there.setenv("MEMPALACE_CONFIG_DIR", str(theirs))
        with Logstream(db_path=str(tmp_path / "peer" / "logstream.sqlite3")) as author:
            note = author.put_artifact("note", f"DB_PASSWORD={_password()}\n", _token())
            author.append_event(
                type="note",
                stream="s",
                room="r",
                from_agent=_token(),
                body=f"postgres://app:{_password()}@db.internal/shop and {_token()}",
                metadata={"password": _password(), "note": [_token()]},
                artifact_ids=[note["id"]],
            )
            ops = author.list_ops(author.replica_id)
            files = [author.get_artifact(note["id"])]
    assert "[redacted" in ops[0]["body"]
    stats = _pull(ls, wire, Peer(*ops, artifacts=files))
    assert (stats["pulled_events"], stats["refused_events"]) == (1, 0)
    assert ls.list_events()[0]["body"] == ops[0]["body"]


# ── The register, and where the next round starts ────────────────────────


def test_the_register_says_what_was_refused_and_not_the_secret(ls, wire):
    secret = _token()
    peer = Peer(
        _event(1, body=secret),
        _event(2, id=f"evt_{secret}"),
        _event(3, body=secret, metadata={"note": f"DB_PASSWORD={_password()}"}),
    )
    _pull(ls, wire, peer, name="harbour")
    first, second, third = ls.refused_ops()
    assert (first["event_id"], first["peer"]) == (_event(1)["id"], "harbour")
    assert first["rules"] == redact_gates.rules_fingerprint() and first["refused_at"].endswith("Z")
    assert second["event_id"].startswith("evt_[redacted github")
    assert [row["kinds"] for row in (first, second)] == ["github", "github"]
    assert third["kinds"] == "assignment, github"
    assert secret not in _on_disk(ls)


@pytest.mark.parametrize(
    "url, name, said",
    [
        ("http://sync:{0}@peer.example:9/deep?k=1", None, "http://peer.example:9"),
        ("http://sync:{0}@peer.example:9/deep?k=1", "", "http://peer.example:9"),
        ("http://sync:{0}@peer.example:9", "harbour", "harbour"),
        ("http://sync:{0}@peer.example:9", 7, "http://peer.example:9"),
        (PEER, "key {1}", "key [redacted github"),
    ],
)
def test_the_register_names_the_peer_and_not_its_password(ls, wire, url, name, said):
    values = _password(), _token()
    url, name = url.format(*values), name.format(*values) if isinstance(name, str) else name
    _pull(ls, wire, Peer(_event(1, body=_token())), url, name=name)
    assert ls.refused_ops()[0]["peer"].startswith(said)
    assert not any(value in _on_disk(ls) for value in values)


def test_an_id_with_half_a_character_is_written_down_too(ls, wire):
    peer = Peer(_event(1, id="evt_\ud800x ", body=_token()), _event(2))
    _pull(ls, wire, peer, name="har\udc80bour")
    (row,) = ls.refused_ops()
    assert (row["event_id"], row["peer"]) == ("evt_\ufffdx", "har\ufffdbour")
    assert _held(ls) == [2]


def test_a_refused_event_is_not_asked_for_again(ls, wire):
    peer = Peer(_event(1), _event(2, body=_token()))
    _pull(ls, wire, peer)
    peer.asked.clear()
    again = _pull(ls, wire, peer)
    assert peer.count("/sync/ops") == 0
    assert (again["pulled_events"], again["refused_events"], again["refused_kinds"]) == (0, 0, {})
    # Nor from the next peer, and what comes after it is taken.
    peer.events.append(_event(3))
    assert _pull(ls, wire, peer, "https://second.example")["pulled_events"] == 1
    assert peer.asked[-1][1]["after"] == 2


def test_what_was_refused_is_not_said_to_be_held(ls, wire):
    _pull(ls, wire, Peer(_event(1), _event(2, body=_token())))
    _pull(ls, wire, Peer(_event(4, OTHER, body=_token())))
    assert ls.version_vector() == {AUTHOR: 1}
    assert ls.pull_vector() == {AUTHOR: 2, OTHER: 4}
    own = ls.append_event(type="note", stream="s", room="r", from_agent="a")
    assert ls.pull_vector()[ls.replica_id] == own["origin_seq"]
    _pull(ls, wire, Peer(_event(3)))
    assert ls.pull_vector()[AUTHOR] == 3


def test_an_event_that_is_held_has_no_row(ls):
    ls.apply_remote_event(_event(1))
    ls.record_refusal(AUTHOR, 1, _event(1)["id"], "harbour", {"github"})
    assert ls.refused_ops() == []
    ls.record_refusal(AUTHOR, 2, _event(2)["id"], "harbour", {"github"})
    ls.record_refusal(AUTHOR, 2, _event(2)["id"], "attic", {"aws"})
    (row,) = ls.refused_ops()
    assert (row["peer"], row["kinds"]) == ("attic", "aws")
    ls.apply_remote_event(_event(2))
    assert ls.refused_ops() == []


def test_a_log_from_before_the_register(tmp_path, wire):
    path = tmp_path / "logstream.sqlite3"
    with Logstream(db_path=str(path)) as ls:
        ls.append_event(type="note", stream="s", room="r", from_agent="a")
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE refused_ops")
    conn.close()
    assert logsync.refusals_line(str(tmp_path)) is None
    with Logstream(db_path=str(path)) as ls:
        _pull(ls, wire, Peer(_event(1, body=_token())))
        assert _refused(ls) == [(AUTHOR, 1)] and len(ls.list_events()) == 1


# ── Artifacts ────────────────────────────────────────────────────────────


def test_a_refused_artifact_is_asked_for_once_in_a_round(ls, wire):
    good, bad = _artifact(1), _artifact(2, content=f"key {_token()}\n")
    names = [good["id"], bad["id"]]
    peer = Peer(*(_event(n, artifact_ids=names) for n in (1, 2, 3)), artifacts=[good, bad])
    stats = _pull(ls, wire, peer)
    assert _refused(ls) == [(AUTHOR, 1), (AUTHOR, 2), (AUTHOR, 3)]
    assert stats["refused_kinds"] == {"github": 3} and stats["pulled_artifacts"] == 1
    asked = [params["id"] for path, params in peer.asked if path == "/sync/artifact"]
    assert sorted(asked) == sorted(names)
    # The clean one stays, for a clean event that names it.
    peer.events.append(_event(4, artifact_ids=[good["id"]]))
    assert _pull(ls, wire, peer)["pulled_events"] == 1


def test_an_artifact_that_the_peer_does_not_give_is_no_refusal(ls, wire):
    peer = Peer(_event(1), _event(2, artifact_ids=["art_gone"]), _event(3))
    with pytest.raises(TransportError, match="404"):
        _pull(ls, wire, peer)
    assert _held(ls) == [1] and ls.refused_ops() == []


# ── What is no refusal ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    "change",
    [
        {"status": "owned"},
        {"hlc": "not-a-clock"},
        {"origin_replica": OTHER},
        {"metadata": "text"},
        {"artifact_ids": "art_1"},
    ],
)
def test_a_malformed_event_ends_the_round_also_when_it_holds_a_secret(ls, wire, change):
    # Of a mislabelled one the register would name an event that nobody has judged.
    bad = _event(2, body=_token(), **change)
    peer = Peer(_event(1), bad, _event(3), vector={AUTHOR: 3})
    peer.events[1] = bad
    get = peer.get

    def by_number(url, token, path, params=None):
        if path != "/sync/ops":
            return get(url, token, path, params)
        return {"events": [e for e in peer.events if e["origin_seq"] > params["after"]]}

    peer.get = by_number
    with pytest.raises((ValueError, TransportError)) as ended:
        _pull(ls, wire, peer)
    assert not isinstance(ended.value, HoldsSecret)
    assert _held(ls) == [1] and ls.refused_ops() == []


@pytest.mark.parametrize("off", ["variable", "config"])
def test_with_the_gates_off_all_is_taken(ls, wire, settings, monkeypatch, off):
    if off == "variable":
        monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    else:
        settings(redact_secrets=False)
    bad = _artifact(1, content=f"key {_token()}\n")
    peer = Peer(_event(1, body=_token()), _event(2, artifact_ids=[bad["id"]]), artifacts=[bad])
    stats = _pull(ls, wire, peer)
    assert _held(ls) == [1, 2] and ls.refused_ops() == [] and stats["refused_events"] == 0


def test_the_filter_of_what_is_shown_does_not_decide(ls, wire, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    secret = _token()
    _pull(ls, wire, Peer(_event(1, id=f"evt_{secret}")))
    assert _refused(ls) == [(AUTHOR, 1)] and secret not in _on_disk(ls)


# ── A detector that does not work, and its key ───────────────────────────


@pytest.mark.parametrize("setting", [*BROKEN, "redaction.key"])
def test_a_detector_that_does_not_work_ends_the_round_and_refuses_nothing(
    ls, wire, settings, setting
):
    if setting == "redaction.key":
        (settings.folder / "redaction.key").write_text("not a key")
    else:
        settings(**BROKEN[setting])
    peer = Peer(_event(1), _event(2, body=_token()), _event(3))
    with pytest.raises(redact.SecretPatternsUnavailable):
        _pull(ls, wire, peer)
    assert _held(ls) == [] and ls.refused_ops() == [] and peer.count("/sync/ops") == 0
    (settings.folder / "redaction.key").unlink(missing_ok=True)
    settings()
    stats = _pull(ls, wire, peer)
    assert (stats["pulled_events"], stats["refused_events"]) == (2, 1)


def test_an_error_in_the_detector_ends_the_round_there(ls, wire, monkeypatch):
    def broken(value, spans=False):
        if "boom" in json.dumps(value):
            raise ZeroDivisionError("with the text in it")
        return value

    monkeypatch.setattr(redact_gates, "_structured", broken)
    peer = Peer(_event(1), _event(2, body="boom"), _event(3))
    with pytest.raises(redact.SecretRedactionFailed) as failed:
        _pull(ls, wire, peer)
    assert "with the text" not in str(failed.value)
    assert _held(ls) == [1] and ls.refused_ops() == []


def test_a_refusal_needs_and_makes_no_key(ls, wire, settings, monkeypatch):
    def none_can_be_made(path):
        raise OSError("read-only file system")

    monkeypatch.setattr(redact, "_make_key", none_can_be_made)
    _pull(ls, wire, Peer(_event(1, body=_token()), _event(2, id=f"evt_{_token()}")))
    assert _refused(ls) == [(AUTHOR, 1), (AUTHOR, 2)]
    assert ls.refused_ops()[1]["event_id"] == "evt_[redacted github]"
    assert _config_files(settings) == []


# ── What comes with the vector ───────────────────────────────────────────

PROFILE = {
    "roles": ["replica", "agents", "compute"],
    "accelerator": {"provider": "CUDA", "embedder": "sentence-transformers/all-MiniLM-L6-v2"},
    "drawers": 31_000,
    "hardware": "Linux-7.0.0-56-generic-x86_64-with-glibc2.43",
    "advertised_at": "2026-12-30T00:00:00Z",
}


def test_an_origin_whose_name_holds_a_secret_is_not_pulled(ls, wire):
    secret = _token()
    peer = Peer(_event(1, secret), _event(1))
    stats = _pull(ls, wire, peer)
    assert (stats["pulled_events"], stats["refused_events"], stats["refused_origins"]) == (1, 0, 1)
    assert stats["remote_version_vector"] == {AUTHOR: 1} and ls.refused_ops() == []
    assert [params["origin"] for path, params in peer.asked if path == "/sync/ops"] == [AUTHOR]
    assert secret not in json.dumps(stats) + _on_disk(ls)


def test_an_error_of_the_vector_does_not_name_such_an_origin(ls, wire):
    # Not even where the filter of what is shown is off.
    assert _pull(ls, wire, Peer(vector={_token(): "many"}))["refused_origins"] == 1


@pytest.mark.parametrize(
    "said, kept",
    [
        (AUTHOR, AUTHOR),
        ("ghp", "?"),  # a token takes its place
        ("x" * 300, "?"),
        (["rep_a"], "?"),
        (None, "?"),
    ],
)
def test_the_id_of_a_peer(ls, wire, said, kept):
    said = _token() if said == "ghp" else said
    assert _pull(ls, wire, Peer(replica_id=said))["peer_replica"] == kept


def test_an_honest_profile_is_kept_as_it_came(ls, wire):
    bare = {
        "roles": [],
        "accelerator": None,
        "drawers": None,
        "hardware": "x",
        "advertised_at": "y",
    }
    stats = _pull(ls, wire, Peer(profile=PROFILE, profiles={OTHER: bare, AUTHOR: PROFILE}))
    assert stats["remote_profile"] == PROFILE
    assert stats["remote_profiles"] == {OTHER: bare, AUTHOR: PROFILE}


@pytest.mark.parametrize(
    "change, lost",
    [
        ({"motto": "x"}, "motto"),
        ({"roles": "replica"}, "roles"),
        ({"roles": ["x" * 300]}, "roles"),
        ({"roles": ["a", 7]}, "roles"),
        ({"roles": ["a"] * 100}, "roles"),
        ({"accelerator": "CUDA"}, "accelerator"),
        ({"accelerator": {"provider": "CUDA", "embedder": "m", "host": "h"}}, "host"),
        ({"accelerator": {"provider": ["x"], "embedder": "m"}}, "provider"),
        ({"drawers": "many"}, "drawers"),
        ({"drawers": True}, "drawers"),
        ({"drawers": -1}, "drawers"),
        ({"drawers": 10**30}, "drawers"),
        ({"hardware": {"cpu": "x"}}, "hardware"),
        ({"hardware": "x" * 300}, "hardware"),
        ({"hardware": ""}, "hardware"),
        ({"advertised_at": 7}, "advertised_at"),
    ],
)
def test_only_the_known_fields_of_a_profile_are_kept(ls, wire, change, lost):
    said = {**PROFILE, **change}
    stats = _pull(ls, wire, Peer(profile=said, profiles={OTHER: said}))
    for kept in (stats["remote_profile"], stats["remote_profiles"][OTHER]):
        assert f'"{lost}"' not in json.dumps(kept)
        assert all(kept[key] == PROFILE[key] for key in set(PROFILE) - set(change))


@pytest.mark.parametrize("said", ["text", ["x"], 7, None, {}, {"motto": "x"}])
def test_what_is_no_profile_is_none(ls, wire, said):
    stats = _pull(ls, wire, Peer(profile=said, profiles={OTHER: said}))
    assert (stats["remote_profile"], stats["remote_profiles"]) == (None, {})
    assert _pull(ls, wire, Peer(profiles=said))["remote_profiles"] == {}


@pytest.mark.parametrize("field", ["roles", "provider", "embedder", "hardware", "advertised_at"])
def test_a_profile_with_a_secret_is_dropped_whole(ls, wire, field):
    said = json.loads(json.dumps(PROFILE))
    secret = _token()
    if field in said["accelerator"]:
        said["accelerator"][field] = secret
    else:
        said[field] = [secret] if field == "roles" else secret
    stats = _pull(ls, wire, Peer(profile=said, profiles={OTHER: said, AUTHOR: PROFILE}))
    assert stats["remote_profile"] is None and stats["remote_profiles"] == {AUTHOR: PROFILE}


def test_a_relayed_profile_under_a_name_that_holds_a_secret(ls, wire):
    profiles = {_token(): PROFILE, "x" * 300: PROFILE, OTHER: PROFILE}
    assert _pull(ls, wire, Peer(profiles=profiles))["remote_profiles"] == {OTHER: PROFILE}


def test_the_profiles_that_are_read_have_a_limit(ls, wire, monkeypatch):
    monkeypatch.setattr(logsync, "_MOST_PROFILES", 2)
    profiles = {f"rep_{n:032x}": PROFILE for n in range(5)}
    assert len(_pull(ls, wire, Peer(profiles=profiles))["remote_profiles"]) == 2


@pytest.fixture
def hub(monkeypatch, config, palace_path):
    """The server module with the state of a hub on a palace of its own."""
    from mempalace import mcp_server as mcp

    os.makedirs(palace_path, exist_ok=True)
    for name, value in (
        ("_config", config),
        ("_logstream_by_path", {}),
        ("_PEER_SYNC_STATE", {}),
        ("_KNOWN_PROFILES", {}),
    ):
        monkeypatch.setattr(mcp, name, value)
    yield mcp
    for stream in mcp._logstream_by_path.values():
        stream.close()


def test_nothing_of_it_is_kept_by_a_hub_or_given_to_its_other_peers(ls, wire, hub, palace_path):
    from mempalace import server_registry

    secrets = [_token() for _ in range(5)]
    peer = Peer(
        _event(1, secrets[0]),
        replica_id=secrets[1],
        profile={**PROFILE, "motto": secrets[2]},
        profiles={secrets[3]: PROFILE, OTHER: {**PROFILE, "hardware": secrets[4]}},
    )
    stats = _pull(ls, wire, peer)
    hub._record_peer_sync({**stats, "peer_name": "harbour"})
    hub._publish_mesh_state(palace_path)
    state = server_registry.mesh_state_path(palace_path).read_text()
    given = json.dumps([hub._known_profiles_snapshot(), hub._mesh_peers_payload()])
    assert not any(secret in state + given for secret in secrets)
    # A profile of a peer whose id is not known is nobody's to relay.
    assert "?" not in hub._KNOWN_PROFILES
    assert hub._PEER_SYNC_STATE["harbour"]["profile"] == PROFILE


# ── Ask again ────────────────────────────────────────────────────────────


@pytest.fixture
def refused(ls, wire, settings):
    """A log that refused two events of one author, 2 and 4, from a peer that still has them."""
    secret = _token()
    bad = _artifact(1, content=f"DB_PASSWORD={_password()}\n")
    peer = Peer(
        _event(1),
        _event(2, body=secret),
        _event(3),
        _event(4, artifact_ids=[bad["id"]]),
        artifacts=[bad],
    )
    _pull(ls, wire, peer, name="harbour")
    assert _refused(ls) == [(AUTHOR, 2), (AUTHOR, 4)]
    peer.asked.clear()
    return peer


HARBOUR = {"name": "harbour", "url": PEER}


def _retry(ls, *peers):
    return logsync.retry_refused(ls, list(peers) or [HARBOUR])


def _off(settings, *rules):
    settings(secret_rules_off=list(rules))


def test_after_a_change_of_the_rules_they_are_asked_for_and_stored(ls, refused, settings):
    _off(settings, "github", "assignment", "env")
    done = _retry(ls)
    assert (done["asked"], done["stored"], done["refused_events"], done["not_given"]) == (
        2,
        2,
        0,
        0,
    )
    assert _held(ls) == [1, 2, 3, 4] and ls.refused_ops() == []
    asked = [params for path, params in refused.asked if path == "/sync/ops"]
    assert asked == [{"origin": AUTHOR, "after": seq - 1, "limit": 1} for seq in (2, 4)]
    assert done["peers"] == [{"peer_name": "harbour", "peer_url": PEER, "error": None}]


def test_what_is_refused_again_stays_and_names_the_rules_of_now(ls, refused, settings):
    before = {row["origin_seq"]: row["rules"] for row in ls.refused_ops()}
    _off(settings, "assignment")
    done = _retry(ls)
    assert (done["stored"], done["refused_events"], done["refused_kinds"]) == (1, 1, {"github": 1})
    (row,) = ls.refused_ops()
    assert row["origin_seq"] == 2 and row["rules"] != before[2]


def test_a_peer_that_gives_another_event_did_not_give_it(ls, refused, settings):
    _off(settings, "github", "assignment")
    del refused.events[1]  # it keeps 2 to itself, so 3 is the next one it has
    done = _retry(ls)
    assert (done["stored"], done["not_given"]) == (1, 1)
    assert _held(ls) == [1, 3, 4] and _refused(ls) == [(AUTHOR, 2)]


@pytest.mark.parametrize("has", [(1, 3, 5), (1,)])
def test_nothing_else_that_a_peer_gives_is_stored(ls, refused, settings, has):
    _off(settings, "github", "assignment")
    refused.events[:] = [_event(seq) for seq in has]
    refused.vector = {AUTHOR: 5}
    done = _retry(ls)
    assert (done["stored"], done["not_given"]) == (0, 2) and _held(ls) == [1, 3]
    assert done["peers"][0]["error"] is None


def test_an_event_that_is_refused_again_is_not_asked_of_the_next_peer(ls, refused, wire):
    attic = {"name": "attic", "url": "https://attic.example"}
    other = wire[attic["url"]] = Peer(*refused.events, artifacts=refused.artifacts.values())
    done = _retry(ls, HARBOUR, attic)
    assert (done["asked"], done["refused_events"], done["not_given"]) == (2, 2, 0)
    assert other.count("/sync/ops") == 0


def test_the_peer_of_the_row_is_asked_first_and_then_the_others(ls, refused, settings, wire):
    _off(settings, "github", "assignment")
    attic = {"name": "attic", "url": "https://attic.example"}
    other = wire[attic["url"]] = Peer(*refused.events, artifacts=refused.artifacts.values())
    del refused.events[1]
    done = _retry(ls, attic, HARBOUR)
    assert done["stored"] == 2 and ls.refused_ops() == []
    assert [p["after"] for path, p in refused.asked if path == "/sync/ops"] == [1, 3]
    assert [p["after"] for path, p in other.asked if path == "/sync/ops"] == [1]


def test_an_event_whose_id_is_taken_stays_until_a_peer_gives_the_right_one(
    ls, refused, settings, wire
):
    _off(settings, "github", "assignment")
    attic = {"name": "attic", "url": "https://attic.example"}
    wire[attic["url"]] = Peer(*refused.events, artifacts=refused.artifacts.values())
    refused.events[1] = {**refused.events[1], "id": _event(1)["id"]}
    done = _retry(ls)
    assert (done["stored"], done["not_given"]) == (1, 1) and _refused(ls) == [(AUTHOR, 2)]
    assert _retry(ls, HARBOUR, attic)["stored"] == 1 and _held(ls) == [1, 2, 3, 4]


def test_a_peer_that_does_not_have_the_origin_is_not_asked(ls, refused, wire):
    attic = {"name": "attic", "url": "https://attic.example"}
    other = wire[attic["url"]] = Peer(_event(1), _event(9, OTHER))
    assert _retry(ls, attic)["not_given"] == 2
    assert other.count("/sync/ops") == 0


def test_a_peer_that_is_down_is_said_and_asked_no_more(ls, refused, settings, caplog):
    _off(settings, "github", "assignment")
    done = _retry(ls, {"name": "attic", "url": "https://attic.example"}, HARBOUR)
    assert done["stored"] == 2
    down, up = done["peers"]
    assert down["peer_name"] == "attic" and "Connection refused" in down["error"]
    assert up["error"] is None and caplog.text.count("Connection refused") == 1


def test_one_event_that_fails_does_not_keep_the_others(ls, refused, settings):
    _off(settings, "github", "assignment")
    refused.events[1]["status"] = "owned"
    done = _retry(ls)
    assert (done["stored"], done["not_given"]) == (1, 1) and _refused(ls) == [(AUTHOR, 2)]
    assert "status=" in done["peers"][0]["error"]


def test_a_detector_that_does_not_work_leaves_the_register(ls, refused, settings):
    before = ls.refused_ops()
    settings(**BROKEN["secret_patterns"])
    done = _retry(ls)
    assert done["stored"] == done["refused_events"] == 0 and done["peers"][0]["error"]
    assert ls.refused_ops() == before


def test_with_nothing_refused_nobody_is_asked(ls, wire):
    done = _retry(ls)  # and the peer would not answer
    assert done["asked"] == 0 and done["peers"] == []


# ── What the user sees ───────────────────────────────────────────────────


def test_every_peer_of_a_round_says_what_it_refused(ls, wire):
    wire["https://a.example"] = Peer(_event(1, body=_token()))
    wire["https://b.example"] = Peer(_event(1, OTHER))
    peers = [{"name": "harbour", "url": "https://a.example"}, {"url": "https://b.example"}]
    first, second = logsync.sync_all(ls, "unused", SimpleNamespace(peers=lambda: peers))
    assert (first["peer_name"], first["refused_events"]) == ("harbour", 1)
    assert (second["pulled_events"], second["refused_events"]) == (1, 0)
    assert ls.refused_ops()[0]["peer"] == "harbour"


def _line(ls):
    return logsync.refusals_line(os.path.dirname(ls.db_path))


def test_the_line_of_the_status(ls, wire, settings, tmp_path):
    assert logsync.refusals_line(str(tmp_path / "nothing")) is None
    for unset in (None, ""):
        with patch.object(logsync, "connect_sqlite_read") as opened:
            assert logsync.refusals_line(unset) is None
        opened.assert_not_called()
    assert not (tmp_path / "nothing").exists() and _line(ls) is None
    both = f"{_token()} DB_PASSWORD={_password()}"
    _pull(ls, wire, Peer(_event(1, body=_token()), _event(2, body=both)))
    line = _line(ls)
    assert "2 events from peers were refused" in line and "github 2, assignment 1" in line
    assert "--retry-refused" in line and "older rules" not in line and "\n" not in line
    _off(settings, "k8s")
    assert "2 of them by older rules" in _line(ls)
    _pull(ls, wire, Peer(_event(3, body=_token())))
    assert "3 events" in _line(ls) and "2 of them by older rules" in _line(ls)


def test_one_event_in_the_line(ls, wire):
    _pull(ls, wire, Peer(_event(1, body=_token())))
    assert "1 event from peers was refused" in _line(ls)


def test_a_log_that_cannot_be_read_has_no_line(tmp_path):
    (tmp_path / "logstream.sqlite3").write_text("this is no database, only a text file")
    assert logsync.refusals_line(str(tmp_path)) is None


def _terminal(capsys, *words):
    code = 0
    try:
        with patch.object(sys, "argv", ["mempalace", *words]):
            cli.main()
    except SystemExit as exc:
        code = exc.code or 0
    done = capsys.readouterr()
    return SimpleNamespace(code=code, out=done.out, err=done.err)


@pytest.fixture
def own(ls, monkeypatch):
    """The palace of ``ls`` as the one that commands work on, with one peer."""
    palace = os.path.dirname(ls.db_path)
    with open(os.path.join(palace, "peers.json"), "w") as f:
        json.dump({"peers": [HARBOUR]}, f)
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", palace)
    return palace


def test_sync_at_the_terminal(ls, own, wire, settings, capsys):
    secret, origin = _token(), _token()
    wire[PEER] = Peer(_event(1), _event(2, body=secret), _event(1, origin))
    done = _terminal(capsys, "logstream", "sync")
    assert done.code == 0
    assert "+1 events, +0 artifacts, 1 refused (github 1), 1 origin(s) refused" in done.out
    assert "--retry-refused" in done.out and secret not in done.out + done.err
    done = _terminal(capsys, "logstream", "sync", "--json")
    (stats,) = json.loads(done.out)
    assert (stats["refused_events"], stats["refused_origins"]) == (0, 1)
    assert origin not in done.out + done.err


def test_a_round_with_nothing_refused_says_nothing_of_it(ls, own, wire, capsys):
    wire[PEER] = Peer(_event(1))
    assert "refused" not in _terminal(capsys, "logstream", "sync").out


def test_ask_again_at_the_terminal(ls, own, refused, settings, capsys):
    _off(settings, "assignment")
    done = _terminal(capsys, "logstream", "sync", "--retry-refused")
    assert done.code == 0
    assert "2 refused event(s) asked for again: 1 stored, 1 refused again (github 1)" in done.out
    assert _held(ls) == [1, 3, 4]
    _off(settings, "github")
    refused.events.pop(1)
    done = _terminal(capsys, "logstream", "sync", "--retry-refused", "--json")
    assert json.loads(done.out)["not_given"] == 1 and done.code == 0
    refused.events.insert(1, _event(2))
    done = _terminal(capsys, "logstream", "sync", "--retry-refused", "--peer", PEER)
    assert "1 stored" in done.out and _held(ls) == [1, 2, 3, 4]
    assert "No event is refused." in _terminal(capsys, "logstream", "sync", "--retry-refused").out


def test_ask_again_with_a_peer_that_is_down(ls, own, refused, wire, capsys):
    del wire[PEER]
    done = _terminal(capsys, "logstream", "sync", "--retry-refused")
    assert done.code == 1 and "harbour: ERROR" in done.out and "2 not given" in done.out


def test_ask_again_with_no_peers(ls, own, refused, capsys):
    os.unlink(os.path.join(own, "peers.json"))
    done = _terminal(capsys, "logstream", "sync", "--retry-refused")
    assert done.code == 1 and "no peers configured" in done.err


def test_ask_again_with_no_peers_and_nothing_refused(ls, own, capsys):
    os.unlink(os.path.join(own, "peers.json"))
    done = _terminal(capsys, "logstream", "sync", "--retry-refused")
    assert done.code == 0 and "No event is refused." in done.out


def test_the_status_of_the_terminal_and_of_an_agent(ls, own, wire, hub, capsys):
    assert "from peers" not in _terminal(capsys, "status").out
    hub._config = SimpleNamespace(palace_path=own)
    assert "sync" not in hub._decorate_mcp_tool_result("mempalace_status", {})
    _pull(ls, wire, Peer(_event(1, body=_token())))
    assert "1 event from peers was refused" in _terminal(capsys, "status").out
    said = hub._decorate_mcp_tool_result("mempalace_status", {})["sync"]
    assert "1 event from peers was refused" in said


def test_the_log_of_a_hub_says_each_refusal_once(ls, own, wire, hub, monkeypatch, caplog):
    secret, origin = _token(), _token()
    peer = wire[PEER] = Peer(_event(1), _event(2, body=secret), _event(1, origin))
    monkeypatch.setattr(hub, "_config", SimpleNamespace(palace_path=own))
    monkeypatch.setenv("MEMPALACE_SYNC_INTERVAL", "0.01")
    rounds = threading.Event()
    record = hub._record_peer_sync

    def recorded(stats):
        record(stats)
        if peer.count("/sync/version_vector") > 4:
            rounds.set()

    monkeypatch.setattr(hub, "_record_peer_sync", recorded)
    with caplog.at_level(logging.INFO):
        assert hub._start_peer_sync_thread()
        assert rounds.wait(20) and hub._stop_peer_sync_thread()
    said = [(r.levelno, r.getMessage()) for r in caplog.records if "refused" in r.getMessage()]
    line = "logstream sync with harbour: 1 refused (github 1), 1 origin(s) refused for the name"
    assert said == [(logging.INFO, line)]  # not a warning, or a terminal would show it twice
    assert secret not in caplog.text and origin not in caplog.text


def test_a_round_that_fails_later_still_says_what_it_refused(ls, wire, caplog):
    wire[PEER] = Peer(_event(1, body=_token()), _event(2, artifact_ids=["art_gone"]))
    (stats,) = logsync.sync_all(ls, "unused", SimpleNamespace(peers=lambda: [HARBOUR]))
    assert "404" in stats["error"] and _refused(ls) == [(AUTHOR, 1)]
    said = [(r.levelno, r.getMessage()) for r in caplog.records]
    assert (logging.WARNING, "logstream sync with harbour: 1 refused (github 1)") in said


def test_the_scan_reads_the_register(ls, own, wire):
    from mempalace.privacy_check.stores import contents

    _pull(ls, wire, Peer(_event(1, body=_token())))
    (store,) = [s for s in contents(own).stores if s.name == "refused events"]
    ((row, *_),) = store.rows
    assert row["origin"] == AUTHOR and row["kinds"] == "github"


def test_the_name_of_the_rules_changes_with_the_version_and_the_source(tmp_path, monkeypatch):
    names = {redact_gates.rules_fingerprint()}
    monkeypatch.setattr(redact_gates, "__version__", "0.0.1")
    names.add(redact_gates.rules_fingerprint())
    (tmp_path / "redact.py").write_text("other rules")
    monkeypatch.setattr(redact_gates._redact, "__file__", str(tmp_path / "redact.py"))
    names.add(redact_gates.rules_fingerprint())
    monkeypatch.setattr(redact_gates._redact, "__file__", None)
    names.add(redact_gates.rules_fingerprint())
    assert len(names) == 4


def test_a_broken_detector_is_noticed_by_a_value_with_no_text(settings):
    settings(**BROKEN["secret_patterns"])
    with pytest.raises(redact.SecretPatternsUnavailable):
        redact_gates.secret_kinds({"drawers": 3})


def test_the_rules_have_one_name_in_the_register_and_in_the_scan(settings):
    from mempalace.privacy_check import last_scan

    now = redact_gates.rules_fingerprint()
    assert len(now) == 8 and redact_gates.rules_fingerprint() == now
    settings(secret_rules_off=["k8s"])
    changed = redact_gates.rules_fingerprint()
    assert changed != now
    settings(secret_rules_off=["k8s"], palace_path="/elsewhere")
    assert redact_gates.rules_fingerprint() == changed
    assert last_scan.rules_fingerprint is redact_gates.rules_fingerprint


def test_kinds_are_counted_by_event(ls, wire):
    two = f"{_token()} and {_token()}"
    stats = _pull(ls, wire, Peer(_event(1, body=two), _event(2, body=two)))
    assert Counter(stats["refused_kinds"]) == {"github": 2}
