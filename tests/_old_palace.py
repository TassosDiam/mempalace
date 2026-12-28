"""A palace that was filled before the gates of the stores, with a secret of each kind in each field.
What reads it must show none of them, nor a piece of one.

Every value here is random and made at run time.
"""

import json
import random
import string
from types import SimpleNamespace

import pytest

from mempalace import mcp_server
from mempalace.config import MempalaceConfig
from mempalace.knowledge_graph import KnowledgeGraph
from mempalace.palace_graph import invalidate_graph_cache

_rng = random.Random(281226)
_ALNUM = string.ascii_letters + string.digits
WORDS = "the harbour lantern was moved near old stone bridge before winter and nobody asked why"


def _rand(n, alphabet=_ALNUM):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _token():
    return "gh" + "p_" + _rand(36)


def _password():
    return _rand(5, string.ascii_lowercase) + "-" + _rand(9)


def _words(n):
    out = ""
    while len(out) < n:
        out += _rng.choice(WORDS.split()) + " "
    return out[:n]


# How each kind of secret stands in a text. The second gives away nothing without its label.
KINDS = {
    "token": lambda value: f"Alice pasted {value}",
    "password": lambda value: f"DB_PASSWORD={value}",
    "url": lambda value: f"postgres://app:{value}@db.internal:5432/shop",
}

# Settings that stop the detector. A configured pattern can be a password that someone wrote as it is.
_PATTERN = "hunter2" + "pass("
BROKEN = {
    "secret_patterns": {"secret_patterns": [_PATTERN]},
    "secret_rules_off": {"secret_rules_off": ["no-such-rule"]},
    "secret_shapes": {"secret_shapes": "some"},
    "secret_env_names": {"secret_env_names": "MY_NAME"},
}


class Planted:
    """The secrets of the old palace, each with the field it was stored in."""

    def __init__(self):
        self.fields = {}

    def text(self, field, kind):
        value = _token() if kind == "token" else _password()
        # The graph makes its ids of a name in lower case.
        self.fields[value] = self.fields[value.lower()] = f"{field} ({kind})"
        return KINDS[kind](value)

    def body(self, field, kind):
        # The value begins a little before 200, so that a cut there falls inside it.
        return f"{_words(165 + _rng.randrange(15))}\n{self.text(field, kind)}\n{_words(200)}"

    def bare(self, field):
        value = _token()
        self.fields[value] = self.fields[value.lower()] = f"{field} (bare)"
        return value

    def left_in(self, text, piece=8):
        """The fields with a piece of their secret in ``text``."""
        text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
        windows = {text[i : i + piece] for i in range(len(text) - piece + 1)}
        return sorted(
            {
                field
                for value, field in self.fields.items()
                if any(value[i : i + piece] in windows for i in range(len(value) - piece + 1))
            }
        )


def _serve(mp, folder):
    """Point the server at the palace in ``folder``; closes what it opened."""
    config = MempalaceConfig(config_dir=str(folder / "palace-config"))
    kg = KnowledgeGraph(db_path=str(folder / "palace" / "knowledge_graph.sqlite3"))
    mp.setattr(mcp_server, "_config", config)
    mp.setattr(mcp_server, "_get_kg", lambda *a, **k: kg)
    mp.setattr(mcp_server, "_taxonomy_cache", None)
    mp.setattr(mcp_server, "_taxonomy_cache_time", 0.0)
    mp.setattr(mcp_server, "_graph_rows_cache", None)
    mp.setattr(mcp_server, "_logstream_by_path", {})
    invalidate_graph_cache()
    return kg


def _close(kg):
    for stream in mcp_server._logstream_by_path.values():
        stream.close()
    kg.close()


def _call(name, arguments=None, door=None):
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    }
    return (door or mcp_server.handle_request)(request)


def _json(answer, block=0):
    assert "error" not in answer, answer
    return json.loads(answer["result"]["content"][block]["text"])


@pytest.fixture(scope="module")
def old(tmp_path_factory):
    """A palace filled with the gates of the stores off: a secret of each kind in each field."""
    folder = tmp_path_factory.mktemp("old")
    (folder / "palace-config").mkdir()
    (folder / "palace").mkdir()
    (folder / "palace-config" / "config.json").write_text(
        json.dumps({"palace_path": str(folder / "palace")})
    )
    planted, ids = Planted(), {}
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("MEMPALACE_CONFIG_DIR", str(folder / "palace-config"))
        mp.setenv("MEMPALACE_REDACT_SECRETS", "0")
        mp.setenv("MEMPALACE_REDACT_OUTPUT", "0")
        kg = _serve(mp, folder)
        put = lambda name, **arguments: _json(_call(name, arguments))  # noqa: E731
        for kind in KINDS:
            text, body = planted.text, planted.body
            ids[kind] = put(
                "mempalace_add_drawer",
                wing="shop",
                room=f"room-{kind}",
                content=body("drawer.content", kind),
                source_file=f"/srv/shop/{kind}.md",
            )["drawer_id"]
            put(
                "mempalace_diary_write",
                agent_name="claude",
                entry=body("diary.entry", kind),
                wing="shop",
            )
            put(
                "mempalace_kg_add",
                subject=f"service-{kind}",
                predicate="uses",
                object=text("kg.object", kind),
            )
            put(
                "mempalace_kg_add",
                subject=text("kg.subject", kind),
                predicate="serves",
                object=f"shop-{kind}",
            )
            put(
                "mempalace_event_append",
                type="note.posted",
                stream="project/shop",
                room="general",
                from_agent="a",
                body=body("event.body", kind),
                metadata={"note": text("event.metadata", kind)},
            )
            ids[f"artifact {kind}"] = put(
                "mempalace_artifact_put",
                kind="note",
                content=body("artifact.content", kind),
                created_by="a",
                metadata={"note": text("artifact.metadata", kind)},
            )["artifact"]["id"]
            put("mempalace_add_drawer", wing="other", room=f"door-{kind}", content="A plain note.")
            put(
                "mempalace_create_tunnel",
                source_wing="other",
                source_room=f"door-{kind}",
                target_wing="shop",
                target_room=f"room-{kind}",
                label=text("tunnel.label", kind),
                target_drawer_id=ids[kind],
            )
        room = planted.bare("room.name")
        for wing in ("shop", "other"):  # in two wings, so that it is a tunnel between them
            put("mempalace_add_drawer", wing=wing, room=room, content=f"A note of the {wing}.")
        put(
            "mempalace_add_drawer",
            wing=planted.bare("wing.name"),
            room="general",
            content="In a wing with a long name.",
        )
        ids["path"] = put(
            "mempalace_add_drawer",
            wing="shop",
            room="paths",
            content="From a file under a long folder.",
            source_file=f"/srv/{planted.bare('source_file.folder')}/notes.md",
        )["drawer_id"]
        put(
            "mempalace_event_append",
            type="note.posted",
            stream="project/shop",
            room="general",
            from_agent=planted.bare("event.from_agent"),
            topic=planted.bare("event.topic"),
            branch=planted.bare("event.branch"),
            body="plain",
        )
        ids["event"] = put("mempalace_event_list", stream="project/shop")["events"][0]["id"]
        _close(kg)
    return SimpleNamespace(folder=folder, planted=planted, ids=ids)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """The config folder of the detector, and what writes ``config.json`` there."""
    folder = tmp_path / "settings"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("MEMPALACE_REDACT_SECRETS", "MEMPALACE_REDACT_OUTPUT"):
        monkeypatch.delenv(name, raising=False)

    def write(text=None, **values):
        (folder / "config.json").write_text(json.dumps(values) if text is None else text)

    write.folder = folder
    return write


@pytest.fixture
def server(monkeypatch, old, settings):
    """The server on the old palace, with the gates and the filter as they are by default."""
    # The tunnels are beside the palace that the settings name.
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(old.folder / "palace"))
    kg = _serve(monkeypatch, old.folder)
    yield old
    _close(kg)
