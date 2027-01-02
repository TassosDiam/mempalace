"""A palace that was filled before the gates of the stores, with a secret of each kind in each field,
and with the names of a personal list. What reads it must show none of the secrets, nor a piece of
one, and none of the names while ``redact_personal`` is on.

Every secret here is random and made at run time, and every name is invented.
"""

import json
import random
import re
import string
import unicodedata
from types import SimpleNamespace

import pytest
from conftest import use_stable_embeddings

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

# What the personal list of these tests hides. No other text here has four letters of one in a row.
LISTED = {
    "PERSON_1": ("Kzostas Vrendolak", "Kzostas", "Vrendolak"),
    "PERSON_2": ("Ξένια Δρακοζύγου",),
    "CLIENT_1": ("Zyblonkraft",),
    "HOST_1": ("quaymazt-box",),
    "IP_1": ("10.77.3.41",),
    "PHONE_1": ("+30 694 555 0187",),
    "EMAIL_1": ("pluvnik@zyrqof.example",),
    "ACCOUNT_1": ("zwixplum",),
    "USER_1": ("=jqzorva",),
}
# And what no list has to name. Each with what may be left of it nowhere, in any writing of the tools.
# Where a text was cut, a name without its "@" or a phone without its "+30" is one like any other.
BY_FORM = {
    "EMAIL": ("brozwik.tal@kvintorp.gr", r"(?:tal[\W_]|@)kvintorp"),
    "IP": ("91.138.77.204", r"138\.77\.204"),
    "IPV6": ("2a02:587:4c1f:9900::17", r"587[\W_]4c1f"),
    "MAC": ("d8:bb:c1:0a:7e:52", r"bb[\W_]?c1[\W_]?0a[\W_]?7e"),
    "PHONE": ("+30 694 731 5528", r"\+30[\W_]?694[\W_]?731"),
    "IBAN": ("GR16 0110 1250 0000 0001 2300 695", r"0110[\W_]?1250"),
    "CARD": ("4539 1488 0343 6467", r"1488[\W_]?0343"),
}
# What is known with the word that stands before it here.
WITH_A_WORD = {
    "AFM": ("ΑΦΜ 094019245", r"094019245"),
    "AMKA": ("ΑΜΚΑ 01017012343", r"010170[\W_]?12343"),
    "IDCARD": ("ταυτότητα ΑΒ-739182", r"(?i:αβ)[\W_]?739182"),
    "PASSPORT": ("passport AK7391824", r"(?i:ak)7391824"),
    "PLATE": ("plate IZX-4827", r"(?i:izx)[\W_]?4827"),
    "BIRTH": ("born 12/03/1984", r"12[\W_]03[\W_]1984"),
    "PLACE": ("gps 37.98381, 23.72754", r"37\.98381"),
}
_LEFT_OF_ONE = re.compile("|".join(left for _, left in (*BY_FORM.values(), *WITH_A_WORD.values())))
NAMES = "names"  # a kind of text beside those of KINDS
EACH = (*KINDS, NAMES)
NAMED = (
    "Kzostas Vrendolak and Ξένια Δρακοζύγου of Zyblonkraft (pluvnik@zyrqof.example, "
    "+30 694 555 0187) keep /home/jqzorva/quaymazt_box/zwixplum on quaymazt-box, 10.77.3.41; "
    + ", ".join(value for value, _ in (*BY_FORM.values(), *WITH_A_WORD.values()))
)
_LETTERS = "kzostas vrendolak ξενια δρακοζυγου zyblonkraft quaymazt pluvnik zyrqof zwixplum jqzorva"
_PIECES = {word[i : i + 4] for word in _LETTERS.split() for i in range(len(word) - 3)}
_PIECES |= {"77.3.41", "694 555", "555 0187"}
_START_OF_IP = re.compile(r"(?<![:\d])10\.77(?!\d)")  # not the seconds of a time, 12:00:10.771234


def names_in(text):
    """The pieces of listed values in ``text``, four letters long, whatever their case and accents, and
    what is left of one of :data:`BY_FORM` and :data:`WITH_A_WORD`."""
    text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
    plain = unicodedata.normalize("NFD", text.casefold())
    plain = "".join(c for c in plain if not unicodedata.combining(c))
    found = {piece for piece in _PIECES if piece in plain}
    return sorted(found | set(_START_OF_IP.findall(plain)) | set(_LEFT_OF_ONE.findall(plain)))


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
        if kind == NAMES:
            return NAMED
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


_REPLICA = re.compile(r"rep_[0-9a-f]{32}")  # the id of a copy of the log, which holds no name


def unknown_fields(value, names=False):
    """The keys of an answer that :mod:`mempalace.personal.fields` does not know, so each is read as
    the name of a wing. ``names`` says that they are names."""
    from mempalace.personal.fields import FIELDS, KEYED_BY_NAMES

    if isinstance(value, list):
        return set().union(*(unknown_fields(item) for item in value))
    if not isinstance(value, dict):
        return set()
    found = set() if names else {k for k in value if k not in FIELDS and not _REPLICA.fullmatch(k)}
    for key, item in value.items():
        if key != "metadata":  # its keys are those of who wrote it
            found |= unknown_fields(item, names or key in KEYED_BY_NAMES)
    return found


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
        use_stable_embeddings(mp)
        mp.setenv("MEMPALACE_CONFIG_DIR", str(folder / "palace-config"))
        mp.setenv("MEMPALACE_REDACT_SECRETS", "0")
        mp.setenv("MEMPALACE_REDACT_OUTPUT", "0")
        kg = _serve(mp, folder)
        put = lambda name, **arguments: _json(_call(name, arguments))  # noqa: E731
        for kind in EACH:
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
        # Names as an agent files them: where they are no text, and at every edge of a chunk.
        for wing in ("kzostas_vrendolak", "other"):
            put("mempalace_add_drawer", wing=wing, room="zyblonkraft-notes", content=NAMED)
        ids["long"] = put(
            "mempalace_add_drawer",
            wing="shop",
            room="long",
            content=" ".join(f"{n}. {NAMED}" for n in range(60)),
            source_file="/home/jqzorva/zyblonkraft/vrendolak.md",
            added_by="kzostas-claude",
        )["drawer_id"]
        put("mempalace_diary_write", agent_name="kzostas", entry=NAMED, wing="kzostas_vrendolak")
        put("mempalace_kg_add", subject="Kzostas", predicate="works_for", object="Zyblonkraft")
        put(
            "mempalace_create_tunnel",
            source_wing="kzostas_vrendolak",
            source_room="zyblonkraft-notes",
            target_wing="shop",
            target_room="long",
            label=NAMED,
        )
        put(
            "mempalace_event_append",
            type="note.posted",
            stream="project/zyblonkraft",
            room="general",
            from_agent="kzostas-claude",
            to_agent="zwixplum",
            topic="quaymazt-box",
            branch="kzostas/fix",
            correlation_id="zyblonkraft-1",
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
    for name in ("SECRETS", "OUTPUT"):
        monkeypatch.delenv(f"MEMPALACE_REDACT_{name}", raising=False)
    # The old palace was used with a list, and without it nothing would be shown.
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")

    def write(text=None, **values):
        (folder / "config.json").write_text(json.dumps(values) if text is None else text)

    write.folder = folder
    return write


@pytest.fixture
def hidden_names(settings, monkeypatch):
    """The personal list of these tests, with the switch as it is by default."""
    from mempalace.personal import entries, palace_record

    monkeypatch.delenv("MEMPALACE_REDACT_PERSONAL")
    monkeypatch.setattr(palace_record, "_given", {})
    entries.save(LISTED)


# What can happen to the list after a palace has seen it.
LOST = {
    "damaged": lambda settings: (settings.folder / "personal.json").write_text("{"),
    "missing": lambda settings: (settings.folder / "personal.json").unlink(),
    "shorter": lambda settings: _save_one(),
}


def _save_one():
    from mempalace.personal import entries

    entries.save({"HOST_1": LISTED["HOST_1"]})


@pytest.fixture(params=LOST)
def lost_list(request, settings, hidden_names, monkeypatch):
    """Takes the list away from a palace that has seen it."""
    from mempalace.personal import palace_record

    def lose(palace):
        palace_record.remember(str(palace), LISTED)
        LOST[request.param](settings)

    return lose


@pytest.fixture
def server(monkeypatch, old, settings):
    """The server on the old palace, with the gates and the filter as they are by default."""
    # The tunnels are beside the palace that the settings name.
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(old.folder / "palace"))
    kg = _serve(monkeypatch, old.folder)
    yield old
    _close(kg)
