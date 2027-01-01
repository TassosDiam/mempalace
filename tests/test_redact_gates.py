"""The gates that run the secret detector: collection writes, re-mine compares, the toggle.

The collection-wrapper and backend tests are ported from techempower-org/mempalace at 37ad9a2
(Jeffrey Hein), where they sat in tests/test_redact.py.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

import pytest

from mempalace.redact import SecretPatternsUnavailable, _hash_key, redact

# Built at run time so the file itself holds no credential-shaped literal.
FAKE = {
    "anthropic": "sk-" + "ant-api03-" + "A1b2" * 10,
    "github": "gh" + "p_" + "Q" * 36,
    "slack": "xo" + "xp-1234-5678-" + "abcd" * 6,
    "aws": "AK" + "IA" + "Q7" * 8,
    "google": "AI" + "za" + "x" * 35,
}
BARE = "Q" + "w3rTy9Zx" * 3 + "Ab1Cd2Ef"
A = "[redacted assignment]"
_SLUG = "bright" + "-otter-river" + "-a1234" + "5678901"
_UUID = "4f2a9c1e" + "-7b3d-4e8f" + "-9a1b-2c3d4e5f6a7b"
_ASSIGN = "[redacted assignment]"


def _placeholder(kind, value):
    digest = hmac.new(_hash_key(), value.encode(), hashlib.sha256).hexdigest()[:8]
    return f"[redacted {kind} hmac:{digest}]"


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS", raising=False)
    return cfg


def _mine_and_read(tmp_path, body: str) -> list:
    from mempalace.convo_miner import mine_convos
    from mempalace.palace import get_collection

    src = tmp_path / "convos"
    src.mkdir(exist_ok=True)
    (src / "chat.txt").write_text(body)
    palace_path = str(tmp_path / "palace")
    mine_convos(str(src), palace_path, wing="w9")
    col = get_collection(palace_path, create=False)
    return col.get(include=["documents"])["documents"]


def _w9_chat(value_text: str) -> str:
    turns = [
        "> Which key does the spire use for the realm.watch handoff?\n"
        f"The spire was started with this line: realm.watch spire  key={value_text}\n"
        "Then it answered.\n\n",
        "> And the shared link?\n"
        "The link was https://share.example.invalid/view?access="
        f"{value_text if len(value_text) == 36 else _UUID}\n"
        "and it opened the board for the whole lane.\n\n",
        "> Anything else to record?\nOnly that the handoff landed at 16:02 and the gate stayed"
        " green.\n\n",
    ]
    return "".join(turns)


# ── The collection wrapper (ported) ──────────────────────────────────────


def test_every_backend_write_redacts_before_the_backend_runs():
    from mempalace.backends.base import BaseCollection

    seen = []

    class _Store(BaseCollection):
        def add(self, *, documents, ids, metadatas=None, embeddings=None):
            seen.append(("add", documents, metadatas))

        def upsert(self, *, documents, ids, metadatas=None, embeddings=None):
            seen.append(("upsert", documents, metadatas))

        def update(self, *, ids, documents=None, metadatas=None, embeddings=None):
            seen.append(("update", documents, metadatas))

        query = get = delete = count = lambda self, **kw: None

    class _Subclass(_Store):
        def upsert(self, *, documents, ids, metadatas=None, embeddings=None):
            seen.append(("sub-upsert", documents, metadatas))

    secret = FAKE["github"]
    s = _Store()
    s.add(documents=[f"a {secret}"], ids=["1"], metadatas=[{"m": secret}])
    s.upsert(documents=[f"b {secret}"], ids=["1"])
    s.update(ids=["1"], metadatas=[{"m": secret}])
    _Subclass().upsert(documents=f"c {secret}", ids=["1"])
    assert len(seen) == 4
    assert secret not in repr(seen)
    assert seen[0][1] == [f"a {_placeholder('github', secret)}"]


def test_a_write_with_nothing_to_scan_still_fails_on_a_broken_config(_config):
    from mempalace.backends.base import BaseCollection

    class _Store(BaseCollection):
        def update(self, *, ids, documents=None, metadatas=None, embeddings=None):
            pass

        add = upsert = query = get = delete = count = lambda self, **kw: None

    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    with pytest.raises(SecretPatternsUnavailable):
        _Store().update(ids=["1"], embeddings=[[0.0]])


def test_positional_arguments_and_mixin_writes_are_redacted():
    from mempalace.backends.base import BaseCollection

    seen = []

    class _Mixin:
        def add(self, documents, ids, metadatas=None, embeddings=None):
            seen.append(documents)

    class _Store(_Mixin, BaseCollection):
        upsert = query = get = delete = count = lambda self, **kw: None

    _Store().add([FAKE["slack"]], ["1"])
    assert seen and FAKE["slack"] not in repr(seen)


def test_every_backend_class_wraps_its_writes():
    import importlib
    import pkgutil

    import mempalace.backends as backends
    from mempalace.backends.base import BaseCollection

    for info in pkgutil.iter_modules(backends.__path__):
        try:
            importlib.import_module(f"mempalace.backends.{info.name}")
        except ImportError:
            continue  # an optional client library is not installed

    def subclasses(cls):
        for sub in cls.__subclasses__():
            yield sub
            yield from subclasses(sub)

    found = [c for c in subclasses(BaseCollection) if c.__module__.startswith("mempalace.")]
    assert len(found) >= 3
    for cls in found:
        for name in ("add", "upsert", "update"):
            fn = getattr(cls, name)
            if not getattr(fn, "__isabstractmethod__", False):
                assert getattr(fn, "__redacts_secrets__", False), f"{cls.__name__}.{name}"


def test_writes_through_var_keyword_arguments_are_redacted():
    from mempalace.backends.base import BaseCollection

    seen = []

    class _Store(BaseCollection):
        def add(self, ids, **kwargs):
            seen.append(kwargs)

        upsert = query = get = delete = count = lambda self, **kw: None

    _Store().add(["1"], documents=[FAKE["aws"]], metadatas=[{"k": FAKE["aws"]}])
    assert seen and FAKE["aws"] not in repr(seen)


def test_a_default_argument_is_redacted():
    from mempalace.backends.base import BaseCollection

    seen = []
    secret = FAKE["google"]

    class _Store(BaseCollection):
        def add(self, documents=(secret,), ids=("1",), metadatas=None, embeddings=None):
            seen.append(documents)

        upsert = query = get = delete = count = lambda self, **kw: None

    _Store().add()
    assert seen and secret not in repr(seen)


def test_a_catch_all_named_documents_is_not_taken_for_the_documents_argument():
    from mempalace.backends.base import BaseCollection

    seen = []

    class _Store(BaseCollection):
        def add(self, **documents):
            seen.append(documents)

        upsert = query = get = delete = count = lambda self, **kw: None

    _Store().add(ids=["1"], documents=[FAKE["slack"]])
    assert seen[0]["ids"] == ["1"] and FAKE["slack"] not in repr(seen)


# ── Real backends and mines (ported) ─────────────────────────────────────


def test_a_real_backend_stores_the_placeholder(tmp_path):
    from mempalace.palace import get_collection

    col = get_collection(str(tmp_path / "palace"), create=True)
    value = FAKE["anthropic"]
    col.upsert(
        documents=[f"the key was {value} yesterday"],
        ids=["d1"],
        metadatas=[{"wing": "w", "room": "r", "aaak_source": value}],
    )
    got = col.get(ids=["d1"], include=["documents", "metadatas"])
    assert got["documents"] == [f"the key was {_placeholder('anthropic', value)} yesterday"]
    assert value not in repr(got["metadatas"])


def test_a_real_backend_stores_an_assignment_placeholder(tmp_path):
    from mempalace.palace import get_collection

    col = get_collection(str(tmp_path / "palace"), create=True)
    col.upsert(
        documents=[f"env dump:\nNEXTAUTH_SECRET={BARE}\nNODE_ENV=production"],
        ids=["d1"],
        metadatas=[{"wing": "w", "room": "r", "note": f"DATABASE_URL=postgres://u:{BARE}@h/db"}],
    )
    got = col.get(ids=["d1"], include=["documents", "metadatas"])
    assert got["documents"] == [f"env dump:\nNEXTAUTH_SECRET={A}\nNODE_ENV=production"]
    assert BARE not in repr(got["metadatas"])


def test_mining_an_unscrubbed_source_stores_the_marker_never_the_value(tmp_path):
    docs = _mine_and_read(tmp_path, _w9_chat(_SLUG))
    joined = "\n".join(docs)
    assert docs, "precondition: the mine filed drawers"
    assert _SLUG not in joined and _UUID not in joined
    assert _ASSIGN in joined


def test_re_mining_a_grown_unscrubbed_source_still_stores_no_value(tmp_path):
    # The W9 regression: an incremental mine re-filed drawers whose value a PATCH had removed.
    _mine_and_read(tmp_path, _w9_chat(_SLUG))
    grown = (
        _w9_chat(_SLUG) + "> One more?\nThe spire key=" + _SLUG + " came up again in the recap.\n\n"
    )
    os.utime(tmp_path / "convos", None)
    docs = _mine_and_read(tmp_path, grown)
    joined = "\n".join(docs)
    assert _SLUG not in joined and _UUID not in joined
    assert _ASSIGN in joined


def test_chromas_guarded_writes_are_wrapped_too():
    from mempalace.backends.chroma import ChromaCollection

    for name in ("_upsert_with_metadata_guard", "_update_with_metadata_guard"):
        assert getattr(getattr(ChromaCollection, name), "__redacts_secrets__", False), name


def test_every_registered_backend_opens_a_collection_whose_writes_redact(tmp_path):
    from mempalace.palace import get_collection

    col = get_collection(str(tmp_path / "palace"), create=True)
    layers = [col]
    inner = getattr(col, "_inner", None)
    if inner is not None:
        layers.append(inner)
    for layer in layers:
        for name in ("add", "upsert", "update"):
            fn = getattr(type(layer), name)
            assert getattr(fn, "__redacts_secrets__", False), f"{type(layer).__name__}.{name}"


# ── Lookup keys ──────────────────────────────────────────────────────────


def test_a_lookup_key_keeps_an_identifier_that_looks_like_a_token():
    from mempalace.redact_gates import redact_metadatas

    path = "/home/user/.claude/projects/-home-user-Work-MyProject2026/9f1c2Ab7Kq3x.jsonl"
    meta = {
        "source_file": path,
        "wing": "MyProjectRepo2026Final",
        "session_id": "Ab12Cd34Ef56Gh78Ij90",
    }
    assert redact_metadatas(meta) is meta


def test_a_lookup_key_still_loses_a_provider_token():
    from mempalace.redact_gates import redact_metadatas

    meta = {"source_file": "/tmp/" + FAKE["github"] + ".txt"}
    assert FAKE["github"] not in repr(redact_metadatas(meta))


@pytest.mark.usefixtures("all_shapes")
def test_free_text_under_a_lookup_key_gets_every_rule():
    from mempalace.redact_gates import redact_metadatas

    token = "Zq8" + "xW2vT7" * 4
    meta = {"room": f"notes about {token}"}
    assert token not in repr(redact_metadatas(meta))


def test_a_token_written_as_an_env_name_is_hidden_at_every_gate():
    from mempalace.redact_gates import redact_metadatas, redact_tool_arguments, redact_value

    held = f"notes [redacted env {BARE}] end"
    assert BARE not in repr(redact_value({"content": held}))
    assert BARE not in repr(redact_tool_arguments("mempalace_add_drawer", {"content": held}))
    assert BARE not in repr(redact_metadatas([{"room": held}]))


@pytest.mark.usefixtures("all_shapes")
def test_an_unlisted_key_gets_every_rule():
    from mempalace.redact_gates import redact_metadatas

    token = "Zq8" + "xW2vT7" * 4
    assert token not in repr(redact_metadatas({"entities": token}))


# ── Secret-named keys ────────────────────────────────────────────────────

# A weak value, as a user writes one; no shape rule takes it.
WEAK = "hunter" + "2pass"
# A password's unsalted hash after its algorithm label, which alone keeps a digest in clear.
PW_HASH = "sha256:" + "9f3c" * 8 + "1ab7" * 8


@pytest.mark.parametrize(
    "value, expected",
    [
        ({"password": WEAK}, {"password": A}),
        ({"metadata": {"db": {"db_password": WEAK}}}, {"metadata": {"db": {"db_password": A}}}),
        ({"api_key": "qz1edi5ya9wqci46mjmvx9e8"}, {"api_key": A}),
        ({"API Key": WEAK}, {"API Key": A}),
        ({"clientSecret": "two words"}, {"clientSecret": A}),
        ({"db.password": WEAK, "user": "app"}, {"db.password": A, "user": "app"}),
        ({"token": [WEAK, "${TOKEN}", "another"]}, {"token": [A, "${TOKEN}", A]}),
        ({"auth": {"credentials": (WEAK, WEAK)}}, {"auth": {"credentials": (A, A)}}),
        ([{"secret": "x"}, {"note": WEAK}], [{"secret": A}, {"note": WEAK}]),
        ({"pin": "4821"}, {"pin": A}),
        ({"recovery_pin": "1234 5678"}, {"recovery_pin": A}),
        ({"password_hash": PW_HASH}, {"password_hash": A}),
        ({"user": {"adminPasswordHash": PW_HASH}}, {"user": {"adminPasswordHash": A}}),
        # A reference's default is a value; under its own secret name only the default goes.
        ({"password": "${PG_PW:-" + WEAK + "}"}, {"password": A}),
        ({"password": "${DB_PASSWORD:-" + WEAK + "}"}, {"password": "${DB_PASSWORD:-" + A + "}"}),
    ],
)
def test_a_value_under_a_secret_named_key_is_hidden(value, expected):
    from mempalace.redact_gates import redact_value

    out = redact_value(value)
    assert out == expected
    assert redact_value(out) == out


def test_a_secret_named_key_keeps_the_kind_another_rule_found():
    from mempalace.redact_gates import redact_value

    token = FAKE["github"]
    assert redact_value({"token": token}) == {"token": _placeholder("github", token)}


def test_metadata_and_tool_arguments_lose_a_value_under_a_secret_named_key():
    from mempalace.redact_gates import redact_metadatas, redact_tool_arguments

    assert redact_metadatas([{"token": WEAK, "wing": "w"}]) == [{"token": A, "wing": "w"}]
    args = {"content": "notes", "metadata": {"password": WEAK}}
    assert redact_tool_arguments("mempalace_add_drawer", args) == {
        "content": "notes",
        "metadata": {"password": A},
    }


@pytest.mark.parametrize(
    "value",
    [
        {"password": ""},
        {"password": "   "},
        {"password": "${DB_PASSWORD}"},
        {"password": "${DB_PASSWORD:-}"},
        {"password": "${{ secrets.DB_PASSWORD }}"},
        {"password": "$DB_PASSWORD"},
        {"password": "$(bw get password db)"},
        {"token": "<your token>"},
        {"secret": "[redacted assignment]"},
        {"api_key": "***"},
        {"password": None},
        {"password": 1234},
        {"has_password": True},
        {"password": "false"},
        {"password_hint": "the name of the dog"},
        {"max_tokens": "128000"},
        {"tokens": "a list of words"},
        {"secret_file": "/run/secrets/db"},
        {"pin": "pinned"},
        {"pin": "true"},
        {"content_hash": PW_HASH[7:]},
        {"password_hash_algorithm": "sha256"},
        {"digest": PW_HASH},
    ],
)
def test_a_reference_or_a_key_that_names_no_secret_keeps_its_value(value):
    from mempalace.redact_gates import redact_value

    assert redact_value(value) is value


# ── Values that only the field beside them names ─────────────────────────

_RANDOM = "q7" + "RtW2xZ9b" * 2 + "Lm4Kp8Vc3N"  # a key's shape, with nothing in it that says so
_B64 = "Y2ZnIGh1bnRlcjI" + "gb3R0ZXI="
_PHRASE = "legal winner thank year wave sausage worth useful orbit brisk zebra yellow".split()
_BYTES = [(7 * i + 11) % 256 for i in range(64)]


@pytest.mark.parametrize(
    "value, expected",
    [
        ({"name": "DB_PASSWORD", "value": WEAK}, {"name": "DB_PASSWORD", "value": A}),
        ({"value": WEAK, "name": "DB_PASSWORD"}, {"value": A, "name": "DB_PASSWORD"}),
        (
            {"env": [{"name": "LANG", "value": "C"}, {"name": "API Key", "value": WEAK}]},
            {"env": [{"name": "LANG", "value": "C"}, {"name": "API Key", "value": A}]},
        ),
        # A vault's hidden field, and the notes of its item.
        (
            {"name": "Recovery", "value": WEAK, "type": 1},
            {"name": "Recovery", "value": A, "type": 1},
        ),
        ({"object": "item", "notes": WEAK}, {"object": "item", "notes": A}),
        (["mysql", "--password", WEAK, "shop"], ["mysql", "--password", A, "shop"]),
        (("run", 3, "--token", WEAK), ("run", 3, "--token", A)),
        (
            {"kind": "Secret", "metadata": {"name": "db"}, "data": {"cfg": _B64}},
            {"kind": "Secret", "metadata": {"name": "db"}, "data": {"cfg": A}},
        ),
        ({"Authorization": "Basic YTpiMTIz"}, {"Authorization": "Basic " + A}),
        ({"Cookie": "sid=ab12; theme=dark"}, {"Cookie": f"sid={A}; theme={A}"}),
        ({"cookie": f"a=b7; sid={'ab1-' * 300}; Path=/"}, {"cookie": f"a={A}; sid={A}; Path=/"}),
        # The value has line breaks, or is too long to be read again beside its name.
        ({"name": "DB_PASSWORD", "value": "a\nb"}, {"name": "DB_PASSWORD", "value": A}),
        ({"name": "DB_PASSWORD", "value": "a b" * 3000}, {"name": "DB_PASSWORD", "value": A}),
        (
            {"kind": "Secret", "stringData": {"cfg": "[db]\nname = shop"}},
            {"kind": "Secret", "stringData": {"cfg": A}},
        ),
        # A record in a list of a record that has one of its own.
        (
            {"object": "item", "notes": WEAK, "fields": [{"name": "API Key", "value": "kettle9"}]},
            {"object": "item", "notes": A, "fields": [{"name": "API Key", "value": A}]},
        ),
        (
            {"note": "--token", "args": ["--token", WEAK]},
            {"note": "--token", "args": ["--token", A]},
        ),
    ],
)
def test_a_value_that_the_field_beside_it_names_is_hidden(value, expected):
    from mempalace.redact_gates import output_value, redact_metadatas, redact_value

    before = repr(value)
    for gate in (redact_value, output_value, lambda v: redact_metadatas([{"m": v}])[0]["m"]):
        out = gate(value)
        assert out == expected
        assert gate(out) == out
    assert repr(value) == before


def test_a_configured_pattern_reads_a_text_and_not_what_stands_for_it(tmp_path, monkeypatch):
    # A long text has a stand-in beside the other fields. A pattern that took that took the text.
    from mempalace.redact_gates import redact_value

    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    patterns = [r"[a-z]+-\d+", r"text"]
    (tmp_path / "config.json").write_text(json.dumps({"secret_patterns": patterns[:1]}))
    given = {"content": "the lantern was moved " * 20, "name": "DB_PASSWORD", "value": "a b " * 99}
    assert redact_value(given) == {**given, "value": A}
    given["content"] += "to shop-12"
    assert redact_value(given)["content"] == given["content"].replace(
        "shop-12", "[redacted custom]"
    )
    (tmp_path / "config.json").write_text(json.dumps({"secret_patterns": patterns[1:]}))
    assert redact_value({"content": "a \n b"}) == {"content": "a \n b"}


def test_a_header_keeps_what_is_no_secret_when_its_value_ends_as_a_label_does():
    from mempalace.redact_gates import redact_value

    assert redact_value({"Authorization": "Basic YTpiMTIzNA=="}) == {"Authorization": f"Basic {A}"}


def test_the_arguments_of_a_tool_are_read_with_the_fields_beside_them():
    from mempalace.redact_gates import redact_tool_arguments

    given = {"metadata": {"name": "DB_PASSWORD", "value": WEAK}, "event_type": "task.reply"}
    out = redact_tool_arguments("mempalace_event_append", given)
    assert out == {**given, "metadata": {"name": "DB_PASSWORD", "value": A}}


def test_a_recovery_phrase_and_a_key_pair_in_a_list_are_hidden():
    from mempalace.redact_gates import redact_value

    out = redact_value({"words": ["mine:", *_PHRASE, "the"], "pair": _BYTES, "n": 3})
    assert [w for w in _PHRASE if w in repr(out)] == []
    assert out["words"][0] == "mine:" and out["words"][-1] == "the"
    assert "[redacted keypair " in str(out["pair"]) and str(_BYTES[5]) + ", " not in str(
        out["pair"]
    )
    assert out["n"] == 3
    assert redact_value(out) == out


@pytest.mark.parametrize(
    "make",
    [
        lambda v: {"secrets": {"prod": v}},
        lambda v: {"api_keys": [{"owner": "ops", "v": v}]},
        lambda v: {"session": v},
        lambda v: {"key": "API_SECRET", "value": v},
        lambda v: {"Name": "stripe token", "Value": v},
        lambda v: {"key": "API_SECRET", "value": {"prod": [v]}},
        lambda v: ["API_SECRET", v],
        lambda v: {"secrets": f"prod {v}, dev {v[::-1]}"},
        lambda v: {"key": "dbpw", "value": v},  # a name that no list knows
        lambda v: {"session": f"{'/' * 300} {v}"},  # filler counts as one character
    ],
)
def test_a_random_run_goes_when_a_name_around_it_says_secret(make):
    from mempalace.redact_gates import redact_value

    out = redact_value(make(_RANDOM))
    assert _RANDOM not in repr(out) and _RANDOM[::-1] not in repr(out)
    assert redact_value(out) == out


@pytest.mark.parametrize(
    "value",
    [
        {"name": "Color", "value": "blue"},
        {"name": "DB_PASSWORD", "value": "${DB_PASSWORD}"},
        {"name": "DB_PASSWORD", "value": None},
        {"name": "DB_PASSWORD", "value": 1234},
        {"name": "DB_PASSWORD", "value": " "},
        {"name": "DB_PASSWORD", "other": {"value": WEAK}},
        # Each entry of a list is read alone: the name in one says nothing of the next.
        [{"name": "DB_PASSWORD"}, {"value": WEAK}],
        [{"body": "kubectl get secrets"}, {"data": {"state": "ready"}}],
        ["--password", "--verbose", WEAK],
        ["--no-token", WEAK],
        {"object": "list", "notes": WEAK},
        {"kind": "ConfigMap", "data": {"cfg": "blue"}},
        {"password": True, "token": None, "pin": 4821},
        # With a word for a secret around it: no key's shape, a name, a path, or a digest by name.
        {"session": {"id": _UUID, "commit": "3f2a" * 10, "branch": "fix/session-token-2026"}},
        {"tokens": {"input": 4000, "model": "claude-opus-4-1-20250805"}},
        {"auth": {"content_hash": "9f86d081" * 8, "txHash": "9f86d081" * 8}},
        {"credentials": {"commit": hashlib.sha256(b"a lantern").hexdigest()}},
        {"session": f"{'the lantern ' * 30}{_RANDOM}"},  # too far from the name
        {"password": f"{A}...."},  # a preview that was cut in its dots
        {"password": " "},
        {"password": " ", "note": "--token", "args": ["--token", "--verbose"]},
        {"repo": "auth-service", "build": _RANDOM},
        ["the api key was rotated by the ops team", _RANDOM],
        {"words": _PHRASE[:8], "sizes": _BYTES[:40], "zeros": [0] * 64},
    ],
)
def test_a_value_that_no_field_beside_it_names_stays(value):
    from mempalace.redact_gates import redact_value

    assert redact_value(value) is value


@pytest.mark.parametrize("key", ["password", "api_key", "db_secret"])
def test_a_value_under_the_name_of_a_secret_goes_as_it_does_in_text(key):
    # Whole, with the placeholder of an assignment, also when a name further out says secret too.
    from mempalace.redact_gates import redact_value

    for value in (_RANDOM, WEAK, f"the old one was {_RANDOM}"):
        assert redact_value({"secrets": {key: value}}) == {"secrets": {key: A}}
        assert json.loads(redact(json.dumps({key: value}))) == {key: A}
    # What gives the value stays, and a random run in it is no part of that.
    assert redact_value({key: "$(pass show db)"}) == {key: "$(pass show db)"}
    assert _RANDOM not in redact_value({key: f"$(unlock {_RANDOM})"})[key]


def test_a_lookup_value_stays_whatever_stands_beside_it():
    from mempalace.redact_gates import redact_value

    value = {"secrets": {"session_id": _RANDOM, "source_file": f"/srv/{_RANDOM}/a.md"}}
    assert redact_value(value) is value
    value = {"object": "item", "notes": WEAK, "wing": "ops", "ids": ["--password", _RANDOM]}
    assert redact_value(value) == {**value, "notes": A}


@pytest.mark.parametrize(
    "beside",
    """password:|token =|API key: |--password|--password=|--token|-p|mysql -p|Bearer|Authorization:
    export X=|IDENTIFIED BY|say "password:|C:\\|'|"|{|[|the end\\""".replace("\n    ", "|").split(
        "|"
    ),
)
def test_no_string_shields_a_value_that_a_field_names(beside):
    # In text one opens a value, takes the next word or closes a quote.
    from mempalace.redact_gates import redact_value

    records = (
        {"name": "DB_PASSWORD", "value": WEAK},
        {"object": "item", "notes": WEAK},
        {"args": ["mysql", "--password", WEAK, "shop"]},
        {"env": {"name": "API Key", "value": WEAK}},
        {"env": [{"name": "API Key", "value": WEAK}]},
        {"name": "DB_PASSWORD", "value": f"{WEAK}\nblue"},
    )
    for record in records:
        for more in ({"ask": beside}, {"ask": [beside, beside]}, {"ask": beside, "n": 3}):
            for value in ({**more, **record}, {**record, **more}):
                out = redact_value(value)
                assert WEAK not in repr(out), value
                assert out["ask"] == value["ask"] and redact_value(out) == out


def test_a_string_that_ends_as_a_label_does_not_shield_the_rest_of_its_record():
    # In text the quote that closes "password:" reads as the one that opens its value.
    from mempalace.redact_gates import redact_value

    env = {"name": "API Key:", "value": WEAK}
    out = redact_value({"ask": "password:", "next": "blue", "pair": _BYTES, "env": env})
    assert out == {
        "ask": "password:",
        "next": "blue",
        "pair": out["pair"],
        "env": {"name": "API Key:", "value": A},
    }
    assert "[redacted keypair " in str(out["pair"])


def test_a_record_that_no_longer_reads_as_json_loses_what_was_hidden_in_it(monkeypatch):
    from mempalace import redact_gates

    real = redact_gates._redact.redact_fields

    def eats_quotes(text):
        clean = real(text)
        return clean.replace(f'"{A}"', A[:-1]) if '"value"' in text else clean

    monkeypatch.setattr(redact_gates._redact, "redact_fields", eats_quotes)
    value = {"name": "DB_PASSWORD", "value": WEAK, "note": "blue", "n": 1, "pair": _BYTES}
    out = redact_gates.redact_value(value)
    assert out == {**value, "value": A, "pair": out["pair"]}
    assert "[redacted keypair " in str(out["pair"])


@pytest.mark.parametrize(
    "make",
    [
        lambda n: {"a_" * n: ["v"] * n},
        lambda n: {"A" * n: [["v"]] * n},
        lambda n: {"db_password" * n: ("v",) * n},
    ],
)
def test_a_long_key_over_many_items_scales_linearly(make):
    # A key's name is read once for all the items under it, not once for each.
    import time

    from mempalace.redact_gates import redact_value

    def cpu(value):
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact_value(value)
            best = min(best, time.process_time() - t0)
        return best

    small, large = cpu(make(250)), cpu(make(2000))
    assert large < 16 * small + 0.02, f"{large / max(small, 1e-9):.1f}x: superlinear"


def test_no_lookup_key_or_tool_argument_is_taken_for_a_secret_name():
    from mempalace.mcp_server import TOOLS
    from mempalace.redact_gates import (
        CONTENT_ARGUMENTS,
        LOOKUP_KEYS,
        SCALAR_ARGUMENTS,
        redact_value,
    )

    found = {}
    for tool in TOOLS.values():
        _schema_properties(tool["input_schema"], found)
    names = sorted(set(found) | LOOKUP_KEYS | CONTENT_ARGUMENTS | SCALAR_ARGUMENTS)
    value = {name: WEAK for name in names}
    assert redact_value(value) is value


# ── Re-mine ──────────────────────────────────────────────────────────────


def test_redaction_is_idempotent_on_every_fake():
    for value in list(FAKE.values()) + [f"NEXTAUTH_SECRET={BARE}"]:
        once = redact(f"x {value} y")
        assert redact(once) == once


def test_a_second_mine_of_a_secret_bearing_transcript_embeds_and_journals_nothing(
    tmp_path, monkeypatch
):
    import mempalace.backends.embedding_wrapper as embedding_wrapper
    from mempalace.palace import NORMALIZE_VERSION, get_collection
    from mempalace.revisions import revisions_path

    embedded = []
    real = embedding_wrapper._embed_texts

    def counting(batch, **kwargs):
        if not kwargs.get("query"):
            embedded.extend(batch)
        return real(batch, **kwargs)

    monkeypatch.setattr(embedding_wrapper, "_embed_texts", counting)
    docs = _mine_and_read(tmp_path, _w9_chat(_SLUG))
    assert docs and _SLUG not in "\n".join(docs)
    palace = str(tmp_path / "palace")
    # Every drawer reads as filed by an older normalizer, so the next mine re-files them all.
    col = get_collection(palace)
    got = col.get(include=["metadatas"])
    col.update(
        ids=got["ids"],
        metadatas=[{**m, "normalize_version": NORMALIZE_VERSION - 1} for m in got["metadatas"]],
    )
    revisions = revisions_path(palace)
    before = revisions.read_text() if revisions.exists() else ""
    embedded.clear()
    os.utime(tmp_path / "convos", None)
    _mine_and_read(tmp_path, _w9_chat(_SLUG))
    assert embedded == []
    assert (revisions.read_text() if revisions.exists() else "") == before


# ── The toggle ───────────────────────────────────────────────────────────


def test_the_config_toggle_turns_every_gate_off(_config):
    from mempalace.redact_gates import redact_documents, redact_metadatas, redact_text

    (_config / "config.json").write_text('{"redact_secrets": false}')
    value = FAKE["github"]
    assert redact_text(value) == value
    assert redact_documents([value]) == [value]
    assert redact_metadatas({"k": value}) == {"k": value}


def test_the_environment_wins_over_the_config(_config, monkeypatch):
    from mempalace.redact_gates import redact_text

    (_config / "config.json").write_text('{"redact_secrets": false}')
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "1")
    assert FAKE["github"] not in redact_text(FAKE["github"])
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    assert redact_text(FAKE["github"]) == FAKE["github"]


@pytest.mark.parametrize(
    "value", ['"maybe"', "3", "null", '"yes please"', '"off"', "0", '"false"', '"no"', "[]"]
)
def test_a_toggle_that_is_not_a_boolean_leaves_redaction_on(_config, value):
    from mempalace.redact_gates import redact_text

    (_config / "config.json").write_text('{"redact_secrets": %s}' % value)
    assert FAKE["github"] not in redact_text(FAKE["github"])


def test_a_toggle_that_is_not_a_boolean_warns_once(_config, caplog):
    import logging

    from mempalace.redact_gates import redact_text

    (_config / "config.json").write_text('{"redact_secrets": "off"}')
    with caplog.at_level(logging.WARNING, logger="mempalace"):
        redact_text(FAKE["github"])
        redact_text(FAKE["github"])
    warnings = [r.getMessage() for r in caplog.records if "redact_secrets" in r.getMessage()]
    assert len(warnings) == 1
    assert "'off'" in warnings[0] and "stays on" in warnings[0]


@pytest.mark.parametrize("value", ["true", "null"])
def test_a_boolean_or_null_toggle_gives_no_warning(_config, caplog, value):
    import logging

    from mempalace.redact_gates import redact_text

    (_config / "config.json").write_text('{"redact_secrets": %s}' % value)
    with caplog.at_level(logging.WARNING, logger="mempalace"):
        redact_text(FAKE["github"])
    assert not [r for r in caplog.records if "redact_secrets" in r.getMessage()]


@pytest.mark.parametrize("word", ["0", "false", "no", "off", " OFF "])
def test_the_environment_keeps_its_words(_config, monkeypatch, word):
    from mempalace.redact_gates import redact_text

    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", word)
    assert redact_text(FAKE["github"]) == FAKE["github"]


def test_an_environment_value_that_is_not_a_word_leaves_redaction_on_and_warns(
    _config, monkeypatch, caplog
):
    import logging

    from mempalace.redact_gates import redact_text

    # Not even a config that says false turns it off: the variable was set, and it is unclear.
    (_config / "config.json").write_text('{"redact_secrets": false}')
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "maybe")
    with caplog.at_level(logging.WARNING, logger="mempalace"):
        assert FAKE["github"] not in redact_text(FAKE["github"])
        redact_text(FAKE["github"])
    warnings = [r for r in caplog.records if "MEMPALACE_REDACT_SECRETS" in r.getMessage()]
    assert len(warnings) == 1


def test_the_off_notice_is_empty_while_redaction_is_on(_config, monkeypatch):
    from mempalace.redact_gates import off_notice

    assert off_notice() is None
    (_config / "config.json").write_text('{"redact_secrets": "off"}')
    assert off_notice() is None
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "maybe")
    assert off_notice() is None


def test_the_off_notice_names_what_turned_redaction_off(_config, monkeypatch):
    from mempalace.redact_gates import off_notice

    (_config / "config.json").write_text('{"redact_secrets": false}')
    notice = off_notice()
    assert notice.startswith("Secret redaction is off")
    assert "redact_secrets is false in config.json" in notice
    assert "\n" not in notice

    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", " Off ")
    notice = off_notice()
    assert "MEMPALACE_REDACT_SECRETS=Off" in notice
    assert "config.json" not in notice


def test_a_broken_config_fails_a_gate_even_with_nothing_to_scan(_config):
    from mempalace.redact_gates import redact_documents, redact_text

    (_config / "config.json").write_text("{not json")
    with pytest.raises(SecretPatternsUnavailable):
        redact_text("")
    with pytest.raises(SecretPatternsUnavailable):
        redact_documents(None)


# ── A detector that raises ───────────────────────────────────────────────
# Callers stop a write on SecretPatternsUnavailable and on nothing else: the hook, the MCP gate,
# the daemon's queue and the hub forward. Any other error from the detector reached them raw, and
# its message could quote the text it failed on (a UnicodeEncodeError even carries the whole
# value). Each gate now turns it into SecretRedactionFailed, which names the error's type only.


def _raising_detector(monkeypatch, error):
    from mempalace import redact as redact_module

    def fail(text, *args, **kwargs):
        raise error(f"could not scan {text!r}")

    monkeypatch.setattr(redact_module, "redact", fail)


def _store_write(text):
    from mempalace.backends.base import BaseCollection

    class _Store(BaseCollection):
        def add(self, *, documents, ids, metadatas=None, embeddings=None):
            raise AssertionError("the backend ran")

        upsert = update = query = get = delete = count = lambda self, **kw: None

    _Store().add(documents=[text], ids=["1"])


_GATES = {
    "text": lambda g, s: g.redact_text(s),
    "value": lambda g, s: g.redact_value({"n": s}),
    "tool arguments": lambda g, s: g.redact_tool_arguments("t", {"content": s}),
    "documents": lambda g, s: g.redact_documents([s]),
    "metadatas": lambda g, s: g.redact_metadatas([{"note": s}]),
    "row": lambda g, s: g.redact_row(s, {"n": s}),
    "store write": lambda g, s: _store_write(s),
}


def _through(gate: str, text: str):
    from mempalace import redact_gates

    return _GATES[gate](redact_gates, text)


@pytest.mark.parametrize("gate", sorted(_GATES))
@pytest.mark.parametrize("error", [ValueError, UnicodeError, KeyError])
def test_any_error_from_the_detector_fails_closed_with_no_content(monkeypatch, gate, error):
    from mempalace.redact import SecretRedactionFailed

    _raising_detector(monkeypatch, error)
    with pytest.raises(SecretRedactionFailed) as caught:
        _through(gate, f"deploy with {FAKE['github']}")
    exc = caught.value
    assert isinstance(exc, SecretPatternsUnavailable)
    assert str(exc) == f"the secret detector raised {error.__name__}"
    # Not even as the hidden context a traceback or an error reporter could walk to.
    assert exc.__cause__ is None and exc.__context__ is None


def test_an_interrupt_in_the_detector_is_not_turned_into_a_failure(monkeypatch):
    from mempalace.redact_gates import redact_text

    _raising_detector(monkeypatch, KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        redact_text("anything")


def test_a_config_error_keeps_its_own_class_at_every_gate(_config):
    from mempalace.redact import SecretRedactionFailed

    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    for gate in _GATES:
        with pytest.raises(SecretPatternsUnavailable) as caught:
            _through(gate, "anything")
        assert not isinstance(caught.value, SecretRedactionFailed)


def test_arguments_nested_past_the_recursion_limit_fail_closed():
    import sys

    from mempalace.redact import SecretRedactionFailed
    from mempalace.redact_gates import redact_tool_arguments

    nested = [FAKE["github"]]
    for _ in range(sys.getrecursionlimit() + 50):
        nested = [nested]
    with pytest.raises(SecretRedactionFailed, match="RecursionError"):
        redact_tool_arguments("t", {"items": nested})


def test_a_transcript_whose_detector_fails_is_skipped_with_no_content(
    tmp_path, monkeypatch, capsys
):
    from mempalace.convo_miner import mine_convos
    from mempalace.palace import MineFileErrors

    _raising_detector(monkeypatch, ValueError)
    src = tmp_path / "convos"
    src.mkdir()
    (src / "chat.txt").write_text(f"> deploy with {FAKE['github']}\nDone.\n\n")
    with pytest.raises(MineFileErrors):
        mine_convos(str(src), str(tmp_path / "palace"), wing="w9")
    err = capsys.readouterr().err
    assert "the secret detector raised ValueError" in err
    assert FAKE["github"] not in err and "could not scan" not in err


def test_a_transcript_with_a_lone_surrogate_in_a_secret_is_stored_redacted(tmp_path):
    import json

    from mempalace.convo_miner import mine_convos
    from mempalace.palace import get_collection

    uri = "otp" + "auth://totp/Acme:j\udc80p?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
    entries = [
        {"type": "user", "message": {"role": "user", "content": f"Store the seed {uri} for me."}},
        {
            "type": "assistant",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "Stored."}]},
        },
    ]
    src = tmp_path / "convos"
    src.mkdir()
    # json.dumps writes the half pair as the escape "\udc80", as a JSONL transcript holds it.
    (src / "session.jsonl").write_text("\n".join(json.dumps(e) for e in entries) + "\n")
    palace_path = str(tmp_path / "palace")
    mine_convos(str(src), palace_path, wing="w9")
    docs = get_collection(palace_path, create=False).get(include=["documents"])["documents"]
    stored = "\n".join(docs)
    assert "[redacted otpauth hmac:" in stored, docs
    assert "JBSWY3DPEHPK3PXP" not in stored and "\udc80" not in stored


# ── Store gates outside the collections ───────────────────────────────────


def test_the_knowledge_graph_stores_no_secret_and_finds_its_facts_again(tmp_path):
    import sqlite3

    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    kg = KnowledgeGraph(db_path=str(db))
    try:
        kg.add_triple("staging deploy", f"uses {FAKE['aws']}", FAKE["github"])
        kg.supersede("staging deploy", f"uses {FAKE['aws']}", FAKE["github"], FAKE["slack"])
        # The raw values reach the facts the redacted ones were stored as.
        assert kg.invalidate("staging deploy", f"uses {FAKE['aws']}", FAKE["slack"]) == 1
        triple = kg.add_triple("ops", "holds", "nothing yet")
        assert kg.rewrite(triple, "holds", FAKE["google"]) is not None
    finally:
        kg.close()
    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        dump = "\n".join(conn.iterdump())
    finally:
        conn.close()
    for value in (FAKE["aws"], FAKE["github"], FAKE["slack"], FAKE["google"]):
        assert value not in dump


# ── The knowledge graph's write layer: every field, the legacy import, replication ──


def _graph_text(db) -> str:
    """Every row of a graph file, lower-cased, with its WAL folded in."""
    import sqlite3

    conn = sqlite3.connect(str(db))
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return "\n".join(conn.iterdump()).lower()
    finally:
        conn.close()


def _needle(value: str) -> str:
    """16 characters from the middle of ``value``, lower-cased. An id holds a name lower-cased,
    with an underscore written as %5F, so the whole value would not be found there."""
    mid = len(value) // 2
    return value[mid - 8 : mid + 8].lower()


def _found(text: str, *names: str) -> list:
    return [name for name in names if _needle(FAKE[name]) in text]


def test_every_text_field_of_a_fact_passes_the_detector(tmp_path):
    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    kept_path = "/home/u/My Work/Ab12Cd34Ef56Gh78Ij90Kl.md"
    with KnowledgeGraph(db_path=str(db)) as kg:
        kg.add_triple(
            "staging deploy",
            "uses",
            "the vault",
            source_closet=f"closet {FAKE['slack']}",
            source_file=f"/home/u/{FAKE['github']}/notes.md",
            source_drawer_id=f"drawer {FAKE['aws']}",
            adapter_name=f"adapter {FAKE['anthropic']}",
        )
        kg.add_triple(
            "staging deploy",
            "reads",
            "the notes",
            source_file=kept_path,
            source_drawer_id="Ab12Cd34Ef56Gh78Ij90Kl",
        )
        kept = kg._conn().execute(
            "SELECT source_file, source_drawer_id FROM triples WHERE predicate = 'reads'"
        )
        kept = tuple(kept.fetchone())
    assert _found(_graph_text(db), "slack", "github", "aws", "anthropic") == []
    # A path and an id are read as the tool argument of the same name is: a name shaped like a
    # token stays, or the provenance would point at nothing.
    assert kept == (kept_path, "Ab12Cd34Ef56Gh78Ij90Kl")


def test_a_replaced_fact_passes_its_provenance_through_the_detector(tmp_path):
    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    kept_path = "/home/u/My Work/Ab12Cd34Ef56Gh78Ij90Kl.md"
    with KnowledgeGraph(db_path=str(db)) as kg:
        kg.supersede(
            "staging deploy",
            "uses",
            "the vault",
            "the new vault",
            source_closet=f"closet {FAKE['slack']}",
            source_file=f"/home/u/{FAKE['github']}/notes.md",
            source_drawer_id=f"drawer {FAKE['aws']}",
            adapter_name=f"adapter {FAKE['anthropic']}",
        )
        kg.supersede(
            "staging deploy",
            "reads",
            "the notes",
            "the new notes",
            source_file=kept_path,
            source_drawer_id="Ab12Cd34Ef56Gh78Ij90Kl",
        )
        kept = kg._conn().execute(
            "SELECT source_file, source_drawer_id FROM triples WHERE predicate = 'reads'"
        )
        kept = tuple(kept.fetchone())
    assert _found(_graph_text(db), "slack", "github", "aws", "anthropic") == []
    # Read as the tool argument of the same name, as add_triple reads them.
    assert kept == (kept_path, "Ab12Cd34Ef56Gh78Ij90Kl")


def test_a_rewritten_fact_passes_its_fallback_source_through_the_detector(tmp_path):
    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    kept_path = "/home/u/My Work/Ab12Cd34Ef56Gh78Ij90Kl.md"
    with KnowledgeGraph(db_path=str(db)) as kg:
        first = kg.add_triple("ops", "holds", "the vault")
        assert kg.rewrite(first, "keeps", "the vault", source_file=f"/x/{FAKE['github']}/n.md")
        second = kg.add_triple("ops", "reads", "the notes")
        renamed = kg.rewrite(second, "studies", "the notes", source_file=kept_path)
        (kept,) = (
            kg._conn()
            .execute("SELECT source_file FROM triples WHERE id = ?", (renamed,))
            .fetchone()
        )
    assert _found(_graph_text(db), "github") == []
    assert kept == kept_path


def _write_with_confidence(kg, writer: str, value):
    if writer == "add_triple":
        return kg.add_triple("ops", "trusts", "the vault", confidence=value)
    return kg.supersede("ops", "trusts", "the old vault", "the vault", confidence=value)


@pytest.mark.parametrize("writer", ["add_triple", "supersede"])
def test_a_confidence_that_is_not_a_number_is_refused_without_quoting_it(tmp_path, writer):
    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    with KnowledgeGraph(db_path=str(db)) as kg:
        with pytest.raises(ValueError, match="confidence must be a number") as caught:
            _write_with_confidence(kg, writer, FAKE["github"])
        assert kg.stats()["triples"] == 0
    # The message of float() quotes its argument, so it is not kept as hidden context either.
    assert FAKE["github"] not in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert _found(_graph_text(db), "github") == []


@pytest.mark.parametrize("writer", ["add_triple", "supersede"])
@pytest.mark.parametrize("value, stored", [(0.4, 0.4), (1, 1.0), ("0.4", 0.4), (None, None)])
def test_a_confidence_that_is_a_number_is_stored_as_one(tmp_path, writer, value, stored):
    from mempalace.knowledge_graph import KnowledgeGraph

    with KnowledgeGraph(db_path=str(tmp_path / "kg.sqlite3")) as kg:
        _write_with_confidence(kg, writer, value)
        (got,) = kg._conn().execute("SELECT confidence FROM triples").fetchone()
    assert got == stored and type(got) is type(stored)


def test_an_entity_keeps_no_secret_in_its_type_or_its_nested_properties(tmp_path):
    import json

    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    with KnowledgeGraph(db_path=str(db)) as kg:
        kg.add_entity(
            "vault",
            f"store {FAKE['github']}",
            {
                "note": f"key {FAKE['aws']}",
                "nested": {"password": "correct-horse-7", "keys": [FAKE["slack"]]},
            },
        )
        (props,) = kg._conn().execute("SELECT properties FROM entities").fetchone()
    assert _found(_graph_text(db), "github", "aws", "slack") == []
    # A key that names a secret decides that its value is one, as in a tool argument.
    assert json.loads(props)["nested"]["password"] == A


@pytest.mark.usefixtures("all_shapes")
def test_a_replicated_row_the_detector_would_change_is_refused_whole(tmp_path):
    from mempalace.knowledge_graph import KnowledgeGraph

    db = tmp_path / "kg.sqlite3"
    with KnowledgeGraph(db_path=str(db)) as kg:
        assert kg.apply_row("entities", {"id": "ops", "name": "ops"}) is True
        fact = {"subject": "ops", "predicate": "holds", "object": "ops"}
        assert kg.apply_row("triples", {**fact, "id": "t_ops_holds_ops_1"}) is True
        refused = [
            ("entities", {"id": "token", "name": f"token {FAKE['github']}"}),
            ("entities", {"id": "vault", "name": "vault", "properties": f'{{"k": "{BARE}"}}'}),
            ("triples", {**fact, "id": "t2", "predicate": f"uses {FAKE['aws']}"}),
            ("triples", {**fact, "id": "t3", "source_file": f"/x/{FAKE['slack']}/notes.md"}),
            ("triples", {**fact, "id": f"t_ops_{FAKE['anthropic']}"}),
        ]
        # Refused, not rewritten: an entity's id is made from its name and a fact's from its
        # names, and a peer that sends the row again must find the same row.
        assert [kg.apply_row(table, row) for table, row in refused] == [False] * len(refused)
        conn = kg._conn()
        stored = [
            r[0] for r in conn.execute("SELECT id FROM entities UNION ALL SELECT id FROM triples")
        ]
    assert stored == ["ops", "t_ops_holds_ops_1"]
    assert _found(_graph_text(db), "github", "aws", "slack", "anthropic") == []
    assert _needle(BARE) not in _graph_text(db)


def test_a_name_that_was_redacted_is_clean_in_its_id_too(tmp_path):
    """An id writes the blanks of a placeholder as underscores. Read as a secret, it would count
    as one that the palace still holds, and a peer would refuse the row."""
    import sqlite3

    from mempalace.knowledge_graph import KnowledgeGraph, id_as_spelled
    from mempalace.privacy_check import judge

    names = [
        "DB_PASSWORD=hunter2-hunter2",
        f"token={FAKE['github']}",
        f"api_key: {FAKE['aws']} of the shop",
        "password=[redacted env MY_TOKEN]",
        "password=[redacted code]",
        "secret=[redacted github]",
    ]
    with KnowledgeGraph(db_path=str(tmp_path / "one.sqlite3")) as kg:
        for name in names:
            kg.add_triple(name, "opens", "the gate")
            kg.add_triple("the gate", "is opened by", name)
        kg._conn().row_factory = sqlite3.Row
        rows = {
            table: [dict(row) for row in kg._conn().execute(f"SELECT * FROM {table}")]
            for table in ("entities", "triples")
        }
    assert len(rows["entities"]) == len(names) + 1 and len(rows["triples"]) == 2 * len(names)
    judge.forget()
    for table, found in rows.items():
        for row in found:
            assert not judge.judge(table, row).values, row["id"]
    with KnowledgeGraph(db_path=str(tmp_path / "two.sqlite3")) as peer:
        for table, found in rows.items():
            assert all(peer.apply_row(table, row) for row in found)
    assert id_as_spelled("a_[redacted_env_my%5Ftoken]_b") == "a_[redacted env my_token] b"
    # What stands where a placeholder has its kind is no hiding place.
    token = FAKE["github"].lower()
    for value in (f"[redacted_{token}]", f"[redacted_code]%5F{token}", f"[redacted_code]{token}"):
        row = {"id": f"password={value}", "name": "plain"}
        with KnowledgeGraph(db_path=str(tmp_path / "two.sqlite3")) as peer:
            assert peer.apply_row("entities", row) is False


def test_replication_writes_nothing_when_the_detector_cannot_load(tmp_path, _config):
    from mempalace.knowledge_graph import KnowledgeGraph

    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    with KnowledgeGraph(db_path=str(tmp_path / "kg.sqlite3")) as kg:
        with pytest.raises(SecretPatternsUnavailable):
            kg.apply_row("entities", {"id": "ops", "name": "ops"})
        assert kg._conn().execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 0


def _legacy_graph(path, monkeypatch) -> None:
    """A graph written before the detector ran, or with it off: every value as it was typed,
    and each fact's id made from those names."""
    from mempalace.knowledge_graph import KnowledgeGraph

    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "false")
    with KnowledgeGraph(db_path=str(path)) as kg:
        kg.add_triple(
            f"token {FAKE['github']}",
            "unlocks",
            "staging deploy",
            valid_from="2024-01-01",
            source_file=f"/home/u/{FAKE['slack']}/notes.md",
        )
        kg.add_triple("staging deploy", f"signs with {FAKE['anthropic']}", "release")
        kg.add_triple(
            "ops", "rotated", f"key {FAKE['aws']}", valid_from="2023-01-01", valid_to="2024-01-01"
        )
        kg.add_triple("ops", "owns", "release")
        kg.add_entity("vault", "store", {"note": f"key {FAKE['google']}"})
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")


_LEGACY_SECRETS = ("github", "slack", "anthropic", "aws", "google")


def test_import_legacy_stores_no_secret_and_finds_the_facts_again(tmp_path, monkeypatch):
    from mempalace.knowledge_graph import KnowledgeGraph, import_graph_rows
    from mempalace.redact_gates import redact_text

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "palace" / "knowledge_graph.sqlite3"
    _legacy_graph(source, monkeypatch)
    # The old graph holds every one, in its names and in its fact ids, so a clean copy means something.
    assert _found(_graph_text(source), *_LEGACY_SECRETS) == list(_LEGACY_SECRETS)

    preview = import_graph_rows(str(source), str(target))
    applied = import_graph_rows(str(source), str(target), apply=True)

    assert _found(_graph_text(target), *_LEGACY_SECRETS) == []
    assert applied == preview
    assert (applied["entities"]["added"], applied["entities"]["redacted"]) == (6, 3)
    assert (applied["triples"]["added"], applied["triples"]["redacted"]) == (4, 3)
    token = redact_text(f"token {FAKE['github']}")
    with KnowledgeGraph(db_path=str(target)) as kg:
        # Stored as add_triple stores it, so the placeholder a query is redacted to finds it.
        [fact] = kg.query_entity(token)
        assert (fact["predicate"], fact["object"]) == ("unlocks", "staging deploy")
        # The same fact written now is the one imported, not a second copy.
        kg.add_triple(f"token {FAKE['github']}", "unlocks", "staging deploy")
        assert len(kg.query_entity(token)) == 1
    replay = import_graph_rows(str(source), str(target), apply=True)
    assert (replay["triples"]["added"], replay["triples"]["present"]) == (0, 4)


def test_import_legacy_rebuilds_only_the_ids_made_from_a_secret(tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    from mempalace.ids import make_triple_id
    from mempalace.knowledge_graph import import_graph_rows

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "target.sqlite3"
    _legacy_graph(source, monkeypatch)
    with closing(sqlite3.connect(source)) as conn:
        old = dict(conn.execute("SELECT predicate, id FROM triples"))
    import_graph_rows(str(source), str(target), apply=True)
    with closing(sqlite3.connect(target)) as conn:
        conn.row_factory = sqlite3.Row
        new = {r["predicate"]: dict(r) for r in conn.execute("SELECT * FROM triples")}
    # A fact with clean names keeps the id it had, so a later import still sees it as the same.
    assert new["owns"]["id"] == old["owns"]
    rebuilt = new["unlocks"]
    assert rebuilt["id"] != old["unlocks"]
    assert rebuilt["id"] == make_triple_id(
        rebuilt["subject"],
        "unlocks",
        rebuilt["object"],
        rebuilt["valid_from"],
        rebuilt["extracted_at"],
    )


_ENTITY_COLUMNS = ("name", "type", "properties", "created_at")
_FACT_COLUMNS = (
    "predicate",
    "source_closet",
    "source_file",
    "source_drawer_id",
    "adapter_name",
    "valid_from",
    "valid_to",
    "extracted_at",
    "confidence",
)


@pytest.mark.parametrize(
    "table, column",
    [("entities", c) for c in _ENTITY_COLUMNS] + [("triples", c) for c in _FACT_COLUMNS],
)
def test_import_legacy_passes_every_column_it_copies_through_the_detector(tmp_path, table, column):
    import json

    from mempalace.knowledge_graph import KnowledgeGraph, import_graph_rows

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "target.sqlite3"
    value = f"note {FAKE['github']}"
    if column == "properties":
        value = json.dumps({"note": value})
    with KnowledgeGraph(db_path=str(source)) as kg:
        kg.add_triple("ops", "holds", "vault")
        conn = kg._conn()
        where = "id = 'ops'" if table == "entities" else "predicate = 'holds'"
        conn.execute(f"UPDATE {table} SET {column} = ? WHERE {where}", (value,))
        conn.commit()

    counts = import_graph_rows(str(source), str(target), apply=True)

    assert _found(_graph_text(target), "github") == []
    assert counts[table]["added"] >= 1
    assert counts[table]["redacted"] == 1


def _import_cli(source, target, apply):
    import argparse

    from mempalace.cli import cmd_kg

    cmd_kg(
        argparse.Namespace(
            kg_action="import-legacy", palace=str(target.parent), source=str(source), yes=apply
        )
    )


@pytest.mark.parametrize("apply", [False, True])
def test_import_legacy_prints_no_secret(tmp_path, monkeypatch, capsys, apply):
    from mempalace.knowledge_graph import KnowledgeGraph, legacy_entity_id
    from mempalace.redact_gates import redact_text

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "palace" / "knowledge_graph.sqlite3"
    _legacy_graph(source, monkeypatch)
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "false")
    with KnowledgeGraph(db_path=str(source)) as kg:
        kg.add_triple(f"OBrien {FAKE['aws']}", "knows", "Paris")
        kg.add_triple("ops", "uses", f"vault {FAKE['google']}")
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")
    # The target holds a fact that differs from the old graph's, and an entity whose legacy id is
    # the one the redacted "OBrien …" would take: a conflict and a fact that cannot be resolved,
    # each printed with its name or id.
    taken = "O'Brien " + redact_text(FAKE["aws"])
    with KnowledgeGraph(db_path=str(target)) as kg:
        kg.add_triple("ops", "uses", "the old vault")
        conn = kg._conn()
        conn.execute(
            "INSERT INTO entities (id, name) VALUES (?, ?)", (legacy_entity_id(taken), taken)
        )
        conn.commit()

    _import_cli(source, target, apply)

    out = capsys.readouterr().out.lower()
    assert _found(out, *_LEGACY_SECRETS) == []
    assert "1 entity conflict(s)" in out
    assert "1 fact(s) not copied because their entities could not be resolved" in out
    assert "1 current fact(s) not copied" in out
    assert "secrets replaced" in out
    assert "[redacted aws hmac:" in out


def _odd_legacy_graph(path) -> dict:
    """A graph no build of ours wrote: ids that hold a secret where the names do not, and facts
    about things that have no row of their own. Ids are lower case, as every id is."""
    from mempalace.knowledge_graph import KnowledgeGraph

    github, slack = FAKE["github"].lower(), FAKE["slack"].lower()
    ids = {
        "no subject row": f"t_{github}_unlocks_ops_0123456789ab",
        "no object row": f"t_ops_lost_{slack}_0123456789ab",
        "secret predicate": "t_ops_unknown_1",
        "clean names": f"t_ops_holds_vault_{github}",
        "clean": "t_ops_owns_vault_0123456789ab",
    }
    with KnowledgeGraph(db_path=str(path)) as kg:
        conn = kg._conn()
        conn.executemany("INSERT INTO entities (id, name) VALUES (?, ?)", [("ops", "ops")])
        conn.execute("INSERT INTO entities (id, name) VALUES (?, 'vault')", (f"vault_{slack}",))
        conn.executemany(
            "INSERT INTO triples (id, subject, predicate, object) VALUES (?, ?, ?, ?)",
            [
                (ids["no subject row"], github, "unlocks", "ops"),
                (ids["no object row"], "ops", "lost", slack),
                (ids["secret predicate"], slack, f"signs with {FAKE['anthropic']}", "ops"),
                (ids["clean names"], "ops", "holds", f"vault_{slack}"),
                (ids["clean"], "ops", "owns", "ops"),
            ],
        )
        conn.commit()
    return ids


def test_import_legacy_stores_no_secret_an_id_alone_holds(tmp_path):
    import sqlite3
    from contextlib import closing

    from mempalace.ids import make_triple_id
    from mempalace.knowledge_graph import import_graph_rows

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "target.sqlite3"
    ids = _odd_legacy_graph(source)

    preview = import_graph_rows(str(source), str(target))
    applied = import_graph_rows(str(source), str(target), apply=True)

    assert applied == preview
    assert _found(_graph_text(target), "github", "slack", "anthropic") == []
    with closing(sqlite3.connect(target)) as conn:
        stored = dict(conn.execute("SELECT predicate, id FROM triples"))
        (recorded,) = conn.execute(
            "SELECT extracted_at FROM triples WHERE predicate = 'holds'"
        ).fetchone()
    # An id that held a secret is made again from the fact's names, as for a name that held one.
    assert stored["holds"] == make_triple_id("ops", "holds", "vault", None, recorded)
    # A clean fact keeps the id it had.
    assert stored["owns"] == ids["clean"]
    assert (applied["triples"]["added"], applied["triples"]["redacted"]) == (2, 1)
    replay = import_graph_rows(str(source), str(target), apply=True)
    assert (replay["triples"]["added"], replay["triples"]["present"]) == (0, 2)


@pytest.mark.parametrize("apply", [False, True])
def test_import_legacy_prints_no_secret_an_id_alone_holds(tmp_path, capsys, apply):
    from mempalace.knowledge_graph import KnowledgeGraph

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "palace" / "knowledge_graph.sqlite3"
    ids = _odd_legacy_graph(source)
    # The target holds another thing under the id "vault" would take, and a fact whose object is
    # an id with a secret in it, which a conflict names.
    raw = FAKE["github"].lower()
    with KnowledgeGraph(db_path=str(target)) as kg:
        conn = kg._conn()
        conn.execute("INSERT INTO entities (id, name) VALUES ('vault', ?)", (f"box {raw}",))
        conn.execute("INSERT INTO entities (id, name) VALUES ('ops', 'ops')")
        conn.execute(
            "INSERT INTO triples (id, subject, predicate, object) VALUES ('t1', 'ops', 'owns', ?)",
            (raw,),
        )
        conn.commit()

    _import_cli(source, target, apply)

    out = capsys.readouterr().out.lower()
    assert _found(out, "github", "slack", "anthropic") == []
    assert "1 entity conflict(s)" in out
    assert "4 fact(s) not copied because their entities could not be resolved" in out
    assert "1 current fact(s) not copied" in out
    assert "[redacted github hmac:" in out
    assert ids["secret predicate"] not in out  # made again: the predicate held a secret


def test_an_imported_predicate_reads_as_add_triple_writes_it(tmp_path, monkeypatch):
    from mempalace.knowledge_graph import KnowledgeGraph, import_graph_rows

    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "target.sqlite3"
    # Lower case already, and its placeholder carries no hash: the case the old graph lost
    # does not matter, so the imported fact and one written now must be the same fact.
    predicate = "set DB_PASSWORD=" + "s3cr3t" + "passw0rd" + "x9q"
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "false")
    with KnowledgeGraph(db_path=str(source)) as kg:
        kg.add_triple("ops", predicate, "vault")
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS")

    import_graph_rows(str(source), str(target), apply=True)

    with KnowledgeGraph(db_path=str(target)) as kg:
        kg.add_triple("ops", predicate, "vault")
        facts = kg.query_entity("ops")
    assert [f["predicate"] for f in facts] == ["set_db_password=[redacted_assignment]"]


def _crash_the_detector(monkeypatch) -> None:
    from mempalace import redact as _redact

    def fail(text, *args, **kwargs):
        raise ValueError(f"could not scan {text!r}")

    monkeypatch.setattr(_redact, "redact", fail)


@pytest.mark.parametrize(
    "broken, message",
    [
        (
            "config",
            "secret redaction is unavailable (fix secret_patterns in config.json); nothing was copied",
        ),
        ("crash", "the secret detector raised ValueError; nothing was copied"),
    ],
)
def test_import_legacy_copies_nothing_when_the_detector_cannot_run(
    tmp_path, monkeypatch, capsys, _config, broken, message
):
    source = tmp_path / "legacy.sqlite3"
    target = tmp_path / "palace" / "knowledge_graph.sqlite3"
    _legacy_graph(source, monkeypatch)
    if broken == "config":
        (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    else:
        _crash_the_detector(monkeypatch)

    with pytest.raises(SystemExit) as exc:
        _import_cli(source, target, apply=True)

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert message in err
    assert _found(err.lower(), *_LEGACY_SECRETS) == []
    assert not target.exists() or _found(_graph_text(target), *_LEGACY_SECRETS) == []


def test_the_keys_of_a_dictionary_pass_the_detector_at_any_depth():
    from mempalace.redact_gates import redact_metadatas, redact_tool_arguments, redact_value

    value = {
        FAKE["github"]: "deploy",
        "owner": "ops",
        "nested": {f"key {FAKE['aws']}": 1, "items": [{FAKE["slack"]: True}]},
        7: "seven",
    }
    before = repr(value)
    for gate in (redact_value, redact_metadatas, lambda v: redact_tool_arguments("t", v)):
        out = gate(value)
        assert _found(repr(out).lower(), "github", "aws", "slack") == []
        # The values, the other keys and their order stay.
        assert [out[k] for k in out] == ["deploy", "ops", out["nested"], "seven"]
        assert list(out)[1:] == ["owner", "nested", 7]
        assert list(out)[0] == _placeholder("github", FAKE["github"])
        assert list(out["nested"].values())[0] == 1
        assert gate(out) is out
    assert repr(value) == before


def test_a_value_is_judged_by_its_key_as_it_was_written():
    from mempalace.redact_gates import redact_value

    # The second key's secret takes the word "password" with it.
    for key in (f"{FAKE['github']} password", f"run Zq7{FAKE['github'][4:]}_password"):
        ((name, value),) = redact_value({key: "correct-horse-7"}).items()
        assert "[redacted " in name and value == A


def test_a_key_that_is_an_id_a_digest_or_a_path_stays():
    from mempalace.redact_gates import redact_value

    value = {
        "Ab12Cd34Ef56Gh78Ij90Kl": "a drawer",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08": "a digest",
        "/srv/Ab12Cd34Ef56Gh78Ij90Kl/notes.md": "a path",
        "": "no name",
    }
    assert redact_value(value) is value


def test_keys_that_read_the_same_once_redacted_are_all_kept(_config):
    from mempalace.redact_gates import redact_value

    (_config / "config.json").write_text('{"secret_patterns": ["lamp-[0-9]{4}"]}')
    value = {"lamp-0001": "a", "[redacted custom]": "b", "lamp-0002": "c", "lamp-0003": "d"}
    out = redact_value(value)
    assert list(out.values()) == ["a", "b", "c", "d"]
    assert out["[redacted custom]"] == "b"  # a key that did not change keeps its name
    assert "lamp-" not in repr(out)
    assert redact_value(out) is out


def test_many_keys_that_read_the_same_once_redacted_take_linear_time(_config):
    import time

    from mempalace.redact_gates import redact_value

    (_config / "config.json").write_text('{"secret_patterns": ["lamp-[0-9]{6}"]}')

    def seconds(n):
        value = {f"lamp-{i:06d}": i for i in range(n)}
        started = time.perf_counter()
        assert len(redact_value(value)) == n
        return time.perf_counter() - started

    seconds(200)
    assert seconds(8000) < 24 * max(seconds(1000), 0.005)


def test_a_pattern_of_the_user_does_not_rename_a_filter_or_an_argument(_config):
    from mempalace.redact_gates import redact_value

    (_config / "config.json").write_text('{"secret_patterns": ["wing", "content"]}')
    out = redact_value({"wing": "ops", "content": "the lamp", "wingspan": "9 m"})
    assert out == {"wing": "ops", "content": "the lamp", "[redacted custom]span": "9 m"}


def test_an_entity_keeps_no_secret_in_the_name_of_a_property(tmp_path):
    import json

    from mempalace.knowledge_graph import KnowledgeGraph, import_graph_rows

    source, target = tmp_path / "legacy.sqlite3", tmp_path / "target.sqlite3"
    props = {FAKE["github"]: "deploy", "nested": {FAKE["aws"]: 1}, "owner": "ops"}
    with KnowledgeGraph(db_path=str(source)) as kg:
        kg.add_entity("vault", "store", props)
        assert _found(_graph_text(source), "github", "aws") == []
        kg._conn().execute("UPDATE entities SET properties = ?", (json.dumps(props),))
        kg._conn().commit()
        row = {"id": "box", "name": "box", "properties": json.dumps(props)}
        assert kg.apply_row("entities", row) is False

    counts = import_graph_rows(str(source), str(target), apply=True)

    assert _found(_graph_text(target), "github", "aws") == []
    assert (counts["entities"]["added"], counts["entities"]["redacted"]) == (1, 1)


def test_the_wal_line_holds_no_secret_and_keeps_its_lookup_keys(tmp_path, monkeypatch):
    import json

    from mempalace import wal

    wal_file = tmp_path / "wal" / "write_log.jsonl"
    monkeypatch.setattr(wal, "_WAL_FILE", wal_file)
    monkeypatch.setattr(wal, "_WAL_INITIALIZED_DIR", None)
    source = "/home/user/.claude/projects/-home-user-Work-MyProject2026/9f1c2Ab7Kq3x.jsonl"
    wal._wal_log(
        "kg_add",
        {
            "subject": FAKE["github"],
            "metadata": {"source_file": source, "note": f"key {FAKE['aws']}"},
            "drawer_ids": ["Ab12Cd34Ef56Gh78Ij90Kl"],
        },
    )
    wal._wal_result("kg_add", {"success": False, "error": f"rejected {FAKE['slack']}"})
    text = wal_file.read_text()
    for value in (FAKE["github"], FAKE["aws"], FAKE["slack"]):
        assert value not in text
    first = json.loads(text.splitlines()[0])
    assert first["params"]["metadata"]["source_file"] == source
    assert first["params"]["drawer_ids"] == ["Ab12Cd34Ef56Gh78Ij90Kl"]


def test_the_wal_writes_nothing_when_the_detector_cannot_load(tmp_path, monkeypatch, _config):
    from mempalace import wal

    wal_file = tmp_path / "wal" / "write_log.jsonl"
    monkeypatch.setattr(wal, "_WAL_FILE", wal_file)
    monkeypatch.setattr(wal, "_WAL_INITIALIZED_DIR", None)
    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    wal._wal_log("kg_add", {"subject": FAKE["github"]})
    assert not wal_file.exists() or FAKE["github"] not in wal_file.read_text()


def test_the_revision_journal_holds_no_secret(tmp_path):
    from mempalace.revisions import append_drawer_revisions, revisions_path

    palace = tmp_path / "palace"
    palace.mkdir()
    append_drawer_revisions(
        str(palace), [("d1", f"old text with {FAKE['github']}", {"note": FAKE["aws"]})]
    )
    text = revisions_path(str(palace)).read_text()
    assert FAKE["github"] not in text and FAKE["aws"] not in text
    assert "[redacted github hmac:" in text


# ── Entry gate: MCP tool arguments ────────────────────────────────────────


def _schema_properties(schema, out):
    """Every property name in a JSON schema, nested objects and array items included."""
    for name, prop in (schema.get("properties") or {}).items():
        out.setdefault(name, []).append(prop)
        _schema_properties(prop, out)
    items = schema.get("items")
    if isinstance(items, dict):
        _schema_properties(items, out)
    return out


def test_every_tool_argument_has_a_rule():
    from mempalace.mcp_server import TOOLS
    from mempalace.redact_gates import CONTENT_ARGUMENTS, LOOKUP_KEYS, SCALAR_ARGUMENTS

    assert not (LOOKUP_KEYS & CONTENT_ARGUMENTS)
    assert not (LOOKUP_KEYS & SCALAR_ARGUMENTS)
    assert not (CONTENT_ARGUMENTS & SCALAR_ARGUMENTS)
    found = {}
    for tool in TOOLS.values():
        _schema_properties(tool["input_schema"], found)
    decided = LOOKUP_KEYS | CONTENT_ARGUMENTS | SCALAR_ARGUMENTS
    missing = sorted(set(found) - decided)
    assert not missing, f"tool arguments with no redaction rule: {missing}"
    for name in SCALAR_ARGUMENTS & set(found):
        for prop in found[name]:
            assert prop.get("type") in ("integer", "number", "boolean"), (name, prop)


@pytest.fixture
def received(monkeypatch):
    from mempalace import mcp_server

    calls = []

    def handler(content="", wing="", drawer_ids=None, metadata=None):
        calls.append({"content": content, "wing": wing, "drawer_ids": drawer_ids, "meta": metadata})
        return {"ok": True}

    schema = {
        "type": "object",
        "properties": {
            "content": {"type": "string"},
            "wing": {"type": "string"},
            "drawer_ids": {"type": "array", "items": {"type": "string"}},
            "metadata": {"type": "object"},
        },
    }
    monkeypatch.setattr(
        mcp_server, "TOOLS", {"mempalace_fake": {"handler": handler, "input_schema": schema}}
    )
    monkeypatch.setattr(mcp_server, "_mcp_tool_preflight_refusal", lambda req_id, name: None)
    return calls


def _tools_call(arguments):
    from mempalace import mcp_server

    return mcp_server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "mempalace_fake", "arguments": arguments},
        }
    )


def test_a_tool_gets_its_arguments_redacted(received):
    response = _tools_call(
        {
            "content": f"deploy with {FAKE['github']}",
            "wing": "MyProjectRepo2026Final",
            "drawer_ids": ["Ab12Cd34Ef56Gh78Ij90Kl"],
            "metadata": {"note": FAKE["aws"], "source_file": "/srv/Ab12Cd34Ef56Gh78Ij90.txt"},
        }
    )
    assert "error" not in response
    (call,) = received
    assert FAKE["github"] not in call["content"] and FAKE["aws"] not in repr(call["meta"])
    assert call["wing"] == "MyProjectRepo2026Final"
    assert call["drawer_ids"] == ["Ab12Cd34Ef56Gh78Ij90Kl"]
    assert call["meta"]["source_file"] == "/srv/Ab12Cd34Ef56Gh78Ij90.txt"


def test_a_tool_call_is_refused_cleanly_when_the_detector_cannot_load(received, _config):
    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    response = _tools_call({"content": f"deploy with {FAKE['github']}"})
    assert received == []
    assert response["error"]["code"] == -32602
    assert "secret redaction is unavailable" in response["error"]["message"]
    assert FAKE["github"] not in repr(response)


def test_a_tool_call_is_refused_cleanly_when_the_detector_raises(received, monkeypatch):
    _raising_detector(monkeypatch, ValueError)
    response = _tools_call({"content": f"deploy with {FAKE['github']}"})
    assert received == []
    assert response["error"]["code"] == -32602
    message = response["error"]["message"]
    assert "the secret detector raised ValueError" in message and "config.json" not in message
    assert FAKE["github"] not in repr(response) and "could not scan" not in repr(response)


# Every tool that runs the detector after the argument gate, called on a palace with one drawer
# and one fact. "DRAWER" and "EVENT" stand for the ids that the setup made.
_WRITES = {
    "mempalace_add_drawer": {"wing": "w", "room": "r", "content": "The lamp is steel."},
    "mempalace_update_drawer": {"drawer_id": "DRAWER", "content": "The lamp is steel."},
    "mempalace_diary_write": {"agent_name": "a", "entry": "The lamp is steel."},
    "mempalace_checkpoint": {"items": [{"wing": "w", "room": "r", "content": "A steel lamp."}]},
    "mempalace_mine": {"source": "SOURCE", "mode": "projects"},
    "mempalace_kg_add": {"subject": "lamp", "predicate": "is", "object": "steel"},
    "mempalace_kg_invalidate": {"subject": "lamp", "predicate": "is", "object": "brass"},
    "mempalace_kg_supersede": {
        "subject": "lamp",
        "predicate": "is",
        "old_object": "brass",
        "new_object": "steel",
    },
    "mempalace_event_append": {
        "type": "note",
        "stream": "p/x",
        "room": "r",
        "from_agent": "a",
        "body": "The lamp is steel.",
    },
    "mempalace_event_ack": {"event_id": "EVENT", "from_agent": "b", "body": "Seen."},
    "mempalace_artifact_put": {"kind": "note", "content": "The lamp is steel.", "created_by": "a"},
    "mempalace_patch_submit": {"content": "+steel", "from_agent": "a", "stream": "p/x"},
}


@pytest.mark.parametrize("internal", [False, True])
@pytest.mark.parametrize("tool", sorted(_WRITES))
def test_a_config_broken_during_a_call_is_named_by_its_file_only(
    monkeypatch, config, kg, tmp_path, _config, tool, internal
):
    import json

    from _mcp_server_helpers import _patch_mcp_server

    from mempalace import mcp_server

    _patch_mcp_server(monkeypatch, config, kg)

    def call(name, arguments, internal=False):
        params = {"name": name, "arguments": arguments}
        error, result = mcp_server.call_tool(1, params, internal=internal)
        return error or result

    drawer = call("mempalace_add_drawer", {"wing": "w", "room": "r", "content": "A brass lamp."})
    call("mempalace_kg_add", {"subject": "lamp", "predicate": "is", "object": "brass"})
    event = call("mempalace_event_append", {**_WRITES["mempalace_event_append"], "body": "First."})
    source = tmp_path / "notes"
    source.mkdir()
    (source / "a.md").write_text("The spire lamp is brass.\n" * 20)
    known = {"DRAWER": drawer["drawer_id"], "EVENT": event["event"]["id"], "SOURCE": str(source)}
    arguments = {k: known.get(v, v) if isinstance(v, str) else v for k, v in _WRITES[tool].items()}

    # The config is whole at the argument gate and broken from there on.
    gate = mcp_server.validate_tool_arguments

    def gate_then_break(name, args, *more):
        checked = gate(name, args, *more)
        (_config / "config.json").write_text('{"secret_patterns": ["MARKzQ7(unclosed"]}')
        return checked

    monkeypatch.setattr(mcp_server, "validate_tool_arguments", gate_then_break)
    reply = json.dumps(call(tool, arguments, internal), default=str)

    assert "MARKzQ7" not in reply
    refused = "secret redaction is unavailable (fix secret_patterns in config.json)"
    # A client sees the class alone where a tool lets the error through, and the daemon the reason.
    assert refused in reply or (not internal and '"SecretPatternsUnavailable"' in reply)


@pytest.mark.parametrize("tool", ["kg_add", "kg_invalidate"])
def test_the_wal_names_a_detector_error_by_its_cause_only(monkeypatch, config, kg, tmp_path, tool):
    """The config may be whole again when the outcome is written, so the WAL does take the line."""
    from _mcp_server_helpers import _patch_mcp_server

    from mempalace import mcp_server, wal
    from mempalace.redact import SecretPatternsUnavailable

    _patch_mcp_server(monkeypatch, config, kg)
    monkeypatch.setattr(wal, "_WAL_FILE", tmp_path / "write_log.jsonl")
    monkeypatch.setattr(wal, "_WAL_INITIALIZED_DIR", None)

    def refuse(_):
        raise SecretPatternsUnavailable("bad pattern in config.json: MARKzQ7(unclosed")

    monkeypatch.setattr(mcp_server, "_call_kg", refuse)
    with pytest.raises(SecretPatternsUnavailable):
        getattr(mcp_server, f"tool_{tool}")("lamp", "is", "brass")
    written = (tmp_path / "write_log.jsonl").read_text()
    assert "secret redaction is unavailable" in written and "MARKzQ7" not in written


def _hub_capturing(monkeypatch):
    import contextlib
    import io

    from mempalace.hub_client import HubClient

    sent = []

    @contextlib.contextmanager
    def fake_open(self, url, body, timeout, check=None):
        sent.append(body.decode("utf-8"))
        yield io.BytesIO(b'{"jsonrpc": "2.0", "id": 1, "result": {}}')

    monkeypatch.setattr(HubClient, "_open", fake_open)
    hub = object.__new__(HubClient)
    hub.base_url = "http://127.0.0.1:1"
    return hub, sent


def test_a_tool_call_forwarded_to_a_hub_is_redacted_before_it_is_sent(monkeypatch):
    hub, sent = _hub_capturing(monkeypatch)
    hub.call_tool("mempalace_add_drawer", {"wing": "w", "room": "r", "content": FAKE["slack"]})
    hub.post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(sent) == 2
    assert FAKE["slack"] not in sent[0] and "[redacted slack hmac:" in sent[0]
    assert '"tools/list"' in sent[1]


def test_nothing_is_sent_to_a_hub_when_the_detector_cannot_load(monkeypatch, _config):
    from mempalace.hub_client import HubRedactionUnavailable, sent_nothing

    hub, sent = _hub_capturing(monkeypatch)
    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    with pytest.raises(HubRedactionUnavailable) as raised:
        hub.call_tool("mempalace_add_drawer", {"content": FAKE["slack"]})
    assert sent == []
    assert sent_nothing(raised.value)


# ── Store gates: logstream, the daemon's queue, tunnels ───────────────────


def _sqlite_dump(path) -> str:
    import sqlite3

    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return "\n".join(conn.iterdump())
    finally:
        conn.close()


def test_the_logstream_stores_no_secret_and_keeps_its_routing(tmp_path):
    import hashlib

    from mempalace.logstream import Logstream

    db = tmp_path / "logstream.sqlite3"
    ls = Logstream(db_path=str(db))
    artifact = ls.put_artifact(
        "note", f"export AWS_ACCESS_KEY_ID={FAKE['aws']}\n", "Ab12Cd34Ef56Gh78Ij90"
    )
    event = ls.append_event(
        "status",
        "project/MyProjectRepo2026Final",
        "general",
        "Ab12Cd34Ef56Gh78Ij90",
        topic="deploy-Zq8xW2vT7xW2vT7xW2",
        body=f"pushed with {FAKE['github']}",
        metadata={"note": FAKE["slack"], "source_file": "/srv/My Work/Ab12Cd34Ef56Gh78Ij90.txt"},
        artifact_ids=[artifact["id"]],
    )
    stored = ls.get_artifact(artifact["id"])
    assert "[redacted aws hmac:" in stored["content"]
    assert stored["sha256"] == hashlib.sha256(stored["content"].encode("utf-8")).hexdigest()
    (listed,) = ls.list_events(topic="deploy-Zq8xW2vT7xW2vT7xW2")
    assert listed["id"] == event["id"]
    assert listed["stream"] == "project/MyProjectRepo2026Final"
    assert listed["from_agent"] == "Ab12Cd34Ef56Gh78Ij90"
    dump = _sqlite_dump(db)
    for value in (FAKE["aws"], FAKE["github"], FAKE["slack"]):
        assert value not in dump
    assert "/srv/My Work/Ab12Cd34Ef56Gh78Ij90.txt" in dump


def test_the_daemon_queue_stores_no_secret_and_keeps_the_paths_it_runs(tmp_path):
    from mempalace import daemon

    palace = tmp_path / "palace"
    palace.mkdir()
    store = daemon.QueueStore(daemon.queue_path(str(palace)))
    folder = "/home/user/My Work/Ab12Cd34Ef56Gh78Ij90Kl"
    job = store.enqueue(
        "mcp_tool",
        {
            "name": "mempalace_diary_write",
            "arguments": {"agent_name": "claude", "entry": f"key {FAKE['github']}"},
            "dir": folder,
            "files": [folder + "/notes.md"],
        },
    )
    claimed = store.claim_next()
    assert claimed.id == job.id
    assert claimed.payload["dir"] == folder
    assert claimed.payload["files"] == [folder + "/notes.md"]
    assert FAKE["github"] not in repr(claimed.payload)
    store.finish(
        job.id,
        state="failed",
        result={"echo": FAKE["aws"]},
        error={"message": f"refused {FAKE['slack']}"},
    )
    dump = _sqlite_dump(daemon.queue_path(str(palace)))
    for value in (FAKE["github"], FAKE["aws"], FAKE["slack"]):
        assert value not in dump


def test_a_finished_job_is_recorded_even_when_the_detector_cannot_load(tmp_path, _config):
    from mempalace import daemon

    palace = tmp_path / "palace"
    palace.mkdir()
    store = daemon.QueueStore(daemon.queue_path(str(palace)))
    job = store.enqueue("sweep", {"target": "/srv/x"})
    store.claim_next()
    (_config / "config.json").write_text('{"secret_patterns": ["("]}')
    finished = store.finish(job.id, state="succeeded", result={"echo": FAKE["aws"]})
    assert finished.state == "succeeded"
    assert FAKE["aws"] not in _sqlite_dump(daemon.queue_path(str(palace)))


def test_a_tunnel_label_holds_no_secret(tmp_path, monkeypatch):
    from mempalace import palace_graph

    tunnel_file = tmp_path / "tunnels.json"
    monkeypatch.setattr(palace_graph, "_get_tunnel_file", lambda *a, **kw: str(tunnel_file))
    monkeypatch.setattr(palace_graph, "_legacy_tunnel_file", lambda: str(tmp_path / "legacy.json"))
    palace_graph.create_tunnel("wa", "r1", "wb", "r1", label=f"uses {FAKE['github']}", kind="topic")
    text = tunnel_file.read_text()
    assert FAKE["github"] not in text and "[redacted github hmac:" in text


def test_a_path_key_keeps_a_token_shaped_folder_even_with_spaces():
    from mempalace.redact_gates import LOOKUP_KEYS, PATH_KEYS, redact_value

    assert PATH_KEYS <= LOOKUP_KEYS
    folder = "/home/user/My Work/Ab12Cd34Ef56Gh78Ij90Kl"
    value = {"source": folder, "files": [folder + "/a b.md"]}
    assert redact_value(value) is value
    leaked = {"dir": f"/tmp/{FAKE['github']}/x y"}
    assert FAKE["github"] not in repr(redact_value(leaked))
