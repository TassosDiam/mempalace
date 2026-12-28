"""What the plugins give a model or a panel holds no secret, also from a palace that was filled
before the gates of the stores. They read it past the answers of the server.
"""
# ruff: noqa: F811  (the fixtures of the old palace)

import importlib.util
import io
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from _old_palace import (  # noqa: F401  (the fixtures too)
    BROKEN,
    KINDS,
    WORDS,
    _call,
    old,
    server,
    settings,
)

from mempalace import redact

REPO = Path(__file__).resolve().parents[1]
CAUSE = "ecret redaction is unavailable"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── Hermes ───────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def hermes():
    """The provider as Hermes loads it: by the path of its file."""
    with pytest.MonkeyPatch.context() as mp:
        host = types.ModuleType("agent.memory_provider")
        host.MemoryProvider = type("MemoryProvider", (), {})
        mp.setitem(sys.modules, "agent", types.ModuleType("agent"))
        mp.setitem(sys.modules, "agent.memory_provider", host)
        path = REPO / "mempalace" / "integrations" / "hermes" / "__init__.py"
        yield _load("hermes_output_filter", path)


@pytest.fixture
def start(hermes, server, tmp_path, monkeypatch):
    """Starts a provider on the old palace, with an identity and a diary from before the drawers."""
    planted, started = server.planted, []
    identity = tmp_path / "identity.md"
    identity.write_text("I am Atlas.\n" + planted.text("hermes identity", "password"))
    diary = server.folder / "diary.jsonl"
    entries = [{"ts": "2026-01-01", "entry": planted.body("diary.jsonl", k)} for k in KINDS]
    diary.write_text("".join(json.dumps(entry) + "\n" for entry in entries))

    def go(**config):
        config = {"identity_path": str(identity), **config}
        home = tmp_path / f"hermes-{len(started)}"
        home.mkdir()
        (home / "mempalace.json").write_text(
            json.dumps({"palace_path": str(server.folder / "palace"), **config})
        )
        provider = hermes.MempalaceProvider()
        started.append(provider)
        provider.initialize("s1", hermes_home=str(home))
        assert provider._wake_up_done.wait(30)
        return provider

    yield go
    for provider in started:
        provider.shutdown()
    diary.unlink()


# What each tool is asked, so that its answer has stored text in it when it returns any.
TOLD = {
    "mempalace_search": [{"query": "harbour lantern", "n_results": 50}],
    "mempalace_status": [{}],
    "mempalace_list_wings": [{}],
    "mempalace_list_rooms": [{"wing": "shop"}],
    "mempalace_kg_query": [
        {"entity": f"{name}-{kind}"} for kind in KINDS for name in ("service", "shop")
    ],
    "mempalace_kg_timeline": [{}],
    "mempalace_diary_read": [{"n": 50}],
    "mempalace_list_drawers": [{"limit": 100}],
    "mempalace_get_drawer": [{"drawer_id": kind} for kind in (*KINDS, "path")],
    "mempalace_check_duplicate": [{"content": WORDS, "threshold": 0.0}],
    "mempalace_get_taxonomy": [{}],
    "mempalace_traverse": [{"start_room": f"room-{kind}"} for kind in KINDS],
    "mempalace_graph_stats": [{}],
    "mempalace_find_tunnels": [{}],
    "mempalace_list_tunnels": [{}],
    "mempalace_follow_tunnels": [{"wing": "other", "room": f"door-{kind}"} for kind in KINDS],
}
# These answer with what they were given a moment ago, counts, or fixed text.
TELL_NONE = {
    "mempalace_kg_add",
    "mempalace_kg_invalidate",
    "mempalace_kg_stats",
    "mempalace_diary_write",
    "mempalace_add_drawer",
    "mempalace_update_drawer",
    "mempalace_delete_drawer",
    "mempalace_get_aaak_spec",
    "mempalace_create_tunnel",
    "mempalace_delete_tunnel",
    "mempalace_memories_filed_away",
}


def _ask(provider, old, tool):
    said = ""
    for arguments in TOLD[tool]:
        arguments = {
            name: old.ids[value] if name == "drawer_id" else value
            for name, value in arguments.items()
        }
        answer = provider.handle_tool_call(tool, arguments)
        assert isinstance(json.loads(answer), (dict, list))
        said += answer
    return said


def test_every_tool_of_hermes_is_declared(hermes):
    names = [schema["name"] for schema in hermes.TOOL_SCHEMAS]
    assert len(names) > 20 and set(names) == set(TOLD) | TELL_NONE
    assert not set(TOLD) & TELL_NONE


def test_no_tool_of_hermes_shows_a_secret(start, server):
    provider = start()
    for tool in TOLD:
        said = _ask(provider, server, tool)
        assert '"error"' not in said, (tool, said[:200])
        assert (tool, server.planted.left_in(said)) == (tool, [])


def test_the_same_tools_show_them_with_the_filter_off(start, server, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    provider = start()
    for tool in TOLD:
        assert server.planted.left_in(_ask(provider, server, tool)), tool


def test_what_hermes_puts_in_the_prompt_has_no_secret(start, server, monkeypatch):
    def prompt(provider):
        return {
            "prompt": provider.system_prompt_block(),
            "recall": provider.prefetch("the harbour lantern was moved near the old bridge"),
        }

    config = {"n_prefetch": 20}
    shown = {wing: prompt(start(wing=wing, **config)) for wing in ("", "shop")}
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    for wing, parts in shown.items():
        raw = prompt(start(wing=wing, **config))
        for part, text in parts.items():
            assert server.planted.left_in(text) == [], (wing, part)
            assert "[redacted" in text, (wing, part)
            assert server.planted.left_in(raw[part]), (wing, part)
        assert "I am Atlas." in parts["prompt"] and "ESSENTIAL STORY" in parts["prompt"]


def test_an_error_of_a_hermes_tool_has_no_secret(start, server, hermes, monkeypatch):
    secret = server.planted.text("error", "password")

    def fails(*_args, **_kwargs):
        raise ValueError(f"cannot read {secret}")

    monkeypatch.setattr(hermes, "search_memories", fails)
    provider = start()
    said = json.loads(provider.handle_tool_call("mempalace_search", {"query": "x"}))["error"]
    assert said.startswith("mempalace_search failed: cannot read DB_PASSWORD=[redacted")
    assert server.planted.left_in(said) == []


def test_a_hermes_answer_that_is_not_json_is_an_error(start, hermes, monkeypatch):
    provider = start()
    monkeypatch.setattr(provider, "_tool_kg_stats", lambda: {"when": object()})
    said = json.loads(provider.handle_tool_call("mempalace_kg_stats", {}))
    assert said == {"error": "mempalace_kg_stats failed: TypeError"}


@pytest.mark.parametrize("gates", ["1", "0"])
@pytest.mark.parametrize("setting", BROKEN)
def test_hermes_says_why_when_the_detector_does_not_run(
    start, server, settings, monkeypatch, setting, gates
):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", gates)
    settings(**BROKEN[setting])
    provider = start()
    pattern = BROKEN["secret_patterns"]["secret_patterns"][0]
    block = provider.system_prompt_block()
    recall = provider.prefetch("harbour lantern")
    for text in (block, recall):
        assert CAUSE in text and "\n- " not in text and "Atlas" not in text
        assert len(text) < 600
    for tool in TOLD:
        said = _ask(provider, server, tool)
        assert CAUSE in said and server.planted.left_in(said) == [], tool
        assert "lantern" not in said and pattern not in said, tool
        if tool == "mempalace_status":
            said = json.loads(said)
            assert said["total_drawers"] > 10 and said["wings"] >= 3
            assert not any(isinstance(value, (dict, list)) for value in said.values())
            assert "palace_path" not in said
    assert pattern not in block + recall


@pytest.mark.parametrize("palace", ["the old", "an empty"])
def test_hermes_says_why_also_with_no_identity(start, server, settings, tmp_path, palace):
    settings(**BROKEN["secret_shapes"])
    path = str(server.folder / "palace" if palace == "the old" else tmp_path / "empty")
    block = start(identity_path=str(tmp_path / "none.md"), palace_path=path).system_prompt_block()
    assert CAUSE in block and "L1" not in block


# ── The panel of Antigravity ─────────────────────────────────────────────


class OldHub:
    """A hub of a version that has no filter of its own."""

    pid, capabilities = 4242, ["list_drawers_recent"]
    info = {"pid": 4242, "capabilities": capabilities, "search_config_fingerprint": "fp"}

    def __init__(self):
        self.asked = []

    def call_tool(self, name, arguments, *, timeout=30.0):
        self.asked.append(name)
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("MEMPALACE_REDACT_OUTPUT", "0")
            return _call(name, arguments)


@pytest.fixture
def panel(server, tmp_path, monkeypatch):
    """Asks the bridge as the panel does, a line of JSON for each request."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    path = REPO / "plugins" / "mempalace" / "sidecars" / "palace" / "bridge.py"
    bridge = _load("bridge_output_filter", path)
    monkeypatch.setattr(bridge, "_init_stdio", lambda: None)
    monkeypatch.setattr(bridge, "_discover_hub", lambda *_: None)

    def ask(action, **params):
        out = io.StringIO()
        monkeypatch.setattr(bridge, "_OUT", out)
        request = json.dumps({"id": 7, "action": action, "params": params})
        monkeypatch.setattr(sys, "stdin", io.StringIO(request + "\n"))
        bridge.main()
        ready, answer = out.getvalue().splitlines()
        assert json.loads(ready)["type"] == "ready"
        assert json.loads(answer)["id"] == 7
        return answer

    ask.bridge = bridge
    return ask


SEEN = {
    "overview": [{}],
    "search": [
        {"query": "harbour lantern", "limit": 50},
        {"query": "harbour lantern", "limit": 50, "candidate_strategy": "lexical"},
    ],
    "drawers": [{"limit": 100}, {"limit": 100, "sort": "storage", "wing": "shop"}],
    "drawer": [{"drawer_id": kind} for kind in (*KINDS, "path")],
    "tunnels": [{}, *({"start_room": f"room-{kind}"} for kind in KINDS)],
    "kg": [{}, *({"entity": f"service-{kind}"} for kind in KINDS)],
    "events": [{"limit": 100}, {"limit": 100, "preview": True}],
    "artifact": [{"artifact_id": f"artifact {kind}"} for kind in KINDS],
    "diary": [{}, {"agent_name": "claude"}],
}


def _look(panel, old, action):
    said = ""
    for params in SEEN[action]:
        params = {
            name: old.ids[value] if name in ("drawer_id", "artifact_id") else value
            for name, value in params.items()
        }
        said += panel(action, **params)
    return said


def test_every_action_of_the_panel_is_declared(panel):
    assert set(panel.bridge._HANDLERS) == set(SEEN) | {"ping", "unload"}


@pytest.mark.parametrize("through", ["its own", "an old hub"])
@pytest.mark.parametrize("action", SEEN)
def test_no_action_of_the_panel_shows_a_secret(panel, server, monkeypatch, action, through):
    hub = OldHub()
    if through == "an old hub":
        monkeypatch.setattr(panel.bridge, "_discover_hub", lambda *_: hub)
    said = _look(panel, server, action)
    assert '"ok": true' in said and '"ok": false' not in said
    left = server.planted.left_in(said)
    if hub.asked and action in ("overview", "events"):
        # Such a hub cuts the previews of events before anything here sees them, and half a value
        # is what no rule knows. Only its own filter can hide that.
        left = [field for field in left if not field.startswith("event.body")]
    assert left == []
    assert bool(hub.asked) == (through == "an old hub")
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    assert server.planted.left_in(_look(panel, server, action))


def test_an_error_of_the_panel_has_no_secret(panel, server, monkeypatch):
    secret = server.planted.text("error", "password")

    def fails(_params):
        raise ValueError(f"cannot read {secret}")

    monkeypatch.setitem(panel.bridge._HANDLERS, "kg", fails)
    said = panel("kg")
    assert server.planted.left_in(said) == []
    assert json.loads(said)["error"].startswith("cannot read DB_PASSWORD=[redacted")
    assert "Traceback" in json.loads(said)["traceback"]


@pytest.mark.parametrize("setting", BROKEN)
@pytest.mark.parametrize("action", SEEN)
def test_the_panel_says_why_when_the_detector_does_not_run(
    panel, server, settings, action, setting
):
    settings(**BROKEN[setting])
    for line in _look(panel, server, action).replace("}{", "}\n{").splitlines():
        said = json.loads(line)
        assert set(said) == {"id", "ok", "error"} and said["ok"] is False
        assert CAUSE in said["error"]
        assert BROKEN["secret_patterns"]["secret_patterns"][0] not in line


def test_the_panel_runs_on_an_older_mempalace(panel, monkeypatch):
    """The files of the plugin are copied: they can be newer than the package."""
    older = SimpleNamespace(SecretPatternsUnavailable=redact.SecretPatternsUnavailable)
    monkeypatch.setitem(sys.modules, "mempalace.redact", older)
    assert json.loads(panel("ping"))["ok"] is True
