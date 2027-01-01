"""The functions every answer passes, with the switch of the personal list on."""

from __future__ import annotations

import json
import random
import string
from types import SimpleNamespace

import pytest

from mempalace import mcp_session, output_filter, paths, redact, redact_gates as gates
from mempalace.personal import entries, palace_record
from mempalace.tool_capabilities import READ_TOOLS, TOOL_CAPABILITIES

OTHER_TOOLS = sorted(set(TOOL_CAPABILITIES) - READ_TOOLS)

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "HOST_1": ("harbour-box",),
    "PERSON_2": (),
    "USER_1": ("=zoeuser",),
}
_rng = random.Random(20270101)
TOKEN = "gh" + "p_" + "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(36))


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, home, palace = tmp_path / "config", tmp_path / "home" / "zoeuser", tmp_path / "palace"
    for made in (folder, home, palace):
        made.mkdir(parents=True)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    for name in ("MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS"):
        monkeypatch.delenv(name, raising=False)
    entries.save(LIST)
    return SimpleNamespace(list=folder / "personal.json", home=home, palace=palace, all=tmp_path)


@pytest.fixture
def off(monkeypatch):
    monkeypatch.delenv("MEMPALACE_REDACT_PERSONAL")


def _pieces(value, n):
    return {value[i : i + n] for i in range(len(value) - n + 1)}


def _left(text):
    """The pieces of a secret or of a name in ``text``."""
    pieces = _pieces(TOKEN, 8) | _pieces("Kostas", 3) | _pieces("Vren", 3) | _pieces("zoeuser", 3)
    return sorted(piece for piece in pieces if piece in text)


# ── What is shown ────────────────────────────────────────────────────────


def test_an_answer_has_neither_secrets_nor_names(cfg):
    given = {"wing": "kostas", "text": f"Kostas Vren has {TOKEN} in {cfg.home}/shop"}
    with gates.counting_hidden() as hidden:
        out = gates.output_value(given)
    assert out["wing"] == "[PERSON_1.2]"
    assert out["text"].startswith("[PERSON_1] has [redacted") and out["text"].endswith(" in ~/shop")
    assert (hidden.count, hidden.personal) == (1, 3)


def test_with_the_switch_off_only_secrets_are_hidden(off, cfg):
    given = {"wing": "kostas", "text": f"Kostas Vren has {TOKEN} in {cfg.home}/shop"}
    with gates.counting_hidden() as hidden:
        out = gates.output_value(given)
    assert out["wing"] == "kostas" and out["text"].startswith("Kostas Vren has [redacted")
    assert (hidden.count, hidden.personal) == (1, 0)
    for text in ("by Kost", "by Kostas Vren, and so on"):
        assert gates.output_piece(text) is text
        assert gates.output_preview(text, 7, piece=True) == "by Kost"
        assert gates.output_excerpt(text, 10, piece=True) == text[: 7 if len(text) > 10 else 10] + (
            "..." if len(text) > 10 else ""
        )
        assert gates.output_tail(text, 5) == text[-5:]


def test_with_the_output_filter_off_nothing_is_hidden(monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_OUTPUT", "0")
    text = f"Kostas {TOKEN}"
    assert gates.output_value(text) is text and gates.output_piece(text) is text
    assert gates.output_preview(text, 3, piece=True) == "Kos"
    assert gates.output_tail("by Kostas", 3) == "tas"
    gates.check_output()


def test_nothing_to_hide_is_the_same_object():
    given = {"wing": "shop", "text": "a plain note"}
    with gates.counting_hidden() as hidden:
        assert gates.output_value(given) is given
    assert hidden.personal == hidden.count == 0


def test_for_another_machine_of_the_user_only_secrets_are_hidden():
    given = {"url": "http://harbour-box:8765", "key": TOKEN}
    out = gates.output_value(given, personal=False)
    assert out["url"] == given["url"] and TOKEN not in json.dumps(out)


def test_a_second_pass_changes_nothing(cfg):
    once = gates.output_value({"text": f"Kostas Vren has {TOKEN} in {cfg.home}/shop"})
    with gates.counting_hidden() as hidden:
        assert gates.output_value(once) is once
    assert hidden.personal == hidden.count == 0


TEXTS = [
    f"then Kostas Vren wrote DB_TOKEN={TOKEN} for zoeuser, and Kostas left",
    f"Kostas:{TOKEN}:zoeuser at redis://zoeuser:{TOKEN}@harbour-box/shop, by Kostas Vren",
    f"{TOKEN} Kostas Vren {TOKEN}",
    f"[PERSON_1] [redacted token] Kostas {TOKEN} [PERSON_1.2] zoeuser",
]


@pytest.mark.parametrize("text", TEXTS, ids=range(len(TEXTS)))
@pytest.mark.parametrize("more", ["", " and the lantern" * 300], ids=["alone", "long"])
def test_every_cut_hides_a_secret_and_a_name_whole(text, more):
    """A name must not be taken out before the secrets are read: a part of one matches no rule."""
    whole = gates.output_value(text)
    for length in range(len(text) + 1):
        first = gates.output_preview(text + more, length)
        if length < len(text + more):  # all of it is read with the rest of the answer
            assert _left(first) == [], length
            assert whole.startswith(first) or more, length
        last = gates.output_tail(f"{more} {text}", length)
        if length < len(text + more):
            assert _left(last) == [], length
        excerpt = gates.output_excerpt(text + more, length + 3)
        assert _left(excerpt) == [], length


def test_what_a_preview_hides_is_counted_apart():
    with gates.counting_hidden() as hidden:
        gates.output_preview(f"Kostas Vren {TOKEN} Kostas", 20)
        assert (hidden.count, hidden.personal) == (1, 1)
        gates.output_tail(f"Kostas Vren {TOKEN} Kostas", 3)
    assert (hidden.count, hidden.personal) == (1, 2)


def test_a_piece_has_no_part_of_a_name_at_its_edges():
    text = f"tas Vren lit it with {TOKEN}, said Kost"
    out = gates.output_piece(text)
    assert out.startswith("[PERSON_1] lit it with [redacted") and out.endswith("said [PERSON_1]")
    assert gates.output_preview(text, 12, piece=True) == "[PERSON_1] lit"
    assert gates.output_preview(text, 500, piece=True) == out
    assert gates.output_excerpt(text, 500, piece=True) == out
    assert gates.output_excerpt(text, 12, piece=True) == "[PERSON_1] ..."
    assert gates.output_preview("so said Kost", 500) == "so said Kost"


def test_what_a_model_reads_has_none_either():
    assert gates.without_names("tas Vren hangs it", piece=True) == "[PERSON_1] hangs it"
    assert gates.without_names("tas Vren hangs it", 5, piece=True) == "[PERSON_1]"
    assert gates.without_names("by Kostas Vren", 6) == "by [PERSON_1]"


def test_what_a_block_hid_counts_around_it_when_it_says_so():
    for outside_too in (True, False):
        with gates.counting_hidden() as around:
            with gates.counting_hidden(outside_too) as inside:
                gates.output_value("Kostas")
        assert (inside.personal, around.personal) == (1, int(outside_too))


def test_the_end_of_what_a_command_printed_is_read_as_such():
    text = "the lantern hangs " * 9 + "in wing ZoeUser_notes"
    assert gates.output_tail(text, len("ZoeUser_notes")) == "[USER_1]_notes"
    assert gates.output_tail("the lantern hangs " * 9 + "said ZoeUser", 7) == "ZoeUser"


def test_an_empty_piece_is_nothing_to_read(cfg):
    cfg.list.write_text("{")
    assert gates.output_piece("") == ""


# ── A list that cannot be used ───────────────────────────────────────────

SHOWS = {
    "value": lambda: gates.output_value({"text": "a note"}),
    "preview": lambda: gates.output_preview("a note of some length", 6),
    "excerpt": lambda: gates.output_excerpt("a note of some length", 6),
    "tail": lambda: gates.output_tail("a note of some length", 6),
    "piece": lambda: gates.output_piece("a note"),
    "check": gates.check_output,
}


def _damaged(cfg):
    cfg.list.write_text('{"PERSON_1": ["Kostas Vren",]}')


def _lost(cfg):
    palace_record.remember(str(cfg.palace), LIST)
    cfg.list.unlink()


def _short(cfg):
    palace_record.remember(str(cfg.palace), LIST)
    entries.save({"PERSON_1": ("Kostas Vren",)})


@pytest.mark.parametrize("show", SHOWS)
@pytest.mark.parametrize(
    "harm, said",
    [
        (_damaged, "the personal list ALL/config/personal.json is not JSON (line 1)"),
        (_lost, "with a personal list of 4 entries, and there is none at"),
        (_short, "with a personal list of 4 entries, and this one has 1"),
    ],
)
def test_without_the_list_no_stored_text_is_shown(cfg, show, harm, said):
    harm(cfg)
    with pytest.raises(redact.SecretPatternsUnavailable) as stopped:
        SHOWS[show]()
    why = redact.why_unavailable(stopped.value)
    assert said.replace("ALL", str(cfg.all)) in why
    assert "Kostas" not in why and "secret redaction" not in why
    # A damaged list can quote a name in the error that JSON raises.
    assert stopped.value.__cause__ is None and stopped.value.__context__ is None


@pytest.mark.parametrize("harm", [_damaged, _lost, _short])
def test_with_the_switch_off_the_list_is_not_asked_for(cfg, off, harm):
    harm(cfg)
    for show in SHOWS.values():
        show()


@pytest.mark.parametrize("harm", [_damaged, _lost, _short])
def test_what_is_written_is_stored_all_the_same(cfg, harm):
    harm(cfg)
    given = {"wing": "shop", "content": "by Kostas Vren"}
    assert gates.redact_tool_arguments("mempalace_add_drawer", given) == given
    assert gates.redact_documents(["by Kostas"]) == ["by Kostas"]


def test_an_installation_that_never_had_a_list_hides_the_home_folder(cfg):
    cfg.list.unlink()
    assert gates.output_value(f"{cfg.home}/a by Kostas") == "~/a by Kostas"


def test_a_list_that_changed_counts_at_once(cfg):
    assert gates.output_value("by Zoe") == "by Zoe"
    entries.save({**LIST, "PERSON_3": ("Zoe",)})
    assert gates.output_value("by Zoe") == "by [PERSON_3]"


def test_a_home_folder_that_changed_counts_at_once(cfg, monkeypatch):
    assert gates.output_value("/home/other/a") == "/home/other/a"
    monkeypatch.setenv("HOME", "/home/other")
    monkeypatch.setenv("USERPROFILE", "/home/other")
    assert gates.output_value("/home/other/a") == "~/a"


# ── What the palace remembers ────────────────────────────────────────────


def test_a_home_folder_with_two_names_is_hidden_by_both(cfg, monkeypatch):
    link = cfg.all / "link"
    try:
        link.symlink_to(cfg.home)
    except OSError:
        pytest.skip("no symbolic links here")
    monkeypatch.setenv("HOME", str(link))
    monkeypatch.setenv("USERPROFILE", str(link))
    assert gates.output_value(f"{link}/a and {cfg.home.resolve()}/b") == "~/a and ~/b"


def test_the_root_is_no_home_folder(monkeypatch):
    monkeypatch.setenv("HOME", "/")
    monkeypatch.setenv("USERPROFILE", "/")
    assert paths.home_folders() == ()
    assert gates.output_value("/srv/a") == "/srv/a"


def test_a_palace_that_was_shown_with_a_list_remembers_it(cfg):
    assert palace_record.entries_seen(str(cfg.palace)) == 0
    gates.output_value("a note")
    assert palace_record.entries_seen(str(cfg.palace)) == 4


def test_with_the_switch_off_it_is_told_nothing(cfg, off):
    gates.output_value("a note")
    assert palace_record.entries_seen(str(cfg.palace)) == 0


def test_a_palace_that_was_named_otherwise_than_in_the_settings_counts(cfg, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    palace_record.remember(str(other), {**LIST, "PERSON_3": ("Zoe",)})
    gates.output_value("a note")
    palace_record.given(str(other))
    with pytest.raises(redact.SecretPatternsUnavailable, match="5 entries"):
        gates.output_value("a note")


def test_a_palace_that_cannot_be_written_is_shown(cfg, monkeypatch):
    def refuse(*args):
        raise PermissionError("read-only")

    monkeypatch.setattr(palace_record, "remember", refuse)
    assert gates.output_value("by Kostas") == "by [PERSON_1.2]"


# ── A stand-in in what is written ────────────────────────────────────────


@pytest.mark.parametrize(
    "value, found",
    [
        ("ask [PERSON_1]", "[PERSON_1]"),
        ("ask\n[PERSON_1.2], then", "[PERSON_1.2]"),
        ({"items": [{"content": "a"}, {"content": "on [HOST_1]"}]}, "[HOST_1]"),
        ({"metadata": {"by [USER_1]": 1}}, "[USER_1]"),
        (("a", ["[PERSON_2]"]), "[PERSON_2]"),
        ("ask [PERSON_9]", None),  # nobody was shown so
        ("write [PERSON_n] or PERSON_1", None),
        ("[1] and [x] and [redacted token]", None),
        ({"n": 3, "none": None}, None),
    ],
)
def test_a_stand_in_is_found_in_what_is_written(value, found):
    assert gates.stand_in_in(value) == found


def test_any_stand_in_counts_when_the_list_cannot_say(cfg):
    _damaged(cfg)
    assert gates.stand_in_in("ask [PERSON_9]") == "[PERSON_9]"
    cfg.list.unlink()
    assert gates.stand_in_in("ask [PERSON_9]") == "[PERSON_9]"


def test_with_the_switch_off_a_stand_in_is_a_text(off):
    assert gates.stand_in_in("ask [PERSON_1]") is None


# ── A write that holds one is refused ────────────────────────────────────


def _call(name, arguments, door=None):
    from mempalace import mcp_server

    params = {"name": name, "arguments": arguments}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    return (door or mcp_server.handle_request)(request)


ARGUMENTS = {"wing": "shop", "room": "general", "content": "ask [PERSON_1] first"}


def test_a_tool_that_writes_refuses_a_stand_in():
    answer = _call("mempalace_add_drawer", ARGUMENTS)
    assert "[PERSON_1] stands for a value" in answer["error"]["message"]
    assert "nothing was stored" in answer["error"]["message"]


@pytest.mark.parametrize("tool", OTHER_TOOLS)
def test_every_tool_that_does_not_only_read_refuses_it(tool):
    from mempalace.mcp_server import ToolArgumentError, validate_tool_arguments

    with pytest.raises(ToolArgumentError, match="stands for a value"):
        validate_tool_arguments(tool, {"a name of no argument": {"deep": ["by [HOST_1]"]}})


@pytest.mark.parametrize("tool", sorted(READ_TOOLS))
def test_a_tool_that_reads_takes_it(tool):
    from mempalace.mcp_server import validate_tool_arguments

    given = {"a name of no argument": "by [HOST_1]"}
    assert validate_tool_arguments(tool, given) == given


def test_the_refusal_is_read_also_when_the_list_cannot_be_used(cfg):
    """All that an answer says is held back then, and the agent would not know what to change."""
    _damaged(cfg)
    answer = _call("mempalace_add_drawer", ARGUMENTS)
    assert "[PERSON_1] stands for a value" in answer["error"]["message"]
    request = {"id": 1, "method": "tools/call"}
    request["params"] = {"name": "mempalace_add_drawer", "arguments": ARGUMENTS}
    answer = output_filter.answer(request, mcp_session.refusal)  # of a session with a hub
    assert "[PERSON_1] stands for a value" in answer["error"]["message"]


@pytest.mark.parametrize(
    "answer, became",
    [
        ({"ok": True}, "ran"),
        ([1], "ran"),
        ({"success": False}, "failed"),
        ({"error": "no such drawer"}, "failed"),
    ],
)
def test_what_is_said_of_an_answer_that_is_not_shown(answer, became):
    assert output_filter.not_shown(answer, "why").startswith(f"why; the call {became}, ")


@pytest.mark.parametrize(
    "tool, arguments, became",
    [
        ("mempalace_hook_settings", {}, "ran, but its answer is not shown"),
        ("mempalace_delete_drawer", {"drawer_id": "none"}, "failed, and its answer is not shown"),
    ],
)
def test_with_a_list_that_cannot_be_used_a_write_still_runs_and_says_so(
    cfg, tool, arguments, became
):
    """What was said is not to be lost, and one that "may have run" would be made again."""
    _damaged(cfg)
    said = _call(tool, arguments)["error"]["message"]
    assert f"is not JSON (line 1); the call {became}" in said


def test_with_the_switch_off_it_is_stored(off):
    from mempalace.mcp_server import validate_tool_arguments

    assert validate_tool_arguments("mempalace_add_drawer", ARGUMENTS) == ARGUMENTS


def test_it_is_not_sent_to_a_hub_either():
    """A hub can have its switch off, or be older."""
    from mempalace.hub_client import HubIdentityError, _redact_request

    def request(name):
        return {"id": 1, "method": "tools/call", "params": {"name": name, "arguments": ARGUMENTS}}

    with pytest.raises(HubIdentityError, match="stands for a value"):
        _redact_request(request("mempalace_add_drawer"))
    assert _redact_request(request("mempalace_search")) == request("mempalace_search")
    refused = mcp_session.refusal(request("mempalace_add_drawer"))
    assert "stands for a value" in refused["error"]["message"] and refused["id"] == 1
    assert mcp_session.refusal(request("mempalace_search")) is None


def test_the_light_server_refuses_it():
    from mempalace import mcp_light_server as light

    call = {"action": "add_drawer", **ARGUMENTS}
    answer = _call("palace_exec", call, light.dispatch_light_stdio_request)
    assert "stands for a value" in json.dumps(answer), answer


def test_nor_does_it_look_for_a_hub_first():
    from mempalace import mcp_light_server as light

    hub = SimpleNamespace(base_url="http://127.0.0.1:1", info={})
    proxy = light._LightHubProxy(hub, "/p")
    proxy._dispatch_to_hub = lambda *_: pytest.fail("the hub was asked")
    answer = _call("palace_exec", {"action": "add_drawer", **ARGUMENTS}, proxy.handle)
    assert "stands for a value" in answer["error"]["message"]
