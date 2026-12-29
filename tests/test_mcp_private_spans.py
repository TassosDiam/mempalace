"""A ``<private>`` span in what an agent stores through the MCP tools is hidden whatever its tags
touch. Secrets are redacted before the tool runs, and a value ends at a blank: with a secret beside
each tag both went with it, and the text between them was stored.

Every value here is random and made at run time.
"""

import inspect
import json
import random
import re
import string

import pytest
from _index_memory import written_files
from _mcp_server_helpers import _patch_mcp_server

from mempalace import hub_client, mcp_server, redact
from mempalace.privacy import hide_private_text, redact_private_text
from mempalace.redact_gates import (
    CONTENT_ARGUMENTS,
    HIDES_PRIVATE_SPANS,
    redact_tool_arguments,
    redact_value,
)

_rng = random.Random(912026)


def _rand(n):
    return "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(n))


FIRST, SECOND = _rand(12), _rand(12)
BOTH = f"--password=<private>{FIRST} hyacinth --token={SECOND}</private> end"
SPANS = {
    "both tags": BOTH,
    "over lines": f"password: <private>{FIRST}\nhyacinth\npassword: {SECOND}</private>\nend",
    "the first": f"--password=<private>{FIRST} hyacinth</private> end",
    "the last": f"a <private>hyacinth --password={SECOND}</private> end",
    "addresses": (
        f"https://u:{FIRST}<private>@h.example hyacinth https://u:{SECOND}</private>@h.example end"
    ),
    "neither": "a <private>the hyacinth</private> end",
}


@pytest.fixture(autouse=True)
def server(monkeypatch, config, kg, tmp_path):
    folder = tmp_path / "config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    for name in ("REDACT_PRIVATE_SPANS", "REDACT_SECRETS"):
        monkeypatch.delenv(f"MEMPALACE_{name}", raising=False)
    _patch_mcp_server(monkeypatch, config, kg)
    monkeypatch.setattr(mcp_server, "_logstream_by_path", {})

    def settings(**values):
        (folder / "config.json").write_text(json.dumps(values))

    yield settings
    for stream in mcp_server._logstream_by_path.values():
        stream.close()


def _run(name, **arguments):
    params = {"name": name, "arguments": arguments}
    answer = mcp_server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    )
    assert "error" not in answer, answer
    result = json.loads(answer["result"]["content"][0]["text"])
    assert result.get("success", True), result
    return result


def _stored(*folders):
    """Every byte of the palace, the graph and the logs."""
    return b"".join(p.read_bytes() for p in written_files(*folders))


# What each tool that stores text is given, with TEXT for the span.
CALLS = {
    "mempalace_add_drawer": lambda t: {"wing": "w", "room": "r", "content": t},
    "mempalace_checkpoint": lambda t: {
        "items": [{"wing": "w", "room": "r", "content": f"one {t}"}],
        "diary": {"agent_name": "a", "entry": f"two {t}"},
    },
    "mempalace_diary_write": lambda t: {"agent_name": "a", "entry": t},
    "mempalace_kg_add": lambda t: {"subject": f"s {t}", "predicate": "knows", "object": f"o {t}"},
}


@pytest.mark.parametrize("span", SPANS)
@pytest.mark.parametrize("tool", CALLS)
def test_nothing_between_the_tags_is_stored(tool, span, tmp_path, tmp_dir):
    if tool == "mempalace_kg_add" and "\n" in SPANS[span]:
        pytest.skip("a name has one line")
    _run(tool, **CALLS[tool](SPANS[span]))
    data = _stored(tmp_path, tmp_dir)
    assert redact_private_text(SPANS[span]).encode() in data  # as a file that is mined
    assert not any(text.encode() in data for text in ("hyacinth", FIRST, SECOND))


def test_nor_in_a_drawer_that_is_changed(tmp_path, tmp_dir):
    drawer = _run("mempalace_add_drawer", wing="w", room="r", content="the marigold note")
    _run("mempalace_update_drawer", drawer_id=drawer["drawer_id"], content=BOTH)
    changed = _run("mempalace_get_drawer", drawer_id=drawer["drawer_id"])
    assert changed["content"] == redact_private_text(BOTH)
    assert b"hyacinth" not in _stored(tmp_path, tmp_dir)


def test_a_fact_is_found_changed_and_ended_by_the_text_it_was_given_with(tmp_path, tmp_dir):
    subject = f"s {BOTH}"
    _run("mempalace_kg_add", subject=subject, predicate="knows", object=f"o {BOTH}")
    facts = _run("mempalace_kg_query", entity=subject)["facts"]
    assert len(facts) == 1 and "hyacinth" not in json.dumps(facts)
    assert _run("mempalace_kg_timeline", entity=subject)["count"] == 1
    _run(
        "mempalace_kg_supersede",
        subject=subject,
        predicate="knows",
        old_object=f"o {BOTH}",
        new_object=f"n {BOTH}",
    )
    _run("mempalace_kg_invalidate", subject=subject, predicate="knows", object=f"n {BOTH}")
    facts = _run("mempalace_kg_query", entity=subject)["facts"]
    assert len(facts) == 2 and not any(fact["current"] for fact in facts)
    assert b"hyacinth" not in _stored(tmp_path, tmp_dir)


# ── Before the call leaves this process ──────────────────────────────────


@pytest.mark.parametrize("span", SPANS)
def test_a_hub_and_the_queue_of_the_daemon_hear_nothing_of_it(span):
    """Both get the arguments of the call, before the tool that hides spans has run."""
    for tool, arguments in CALLS.items():
        given = arguments(SPANS[span])
        sent = hub_client._redact_request(
            {"method": "tools/call", "params": {"name": tool, "arguments": given}}
        )
        checked = mcp_server.validate_tool_arguments(tool, given)
        for text in (json.dumps(sent), json.dumps(checked)):
            assert "hyacinth" not in text and "end" in text
        assert "hyacinth" in json.dumps(given)  # the caller's own is not changed


# ── One pass each ────────────────────────────────────────────────────────


def test_hiding_the_spans_leaves_the_secrets_to_the_gate(monkeypatch):
    """The gate reads a value by its key after it, and then once more beside the other fields: a
    long one by a stand-in there, so the text of a drawer goes through the detector once."""
    secret = f"password={SECOND}"
    assert hide_private_text(f"<private>{FIRST}</private> {secret}") == f"[private] {secret}"
    read = []
    for name in ("redact", "redact_fields"):
        monkeypatch.setattr(redact, name, lambda text, **_: read.append(text) or text)
    assert redact_private_text(f"<private>{FIRST}</private> {secret}") == f"[private] {secret}"
    redact_tool_arguments("mempalace_add_drawer", {"content": f"<private>{FIRST}</private> x"})
    assert read == [f"[private] {secret}", "[private] x", '{\n "content": "[private] x"\n}']
    read.clear()
    redact_tool_arguments("mempalace_add_drawer", {"content": f"<private>a</private> {'x ' * 200}"})
    assert read == [f"[private] {'x ' * 200}", '{\n "content": "text-1"\n}']
    read.clear()  # and a record in a list only beside its own fields
    redact_value(given := {"results": [{"text": "a"}, {"text": "b"}]})
    assert read[-3:] == ['{\n "results": [\n  null,\n  null\n ]\n}'] + [
        f'{{\n "text": "{entry["text"]}"\n}}' for entry in given["results"]
    ]


# ── What stays as it was ─────────────────────────────────────────────────


@pytest.mark.parametrize("tool", sorted(HIDES_PRIVATE_SPANS))
def test_with_the_spans_switched_off_only_secrets_go(tool, server):
    server(redact_private_spans=False)
    (out,) = redact_tool_arguments(tool, {"content": BOTH}).values()
    assert "hyacinth" in out and FIRST not in out and SECOND not in out


def test_with_secrets_switched_off_the_tool_hides_the_spans(server, tmp_path, tmp_dir):
    server(redact_secrets=False)
    given = {"wing": "w", "room": "r", "content": BOTH}
    assert redact_tool_arguments("mempalace_add_drawer", given) is given
    _run("mempalace_add_drawer", **given)
    data = _stored(tmp_path, tmp_dir)
    assert b"hyacinth" not in data and b"--password=[private] end" in data


def test_a_patch_and_a_message_to_an_agent_keep_the_tags(tmp_path, tmp_dir):
    """Code can hold the tag, and a patch without its lines does not apply."""
    text = "+ <private>the hyacinth</private>\n"
    _run("mempalace_artifact_put", kind="patch", content=text, created_by="a")
    assert text.strip().encode() in _stored(tmp_path, tmp_dir)
    for tool in set(mcp_server.TOOLS) - HIDES_PRIVATE_SPANS:
        given = {key: text for key in CONTENT_ARGUMENTS}
        assert redact_tool_arguments(tool, given) is given


def test_a_name_or_a_path_is_not_read_for_spans():
    given = {"wing": "<private>w</private>", "source_file": "/w/<private>/a</private>"}
    assert redact_tool_arguments("mempalace_add_drawer", given) is given


def test_a_tag_that_is_only_named_stays(tmp_path, tmp_dir):
    content = "How the `<private>` tag works, in a note about periwinkles."
    _run("mempalace_add_drawer", wing="w", room="r", content=content)
    assert content.encode() in _stored(tmp_path, tmp_dir)


def test_every_tool_that_hides_spans_is_listed():
    """A tool hides them itself, or the graph does for the tools that ask it for a fact."""
    hides = {
        name
        for name, tool in mcp_server.TOOLS.items()
        if re.search(r"redact_private_text|_call_kg\(", inspect.getsource(tool["handler"]))
    }
    takes_no_text, calls_the_others = {"mempalace_kg_stats"}, {"mempalace_checkpoint"}
    assert hides - takes_no_text == HIDES_PRIVATE_SPANS - calls_the_others
