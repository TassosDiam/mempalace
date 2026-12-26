"""Tests for ``<private>…</private>`` span redaction across ingestion paths (#3089)."""

from __future__ import annotations

import io
import json
import time
from functools import partial
from pathlib import Path
from unittest.mock import patch

import pytest

import mempalace.hooks_cli as hooks_cli
import mempalace.mcp_server as mcp_server
import mempalace.privacy as privacy
from mempalace.config import MempalaceConfig
from mempalace.convo_miner import file_conversation_exchange, mine_convos
from mempalace.diary_ingest import ingest_diaries
from mempalace.format_miner import ExtractionStatus, mine_formats
from mempalace.knowledge_graph import KnowledgeGraph
from mempalace.miner import add_drawer as miner_add_drawer, mine as mine_project
from mempalace.palace import get_collection
from mempalace.privacy import PRIVATE_MARKER, redact_private_spans
from mempalace.sources.base import DrawerRecord
from mempalace.sources.context import PalaceContext
from mempalace.sweeper import sweep


def _write_claude_jsonl(path: Path, messages: list[tuple[str, str]]) -> None:
    """Write a minimal Claude Code JSONL transcript."""
    lines = []
    for idx, (role, content) in enumerate(messages):
        lines.append(
            json.dumps(
                {
                    "type": role,
                    "uuid": f"msg-{idx}",
                    "sessionId": "sess-privacy-1",
                    "timestamp": f"2026-11-30T10:00:0{idx}Z",
                    "message": {"role": role, "content": content},
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ── Pure redactor unit tests ────────────────────────────────────────────────


class TestRedactPrivateSpans:
    def test_single_span_replaced_with_marker(self):
        raw = "Use token <private>sk-live-secret-123</private> to call the API."
        out = redact_private_spans(raw)
        assert out == f"Use token {PRIVATE_MARKER} to call the API."
        assert "sk-live-secret-123" not in out

    def test_case_insensitive_and_multiline(self):
        raw = "Before\n<PRIVATE>\nline one secret\nline two secret\n</Private>\nAfter"
        out = redact_private_spans(raw)
        assert out == f"Before\n{PRIVATE_MARKER}\nAfter"
        assert "secret" not in out

    def test_multiple_spans(self):
        raw = "a <private>one</private> b <PRIVATE>two</PRIVATE> c"
        assert redact_private_spans(raw) == "a [private] b [private] c"

    def test_nested_spans_do_not_leak_outer_tail(self):
        raw = "start <private>outer <private>inner</private> tail-secret</private> end"
        out = redact_private_spans(raw)
        assert out == "start [private] end"
        assert "outer" not in out
        assert "inner" not in out
        assert "tail-secret" not in out

    def test_unclosed_and_stray_tags_fail_closed_unless_quoted(self):
        # A tag whose other half is missing still marks text as private: it hides to the end
        # (or from the start) of its text. A tag in backticks or quotes names the tag instead.
        assert redact_private_spans("literal <private> mention") == "literal [private]"
        assert redact_private_spans("literal </private> mention") == "[private] mention"
        assert redact_private_spans("literal `<private>` mention") == "literal `<private>` mention"
        mixed = "literal `<private>` mention then <private>top-secret</private> done"
        assert redact_private_spans(mixed) == "literal `<private>` mention then [private] done"

    def test_attributes_supported_and_unrelated_tags_untouched(self):
        raw = '<private reason="pii">ssn-1234</private> and <private_key>keep</private_key>'
        out = redact_private_spans(raw)
        assert out == "[private] and <private_key>keep</private_key>"

    def test_disabled_returns_text_verbatim(self):
        raw = "keep <private>secret</private>"
        assert redact_private_spans(raw, enabled=False) == raw


# ── Unpaired tags ───────────────────────────────────────────────────────────

# Private words, built at run time so a scanner reads no literal; nothing in them is a secret
# the secret detector would take, so the marker is all that changes.
HIDDEN = "the spare " + "key is under the blue pot"
HIDDEN2 = "and the alarm " + "code is the old one"


def _cpu(fn, text):
    best = float("inf")
    for _ in range(3):
        t0 = time.process_time()
        fn(text)
        best = min(best, time.process_time() - t0)
    return best


class TestUnpairedPrivateTags:
    @pytest.mark.parametrize(
        "raw, expected",
        [
            (f"a <private>{HIDDEN} and never closed", "a [private]"),
            (f"a <private>\n{HIDDEN}\n\n{HIDDEN2}", "a [private]"),
            (f"{HIDDEN}</private> after", "[private] after"),
            (f"<PRIVATE reason='x'>{HIDDEN}", "[private]"),
            (f"a <private>{HIDDEN} <private>x</private> {HIDDEN2}", "a [private]"),
            (f"a <private>{HIDDEN}</private> {HIDDEN2}</private> b", "[private] b"),
        ],
    )
    def test_an_unpaired_tag_hides_to_the_end_or_from_the_start_of_its_text(self, raw, expected):
        out = redact_private_spans(raw)
        assert out == expected
        assert HIDDEN not in out and HIDDEN2 not in out

    @pytest.mark.parametrize(
        "raw",
        [
            f"&lt;private&gt;{HIDDEN}&lt;/private&gt; after",
            f"&LT;Private&GT;{HIDDEN}&lt;/PRIVATE&gt; after",
            f"<private>{HIDDEN}<\\/private> after",
            f"\\u003cprivate\\u003e{HIDDEN}\\u003c/private\\u003e after",
            f"\\u003cprivate\\u003e{HIDDEN}\\u003c\\/private\\u003e after",
            f"&#60;private&#62;{HIDDEN}&#60;/private&#62; after",
            f"&#x3C;private&#x3E;{HIDDEN}&#x3c;/private&#x3e; after",
            f"&lt;private reason=&quot;pii&quot;&gt;{HIDDEN}&lt;/private&gt; after",
        ],
    )
    def test_escaped_tags_are_recognised(self, raw):
        assert redact_private_spans(raw) == "[private] after"

    @pytest.mark.parametrize(
        "raw",
        [
            "type `<private>` before the words to hide",
            "the closing tag is `</private>`, the opening one is `<private>`.",
            'if "<private>" in text:',
            "end = text.find('</private>')",
            '{"text": "the tag \\"<private>\\" opens a span"}',
            "<private_key>keep</private_key> and <privateer> and private notes",
            "&lt;private_key&gt; and \\u003cprivateer\\u003e",
        ],
    )
    def test_a_quoted_unpaired_tag_or_another_tag_stays(self, raw):
        assert redact_private_spans(raw) == raw

    # The conversation miner joins a session as normalize writes it: "> " starts a user turn
    # after a blank line, "[Tool] ..." starts a tool call, "→ " starts each line of its output.
    def test_in_a_transcript_an_unclosed_tag_stops_at_the_next_tool_call(self):
        raw = (
            f"> remember this <private>{HIDDEN}\n"
            "Noted, I will not repeat it.\n"
            "[Bash] ls\n→ a.txt\n→ b.txt\nTwo files.\n\n"
            "> next question\nAn answer."
        )
        assert redact_private_spans(raw, transcript=True) == (
            "> remember this [private]\n"
            "[Bash] ls\n→ a.txt\n→ b.txt\nTwo files.\n\n"
            "> next question\nAn answer."
        )
        assert redact_private_spans(raw) == "> remember this [private]"

    def test_in_a_transcript_an_unclosed_tag_stops_at_the_next_user_turn(self):
        raw = f"> first <private>{HIDDEN}\nAn answer.\n\n> second\nAnother answer."
        assert redact_private_spans(raw, transcript=True) == (
            "> first [private]\n\n> second\nAnother answer."
        )

    def test_in_a_transcript_a_cut_tool_output_hides_to_its_end(self):
        raw = (
            "> show the notes\n[Bash] cat notes.txt\n→ notes\n→ <private>\n"
            f"→ {HIDDEN}\n→ ... [12 lines omitted] ...\n→ {HIDDEN2}\n→ end of notes\n"
            "Here they are.\n\n> thanks\nWelcome."
        )
        assert redact_private_spans(raw, transcript=True) == (
            "> show the notes\n[Bash] cat notes.txt\n→ notes\n→ [private]\n"
            "Here they are.\n\n> thanks\nWelcome."
        )

    def test_in_a_transcript_a_stray_closer_in_tool_output_hides_from_its_start(self):
        raw = (
            "> show the tail\n[Bash] tail -n 40 notes.txt\n→ intro\n"
            f"→ ... [30 lines omitted] ...\n→ {HIDDEN}\n→ </private>\n→ public end\n"
            "Done.\n\n> ok\nFine."
        )
        assert redact_private_spans(raw, transcript=True) == (
            "> show the tail\n[Bash] tail -n 40 notes.txt\n→ [private]\n→ public end\n"
            "Done.\n\n> ok\nFine."
        )

    def test_in_a_transcript_a_stray_closer_hides_from_its_turn_or_tool_call(self):
        raw = f"> first\nAnswer one.\n\n> {HIDDEN}</private> and the rest\nAnswer two."
        assert redact_private_spans(raw, transcript=True) == (
            "> first\nAnswer one.\n\n> [private] and the rest\nAnswer two."
        )
        raw = f"> q\nLooking.\n[Bash] ls\n→ a\n→ b\n{HIDDEN}</private> ok\n\n> next\nA."
        assert redact_private_spans(raw, transcript=True) == (
            "> q\nLooking.\n[private] ok\n\n> next\nA."
        )

    def test_in_a_transcript_one_output_line_is_not_taken_as_the_whole_output(self):
        # Most tools' output keeps the arrow on its first line only, so a lone arrow line does
        # not bound the tag: the next tool call does.
        raw = (
            "> q\n[mcp__notes__read] id=1\n"
            f"→ title <private>{HIDDEN}\n{HIDDEN2}\n"
            "[Bash] ls\n→ a\n→ b\n\n> next\nA."
        )
        assert redact_private_spans(raw, transcript=True) == (
            "> q\n[mcp__notes__read] id=1\n→ title [private]\n[Bash] ls\n→ a\n→ b\n\n> next\nA."
        )

    def test_in_a_transcript_a_line_that_only_looks_like_a_tool_call_does_not_stop_a_tag(self):
        raw = f"> a <private>{HIDDEN}\n[see the docs](https://example.org)\n{HIDDEN2}"
        assert redact_private_spans(raw, transcript=True) == "> a [private]"

    @pytest.mark.parametrize(
        "make",
        [
            lambda n: "<private>" * n,
            lambda n: "</private>" * n,
            lambda n: "a</private>\n" * n,
            lambda n: "&lt;private " * n,
            lambda n: "<private " + "a" * n,
            lambda n: "> q <private>\n[Bash] ls\n→ a\n→ b\n\n" * n,
            lambda n: "x</private>\n[Bash] ls\nmore\n" * n,
            lambda n: "→ <private>\n" * n,
            lambda n: "→ </private>\n" * n,
            lambda n: "→ a\n" * n + "→ </private>\n" * n,
            lambda n: "<private>" + "\n[Bash] ls" * n,
            lambda n: "\n\n> q" * n + "</private>",
            lambda n: "</private" + "<private\n" * n,
        ],
    )
    def test_unpaired_tags_scale_linearly(self, make):
        for transcript in (False, True):
            run = partial(privacy._redact_private_spans_only, transcript=transcript)
            small, large = _cpu(run, make(2000)), _cpu(run, make(16000))
            assert large < 16 * small + 0.02, f"{large / max(small, 1e-9):.1f}x: superlinear"


# ── Config toggle tests ─────────────────────────────────────────────────────


class TestConfigSwitch:
    def test_default_is_enabled(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        cfg = MempalaceConfig(config_dir=str(tmp_path))
        assert cfg.redact_private_spans is True

    def test_config_json_can_disable(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        (tmp_path / "config.json").write_text(
            json.dumps({"redact_private_spans": False}), encoding="utf-8"
        )
        cfg = MempalaceConfig(config_dir=str(tmp_path))
        assert cfg.redact_private_spans is False

    def test_env_overrides_config_json(self, tmp_path, monkeypatch):
        (tmp_path / "config.json").write_text(
            json.dumps({"redact_private_spans": True}), encoding="utf-8"
        )
        monkeypatch.setenv("MEMPALACE_REDACT_PRIVATE_SPANS", "0")
        assert MempalaceConfig(config_dir=str(tmp_path)).redact_private_spans is False

        (tmp_path / "config.json").write_text(
            json.dumps({"redact_private_spans": False}), encoding="utf-8"
        )
        monkeypatch.setenv("MEMPALACE_REDACT_PRIVATE_SPANS", "1")
        assert MempalaceConfig(config_dir=str(tmp_path)).redact_private_spans is True

    def test_unrecognized_value_fails_closed_true(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        (tmp_path / "config.json").write_text(
            json.dumps({"redact_private_spans": "maybe"}), encoding="utf-8"
        )
        assert MempalaceConfig(config_dir=str(tmp_path)).redact_private_spans is True


# ── Miner ingestion paths ───────────────────────────────────────────────────


class TestMinersRedactPrivateSpans:
    def test_convo_miner_redacts_transcript_drawers(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        convo_dir = tmp_path / "convos"
        convo_dir.mkdir()
        palace_dir = tmp_path / "palace"
        secret = "ULTRA_SECRET_PASSPHRASE_98765"

        transcript = convo_dir / "session.jsonl"
        _write_claude_jsonl(
            transcript,
            [
                (
                    "user",
                    "Please help me configure the deployment pipeline. "
                    f"Use <PRIVATE>\n{secret}\n</private> only for this reply and explain the steps.",
                ),
                (
                    "assistant",
                    "Sure, here is the deployment pipeline checklist using your environment.",
                ),
            ],
        )

        mine_convos(str(convo_dir), str(palace_dir), wing="test_wing")

        col = get_collection(str(palace_dir))
        data = col.get(include=["documents", "metadatas"])
        docs = data.get("documents") or []
        metas = data.get("metadatas") or []
        assert docs, "expected at least one mined drawer"
        combined_docs = "\n".join(docs)
        assert secret not in combined_docs
        assert PRIVATE_MARKER in combined_docs
        assert "deployment pipeline" in combined_docs
        for meta in metas:
            assert secret not in json.dumps(meta or {})

    def test_convo_miner_bounds_an_unclosed_tag_to_its_turn(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        convo_dir = tmp_path / "convos"
        convo_dir.mkdir()
        palace_dir = tmp_path / "palace"
        secret = "ULTRA_SECRET_PASSPHRASE_98765"

        _write_claude_jsonl(
            convo_dir / "session.jsonl",
            [
                ("user", f"Keep this to yourself: <private>{secret} and nothing closes it."),
                ("assistant", "Understood, I will not store it anywhere at all."),
                ("user", "Now explain the deployment pipeline checklist for staging."),
                ("assistant", "Here is the deployment pipeline checklist for the staging env."),
            ],
        )

        mine_convos(str(convo_dir), str(palace_dir), wing="test_wing")

        docs = get_collection(str(palace_dir)).get(include=["documents"]).get("documents") or []
        combined_docs = "\n".join(docs)
        assert secret not in combined_docs
        assert PRIVATE_MARKER in combined_docs
        assert "deployment pipeline checklist for the staging env" in combined_docs

    def test_convo_miner_respects_disable_switch(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MEMPALACE_REDACT_PRIVATE_SPANS", "false")
        convo_dir = tmp_path / "convos"
        convo_dir.mkdir()
        palace_dir = tmp_path / "palace"
        secret = "KEEP_WHEN_DISABLED_TOKEN"

        _write_claude_jsonl(
            convo_dir / "session.jsonl",
            [
                ("user", f"Keep this <private>{secret}</private> when redaction is disabled."),
                ("assistant", "Understood, preserving verbatim text when the switch is off."),
            ],
        )

        mine_convos(str(convo_dir), str(palace_dir), wing="test_wing")
        col = get_collection(str(palace_dir))
        docs = col.get(include=["documents"]).get("documents") or []
        assert any(secret in doc for doc in docs)

    def test_file_conversation_exchange_redacts(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        palace_dir = tmp_path / "palace"
        col = get_collection(str(palace_dir), create=True)
        secret = "LIVE_EXCHANGE_SECRET_42"

        drawer_id = file_conversation_exchange(
            col,
            wing="wing_live",
            room="chat",
            text=f"User asked about billing with <private>{secret}</private> attached.",
            source_file="live://session",
            agent="hermes",
        )
        assert drawer_id is not None
        got = col.get(ids=[drawer_id], include=["documents", "metadatas"])
        doc = got["documents"][0]
        assert secret not in doc
        assert PRIVATE_MARKER in doc
        assert secret not in json.dumps(got["metadatas"][0])

    def test_project_miner_and_legacy_add_drawer_redact(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        project_dir = tmp_path / "project"
        project_dir.mkdir()
        palace_dir = tmp_path / "palace"
        secret = "PROJECT_FILE_SECRET_TOKEN"

        (project_dir / "mempalace.yaml").write_text(
            "wing: test_proj\nrooms:\n  - name: notes\n    description: Notes\n",
            encoding="utf-8",
        )
        (project_dir / "notes.md").write_text(
            "Architecture note for our backend service.\n"
            f"Temporary credential <private>{secret}</private> must never be stored.\n"
            "Everything else in this architecture note stays verbatim.\n",
            encoding="utf-8",
        )

        mine_project(str(project_dir), str(palace_dir))
        col = get_collection(str(palace_dir))
        data = col.get(include=["documents", "metadatas"])
        docs = data.get("documents") or []
        assert docs
        assert all(secret not in d for d in docs)
        assert any(PRIVATE_MARKER in d for d in docs)
        assert all(secret not in json.dumps(m or {}) for m in (data.get("metadatas") or []))

        legacy_secret = "LEGACY_DRAWER_SECRET_XYZ"
        miner_add_drawer(
            col,
            "test_proj",
            "notes",
            f"Manual drawer with <private>{legacy_secret}</private> inside.",
            str(project_dir / "notes.md"),
            99,
            "tester",
        )
        all_docs = col.get(include=["documents"]).get("documents") or []
        assert all(legacy_secret not in d for d in all_docs)

    def test_sweeper_redacts_transcript(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        palace_dir = tmp_path / "palace"
        transcript = tmp_path / "sweep.jsonl"
        secret = "SWEEPER_SECRET_TOKEN_777"
        _write_claude_jsonl(
            transcript,
            [("user", f"Sweep this message but hide <private>{secret}</private> please.")],
        )

        result = sweep(str(transcript), str(palace_dir))
        assert result["drawers_added"] == 1
        col = get_collection(str(palace_dir))
        docs = col.get(include=["documents"]).get("documents") or []
        assert len(docs) == 1
        assert secret not in docs[0]
        assert PRIVATE_MARKER in docs[0]

    def test_diary_ingest_redacts(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        diary_dir = tmp_path / "diaries"
        diary_dir.mkdir()
        palace_dir = tmp_path / "palace"
        secret = "DAILY_DIARY_SECRET_999"
        (diary_dir / "2026-11-30.md").write_text(
            "## Deployment Review\n"
            f"Reviewed database rollout with <private>{secret}</private> omitted from memory.\n"
            "All services remained healthy throughout the migration window.\n",
            encoding="utf-8",
        )

        ingest_diaries(diary_dir, str(palace_dir), wing="wing_daily")
        col = get_collection(str(palace_dir))
        docs = col.get(include=["documents"]).get("documents") or []
        assert docs
        assert all(secret not in d for d in docs)
        assert any(PRIVATE_MARKER in d for d in docs)

    def test_format_miner_redacts(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        docs_dir = tmp_path / "docs"
        docs_dir.mkdir()
        palace_dir = tmp_path / "palace"
        pdf_file = docs_dir / "brief.pdf"
        pdf_file.write_bytes(b"%PDF-1.4 stub")
        secret = "FORMAT_MINER_SECRET_888"

        monkeypatch.setattr(
            "mempalace.format_miner.extract_text",
            lambda _path: (
                "Quarterly architecture review document covering storage and search.\n"
                f"Internal key <private>{secret}</private> must not be filed.\n",
                ExtractionStatus.OK,
            ),
        )

        mine_formats(str(docs_dir), str(palace_dir), wing="wing_docs")
        col = get_collection(str(palace_dir))
        docs = col.get(include=["documents"]).get("documents") or []
        assert docs
        assert all(secret not in d for d in docs)
        assert any(PRIVATE_MARKER in d for d in docs)

    def test_source_adapter_context_upsert_drawer_redacts(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        palace_dir = tmp_path / "palace"
        col = get_collection(str(palace_dir), create=True)
        kg = KnowledgeGraph(db_path=str(tmp_path / "kg.sqlite3"))
        secret = "ADAPTER_SECRET_VALUE"
        try:
            ctx = PalaceContext(
                drawer_collection=col,
                knowledge_graph=kg,
                palace_path=str(palace_dir),
                config=MempalaceConfig(config_dir=str(tmp_path / "cfg")),
                adapter_name="test-adapter",
                adapter_version="1.0",
            )
            ctx.upsert_drawer(
                DrawerRecord(
                    content=f"Adapter note <private>{secret}</private> kept safe.",
                    source_file=str(tmp_path / "item.txt"),
                    chunk_index=0,
                    metadata={"wing": "wing_test", "room": "general"},
                )
            )
            docs = col.get(include=["documents"]).get("documents") or []
            assert len(docs) == 1
            assert secret not in docs[0]
            assert PRIVATE_MARKER in docs[0]
        finally:
            kg.close()


# ── Conversation miner: a message or a tool block is the unit ───────────────

# The miner joins a session into one text, where a line of content can look like a user turn or a
# tool call. The normalizer still knows where each message, tool call and tool output ends, so an
# unpaired tag is bounded there, and a pair is hidden before a long tool output or input is cut.
# Every marker word is invented and none is a secret the detector would take.
_PUBLIC = [f"PUBLIC{i}" for i in range(1, 6)]
_ZEBRAS = [f"zebra{i}" for i in range(40)]


def _user_entry(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def _assistant_entry(text, tool=None, inp=None):
    content = [{"type": "text", "text": text}]
    if tool:
        content.append({"type": "tool_use", "id": "t1", "name": tool, "input": inp})
    return {"type": "assistant", "message": {"role": "assistant", "content": content}}


def _tool_result_entry(text):
    block = {"type": "tool_result", "tool_use_id": "t1", "content": text}
    return {"type": "user", "message": {"role": "user", "content": [block]}}


def _tool_session(tool, inp, output):
    return [
        _user_entry("Please run it and tell me what you see, PUBLIC1."),
        _assistant_entry("Running it now, PUBLIC2.", tool, inp),
        _tool_result_entry(output),
        _assistant_entry("Done, the output is above, PUBLIC3."),
        _user_entry("Thanks, the next question is about PUBLIC4."),
        _assistant_entry("Sure, here is the answer about PUBLIC5."),
    ]


def _jsonl(entries) -> str:
    return "\n".join(json.dumps(e) for e in entries) + "\n"


def _mine_text(tmp_path, name: str, payload: str) -> str:
    convo_dir = tmp_path / "convos"
    convo_dir.mkdir()
    (convo_dir / name).write_text(payload, encoding="utf-8")
    palace_dir = tmp_path / "palace"
    mine_convos(str(convo_dir), str(palace_dir), wing="test_wing")
    docs = get_collection(str(palace_dir)).get(include=["documents"]).get("documents") or []
    assert docs, "expected at least one mined drawer"
    return "\n".join(docs)


class TestConvoMinerPrivateUnits:
    @pytest.fixture(autouse=True)
    def _switch_on(self, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        # Only then is the output of a tool stored, and read for tags.
        monkeypatch.setenv("MEMPALACE_CONVO_CAPTURE", "all")

    @pytest.mark.parametrize(
        "inside",
        [
            "first private line QUOKKA",
            "first line\n[database]\nhost = db.internal QUOKKA",
            "first line\n[INFO] started QUOKKA",
            "[Unit]\nDescription=backup job QUOKKA\n[Service]\nExecStart=/usr/bin/true",
            "first line\n\n> quoted reply QUOKKA\nmore",
            "todo:\n[x] call the bank QUOKKA",
            "todo:\n- [x] call the bank QUOKKA",
        ],
        ids=["plain", "ini-section", "log-line", "systemd-unit", "quote", "checkbox", "task-list"],
    )
    def test_a_cut_tool_output_hides_its_private_block_whatever_it_holds(self, tmp_path, inside):
        # A tool the normalizer does not know keeps 2048 bytes of its output, so the closer is
        # cut away; only the first line of such an output carries the arrow.
        filler = "\n".join(f"private line {w} " + "lorem ipsum " * 4 for w in _ZEBRAS)
        output = f"My notes PUBHEAD\n<private>\n{inside}\n{filler}\n</private>\npublic tail"
        assert len(output) > 2048
        session = _tool_session("mcp__notes__read", {"path": "notes.md"}, output)
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(session))
        assert [w for w in ["QUOKKA", *_ZEBRAS] if w in docs] == []
        assert [w for w in [*_PUBLIC, "PUBHEAD"] if w not in docs] == []
        assert PRIVATE_MARKER in docs

    @pytest.mark.parametrize("closer_kept", [True, False], ids=["closer-kept", "opener-cut"])
    def test_a_bash_output_cut_in_the_middle_still_hides_its_block(self, tmp_path, closer_kept):
        # Bash keeps 20 lines from each end. The pair is hidden before the cut either way.
        if closer_kept:
            output = "intro\n<private>\n" + "\n".join(f"line {w}" for w in _ZEBRAS)
            output += "\n</private>\n" + "\n".join(f"tail {i}" for i in range(30))
        else:
            output = "\n".join(f"head {i}" for i in range(30)) + "\n<private>\n"
            output += "\n".join(f"line {w}" for w in _ZEBRAS[:15]) + "\n</private>\nend"
        session = _tool_session("Bash", {"command": "cat notes.md"}, output)
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(session))
        assert [w for w in _ZEBRAS if w in docs] == []
        assert [w for w in _PUBLIC if w not in docs] == []

    @pytest.mark.parametrize(
        "text",
        [
            "keep this out <private>\nline zebra1\nline zebra2 zebra3",
            "keep this out <private>\nmy notes zebra1\n[default]\n"
            "region = eu-west-1 zebra2\noutput = json zebra3",
            "keep this out <private>\nnote zebra1\n\n> she said zebra2\n\nand zebra3",
            "note zebra1\n\n> she said zebra2\n\nand zebra3 </private> public",
            "note zebra1\n[core]\neditor = vim zebra2 zebra3\n</private> public",
        ],
        ids=["opener", "opener-aws-file", "opener-quote", "closer-after-quote", "closer-ini"],
    )
    def test_an_unpaired_tag_in_a_user_message_is_bounded_by_that_message(self, tmp_path, text):
        entries = [
            _user_entry(text),
            _assistant_entry("Noted, and here is my reply about PUBLIC2."),
            _user_entry("Next question, this time about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        assert [w for w in ("zebra1", "zebra2", "zebra3") if w in docs] == []
        assert [w for w in ("PUBLIC2", "PUBLIC4", "PUBLIC5") if w not in docs] == []

    @pytest.mark.parametrize(
        "tool, inp, shown",
        [
            (
                "Bash",
                {"command": "printf '%s' \"<private>{z}</private>\" && echo PUBCMD"},
                "PUBCMD",
            ),
            (
                "mcp__notes__write",
                {"body": "<private>{z}</private>", "title": "PUBTITLE"},
                "PUBTITLE",
            ),
        ],
        ids=["bash-command", "unknown-tool-input"],
    )
    def test_a_tool_call_is_hidden_before_its_input_is_cut(self, tmp_path, tool, inp, shown):
        # The normalizer keeps 200 characters of a command or of an unknown tool's input.
        words = " ".join(_ZEBRAS[:30])
        inp = {k: v.replace("{z}", words) for k, v in inp.items()}
        session = _tool_session(tool, inp, "saved, PUBOUT")
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(session))
        assert [w for w in _ZEBRAS[:30] if w in docs] == []
        assert [w for w in [*_PUBLIC, shown, "PUBOUT"] if w not in docs] == []

    def test_an_unpaired_tag_in_an_assistant_record_is_bounded_by_that_record(self, tmp_path):
        # Claude Code writes each block of an assistant turn as its own record; the tool call that
        # follows and its output are records of their own.
        entries = [
            _user_entry("Please show me the config file, PUBLIC1."),
            _assistant_entry("Here it is <private>\nnotes zebra1\n[database]\nhost zebra2 zebra3"),
            _assistant_entry("Now checking it, PUBLIC2.", "Bash", {"command": "ls PUBCMD"}),
            _tool_result_entry("config.ini PUBOUT"),
            _user_entry("Next question, this time about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        assert [w for w in ("zebra1", "zebra2", "zebra3") if w in docs] == []
        expected = ["PUBLIC1", "PUBLIC2", "PUBCMD", "PUBOUT", "PUBLIC4", "PUBLIC5"]
        assert [w for w in expected if w not in docs] == []

    def test_a_system_reminder_that_names_the_tag_hides_nothing_of_the_message(self, tmp_path):
        # Injected context is stripped before the message is read for tags, as before.
        text = (
            "<system-reminder>\nWrap text in <private> tags to keep it out.\n</system-reminder>\n"
            "My real question is about PUBLIC1 and the deploy."
        )
        entries = [
            _user_entry(text),
            _assistant_entry("Here is my reply about PUBLIC2."),
            _user_entry("Next question, this time about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        assert [w for w in ("PUBLIC1", "PUBLIC2", "PUBLIC4", "PUBLIC5") if w not in docs] == []

    @pytest.mark.parametrize(
        "name, payload, public",
        [
            (
                "claude.json",
                json.dumps(
                    [
                        {
                            "role": "user",
                            "content": "keep this out <private>\nnotes zebra1\n"
                            "[default]\nregion = eu zebra2",
                        },
                        {"role": "assistant", "content": "Noted, and here is my reply PUBLIC2."},
                        {"role": "user", "content": "Next question, this time about PUBLIC4."},
                        {"role": "assistant", "content": "Sure, here is the answer about PUBLIC5."},
                    ]
                ),
                ["PUBLIC2", "PUBLIC4", "PUBLIC5"],
            ),
            (
                "continue.json",
                json.dumps(
                    {
                        "history": [
                            {"role": "user", "content": "Please read my notes for me, PUBLIC1."},
                            {"role": "assistant", "content": "Reading them now, PUBLIC2."},
                            {
                                "role": "tool",
                                "content": "notes <private>\nzebra1\n[database]\nhost zebra2",
                            },
                            {"role": "assistant", "content": "Done, they are above, PUBLIC3."},
                            {"role": "user", "content": "Thanks, next question about PUBLIC4."},
                            {"role": "assistant", "content": "Sure, the answer about PUBLIC5."},
                        ]
                    }
                ),
                _PUBLIC,
            ),
        ],
        ids=["claude-ai", "continue-tool-message"],
    )
    def test_other_formats_bound_a_tag_by_its_message(self, tmp_path, name, payload, public):
        docs = _mine_text(tmp_path, name, payload)
        assert [w for w in ("zebra1", "zebra2") if w in docs] == []
        assert [w for w in public if w not in docs] == []

    # A pair whose halves are in different messages: each message has one tag with no partner of its
    # own, and what lies between has none. The pair hides it all, as it did on the joined text.

    @staticmethod
    def _assert_hidden(docs, private, public):
        assert [w for w in private if w in docs] == []
        assert [w for w in public if w not in docs] == []
        assert "\ue000" not in docs and "\ue001" not in docs  # nothing of the marks is filed

    def test_a_pair_across_messages_hides_the_messages_between(self, tmp_path):
        entries = [
            _user_entry("From here on it is personal, PUBLIC1 <private> zebra1"),
            _assistant_entry("Understood, about zebra2.", "Bash", {"command": "cat zebra3.txt"}),
            _tool_result_entry("diary line zebra4\ndiary line zebra5"),
            _assistant_entry("I read it: zebra6."),
            _user_entry("Some more about zebra7"),
            _assistant_entry("Yes, zebra8."),
            _user_entry("zebra9, that was all </private> now the public part, PUBLIC2"),
            _assistant_entry("Back to work, about PUBLIC3."),
            _user_entry("The next question is about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 10)], _PUBLIC)

    def test_a_message_between_with_its_own_pair_does_not_end_it(self, tmp_path):
        entries = [
            _user_entry("Personal from here, PUBLIC1 <private> zebra1"),
            _assistant_entry("About <private>zebra2</private> and zebra3."),
            _user_entry("zebra4 <private>zebra5</private> zebra6"),
            _assistant_entry("Yes, zebra7."),
            _user_entry("zebra8, that was all </private> now PUBLIC2"),
            _assistant_entry("Back to work, about PUBLIC3."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 9)], _PUBLIC[:3])

    def test_nested_pairs_across_messages_hide_to_the_last_closer(self, tmp_path):
        entries = [
            _user_entry("Personal, PUBLIC1 <private> zebra1 <private> zebra2"),
            _assistant_entry("About zebra3."),
            _user_entry("zebra4 </private> still zebra5"),
            _assistant_entry("Yes, zebra6."),
            _user_entry("zebra7 </private> now PUBLIC2"),
            _assistant_entry("Back to work, about PUBLIC3."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 8)], _PUBLIC[:3])

    def test_a_closer_before_an_opener_is_no_pair(self, tmp_path):
        entries = [
            _user_entry("zebra1 </private> and now PUBLIC1"),
            _assistant_entry("Here is my reply about PUBLIC2."),
            _user_entry("Then PUBLIC3 <private> zebra2"),
            _assistant_entry("Here is my reply about PUBLIC4."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, ["zebra1", "zebra2"], _PUBLIC[:4])

    def test_a_message_that_names_the_tag_in_backticks_opens_no_pair(self, tmp_path):
        entries = [
            _user_entry("How does the `<private>` tag work, PUBLIC1?"),
            _assistant_entry("It hides the text up to its closer, PUBLIC2."),
            _user_entry("And if I write only zebra1 </private> PUBLIC3?"),
            _assistant_entry("Then it hides from the start, PUBLIC4."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, ["zebra1"], _PUBLIC[:4])

    def test_a_pair_across_two_tool_outputs_hides_what_lies_between(self, tmp_path):
        # The opener is past the 40 lines a Bash output keeps, so its text is not filed at all.
        first = "\n".join(f"line {i}" for i in range(30)) + "\n<private>\n"
        first += "\n".join(f"line {w}" for w in _ZEBRAS[:30])
        entries = [
            _user_entry("Please show me the notes in two parts, PUBLIC1."),
            _assistant_entry("The first part, PUBLIC2.", "Bash", {"command": "head notes"}),
            _tool_result_entry(first),
            _assistant_entry("It says zebra31.", "Bash", {"command": "tail notes zebra32"}),
            _tool_result_entry("line zebra33\n</private>\nthe end PUBOUT"),
            _assistant_entry("Done, PUBLIC3."),
            _user_entry("Thanks, the next question is about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, _ZEBRAS[:34], [*_PUBLIC, "PUBOUT"])

    def test_a_stray_closer_in_a_tool_output_does_not_end_the_users_pair(self, tmp_path):
        entries = [
            _user_entry("Personal from here, PUBLIC1 <private> zebra1"),
            _assistant_entry("Looking, zebra2.", "Bash", {"command": "tail page.html"}),
            _tool_result_entry("zebra3\n</private>\nzebra4"),
            _assistant_entry("It says zebra5."),
            _user_entry("zebra6, that was all </private> now PUBLIC2"),
            _assistant_entry("Back to work, about PUBLIC3."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 7)], _PUBLIC[:3])

    def test_a_message_left_open_does_not_end_the_pair_of_two_tool_outputs(self, tmp_path):
        entries = [
            _user_entry("Show me the notes in two parts, PUBLIC1."),
            _assistant_entry("The first part, PUBLIC2.", "Bash", {"command": "head notes"}),
            _tool_result_entry("start PUBOUT\n<private>\nzebra1"),
            _assistant_entry("It says zebra2."),
            _user_entry("And zebra3 <private> zebra4"),
            _assistant_entry("The second part, zebra5.", "Bash", {"command": "tail notes"}),
            _tool_result_entry("zebra6\n</private>\nthe end PUBLIC3"),
            _assistant_entry("Done, PUBLIC4."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 7)], [*_PUBLIC[:4], "PUBOUT"])

    def test_two_pairs_that_end_in_one_turn_leave_the_rest_of_it(self, tmp_path):
        # A tool output is part of the assistant's turn, so that turn holds both closers.
        entries = [
            _user_entry("Personal from here, PUBLIC1 <private> zebra1"),
            _assistant_entry("The first part, zebra2.", "Bash", {"command": "head notes"}),
            _tool_result_entry("zebra3\n<private>\nzebra4"),
            _user_entry("And the rest, zebra5"),
            _assistant_entry("The second part, zebra6.", "Bash", {"command": "tail notes"}),
            _tool_result_entry("a longer line about zebra7\n</private>\nthe end zebra8"),
            _assistant_entry("zebra9 </private> PUBLIC2, PUBLIC3 and PUBLIC4."),
            _user_entry("The next question is about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 10)], _PUBLIC)

    def test_a_tag_of_a_message_pairs_with_one_of_a_tool_output_when_no_other_is_left(
        self, tmp_path
    ):
        entries = [
            _user_entry("Show me my file, PUBLIC1."),
            _assistant_entry("Here it is: <private> zebra1"),
            _assistant_entry("And the rest, zebra2.", "Bash", {"command": "tail notes zebra3"}),
            _tool_result_entry("zebra4\n</private>\nthe end PUBOUT"),
            _user_entry("Thanks, the next question is about PUBLIC4."),
            _assistant_entry("Sure, here is the answer about PUBLIC5."),
        ]
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(entries))
        self._assert_hidden(
            docs, [f"zebra{i}" for i in range(1, 5)], ["PUBLIC1", "PUBOUT", "PUBLIC4", "PUBLIC5"]
        )

    @pytest.mark.parametrize(
        "name, payload",
        [
            (
                "claude.json",
                json.dumps(
                    [
                        {"role": "user", "content": "Personal, PUBLIC1 <private> zebra1"},
                        {"role": "assistant", "content": "About zebra2."},
                        {"role": "user", "content": "zebra3 done </private> public again PUBLIC2"},
                        {"role": "assistant", "content": "Back to work, about PUBLIC3."},
                    ]
                ),
            ),
            (
                "continue.json",
                json.dumps(
                    {
                        "history": [
                            {"role": "user", "content": "Personal, PUBLIC1 <private> zebra1"},
                            {"role": "assistant", "content": "About zebra2."},
                            {"role": "tool", "content": "file line zebra3"},
                            {"role": "user", "content": "zebra4 </private> public again PUBLIC2"},
                            {"role": "assistant", "content": "Back to work, about PUBLIC3."},
                        ]
                    }
                ),
            ),
            (
                # A tool message is a tool block: its stray closer does not end the user's pair.
                "continue.json",
                json.dumps(
                    {
                        "history": [
                            {"role": "user", "content": "Personal, PUBLIC1 <private> zebra1"},
                            {"role": "assistant", "content": "About zebra2."},
                            {"role": "tool", "content": "a page </private> zebra3"},
                            {"role": "user", "content": "zebra4 </private> public again PUBLIC2"},
                            {"role": "assistant", "content": "Back to work, about PUBLIC3."},
                        ]
                    }
                ),
            ),
            (
                # A "#### " heading inside a reply looks like the next prompt.
                ".aider.chat.history.md",
                "# aider chat started at 2026-12-01 10:00:00\n\n#### show my notes, PUBLIC1\n\n"
                "Here is the file, PUBLIC2:\n\n<private>\n#### Accounts\nbank zebra1\n"
                "#### Passwords\nvault zebra2\n#### Other\nzebra3 zebra4\n</private>\n\n"
                "Done, PUBLIC3.\n\n#### thanks, PUBLIC4\n\nSure, PUBLIC5.\n",
            ),
            (
                # An opener that never closes, before lines that the joined text reads as tool calls.
                ".aider.chat.history.md",
                "# aider chat started at 2026-12-01 10:00:00\n\n#### show my notes, PUBLIC1\n\n"
                "Here is the file, PUBLIC2, PUBLIC3:\n\n<private>\nzebra1\n[database]\n"
                "host zebra2\n[INFO] started zebra3\n",
            ),
        ],
        ids=["claude-ai", "continue", "continue-tool-message", "aider-headings", "aider-unpaired"],
    )
    def test_other_formats_hide_a_pair_across_messages(self, tmp_path, name, payload):
        docs = _mine_text(tmp_path, name, payload)
        self._assert_hidden(docs, [f"zebra{i}" for i in range(1, 5)], _PUBLIC[:3])

    def test_switched_off_nothing_is_hidden_while_normalizing_either(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MEMPALACE_REDACT_PRIVATE_SPANS", "false")
        output = "a <private>\n[database]\nQUOKKA\n</private> b"
        session = _tool_session("mcp__notes__read", {"path": "notes.md"}, output)
        docs = _mine_text(tmp_path, "session.jsonl", _jsonl(session))
        assert "<private>" in docs
        assert "QUOKKA" in docs

    def test_outside_the_miner_normalize_keeps_the_text(self, tmp_path):
        from mempalace.normalize import normalize_conversations

        path = tmp_path / "session.jsonl"
        output = "a <private>\n[database]\nQUOKKA\n</private> b"
        path.write_text(_jsonl(_tool_session("mcp__notes__read", {"p": "n"}, output)))
        text = "\n\n".join(normalize_conversations(str(path)))
        assert "<private>" in text
        assert "QUOKKA" in text


# ── Save/Stop/SessionEnd/PreCompact hook paths ──────────────────────────────


class TestHooksRedactPrivateSpans:
    @pytest.fixture(autouse=True)
    def _isolate_hooks(self, monkeypatch, tmp_path):
        root = tmp_path / ".mempalace"
        state_dir = root / "hook_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(hooks_cli, "PALACE_ROOT", root)
        monkeypatch.setattr(hooks_cli, "STATE_DIR", state_dir)
        monkeypatch.setattr(hooks_cli, "_MINE_PID_DIR", state_dir / "mine_pids")
        monkeypatch.setattr(hooks_cli, "_state_dir_initialized", False)
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)

    def test_extract_recent_messages_redacts_before_truncation(self, tmp_path):
        secret_head = "SECRET_HEAD_TOKEN"
        secret_tail = "SECRET_TAIL_PAST_200_CHARS"
        long_padding = "x" * 240
        transcript = tmp_path / "session.jsonl"
        _write_claude_jsonl(
            transcript,
            [
                (
                    "user",
                    f"Investigate timeout <private>{secret_head} {long_padding} {secret_tail}</private> in worker.",
                ),
            ],
        )

        msgs = hooks_cli._extract_recent_messages(str(transcript))
        assert len(msgs) == 1
        assert secret_head not in msgs[0]
        assert secret_tail not in msgs[0]
        assert PRIVATE_MARKER in msgs[0]
        assert "Investigate timeout [private] in worker." == msgs[0]

    def test_extract_recent_messages_codex_format_redacts(self, tmp_path):
        secret = "CODEX_HOOK_SECRET_123"
        transcript = tmp_path / "codex.jsonl"
        transcript.write_text(
            json.dumps(
                {
                    "type": "event_msg",
                    "payload": {
                        "type": "user_message",
                        "message": f"Debug router <PRIVATE>{secret}</PRIVATE> behavior.",
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        msgs = hooks_cli._extract_recent_messages(str(transcript))
        assert msgs == ["Debug router [private] behavior."]
        assert secret not in msgs[0]

    def test_extract_themes_ignores_private_marker_and_secret(self, tmp_path):
        secret_word = "confidentialtoken"
        transcript = tmp_path / "session.jsonl"
        _write_claude_jsonl(
            transcript,
            [
                (
                    "user",
                    f"Kubernetes ingress routing with <private>{secret_word} {secret_word}</private>.",
                )
            ],
        )
        msgs = hooks_cli._extract_recent_messages(str(transcript))
        themes = hooks_cli._extract_themes(msgs)
        assert secret_word not in themes
        assert "private" not in themes
        assert "kubernetes" in themes

    def test_stop_and_session_end_and_precompact_hooks_do_not_leak_secret(
        self, tmp_path, monkeypatch
    ):
        secret = "HOOK_DIARY_SECRET_ALPHA"
        transcript = tmp_path / "session.jsonl"
        # Enough user messages to cross SAVE_INTERVAL for hook_stop.
        msgs = [
            (
                "user",
                f"Turn {i}: refactor auth handler with <private>{secret}_{i}</private> safely.",
            )
            for i in range(hooks_cli.SAVE_INTERVAL)
        ]
        _write_claude_jsonl(transcript, msgs)

        queued_payloads: list[dict] = []
        ingested_paths: list[str] = []

        def fake_queue(payload: dict) -> bool:
            queued_payloads.append(payload)
            return True

        monkeypatch.setattr(hooks_cli, "_queue_diary_checkpoint", fake_queue)
        monkeypatch.setattr(hooks_cli, "_ingest_transcript", lambda p: ingested_paths.append(p))
        monkeypatch.setattr(hooks_cli, "_maybe_auto_ingest", lambda: None)
        monkeypatch.setattr(hooks_cli, "_mine_sync", lambda: None)

        # 1) Stop hook
        stop_out = io.StringIO()
        with patch("sys.stdout", stop_out):
            hooks_cli.hook_stop(
                {
                    "session_id": "sess-stop",
                    "transcript_path": str(transcript),
                    "stop_hook_active": False,
                },
                "claude-code",
            )
        assert secret not in stop_out.getvalue()
        assert len(queued_payloads) == 1
        assert secret not in queued_payloads[0]["entry"]
        assert PRIVATE_MARKER in queued_payloads[0]["entry"]

        # 2) SessionEnd hook
        end_out = io.StringIO()
        with patch("sys.stdout", end_out):
            hooks_cli.hook_session_end(
                {"session_id": "sess-end", "transcript_path": str(transcript)},
                "claude-code",
            )
        assert secret not in end_out.getvalue()
        assert len(queued_payloads) == 2
        assert secret not in queued_payloads[1]["entry"]
        assert PRIVATE_MARKER in queued_payloads[1]["entry"]

        # 3) PreCompact hook triggers transcript ingest -> convo_miner redacts
        precompact_out = io.StringIO()
        with patch("sys.stdout", precompact_out):
            hooks_cli.hook_precompact(
                {"session_id": "sess-compact", "transcript_path": str(transcript)},
                "claude-code",
            )
        assert str(transcript) in ingested_paths


# ── MCP add_drawer / diary_write / KG paths ─────────────────────────────────


class TestMcpAndKgRedactPrivateSpans:
    def test_mcp_add_drawer_update_diary_and_kg_redact(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        palace_dir = tmp_path / "palace"
        cfg_dir = tmp_path / "cfg"
        cfg_dir.mkdir()
        cfg = MempalaceConfig(config_dir=str(cfg_dir), palace_path=str(palace_dir))
        monkeypatch.setattr(mcp_server, "_config", cfg)
        mcp_server._invalidate_overview_caches()
        mcp_server._close_cached_kgs()

        wal_records: list[tuple[str, dict]] = []
        monkeypatch.setattr(mcp_server, "_wal_log", lambda op, data: wal_records.append((op, data)))

        # 1) tool_add_drawer
        drawer_secret = "MCP_ADD_DRAWER_SECRET_111"
        res = mcp_server.tool_add_drawer(
            wing="wing_app",
            room="notes",
            content=f"Release checklist with <private>{drawer_secret}</private> omitted.",
        )
        assert res["success"] is True
        fetched = mcp_server.tool_get_drawer(res["drawer_id"])
        assert drawer_secret not in fetched["content"]
        assert PRIVATE_MARKER in fetched["content"]

        # 2) tool_update_drawer
        update_secret = "MCP_UPDATE_DRAWER_SECRET_222"
        upd = mcp_server.tool_update_drawer(
            res["drawer_id"],
            content=f"Updated checklist with <PRIVATE>\n{update_secret}\n</PRIVATE> omitted.",
        )
        assert upd["success"] is True
        fetched2 = mcp_server.tool_get_drawer(res["drawer_id"])
        assert update_secret not in fetched2["content"]
        assert PRIVATE_MARKER in fetched2["content"]

        # 3) tool_diary_write
        diary_secret = "MCP_DIARY_SECRET_333"
        dres = mcp_server.tool_diary_write(
            agent_name="claude",
            entry=f"Finished debugging with <private>{diary_secret}</private> redacted.",
            topic="debug",
            wing="wing_app",
        )
        assert dres["success"] is True
        dread = mcp_server.tool_diary_read(agent_name="claude", wing="wing_app")
        diary_blob = json.dumps(dread)
        assert diary_secret not in diary_blob
        assert PRIVATE_MARKER in diary_blob

        # 4) tool_kg_add
        kg_secret = "MCP_KG_SECRET_444"
        kres = mcp_server.tool_kg_add(
            subject="Alice",
            predicate="shared_note",
            object=f"context <private>{kg_secret}</private> summary",
        )
        assert kres["success"] is True
        assert kg_secret not in kres["fact"]
        assert PRIVATE_MARKER in kres["fact"]
        qres = mcp_server.tool_kg_query("Alice")
        assert kg_secret not in json.dumps(qres)
        assert PRIVATE_MARKER in json.dumps(qres)

        # 5) None of the secrets appeared in WAL logs either
        wal_blob = json.dumps(wal_records)
        for secret in (drawer_secret, update_secret, diary_secret, kg_secret):
            assert secret not in wal_blob

        mcp_server._close_cached_kgs()

    def test_mcp_add_drawer_respects_config_disable(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        palace_dir = tmp_path / "palace"
        cfg_dir = tmp_path / "cfg"
        cfg_dir.mkdir()
        (cfg_dir / "config.json").write_text(
            json.dumps({"redact_private_spans": False}), encoding="utf-8"
        )
        cfg = MempalaceConfig(config_dir=str(cfg_dir), palace_path=str(palace_dir))
        monkeypatch.setattr(mcp_server, "_config", cfg)
        mcp_server._invalidate_overview_caches()

        secret = "MCP_UNREDACTED_WHEN_DISABLED"
        res = mcp_server.tool_add_drawer(
            wing="wing_app",
            room="notes",
            content=f"Keep <private>{secret}</private> verbatim.",
        )
        assert res["success"] is True
        fetched = mcp_server.tool_get_drawer(res["drawer_id"])
        assert secret in fetched["content"]

    def test_knowledge_graph_direct_api_redacts(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MEMPALACE_REDACT_PRIVATE_SPANS", raising=False)
        kg = KnowledgeGraph(db_path=str(tmp_path / "kg.sqlite3"))
        secret = "DIRECT_KG_SECRET_555"
        try:
            kg.add_entity(
                f"Project <private>{secret}</private>",
                entity_type="project",
                properties={"note": f"token <private>{secret}</private>"},
            )
            kg.add_triple(
                "Bob",
                "uses",
                f"service <private>{secret}</private>",
                source_closet=f"closet <private>{secret}</private>",
            )
            facts = kg.query_entity("Bob")
            assert facts
            assert secret not in json.dumps(facts)
            assert PRIVATE_MARKER in json.dumps(facts)
            # Check raw SQLite rows too so nothing leaked into entities/triples tables.
            rows = kg._conn().execute("SELECT name, properties FROM entities").fetchall()
            blob = json.dumps([dict(r) for r in rows])
            assert secret not in blob
        finally:
            kg.close()
