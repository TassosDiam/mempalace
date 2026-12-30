"""What ``mempalace init`` gives a model, and what it keeps of the model's reply.

init asks a model two things: whether the folder holds AI conversations, and which
candidate names are people or projects. Excerpts of the folder's files go into both
prompts, so they pass the secret detector first, whether the model runs on this machine
or not. The reply passes the detector before it is stored in ``origin.json`` or printed.
init reads only files ``mempalace mine`` would read, and gives the model only prose.

The fake secrets are built at run time, so no file in the repository holds one.
"""

from __future__ import annotations

import json
import os
import secrets
import string
import sys
from pathlib import Path

import pytest

from mempalace.llm_client import LLMProvider, LLMResponse

_ALNUM = string.ascii_letters + string.digits


def _random(n: int, alphabet: str = _ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


class _Secrets:
    """Fake secrets of three shapes, and the random runs that give each away."""

    def __init__(self):
        self.github_run = _random(36)
        # The detector takes an AWS key only whole: a piece of one matches no rule.
        self.aws_run = _random(16, string.ascii_uppercase + string.digits)
        self.aws = "AK" + "IA" + self.aws_run
        self.password_run = _random(24)
        self.pem_runs = [_random(64) for _ in range(3)] + [_random(20)]
        self.github = "gh" + "p_" + self.github_run
        self.assignment = "DB_PASSWORD=" + self.password_run
        self.pem = (
            "-----BEGIN OPENSSH "
            + "PRIVATE KEY-----\n"
            + "\n".join(self.pem_runs)
            + "\n-----END OPENSSH "
            + "PRIVATE KEY-----"
        )

    @property
    def runs(self) -> list[str]:
        return [self.github_run, self.aws_run, self.password_run, *self.pem_runs]

    def leaked(self, text: str) -> list[str]:
        """Every run, or a 10-character window of one, found in ``text``."""
        found = []
        low = text.lower()
        for run in self.runs:
            for start in (0, (len(run) - 10) // 2, len(run) - 10):
                if run[start : start + 10].lower() in low:
                    found.append(run)
                    break
        return found


@pytest.fixture
def fake():
    return _Secrets()


class _Recorder(LLMProvider):
    """A local model that keeps every prompt and answers each question in kind."""

    name = "recorder"

    def __init__(self, origin_reply: dict | None = None, reason: str = "named in the notes"):
        super().__init__(model="recorder", endpoint="http://localhost:1")
        self.prompts: list[str] = []
        self.origin_reply = origin_reply or {
            "is_ai_dialogue_corpus": False,
            "confidence": 0.2,
            "primary_platform": None,
            "user_name": None,
            "agent_persona_names": [],
            "evidence": ["plain project notes"],
        }
        self.reason = reason

    def check_available(self):
        return True, "ok"

    def classify(self, system, user, json_mode=True, think=None):
        self.prompts.append(f"{system}\n{user}")
        if user.startswith("CANDIDATES:"):
            names = [
                line.split(". ", 1)[1].split("  (currently", 1)[0]
                for line in user.splitlines()
                if line[:1].isdigit() and ". " in line
            ]
            text = json.dumps(
                {
                    "classifications": [
                        {"name": n, "label": "PERSON", "reason": self.reason} for n in names
                    ]
                }
            )
        else:
            text = json.dumps(self.origin_reply)
        return LLMResponse(text=text, model=self.model, provider=self.name, raw={})

    @property
    def sent(self) -> str:
        return "\n".join(self.prompts)


def _notes(fake: _Secrets) -> str:
    return (
        "# Deploy notes\n\n"
        f"Alice Johnson keeps {fake.github} for the Orion deploy.\n"
        f"Alice Johnson set {fake.assignment} on the staging host.\n\n"
        f"```\n{fake.pem}\n```\n\n"
        "Alice Johnson rotates the deploy key after every release of Orion.\n"
        "Bob Stone reviews the Orion release notes with Alice Johnson.\n"
    )


def _project(tmp_path: Path, fake: _Secrets) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "notes.md").write_text(_notes(fake), encoding="utf-8")
    (project / "plan.md").write_text(
        "Alice Johnson and Bob Stone plan the Orion release.\n", encoding="utf-8"
    )
    (project / "todo.txt").write_text("Bob Stone: review the Orion notes.\n", encoding="utf-8")
    return project


def _pass_zero(project: Path, palace: Path, provider):
    from mempalace.cli import _run_pass_zero

    return _run_pass_zero(project_dir=str(project), palace_dir=str(palace), llm_provider=provider)


def _break_detector(monkeypatch, how: str) -> None:
    from mempalace import redact

    if how == "raises":

        def fail(text, *args, **kwargs):
            raise ValueError(f"could not scan {text!r}")

        monkeypatch.setattr(redact, "redact", fail)
    else:

        def unavailable(*args, **kwargs):
            raise redact.SecretPatternsUnavailable("secret_patterns: one does not compile")

        monkeypatch.setattr(redact, "patterns", unavailable)


# ── What the model is given ───────────────────────────────────────────────


def test_origin_excerpts_reach_the_model_redacted(tmp_path, fake):
    project = _project(tmp_path, fake)
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert model.prompts, "the origin question was never asked"
    assert not fake.leaked(model.sent)
    assert "[redacted" in model.sent


def test_an_origin_excerpt_cut_inside_a_secret_shows_none_of_it(tmp_path, fake):
    """The excerpt is cut after the detector ran, so a key across the cut is gone whole."""
    project = tmp_path / "project"
    project.mkdir()
    lead = "Release log for the Orion deploy, kept by Alice Johnson.\n"
    # The excerpt is cut at 800 characters, 16 of them into the key.
    filler = "x" * (800 - len(lead) - 1 - 16)
    (project / "notes.md").write_text(f"{lead}{filler} {fake.aws} done\n", encoding="utf-8")
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert model.prompts
    assert not fake.leaked(model.sent)


def test_corpus_text_for_the_model_is_redacted(tmp_path, fake):
    from mempalace.llm_refine import collect_corpus_text

    text = collect_corpus_text(str(_project(tmp_path, fake)))
    assert "Alice Johnson" in text
    assert not fake.leaked(text)
    assert "[redacted" in text


def test_corpus_text_cut_inside_a_secret_shows_none_of_it(tmp_path, fake):
    from mempalace.llm_refine import collect_corpus_text

    project = tmp_path / "project"
    project.mkdir()
    # The cut at 1000 falls 16 characters into the key.
    (project / "notes.md").write_text("a" * 983 + " " + fake.aws + " end\n", encoding="utf-8")
    text = collect_corpus_text(str(project), max_bytes_per_file=1000)
    assert not fake.leaked(text)


def test_a_file_read_for_the_model_is_redacted_past_the_cut(tmp_path, fake):
    """The detector reads beyond the cut, so a key the cut falls inside is replaced whole."""
    from mempalace.llm_refine import read_for_model

    path = tmp_path / "notes.md"
    path.write_text("a" * 483 + " " + fake.aws + " end\n", encoding="utf-8")
    text = read_for_model(path, 500)
    assert len(text) == 500
    assert not fake.leaked(text)


def _pem_block(lines: int) -> str:
    body = "".join("QUJD" * 16 + "\n" for _ in range(lines))
    return "-----BEGIN RSA " + "PRIVATE KEY-----\n" + body + "-----END RSA " + "PRIVATE KEY-----\n"


@pytest.mark.parametrize("after", ["prose", "secret"])
@pytest.mark.parametrize("shown", [4, 12, 19])
def test_a_secret_cut_by_the_end_of_the_read_is_not_handed_over(tmp_path, fake, shown, after):
    """When more than the lookahead was replaced, the end of the read stands before the cut."""
    from mempalace.llm_refine import REDACT_LOOKAHEAD_CHARS, read_for_model

    pem, end = _pem_block(64), 500 + REDACT_LOOKAHEAD_CHARS
    assert REDACT_LOOKAHEAD_CHARS < len(pem) < end - shown - 8
    # The read ends ``shown`` characters into the key, and the file goes on.
    head = "intro\n" + pem
    head += "b" * (end - len(head) - shown - 1) + " "
    path = tmp_path / "notes.md"
    path.write_text(head + fake.aws + "\n" + {"prose": "Alice " * 5000, "secret": pem * 60}[after])
    text = read_for_model(path, 500)
    assert fake.aws[:4] not in text and "QUJDQUJD" not in text
    # A file that is secrets as far as it is read may give nothing.
    assert text.startswith("intro\n[redacted pem") if after == "prose" else len(text) < 500


def test_a_file_that_starts_with_a_long_secret_still_gives_a_full_sample(tmp_path):
    from mempalace.llm_refine import read_for_model

    path = tmp_path / "README.md"
    path.write_text(_pem_block(150) + "Alice Johnson runs it. " * 400, encoding="utf-8")
    text = read_for_model(path, 500)
    assert len(text) == 500 and "Alice Johnson" in text


def test_a_file_that_the_read_reaches_the_end_of_keeps_its_last_words(tmp_path):
    from mempalace.llm_refine import REDACT_LOOKAHEAD_CHARS, read_for_model

    path, words = tmp_path / "notes.md", "word " * 2000
    for size in (0, 300, 500, 500 + REDACT_LOOKAHEAD_CHARS):
        path.write_text(words[:size], encoding="utf-8")
        assert read_for_model(path, 500) == words[: min(size, 500)]
    pem = _pem_block(64)
    for size in (len(pem) + 40, 500 + REDACT_LOOKAHEAD_CHARS):  # the second ends where a read does
        tail = words[: size - len(pem) - 4] + " end"
        path.write_text(pem + tail, encoding="utf-8")
        assert read_for_model(path, 500).endswith(tail)


def test_entity_refinement_is_given_redacted_corpus_text(tmp_path, fake, monkeypatch):
    from mempalace import llm_refine
    from mempalace.project_scanner import discover_entities

    given = []

    def capture(detected, corpus_text, provider, **kwargs):
        given.append(corpus_text)
        return llm_refine.RefineResult(detected, 0, 0, [], 0, 0, False)

    monkeypatch.setattr(llm_refine, "refine_entities", capture)
    discover_entities(str(_project(tmp_path, fake)), llm_provider=_Recorder(), show_progress=False)
    assert given and "Alice Johnson" in given[0]
    assert not fake.leaked(given[0])


def test_init_end_to_end_sends_no_secret_to_a_local_model(tmp_path, fake, monkeypatch):
    from unittest.mock import patch

    from mempalace.cli import cmd_init

    project = _project(tmp_path, fake)
    model = _Recorder()
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(tmp_path / "palace"))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    with (
        patch("mempalace.cli.get_provider", return_value=model),
        patch("mempalace.cli._maybe_run_mine_after_init"),
    ):
        cmd_init(_init_args(project))
    assert len(model.prompts) >= 2, "both questions should have reached the model"
    assert not fake.leaked(model.sent)


# ── When the detector fails, nothing goes to the model ─────────────────────


WHY = {
    "raises": "the secret detector raised ValueError",
    "unavailable": "secret redaction is unavailable",
}


@pytest.mark.parametrize("how", WHY)
def test_no_origin_question_when_the_detector_fails(tmp_path, fake, monkeypatch, capsys, how):
    project = _project(tmp_path, fake)
    _break_detector(monkeypatch, how)
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert model.prompts == []
    assert f"origin tier: {WHY[how]}" in capsys.readouterr().out
    origin = tmp_path / "palace" / ".mempalace" / "origin.json"
    assert not origin.exists() or not fake.leaked(origin.read_text(encoding="utf-8"))


@pytest.mark.parametrize("how", WHY)
def test_no_refinement_when_the_detector_fails(tmp_path, fake, monkeypatch, capsys, how):
    from mempalace.project_scanner import discover_entities

    project = _project(tmp_path, fake)
    _break_detector(monkeypatch, how)
    model = _Recorder()
    discover_entities(str(project), llm_provider=model, show_progress=False)
    assert model.prompts == []
    assert f"LLM refine skipped: {WHY[how]}" in capsys.readouterr().err


# ── What is kept of the reply ─────────────────────────────────────────────


def _quoting_reply(fake: _Secrets) -> dict:
    return {
        "is_ai_dialogue_corpus": True,
        "confidence": 0.9,
        "primary_platform": f"Claude via {fake.github}",
        "user_name": f"Alice {fake.assignment}",
        "agent_persona_names": [f"Echo {fake.github}"],
        "evidence": [f"the notes quote {fake.github} and {fake.assignment}"],
    }


def test_origin_reply_is_redacted_before_it_is_stored_or_printed(tmp_path, fake, capsys):
    project = tmp_path / "project"
    project.mkdir()
    (project / "notes.md").write_text("User: hello\nAssistant: hi\n" * 5, encoding="utf-8")
    palace = tmp_path / "palace"
    wrapped = _pass_zero(project, palace, _Recorder(origin_reply=_quoting_reply(fake)))
    stored = (palace / ".mempalace" / "origin.json").read_text(encoding="utf-8")
    assert "[redacted" in stored
    assert not fake.leaked(stored)
    assert not fake.leaked(json.dumps(wrapped))
    assert not fake.leaked(capsys.readouterr().out)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_origin_json_is_private(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "notes.md").write_text("User: hello\nAssistant: hi\n" * 5, encoding="utf-8")
    palace = tmp_path / "palace"
    _pass_zero(project, palace, None)
    origin = palace / ".mempalace" / "origin.json"
    assert origin.stat().st_mode & 0o777 == 0o600


def test_refine_reason_is_redacted(fake):
    from mempalace.llm_refine import refine_entities

    detected = {
        "people": [],
        "projects": [],
        "uncertain": [{"name": "Alice Johnson", "type": "uncertain", "signals": ["prose"]}],
    }
    model = _Recorder(reason=f"she posted {fake.github} in the notes")
    result = refine_entities(detected, "Alice Johnson wrote the notes.", model, show_progress=False)
    signals = json.dumps(result.merged)
    assert "Alice Johnson" in signals
    assert not fake.leaked(signals)


def test_refine_drops_the_reason_when_the_detector_fails(fake, monkeypatch):
    from mempalace.llm_refine import refine_entities

    detected = {
        "people": [],
        "projects": [],
        "uncertain": [{"name": "Alice Johnson", "type": "uncertain", "signals": ["prose"]}],
    }
    model = _Recorder(reason=f"she posted {fake.github} in the notes")
    _break_detector(monkeypatch, "raises")
    result = refine_entities(detected, "Alice Johnson wrote the notes.", model, show_progress=False)
    assert not fake.leaked(json.dumps(result.merged))


# ── Only what mine would read, and only prose for the model ────────────────


def test_a_gitignored_file_is_not_read(tmp_path, fake):
    from mempalace.entity_detector import scan_for_detection
    from mempalace.llm_refine import collect_corpus_text

    project = _project(tmp_path, fake)
    (project / ".gitignore").write_text("private.md\n", encoding="utf-8")
    (project / "private.md").write_text(
        "Carol Danvers wrote IGNOREDMARKER in the private notes.\n", encoding="utf-8"
    )
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert model.prompts
    assert "IGNOREDMARKER" not in model.sent
    assert "IGNOREDMARKER" not in collect_corpus_text(str(project))
    assert "private.md" not in {p.name for p in scan_for_detection(str(project))}


def test_a_file_excluded_in_mempalace_yaml_is_not_read(tmp_path, fake):
    from mempalace.entity_detector import scan_for_detection
    from mempalace.llm_refine import collect_corpus_text

    project = _project(tmp_path, fake)
    (project / "mempalace.yaml").write_text(
        "wing: project\nrooms:\n- name: general\n  description: all\nexclude_patterns:\n- drafts/\n",
        encoding="utf-8",
    )
    (project / "drafts").mkdir()
    (project / "drafts" / "draft.md").write_text(
        "Carol Danvers wrote EXCLUDEDMARKER in a draft.\n", encoding="utf-8"
    )
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert "EXCLUDEDMARKER" not in model.sent
    assert "EXCLUDEDMARKER" not in collect_corpus_text(str(project))
    assert "draft.md" not in {p.name for p in scan_for_detection(str(project))}


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges")
def test_a_linked_file_is_not_read(tmp_path, fake):
    from mempalace.entity_detector import scan_for_detection
    from mempalace.llm_refine import collect_corpus_text

    project = _project(tmp_path, fake)
    outside = tmp_path / "outside.md"
    outside.write_text("Carol Danvers wrote LINKEDMARKER outside the project.\n")
    os.symlink(outside, project / "linked.md")
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert "LINKEDMARKER" not in model.sent
    assert "LINKEDMARKER" not in collect_corpus_text(str(project))
    assert "linked.md" not in {p.name for p in scan_for_detection(str(project))}


def test_without_prose_the_model_is_given_no_file(tmp_path):
    """Config and code files are not a fallback for the model, as they still are locally."""
    from mempalace.entity_detector import scan_for_detection
    from mempalace.llm_refine import collect_corpus_text

    project = tmp_path / "project"
    project.mkdir()
    (project / "settings.yaml").write_text("owner: CONFIGMARKER Alice\n", encoding="utf-8")
    (project / "app.json").write_text('{"owner": "CONFIGMARKER Bob"}\n', encoding="utf-8")
    model = _Recorder()
    _pass_zero(project, tmp_path / "palace", model)
    assert "CONFIGMARKER" not in model.sent
    assert "CONFIGMARKER" not in collect_corpus_text(str(project))
    # Local detection, which sends nothing, still reads them.
    assert {p.name for p in scan_for_detection(str(project))} == {"settings.yaml", "app.json"}


# ── Asking before an external endpoint ────────────────────────────────────


def _init_args(project_dir: Path, **overrides):
    import argparse

    base = dict(
        dir=str(project_dir),
        yes=True,
        lang=None,
        llm=False,
        no_llm=False,
        llm_provider="ollama",
        llm_model="gemma4:e4b",
        llm_endpoint=None,
        llm_api_key=None,
        accept_external_llm=False,
        palace=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _external(source):
    from unittest.mock import MagicMock

    p = MagicMock()
    p.check_available.return_value = (True, "ok")
    p.is_external_service = True
    p.api_key_source = source
    p.endpoint = "https://llm.external.example/v1"
    p.classify.return_value = MagicMock(text='{"classifications": []}')
    return p


def _run_init(tmp_path, monkeypatch, provider, *, answer=None, **overrides):
    from unittest.mock import patch

    from mempalace.cli import cmd_init

    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    (project / "notes.md").write_text("Alice Johnson runs the Orion deploy.\n" * 3)
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(tmp_path / "palace"))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "config"))
    asked = []

    def fake_input(prompt=""):
        asked.append(prompt)
        if answer is None:
            raise EOFError
        return answer

    with (
        patch("mempalace.cli.get_provider", return_value=provider),
        patch("mempalace.cli._maybe_run_mine_after_init"),
        patch("builtins.input", fake_input),
    ):
        cmd_init(_init_args(project, **overrides))
    return asked


@pytest.mark.parametrize("source", ["flag", None, "env"])
def test_an_external_endpoint_is_asked_for_whatever_the_key_source(tmp_path, monkeypatch, source):
    provider = _external(source)
    asked = _run_init(tmp_path, monkeypatch, provider, answer="n")
    assert asked, f"no question before an external endpoint (key source {source!r})"
    assert not provider.classify.called
    # Asked before the availability probe too: the endpoint hears nothing, not even the key.
    assert not provider.check_available.called


def test_no_answer_means_no(tmp_path, monkeypatch, capsys):
    provider = _external("flag")
    asked = _run_init(tmp_path, monkeypatch, provider, answer=None)
    assert asked
    assert not provider.classify.called
    assert "--accept-external-llm" in capsys.readouterr().out


def test_a_yes_sends(tmp_path, monkeypatch):
    provider = _external("flag")
    asked = _run_init(tmp_path, monkeypatch, provider, answer="y")
    assert asked
    assert provider.check_available.called
    assert provider.classify.called


def test_the_accept_variable_does_not_answer_the_question(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_ACCEPT_EXTERNAL_LLM", "1")
    provider = _external("flag")
    asked = _run_init(tmp_path, monkeypatch, provider, answer=None)
    assert asked
    assert not provider.classify.called


def test_nothing_is_asked_about_what_the_level_refuses(tmp_path, monkeypatch, capsys):
    from mempalace.egress import EgressRefused

    provider = _external("flag")
    provider.admit.side_effect = EgressRefused("text for the LLM (external)", "Only ask allows it.")
    asked = _run_init(tmp_path, monkeypatch, provider, answer="y", accept_external_llm=True)
    assert asked == []
    assert not provider.check_available.called
    assert not provider.classify.called
    said = capsys.readouterr().out
    assert "LLM skipped: Refused: text for the LLM (external).\n  Only ask allows it." in said


def test_the_accept_flag_skips_the_question(tmp_path, monkeypatch):
    provider = _external(None)
    asked = _run_init(tmp_path, monkeypatch, provider, answer=None, accept_external_llm=True)
    assert asked == []
    assert provider.classify.called
