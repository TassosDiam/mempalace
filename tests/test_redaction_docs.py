"""What the docs say about secret redaction, checked against the code."""

import json
import re
from pathlib import Path

import pytest

from mempalace import redact, redact_gates
from mempalace.personal import mask, rules
from mempalace.privacy import hide_private_text

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "mempalace"
WEBSITE = ROOT / "website"


def _doc(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _guide() -> str:
    return _doc("website/guide/redaction.md")


def _table(text: str, header: str) -> list:
    """The rows of the table that starts with ``header``, each a list of its cells as they read."""
    rows = text.split(header, 1)[1].split("\n\n", 1)[0].strip().split("\n")[1:]
    cells = [[cell.strip() for cell in row.strip("|").split(" | ")] for row in rows]
    return [[cell.strip("| ").strip("`") for cell in row] for row in cells]


def _settings() -> set:
    source = "".join(
        (PACKAGE / name).read_text(encoding="utf-8")
        for name in ("redact.py", "redact_gates.py", "config.py", "personal/rules.py")
    )
    return set(
        re.findall(
            r'"(redact_(?:secrets|output|private_spans|personal)|(?:secret|personal)_[a-z_]+)"',
            source,
        )
    )


def _variables() -> set:
    return {
        name
        for path in PACKAGE.rglob("*.py")
        for name in re.findall(r"MEMPALACE_REDACT_[A-Z_]+", path.read_text(encoding="utf-8"))
    }


def test_the_code_is_read_for_its_settings():
    assert {redact_gates._SECRETS.key, redact_gates._OUTPUT.key} < _settings()
    assert {"secret_patterns", "secret_shapes", "redact_private_spans"} < _settings()
    assert {redact_gates._SECRETS.variable, redact_gates._OUTPUT.variable} < _variables()


@pytest.mark.parametrize("page", ["website/guide/redaction.md", "website/guide/configuration.md"])
def test_every_setting_and_variable_is_described(page):
    text = _doc(page)
    missing = [name for name in sorted(_settings() | _variables()) if f"`{name}`" not in text]
    assert not missing


def test_every_rule_is_listed_and_no_other():
    listed = _guide().split("### Rules", 1)[1].split("\n## ", 1)[0]
    listed = [name for line in listed.split("\n") if line[:2] == "- " for name in _names(line)]
    assert sorted(listed) == sorted(redact.rule_names())


def test_every_kind_of_personal_data_is_shown_as_the_page_says(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    rows = _table(_guide(), "| Rule | Stored | Shown |")
    assert [name for name, _, _ in rows] == list(rules.KINDS)
    for name, stored, shown in rows:
        digits = re.compile(r"_[0-9a-f]{8}\]")
        assert digits.sub("]", mask.current().text(stored)) == digits.sub("]", shown)
        assert f"[{name.upper()}_" in shown
    section = _guide().split("## Personal Data", 1)[1].split("\n## ", 1)[0]
    for nobodys in ("no-reply@kettle.gr", "git@kettle.gr", "192.168.1.5", "8.8.8.8"):
        assert mask.current().text(nobodys) == nobodys
        assert nobodys.partition("kettle")[0] in section


def _names(line: str) -> list:
    return re.findall(r"`([a-z0-9]+)`", line.split(":", 1)[1])


def test_the_page_can_be_found():
    sidebar = _doc("website/.vitepress/config.mts")
    assert "link: '/guide/redaction'" in sidebar
    for page in ("README.md", "website/guide/mining.md", "website/guide/configuration.md"):
        assert "guide/redaction" in _doc(page), page


def test_the_examples_are_what_a_write_does():
    rows = _table(_guide(), "| Text | Stored as |")
    assert len(rows) >= 6
    for text, stored in rows:
        assert redact.redact(hide_private_text(text)) == stored
    assert any(text == stored for text, stored in rows)


def test_the_example_settings_load(tmp_path, monkeypatch):
    blocks = re.findall(r"```json\n(.*?)```", _guide(), re.DOTALL)
    config = next(json.loads(b) for b in blocks if "secret_patterns" in b)
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    (tmp_path / "config.json").write_text(json.dumps(config), encoding="utf-8")
    assert redact.redact("the ticket is acme-4821-kettle") == "the ticket is [redacted custom]"
    assert set(config) <= _settings()


def test_the_messages_the_page_quotes_are_the_ones_that_are_printed():
    from mempalace import output_filter

    text = _guide()
    assert f'"{output_filter.COUNT_KEY}": 3' in text
    assert output_filter._HINT in text


def test_the_logs_that_keep_an_input_as_it_came_are_named_as_a_limit():
    """The page says that some logs are redacted. These are not, for as long as the hooks write them."""
    limits = _guide().split("## What It Does Not Do", 1)[1]
    scripts = {
        "cursor_last_input.log": "hooks/cursor/lib/common.sh",
        "antigravity_last_input.log": "hooks/antigravity/mempal_save_hook_antigravity.sh",
    }
    for log, script in scripts.items():
        kept = f'head -c 4096 > "$MEMPAL_STATE_DIR/{log}"' in _doc(script)
        assert kept == (f"`{log}`" in limits), log
    assert "own logs" not in _guide()


def test_an_artifact_with_a_hidden_secret_is_described_where_patches_are_handed_over():
    for page in (
        "website/reference/cli.md",
        "website/guide/shared-brain.md",
        "website/concepts/agent-logstream.md",
    ):
        assert "--allow-redacted" in _doc(page), page
