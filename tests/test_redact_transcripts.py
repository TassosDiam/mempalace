"""The detector works on the text a transcript mine actually gets.

``normalize`` turns each tool call into a one-liner (a Bash command cut at 200
characters, an unknown tool's input as JSON cut at 200) and each result into
lines that start with ``→ `` (a Bash output keeps its first and last 20 lines,
an unknown tool's output its first 2048 bytes). These tests feed fake secrets
through those real formatters and redact the result, so a change in either
format shows up here.
"""

from __future__ import annotations

import random
import string

import pytest

from mempalace.normalize import _format_tool_result, _format_tool_use
from mempalace.privacy import redact_private_text

_rng = random.Random(20261218)


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


GITHUB = "gh" + "p_" + _rand(36)
AWS = "AK" + "IA" + _rand(16, string.ascii_uppercase + string.digits)
PASSWORD = _rand(24)
# Lower case and digits: no shape rule takes it, only a name beside it.
PLAIN = _rand(24, string.ascii_lowercase + string.digits)
PEM_LINES = [_rand(64, string.ascii_letters + string.digits + "+/") for _ in range(25)] + [
    _rand(20) + "=="
]
PEM = (
    "-----BEGIN OPENSSH "
    + "PRIVATE KEY-----\n"
    + "\n".join(PEM_LINES)
    + "\n-----END OPENSSH "
    + "PRIVATE KEY-----"
)


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS", raising=False)


def _leaks(secret: str, text: str, window: int = 10) -> list[str]:
    """Pieces of ``secret`` (``window`` characters) left in ``text``."""
    return [
        secret[i : i + window]
        for i in range(0, len(secret) - window + 1)
        if secret[i : i + window] in text
    ]


def _bash(command: str) -> str:
    return redact_private_text(_format_tool_use({"name": "Bash", "input": {"command": command}}))


def _bash_output(output: str) -> str:
    return redact_private_text(_format_tool_result(output, "Bash"))


def test_a_token_in_a_bash_command_is_redacted():
    out = _bash(f"git push https://x-access-token:{GITHUB}@github.com/o/r.git main")
    assert not _leaks(GITHUB, out)


def test_an_env_dump_behind_the_arrow_prefix_is_redacted():
    out = _bash_output(
        f"HOME=/home/user\nDB_PASSWORD={PASSWORD}\nAWS_ACCESS_KEY_ID={AWS}\nSHELL=/bin/bash"
    )
    assert "→ HOME=/home/user" in out and "→ SHELL=/bin/bash" in out
    assert not _leaks(PASSWORD, out) and not _leaks(AWS, out)


def test_a_yaml_password_behind_the_arrow_prefix_is_redacted():
    out = _bash_output(f"database:\n  user: app\n  password: {PLAIN}\n  host: db")
    assert not _leaks(PLAIN, out)


def test_a_pem_key_behind_the_arrow_prefix_is_redacted():
    out = _bash_output(PEM)
    for line in PEM_LINES:
        assert not _leaks(line, out), line[:6]


def test_the_tail_of_a_key_whose_begin_line_was_cut_is_redacted():
    # 66 lines of output: the formatter keeps the first and last 20, so the
    # BEGIN line and the first lines of the key are gone.
    noise = [f"step {i} done" for i in range(40)]
    raw = _format_tool_result("\n".join(noise + PEM.split("\n")), "Bash")
    assert "omitted" in raw and "BEGIN" not in raw
    survivors = [line for line in PEM_LINES if line in raw]
    assert survivors, "precondition: the tail of the key survives the cut"
    out = redact_private_text(raw)
    for line in survivors:
        assert not _leaks(line, out, window=8), line[:6]


@pytest.mark.parametrize(
    "keep",
    [
        pytest.param(
            12, marks=pytest.mark.xfail(strict=True, reason="rule for a cut token comes later")
        ),
        16,
        24,
        30,
    ],
)
def test_a_token_cut_short_by_the_command_limit_leaves_little(keep):
    # The command is cut at 200 characters, keeping "ghp_" and ``keep`` characters of the body.
    prefix = "x" * (200 - len("ghp_") - keep - 1) + " "
    out = _bash(prefix + GITHUB)
    assert out.endswith("...")
    assert not _leaks(GITHUB[4 : 4 + keep], out, window=8)


@pytest.mark.xfail(strict=True, reason="Authorization header rule comes later")
def test_a_bearer_token_in_a_curl_header_is_redacted():
    out = _bash(f'curl -s -H "Authorization: Bearer {PLAIN}" https://api.example.invalid/v1/me')
    assert not _leaks(PLAIN, out)


def test_an_unknown_tool_input_is_redacted():
    out = redact_private_text(
        _format_tool_use(
            {"name": "mcp__deploy__set_secret", "input": {"name": "db", "api_key": PASSWORD}}
        )
    )
    assert out.startswith("[mcp__deploy__set_secret] ")
    assert not _leaks(PASSWORD, out)


def test_an_unknown_tool_output_cut_at_its_byte_limit_is_redacted():
    body = ("log line\n" * 200) + f"token={PASSWORD}\n"
    out = redact_private_text(_format_tool_result(f'{{"api_key": "{PASSWORD}"}}\n' + body, "X"))
    assert not _leaks(PASSWORD, out)
