"""Rules this fork adds to the ported detector, each with the text that showed the gap.

Every value here is random or built in pieces at run time, so the file itself holds no
credential-shaped literal. Each rule also has its negatives (text that only talks about the
thing stays as it is) and a linear-time check.
"""

from __future__ import annotations

import random
import string
import time

import pytest

from mempalace.redact import redact

_rng = random.Random(1218)
LOW = string.ascii_lowercase + string.digits


def _rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    while True:
        value = "".join(_rng.choice(alphabet) for _ in range(n))
        # A digit, so a rule that wants one finds it; and no shape rule takes it on its own.
        if any(c.isdigit() for c in value):
            return value


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    return cfg


def _hidden(value: str, text: str) -> bool:
    """No 8-character piece of ``value`` is left in ``text``."""
    return not any(value[i : i + 8] in text for i in range(len(value) - 7))


def _settled(text: str, **kw) -> str:
    out = redact(text, **kw)
    assert redact(out, **kw) == out, "a second pass changed the text"
    return out


def _scales_linearly(make, n: int, factor: int = 8, slack: float = 2.0) -> None:
    def cpu(text):
        best = float("inf")
        for _ in range(3):
            t0 = time.process_time()
            redact(text)
            best = min(best, time.process_time() - t0)
        return best

    small, large = cpu(make(n)), cpu(make(factor * n))
    assert large < factor * slack * small + 0.02, f"{large / max(small, 1e-9):.1f}x: superlinear"


# ── HTTP credentials ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "template",
    [
        'curl -s -H "Authorization: Bearer {v}" https://api.example.invalid/v1/me',
        "Authorization: BEARER {v}",
        "authorization: bearer {v}",
        "Proxy-Authorization: Bearer {v}",
        "Authorization: token {v}",
        "Authorization: {v}",
        '{{"headers": {{"Authorization": "Bearer {v}"}}}}',
        'headers = {{"auth": "Bearer {v}"}}',
        "> GET /v1/me HTTP/1.1\n> Authorization: Bearer {v}\n> Accept: */*",
    ],
)
def test_an_authorization_value_is_hidden_and_its_scheme_stays(template):
    value = _rand(24, LOW)
    text = template.format(v=value)
    out = _settled(text)
    assert _hidden(value, out)
    assert _hidden(value, _settled(text, skip_shapes=True))
    for word in ("Bearer", "BEARER", "bearer", "token"):
        if f"{word} {value}" in text:
            assert f"{word} [redacted" in out


def test_a_basic_credential_is_hidden():
    import base64

    pair = base64.b64encode(f"alice:{_rand(10, LOW)}".encode()).decode()
    out = _settled(f"curl -H 'Authorization: Basic {pair}' https://x.invalid")
    assert pair[:12] not in out and "Authorization: Basic [redacted" in out


@pytest.mark.parametrize(
    "header",
    [
        "Cookie: session={a}; theme={b}",
        "cookie: session={a};theme={b}",
        "--cookie 'session={a}; theme={b}'",
    ],
)
def test_cookie_values_are_hidden_and_their_names_stay(header):
    a, b = _rand(16, LOW), _rand(9, LOW)
    out = _settled(f"curl {header} https://x.invalid".format(a=a, b=b))
    assert _hidden(a, out) and b not in out
    assert "session=[redacted" in out and "theme=[redacted" in out


def test_a_set_cookie_value_is_hidden_and_its_attributes_stay():
    value = _rand(20, LOW)
    out = _settled(f"< Set-Cookie: sid={value}; Path=/; Domain=example.invalid; HttpOnly; Secure")
    assert _hidden(value, out)
    assert "sid=[redacted" in out and "Path=/; Domain=example.invalid; HttpOnly" in out


@pytest.mark.parametrize(
    "text",
    [
        'curl -H "Authorization: Bearer $TOKEN" https://x.invalid',
        'curl -H "Authorization: Bearer ${API_TOKEN}" https://x.invalid',
        "Authorization: Bearer <your-token>",
        '"Authorization": f"Bearer {token}",',
        "Send the token in the Authorization header as a bearer token.",
        "Bearer authentication is the default; Basic authentication is off.",
        "authorization: required for every endpoint",
        "The cookie: chocolate chip, then a second cookie.",
        "Set-Cookie: <name>=<value>",
    ],
)
def test_text_about_http_credentials_stays(text):
    assert redact(text) == text


def test_http_credentials_scale_linearly():
    _scales_linearly(lambda n: "Authorization: Bearer x\nCookie: a=b; " * n, 400)
    _scales_linearly(lambda n: "Cookie: " + "a=b; " * n, 2000)


# ── PEM keys in Bash output ──────────────────────────────────────────────

B64 = string.ascii_letters + string.digits + "+/"
_LABEL = "OPENSSH " + "PRIVATE KEY"


def _pem(lines: int = 25, last: int = 6):
    body = [_rand(64, B64) for _ in range(lines)] + [_rand(last, B64) + "=="]
    text = f"-----BEGIN {_LABEL}-----\n" + "\n".join(body) + f"\n-----END {_LABEL}-----"
    return text, body


def test_a_pem_key_behind_the_bash_output_arrow_is_one_placeholder():
    pem, body = _pem()
    text = "\n".join("→ " + line for line in pem.split("\n"))
    out = _settled(text, skip_shapes=True)
    assert out.startswith("→ [redacted pem sha256:") and out.count("[redacted") == 1
    assert all(_hidden(line, out) for line in body)


def test_a_pem_key_behind_the_arrow_in_a_longer_output_leaves_the_rest():
    pem, body = _pem(lines=3)
    lines = ["$ cat id_ed25519"] + pem.split("\n") + ["done"]
    out = _settled("\n".join("→ " + line for line in lines), skip_shapes=True)
    assert out.startswith("→ $ cat id_ed25519\n→ [redacted pem sha256:")
    assert out.endswith("]\n→ done")
    assert all(_hidden(line, out) for line in body)
