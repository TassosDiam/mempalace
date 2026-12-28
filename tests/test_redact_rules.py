"""Rules this fork adds to the ported detector, each with the text that showed the gap.

Every value here is random or built in pieces at run time, so the file itself holds no
credential-shaped literal. Each rule also has its negatives (text that only talks about the
thing stays as it is) and a linear-time check.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import string
import time

import pytest

from mempalace.redact import _hash_key, redact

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


@pytest.mark.parametrize(
    "template",
    [
        "Set-Cookie: Path=cookie:sid={v}; HttpOnly",
        "Cookie: a=$x;cookie:sid={v}",
        "Cookie: path=cookie:path=cookie:sid={v}",
    ],
)
def test_a_cookie_header_inside_a_kept_value_is_still_read(template):
    # A value that is kept (an attribute's, or one that reads as a reference) may hold a cookie
    # header of its own, and the pair after that header is a cookie.
    value = _rand(14, LOW)
    out = _settled(template.format(v=value), skip_shapes=True)
    assert value not in out and "sid=[redacted assignment]" in out


def test_http_credentials_scale_linearly():
    _scales_linearly(lambda n: "Authorization: Bearer x\nCookie: a=b; " * n, 400)
    _scales_linearly(lambda n: "Cookie: " + "a=b; " * n, 2000)
    # A cookie header inside the values of another: each one used to walk the rest again.
    _scales_linearly(lambda n: "Set-Cookie: " + "a=Cookie:b=c; " * n, 200)
    _scales_linearly(lambda n: "cookie: " + "a=cookie:b=c; " * n, 200)
    _scales_linearly(lambda n: "Cookie: path=" + "cookie:path=" * n, 500)
    _scales_linearly(lambda n: "Cookie: a=" + "cookie:a=" * n, 500)
    _scales_linearly(lambda n: "Cookie: a=" + "cookie:a=" * n + ";" + " " * n, 500)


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
    assert out.startswith("→ [redacted pem hmac:") and out.count("[redacted") == 1
    assert all(_hidden(line, out) for line in body)


def test_a_pem_key_behind_the_arrow_in_a_longer_output_leaves_the_rest():
    pem, body = _pem(lines=3)
    lines = ["$ cat id_ed25519"] + pem.split("\n") + ["done"]
    out = _settled("\n".join("→ " + line for line in lines), skip_shapes=True)
    assert out.startswith("→ $ cat id_ed25519\n→ [redacted pem hmac:")
    assert out.endswith("]\n→ done")
    assert all(_hidden(line, out) for line in body)


def test_the_tail_of_a_pem_key_whose_begin_line_was_cut_is_one_placeholder():
    pem, body = _pem()
    tail = pem.split("\n")[9:]
    out = _settled("\n".join(["step 39 done"] + tail), skip_shapes=True)
    assert out.startswith("step 39 done\n[redacted pem hmac:") and out.count("[redacted") == 1
    assert all(_hidden(line, out) for line in body[8:])


def test_the_tail_after_the_omitted_lines_marker_is_redacted():
    pem, body = _pem(last=3)
    lines = ["... [40 lines omitted] ..."] + pem.split("\n")[12:]
    out = _settled("\n".join("→ " + line for line in lines), skip_shapes=True)
    assert out.startswith("→ ... [40 lines omitted] ...\n→ [redacted pem hmac:")
    assert all(_hidden(line, out) for line in body[11:])
    assert body[-1] not in out


def test_the_tail_of_a_pem_key_in_a_json_string_is_redacted():
    pem, body = _pem()
    text = '{"stdout": "' + "\\n".join(pem.split("\n")[20:]) + '\\n"}'
    out = _settled(text, skip_shapes=True)
    assert all(_hidden(line, out) for line in body[19:])
    assert out.endswith('\\n"}')


@pytest.mark.parametrize(
    "text",
    [
        f"-----END {_LABEL}-----",
        f"The file ends with\n-----END {_LABEL}-----",
        f"ok\n-----END {_LABEL}-----",
        f"see the footer below\n\n-----END {_LABEL}-----\nthen nothing",
    ],
)
def test_an_end_line_with_no_key_before_it_stays(text):
    assert redact(text) == text


def test_pem_tails_scale_linearly():
    _scales_linearly(lambda n: f"-----END {_LABEL}-----\n" * n, 500)
    _scales_linearly(lambda n: ("A" * 64 + "\n") * n + "x y\n" + f"-----END {_LABEL}-----", 500)
    _scales_linearly(lambda n: ("A" * 64 + "\n" + f"-----END {_LABEL}-----\n") * n, 300)


@pytest.mark.parametrize("lead", ["", "→ ", "     4→"])
def test_a_header_line_that_names_another_begin_line_does_not_hide_the_key(lead):
    pem, body = _pem(lines=3)
    lines = pem.split("\n")
    lines.insert(1, f"Comment: copied from -----BEGIN {_LABEL}-----")
    out = _settled("\n".join(lead + line for line in lines), skip_shapes=True)
    assert all(_hidden(line, out) for line in body)


def test_pem_header_lines_scale_linearly():
    # Every header value holds the BEGIN line of the next "key": each used to read the rest.
    begin = f"-----BEGIN {_LABEL}-----"
    _scales_linearly(lambda n: ("Comment: " + begin + "\r\n") * n, 100)
    _scales_linearly(lambda n: ("→ X: " + begin + "\n") * n, 100)
    _scales_linearly(lambda n: ("X: " + begin + "\\n") * n, 100)
    _scales_linearly(lambda n: ("X: " + begin + "%0A") * n, 100)


# ── Tokens cut short by a length limit ───────────────────────────────────

_PREFIXES = [
    "sk-" + "ant-api03-",
    "sk-" + "proj-",
    "sk-",
    "gh" + "p_",
    "gh" + "s_",
    "github" + "_pat_",
    "xo" + "xb-",
    "xa" + "pp-",
    "AK" + "IA",
    "AI" + "za",
    "GOC" + "SPX-",
    "nt" + "n_",
    "do" + "p_v1_",
    "shp" + "at_",
    "gl" + "pat-",
    "sk" + "_live_",
    "wh" + "sec_",
    "SG" + ".",
    "AGE-SECRET" + "-KEY-",
    "sb" + "p_",
    "NR" + "AK-",
    "ls" + "v2_",
    "sntr" + "yu_",
    "ts" + "key-auth-",
    "hv" + "s.",
    "py" + "pi-AgE",
    "dckr" + "_pat_",
]


@pytest.mark.parametrize("prefix", _PREFIXES)
@pytest.mark.parametrize("kept", [4, 12, 30])
@pytest.mark.parametrize("cut", ["...", "…", "... [truncated, 5120 chars]"])
def test_a_token_cut_by_a_length_limit_is_hidden(prefix, kept, cut):
    alphabet = string.ascii_uppercase + string.digits if prefix.startswith("AK") else None
    partial = _rand(kept, alphabet) if alphabet else _rand(kept)
    text = f"[Bash] git push https://{'x' * 120} {prefix}{partial}{cut}"
    out = _settled(text, skip_shapes=True)
    assert partial not in out and f"{prefix}{partial[:4]}" not in out
    assert out.endswith(cut) and "[redacted" in out


@pytest.mark.parametrize(
    "text",
    [
        "A classic token starts with ghp_... and a fine-grained one with github_pat_...",
        "Keys look like sk-... or sk-ant-...",
        "AKIA... is an access key id; ASIA... a temporary one.",
        "the task-list... and risk-free... stay",
        "Shopify tokens start shp" + "at_... and GitLab ones gl" + "pat-...",
        "Tailscale keys look like ts" + "key-client-... or ts" + "key-auth-k...",
    ],
)
def test_a_prefix_with_nothing_after_it_stays(text):
    assert redact(text) == text


def test_cut_tokens_scale_linearly():
    _scales_linearly(lambda n: "ghp_abcd " * n, 2000)
    _scales_linearly(lambda n: ("sk-" + "a" * 50 + " ") * n, 400)


# ── Kubernetes Secrets ───────────────────────────────────────────────────


def _secret_yaml(a, b, c, lead=""):
    lines = [
        "apiVersion: v1",
        "data:",
        f"  tls.key: {a}",
        f"  username: {b}",
        "kind: Secret",
        "metadata:",
        "  name: db-credentials",
        "  namespace: prod",
        "stringData:",
        "  config.yaml: |",
        "    host: db.prod.internal",
        f"    auth: {c}",
        "type: Opaque",
    ]
    return "\n".join(lead + line for line in lines)


@pytest.mark.parametrize("lead", ["", "→ ", "     7→"])
def test_the_values_of_a_kubernetes_secret_are_hidden(lead):
    a, b, c = _rand(12, B64), _rand(8, LOW), _rand(10, LOW)
    out = _settled(_secret_yaml(a, b, c, lead), skip_shapes=True)
    for value in (a, b, c):
        assert value not in out
    for kept in ("tls.key: [redacted", "username: [redacted", "config.yaml: |", "kind: Secret"):
        assert kept in out
    assert "name: db-credentials" in out and "namespace: prod" in out and "type: Opaque" in out


def test_the_values_of_a_kubernetes_secret_in_json_are_hidden():
    a, b = _rand(12, B64), _rand(8, LOW)
    text = (
        '{"apiVersion": "v1", "data": {"tls.key": "%s", "username": "%s"}, '
        '"kind": "Secret", "metadata": {"name": "db"}}' % (a, b)
    )
    out = _settled(text, skip_shapes=True)
    assert a not in out and b not in out
    assert '"tls.key": "[redacted assignment]"' in out and '"name": "db"' in out


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: v1\nkind: ConfigMap\ndata:\n  log.level: debug\n  region: eu-west-1\n",
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\n  labels:\n    app: api\n",
        "Use a Secret (kind: Secret) and read it with data: from the volume.",
    ],
)
def test_text_that_is_not_a_secrets_data_stays(text):
    assert redact(text) == text


def _bash_output(lines, n=20):
    """Lines as the conversation miner writes a Bash result: each behind the arrow, and only
    the first and last ``n`` when there are more than 2n, with an omission line between."""
    if len(lines) <= 2 * n:
        return "→ " + "\n→ ".join(lines)
    omitted = len(lines) - 2 * n
    return (
        "→ "
        + "\n→ ".join(lines[:n])
        + f"\n→ ... [{omitted} lines omitted] ..."
        + "\n→ "
        + "\n→ ".join(lines[-n:])
    )


def _b64(n):
    # base64 of a random value: a multiple of 4 characters.
    return _rand(n - n % 4, B64)


def test_secret_values_after_the_omission_line_are_hidden():
    values = [_b64(16) for _ in range(60)]
    lines = ["apiVersion: v1", "data:"] + [f"  key{i}: {v}" for i, v in enumerate(values)]
    lines += ["kind: Secret", "metadata:", "  name: db", "type: Opaque"]
    out = _settled("[Bash] kubectl get secret db -o yaml\n" + _bash_output(lines), skip_shapes=True)
    assert not [v for v in values if v in out]
    assert "lines omitted]" in out and "→   key59: [redacted assignment]" in out


@pytest.mark.parametrize("tool_line", ["[Bash] kubectl -n prod get secret db -o yaml\n", ""])
def test_secret_values_are_hidden_when_the_kind_line_was_cut(tool_line):
    # kubectl prints keys in order, so "kind:" comes after "data:"; a long metadata block puts it
    # in the omitted middle.
    values = [_b64(24) for _ in range(30)]
    lines = ["apiVersion: v1", "data:"] + [f"  key{i}: {v}" for i, v in enumerate(values)]
    lines += ["kind: Secret", "metadata:", "  annotations:"]
    lines += [f"    note{i}: value {i}" for i in range(25)]
    lines += ["  name: db", "type: Opaque"]
    out = _settled(tool_line + _bash_output(lines), skip_shapes=True)
    assert "kind: Secret" not in out
    assert not [v for v in values if v in out]
    # After the cut, deeper lines are taken as the block's (the cut hid where it ended); a line
    # back at the top level ends it.
    assert out.endswith("→ type: Opaque")


@pytest.mark.parametrize("lead", ["→ ", "     7→"])
def test_a_block_scalar_behind_the_arrow_is_hidden(lead):
    a, b = _rand(20), _rand(20)
    text = "\n".join(lead + line for line in ["password: |", f"  {a}", f"  {b}", "user: app"])
    out = _settled(text, skip_shapes=True)
    assert a not in out and b not in out and out.endswith(lead + "user: app")


def test_a_block_scalar_cut_by_the_omission_line_is_hidden():
    body = [_rand(40) for _ in range(50)]
    lines = ["config:", "  private_key: |"] + [f"    {x}" for x in body] + ["  user: app"]
    out = _settled(_bash_output(lines), skip_shapes=True)
    assert not [x for x in body if x in out] and out.endswith("→   user: app")


@pytest.mark.parametrize(
    "text",
    [
        # A ConfigMap's data, cut so that no kind line is left: plain values stay.
        _bash_output(["data:"] + [f"  key{i}: value-{i}.example" for i in range(50)]),
        # Short values that happen to be base64 letters (a flag, a port) are not a Secret's.
        "data:\n  enabled: true\n  port: 8080\n  mode: prod",
        # Nested under something else: not a Secret's top-level data.
        "spec:\n  data:\n    a: " + "QUJDREVGR0hJSktMTU5PUFFSU1RV",
    ],
)
def test_data_that_is_not_a_secrets_stays(text):
    assert redact(text, skip_shapes=True) == text


def test_blanks_after_a_secret_value_stay_and_the_value_goes():
    a, b = _b64(16), _b64(12)
    out = _settled(f"kind: Secret\ndata:\n  a: {a}   \n  b: {b}\t\r\n", skip_shapes=True)
    hidden = "[redacted assignment]"
    assert out == f"kind: Secret\ndata:\n  a: {hidden}   \n  b: {hidden}\t\r\n"


def test_kubernetes_secrets_scale_linearly():
    _scales_linearly(lambda n: "kind: Secret\ndata:\n" + "  k: v\n" * n, 500)
    _scales_linearly(lambda n: 'kind: Secret {"data": {' + '"k": "v", ' * n + "}}", 500)
    _scales_linearly(lambda n: "data:\n" + "  k: QUJDREVGR0hJSktM\n" * n, 500)
    _scales_linearly(lambda n: "→ data:\n" + "→ ... [3 lines omitted] ...\n" * n, 500)
    _scales_linearly(lambda n: "→ password: |\n" + "→   x\n" * n, 500)
    _scales_linearly(lambda n: "get secret\n" + "data:\n  k: v\n" * n, 500)
    # A value followed by a long run of blanks and one more character: each longer reading of the
    # value used to scan the blanks again.
    _scales_linearly(lambda n: "kind: Secret\ndata:\n  a: x" + " " * n + "y", 500)
    _scales_linearly(lambda n: "data:\na: x" + " " * n + "y", 500)
    _scales_linearly(lambda n: "get secret\nstringData:\n  a: x" + "\t" * n + "y", 500)


# ── .netrc ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "template",
    [
        "machine api.example.invalid login alice password {v}",
        "machine api.example.invalid\n  login alice\n  password {v}\n",
        "→ machine api.example.invalid\n→   login alice\n→   password {v}",
        "     1→machine git.example.invalid login alice password {v}",
        "default login anonymous password {v}",
        "machine 127.0.0.1:8080 login bob account {v}",
        "machine api.example.invalid\n  2→login alice\n  3→password {v}",
        '{{"stdout": "machine api.example.invalid\\nlogin alice\\npassword {v}\\n"}}',
    ],
)
def test_a_netrc_password_is_hidden_and_the_rest_stays(template):
    value = _rand(10, LOW)
    out = _settled(template.format(v=value), skip_shapes=True)
    assert value not in out and "[redacted assignment]" in out
    assert "alice" in out or "anonymous" in out or "bob" in out


@pytest.mark.parametrize(
    "text",
    [
        "Enter your login and password below.",
        "machine learning login page password reset",
        "The password is in the vault, and the account manager has it.",
    ],
)
def test_text_about_logins_stays(text):
    assert redact(text) == text


def test_netrc_scales_linearly():
    _scales_linearly(lambda n: "machine a.b login x " * n, 400)
    _scales_linearly(lambda n: "machine a.b " + "login x " * n, 400)
    # Runs of the Bash output arrow, which both a separator and a host could take.
    _scales_linearly(lambda n: "password machine " + "→" * n + "abc", 500)
    _scales_linearly(lambda n: "password machine a.b" + "→" * n + "z", 300)
    _scales_linearly(lambda n: "password " + "machine→" * n, 500)
    _scales_linearly(lambda n: "account machine " + "1→" * n + " x", 500)


# ── Wallet recovery phrases ──────────────────────────────────────────────


def test_the_wordlist_is_bip39_english():
    import hashlib

    from mempalace.bip39_words import BIP39_ENGLISH

    words = sorted(BIP39_ENGLISH)
    assert len(words) == 2048 and words[0] == "abandon" and words[-1] == "zoo"
    digest = hashlib.sha256(("\n".join(words) + "\n").encode()).hexdigest()
    assert digest == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def _phrase(n: int) -> list:
    from mempalace.bip39_words import BIP39_ENGLISH

    return _rng.sample(sorted(BIP39_ENGLISH), n)


@pytest.mark.parametrize(
    "layout",
    [
        lambda w: " ".join(w),
        lambda w: "\n".join(f"{i}. {x}" for i, x in enumerate(w, 1)),
        lambda w: "\n".join(f"→ {i}) {x}" for i, x in enumerate(w, 1)),
        lambda w: "[" + ", ".join(f'"{x}"' for x in w) + "]",
        lambda w: '{"stdout": "' + "\\n".join(w) + '"}',
    ],
)
@pytest.mark.parametrize("n", [12, 24])
def test_a_recovery_phrase_is_one_placeholder(layout, n):
    words = _phrase(n)
    # "Done" is capitalised: a listed word right after the phrase would be taken with it.
    text = "My seed, keep it safe:\n" + layout(words) + "\nDone."
    out = _settled(text, skip_shapes=True)
    assert out.startswith("My seed, keep it safe:\n") and out.endswith("\nDone.")
    assert out.count("[redacted mnemonic hmac:") == 1
    assert sum(w in out.split() for w in words) <= 1


@pytest.mark.parametrize(
    "text",
    [
        " ".join(["abandon", "ability", "able", "about", "above", "absent"] * 2)[:-1],
        "word " * 11,
        "Add more about this later: you can also ask what the main problem was and why.",
        " ".join(["abandon"] * 6 + ["the"] + ["abandon"] * 6),
        # Listed words repeated, as filler in a test or a document: few different words.
        "long text " * 50,
        "echo " * 60,
        "word sun word sun word sun word sun word sun word sun word sun",
        # Words glued to a number are identifiers, not words of a phrase.
        " ".join(f"word{i}" for i in range(40)),
    ],
)
def test_text_that_is_not_a_phrase_stays(text):
    assert redact(text) == text


def test_a_phrase_with_a_repeated_word_is_still_hidden():
    words = _phrase(12)
    words[7], words[10] = words[2], words[2]  # 10 different words of 12
    out = _settled(" ".join(words), skip_shapes=True)
    assert out.startswith("[redacted mnemonic hmac:") and out.count("[redacted") == 1


def test_a_phrase_inside_repeated_filler_is_hidden():
    words = _phrase(12)
    out = _settled("echo " * 20 + " ".join(words) + " echo" * 20, skip_shapes=True)
    assert out.count("[redacted mnemonic hmac:") == 1
    assert not any(w in out.split() for w in words if w != "echo")


def _table(words, columns=4):
    rows = [words[i : i + columns] for i in range(0, len(words), columns)]
    head = "| " + " | ".join(str(i) for i in range(1, columns + 1)) + " |"
    rule = "|" + "---|" * columns
    return "\n".join([head, rule] + ["| " + " | ".join(r) + " |" for r in rows])


@pytest.mark.parametrize(
    "layout",
    [
        lambda w: " ".join(x.capitalize() for x in w),
        lambda w: " ".join(x.upper() for x in w),
        lambda w: " ".join([w[0].capitalize()] + w[1:]),
        lambda w: "-".join(w),
        lambda w: " ".join(f"({i}) {x}" for i, x in enumerate(w, 1)),
        lambda w: " ".join(f"#{i} {x}" for i, x in enumerate(w, 1)),
        lambda w: "\n".join(f"- {x}" for x in w),
        lambda w: "\n".join(f"* {x}" for x in w),
        lambda w: "\n".join(f"• {x}" for x in w),
        _table,
        lambda w: "\n".join(f"→ {i:>2}. {x.capitalize()}" for i, x in enumerate(w, 1)),
    ],
    ids=[
        "title-case",
        "upper-case",
        "first-capital",
        "hyphens",
        "paren-numbers",
        "hash-numbers",
        "dash-bullets",
        "star-bullets",
        "dot-bullets",
        "table",
        "arrow-numbered-capitals",
    ],
)
@pytest.mark.parametrize("n", [12, 24])
def test_a_recovery_phrase_in_any_case_or_list_form_is_hidden(layout, n):
    import re

    frame = {"backup", "phrase", "written", "down"}
    words = [w for w in _phrase(n + 4) if w not in frame][:n]
    text = "Backup phrase:\n" + layout(words) + "\nWritten down."
    out = _settled(text, skip_shapes=True)
    assert out.startswith("Backup phrase:") and out.endswith("Written down.")
    assert out.count("[redacted mnemonic hmac:") == 1
    left = {t.lower() for t in re.findall(r"[A-Za-z]+", out)} - frame
    assert not left & set(words)


@pytest.mark.parametrize(
    "text",
    [
        # Title case and capitals in prose and logs: list words, but few of them in a row.
        "The Quick Brown Fox Jumps Over The Lazy Dog Again And Again",
        "ERROR WARNING ERROR WARNING ERROR WARNING ERROR WARNING ERROR WARNING ERROR WARNING",
        # A table or a bullet list of a few repeated words.
        "\n".join("| name | type | size | date |" for _ in range(6)),
        "\n".join(f"- {w}" for w in ["apple", "banana", "apple", "banana"] * 5),
        # Hyphenated names and numbered steps of ordinary prose.
        "state-of-the-art, end-to-end, well-known and so on",
        "(1) open the file (2) read it (3) close it (4) save it",
    ],
)
def test_text_in_other_cases_and_lists_that_is_not_a_phrase_stays(text):
    assert redact(text) == text


def test_recovery_phrases_scale_linearly():
    _scales_linearly(lambda n: "abandon " * n, 2000)
    _scales_linearly(lambda n: "abandon zzzzzzzzzz " * n, 2000)
    _scales_linearly(lambda n: ("abandon " * 11 + "11111111111 ") * n, 200)
    _scales_linearly(lambda n: "Abandon-" * n, 2000)
    _scales_linearly(lambda n: "| (1) #2 • * - " * n + "abandon", 500)
    _scales_linearly(lambda n: ("ABANDON | " * 11 + "11111111111 ") * n, 200)


# ── 0x private keys ──────────────────────────────────────────────────────
# A private key and a transaction or block hash have the same shape. A value is kept only when its
# own line names a hash (or its own key, or the list it sits in, does); a key word on its line, or
# on a label line above it, redacts it whatever else is there; a value with neither is redacted.

HEX = "0123456789abcdef"


@pytest.mark.parametrize(
    "template",
    [
        "cast send 0xabc 'transfer()' --private-key 0x{k}",
        'accounts: ["0x{k}"],',
        'const privKey = "0x{k}";',
        "seed 0x{k}",
        "wallet = Wallet('0x{k}')  # test secret",
        "→ Private key: 0x{k}",
        '{{"stdout": "deployer\\nkey: 0x{k}\\n"}}',
        # No key word, and no hash word either: a value that says nothing is redacted.
        "DEPLOYER_PK=0x{k}",
        "export PK=0x{k}",
        "SIGNER=0x{k}",
        "WALLET_SK=0x{k}",
        "PK=0x{k} forge script Deploy.s.sol",
        "node submit.js --pk 0x{k}",
        'const wallet = new ethers.Wallet("0x{k}", provider)',
        '{{"deployer": "0x{k}"}}',
        "0x{k}",
        # The key's own name wins over a hash word on its line.
        "DEPLOYER_PK=0x{k}  # used for every deploy tx",
        "wallet.signTransaction(tx, '0x{k}')",
        # Upper-case prefix and digits.
        "private key 0X{K}",
        "PK=0X{K}",
    ],
)
def test_a_hex_private_key_is_hidden(template):
    key = _rand(64, HEX)
    out = _settled(template.format(k=key, K=key.upper()), skip_shapes=True)
    assert key not in out and key[:16] not in out and key.upper()[:16] not in out
    # A name the named-value rule knows may take the value first; either placeholder will do.
    assert "[redacted ethkey hmac:" in out or "[redacted assignment]" in out


@pytest.mark.parametrize(
    "template",
    [
        # Hardhat: the accounts array on several lines.
        'networks: {{\n  flare: {{\n    accounts: [\n      "0x{k}",\n      "0x{j}",\n    ],\n',
        # anvil prints its keys under a header, a rule and a blank line.
        "Private Keys\n==================\n\n(0) 0x{k}\n(1) 0x{j}\n",
        "Here is the deployer private key:\n0x{k}\nand the second one:\n0x{j}",
        '{{\n  "privateKeys": {{\n    "deployer": "0x{k}",\n    "relayer": "0x{j}"\n  }}\n}}',
        # A label above wins over a hash word on the value's own line.
        "deployer private key:\n0x{k} (the one from the tx script)\n0x{j} from block 12",
        # The same, inside a raw JSONL line.
        '{{"stdout": "Private Keys\\n==================\\n\\n(0) 0x{k}\\n(1) 0x{j}\\n"}}',
        "→ Private Keys\n→ ==================\n→ \n→ (0) 0x{k}\n→ (1) 0x{j}",
    ],
)
def test_a_hex_key_under_a_label_or_header_is_hidden(template):
    k, j = _rand(64, HEX), _rand(64, HEX)
    out = _settled(template.format(k=k, j=j), skip_shapes=True)
    assert k not in out and j not in out
    assert out.count("[redacted ethkey hmac:") == 2


@pytest.mark.parametrize(
    "template",
    [
        '"transactionHash": "0x{k}", "blockHash": "0x{h}"',
        "tx 0x{k} confirmed in block 0x{h}",
        '"topics": ["0x{k}"]',
        "the private key stays offline\n0x{k} is the deploy transaction",
        "the deployer key\\ntx 0x{k}",
        # One field per line, as a pretty-printed block or receipt shows it.
        '  "parentHash": "0x{k}",\n  "stateRoot": "0x{h}",',
        "txHash: 0x{k}",
        "bytes32 constant PERMIT_TYPEHASH = 0x{k};",
        '"merkleRoot": "0x{k}", "votingRoundId": 812345',
        "Round 812345 committed 0x{k}",
        # A signature's r and s, and an id, by their own key.
        '  "r": "0x{k}",\n  "s": "0x{h}",',
        '"sourceId": "0x{k}"',
        # Items of a list whose key names hashes.
        '"topics": [\n    "0x{k}",\n    "0x{h}"\n  ],',
        '"proof": [\n  "0x{k}",\n  "0x{h}"\n]',
        # A label above does not reach past a blank line or a closed bracket.
        "the private key:\n\nblock 0x{k}",
        'accounts: [\n  process.env.PK,\n],\ntxHash: "0x{k}"',
    ],
)
def test_a_hex_value_with_a_hash_word_stays(template):
    text = template.format(k=_rand(64, HEX), h=_rand(64, HEX))
    assert redact(text, skip_shapes=True) == text


# A value's own name says what it is (2026-12-19 review, N21): a name that holds a key (OPERATOR,
# VOTING_ACCOUNT, account) hides it whatever the rest of the line says. A name that says only the
# value's form (attestationType, messageIntegrityCode) leaves it to the line, as a value with no name
# is. On the line, "root" in a path or user@host, and "commit", "logs" or "storage" in a path or a
# trailing comment, say nothing about the value.
@pytest.mark.parametrize(
    "template",
    [
        "root@node1:~# OPERATOR=0x{k} ./run.sh",
        "→ /root/app/.env:OPERATOR=0x{k}",
        '[Bash] ssh root@10.0.0.5 "OPERATOR=0x{k} node bot.js"',
        "ADMIN=0x{k}  # do not commit",
        "RELAYER=0x{k}  # pays for tx fees",
        "VOTING_ACCOUNT=0x{k}",
        "ROOT_ADMIN=0x{k}",
        '{{"account":"0x{k}","blockNumber":123}}',
        '[Bash] git commit -m "rotate operator" && OPERATOR=0x{k} make deploy',
        "# Private keys (do not share)\n\nRELAYER=0x{k}  # pays for tx\n",
        '{{"stdout": "root@node1:~# OPERATOR=0x{k} ./run.sh\\n"}}',
        # No name: the words of a path, a user@host or a trailing comment do not count.
        "/var/logs/deploy.log: using account 0x{k}",
        "cat /root/notes.txt 0x{k}",
        "found under /srv/app/storage/ 0x{k}",
        "0x{k}  # do not commit",
        "0x{k} // see the logs",
        "ssh root@host 0x{k}",
        # A name that says only the form, and nothing on the line.
        "CODE=0x{k}",
        "value: 0x{k}  # do not commit",
        '{{"description": "The operator account.", "example": "0x{k}"}}',
        '{{"name": "relayer", "default": "0x{k}"}}',
        "examples: 0x{k}",
        # A name in a list that names hashes: the list speaks only for items with no name.
        '"topics": [\n  data: 0x{k}\n]',
        # The nearer label opens a list whose own name is not a hash name.
        "privateKeys:\n  round_signers: [\n    0x{k}\n  ]\n",
    ],
)
def test_a_hex_key_whose_name_or_line_does_not_name_a_hash_is_hidden(template):
    key = _rand(64, HEX)
    out = _settled(template.format(k=key), skip_shapes=True)
    assert key not in out and key[:16] not in out
    assert "[redacted ethkey hmac:" in out or "[redacted assignment]" in out


@pytest.mark.parametrize(
    "template",
    [
        # A name that says only the form: the line decides (Flare's attestation requests).
        '{{"attestationType": "0x{k}", "sourceId": "0x{h}", "votingRound": 1}}',
        '{{"messageIntegrityCode": "0x{k}", "attestationType": "0x{h}"}}',
        "bytes32 data = 0x{k}; // block hash",
        # An API description names what its example is.
        '{{"description": "Hash of the transaction.", "example": "0x{k}"}}',
        '{{"title": "Block hash", "examples": ["0x{k}"]}}',
        '{{"description": "The merkle root", "default": "0x{k}"}}',
        # The same words outside a path, a user@host or a comment, and other words in them.
        "state root 0x{k}",
        "merkle root: 0x{k}",
        "commit 0x{k} then reveal",
        "storage slot 0x{k}",
        "https://etherscan.io/tx/0x{k}",
        "0x{k}  # tx hash",
        "0x{k}  # state root",
        # A list whose name says only its form: its line decides.
        '"txData": [\n  "0x{k}",\n]',
        "/var/log/blocks/0x{k}.json",
        # An own name r, s or id stays one, as before (a signature's parts, Flare's sourceId).
        "account_id=0x{k}",
        '{{"name": "operator", "id": "0x{k}"}}',
    ],
)
def test_a_hex_value_whose_name_or_line_names_a_hash_stays(template):
    text = template.format(k=_rand(64, HEX), h=_rand(64, HEX))
    assert redact(text, skip_shapes=True) == text


# fetch() takes one of three words after "credentials", which say what is sent and hold nothing.
@pytest.mark.parametrize("word", ["include", "omit", "same-origin"])
@pytest.mark.parametrize(
    "template",
    [
        'fetch(url, {{ credentials: "{w}" }})',
        "  credentials: '{w}',",
        '{{"credentials": "{w}", "mode": "cors"}}',
        '{{\\"credentials\\": \\"{w}\\"}}',
        'const init = {{credentials:"{w}"}};',
        "credentials={w}",
        "credentials: {w}",
    ],
)
def test_the_fetch_credentials_option_stays(template, word):
    text = template.format(w=word)
    assert redact(text) == text


@pytest.mark.parametrize(
    "text, secret",
    [
        ('credentials: "include9"', "include9"),
        ('credentials: "same-origin hunter22"', "hunter22"),
        ("credentials=include,hunter22", "hunter22"),
        ('credentials: "Include"', "Include"),
        ('password: "include"', "include"),
        ('db_credentials: "include"', "include"),
        ('credentials: "hunter22"', "hunter22"),
    ],
)
def test_any_other_value_or_name_than_the_fetch_option_is_hidden(text, secret):
    assert secret not in _settled(text)


def test_a_hint_label_reaches_while_its_bracket_is_open():
    keys = [_rand(64, HEX) for _ in range(40)]
    text = (
        "accounts: [\n" + "".join(f'  "0x{k}", // epoch {i}\n' for i, k in enumerate(keys)) + "]\n"
    )
    out = _settled(text, skip_shapes=True)
    assert out.count("[redacted ethkey hmac:") == 40
    # The same with "(" (a Python tuple), each item beside a hash word.
    text = (
        "PRIVATE_KEYS = (\n"
        + "".join(f'    "0x{k}",  # slot {i}\n' for i, k in enumerate(keys))
        + ")\n"
    )
    assert _settled(text, skip_shapes=True).count("[redacted ethkey hmac:") == 40
    # A list whose label names hashes keeps its items only within the reach, as before.
    hashes = [_rand(64, HEX) for _ in range(40)]
    text = '"topics": [\n' + "".join(f'  "0x{h}",\n' for h in hashes) + "]\n"
    out = redact(text, skip_shapes=True)
    assert hashes[0] in out and hashes[-1] not in out


def test_hex_key_names_and_contexts_scale_linearly():
    _scales_linearly(lambda n: "accounts: [\n" + ("  0x" + "ab" * 32 + ", // epoch\n") * n, 300)
    _scales_linearly(lambda n: '"topics": [\n' + ("  0x" + "ab" * 32 + ",\n") * n, 300)
    _scales_linearly(lambda n: ("[\n" + "x\n" * 40 + "0x" + "ab" * 32 + "\n") * n, 100)
    _scales_linearly(lambda n: "a" * n + "/0x" + "ab" * 32, 3000)
    _scales_linearly(lambda n: "a/" * n + " 0x" + "ab" * 32, 3000)
    _scales_linearly(lambda n: " #" * n + " 0x" + "ab" * 32, 3000)
    _scales_linearly(lambda n: "root@" * n + " 0x" + "ab" * 32, 3000)
    _scales_linearly(lambda n: ("OPERATOR=0x" + "ab" * 32 + " ") * n, 300)


def test_a_label_reaches_only_a_bounded_number_of_lines():
    h = _rand(64, HEX)
    text = "private keys:\n" + "x\n" * 40 + f"tx 0x{h}"
    assert redact(text, skip_shapes=True) == text


@pytest.mark.usefixtures("all_shapes")
def test_a_hash_word_inside_a_value_another_rule_takes_does_not_keep_a_key():
    # "Tx" inside a token reads as a hash word until the token rule replaces it; the key's fate is
    # decided on what is left, so a second redact() agrees with the first.
    key = _rand(64, HEX)
    token = "TxQ" + _rand(29)
    out = _settled(f"0x{key} {token}")
    assert key not in out and token not in out


def test_hex_keys_scale_linearly():
    _scales_linearly(lambda n: "key " + " ".join("0x" + "ab" * 32 for _ in range(n)), 300)
    _scales_linearly(lambda n: ("0x" + "ab" * 32 + " ") * n, 300)
    _scales_linearly(lambda n: ("tx 0x" + "ab" * 32 + " ") * n, 300)
    _scales_linearly(lambda n: "private keys:\n" + ("0x" + "ab" * 32 + "\n") * n, 300)
    _scales_linearly(lambda n: ("private keys:\n" + "tx 0x" + "ab" * 32 + "\n") * n, 300)
    _scales_linearly(lambda n: ("x\n" * 50 + "tx 0x" + "ab" * 32 + "\n") * n, 100)
    _scales_linearly(lambda n: "A" * n + " tx 0x" + "ab" * 32, 3000)


def test_a_second_pass_takes_no_hash_beside_a_redacted_key():
    key, tx = _rand(64, HEX), _rand(64, HEX)
    text = f"--private-key 0x{key} {'x' * 40} 0x{tx}\ntx 0x{tx} done"
    out = _settled(text)
    assert key not in out and out.endswith(f"\ntx 0x{tx} done")


# ── Public values the shape rules keep ───────────────────────────────────
# On real transcripts a checksummed address and a digest after its algorithm label made up about
# one in seven token placeholders and over a third of the hex ones. Neither is a secret.


def _address(n: int = 40) -> str:
    """0x and ``n`` hex digits in mixed case, as a checksummed address writes them."""
    while True:
        body = "".join(_rng.choice(HEX + "ABCDEF") for _ in range(n))
        if all(any(c in group for c in body) for group in ("0123456789", "abcdef", "ABCDEF")):
            return "0x" + body


@pytest.mark.parametrize(
    "template",
    [
        "send 10 FLR to {a} now",
        '{{"to": "{a}", "from": "{b}"}}',
        "const REGISTRY = '{a}';",
        "deployed at `{a}`",
        "→ Deployed contract at {a}",
        '{{"stdout": "deployer\\n{a}\\n"}}',
        "https://explorer.example/address/{a}?tab=txs",
        "https://explorer.example/token/{a}/holders",
        "transfer?to={a}&amount=1",
        "address={a}",
        '["{a}", "{b}"]',
    ],
)
def test_a_checksummed_address_stays(template):
    text = template.format(a=_address(), b=_address())
    assert redact(text) == text


@pytest.mark.usefixtures("all_shapes")
@pytest.mark.parametrize(
    "make",
    [
        lambda: _address(42),  # not an address's length
        lambda: _address() + "Zq9x",  # an address with more of a run after it
        lambda: "1x" + _address()[2:],  # not the 0x prefix
    ],
    ids=["42-hex", "longer-run", "other-prefix"],
)
def test_a_run_that_is_not_exactly_an_address_is_still_hidden(make):
    value = make()
    for text in (f"k {value} k", f'k "{value}" k'):
        out = _settled(text)
        assert _hidden(value, out), text


@pytest.mark.usefixtures("all_shapes")
def test_a_random_segment_beside_an_address_in_a_path_is_still_hidden():
    # The address stays when the rest of the run is no key; else the run goes whole, address too.
    a, key = _address(), _rand(32)
    for text in (f"see {key}/{a}/x", f"see {a}/{key}"):
        assert _hidden(key, _settled(text)), text


@pytest.mark.parametrize(
    "template",
    [
        "docker pull ghcr.io/example/app@sha256:{h}",
        '{{"digest": "sha256:{h}"}}',
        "Digest: SHA256:{h}",
        "SHA256: {h}",
        "sha512:{h}{h}",
        "sha384:{h}{q}",
        '{{"stdout": "pulled\\nsha256:{h}\\n"}}',
    ],
)
def test_a_digest_after_its_algorithm_label_stays(template):
    text = template.format(h=_rand(64, HEX), q=_rand(32, HEX))
    assert redact(text) == text


@pytest.mark.usefixtures("all_shapes")
@pytest.mark.parametrize(
    "template",
    [
        "k {h} k",  # no label
        "sha256 {h}",  # a label with only a blank after it
        "md5:{h}",  # a label this rule does not know
        "sha256:{h}Zq",  # more of a run after the digits
    ],
)
def test_hex_without_a_known_digest_label_is_still_hidden(template):
    h = _rand(64, HEX)
    out = _settled(template.format(h=h))
    assert _hidden(h, out)


def test_addresses_and_labelled_digests_scale_linearly():
    a, h = _address(), _rand(64, HEX)
    _scales_linearly(lambda n: (a + " ") * n, 300)
    _scales_linearly(lambda n: ("sha256:" + h + " ") * n, 300)
    _scales_linearly(lambda n: "sha256:" * n + h, 300)


# ── A digest label keeps its own length only ────────────────────────────
# The label kept hex of any length after it, so a key written after "sha256:" stayed whatever its
# length. Each label now keeps its algorithm's length alone: 64, 96, 128. On local transcripts 423
# sha256 digests had their own length and 4 another (39 to 63 hex, cut ones). Exactly 40 hex stays
# under any label, as everywhere: the shape of a git commit sha.


@pytest.mark.usefixtures("all_shapes")
@pytest.mark.parametrize(
    "template, n",
    [
        ("sha256: {h}", 32),
        ("sha256:{h}", 48),
        ("sha256:{h}", 63),
        ("sha256:{h}", 65),
        ("sha256:{h}", 128),
        ("SHA256: {h}", 96),
        ("sha384:{h}", 64),
        ("sha384:{h}", 128),
        ("sha512:{h}", 64),
        ("sha512: {h}", 96),
        ("Sha512:{h}", 127),
        ('{{"digest": "sha256:{h}"}}', 32),
        ("docker pull ghcr.io/example/app@sha256:{h}", 128),
    ],
)
def test_a_digest_label_keeps_only_its_own_length(template, n):
    h = _rand(n, HEX)
    out = _settled(template.format(h=h))
    assert _hidden(h, out), out


@pytest.mark.parametrize("upper", [False, True], ids=["lower-hex", "upper-hex"])
@pytest.mark.parametrize(
    "template, n",
    [
        ("sha256:{h}", 64),
        ("SHA256: {h}", 64),
        ("sha384: {h}", 96),
        ("SHA384:{h}", 96),
        ("sha512:{h}", 128),
        ("Digest: SHA512: {h}", 128),
    ],
)
def test_a_digest_of_its_labels_length_stays_in_either_case(template, n, upper):
    h = _rand(n, HEX)
    text = template.format(h=h.upper() if upper else h)
    assert redact(text) == text


def test_digest_labels_of_each_length_scale_linearly():
    for label, n in (("sha256:", 64), ("sha384:", 96), ("sha512:", 128)):
        own, other = _rand(n, HEX), _rand(n - 1, HEX)
        _scales_linearly(lambda k, s=label + own + " ": s * k, 200)
        _scales_linearly(lambda k, s=label + other + " ": s * k, 200)
        _scales_linearly(lambda k, s=label, h=own: s * k + h, 300)


# ── A key that names a password's hash ───────────────────────────────────
# An unsalted hash of a password is cracked offline, not a checksum: "admin_password_hash:
# sha256:<64 hex>" stayed, kept by the digest label. Such a key is now a secret name, as
# "hashed_password" already was. Counted on local transcripts first: no such key in 63 million
# characters. A crypt-style hash under any name is the bcrypt rule's.


@pytest.mark.parametrize(
    "template",
    [
        "admin_password_hash: sha256:{h}",
        "PASSWORD_HASH=sha256:{h}",
        "password_hash = '{h}'",
        '{{"passwordHash": "sha256:{h}"}}',
        "adminPasswordHash: {h}",
        "pw_hash={h}",
        "pwd_hash: {h}",
        "passwd_hashed={h}",
        "password_digest: sha256:{h}",
        "passphrase_hash: sha256:{h}",
        "ROOT_PASSWORD_HASH_1=sha256:{h}",
    ],
)
def test_a_value_under_a_password_hash_name_is_hidden(template):
    h = _rand(64, HEX)
    out = _settled(template.format(h=h))
    assert _hidden(h, out) and "[redacted assignment]" in out, out


@pytest.mark.parametrize(
    "text",
    [
        "password_hash = generate_password_hash(pw)",
        "password_hash: str",
        "self.password_hash = bcrypt.hashpw(pw, salt)",
        "if user.password_hash == candidate:",
        "password_hash = Column(String(128))",
        "password_hash VARCHAR(255) NOT NULL,",
        "PASSWORD_HASHERS = [",
        "password_hashing: bcrypt",
        "password_hash_algorithm: sha256",
        "password_hashed: true",
        "password_hash: ${ADMIN_PASSWORD_HASH}",
        "hash = pwhash.argon2id.str(pw)",
    ],
)
def test_code_and_settings_about_a_password_hash_stay(text):
    assert redact(text) == text


# ── A lone surrogate in a value ──────────────────────────────────────────
# JSON may spell half of a surrogate pair ("\udc80"), and a string cut in JavaScript can end on
# one, so a parsed transcript can hold a code point that UTF-8 refuses. In an otpauth URI or a PEM
# header line, whose values may hold any character, hashing the value for its placeholder raised
# UnicodeEncodeError, and the text could never be stored. Found by putting a lone surrogate at
# every position of fake values of each kind: only these two kinds raised.

_SURROGATES = ["\udc80", "\ud800", "\udfff"]
B32 = string.ascii_uppercase + "234567"


def _hashed(kind: str, value: str) -> str:
    data = value.encode("utf-8", "surrogatepass")
    digest = hmac.new(_hash_key(), data, hashlib.sha256).hexdigest()[:8]
    return f"[redacted {kind} hmac:{digest}]"


@pytest.mark.parametrize("surrogate", _SURROGATES)
def test_an_otpauth_uri_holding_a_lone_surrogate_is_one_placeholder(surrogate):
    value = "otp" + f"auth://totp/Acme:j{surrogate}p?secret=" + _rand(32, B32) + "&issuer=Acme"
    out = _settled(f"uri {value} done")
    assert out == f"uri {_hashed('otpauth', value)} done"


@pytest.mark.parametrize("surrogate", _SURROGATES)
def test_a_pem_key_whose_header_holds_a_lone_surrogate_is_one_placeholder(surrogate):
    head, end = (
        "-----" + "BEGIN RSA " + "PRIVATE KEY-----",
        "-----" + "END RSA " + "PRIVATE KEY-----",
    )
    body = [_rand(64, B64) for _ in range(4)]
    header = ["Proc-Type: 4,ENCRYPTED", f"DEK-Info: AES-256-CBC,01{surrogate}23ABCD", ""]
    out = _settled("\n".join([head, *header, *body, end]) + "\nafter")
    assert out.startswith("[redacted pem hmac:") and out.endswith("]\nafter")
    assert surrogate not in out and all(_hidden(line, out) for line in body)


def test_a_value_with_no_surrogate_keeps_the_hash_it_had():
    value = "otp" + "auth://totp/Acme:jp?secret=" + _rand(32, B32) + "&issuer=Acme"
    plain = hmac.new(_hash_key(), value.encode(), hashlib.sha256).hexdigest()[:8]
    assert redact(value) == f"[redacted otpauth hmac:{plain}]" == _hashed("otpauth", value)


# ── Secret names the named-value rule did not know ───────────────────────
# Each addition was counted on local transcripts first; "seed", "pk" and a bare "pat" were left
# out (npm scripts and code use "seed", "pk" is also a public key, "pat" a regex).


@pytest.mark.parametrize(
    "template",
    [
        "PGPASSWORD={v} psql -h db -U app",
        "export DBPASSWORD={v}",
        "MYSQLROOTSECRET={v}",
        "GHTOKEN={v}",
        "DB_PASSWORD_1={v}",
        "PASSWORD2={v}",
        "API_KEY_PROD={v}",
        "SECRET_KEY_BASE={v}",
        "token-test={v}",
        "password_old={v}",
        "JWT_KEY={v}",
        "HMAC_KEY={v}",
        "LICENSE_KEY={v}",
        "licence_key: '{v}'",
        "WEBHOOK_KEY={v}",
        "SESSION_KEY={v}",
        "sessionKey = '{v}'",
        "DEPLOY_KEY={v}",
        "GITHUB_PAT={v}",
        "STRIPE_SK={v}",
        "sk={v}",
        'SEED_PHRASE="{v}"',
        "seedPhrase: '{v}'",
        "MNEMONIC={v}",
        "κωδικός={v}",
        'κωδικός: "{v}"',
        "ΚΩΔΙΚΟΣ={v}",
        "κωδικος_προσβασης={v}",
        "συνθηματικό: '{v}'",
        "Passwort={v}",
        'Kennwort: "{v}"',
        'contraseña: "{v}"',
        "clave={v}",
        "mot_de_passe={v}",
    ],
)
def test_a_value_under_a_newly_known_secret_name_is_hidden(template):
    value = "hunter2pass"
    out = _settled(template.format(v=value), skip_shapes=True)
    assert value not in out and "[redacted assignment]" in out
    name = template.split("{v}")[0].rstrip("='\" :")
    assert out.startswith(name)


def test_a_vault_field_named_in_another_language_is_hidden():
    out = _settled('{"name": "Κωδικός πρόσβασης", "value": "hunter2pass", "type": 0}')
    assert "hunter2pass" not in out and "Κωδικός πρόσβασης" in out


@pytest.mark.parametrize(
    "text",
    [
        "rng = np.random.default_rng(seed=42)",
        '"seed": "tsx prisma/seed.ts",',
        "SEED=1234 npm test",
        "Book.objects.get(pk=5)",
        "pat=re.compile(r'[a-z]+')",
        "BYPASS=hunter2pass",
        "COMPASS=hunter2pass",
        "max_tokens=4096",
        "TOKENS=hunter2pass",
        "SECRET_FILE=/run/secrets/db",
        "primary_key=hunter2pass",
        "cache_key=hunter2pass",
        "PASSWORD_PROMPT=hunter2pass",
        "Ο κωδικός: γραμμένος σε Python",
        "La clave: importante",
    ],
)
def test_a_name_that_is_not_a_secret_keeps_its_value(text):
    assert redact(text, skip_shapes=True) == text


def test_secret_names_scale_linearly():
    _scales_linearly(lambda n: "A" * n + "PASSWORD=x", 2000)
    _scales_linearly(lambda n: "A_" * n + "PASSWORD_1=x", 2000)
    _scales_linearly(lambda n: ("ΚΩΔΙΚΟΣ" * 10 + "=x ") * n, 200)


# ── Weak values on a config line ─────────────────────────────────────────
# After ": " or " = " a bare value used to need 8+ characters of two kinds, to keep prose and code
# readable. When a secret-named key starts its line and its value runs to the line's end, the line
# is config, not prose: the value goes whatever it looks like, unless it is a reference or code.
# Accepted cost: "password: required" in a document.


@pytest.mark.parametrize(
    "template",
    [
        "POSTGRES_PASSWORD: {v}",
        "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: {v}\n      POSTGRES_USER: app",
        "pwd = {v}",
        "token: {v}",
        "→   password: {v}",
        "  - password: {v}",
        "     12→password = {v}",
        "password: {v}  # dev only",
        '{{"stdout": "db:\\n  password: {v}\\n  user: app"}}',
        # Blanks and signs that are not ASCII.
        "password:\u00a0{v}",
        "password=\u00a0{v}",
        "password\uff1d{v}",
        "password\uff1a{v}",
    ],
)
@pytest.mark.parametrize(
    "value", ["mysecretpassword", "Hunt3r", "aB3(xY9!kL2#zQ", "my.secret.pass"]
)
def test_a_weak_value_on_a_config_line_is_hidden(template, value):
    out = _settled(template.format(v=value), skip_shapes=True)
    assert value not in out and "[redacted assignment]" in out


def test_several_words_on_a_config_line_go_too():
    out = _settled("password: correct horse battery staple\nuser: app", skip_shapes=True)
    assert out == "password: [redacted assignment]\nuser: app"


@pytest.mark.parametrize(
    "text",
    [
        # Code: types, calls, subscripts, members, the name itself.
        "password: str",
        "    token: Optional[str] = None",
        "  password: string;",
        "  password: process.env.DB_PASSWORD,",
        "    password = getpass.getpass()",
        "token = os.environ['TOKEN']",
        "    password = password",
        # References, placeholders and YAML structure.
        "password: ${DB_PASSWORD}",
        "password: !secret db_password",
        "password: null",
        "password: <your password>",
        "secret: $(cat /run/secret)",
        "token: # set in CI",
        # Not alone on its line: prose keeps its words.
        "The password: hunter in the docs is fake.",
        "see token: abc and more",
        # Several pairs on one line: each value is judged as before.
        "password: authenticationrequired  credentials = default_credentials_provider",
    ],
)
def test_code_and_references_on_a_config_line_stay(text):
    assert redact(text, skip_shapes=True) == text


def test_config_lines_scale_linearly():
    _scales_linearly(lambda n: "password: x\n" * n, 2000)
    _scales_linearly(lambda n: "a " * n + "password: x", 2000)
    _scales_linearly(lambda n: "password: " + "x " * n, 2000)
    _scales_linearly(lambda n: "x password: x" * n, 1000)


# A config-line value is kept only for what it is, not for how it starts: a reference only when it
# is the whole value, YAML structure only in its real forms, a type word only as a type. Each of
# these was replaced before the config-line rule existed and kept by its first version.
_STARTS = ("tr0ngPass1", "Summer2026x", "ngPassw0rd", "th1ng!Goes", "Sup3rS3cret9")
_STARTS += ("S3cretP4ssw0rd", "mysecretpassword", "Tr0ub4dor3xyz")


@pytest.mark.parametrize(
    "text",
    [
        "password: $tr0ngPass1",
        "password = $tr0ngPass1",
        "→ password: $tr0ngPass1",
        "password: #Summer2026x",
        "password: !Summer2026x",
        "password: *Summer2026x",
        "password: &Summer2026x",
        "password: |Summer2026x",
        "password: >Summer2026x",
        "password: {Summer2026x",
        "password: [Summer2026x",
        "password: str!ngPassw0rd",
        "password: any-th1ng!Goes",
        "password: ${PREFIX}Sup3rS3cret9",
        "password: $(cat /run/pw)Sup3rS3cret9",
        # An anchor or a tag, then the value itself.
        "POSTGRES_PASSWORD: &pgpass Sup3rS3cret9",
        "password: !!str Sup3rS3cret9",
        'password: !!str "Sup3rS3cret9"',
        "password: &pw !!str Sup3rS3cret9",
        # Found by the differential fuzz: a closed bracket with no pair, and a value read as a tag
        # or an anchor with something after it.
        "password: {Summer2026xy}",
        "   12\ttoken : {Summer2026xy}",
        "password: [Summer2026xy]",
        "  password = !S3cretP4ssw0rd \\",
        "  secret: !mysecretpassword | tee log",
        "→ auth_token= &Tr0ub4dor3xyz | tee log",
    ],
)
def test_a_config_line_value_is_not_kept_for_how_it_starts(text):
    secret = next(s for s in _STARTS if s in text)
    out = _settled(text, skip_shapes=True)
    assert secret not in out and "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text, expected",
    [
        (
            "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-mysecretpassword}",
            "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-[redacted assignment]}",
        ),
        (
            "POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-mysecretpassword}",
            "POSTGRES_PASSWORD=${POSTGRES_PASSWORD:-[redacted assignment]}",
        ),
        ("password: ${DB_PASS-hunter22}", "password: ${DB_PASS-[redacted assignment]}"),
        ("password: ${DB_PASS:=hunter22}", "password: ${DB_PASS:=[redacted assignment]}"),
        ("DB_PASSWORD=${DB_PASS=hunter22}", "DB_PASSWORD=${DB_PASS=[redacted assignment]}"),
        ('password: "${DB_PASS:-hunter22}"', 'password: "${DB_PASS:-[redacted assignment]}"'),
        ("password: ${DB_PASS:-'hunter22'}", "password: ${DB_PASS:-'[redacted assignment]'}"),
        # Spring writes the default after a single ":".
        (
            "password: ${spring.datasource.password:hunter22}",
            "password: ${spring.datasource.password:[redacted assignment]}",
        ),
        (
            "url: postgres://app:${PGPASS:-hunter22}@db:5432/app",
            "url: postgres://app:${PGPASS:-[redacted assignment]}@db:5432/app",
        ),
        # A number alone is a default, and so is all that is no substring of a shell variable.
        ("password: ${DB_PASSWORD:1234}", "password: ${DB_PASSWORD:[redacted assignment]}"),
        ("password: ${DB_PASSWORD:-1234}", "password: ${DB_PASSWORD:-[redacted assignment]}"),
        ("password: ${DB_PASSWORD:12:34x}", "password: ${DB_PASSWORD:[redacted assignment]}"),
        ("password: ${DB_PASSWORD:12:}", "password: ${DB_PASSWORD:[redacted assignment]}"),
        ("password: ${DB_PASSWORD: -4:x}", "password: ${DB_PASSWORD:[redacted assignment]}"),
        ("password: ${DB_PASSWORD:x:8}", "password: ${DB_PASSWORD:[redacted assignment]}"),
        ("password: ${db.password:12:34}", "password: ${db.password:[redacted assignment]}"),
        # The reference's own name says what its default is, whatever the outer key.
        (
            "ADMIN_PW=${ADMIN_PASSWORD:-hunter22}",
            "ADMIN_PW=${ADMIN_PASSWORD:-[redacted assignment]}",
        ),
    ],
)
def test_a_default_inside_a_reference_is_a_value(text, expected):
    assert _settled(text, skip_shapes=True) == expected


# A compose file gives a database URL its default inside the reference, right after its operator.
@pytest.mark.parametrize("op", [":-", ":=", "-", "="])
@pytest.mark.parametrize("name", ["DATABASE_URL", "DB_2", "url", "1"])
@pytest.mark.parametrize(
    "template",
    [
        "      DATABASE_URL: ${%s%spostgres://app:{v}@db:5432/app}",
        'REDIS_URL="${%s%sredis://:{v}@cache:6379/0}"',
        "exec run ${OTHER:-${%s%smongodb://root:{v}@mongo:27017}}",
    ],
    ids=["compose", "no-user", "nested"],
)
def test_a_url_that_is_a_references_default_loses_its_password(template, name, op):
    text = template % (name, op)
    out = _settled(text.replace("{v}", "hunter22"), skip_shapes=True)
    assert out == text.replace("{v}", "[redacted assignment]")


@pytest.mark.parametrize(
    "text",
    [
        "DATABASE_URL: ${DATABASE_URL:-postgres://db:5432/app}",
        "DATABASE_URL: ${DATABASE_URL:-postgres://app@db:5432/app}",
        "DATABASE_URL: ${DATABASE_URL:-postgres://app:${PGPASS}@db:5432/app}",
        "DATABASE_URL: ${DATABASE_URL:-postgres://app:$PGPASS@db:5432/app}",
    ],
)
def test_a_url_default_with_no_password_stays(text):
    assert redact(text) == text


# A changed line of a diff has its mark right before the text, so a URL that opens it touches the
# mark. A merge has two, a word diff brackets, and a diff in colour an escape code that ends in "m".
@pytest.mark.parametrize(
    "mark",
    ["+", "-", "++", "--", "{+", "[-", "\x1b[32m+\x1b[m\x1b[32m", "\\u001b[31m-", "2.", "...", "7"],
)
@pytest.mark.parametrize(
    "url",
    [
        "postgres://app:{v}@db.internal:5432/shop",
        "redis://:{v}@cache:6379/0",
        "git+https://deploy:{v}@git.internal/shop.git",
        "mongodb+srv://o'connor:{v}/x@{v}@db.internal",
        "s3://backup:{v}@bucket/shop",
    ],
    ids=["user", "no-user", "git", "at-in-the-password", "digit"],
)
def test_a_url_password_goes_whatever_stands_before_its_scheme(url, mark):
    out = _settled(mark + url.replace("{v}", "hunter22"), skip_shapes=True)
    kept = url.replace("{v}/x@{v}", "{v}").replace("{v}", "[redacted assignment]")
    assert out == mark + kept


@pytest.mark.parametrize("newline", ["\n", "\\n"], ids=["text", "raw-jsonl"])
def test_a_patch_loses_the_url_passwords_of_both_its_sides(newline):
    patch = newline.join(
        [
            "--- a/requirements.txt",
            "+++ b/requirements.txt",
            "@@ -1,2 +1,2 @@",
            " flask==3.1.0",
            "-git+https://deploy:{old}@git.internal/shop.git@v1.2",
            "+git+https://deploy:{new}@git.internal/shop.git@v1.3",
        ]
    )
    out = _settled(patch.format(old="hunter22", new="sunflower42"))
    # Read to the last "@" of the run, so the host and the path go with the password.
    a = "[redacted assignment]"
    assert out == patch.replace("{old}@git.internal/shop.git", a).replace(
        "{new}@git.internal/shop.git", a
    )


@pytest.mark.parametrize(
    "text",
    [
        "+https://docs.example.org:8443/setup",
        "-git+https://git.example.org/acme/shop.git@v1.2",
        "+postgres://app@db:5432/shop",
        "+postgres://app:${PGPASS}@db:5432/shop",
        "-postgres://app:[redacted assignment]@db:5432/shop",
        "--- https://a.example/x and me@b.example",
        # The scheme is a reference: code that builds a URL, not a URL.
        'f"{scheme}://{user}:{password}@{host}"',
        "+${SCHEME}://$DB_USER:$db_pass@$DB_HOST",
        # Nor is it one in a pattern that finds such URLs, or left out: none ends in "+" or ".".
        "write it as ...://user:pass@host",
        "sed -E 's#=([a-z+]+://)?([^:@/]*:[^@/]*)@#=\\1***@#'",
        'URL = re.compile(r"^[a-z]+://[^:/]+:[^@/]+@")',
        "grep -E '^.+://.+:.+@' .env.example",
    ],
)
def test_a_line_with_no_url_password_stays(text):
    assert redact(text) == text


@pytest.mark.parametrize("part", ["+a://b:", "+a://b:c@", "a+", "://", "+://:", "a://b"])
def test_schemes_and_marks_scan_in_linear_time(part):
    _scales_linearly(lambda n: part * n + "+a://u:x@h", 6_000)


@pytest.mark.parametrize(
    "text",
    [
        # References whole, with a comment after, or with a default that is no value.
        "password: ${DB_PASSWORD}  # set in .env",
        "password: ${DB_PASSWORD:-}",
        "password: ${DB_PASSWORD:-changeme}",
        "password: ${DB_PASSWORD:-$FALLBACK_PASSWORD}",
        "password: ${DB_PASSWORD:?set DB_PASSWORD}",
        # The shell's substring of a variable, not a default.
        'echo "${DEMO_API_KEY:0:8}…"',
        "echo ${DEMO_TOKEN: -4}",
        "TOKEN_TAIL=${DEMO_TOKEN: -4:2}",
        "password: ${DB_PASSWORD:2:-1}",
        "PASSWORD=${DB_PASSWORD:-}",
        "ADMIN_PW=${ADMIN_PASSWORD:-changeme}",
        'MEMPAL_WORKSPACE="${PWD:-/}"',
        "MasterUserPassword: ${AWS::StackName}",
        "password: ${{ secrets.DB_PASSWORD }}",
        "  token: ${{ secrets.GITHUB_TOKEN }}",
        "GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}",
        "secret: $(cat /run/secret)  # mounted",
        "password: $DB_PASSWORD",
        # YAML structure in its real forms.
        "token: #",
        "password: [",
        "password: {",
        "password: []",
        "password: {}",
        "password: {get: vault}",
        "password: !secret db_password",
        "MasterUserPassword: !Ref DBPassword",
        "credentials: &creds\n  user: app\n  host: db",
        "x-secrets:\n  db_password: &db_password ${DB_PASSWORD}\n"
        "services:\n  app:\n    environment:\n      PASSWORD: *db_password",
        # Types, alone or followed by type syntax or a comment.
        "password: any",
        "password: str  # the user's password",
        "    password: str | None = None",
        '    password: str = Field(default="")',
        "  password: string | undefined;",
    ],
)
def test_references_structure_and_types_on_a_config_line_stay(text):
    assert redact(text, skip_shapes=True) == text


def test_config_line_structure_scales_linearly():
    _scales_linearly(lambda n: "password: *pw\n" * n, 2000)
    _scales_linearly(lambda n: "x: &pw a\n" + "password: *pw\n" * n, 2000)
    _scales_linearly(lambda n: "password: &pw\n" * n, 2000)
    _scales_linearly(lambda n: "password: ${P:-hunter22}\n" * n, 2000)
    _scales_linearly(lambda n: "password: !!str " + "&a " * n, 200)


# Config lines the first version of the rule did not read (2026-12-19 review, N23): a trailing
# comment that holds "word:" or a URL read as a second pair; a commented-out line, a numbered or
# bulleted item, a line of a diff and a bold label did not start the line the rule's way; a pair
# inside a YAML flow mapping was not at the line's start at all; and a value with dots before a
# "," or a call of one word on a number read as code.


@pytest.mark.parametrize(
    "text, expected",
    [
        # The comment goes with the value, as it does after a plain comment.
        ("DB_PASSWORD: mysecretpassword  # TODO: rotate", "DB_PASSWORD: [redacted assignment]"),
        (
            "password: mysecretpassword # see https://wiki.example.com/db",
            "password: [redacted assignment]",
        ),
        ("  token: mysecretpassword  // note: old", "  token: [redacted assignment]"),
        # Commented-out lines.
        ("# password: mysecretpassword", "# password: [redacted assignment]"),
        ("#password: mysecretpassword", "#password: [redacted assignment]"),
        (
            "    # POSTGRES_PASSWORD: mysecretpassword",
            "    # POSTGRES_PASSWORD: [redacted assignment]",
        ),
        ("## password: mysecretpassword", "## password: [redacted assignment]"),
        ("; password = mysecretpassword", "; password = [redacted assignment]"),
        ("// password: mysecretpassword", "// password: [redacted assignment]"),
        ("#   - password: mysecretpassword", "#   - password: [redacted assignment]"),
        ("-- password: mysecretpassword", "-- password: [redacted assignment]"),
        ("     12→# password: mysecretpassword", "     12→# password: [redacted assignment]"),
        ("→ ; password = mysecretpassword", "→ ; password = [redacted assignment]"),
        # Numbered and bulleted items.
        # One word on a comment line goes, and so does a comment after it.
        (
            "# password: mysecretpassword  # old: rotate",
            "# password: [redacted assignment]",
        ),
        ("1. password: mysecretpassword", "1. password: [redacted assignment]"),
        ("12) password: mysecretpassword", "12) password: [redacted assignment]"),
        ("• password: mysecretpassword", "• password: [redacted assignment]"),
        ("+ password: mysecretpassword", "+ password: [redacted assignment]"),
        # A line of a diff.
        ("+POSTGRES_PASSWORD: mysecretpassword", "+POSTGRES_PASSWORD: [redacted assignment]"),
        ("-POSTGRES_PASSWORD: mysecretpassword", "-POSTGRES_PASSWORD: [redacted assignment]"),
        (
            "+      POSTGRES_PASSWORD: mysecretpassword",
            "+      POSTGRES_PASSWORD: [redacted assignment]",
        ),
        # A bold label in Markdown.
        ("**Password:** mysecretpassword", "**Password:** [redacted assignment]"),
        ("**Password**: mysecretpassword", "**Password**: [redacted assignment]"),
        ("- **Password:** mysecretpassword", "- **Password:** [redacted assignment]"),
        ('**Password:** "mysecretpassword"', '**Password:** "[redacted assignment]"'),
        ('**Password**: "mysecretpassword"', '**Password**: "[redacted assignment]"'),
        # A quoted value after a plain key or on a comment line is judged as before.
        ('password: "correct horse battery"', 'password: "[redacted assignment]"'),
        ('# password: "correct horse battery"', '# password: "[redacted assignment]"'),
        # Several words go on a line that is neither a comment nor a bold label.
        ("- password: correct horse battery", "- password: [redacted assignment]"),
        ("1. password: correct horse battery", "1. password: [redacted assignment]"),
        # On a comment line, two words of letters are judged as prose: a mixed one still goes.
        ("# password: CorrectHorse battery", "# password: [redacted assignment] battery"),
        # A value with a note or a shell tail is not prose.
        ("# password: mysecret2 (old)", "# password: [redacted assignment]"),
        ("# token: abc123 rotated", "# token: [redacted assignment]"),
        ("**Password:** mysecretpassword (staging)", "**Password:** [redacted assignment]"),
        ("# password: correcthorsebattery && echo ok", "# password: [redacted assignment]"),
        # A pair inside a YAML flow mapping.
        (
            "db: {user: app, password: mysecretpassword}",
            "db: {user: app, password: [redacted assignment]}",
        ),
        (
            "environment: {POSTGRES_USER: app, POSTGRES_PASSWORD: mysecretpassword}",
            "environment: {POSTGRES_USER: app, POSTGRES_PASSWORD: [redacted assignment]}",
        ),
        (
            "- {name: db, password: mysecretpassword, port: 5432}",
            "- {name: db, password: [redacted assignment], port: 5432}",
        ),
        ("db: { password: mysecretpassword }", "db: { password: [redacted assignment] }"),
        (
            "  - db: {user: app, password: mysecretpassword}",
            "  - db: {user: app, password: [redacted assignment]}",
        ),
        ("  - {password: mysecretpassword}", "  - {password: [redacted assignment]}"),
        ("+- {password: mysecretpassword}", "+- {password: [redacted assignment]}"),
        (
            "+  - db: {user: app, password: mysecretpassword}",
            "+  - db: {user: app, password: [redacted assignment]}",
        ),
        (
            "env: {USER: ${USER}, PASSWORD: mysecretpassword}",
            "env: {USER: ${USER}, PASSWORD: [redacted assignment]}",
        ),
        (
            'db: {user: "app", password: mysecretpassword}',
            'db: {user: "app", password: [redacted assignment]}',
        ),
        (
            "db: {password: mysecretpassword, token: mysecretpassword}",
            "db: {password: [redacted assignment], token: [redacted assignment]}",
        ),
        (
            "# db: {user: app, password: mysecretpassword}",
            "# db: {user: app, password: [redacted assignment]}",
        ),
        # The same lines inside a raw JSONL string.
        (
            '{"stdout": "x\\n# password: mysecretpassword\\nuser: app"}',
            '{"stdout": "x\\n# password: [redacted assignment]\\nuser: app"}',
        ),
        (
            '{"stdout": "x\\ndb: {user: app, password: mysecretpassword}\\n"}',
            '{"stdout": "x\\ndb: {user: app, password: [redacted assignment]}\\n"}',
        ),
    ],
)
def test_config_lines_of_more_shapes_are_read(text, expected):
    assert _settled(text, skip_shapes=True) == expected


@pytest.mark.parametrize(
    "text, secret",
    [
        # A value that reads as code only at a glance: a call of one capitalised word on a number,
        # dotted words that no code would write before a "," or a ";".
        ("password: Summer(2026)", "Summer(2026)"),
        ("password: Summer[2026]", "Summer[2026]"),
        ("password: My.Secret.Pass1,", "My.Secret.Pass1"),
        ("password: my.secret.pass,", "my.secret.pass"),
        ("password: Hello.World;", "Hello.World"),
        ("password: My.Secret,", "My.Secret"),
        ("db: {password: My.Secret.Pass1}", "My.Secret.Pass1"),
    ],
)
def test_a_config_line_value_that_only_looks_like_code_is_hidden(text, secret):
    out = _settled(text, skip_shapes=True)
    assert secret not in out and "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text",
    [
        # Code stays: a member written the way code names things, before "," or ";".
        "  password: process.env.DB_PASSWORD,",
        "  password: this.password,",
        "  password: user.password,",
        "  token: config.apiKey,",
        "  secret: settings.SECRET_KEY,",
        "  password: self._password;",
        "  password: u.password,",
        "  password: u1.password,",
        "  token: result.token,",
        "  secret: record.secret;",
        "  password: e.target,",
        # One rule each: a receiver, "_", camelCase, capitals.
        "  password: ctx.value,",
        "  password: db.db_pass,",
        "  token: db.authToken,",
        "  password: db.PASSWORD,",
        "  continuationToken: session.id,",
        "  secret: session.key;",
        "  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },",
        # Calls that are code: empty, dotted, with a name of code, quoted or lowercase.
        "    password = getpass.getpass()",
        "    password: secrets.token_hex(32)",
        "    password: generate(16)",
        '    password: env("DB_PASSWORD")',
        "    token: token_hex(32)",
        # References, types and placeholders, on the new shapes too.
        "password: ${DB_PASSWORD}  # TODO: rotate",
        "password: ${DB_PASSWORD} # see https://wiki.example.com/db",
        "# password: str",
        "// token: string;",
        "# password: ${DB_PASSWORD}",
        "1. password: <your password>",
        "**Password:** ********",
        "db: {user: app, password: ${DB_PASSWORD}}",
        "db: {password: {get: vault}}",
        # Not a config line: an object outside one, and prose after a lead.
        "x = {password: pw}",
        "const opts = {user: app, password: pw};",
        # A flow mapping only after "key: {" or "- {": a line that starts with "{" is an object.
        "{password: mysecretpassword}",
        "  { adminPassword: PASSWORD },",
        "+{password: mysecretpassword}",
        "# {password: mysecretpassword}",
        "-{password: mysecretpassword}",
        # Several words on a comment line or after a bold label are prose.
        "# password: see below",
        "# password: shared service account in the team vault",
        "// Reset-password: shared service + per-audience adapters.",
        "; password = ask the admin",
        "**Credentials:** use the admin account from the team vault",
        "- **Password**: the one in the team vault",
        '- **Credentials:** "use the admin account from the team vault" for staging',
        '**Password**: "see the vault"',
        "# db: {user: app, password: see the vault}",
        "# see token: abc and more",
        "1. The password: hunter in the docs is fake.",
        "**Note:** the password: x is fake",
        "The **Password:** hunter in the docs is fake.",
    ],
)
def test_code_references_and_prose_on_the_new_config_shapes_stay(text):
    assert redact(text, skip_shapes=True) == text


def test_the_new_config_shapes_scale_linearly():
    _scales_linearly(lambda n: "# password: x\n" * n, 2000)
    _scales_linearly(lambda n: "**Password:** x\n" * n, 2000)
    _scales_linearly(lambda n: "# password: see the vault\n" * n, 2000)
    _scales_linearly(lambda n: "db: {" + "a: b, " * n + "password: x}", 2000)
    _scales_linearly(lambda n: "db: {" + "password: x, " * n + "}", 2000)
    _scales_linearly(lambda n: "{password: x, " * n, 2000)
    _scales_linearly(lambda n: "password: x  # a: b" * n, 1000)
    _scales_linearly(lambda n: "#" * n + " password: x", 2000)


# A value of "," and ";" alone before a comment has nothing left once they are taken off, and the
# rule read its first character all the same: IndexError, so the gates refused the whole text and
# the file or session could never be stored.


@pytest.mark.parametrize(
    "text",
    [
        "password: , # x",
        "password: ; // note",
        "token: ,  # set in CI",
        "password = ; # x",
        "secret: ,;, # x",
        "  api_key: , // filled in at runtime\nnext: 1",
        "**Password:** , # x",
        "# password: , # x",
        "db: {user: app, password: ; # x}",
        "password: , #",
    ],
)
def test_a_value_of_punctuation_before_a_comment_stays(text):
    assert redact(text, skip_shapes=True) == text


@pytest.mark.parametrize("text", ["password: , #Summer2026x", "password: ; //Summer2026x"])
def test_a_word_glued_to_a_comment_mark_after_punctuation_is_a_value(text):
    assert "Summer2026x" not in _settled(text, skip_shapes=True)


def test_no_line_makes_the_detector_raise():
    rng = random.Random(20261222)
    leads = ["", "  ", "- ", "# ", "+ ", "1. ", "**", "db: {", "- {", "x ", '{"', "--", "f("]
    keys = ["password", "api_key", "TOKEN", "self.token", "credentials", "id-token", "PWD"]
    seps = [": ", " = ", "=", ":", ":** ", '": ', "** : ", " ", "："]
    parts = [",", ";", " ", "#", "//", "!", "&a", "*a", "!!str", "!Ref", "|", "\\", '"', "'", "`"]
    parts += ["(", ")", "[", "]", "{", "}", "<", ">", "$", "${", "${A:-", "$(", ".", ":", "=", "-"]
    parts += ["x", "a.b", "None", "or", "Zq9xKfake7", "\n", "\\n", '\\"', "\t", "\u00a0", "…"]
    parts += ["-p ", "curl -u a:", "postgres://u:", "@h", "0x" + "3a" * 32, "[redacted assignment]"]
    for _ in range(6000):
        value = "".join(rng.choices(parts, k=rng.randint(0, 6)))
        tail = rng.choice(["", "", " # x", " // x", "\t#", "}", ")", ","])
        text = rng.choice(leads) + rng.choice(keys) + rng.choice(seps) + value + tail
        try:
            redact(text)
        except Exception as exc:
            pytest.fail(f"{text!r} raised {exc!r}")


# ── Random lower-case letters inside a line ──────────────────────────────

# Made up here, one per form: glued, the shortest taken, in groups as an app password is shown.
RANDOM_LETTERS = ["xkqzvbnmtrwqplhd", "qjxkvbzw", "wqzr-kfjx-bvnp-tkdc", "hgvq_zxkt_pwnb"]


@pytest.mark.parametrize("value", RANDOM_LETTERS)
@pytest.mark.parametrize(
    "template",
    [
        "the login is app, password: {v} for now",
        "log in with token = {v} and go on",
        "ask for it (secret: {v}) first",
        "ο χρήστης είναι app και ο κωδικός: {v} προς το παρόν",
        "the old password: {v}. It still works",
        "the **password:** {v} still works",
        "the `password`: `{v}` still works",
        "see token:rotated token:{v} here",
    ],
)
def test_random_letters_after_a_secrets_name_are_hidden_inside_a_line(template, value):
    out = _settled(template.format(v=value))
    assert value not in out
    assert out == template.format(v="[redacted assignment]").replace("].", "]")


@pytest.mark.parametrize("value", RANDOM_LETTERS)
@pytest.mark.parametrize("lead", ["- **Password:** ", "# password: ", "> token = "])
def test_random_letters_before_words_are_hidden_on_a_line_of_their_own(lead, value):
    """Prose after a label or in a comment is kept, but not a first word that is no word."""
    assert value not in _settled(f"{lead}{value} still works")


@pytest.mark.parametrize(
    "text",
    [
        # Words, also written together, and names as code writes them.
        "the password: authenticationrequired for this page",
        "the old password: compromised, the new token: unchanged",
        "the **password:** ask for it, **token:** unchanged since May",
        "with token = webhookhandler and password: postgrespassword as names",
        "the credentials = default_credentials_provider of the client",
        "the secret: kubernetes-external-secrets of the cluster",
        "the token: strengthlessness is a word",  # one pair words do not hold is no sign
        "the token: json-file is a format",
        "the token = queuequota of the client",
        # Too short to tell, a call, and no secret's name beside it.
        "the password: xkqzvbn is seven letters",
        "the password: xkqz-vbn is seven letters too",
        "the token = xkqzvbnmtrwqplhd() is a call",
        "the branch: xkqzvbnmtrwqplhd was merged",
        "the token of xkqzvbnmtrwqplhd was merged",
        "a password. xkqzvbnmtrwqplhd was merged",
    ],
)
def test_words_and_letters_elsewhere_are_kept_inside_a_line(text):
    assert _settled(text) == text


@pytest.mark.parametrize(
    "line", ["we set the password: {v} yesterday", "- **Password:** {v}. Ask me"]
)
def test_no_word_has_24_letters(line):
    """So a value of words written together goes too, but not a name of words in groups."""
    phrase = "correcthorsebatterystaple"
    assert phrase[:24] not in _settled(line.format(v=phrase))
    assert phrase[:24] not in _settled(line.format(v=phrase[:24]))
    assert phrase[:23] in _settled(line.format(v=phrase[:23]))
    grouped = "correct-horse-battery-staple"
    assert grouped in _settled(line.format(v=grouped))


@pytest.mark.parametrize("size, share", [(8, 0.85), (12, 0.95), (16, 0.98), (32, 0.99)])
def test_most_random_letters_are_told_from_words(size, share):
    rng = random.Random(size)
    values = ["".join(rng.choices(string.ascii_lowercase, k=size)) for _ in range(400)]
    hidden = sum(v not in redact(f"the password: {v} for now", skip_shapes=True) for v in values)
    assert hidden >= share * len(values)


def test_random_letters_scale_linearly():
    _scales_linearly(lambda n: "x token: " + "xkqzvbnm" * n, 8_000)
    _scales_linearly(lambda n: "x token: xkqzvbnm" * n, 2_000)


# ── A label with markup around it ─────────────────────────────────────────
# Assistant text writes a label in bold, in code marks or in HTML, often of two words ("**Admin
# password:** x"), and the marks between the label and its value kept the value in clear unless the
# label was one bold word at the start of its line (2026-12-22 review, F4).

_HID = "[redacted assignment]"


@pytest.mark.parametrize(
    "text, expected",
    [
        ("**Admin password:** Summer2026x", f"**Admin password:** {_HID}"),
        ("- **Root password:** Summer2026x", f"- **Root password:** {_HID}"),
        ("**API key:** Summer2026x", f"**API key:** {_HID}"),
        ("**API Key**: Summer2026x", f"**API Key**: {_HID}"),
        ("**Client secret:** Summer2026x", f"**Client secret:** {_HID}"),
        ("**Password (prod):** Summer2026x", f"**Password (prod):** {_HID}"),
        ("**Κωδικός πρόσβασης:** Summer2026x", f"**Κωδικός πρόσβασης:** {_HID}"),
        ("*Password:* Summer2026x", f"*Password:* {_HID}"),
        ("*Password*: Summer2026x", f"*Password*: {_HID}"),
        ("Log in: __Password:__ Summer2026x", f"Log in: __Password:__ {_HID}"),
        ("__Password__: Summer2026x", f"__Password__: {_HID}"),
        ("`password`: Summer2026x", f"`password`: {_HID}"),
        ("`password` = Summer2026x", f"`password` = {_HID}"),
        ("`--password`: Summer2026x", f"`--password`: {_HID}"),
        ("**`password`:** Summer2026x", f"**`password`:** {_HID}"),
        ("<b>Password:</b> Summer2026x", f"<b>Password:</b> {_HID}"),
        ("<strong>Password</strong>: Summer2026x", f"<strong>Password</strong>: {_HID}"),
        ("<b>Admin password:</b>\u00a0Summer2026x", f"<b>Admin password:</b>\u00a0{_HID}"),
        ("**Admin password：** Summer2026x", f"**Admin password：** {_HID}"),
        # Anywhere on a line: after another label, in a sentence, in a table's cell.
        ("**User:** admin  **Password:** Summer2026x", f"**User:** admin  **Password:** {_HID}"),
        ("**User:** admin, **Password:** Summer2026x", f"**User:** admin, **Password:** {_HID}"),
        ("Log in (**password:** `summer26`), then", f"Log in (**password:** `{_HID}`), then"),
        ("| db | **password:** summer26 | x |", f"| db | **password:** {_HID} | x |"),
        # The value's own marks stay around the placeholder.
        ("**Admin password:** `Summer2026x`", f"**Admin password:** `{_HID}`"),
        ("**Admin password:** *Summer2026x*", f"**Admin password:** *{_HID}*"),
        ("**Admin password:** **`Summer2026x`**", f"**Admin password:** **`{_HID}`**"),
        ("**Admin password:** **Summer2026x**.", f"**Admin password:** **{_HID}**."),
        # Marks that do not close around it may be the password's own.
        ("**Admin password:** Summer2026x*", f"**Admin password:** {_HID}"),
        ("**Admin password:** Summer2026_", f"**Admin password:** {_HID}"),
        ("**Admin password:** *Summer2026x", f"**Admin password:** {_HID}"),
        ("**Admin password:** *Summer*2026x", f"**Admin password:** {_HID}"),
        # A quoted value goes whatever it is, as after a plain key.
        ('**Admin password:** "mysecretpassword"', f'**Admin password:** "{_HID}"'),
        ("`password`: 'mysecretpassword'", f"`password`: '{_HID}'"),
        ('**Admin password:** " Summer2026x"', f'**Admin password:** "{_HID}"'),
        ('It is "new". **Admin password:** "a b1"', f'It is "new". **Admin password:** "{_HID}"'),
        ('a "b"\n**Admin password:** " Summer2026x"', f'a "b"\n**Admin password:** "{_HID}"'),
        ('**Admin password:** "${P:-Summer2026x}"', f'**Admin password:** "${{P:-{_HID}}}"'),
        # Inside a raw JSONL string.
        (
            '{"text": "Done.\\n**Admin password:** Summer2026x\\nNext"}',
            f'{{"text": "Done.\\n**Admin password:** {_HID}\\nNext"}}',
        ),
        (
            '{"text": "**Admin password:** \\"mysecretpassword\\" ok"}',
            f'{{"text": "**Admin password:** \\"{_HID}\\" ok"}}',
        ),
        # What only looks like a name or a path.
        ("**Admin password:** admin_pass_1", f"**Admin password:** {_HID}"),
        ("**Admin password:** `Ab3/xY9zK`", f"**Admin password:** `{_HID}`"),
        ("**Admin password:** `Summer_2026`", f"**Admin password:** `{_HID}`"),
    ],
)
def test_a_value_after_a_label_with_markup_is_hidden(text, expected):
    assert _settled(text, skip_shapes=True) == expected


@pytest.mark.parametrize(
    "text",
    [
        # Prose, bare and quoted.
        "**Admin password:** see the vault",
        "**Admin password:** Rotated yesterday, see the vault",
        '**Admin password:** "the one in the vault"',
        "`password`: the admin password of the database",
        "- `token`: optional",
        "**Admin password:** *see-the-docs, or ask*",
        "**Admin password:** Re-generated yesterday",
        '**Admin password:** "Summer2026x\nends here"',
        # References, placeholders and masks.
        "**Admin password:** ${DB_PASSWORD}",
        "**Admin password:** $DB_PASSWORD",
        '**Admin password:** "$DB_PASSWORD"',
        "**Admin password:** `<your-password-1>`",
        "**Admin password:** ********",
        "**API key:** [redacted github hmac:0a1b2c3d]",
        "the password:*** Summer2026x",
        # Code, a path, a place in a file, a constant in code marks, a link.
        "**API key:** `process.env.API_KEY`",
        "**API key:** getApiKey(1)",
        "**API key:** make%Key2026(1)",
        "**API key:** `getApiKey2()`",
        "**API key:** apiKey2.value",
        "**API key:** `OPENAI_API_KEY`",
        "**API key** = *`MY_APP_CONFIG_NAME_2`*",
        "**Auth token:** `src/lib/auth/token-store2.ts`",
        "**Auth token:** ~/.config/app2/token",
        "**Auth token:** `auth-store.ts:45-60`",
        "**Auth token:** `src/auth.ts:45`",
        "**API key:** https://console.example.com/settings/keys2",
        "**API key:** `curl -H key1234567`",
        "**API key:** `docker-login -p x`",
        # The quote after the label closes the string the label stands in.
        '{"a": "**API key:** ", "b": "c"}',
        '["`token`:", "x"]',
        '"{\\"a\\": \\"**API key:** \\", \\"b\\": \\"c\\"}"',
        'print("**Admin password:** " + password + " is set")',
        "s += '**Admin password:** '+pw+' end'",
        'show("**API key:** " if key else "none")',
        # Not a label of a secret, or no label at all.
        "**All tests pass:** 12313/12313",
        "**Token count:** 12,313-tokens2",
        "**Summary:** Summer2026x",
        "const h = `token: ${name1234}`",
        "f(**token, name=Summer2026x)",
        "token_ = Summer2026x",
        "**Admin password:**\nSummer2026x",
        "**Admin password:**",
    ],
)
def test_prose_code_and_references_after_a_label_with_markup_stay(text):
    assert redact(text, skip_shapes=True) == text


def test_labels_with_markup_scale_linearly():
    _scales_linearly(lambda n: "**Admin password:** Summer2026x\n" * n, 1000)
    _scales_linearly(lambda n: "`token`:" * n, 2000)
    _scales_linearly(lambda n: "token:** " * n, 2000)
    _scales_linearly(lambda n: "**API key:** `" + "a" * n, 2000)
    _scales_linearly(lambda n: "**API key:** `x " * n, 2000)
    _scales_linearly(lambda n: '**API key:** "x ' * n, 2000)
    _scales_linearly(lambda n: "**API key:** " + "a/" * n, 2000)
    _scales_linearly(lambda n: "a " * n + "**: x", 2000)
    _scales_linearly(lambda n: "*`_" * n + ":", 2000)
    _scales_linearly(lambda n: ":" + "*`" * n, 2000)
    _scales_linearly(lambda n: "**:" * n + " x", 2000)


# ── Code after a secret-named key ────────────────────────────────────────
# A value that names a variable is not a password (2026-12-19 review, N24): code lines, which the
# config-line rule reads as "NAME: value", lost their right-hand side ("self.api_key = api_key",
# "token = auth_token", 'api_key = ""', "token = ("). What stays: an empty string, a bracket that
# opens, the key's own name, a name in capitals that holds a secret word, a name in snake or camel
# case that holds one on a line of code (" = ", a "," or ";" after it, a "self." key), a member,
# a chain of calls, an expression of such parts, the shell's PWD, a reference that is the whole
# value, and a keyword argument of code. A word, a dotted phrase or a name on a YAML line still goes.


@pytest.mark.parametrize(
    "text",
    [
        # An empty string or a bracket that opens.
        'api_key = ""',
        '    process_token = ""',
        "password: ''",
        'password = ""  # set below',
        'PASSWORD=""',
        "    token = (",
        "    api_key = (  # from the env",
        "password: ()",
        # The key's own name, and any name after a "self." or "this." key.
        "        self.api_key = api_key",
        "        self._api_key = api_key",
        "    httpd.auth_token = auth_token",
        "    httpd._token = token",
        "    this.token = token;",
        "    self.api_key = api_key  # set: later",
        "   12→        self._api_key = api_key",
        "        self.embedding_api_key = key",
        # A name that holds a secret word: in capitals anywhere, in snake or camel case in code.
        "API_KEY: OPENAI_API_KEY",
        "  token: GITHUB_TOKEN",
        "secret = SECRET_KEY",
        "    token = auth_token",
        "    password = db_password",
        "    token = authToken",
        '    "x-api-key": api_key,',
        "  apiKey: authToken,",
        "x = 1; token = authToken",
        # A member, also at the end of its line and in a comment.
        "    api_key = cfg.embedding_api_key",
        "# api_key = cfg.embedding_api_key",
        "    token = db.authToken",
        # A whole secret word after any object ends its line; before "," the N23 boundary holds.
        "token = resp.token",
        "  token: store.currentUser,",
        "SECRET_KEY = settings.SECRET_KEY",
        "  token: process.env.GITHUB_TOKEN!,",
        "  token: process.env.GITHUB_TOKEN!",
        "const opts = { token: process.env.GITHUB_TOKEN! };",
        # Chains of calls and expressions of code.
        "    token = resp.json()['access']",
        "    token = server_registry.load_server_tokens(palace)[0]",
        '    token = (args.token or "").strip()',
        '    process_token = (read_secret_env(_TOKEN_ENV) or "").strip()',
        '_diary_api_key = "" if skip_precompute else api_key',
        '    pid_token = recorded.split()[0] if recorded else ""',
        "    password = args.password or prompt_password()",
        '  apiKey: process.env.OPENAI_API_KEY ?? "",',
        '    API_KEY = API_KEY_PATH.read_text(encoding="utf-8").strip() if API_KEY_PATH.exists() else ""',
        # Keyword arguments of code.
        "    token=None,",
        "    no_token=False,",
        "    api_key=api_key,",
        "client = OpenAI(api_key=api_key)",
        "    api_key=resolved_key,",
        "    token=config.token,",
        # The shell's working directory.
        "PWD=/home/u/project",
        "export PWD=/home/u/project",
        "HOME=/home/u\nPWD=/home/u/project\nSHELL=/bin/bash",
        "PWD: /home/u/project",
        "PWD=~/work",
        # A GitHub Actions permission.
        "      id-token: write",
        "id-token: write # mint the short-lived OIDC token for Trusted Publishing",
        "  id-token: read",
        # A reference that is the whole value, outside a config line or before a shell operator.
        "see password: ${DB_PASSWORD} here",
        "user: admin password: ${DB_PASSWORD}",
        "TOKEN=$(gh api user); echo ok",
        "TOKEN=$(cat t) && run",
        "`API_KEY=$OPENAI_API_KEY`",
        "TOKEN=$(curl -s https://example.com/t \\",
        'TOKEN=$(python3 -c "print(1)")',
    ],
)
def test_code_after_a_secret_name_stays(text):
    assert redact(text, skip_shapes=True) == text


@pytest.mark.parametrize(
    "text, secret",
    [
        # A name in snake or camel case on a YAML line, without a secret word, or with a digit.
        ("password: super_secret", "super_secret"),
        ("POSTGRES_PASSWORD: db_password", "db_password"),
        ("password: myPassword", "myPassword"),
        ("  apiKey: authToken", "authToken"),
        ("  - token: auth_token", "auth_token"),
        ("db: {user: app, password: super_secret}", "super_secret"),
        ("user: admin password: superSecret", "superSecret"),
        ("password = hunter2", "hunter2"),
        ("password = correct_horse_battery", "correct_horse_battery"),
        ("password = admin_pass_1", "admin_pass_1"),
        # Dotted words no code would write, at the end of the line too.
        ("password: My.Secret.Pass1", "My.Secret.Pass1"),
        ("password: My.Secret.Pass!", "My.Secret.Pass"),
        ("see token: My.Secret.Pass! here", "My.Secret.Pass"),
        # Not the shell's PWD, not a permission, not a call.
        ("PWD=hunter2pass", "hunter2pass"),
        ("pwd=/Sup3rS3cret", "Sup3rS3cret"),
        ("id-token: Summer2026xy", "Summer2026xy"),
        ("password: (Summer2026xy)", "Summer2026xy"),
        ("password: Tr0ub[4]dor(3)", "Tr0ub[4]dor(3)"),
        # A string after "??", words joined by "or", a value glued to a reference, a quoted string.
        ('token = process.env.API_TOKEN ?? "dev-secret-value"', "dev-secret-value"),
        ("password: cats or dogs", "cats or dogs"),
        ("password = hunter2 or abc", "hunter2"),
        ("TOKEN=$(cat t)hunter2pass", "hunter2pass"),
        ("TOKEN=$(f(x))hunter2pass", "hunter2pass"),
        ("see password: ${DB_PASSWORD}hunter2pass here", "hunter2pass"),
        ('PASSWORD=""hunter2pass', "hunter2pass"),
        ('self.password = "hunter2"', "hunter2"),
        # After a tight "=", a "," or ")" makes a keyword argument only of code.
        ("PASSWORD=hunter2,", "hunter2"),
        ("PASSWORD=hunter2)", "hunter2"),
        ("PASSWORD=<Tr0ub4dor3xyz>,", "Tr0ub4dor3xyz"),
        # An operator at the end of the line is not one before a blank: the value is glued to it.
        ("client_secret=<Tr0ub4dor3xyz>;", "Tr0ub4dor3xyz"),
        ("pwd=$(echo S3cretP4ssw0rd),", "S3cretP4ssw0rd"),
        ("apiKey={{ lookup('Tr0ub4dor3xyz') }};", "Tr0ub4dor3xyz"),
        ("TOKEN=$X`hunter2pass", "hunter2pass"),
        ("TOKEN=$(cat t)`hunter2pass", "hunter2pass"),
        ("PASSWORD=$S3CRETP4SS;", "S3CRETP4SS"),
        ("TOKEN=$X;hunter2pass done", "hunter2pass"),
        # A password cut by a dot is no member at the end of a line, in a keyword argument or
        # after an unclosed quote.
        ("# db_password:mysecr.etpasswordkAse", "etpasswordkAse"),
        ("  credentials：mysecr.etpasswordm7dP", "etpasswordm7dP"),
        ('token": "mysecr.etpasswordS6Fa)', "etpasswordS6Fa"),
        ("token=mysecr.etpasswordS6Fa,", "etpasswordS6Fa"),
        # The default inside a reference is a value.
        ("see password: ${DB_PASSWORD:-mysecretpassword} here", "mysecretpassword"),
    ],
)
def test_a_value_that_only_sits_near_code_is_hidden(text, secret):
    out = _settled(text, skip_shapes=True)
    assert secret not in out and "[redacted assignment]" in out


# A member that ends its line is code by its last name, whatever stands before the dot. An object
# code reads from ("user", "app", "s") was enough by itself, so a password with a dot in it stayed.
_HEX40 = "".join(_rng.choice("abcdef0123456789") for _ in range(39))


@pytest.mark.parametrize(
    "text, secret",
    [
        ("password: user.Summer2026", "Summer2026"),
        ("DB_PASSWORD = d.Sunshine1993", "Sunshine1993"),
        ("password: j.smith2024!", "smith2024"),
        ("password: j.smith", "j.smith"),
        ('"api_key": app.f' + _HEX40, _HEX40),
        ("API_KEY = s.f" + _HEX40, _HEX40),
        ("export TOKEN=user.Bcdef123)", "Bcdef123"),
        ("User(name=admin, password=a.Bcdef123)", "Bcdef123"),
        ("login ok user=admin, PASSWORD=state.Letmein1995, host=db1", "Letmein1995"),
        # With a final "!", on every shape of line.
        ("# token: c.silver4603!", "silver4603"),
        ("the PASSWORD: h.purple80! for staging", "purple80"),
        ("db: {user: app, token: t.secret47!}", "secret47"),
        ("  token: c.silver4603!,", "silver4603"),
        # A digit in the last name, also when it holds a secret word or the key's last word.
        ("password: user.Password123", "Password123"),
        ("password: j.hunter2password", "hunter2password"),
        ("token: s.token47", "token47"),
        # A secret word after any other name is code only on a line of code (below).
        ("password: admin.password", "admin.password"),
        ("secret: top.secret", "top.secret"),
        ("  - auth_token: monkey.password", "monkey.password"),
    ],
)
def test_a_password_with_a_dot_after_a_name_of_code_is_hidden(text, secret):
    out = _settled(text, skip_shapes=True)
    assert secret not in out and "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text",
    [
        # A secret word, or the key's own last word, says that the member is a secret's name.
        "    api_key = cfg.embedding_api_key",
        "  token: process.env.GITHUB_TOKEN!",
        "    token = args.token",
        "token: config.token",
        "    api_key = args.key",
        "    password = cfg.DatabasePassword",
        "    token=config.token,",
        "f(g(token=config.token))",
        "password: args.token",
        "opts: {user: admin.user, password: admin.password}",
        "f(token=cfg.get(x))",
        "    token = resp.token",
        "    login(password=form_data.password)",
        "  password: request.password",
        # "self." and its like are code, whatever follows.
        "    token = self.tokens.current",
        "    api_key=self.MOCK_VALUE,",
        "  token: this.state.current",
        # Before a "," or ";" the line itself says code.
        "  continuationToken: session.id,",
        "  password: ctx.value,",
    ],
)
def test_a_member_named_like_a_secret_stays(text):
    assert redact(text, skip_shapes=True) == text


def test_a_reference_outside_a_config_line_is_not_cut_at_its_brace():
    out = _settled("see password: ${DB_PASSWORD:-mysecretpassword} here", skip_shapes=True)
    assert out == "see password: ${DB_PASSWORD:-[redacted assignment]} here"


def test_code_after_a_secret_name_scales_linearly():
    _scales_linearly(lambda n: "token = " + "a.b(c)" * n, 2000)
    _scales_linearly(lambda n: "token = " + "a[b]" * n, 2000)
    _scales_linearly(lambda n: "token = (" + "x or " * n + "y).strip()", 2000)
    _scales_linearly(lambda n: "token = " + "a or " * n, 2000)
    _scales_linearly(lambda n: "token = x" + ".y" * n + "!", 2000)
    _scales_linearly(lambda n: "token = " + "a_" * n, 2000)
    _scales_linearly(lambda n: "TOKEN=$(" + "x" * n, 2000)
    _scales_linearly(lambda n: "token=x," * n, 2000)
    _scales_linearly(lambda n: "token=a(token=x)" + ".b(token=x)" * n + ",", 2000)
    _scales_linearly(lambda n: "f(" * n + "token=x" + ")" * n, 2000)
    _scales_linearly(lambda n: "password=None" + ")" * n, 50_000)
    _scales_linearly(lambda n: "${" * n + "A:-postgres://app:x@h", 20_000)
    _scales_linearly(lambda n: "${A-b:-" * n + "postgres://app:x@h", 5_000)
    _scales_linearly(lambda n: "f(password=cfg.password" + ")" * n, 50_000)
    _scales_linearly(lambda n: "see password: ${" + "x" * n + "} here", 2000)


def test_keys_in_one_run_before_a_bracket_scale_linearly():
    """The bracket keeps the value of every key in the run, so none of them ends the search."""
    _scales_linearly(lambda n: "token:" * n + "x(", 1000)
    _scales_linearly(lambda n: "token:" * n + "x[", 1000)
    _scales_linearly(lambda n: "a/token:b" * n + "(", 1000)
    _scales_linearly(lambda n: "password：" * n + "x(", 1000)
    # On a longer run a copy of each kept value would show as well, sooner in a text with an emoji
    # (four bytes per character).
    _scales_linearly(lambda n: "🔑 " + "token:" * n + "x(", 10_000)


@pytest.mark.parametrize(
    "text, expected",
    [
        # What a run holds after its first key is still judged on its own.
        ("see token:token:Summer2026x(", None),
        ("see token:password=Summer2026x(", "see token:password=[redacted assignment]"),
        ("see token:a/pin:4821(", "see token:a/pin:[redacted assignment]("),
        # The next run is read anew: its own end and its own bracket.
        ("see token:x( token:Summer2026x", "see token:x( token:[redacted assignment]"),
        ("see token:x(token:Summer2026x", "see token:x(token:[redacted assignment]"),
        (
            "see token:x[ token:y( token:Summer2026x)",
            "see token:x[ token:y( token:[redacted assignment])",
        ),
        ("see token:rotated token:Summer2026x(", None),
        ("see token:Summer2026x token:y(", "see token:[redacted assignment] token:y("),
        ("see token:x(token:", None),
        ("see token:token:", None),
    ],
)
def test_a_run_with_several_keys_is_judged_key_by_key(text, expected):
    assert _settled(text, skip_shapes=True) == (expected or text)


# ── Secrets after a command-line flag ────────────────────────────────────


@pytest.mark.parametrize(
    "template",
    [
        "mysql -u root --password {v} -h db",
        "vault login --token {v}",
        "gpg --batch --passphrase {v} -d f.gpg",
        "aws configure set --aws-secret-access-key {v}",
        "deploy --api-key '{v}' --env prod",
        'deploy --client-secret "{v}"',
        "sshpass -p {v} ssh root@host",
        "sshpass -p{v} ssh root@host",
        "mysql -uroot -p{v} db",
        "mysqldump -u app -p{v} shop > dump.sql",
        "docker login -u me -p {v} registry.example.com",
        "podman login --username me -p {v} quay.io",
        "curl -u admin:{v} https://api.example.com/v1",
        "curl -s --user 'admin:{v}' https://api.example.com/v1",
        "curl --proxy-user bob:{v} -x proxy:3128 https://example.com",
        "htpasswd -b .htpasswd admin {v}",
        "htpasswd -bc /etc/nginx/.htpasswd admin {v}",
        "htpasswd -nb admin {v}",
        "ssh-keygen -t ed25519 -N {v} -f id",
        "ssh-keygen -p -P {v} -N {v} -f id",
        "openssl enc -aes-256-cbc -k {v} -in f",
        "redis-cli -h cache -a {v} ping",
        # In a Bash call as the miner writes it, and inside a raw JSONL line.
        "[Bash] vault login --token {v}",
        '{{"command": "sshpass -p {v} ssh root@host"}}',
        '{{\\"command\\": \\"curl -u admin:{v}\\"}}',
    ],
)
def test_a_secret_after_a_command_line_flag_is_hidden(template):
    value = "hunter2pass"
    out = _settled(template.format(v=value), skip_shapes=True)
    assert value not in out and "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text",
    [
        "mysql -u root --password $DB_PASSWORD -h db",
        'vault login --token "$(cat ~/.vault-token)"',
        "gh secret set --token ${GH_TOKEN}",
        "docker login -u me --password-stdin < token.txt",
        "kubectl --token-file /run/token get pods",
        "deploy --api-key <your-api-key>",
        "mysql -u root -p shop",
        "ssh-keygen -t ed25519 -N '' -f id",
        "curl -u admin https://api.example.com/v1",
        "Use the --token flag, or the --password option and the --api-key argument.",
        "Pass --token and --password together.",
        # Usage text names the value by its flag (argparse's metavar).
        "  --api-key API_KEY     the key to use\n  --token TOKEN         a token",
        "usage: deploy [--client-secret SECRET] [--password PASSWORD]",
        "tar -p -czf a.tgz dir",
        "git log -p -- file",
    ],
)
def test_a_flag_with_no_secret_after_it_stays(text):
    assert redact(text, skip_shapes=True) == text


def test_flag_values_scale_linearly():
    _scales_linearly(lambda n: "--password x " * n, 2000)
    _scales_linearly(lambda n: "sshpass " * n, 2000)
    _scales_linearly(lambda n: ("curl " + "-v " * 30) * n, 200)
    _scales_linearly(lambda n: "htpasswd -b " * n, 2000)
    # A long run of flag letters with no blank after it: each split of the run was tried.
    _scales_linearly(lambda n: "htpasswd -" + "bn" * n, 100)
    _scales_linearly(lambda n: "htpasswd -" + "b" * n, 1000)


# A command reads to its end, not to the first "&", ";" or "|" in its quotes, and over the lines a
# trailing "\" continues; more commands know their password flags; htpasswd takes its words by
# position whatever the order of its flags; a word that starts with "$" is judged as a config line
# judges it, so only a whole reference stays (2026-12-19 review, N22).
_PW = "hunter2pass"


@pytest.mark.parametrize(
    "template",
    [
        # The end of the command, past quotes and continued lines.
        'curl "https://api.example.com/v1/items?a=1&b=2" -u admin:{v}',
        "curl -s -H 'Accept: text/html;q=0.9' -u admin:{v} https://x.example.com",
        "curl -X POST -d '" + "x" * 320 + "' -u admin:{v} https://x.example.com",
        'mysql -h db -e "select 1; select 2" -p{v}',
        "openssl enc -aes-256-cbc -in 'a&b.txt' -k {v}",
        "curl -X POST https://api.example.com/v1 \\\n  -H 'Content-Type: application/json' \\\n"
        "  -u admin:{v}",
        "curl -X POST https://api.example.com/v1 \\\r\n  -u admin:{v}",
        # A raw JSONL line: quotes are \", a continued line is \\ then \n.
        '{{\\"command\\": \\"curl \\\\\\"https://x.example.com/?a=1&b=2\\\\\\" -u admin:{v}\\"}}',
        '{{\\"command\\": \\"curl -X POST https://x.example.com \\\\\\n  -u admin:{v}\\"}}',
        # Another command's word in an argument does not end the command.
        "curl -o mysql.tar.gz -u admin:{v} https://x.example.com/dump",
        "curl -o backup.zip -u admin:{v} https://x.example.com/backup",
        # Commands the table did not know.
        "mongosh -u admin -p {v} --host db",
        "mongodump --host db -u admin -p {v} --out dump",
        "ldapsearch -x -D cn=admin -w {v} -b dc=example",
        "ldapmodify -D cn=admin,dc=example -w {v} -f change.ldif",
        "unzip -P {v} archive.zip",
        "zip -P {v} -r out.zip dir",
        "7z x -p{v} archive.7z",
        # The value glued to its flag.
        "docker login -u me -p{v} registry.example.com",
        "podman login -p'{v}' -u me registry.example.com",
        "mongosh -u admin -p{v} --host db",
        "mongodump --host db -u admin -p{v} --out dump",
        "ldapsearch -x -D cn=admin -w{v} -b dc=example",
        'ldapmodify -D cn=admin,dc=example -w"{v}" -f change.ldif',
        "unzip -P{v} archive.zip",
        "zip -e -P{v} -r out.zip dir",
        "curl -U proxy:{v} -x http://proxy:3128 https://x.example.com",
        "curl --user=admin:{v} https://api.example.com/v1",
        "http -a admin:{v} https://api.example.com",
        "https --auth admin:{v} api.example.com/v1/me",
        "http --auth=admin:{v} https://api.example.com",
        "rabbitmqctl add_user app {v}",
        "rabbitmqctl -n rabbit@host change_password app '{v}'",
        "smbclient //srv/share -U me%{v}",
        "rpcclient -U me%{v} 10.0.0.5",
        # An argument list, as code or JSON writes a command.
        "subprocess.run(['mysql', '--password', '{v}'])",
        '["deploy", "--api-key", "{v}", "--env", "prod"]',
        '{{\\"args\\": [\\"vault\\", \\"--token\\", \\"{v}\\"]}}',
        # htpasswd: flags in any order, -C takes a number, -n has no file.
        "htpasswd -c -b .htpasswd admin {v}",
        "htpasswd -b -c .htpasswd admin {v}",
        "htpasswd -B -C 10 -b .htpasswd admin {v}",
        "htpasswd -bBC 12 /etc/nginx/.htpasswd admin {v}",
        "htpasswd -n -b admin {v}",
        "htpasswd -b -n admin {v} > out.txt",
        'htpasswd -cb "/srv/my site/.htpasswd" admin {v}',
    ],
)
def test_a_secret_flag_is_read_to_the_end_of_its_command(template):
    out = _settled(template.format(v=_PW), skip_shapes=True)
    assert _PW not in out and "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text",
    [
        "curl -u admin:{v} -U proxy:{w} -x http://proxy:3128 https://x.example.com",
        "ldappasswd -D cn=admin -w {v} -a {w} -s {x} uid=me,dc=example",
    ],
)
def test_a_command_with_several_password_flags_loses_each(text):
    values = ("hunter2pass", "s3condPass9", "th1rdPassX")
    out = _settled(text.format(v=values[0], w=values[1], x=values[2]), skip_shapes=True)
    assert not any(v in out for v in values)


@pytest.mark.parametrize(
    "text, expected",
    [
        (
            "htpasswd -b -c .htpasswd admin hunter2pass",
            "htpasswd -b -c .htpasswd admin [redacted assignment]",
        ),
        (
            "htpasswd -B -C 10 -b .htpasswd admin hunter2pass",
            "htpasswd -B -C 10 -b .htpasswd admin [redacted assignment]",
        ),
        ("htpasswd -nb admin hunter2pass", "htpasswd -nb admin [redacted assignment]"),
        (
            "rabbitmqctl add_user app hunter2pass",
            "rabbitmqctl add_user app [redacted assignment]",
        ),
        (
            "smbclient //srv/share -U me%hunter2pass",
            "smbclient //srv/share -U me%[redacted assignment]",
        ),
        (
            "tool --token ${API_X:-hunter2pass}",
            "tool --token ${API_X:-[redacted assignment]}",
        ),
        (
            'tool --token "${API_X:-hunter2pass}"',
            'tool --token "${API_X:-[redacted assignment]}"',
        ),
        (
            "curl -u admin:${PASS:-hunter2pass} https://x.example.com",
            "curl -u admin:${PASS:-[redacted assignment]} https://x.example.com",
        ),
        (
            "curl -u admin:${API_X:-hunter2pass} https://x.example.com",
            "curl -u admin:${API_X:-[redacted assignment]} https://x.example.com",
        ),
        (
            "smbclient //srv/share -U me%${API_X:-hunter2pass}",
            "smbclient //srv/share -U me%${API_X:-[redacted assignment]}",
        ),
        # A password quoted after its separator, plain or in a raw JSONL line.
        (
            'curl -u admin:"hunter2pass" https://x.example.com',
            'curl -u admin:"[redacted assignment]" https://x.example.com',
        ),
        (
            '{"command": "curl -u admin:\\"hunter2pass\\" https://x.example.com"}',
            '{"command": "curl -u admin:\\"[redacted assignment]\\" https://x.example.com"}',
        ),
        # A bare item of a list that is not code (a YAML flow sequence takes it as a string).
        ('args: ["--password", Xk9mQ2vR7tLp]', 'args: ["--password", [redacted assignment]]'),
        (
            "subprocess.run(['mysql', '--password', n4tT-dofgEn1v0oaA3OR])",
            "subprocess.run(['mysql', '--password', [redacted assignment]])",
        ),
        (
            "subprocess.run(['mysql', '--password', Xk9mQ_=2vR7tLp])",
            "subprocess.run(['mysql', '--password', [redacted assignment]])",
        ),
        (
            'args: ["--token", ${DEPLOY_TOKEN:-Xk9mQ2vR7tLp}]',
            'args: ["--token", ${DEPLOY_TOKEN:-[redacted assignment]}]',
        ),
        # A list written one item to a line, plain or in a raw JSONL line.
        (
            '"args": [\n    "--password",\n    "hunter2pass"\n]',
            '"args": [\n    "--password",\n    "[redacted assignment]"\n]',
        ),
        (
            '{"content": "\\"args\\": [\\n    \\"--password\\",\\n    \\"hunter2pass\\"\\n]"}',
            '{"content": "\\"args\\": [\\n    \\"--password\\",\\n    \\"[redacted assignment]\\"\\n]"}',
        ),
    ],
)
def test_only_the_password_of_a_command_is_replaced(text, expected):
    assert _settled(text, skip_shapes=True) == expected


@pytest.mark.parametrize(
    "text",
    [
        "mysql --password $tr0ngPass1 -h db",
        "tool --password ${PREFIX}Sup3rS3cret9",
        'tool --password "$tr0ngPass1"',
        "tool --password '$tr0ngPass1'",
        "sshpass -p $tr0ngPass1 ssh me@host",
        "mysql -uroot -p$tr0ngPass1 shop",
        "curl -u admin:$tr0ngPass1 https://x.example.com",
        "curl -u admin:${PREFIX}Sup3rS3cret9 https://x.example.com",
        "subprocess.run(['mysql', '--password', '$tr0ngPass1'])",
        # One segment under "/" is not a path a flag names.
        "tool --password /tr0ngPass1",
    ],
)
def test_a_flag_value_that_only_starts_with_a_dollar_is_hidden(text):
    out = _settled(text, skip_shapes=True)
    assert "tr0ngPass1" not in out and "Sup3rS3cret9" not in out
    assert "[redacted assignment]" in out


@pytest.mark.parametrize(
    "text",
    [
        # A whole reference, or a default that names nothing to hide.
        "tool --token ${TOKEN:-}",
        "tool --token ${API_X:-$FALLBACK}",
        'mysql --password "${DB_PASSWORD}" -h db',
        "deploy --token ${{ secrets.DEPLOY_TOKEN }}",
        'curl -u "$API_USER:$API_PASS" https://x.example.com',
        "curl -u admin:$API_PASS https://x.example.com",
        "curl -u admin:${API_PASS} https://x.example.com",
        'curl -u admin:"$API_PASS" https://x.example.com',
        'curl -u admin:"" https://x.example.com',
        'sshpass -p "$SSHPASS" ssh me@host',
        "['mysql', '--password', '$DB_PASSWORD']",
        # Escaped once for an inner shell, which reads the reference.
        "docker exec db sh -c \"mysql -uroot -p\\$MYSQL_ROOT_PASSWORD -e 'show databases'\"",
        'ssh host "curl -u admin:\\$API_PASS https://x.example.com"',
        # Flags that prompt for the password, or take none.
        "mongosh -u admin -p --host db",
        "mongosh -u admin -p",
        "mongosh -u admin -p$MONGO_PASSWORD --host db",
        "mongosh --port 27017 --password",
        "docker login --password-stdin -u me registry.example.com",
        'docker login -u me -p"$REGISTRY_PASSWORD" registry.example.com',
        "docker run -p8080:80 nginx",
        # The flag alone, as help text and prose name it.
        "docker login -p, --username string",
        "`docker login -p`, `mongosh -p`, `ldapsearch -w`, `unzip -P` and `sshpass -p`.",
        "(see `zip -P`; `mongodump -p`: asks)",
        "ldapsearch -x -W -D cn=admin -b dc=example",
        "ldapsearch -x -w${LDAP_PASS} -b dc=example",
        "unzip -P$ZIP_PASS archive.zip",
        "7z a -p archive.7z dir",
        "unzip -l archive.zip",
        "http -a admin https://api.example.com",
        "http GET https://api.example.com/v1 Accept:application/json",
        "smbclient //srv/share -U me",
        "rabbitmqctl list_users",
        "htpasswd -c .htpasswd admin",
        "htpasswd -D .htpasswd admin",
        "htpasswd -nB admin",
        "sudo htpasswd -c /etc/nginx/.htpasswd admin 2>&1",
        "['git', '--token-file', '/run/token']",
        # An argument list whose next item is code, a keyword or another flag.
        'p.add_argument("--llm-api-key", default=None)',
        'parser.add_argument("--token", "-t", help="Bearer token for --peer")',
        '@click.option("--password", "--pw", prompt=True, hide_input=True)',
        'subprocess.run(["vault", "login", "--token", token], check=True)',
        "['deploy', '--api-key', '', '--env', 'prod']",
        # A bare item that is code: a variable, a member, a call, a subscript, a reference.
        'subprocess.run(["mysql", "--password", os.environ["DB_PASSWORD"]])',
        'cmd = ["deploy", "--api-key", self.api_key]',
        'cmd = ["deploy", "--password", get_password(), "--host", host]',
        'cmd = ["deploy", "--token", args.token]',
        'spawn("deploy", ["--password", process.env.DB_PASSWORD])',
        'cmd = ["deploy", "--token", authToken]',
        'parser.add_argument("--password", required=False)',
        'option("--token", defaultValue = null)',
        'args: ["--password", $DB_PASSWORD]',
        'cmd = [\n    "deploy",\n    "--token",\n    token,\n]',
        '"args": [\n    "--token",\n    "--verbose"\n]',
        # The command ended before the flag.
        "mysql -u root -e \"show databases\" && find /var/lib -path '*.ibd'",
        'mysql -u root -e "show databases" | grep -pv x',
        "sshpass -f ~/.pw ssh host\nssh -p 2222 host",
        # A command's word as a file's extension is not the command, nor "http" in a URL.
        "find . -name '*.mysql' -prune -o -print",
        "See https://rsync.samba.org, then rsync -a backup:/srv/data /mnt",
        "curl https://x.example.com\n  -u admin:name is a user, not this command's flag",
        # Text about a flag, not a command.
        "# or OS user on this machine can reach a loopback port. --no-token opts a",
        "| `sync` | Pull from peer replicas (`--peer URL --token T`, or all peers) |",
        '"""A key passed with --llm-api-key says which key to use, not that the',
        '"Explicit --llm-api-key on an external endpoint must still trigger the consent prompt."',
        "Pass --llm-api-key explicitly or set the variable.",
        "ansible -i hosts all --private-key ~/.ssh/id_ed25519 -m ping",
        "ssh-add; deploy --private-key ./keys/deploy.pem --host db",
        "terraform apply --private-key /home/me/.ssh/id_rsa",
        "tool --client-secret $HOME/.config/tool/secret.json",
    ],
)
def test_a_command_flag_with_no_secret_after_it_stays(text):
    assert redact(text, skip_shapes=True) == text


def test_command_flags_scale_linearly():
    # From below _COMMAND_REACH, where a command that read past the next use of itself would be
    # quadratic until the reach caps it.
    _scales_linearly(lambda n: "curl " * n, 100, factor=20)
    _scales_linearly(lambda n: "curl '" * n, 100, factor=20)
    _scales_linearly(lambda n: "curl " * n, 2000)
    _scales_linearly(lambda n: "curl '" * n, 2000)
    _scales_linearly(lambda n: 'curl "' * n, 2000)
    _scales_linearly(lambda n: 'curl \\"' * n, 2000)
    _scales_linearly(lambda n: "curl " + "'a&b' " * n, 500)
    _scales_linearly(lambda n: "curl a" + "'b" * n, 2000)
    _scales_linearly(lambda n: "curl a" + '"b' * n, 2000)
    _scales_linearly(lambda n: "curl \\\n" * n, 2000)
    _scales_linearly(lambda n: "curl \\\\\\n" * n, 2000)
    _scales_linearly(lambda n: ("curl '" + "x" * 1990 + "' ") * n, 20)
    _scales_linearly(lambda n: "htpasswd " + "-b " * n, 2000)
    _scales_linearly(lambda n: "htpasswd -b" + " -C 1" * n, 2000)
    _scales_linearly(lambda n: "htpasswd -b " * n, 2000)
    _scales_linearly(lambda n: "['--password', " * n, 2000)
    _scales_linearly(lambda n: '"--password",\n    ' * n, 2000)
    _scales_linearly(lambda n: "['--password', x" * n, 2000)
    _scales_linearly(lambda n: "['--password', " + "x" * n, 20000)
    _scales_linearly(lambda n: "rabbitmqctl add_user " * n, 2000)
    _scales_linearly(lambda n: "smbclient -U " * n, 2000)
    _scales_linearly(lambda n: "http -a " * n, 2000)
    _scales_linearly(lambda n: "--token ${A:-" * n, 2000)


# ── Tokens of known vendors ──────────────────────────────────────────────
# Each format was left in clear, or caught only by the prefix-free shapes, in the 2026-12-18
# review. A vendor rule keys on the prefix, so it holds with every shape rule turned off.

_HEX_LOWER = "0123456789abcdef"
_BECH32_UPPER = "023456789ACDEFGHJKLMNPQRSTUVWXYZ"


def _pick(n: int, alphabet: str) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


_VENDOR_TOKENS = [
    ("digitalocean", lambda: "do" + "p_v1_" + _pick(64, _HEX_LOWER)),
    ("digitalocean", lambda: "do" + "o_v1_" + _pick(64, _HEX_LOWER)),
    ("digitalocean", lambda: "do" + "r_v1_" + _pick(64, _HEX_LOWER)),
    ("shopify", lambda: "shp" + "at_" + _pick(32, _HEX_LOWER)),
    ("shopify", lambda: "shp" + "ss_" + _pick(32, _HEX_LOWER)),
    ("mailgun", lambda: "ke" + "y-" + _rand(32, LOW)),
    ("agekey", lambda: "AGE-SECRET" + "-KEY-1" + _pick(58, _BECH32_UPPER)),
    ("agekey", lambda: "AGE-SECRET" + "-KEY-PQ-1" + _pick(120, _BECH32_UPPER)),
    ("gitlab", lambda: "gl" + "pat-" + _pick(20, string.ascii_letters + "_-")),
    ("gitlab", lambda: "gl" + "pat-" + _rand(27) + ".01." + _rand(9, LOW)),
    ("gitlab", lambda: "gl" + "rt-" + _rand(20)),
    ("gitlab", lambda: "GR13" + "48941" + _rand(20)),
    ("stripe", lambda: "sk" + "_live_" + _rand(24)),
    ("stripe", lambda: "rk" + "_test_" + _pick(24, string.ascii_lowercase)),
    ("stripe", lambda: "wh" + "sec_" + _rand(32)),
    ("npm", lambda: "np" + "m_" + _pick(36, string.ascii_lowercase)),
    ("sendgrid", lambda: "SG" + "." + _rand(22) + "." + _rand(43)),
    ("telegram", lambda: "1234" + "56789:A" + _rand(34)),
    ("huggingface", lambda: "h" + "f_" + _pick(34, string.ascii_lowercase)),
    ("supabase", lambda: "sb" + "p_" + _pick(40, _HEX_LOWER)),
    ("supabase", lambda: "sb_" + "secret_" + _rand(32)),
    ("databricks", lambda: "da" + "pi" + _pick(32, _HEX_LOWER)),
    ("pulumi", lambda: "pu" + "l-" + _pick(40, _HEX_LOWER)),
    ("newrelic", lambda: "NR" + "AK-" + _pick(27, string.ascii_uppercase + string.digits)),
    ("langsmith", lambda: "ls" + "v2_pt_" + _pick(32, _HEX_LOWER) + "_" + _pick(10, _HEX_LOWER)),
    ("sentry", lambda: "sntr" + "yu_" + _pick(64, _HEX_LOWER)),
    ("tailscale", lambda: "ts" + "key-auth-" + _rand(17) + "-" + _rand(32)),
    ("hashicorp", lambda: "hv" + "s." + _rand(90)),
    ("pypi", lambda: "py" + "pi-AgEIcHlwaS5vcmc" + _rand(120)),
    ("docker", lambda: "dckr" + "_pat_" + _pick(27, string.ascii_letters)),
]


@pytest.mark.parametrize(
    "layout",
    ["seen {t} here", '{{"value": "{t}"}}', "[Bash] echo\n→ {t}\n→ done", "a\\n{t}\\nb"],
)
@pytest.mark.parametrize("kind, make", _VENDOR_TOKENS)
def test_a_vendor_token_is_hidden_by_its_own_rule(kind, make, layout):
    token = make()
    out = _settled(layout.format(t=token), skip_shapes=True)
    assert _hidden(token, out) and f"[redacted {kind} hmac:" in out


def test_vendor_tokens_the_shapes_carried_stay_hidden_with_the_shapes_off(_config):
    _settings(_config, secret_rules_off=["token", "hex", "quoted", "encoded"])
    for kind, make in _VENDOR_TOKENS:
        token = make()
        assert f"[redacted {kind} hmac:" in redact(f"seen {token} here")


@pytest.mark.parametrize(
    "text",
    [
        "Shopify tokens start with shp" + "at_ and DigitalOcean ones with do" + "p_v1_.",
        "An age identity starts AGE-SECRET" + "-KEY-1 and its recipient starts age1.",
        "a key-value store, the key-rotation-policy, a monkey-" + "0a1b2c3d" * 4,
        "File main.py:1234567:" + "AbstractSingletonProxyFactoryBeanXY",
        "Run npm_config_cache=/tmp npm ci, then hf_hub_download(repo_id='x').",
        "dapi" + "Client, dapi_version, a pul" + "-request typo, SG.Init() and NRAK-.",
        "Set sk" + "_live_ and wh" + "sec_ in the dashboard; tskey-auth is a Tailscale key.",
    ],
)
def test_text_that_only_names_a_vendor_prefix_stays(text):
    assert redact(text) == text


def test_vendor_tokens_scale_linearly():
    _scales_linearly(lambda n: "1234567:" * n, 2000)
    _scales_linearly(lambda n: "12345678901234567890" * n, 500)
    _scales_linearly(lambda n: "AGE-SECRET" + "-KEY-" * n, 2000)
    _scales_linearly(lambda n: "gl" + "pat-" + "a" * 30 + ".b" * n, 2000)


# ── Keypair byte arrays ──────────────────────────────────────────────────


def _bytes_list(n: int = 64) -> list:
    while True:
        items = [_rng.randrange(256) for _ in range(n)]
        if len(set(items)) >= 40:
            return items


def _keypair_layouts(items):
    compact = "[" + ",".join(map(str, items)) + "]"
    spaced = "[" + ", ".join(map(str, items)) + "]"
    rows = [", ".join(map(str, items[i : i + 12])) for i in range(0, 64, 12)]
    node = "[\n→   " + ",\n→   ".join(rows) + "\n→ ]"
    escaped = "[\\n  " + ",\\n  ".join(map(str, items)) + "\\n]"
    return [
        ("[Bash] cat ~/.config/solana/id.json\n→ ", compact, "\n"),
        ("print(", spaced, ")"),
        ("→ Uint8Array(64) ", node, "\n→ done"),
        ('{"content": "', escaped, '"}'),
    ]


@pytest.mark.parametrize("case", range(4))
def test_a_keypair_byte_array_is_one_placeholder(case):
    import re

    before, array, after = _keypair_layouts(_bytes_list())[case]
    out = _settled(before + array + after)
    placeholder = r"\[redacted keypair hmac:[0-9a-f]{8}\]"
    assert re.fullmatch(re.escape(before) + placeholder + re.escape(after), out), out


@pytest.mark.parametrize(
    "items",
    [
        _bytes_list(63),
        _bytes_list(65),
        _bytes_list(63) + [256],
        [0] * 64,
        [i % 16 for i in range(64)],
    ],
    ids=["63 items", "65 items", "a number over 255", "zeros", "16 values"],
)
def test_an_array_that_is_not_a_keypair_stays(items):
    text = "data = [" + ", ".join(map(str, items)) + "]"
    assert redact(text) == text


def test_keypair_arrays_scale_linearly():
    _scales_linearly(lambda n: "[" + "1," * n, 2000)
    _scales_linearly(lambda n: ("[" + ",".join(["7"] * 63) + "] ") * n, 50)
    _scales_linearly(lambda n: "[ " * n, 2000)


# ── A URL password with no user ──────────────────────────────────────────


@pytest.mark.parametrize("scheme", ["redis", "rediss", "amqp", "postgres"])
def test_a_url_password_with_no_user_is_hidden(scheme):
    value = _rand(12, LOW)
    out = _settled(f"connect to {scheme}://:{value}@localhost:6379/0 now", skip_shapes=True)
    assert out == f"connect to {scheme}://:[redacted assignment]@localhost:6379/0 now"


@pytest.mark.parametrize(
    "text",
    [
        "redis://:${REDIS_PASSWORD}@localhost:6379/0",
        "redis://:$REDIS_PASSWORD@cache:6379",
        "curl http://:8080/health and redis://localhost:6379/0",
        "redis://:@localhost:6379",
    ],
)
def test_a_url_with_no_user_and_no_password_stays(text):
    assert redact(text) == text


# ── .pgpass ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "template",
    [
        "db.example.com:5432:app:appuser:{v}",
        "*:*:*:postgres:{v}",
        "[Bash] cat ~/.pgpass\n→ localhost:5432:*:me:{v}\n→ 10.0.0.5:6432:app:app_rw:{v}",
        "/var/run/postgresql:5432:app:me:{v}",
        "  db.example.com:5432:app:appuser:{v}  \nnext line",
        "a.example.com:5432:app:me:{v}\\nb.example.com:5432:app:me:{v}\\n",
        "   12\tdb.example.com:5432:app:me@example:{v}",
    ],
)
@pytest.mark.parametrize("shape", ["plain", "escaped colon", "blanks"])
def test_a_pgpass_password_is_hidden_and_the_rest_stays(template, shape):
    a, b = _rand(8, LOW), _rand(8, LOW)
    value = {"plain": a + b, "escaped colon": a + "\\:" + b, "blanks": a + " " + b}[shape]
    out = _settled(template.format(v=value), skip_shapes=True)
    assert out == template.format(v="[redacted assignment]")


@pytest.mark.parametrize(
    "text",
    [
        "10:15:32:007:boot",
        "file.c:123:45: error: expected ';'",
        "app.log:120:INFO:root:Started",
        "app.log:120:root:ERROR:Failed",
        'f.json:3:{"a":1,"b":2}',
        "a.example.com:5432:app:me:x:y",
        "INFO:root:message",
        "db.example.com:5432:app:appuser:",
        "db.example.com:port:app:appuser:value",
        "root:*:19000:0:99999:7:::",
        "postgres://u@db.example.com:5432/app",
    ],
)
def test_a_line_that_is_not_a_pgpass_entry_stays(text):
    assert redact(text) == text


def test_pgpass_lines_scale_linearly():
    _scales_linearly(lambda n: "h.example:5432:d:u:" + "x " * n + ":", 1000)
    _scales_linearly(lambda n: " " * n + "h.example:5432:d:u:", 1000)
    _scales_linearly(lambda n: "h.example:5432:d:u:p\n" * n, 500)
    _scales_linearly(lambda n: "a:1:" * n, 1000)


@pytest.mark.parametrize(
    "part",
    ['\\"a\\\\\\"b\\\\n', "a\\n", "\\r", "7\\n", "a:1:b\\n", "h:1:d:u:p\\\\n"],
    ids=["escaped-quotes", "words", "breaks-only", "digits", "heads", "entries"],
)
def test_a_long_run_of_escaped_line_breaks_scans_for_pgpass_in_linear_time(part):
    """A command kept as JSON holds its line breaks as ``\\n``, and an entry may start after each."""
    _scales_linearly(lambda n: "command: " + part * n, 4_000)


# ── Cases from an earlier upstream detector ──────────────────────────────
# A closed upstream proposal redacted private keys and tokens in mined chunks. Its cases, rebuilt
# from its description: each is a shape that real transcripts hold.

_PKCS8 = "PRIVATE" + " KEY"


def _pkcs8(lines: int = 12):
    body = [_rand(64, B64) for _ in range(lines)] + [_rand(20, B64) + "=="]
    return f"-----BEGIN {_PKCS8}-----\n" + "\n".join(body) + f"\n-----END {_PKCS8}-----\n", body


def test_a_pkcs8_key_with_no_label_is_one_placeholder():
    pem, body = _pkcs8()
    out = _settled(pem, skip_shapes=True)
    assert out.startswith("[redacted pem hmac:") and out.count("[redacted") == 1
    assert all(_hidden(line, out) for line in body)


def test_a_pem_key_cut_before_its_end_line_is_redacted():
    pem, body = _pkcs8()
    cut = "\n".join(pem.split("\n")[:6])
    out = _settled(cut, skip_shapes=True)
    assert all(_hidden(line, out) for line in body[:5])


@pytest.mark.parametrize("nesting", [1, 2])
def test_a_service_account_key_in_json_is_redacted_and_its_siblings_stay(nesting):
    import json

    pem, body = _pkcs8()
    account = {
        "type": "service_account",
        "project_id": "demo-project-123",
        "private_key_id": _rand(40, HEX),
        "private_key": pem,
        "client_email": "bot@demo-project-123.iam.gserviceaccount.com",
    }
    text = json.dumps(account)
    for _ in range(nesting - 1):
        text = json.dumps({"type": "tool_result", "content": text})
    out = _settled(text, skip_shapes=True)
    assert all(_hidden(line, out) for line in body)
    assert "bot@demo-project-123.iam.gserviceaccount.com" in out
    assert "demo-project-123" in out and "service_account" in out


@pytest.mark.parametrize(
    "token",
    [
        "xo" + "xb-" + "1234567890-" + "0987654321-" + "Ab1" * 8,
        "xo" + "xp-" + "1234567890-" + "Ab1" * 9,
        "xa" + "pp-" + "1-" + "A0123BCDE-" + "4567890123-" + "ab12" * 8,
    ],
)
def test_slack_tokens_are_hidden(token):
    out = _settled(f"SLACK_TOKEN is {token} for the bot", skip_shapes=True)
    assert token not in out and "[redacted slack hmac:" in out


@pytest.mark.parametrize("scheme", ["Bearer", "BEARER", "bearer"])
def test_a_bearer_token_is_hidden_in_any_case(scheme):
    token = _rand(32)
    out = _settled(f"curl -H 'Authorization: {scheme} {token}' https://x.invalid", skip_shapes=True)
    assert token not in out


@pytest.mark.parametrize(
    "text",
    [
        f"-----BEGIN {_PKCS8}----- is the first line of a PKCS#8 file.",
        "Use your private key to sign; never paste the private_key field into a chat.",
        "A Slack bot token starts with xoxb- and an app token with xapp-.",
        "The service account JSON has type, project_id, private_key and client_email fields.",
    ],
)
def test_text_that_only_talks_about_keys_stays(text):
    assert redact(text) == text


# ── Values of the environment ────────────────────────────────────────────


@pytest.fixture
def clean_env(monkeypatch):
    """No secret-named variable of the host's own environment, so the cases set their own."""
    import os

    from mempalace import redact as module

    for name in list(os.environ):
        if module._env_secret_name(name):
            monkeypatch.delenv(name)
    return monkeypatch


@pytest.mark.parametrize(
    "name", ["GH_TOKEN", "DB_PASSWORD", "STRIPE_SECRET", "OPENAI_API_KEY", "db_pwd", "SENTRY_DSN"]
)
def test_an_exported_secret_is_hidden_wherever_it_appears(clean_env, name):
    value = _rand(12, LOW)
    clean_env.setenv(name, value)
    text = f"connected with {value}; the url was https://x.invalid/?k={value}&q=1"
    out = _settled(text, skip_shapes=True)
    assert value not in out and out.count(f"[redacted env {name}]") == 2


def test_a_value_escaped_in_json_is_hidden_too(clean_env):
    import json

    value = 'p"ss\\w0rd-' + _rand(6, LOW)
    clean_env.setenv("APP_PASSWORD", value)
    out = _settled(json.dumps({"stdout": f"pw is {value}"}))
    assert json.dumps(value)[1:-1] not in out and "[redacted env APP_PASSWORD]" in out


def test_a_variable_set_later_counts_too(clean_env):
    value = _rand(12, LOW)
    assert redact(f"x {value}") == f"x {value}"
    clean_env.setenv("LATE_TOKEN", value)
    assert redact(f"x {value}") == "x [redacted env LATE_TOKEN]"


@pytest.mark.parametrize(
    "name, value",
    [
        ("SHORT_TOKEN", "a1b2c3d"),
        ("DULL_TOKEN", "aaaabbbbaaaabbbb"),
        ("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh"),
        ("XAUTHORITY", "/run/user/1000/xauth_Ab12Cd"),
        ("SIGNING_KEY_FILE", "/home/user/keys/signing.pem"),
        ("XDG_SECRET_HOME", "/home/user/.secrets"),
        ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
        ("KEYBOARD_LAYOUT", "us-intl-alt"),
        ("PWD", "/home/user/project"),
    ],
)
def test_a_variable_that_is_not_a_secret_is_left_alone(clean_env, name, value):
    clean_env.setenv(name, value)
    text = f"value: {value} end"
    assert redact(text) == text


def test_an_env_placeholder_with_a_long_name_survives_every_later_pass(clean_env):
    value = _rand(14, LOW)
    clean_env.setenv("ANTHROPIC_API_KEY_PROD2026", value)
    out = _settled(f"key={value} and '{value}'")
    assert out.count("[redacted env ANTHROPIC_API_KEY_PROD2026]") == 2


def test_env_values_scale_linearly(clean_env):
    for i in range(40):
        clean_env.setenv(f"SVC{i}_TOKEN", _rand(16, LOW))
    _scales_linearly(lambda n: "plain words and numbers 12345 " * n, 400)


# ── A value written as an env placeholder's name ─────────────────────────
# Every pass keeps a placeholder as written, and an env placeholder's name may be any identifier of
# up to 81 characters, so a value written as one ("[redacted env <token>]") was never scanned: fake
# values of 22 kinds that are redacted bare stayed in clear there (2026-12-18 review). The name is
# now redacted as it would be bare, unless it names a variable the env pass reads: a name is no
# secret, and one variable's value can be another's name. No env placeholder exists in the local
# transcripts yet, and no exported secret there has a name that a rule takes.

_NAMED_VALUES = [
    ("token", lambda: "Ab" + _rand(28)),
    ("hex", lambda: "e" + _pick(63, HEX)),
    ("hex", lambda: "c" + _pick(31, HEX)),
    ("hex", lambda: ("d" + _pick(63, HEX)).upper()),
    ("github", lambda: "gh" + "p_" + _rand(36)),
    ("aws", lambda: "AK" + "IA" + _pick(16, string.ascii_uppercase + string.digits)),
    ("digitalocean", lambda: "do" + "p_v1_" + _pick(64, HEX)),
    ("shopify", lambda: "shp" + "at_" + _pick(32, HEX)),
    ("supabase", lambda: "sb" + "p_" + _pick(40, HEX)),
    ("databricks", lambda: "da" + "pi" + _pick(32, HEX)),
    ("langsmith", lambda: "ls" + "v2_pt_" + _pick(32, HEX) + "_" + _pick(10, HEX)),
    ("sentry", lambda: "sntr" + "yu_" + _pick(64, HEX)),
    ("stripe", lambda: "sk" + "_live_" + _rand(24)),
    ("notion", lambda: "secr" + "et_" + _rand(43)),
]


@pytest.mark.usefixtures("all_shapes")
@pytest.mark.parametrize("layout", ["saw {p} here", '{{"stdout": "{p}"}}', "→ {p}\n→ done"])
@pytest.mark.parametrize("kind, make", _NAMED_VALUES, ids=[k for k, _m in _NAMED_VALUES])
def test_a_value_written_as_an_env_name_is_redacted_as_it_would_be_bare(kind, make, layout):
    value = make()
    assert redact(value) == _hashed(kind, value)
    out = _settled(layout.format(p=f"[redacted env {value}]"))
    assert out == layout.format(p=f"[redacted env {_hashed(kind, value)}]"), out


def test_an_exported_secret_written_as_an_env_name_is_hidden(clean_env):
    value = "Tk" + _rand(14, LOW)
    clean_env.setenv("GH_TOKEN", value)
    out = _settled(f"saw [redacted env {value}] here")
    assert out == "saw [redacted env [redacted env GH_TOKEN]] here"


def test_a_configured_pattern_reaches_an_env_name(_config):
    _settings(_config, secret_patterns=[r"corp_[a-z]{12}\b"])
    value = "corp_" + _pick(12, string.ascii_lowercase)
    out = _settled(f"saw [redacted env {value}] here")
    assert out == "saw [redacted env [redacted custom]] here"


def test_an_env_name_is_scanned_with_the_env_rule_off(_config):
    _settings(_config, secret_rules_off=["env"])
    value = "do" + "p_v1_" + _pick(64, HEX)
    out = _settled(f"[redacted env {value}]")
    assert out == f"[redacted env {_hashed('digitalocean', value)}]"


@pytest.mark.parametrize(
    "name",
    [
        "GH_TOKEN",
        "OPENAI_API_KEY",
        "db_pwd",
        "SVC12_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "ANTHROPIC_API_KEY_PROD2026",
        "GITHUB_PERSONAL_ACCESS_TOKEN_FOR_CI_2026",
    ],
)
def test_an_ordinary_env_name_stays(name):
    for text in (f"saw [redacted env {name}] here", f"DB_PASSWORD=[redacted env {name}]"):
        assert redact(text) == text


@pytest.mark.usefixtures("all_shapes")
def test_a_variable_whose_name_a_rule_would_take_keeps_its_name(clean_env):
    name = "Deploy_Key_" + "Prod2026_v2"  # upper, lower and digits: the token shape
    value = _rand(12, LOW)
    clean_env.setenv(name, value)
    assert redact(name) != name
    for text in (f"x {value} y", f"x [redacted env {name}] y"):
        assert _settled(text) == f"x [redacted env {name}] y"


@pytest.mark.parametrize(
    "variables",
    [
        {"SELF_TOKEN": "SELF_TOKEN"},
        {"XX_TOKEN": "YY_TOKEN", "YY_TOKEN": "XX_TOKEN"},
        {"AA_TOKEN": "BB_TOKEN", "BB_TOKEN": "CC_TOKEN", "CC_TOKEN": "AA_TOKEN"},
    ],
    ids=["itself", "each-other", "three"],
)
def test_variables_whose_values_name_each_other_settle(clean_env, variables):
    for name, value in variables.items():
        clean_env.setenv(name, value)
    for name in variables:
        for text in (f"x {name} y", f"x [redacted env {name}] y"):
            out = _settled(text)
            assert out.startswith("x [redacted env ") and out.count("[") == 1, out


def test_env_names_scale_linearly(clean_env):
    token = "Ab" + _rand(28)
    clean_env.setenv("SVC_TOKEN", _rand(16, LOW))
    _scales_linearly(lambda n: f"[redacted env {token}] " * n, 200)
    _scales_linearly(lambda n: "[redacted env SVC_TOKEN] " * n, 200)


# ── Settings ─────────────────────────────────────────────────────────────


def _settings(config_dir, **values):
    import json

    (config_dir / "config.json").write_text(json.dumps(values))


GITHUB = "gh" + "p_" + "Q7" * 18
TOKEN_SHAPED = "Zq8xW2vT7" * 3
MD5 = "9e107d9d372bb6826bd81d3542a419d6"


def test_every_rule_is_on_by_default():
    out = redact(f"{GITHUB} keys {TOKEN_SHAPED} {MD5}")
    assert GITHUB not in out and TOKEN_SHAPED not in out and MD5 not in out


def test_a_shape_rule_turned_off_leaves_its_shape_and_the_rest_redacts(_config):
    _settings(_config, secret_rules_off=["token", "hex"])
    out = redact(f"{GITHUB} {TOKEN_SHAPED} {MD5}")
    assert GITHUB not in out and TOKEN_SHAPED in out and MD5 in out


def test_the_named_value_rule_can_be_turned_off_alone(_config):
    value = _rand(12, LOW)
    _settings(_config, secret_rules_off=["assignment"])
    out = redact(f"DB_PASSWORD={value}\nAuthorization: Bearer {value}")
    assert f"DB_PASSWORD={value}" in out and "Bearer [redacted" in out


def test_every_rule_name_can_be_turned_off(_config):
    from mempalace.redact import rule_names

    _settings(_config, secret_rules_off=sorted(rule_names()))
    text = f"export TOKEN={GITHUB}"
    assert redact(text) == text


@pytest.mark.parametrize(
    "settings",
    [
        {"secret_rules_off": ["tokens"]},
        {"secret_rules_off": "token"},
        {"secret_rules_off": [""]},
        {"secret_env_names": "MY_VAR"},
        {"secret_env_ignore": [1]},
        {"secret_patterns": ["("]},
    ],
)
def test_a_setting_that_cannot_be_used_stops_every_redaction(_config, settings):
    from mempalace.redact import SecretPatternsUnavailable

    _settings(_config, **settings)
    value = _rand(20)
    with pytest.raises(SecretPatternsUnavailable) as raised:
        redact(f"text holding {value}")
    assert value not in str(raised.value)


def test_a_setting_change_is_read_without_a_restart(_config):
    _settings(_config, secret_rules_off=["hex"])
    assert redact(f"key {MD5}") == f"key {MD5}"
    _settings(_config, secret_rules_off=[], note="changed")
    assert MD5 not in redact(f"key {MD5}")


def test_env_values_can_be_turned_off(clean_env, _config):
    value = _rand(12, LOW)
    clean_env.setenv("GH_TOKEN", value)
    _settings(_config, secret_env=False)
    assert redact(f"x {value}") == f"x {value}"
    _settings(_config, secret_env="maybe")
    assert redact(f"x {value}") == "x [redacted env GH_TOKEN]"


@pytest.mark.parametrize("setting", ["off", 0, "false", "no"])
def test_only_the_value_false_turns_env_values_off(clean_env, _config, caplog, setting):
    import logging

    value = _rand(12, LOW)
    clean_env.setenv("GH_TOKEN", value)
    _settings(_config, secret_env=setting)
    with caplog.at_level(logging.WARNING, logger="mempalace"):
        assert redact(f"x {value}") == "x [redacted env GH_TOKEN]"
    warnings = [r.getMessage() for r in caplog.records if "secret_env" in r.getMessage()]
    assert len(warnings) == 1 and "stays on" in warnings[0]


def test_env_names_and_ignores_are_read_from_the_config(clean_env, _config):
    a, b, c = _rand(12, LOW), _rand(12, LOW), _rand(12, LOW)
    clean_env.setenv("APP_CONFIG_BLOB", a)
    clean_env.setenv("ACME_UPLINK", b)
    clean_env.setenv("PUBLIC_KEY", c)
    _settings(
        _config, secret_env_names=["APP_CONFIG_BLOB", "ACME_*"], secret_env_ignore=["PUBLIC_KEY"]
    )
    out = redact(f"{a} {b} {c}")
    assert out == f"[redacted env APP_CONFIG_BLOB] [redacted env ACME_UPLINK] {c}"


# ── Cost on mixed text ───────────────────────────────────────────────────


def _mixed(size: int) -> str:
    import json

    rng = random.Random(9)
    words = (
        "the deploy failed so we fixed the loader and reran the tests after the migration".split()
    )

    def prose():
        return " ".join(rng.choice(words) for _ in range(60)) + ".\n"

    def record():
        sha = "".join(rng.choices(HEX, k=64))
        return json.dumps({"type": "tool_result", "content": prose(), "sha256": sha}) + "\n"

    def bash():
        lines = [f"→ ok src/module_{i}.py ({rng.randint(1, 999)} ms)" for i in range(20)]
        return "\n".join(lines) + "\n→ ... [40 lines omitted] ...\n"

    def blob():
        return "".join(rng.choices(B64, k=400)) + "\n"

    parts, total = [], 0
    while total < size:
        part = rng.choice((prose, record, bash, blob))()
        parts.append(part)
        total += len(part)
    return "".join(parts)[:size]


def test_mixed_text_scales_linearly():
    # Prose, JSON records with hashes, Bash output and base64 blobs: every pass gets work.
    _scales_linearly(_mixed, 16_000)
