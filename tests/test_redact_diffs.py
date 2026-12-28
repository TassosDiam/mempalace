"""Secrets in the lines of a diff and in coloured text.

A changed line of a diff has its mark right before the text, and a coloured one an escape code that ends
in a letter, so a rule that reads the start of a line or of a word missed what it finds in the same text
without them: a private key a commit takes out, ``mysql -p`` after a ``-``, a Kubernetes Secret.
Every value here is generated.
"""

import json
import random
import string
import time

import pytest

from mempalace.bip39_words import BIP39_ENGLISH
from mempalace.redact import (
    _as_written,
    _placeholder,
    redact,
    redact_command,
    redact_then_cut,
    trial,
)

_rng = random.Random(1228)
A = "[redacted assignment]"
W = "sunflower42x"
RED, GREEN, OFF = "\x1b[31m", "\x1b[32m", "\x1b[m"


def _run(n: int, alphabet: str = string.ascii_letters + string.digits + "+/") -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    return cfg


def _settled(text: str) -> str:
    out = redact(text)
    assert redact(out) == out, "a second pass changed the text"
    return out


# How each line of a text looks in a diff: added, removed, by a merge, behind the arrow of a mined
# Bash output, in a numbered listing.
MARKS = {
    "added": "+",
    "removed": "-",
    "merge-added": "++",
    "merge-removed": "--",
    "merge-second": " -",
    "arrow-added": "→ +",
    "arrow-removed": "→ -",
    "numbered": "    12\t-",
}
marks = pytest.mark.parametrize("mark", MARKS.values(), ids=MARKS)
newlines = pytest.mark.parametrize("newline", ["\n", "\\n"], ids=["text", "raw-jsonl"])

# ── Private keys ─────────────────────────────────────────────────────────

LABEL = "RSA " + "PRIVATE KEY"
BEGIN, END = f"-----BEGIN {LABEL}-----", f"-----END {LABEL}-----"


def _body(lines: int = 6, last: int = 9) -> list:
    return [*("M" + _run(63) for _ in range(lines)), _run(last, string.ascii_letters) + "="]


BODY = _body()
KEYS = {
    "whole": [BEGIN, *BODY, END],
    "encrypted": [BEGIN, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00FF", "", *BODY, END],
    "end-cut-off": [BEGIN, *BODY[:-1]],
    "in-yaml": ["    " + line for line in [BEGIN, *BODY, END]],
}


@newlines
@marks
@pytest.mark.parametrize("key", KEYS.values(), ids=KEYS)
def test_a_private_key_in_a_diff_is_one_placeholder(key, mark, newline):
    text = newline.join(["@@ -1,9 +0,0 @@", *(mark + line for line in key), " done"])
    out = _settled(text)
    indent = key[0][: key[0].index("-")]
    assert out.startswith(newline.join(["@@ -1,9 +0,0 @@", f"{mark}{indent}[redacted pem hmac:"]))
    assert out.endswith("]" + newline + " done") and out.count("[redacted") == 1


@marks
def test_the_end_of_a_private_key_in_a_diff_goes_without_its_first_line(mark):
    text = "\n".join(["... [40 lines omitted] ...", *(mark + line for line in [*BODY, END])])
    out = _settled(text)
    assert out.startswith("... [40 lines omitted] ...\n") and out.count("[redacted") == 1
    assert not any(line in out for line in BODY)


@pytest.mark.parametrize("newline", ["\n", "\\n"], ids=["text", "raw-jsonl"])
def test_both_keys_of_a_rotation_go(newline):
    new = _body()
    lines = [" " + BEGIN, *("-" + b for b in BODY), *("+" + b for b in new), " " + END, " done"]
    out = _settled(newline.join(["@@ -1,9 +1,9 @@", *lines]))
    # The short last line of the old key is no line of a key by itself: 10 characters are left.
    assert not any(line in out for line in [*BODY[:-1], *new])
    assert out.endswith(newline + " done")


def test_a_putty_key_in_a_diff_goes():
    lines = ["PuTTY-User-Key-File-3: ssh-ed25519", "Private-Lines: 7", *BODY]
    out = _settled("\n".join("-" + line for line in [*lines, "Private-MAC: 00ff"]))
    assert out.startswith("-PuTTY-User-Key-File-3: ssh-ed25519\n-[redacted ppk hmac:")
    assert out.endswith("]\n-Private-MAC: 00ff") and out.count("[redacted") == 1


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\\n"], ids=["text", "crlf", "raw-jsonl"])
def test_a_line_of_a_key_that_starts_with_a_plus_is_no_line_of_a_diff(newline):
    # Its placeholder is made from the key as it is, the same wherever the key is stored.
    body = [*BODY[:3], "+" + BODY[3][1:], "+" + BODY[4][1:], *BODY[5:]]
    key = newline.join([BEGIN, *body, END])
    out = redact(newline.join(["$ cat key.pem", key, "-x"]))
    assert out == newline.join(["$ cat key.pem", _placeholder("pem", key), "-x"])


# ── Commands, files and lists ────────────────────────────────────────────

WORDS = _rng.sample(sorted(BIP39_ENGLISH), 12)
CONN = "c3VuZmxvd2VyNDJ4LW9mLXRoZS1kYXRhYmFzZQ=="
LINES = {
    "curl": (["curl -u admin:{v} https://a.example"], W),
    "curl-next-line": (["curl https://a.example \\", "  -u admin:{v}"], W),
    "mysql": (["mysql -u root -p{v} shop"], W),
    "sshpass": (["sshpass -p {v} ssh host"], W),
    "docker": (["docker login -u me -p {v} r.example"], W),
    "htpasswd": (["htpasswd -b users.txt me {v}"], W),
    "flag-at-the-start": (["--password {v} \\", "--host a"], W),
    "netrc": (["machine git.example login me password {v}"], W),
    "netrc-lines": (["machine git.example", "login me", "password {v}"], W),
    "netrc-indented": (["machine git.example", "  login me", "  password {v}"], W),
    "pgpass": (["db.example:5432:shop:app:{v}"], W),
    "env": (["DB_PASSWORD={v}"], W),
    "yaml": (["db:", "  password: {v}"], W),
    "url": (["postgres://app:{v}@db/shop"], W),
    "code": (["{v} is your Google verification code"], "482913"),
}


def _filled(lines: list, value: str) -> list:
    hidden = "[redacted code]" if value.isdigit() else A
    return [line.replace("{v}", value) for line in lines], [
        line.replace("{v}", hidden) for line in lines
    ]


@newlines
@marks
@pytest.mark.parametrize("name", LINES)
def test_a_changed_line_loses_what_the_plain_one_does(name, mark, newline):
    lines, clean = _filled(*LINES[name])
    if newline == "\\n":  # as json.dumps writes them
        lines, clean, mark = (json.loads(json.dumps(x)) for x in (lines, clean, mark))
        lines, clean = ([x.replace("\\", "\\\\") for x in y] for y in (lines, clean))
        mark = mark.replace("\t", "\\t")
    out = _settled(newline.join(mark + line for line in lines))
    assert out == newline.join(mark + line for line in clean)


@marks
def test_a_kubernetes_secret_in_a_diff_loses_its_values(mark):
    lines = ["apiVersion: v1", "kind: Secret", "data:", "  conn: {v}", "metadata:", "  name: db"]
    text = "\n".join(mark + line for line in lines)
    assert _settled(text.replace("{v}", CONN)) == text.replace("{v}", A)


@marks
def test_a_block_of_yaml_in_a_diff_loses_its_value(mark):
    text = "\n".join(mark + line for line in ["password: |", "  {v}", "host: db"])
    out = _settled(text.replace("{v}", W))
    assert W not in out and out.endswith(f"\n{mark}host: db")


@marks
def test_a_recovery_phrase_listed_in_a_diff_goes(mark):
    lines = [f"{i}. {w}" for i, w in enumerate(WORDS, 1)]
    out = _settled("\n".join(mark + line for line in ["id=7", *lines, "Done: 3"]))
    assert "[redacted mnemonic hmac:" in out and out.endswith(f"\n{mark}Done: 3")
    assert not any(f". {w}\n" in out for w in WORDS[1:-1])


@marks
def test_the_bytes_of_a_keypair_over_lines_of_a_diff_go(mark):
    numbers = [str(n) for n in _rng.sample(range(256), 64)]
    rows = [", ".join(numbers[i : i + 16]) + "," * (i < 48) for i in range(0, 64, 16)]
    out = _settled("\n".join(mark + line for line in ["[", *rows, "]"]))
    assert out.startswith(mark + "[redacted keypair hmac:") and out.endswith("]")
    assert not any(row in out for row in rows)


def test_a_patch_keeps_everything_but_its_secrets():
    patch = "\n".join(
        [
            "diff --git a/deploy.sh b/deploy.sh",
            "index 3b18e51..a2f4c9d 100755",
            "--- a/deploy.sh",
            "+++ b/deploy.sh",
            "@@ -1,7 +1,7 @@ main()",
            " set -eu",
            "-mysql -u root -p{old} shop < up.sql",
            "+mysql -u root -p{new} shop < up.sql",
            "-",
            "+  -- two dashes, a tab\tand a mark - here",
            " echo done",
            "\\ No newline at end of file",
        ]
    )
    out = _settled(patch.replace("{old}", "hunter22").replace("{new}", W))
    assert out == patch.replace("{old}", A).replace("{new}", A)


# ── Coloured text ────────────────────────────────────────────────────────

COLOURED = {
    "git-removed": lambda line: f"{RED}-{line}{OFF}",
    "git-added": lambda line: f"{GREEN}+{OFF}{GREEN}{line}{OFF}",
    "whole-line": lambda line: f"\x1b[1;38;5;208m{line}\x1b[0m",
    "written": lambda line: f"\\033[32m{line}\\033[0m",
    "written-e": lambda line: f"\\e[0;32m{line}\\e[0m",
    "json": lambda line: f"\\u001b[32m{line}\\u001b[39m",
}


@pytest.mark.parametrize("colour", COLOURED.values(), ids=COLOURED)
@pytest.mark.parametrize("name", LINES)
def test_a_coloured_line_loses_what_the_plain_one_does(name, colour):
    lines, clean = _filled(*LINES[name])
    out = _settled("\n".join(["build 12", *map(colour, lines), "done"]))
    assert LINES[name][1] not in out
    first, _, rest = "\n".join(map(colour, clean)).partition("[redacted")
    assert out.startswith(f"build 12\n{first}[redacted") and out.endswith("\ndone")


@pytest.mark.parametrize("colour", COLOURED.values(), ids=COLOURED)
@pytest.mark.parametrize("key", KEYS.values(), ids=KEYS)
def test_a_private_key_in_colour_is_one_placeholder(key, colour):
    out = _settled("\n".join(["$ git diff", *map(colour, key), "done"]))
    assert out.count("[redacted") == 1 and "[redacted pem hmac:" in out
    assert out.startswith("$ git diff\n") and out.endswith("\ndone")


def test_a_value_with_a_colour_inside_goes_whole():
    token = "ghp" + "_" + _run(36, string.ascii_letters + string.digits)
    text = f"found \x1b[01;31m\x1b[K{token[:4]}{OFF}\x1b[K{token[4:]} in .env"
    out = _settled(text)
    assert out.startswith("found \x1b[01;31m\x1b[K[redacted github hmac:")
    assert out.endswith(" in .env") and token[4:] not in out


def test_the_colours_outside_a_value_stay():
    line = f"{GREEN}ok{OFF} 3 passed, password: {{}} {RED}1 failed{OFF}"
    assert _settled(line.format(W)) == line.format(A)


def test_the_colour_that_ends_after_a_key_stays():
    key = "\n".join([BEGIN, *BODY, END])
    out = _settled(f"{RED}{key}{OFF}\n")
    assert out == f"{RED}{_placeholder('pem', key)}{OFF}\n"


def test_the_colour_between_an_old_placeholder_and_a_new_one_stays():
    token = "ghp" + "_" + _run(36, string.ascii_letters + string.digits)
    out = _settled(f"{GREEN}was{OFF} {A} {RED}{token}{OFF} ok")
    assert out == f"{GREEN}was{OFF} {A} {RED}{_placeholder('github', token)}{OFF} ok"


def test_a_key_that_only_its_colour_ends_goes():
    # As it is shown, "x" stands right after the key and makes it too long for one.
    key = "0x" + _run(64, "0123456789abcdef")
    assert key not in _settled(f"key {key}{OFF}x")


def test_a_command_reads_a_coloured_value_as_a_command_does():
    value = "q7" + _run(30, string.ascii_lowercase + string.digits) + "x4"
    coloured = OFF.join(value[i : i + 6] for i in range(0, len(value), 6))
    out = redact_command(f"printf '{RED}{coloured}{OFF}'")
    assert value[:6] not in out and out.startswith(f"printf '{RED}[redacted ")


def test_text_that_a_rule_rewrote_stands():
    assert _as_written(f"{RED}one two", "one two", "three", [(0, len(RED))]) == "three"


# ── What stays as it is ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text",
    [
        "--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n-token = get()\n+token = read(path)\n",
        f"{GREEN}+{OFF}{GREEN}password: ${{DB_PASSWORD}}{OFF}\n",
        "- one item\n- another\n-- \nMaria",
        "+1 for this\n-1 for that",
        "-rw-r--r-- 1 me me 120 Dec 28 .netrc\ndrwxr-xr-x 2 me me 64 Dec 28 keys",
        "-p, --password PASSWORD  the password\n-u, --user USER  the user",
        "RED='\\033[0;31m'\nOFF='\\033[0m'\necho -e \"${RED}password${OFF}\"",
        "const red = '\\u001b[31m' + word + '\\u001b[39m'",
    ],
    ids=["patch", "reference", "bullets", "votes", "ls", "usage", "shell", "js"],
)
def test_marks_and_colours_with_no_secret_come_back_as_they_were(text):
    assert redact(text) is text


def test_code_that_writes_colours_keeps_them_beside_a_secret():
    code = "RED='\\033[0;31m'\nDB_PASSWORD='{}'\necho -e \"$RED down \\e[0m\"\n-- end\n"
    assert _settled(code.format(W)) == code.format(A)


def test_a_secret_already_hidden_keeps_its_placeholder_in_a_diff():
    text = f"-mysql -p{A} shop\n+mysql -p{{}} shop\n-DB_PASSWORD={A}\n+DB_PASSWORD={{}}"
    assert _settled(text.format(W, W)) == text.format(A, A)


# ── The other ways in ────────────────────────────────────────────────────


def test_a_command_that_holds_a_patch_loses_the_password_and_keeps_its_length():
    command = f"git apply <<'EOF'\n-mysql -p{W} shop\n+mysql shop\nEOF\n" + "echo next\n" * 40
    clean = command.replace(W, A)
    assert redact_command(command) == clean
    assert redact_command(command, 60) == clean[: 60 + len(A) - len(W)]


def test_a_tool_output_of_a_diff_is_redacted_before_its_cut():
    text = "\n".join("-" + line for line in [BEGIN, *BODY, END, "end of it"])
    out = redact_then_cut(text, lambda t: t[:20] + "…" + t[-12:])
    assert out.startswith("-[redacted pem hmac:") and out.endswith("\n-end of it")


def test_a_trial_counts_a_secret_of_a_diff_once():
    with trial() as hidden:
        redact(f"-mysql -p{W} shop\n{RED}-{BEGIN}{OFF}\n" + "\n".join("-" + b for b in BODY))
    assert hidden == {"assignment": 1, "pem": 1}


# ── Time ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "part",
    [
        "\n+",
        "\n-",
        "\n--",
        "\\n-",
        "\n->→ ",
        "\n-\x1b[31m",
        "\x1b[",
        "\\e[0;",
        "\x1b[31m",
        "\n-password=x\x1b[m ",
        "\n-mysql -px ",
        "\n    12\t-x",
        f"\n-{BEGIN}",
        "\n-" + "Ab1+" * 16,
        "\n+" + "Ab1+" * 16,
    ],
)
def test_marks_and_colours_scan_in_linear_time(part):
    def cpu(n):
        best, text = float("inf"), "-x\n" + part * n + "\n-" + END
        for _ in range(3):
            t0 = time.process_time()
            redact(text)
            best = min(best, time.process_time() - t0)
        return best

    n = 24_000 // len(part)
    small, large = cpu(n), cpu(8 * n)
    assert large < 16 * small + 0.02, f"{large / max(small, 1e-9):.1f}x: superlinear"
