"""A placeholder's hash is keyed, so it confirms no guess away from this machine.

A placeholder held the first 8 hex of a plain SHA-256 of its value. For a random token that says
nothing, but for a weak value that a shape caught (a quoted password) anyone holding a drawer or a
search result could test guesses offline, one false match in about four billion (2026-12-18
review). The hash is now an HMAC-SHA-256 under a random key that the first placeholder makes in
the config directory, readable by its owner only.

Every value here is random or built in pieces at run time.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import os
import random
import re
import stat
import string

import pytest

from mempalace.redact import SecretPatternsUnavailable, redact

KEY_FILE = "redaction.key"
_rng = random.Random(819)
ALNUM = string.ascii_letters + string.digits
POSIX = os.name != "nt"


@pytest.fixture(autouse=True)
def _config(tmp_path, monkeypatch):
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    return cfg


def _token() -> str:
    return "gh" + "p_" + "".join(_rng.choice(ALNUM) for _ in range(36))


def _keyed(key: bytes, kind: str, value: str) -> str:
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
    return f"[redacted {kind} hmac:{digest}]"


def _stored_key(cfg) -> bytes:
    return bytes.fromhex((cfg / KEY_FILE).read_bytes().decode("ascii"))


def _leftovers(cfg):
    return sorted(p.name for p in cfg.iterdir() if p.name.startswith(f".{KEY_FILE}"))


def test_a_placeholder_hash_is_an_hmac_under_the_machine_key(_config):
    value = _token()
    out = redact(f"token {value} end")
    assert out == f"token {_keyed(_stored_key(_config), 'github', value)} end"
    assert hashlib.sha256(value.encode()).hexdigest()[:8] not in out


def test_the_key_is_32_random_bytes_only_its_owner_can_read(_config, tmp_path, monkeypatch):
    redact(f"token {_token()} end")
    path = _config / KEY_FILE
    text = path.read_bytes().decode("ascii")
    assert re.fullmatch(r"[0-9a-f]{64}\n", text)
    if POSIX:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(other))
    redact(f"token {_token()} end")
    assert (other / KEY_FILE).read_bytes().decode("ascii") != text
    assert _leftovers(_config) == [] and _leftovers(other) == []


def test_a_value_gives_one_placeholder_on_one_machine_and_another_elsewhere(
    _config, tmp_path, monkeypatch
):
    value = _token()
    here = redact(value)
    assert redact(f"again {value}") == f"again {here}"
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(other))
    there = redact(value)
    assert there != here and there.startswith("[redacted github hmac:")


@pytest.mark.parametrize("form", ["{h}\n", "{h}", "{H}\r\n", "  {h}  \n"])
def test_an_existing_key_is_used_and_never_rewritten(_config, form):
    key = bytes(range(32))
    content = form.format(h=key.hex(), H=key.hex().upper()).encode("ascii")
    (_config / KEY_FILE).write_bytes(content)
    value = _token()
    assert redact(value) == _keyed(key, "github", value)
    assert (_config / KEY_FILE).read_bytes() == content


def test_text_with_no_hashed_placeholder_makes_no_key(_config):
    prose = "the deploy failed, so we reran it"
    assert redact(prose) == prose
    assert redact('password="hunter2pass"') == 'password="[redacted assignment]"'
    assert not (_config / KEY_FILE).exists()


@pytest.mark.parametrize(
    "content",
    [b"", b"\n", b"abc\n", b"zz" * 32 + b"\n", b"11" * 31 + b"\n", b"11" * 33 + b"\n",
     b"11" * 32 + b" extra\n", b"\xff" * 64],
)  # fmt: skip
def test_a_damaged_key_stops_the_write_and_is_left_as_it_is(_config, content):
    (_config / KEY_FILE).write_bytes(content)
    with pytest.raises(SecretPatternsUnavailable, match="redaction key") as caught:
        redact(f"token {_token()} end")
    assert (_config / KEY_FILE).read_bytes() == content
    assert "11" * 16 not in str(caught.value)  # the message never quotes the file


def test_a_key_that_cannot_be_read_stops_the_write(_config):
    (_config / KEY_FILE).mkdir()
    with pytest.raises(SecretPatternsUnavailable, match="redaction key"):
        redact(f"token {_token()} end")


@pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="POSIX modes, not as root")
def test_a_key_that_cannot_be_made_stops_the_write(_config):
    _config.chmod(0o500)
    try:
        with pytest.raises(SecretPatternsUnavailable, match="redaction key"):
            redact(f"token {_token()} end")
    finally:
        _config.chmod(0o700)


def test_a_missing_config_directory_is_made_private(tmp_path, monkeypatch):
    cfg = tmp_path / "fresh" / "config"
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    value = _token()
    assert redact(value) == _keyed(_stored_key(cfg), "github", value)
    if POSIX:
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o700


@pytest.mark.skipif(not POSIX, reason="POSIX modes")
def test_a_key_others_can_read_is_made_private(_config):
    key = bytes(range(32))
    path = _config / KEY_FILE
    path.write_bytes((key.hex() + "\n").encode("ascii"))
    path.chmod(0o644)
    value = _token()
    assert redact(value) == _keyed(key, "github", value)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_key_another_process_made_first_wins(_config, monkeypatch):
    theirs = bytes(range(32, 64))
    real_link = os.link

    def link(src, dst, *args, **kwargs):
        # Another process publishes its key between this one's write and its link.
        with open(dst, "xb") as f:
            f.write((theirs.hex() + "\n").encode("ascii"))
        return real_link(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "link", link)
    value = _token()
    assert redact(value) == _keyed(theirs, "github", value)
    assert _stored_key(_config) == theirs and _leftovers(_config) == []


def test_a_filesystem_with_no_hard_links_still_gets_a_key(_config, monkeypatch):
    def link(src, dst, *args, **kwargs):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", link)
    value = _token()
    assert redact(value) == _keyed(_stored_key(_config), "github", value)
    assert _leftovers(_config) == []
    if POSIX:
        assert stat.S_IMODE((_config / KEY_FILE).stat().st_mode) == 0o600


def test_a_key_replaced_on_disk_is_read_again(_config):
    value = _token()
    redact(value)
    key = bytes(range(64, 96))
    new = _config / "restored.key"
    new.write_bytes((key.hex() + "\n").encode("ascii"))
    os.replace(new, _config / KEY_FILE)  # as a restore from a backup would put it back
    assert redact(value) == _keyed(key, "github", value)


def test_a_key_deleted_on_disk_is_made_again(_config):
    value = _token()
    first = redact(value)
    (_config / KEY_FILE).unlink()
    second = redact(value)
    assert second == _keyed(_stored_key(_config), "github", value) and second != first


def test_a_real_backend_write_with_a_damaged_key_stores_nothing(_config, tmp_path):
    from mempalace.palace import get_collection

    col = get_collection(str(tmp_path / "palace"), create=True)
    (_config / KEY_FILE).write_bytes(b"not a key\n")
    value = _token()
    with pytest.raises(SecretPatternsUnavailable):
        col.upsert(documents=[f"the key was {value}"], ids=["d1"], metadatas=[{"wing": "w"}])
    assert col.get(ids=["d1"])["ids"] == []


# ── An unusable key stops every text, and the callers name it ─────────────
# The key was read only for a text that needed a hash, so with a damaged one a write failed or
# not by what it held, and the callers blamed config.json whatever the cause was.

PROSE = "the deploy failed, so we reran it"
DAMAGED = b"not a key hunter2" + b"pass\n"


def _damage(cfg, how="text"):
    path = cfg / KEY_FILE
    if how == "directory":
        path.mkdir()
    elif how == "dangling link":
        path.symlink_to(cfg / "nowhere")
    elif how == "no permission":
        path.write_bytes(b"11" * 32 + b"\n")
        path.chmod(0)
    else:
        path.write_bytes(DAMAGED)
    return str(path)


_HOWS = [
    "text",
    "directory",
    pytest.param("dangling link", marks=pytest.mark.skipif(not POSIX, reason="needs links")),
    pytest.param(
        "no permission",
        marks=pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="POSIX modes, not as root"),
    ),
]


@pytest.mark.parametrize("how", _HOWS)
@pytest.mark.parametrize("text", ["", PROSE, 'password="hunter2pass"', "token"])
def test_an_unusable_key_stops_a_text_whatever_it_holds(_config, how, text):
    from mempalace.redact import RedactionKeyUnusable
    from mempalace.redact_gates import redact_text

    path = _damage(_config, how)
    with pytest.raises(RedactionKeyUnusable) as caught:
        redact_text(_token() if text == "token" else text)
    said = str(caught.value)
    assert path in said and "hunter2" not in said and "config.json" not in said
    assert not (_config / "nowhere").exists()


def test_every_gate_stops_on_an_unusable_key(_config):
    from mempalace import redact_gates as gates
    from mempalace.redact import RedactionKeyUnusable

    _damage(_config)
    for gate, args in (
        (gates.redact_text, (None,)),
        (gates.redact_value, ({"note": PROSE},)),
        (gates.redact_value, (7,)),
        (gates.redact_tool_arguments, ("mempalace_add_drawer", {"content": PROSE})),
        (gates.redact_documents, ([PROSE],)),
        (gates.redact_documents, (None,)),
        (gates.redact_metadatas, ([{"wing": "w"}],)),
        (gates.redact_metadatas, (None,)),
    ):
        with pytest.raises(RedactionKeyUnusable):
            gate(*args)


def test_a_key_damaged_or_mended_while_running_is_noticed_by_the_next_text(_config):
    value = _token()
    before = redact(value)
    good = (_config / KEY_FILE).read_bytes()
    (_config / KEY_FILE).write_bytes(DAMAGED)
    with pytest.raises(SecretPatternsUnavailable, match="redaction key"):
        redact(PROSE)
    (_config / KEY_FILE).write_bytes(good)
    assert redact(PROSE) == PROSE and redact(value) == before


def test_an_unusable_key_is_no_matter_while_redaction_is_off(_config, monkeypatch):
    from mempalace.redact_gates import redact_text

    _damage(_config)
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "off")
    assert redact_text(PROSE) == PROSE


@pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="POSIX modes, not as root")
def test_a_missing_key_that_cannot_be_made_stops_only_a_text_that_needs_it(_config):
    # A read-only config directory is allowed (the WAL and the hook state do without it), and a
    # search or a plain note needs no key, so nothing is refused before there is a hash to write.
    _config.chmod(0o500)
    try:
        assert redact(PROSE) == PROSE
        with pytest.raises(SecretPatternsUnavailable) as caught:
            redact(_token())
    finally:
        _config.chmod(0o700)
    said = str(caught.value)
    assert "cannot be made (PermissionError)" in said
    # There is no file to restore or delete: the advice is about the folder.
    assert "delete it" not in said and "can be written to" in said


# What each caller says. ``broken`` is the cause, and the callers must not name the other one. A
# configured pattern can be a password someone wrote as it is, so no caller quotes it.
_PATTERN = "hunter2" + "pass("


def _break(cfg, broken):
    if broken == "key":
        return f"redaction key {_damage(cfg)} is not 64 hex digits", "config.json"
    (cfg / "config.json").write_text(f'{{"secret_patterns": ["{_PATTERN}"]}}')
    return "fix secret_patterns in config.json", KEY_FILE


def _says(said, cause, other):
    assert "secret redaction is unavailable" in said and cause in said
    assert other not in said and "hunter2" not in said


broken_both = pytest.mark.parametrize("broken", ["key", "config"])


@broken_both
def test_an_mcp_call_names_the_cause(_config, broken):
    from mempalace.mcp_server import ToolArgumentError, validate_tool_arguments

    cause, other = _break(_config, broken)
    with pytest.raises(ToolArgumentError) as caught:
        validate_tool_arguments("mempalace_diary_write", {"entry": PROSE})
    _says(str(caught.value), cause, other)
    assert str(caught.value).endswith("; the call was not run")


@broken_both
def test_a_hook_logs_the_cause(_config, monkeypatch, capsys, broken):
    import io

    from mempalace import hooks_cli
    from mempalace.redact_gates import redact_text

    cause, other = _break(_config, broken)
    monkeypatch.setattr(hooks_cli, "hook_stop", lambda data, harness: redact_text(PROSE))
    monkeypatch.setattr("sys.stdin", io.StringIO("{}"))
    logged = []
    monkeypatch.setattr(hooks_cli, "_log", logged.append)
    hooks_cli.run_hook("stop", "claude-code")
    (line,) = logged
    _says(line, cause, other)
    assert line.startswith("WARNING: stop: ") and line.endswith("; nothing saved")
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("broken", ["config"])  # what only reads needs no key
def test_a_terminal_search_names_the_cause(_config, tmp_path, capsys, broken):
    import argparse

    from mempalace.cli import cmd_search

    cause, other = _break(_config, broken)
    with pytest.raises(SystemExit) as stopped:
        cmd_search(argparse.Namespace(palace=str(tmp_path / "palace"), query=PROSE))
    assert stopped.value.code == 1
    err = capsys.readouterr().err
    _says(err, cause, other)
    assert err.endswith("; nothing was searched\n")


@broken_both
def test_a_graph_import_names_the_cause(_config, tmp_path, monkeypatch, capsys, broken):
    import argparse
    from types import SimpleNamespace

    from mempalace import cli
    from mempalace.knowledge_graph import KnowledgeGraph

    source, palace = tmp_path / "legacy.sqlite3", tmp_path / "palace"
    palace.mkdir()
    with KnowledgeGraph(db_path=str(source)) as kg:
        kg.add_triple("ops", "uses", "vault")
    cause, other = _break(_config, broken)
    with pytest.raises(SystemExit) as stopped:
        cli._kg_import_legacy(
            argparse.Namespace(source=str(source), yes=False),
            SimpleNamespace(palace_path=str(palace)),
        )
    assert stopped.value.code == 1
    err = capsys.readouterr().err
    _says(err, cause, other)
    assert err.endswith("; nothing was copied\n")


@broken_both
def test_a_hub_request_names_the_cause(_config, broken):
    from mempalace.hub_client import HubRedactionUnavailable, _redact_request

    cause, other = _break(_config, broken)
    request = {"method": "tools/call", "params": {"name": "x", "arguments": {"query": PROSE}}}
    with pytest.raises(HubRedactionUnavailable) as caught:
        _redact_request(request)
    _says(str(caught.value), cause, other)
    assert str(caught.value).endswith("; nothing was sent")


@broken_both
def test_a_withheld_job_outcome_names_the_cause(_config, broken):
    from mempalace.daemon import _redacted_outcome

    cause, other = _break(_config, broken)
    outcome = _redacted_outcome({"mined": 3})
    assert list(outcome) == ["withheld"]
    _says(outcome["withheld"], cause, other)
    assert _redacted_outcome(None) is None


def _status_lines(tmp_path, capsys):
    import argparse
    from unittest.mock import MagicMock, patch

    from mempalace.cli import cmd_status

    with patch.dict("sys.modules", {"mempalace.miner": MagicMock()}):
        cmd_status(argparse.Namespace(palace=str(tmp_path / "palace")))
    return [line for line in capsys.readouterr().out.splitlines() if "redaction" in line]


@broken_both
def test_status_says_that_nothing_is_saved_and_why(_config, tmp_path, capsys, broken):
    # A hook has only its log to say it in, which nobody reads until something is missing.
    cause, other = _break(_config, broken)
    (line,) = _status_lines(tmp_path, capsys)
    _says(line.lower(), cause.lower(), other)
    assert line.startswith("  Note: Secret redaction is unavailable")
    assert line.endswith(": nothing new is saved until that is fixed.")


@pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="POSIX modes, not as root")
@pytest.mark.parametrize("folder", ["there", "missing"])
def test_status_says_when_a_key_could_not_be_made(_config, tmp_path, monkeypatch, capsys, folder):
    if folder == "missing":
        monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(_config / "deeper" / "config"))
    _config.chmod(0o500)
    try:
        (line,) = _status_lines(tmp_path, capsys)
    finally:
        _config.chmod(0o700)
    assert "cannot be made" in line and "can be written to" in line
    assert line.endswith(": text with a secret in it is not saved until that is fixed.")


@pytest.mark.parametrize("folder", ["there", "missing"])
@pytest.mark.parametrize("key", ["none yet", "good"])
def test_status_says_nothing_of_a_key_that_works_and_makes_none(
    _config, tmp_path, monkeypatch, capsys, folder, key
):
    cfg = _config if folder == "there" else _config / "deeper" / "config"
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(cfg))
    if key == "good":
        redact(_token())
    assert _status_lines(tmp_path, capsys) == []
    assert (cfg / KEY_FILE).exists() == (key == "good")


def test_status_says_only_that_redaction_is_off_when_the_key_is_damaged_too(
    _config, tmp_path, monkeypatch, capsys
):
    _damage(_config)
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "off")
    (line,) = _status_lines(tmp_path, capsys)
    assert "Secret redaction is off" in line


def test_the_problem_notice_is_empty_while_redaction_is_off(_config, monkeypatch):
    from mempalace.redact_gates import problem_notice

    _damage(_config)
    assert "redaction key" in problem_notice()
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "off")
    assert problem_notice() is None


@pytest.mark.parametrize("text", ["prose", "token"])
def test_a_key_still_being_written_is_waited_for(_config, text):
    # With no hard links the name appears before the key is in it.
    import threading

    key, path = bytes(range(32)), _config / KEY_FILE
    path.write_bytes(b"")
    writer = threading.Timer(0.05, path.write_bytes, [(key.hex() + "\n").encode("ascii")])
    writer.start()
    try:
        value = _token()
        want = PROSE if text == "prose" else _keyed(key, "github", value)
        assert redact(PROSE if text == "prose" else value) == want
    finally:
        writer.join()


def test_an_empty_key_left_from_before_is_not_waited_for(_config, monkeypatch):
    from mempalace import redact as module

    path = _config / KEY_FILE
    path.write_bytes(b"")
    os.utime(path, (1_700_000_000, 1_700_000_000))
    monkeypatch.setattr(module.time, "sleep", lambda s: pytest.fail("waited"))
    with pytest.raises(SecretPatternsUnavailable, match="is not 64 hex digits"):
        redact(PROSE)


def test_an_empty_key_dated_in_the_future_is_not_waited_for(_config, monkeypatch):
    # A clock that was set back leaves one; no age passed one second, so every text waited.
    from mempalace import redact as module

    path = _config / KEY_FILE
    path.write_bytes(b"")
    later = module.time.time() + 86_400
    os.utime(path, (later, later))
    monkeypatch.setattr(module.time, "sleep", lambda s: pytest.fail("waited"))
    with pytest.raises(SecretPatternsUnavailable, match="is not 64 hex digits"):
        redact(PROSE)


@pytest.mark.parametrize("touched", [False, True], ids=["left alone", "touched before each text"])
def test_a_new_key_that_stays_empty_is_waited_for_once(_config, monkeypatch, touched):
    from mempalace import redact as module

    path, waits = _config / KEY_FILE, []
    path.write_bytes(b"")
    monkeypatch.setattr(module.time, "sleep", waits.append)
    for _ in range(3):
        if touched:
            os.utime(path)
        with pytest.raises(SecretPatternsUnavailable, match="is not 64 hex digits"):
            redact(PROSE)
    assert 0 < sum(waits) <= 0.21


def test_a_key_that_failed_is_used_once_it_is_whole(_config, monkeypatch):
    from mempalace import redact as module

    key, path = bytes(range(32)), _config / KEY_FILE
    path.write_bytes(b"")
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    with pytest.raises(SecretPatternsUnavailable):
        redact(PROSE)
    path.write_bytes((key.hex() + "\n").encode("ascii"))
    value = _token()
    assert redact(value) == _keyed(key, "github", value)
    # The same file, emptied again by the process that writes it, gets its moment again.
    path.write_bytes(b"")
    monkeypatch.setattr(
        module.time, "sleep", lambda s: path.write_bytes((key.hex() + "\n").encode("ascii"))
    )
    assert redact(value) == _keyed(key, "github", value)


# What stands at the key's path may not be a key. Reading it closed whatever the path led to: the
# target of a link went to 0600 wherever it was, and so did a directory.

_needs_links = pytest.mark.skipif(not POSIX, reason="POSIX links and modes")


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _key_file(path, key: bytes, mode: int = 0o644):
    path.write_bytes((key.hex() + "\n").encode("ascii"))
    path.chmod(mode)
    return path


@_needs_links
def test_a_linked_key_is_used_and_its_target_keeps_its_mode(_config, tmp_path):
    key = bytes(range(32))
    target = _key_file(tmp_path / "some.key", key)
    (_config / KEY_FILE).symlink_to(target)
    value = _token()
    assert redact(value) == _keyed(key, "github", value)
    assert _mode(target) == 0o644 and (_config / KEY_FILE).is_symlink()


@_needs_links
def test_a_linked_key_that_changes_is_read_again(_config, tmp_path):
    target = _key_file(tmp_path / "some.key", bytes(range(32)))
    (_config / KEY_FILE).symlink_to(target)
    value = _token()
    redact(value)
    os.replace(_key_file(tmp_path / "new.key", bytes(range(32, 64))), target)
    assert redact(value) == _keyed(bytes(range(32, 64)), "github", value)


@_needs_links
def test_a_link_to_a_file_that_is_no_key_leaves_that_file_alone(_config, tmp_path):
    target = tmp_path / "notes.txt"
    target.write_bytes(DAMAGED)
    target.chmod(0o644)
    (_config / KEY_FILE).symlink_to(target)
    with pytest.raises(SecretPatternsUnavailable, match="is not 64 hex digits"):
        redact(PROSE)
    assert _mode(target) == 0o644 and target.read_bytes() == DAMAGED


@_needs_links
@pytest.mark.parametrize("linked", [False, True], ids=["itself", "linked"])
def test_a_directory_in_the_keys_place_keeps_its_mode(_config, tmp_path, linked):
    directory = tmp_path / "folder" if linked else _config / KEY_FILE
    directory.mkdir()
    directory.chmod(0o775)
    if linked:
        (_config / KEY_FILE).symlink_to(directory)
    with pytest.raises(SecretPatternsUnavailable, match="is not a regular file"):
        redact(PROSE)
    assert _mode(directory) == 0o775


@_needs_links
@pytest.mark.parametrize("linked", [False, True], ids=["itself", "linked"])
def test_a_pipe_in_the_keys_place_stops_the_text_at_once(_config, tmp_path, linked):
    # Opening a pipe to read waits for a writer, and every text reads the key.
    import threading

    pipe = tmp_path / "pipe" if linked else _config / KEY_FILE
    os.mkfifo(pipe)
    pipe.chmod(0o644)
    if linked:
        (_config / KEY_FILE).symlink_to(pipe)
    said = []

    def read():
        try:
            redact(PROSE)
        except SecretPatternsUnavailable as exc:
            said.append(str(exc))

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(5)
    waited = reader.is_alive()
    while reader.is_alive():  # let it go, or it holds the key's lock for every later test
        try:
            os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass
        reader.join(0.01)
    assert not waited
    assert len(said) == 1 and "is not a regular file" in said[0]
    assert _mode(pipe) == 0o644


@_needs_links
@pytest.mark.parametrize("when", ["checked", "opening", "opened"])
def test_a_link_put_in_the_keys_place_during_the_read_changes_no_other_file(
    _config, tmp_path, monkeypatch, when
):
    path = _key_file(_config / KEY_FILE, bytes(range(32)))
    target = _key_file(tmp_path / "other.txt", bytes(range(32, 64)))
    real_open, real_islink, swapped = os.open, os.path.islink, []

    def swap():
        if not swapped:
            swapped.append(True)
            path.unlink()
            path.symlink_to(target)

    def islink(name):
        was = real_islink(name)
        if os.fspath(name) == str(path) and when == "checked":
            swap()
        return was

    def open_(name, flags, *args, **kwargs):
        ours = os.fspath(name) == str(path)
        if ours and when == "opening":
            swap()
        fd = real_open(name, flags, *args, **kwargs)
        if ours and when == "opened":
            swap()
        return fd

    monkeypatch.setattr(os, "open", open_)
    monkeypatch.setattr(os.path, "islink", islink)
    try:
        redact(PROSE)
    except SecretPatternsUnavailable as exc:
        assert "cannot be read" in str(exc)  # this text stops; the next one reads the link
    assert swapped and _mode(target) == 0o644


@_needs_links
def test_a_key_whose_mode_cannot_be_changed_is_still_used(_config, monkeypatch):
    # Another user's file that this one may read.
    key = bytes(range(32))
    _key_file(_config / KEY_FILE, key)

    def fchmod(fd, mode):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", fchmod)
    value = _token()
    assert redact(value) == _keyed(key, "github", value)


@pytest.mark.skipif(not os.path.exists("/proc/self/mem"), reason="needs a file that opens only")
def test_a_key_that_opens_and_cannot_be_read_stops_the_text(_config):
    (_config / KEY_FILE).symlink_to("/proc/self/mem")  # a regular file whose first bytes give EIO
    with pytest.raises(SecretPatternsUnavailable, match=r"cannot be read \(OSError\)"):
        redact(PROSE)


@pytest.fixture
def _xdg_home(tmp_path, monkeypatch):
    """A home with no override: settings in ``~/.config/mempalace``, no palace yet."""
    home = tmp_path / "home"
    (home / ".config" / "mempalace").mkdir(parents=True)
    for name in ("MEMPALACE_CONFIG_DIR", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    return home


def _first_write(home):
    palace = home / ".mempalace" / "palace"
    palace.mkdir(parents=True)
    (palace / "chroma.sqlite3").write_bytes(b"")


def test_the_first_write_to_the_legacy_palace_starts_no_second_key(_xdg_home):
    text = f"token {_token()} end"
    before = redact(text)
    _first_write(_xdg_home)
    assert redact(text) == before
    assert [p.parent.name for p in _xdg_home.rglob(KEY_FILE)] == ["mempalace"]


def test_a_configured_pattern_applies_after_the_first_write_to_the_legacy_palace(_xdg_home):
    config = _xdg_home / ".config" / "mempalace" / "config.json"
    config.write_text('{"secret_patterns": ["spire-[0-9]{4}"]}', encoding="utf-8")
    assert redact("the code is spire-0001") == "the code is [redacted custom]"
    _first_write(_xdg_home)
    assert redact("the code is spire-0002") == "the code is [redacted custom]"


def test_a_key_made_beside_a_legacy_palace_stays_there(_xdg_home):
    _first_write(_xdg_home)
    text = f"token {_token()} end"
    before = redact(text)
    assert [p.parent.name for p in _xdg_home.rglob(KEY_FILE)] == [".mempalace"]
    assert redact(text) == before
