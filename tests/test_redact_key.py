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
