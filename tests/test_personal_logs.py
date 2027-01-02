"""What a server writes in its log has no name in it: its host keeps that in a file, and a user copies
lines of it into a report."""

from __future__ import annotations

import io
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from _old_palace import _call, _close, _serve

import mempalace
from mempalace import mcp_server
from mempalace.personal import entries, logs, palace_record

LIST = {
    "PERSON_1": ("Kostas Vren", "Kostas"),
    "PERSON_2": ("Μαρία Λανάρη",),
    "HOST_1": ("harbour-box",),
    "PERSON_4": ("=Mark",),
}
NAMES = ("kostas", "vren", "μαρία", "λανάρη", "harbour", "zoe")


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder, palace, home = (tmp_path / name for name in ("palace-config", "palace", "zoe"))
    for made in (folder, palace, home):
        made.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(palace))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    monkeypatch.setattr(palace_record, "_given", {})
    for name in ("MEMPALACE_REDACT_OUTPUT", "MEMPALACE_REDACT_SECRETS", "MEMPALACE_LOG_FILE"):
        monkeypatch.delenv(name, raising=False)
    entries.save(LIST)
    return SimpleNamespace(folder=folder, palace=palace, home=home)


@pytest.fixture
def log():
    """A logger with a handler as the servers set it up, and what it wrote."""
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(logs.Formatter("%(levelname)s %(message)s"))
    logger = logging.Logger("mempalace.test")
    logger.addHandler(handler)
    logger.said = out.getvalue
    return logger


def _names(text):
    return [name for name in NAMES if name in text.lower()]


# ── A line ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "said, shown",
    [
        ("asked by Kostas Vren", "asked by [PERSON_1]"),
        ("Filed drawer: drawer_μαρία_λανάρη_notes_0a1b -> μαρία_λανάρη/notes", None),
        ("no such wing: 'harbour_box'", "no such wing: '[HOST_1]'"),
        # In the name of a wing it is not spelled as in the list.
        ("mark the wing mark_site", "mark the wing [PERSON_4]_site"),
        ("nobody is in this one", "nobody is in this one"),
    ],
)
def test_a_line_has_no_name(log, said, shown):
    log.warning("%s", said)
    text = log.said()
    assert not _names(text) and text.startswith("WARNING ")
    if shown is not None:
        assert text == f"WARNING {shown}\n"
    else:
        assert text.count("[PERSON_2]") == 2


def test_nor_does_a_folder_or_a_traceback(log, cfg):
    log.info("Reading %s", cfg.home / "notes")
    try:
        raise OSError(f"no space for Kostas in {cfg.home}")
    except OSError:
        log.exception("failed for %r", "Μαρία Λανάρη")
    text = log.said()
    assert (
        "Reading ~" in text and "Traceback" in text and "OSError: no space for [PERSON_1.2]" in text
    )
    assert not _names(text)


def test_with_the_switch_off_every_line_is_as_it_was(log, cfg, monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    log.info("Kostas Vren in %s", cfg.home)
    assert log.said() == f"INFO Kostas Vren in {cfg.home}\n"


def test_a_name_that_is_added_is_hidden_from_then_on(log):
    log.info("Ivo Tarn")
    entries.save({**LIST, "PERSON_3": ("Ivo Tarn",)})
    log.info("Ivo Tarn")
    assert log.said() == "INFO Ivo Tarn\nINFO [PERSON_3]\n"


@pytest.mark.parametrize("harm", ["damaged", "lost"])
def test_without_the_list_only_the_cause_is_written(log, cfg, harm):
    """It is not known which words are names."""
    log.info("of Kostas")
    file = cfg.folder / "personal.json"
    file.write_text("{") if harm == "damaged" else file.unlink()
    log.error("of Kostas in %s", cfg.home, exc_info=(ValueError, ValueError("Kostas"), None))
    first, second = log.said().splitlines()
    assert first == "INFO of [PERSON_1.2]"
    assert second.startswith("ERROR (not shown: ") and "personal list" in second
    assert not _names(second)


def test_what_cannot_be_read_is_not_written_and_stops_nothing(log, monkeypatch):
    def broken(text):
        raise RuntimeError("Kostas")

    monkeypatch.setattr("mempalace.redact_gates.personal_line", broken)
    log.info("of Kostas")
    assert log.said() == "INFO (not shown: it could not be read for names (RuntimeError))\n"


def test_what_is_said_while_the_list_is_read_is_written_too(log, cfg, monkeypatch):
    """A warning about the settings comes from inside the line that made them be read."""
    from mempalace.personal import mask

    current = mask.current

    def talks(opened=None):
        log.warning("config.json in %s is not valid", cfg.home)
        return current(opened)

    monkeypatch.setattr(mask, "current", talks)
    log.info("of Kostas")
    assert log.said() == "WARNING config.json in ~ is not valid\nINFO of [PERSON_1.2]\n"


def test_and_as_it_is_while_names_are_shown(log, cfg, monkeypatch):
    from mempalace import redact_gates

    def talks():
        log.warning("config.json in %s is not valid", cfg.home)
        return False

    monkeypatch.setattr(redact_gates, "personal_enabled", talks)
    log.info("of Kostas")
    assert log.said() == f"WARNING config.json in {cfg.home} is not valid\nINFO of Kostas\n"


# ── What else reaches the stderr ─────────────────────────────────────────


def test_a_stream_writes_whole_lines(cfg):
    out = io.StringIO()
    stream = logs.Stream(out)
    print("by", "Kostas", "Vren", file=stream)
    stream.write("the last of Kos")
    assert out.getvalue() == "by [PERSON_1]\n"
    stream.write("tas")
    stream.flush()
    assert out.getvalue() == "by [PERSON_1]\nthe last of [PERSON_1.2]"
    (cfg.folder / "personal.json").write_text("{")
    print("by Kostas", file=stream)
    assert out.getvalue().splitlines()[1].startswith("the last of [PERSON_1.2](not shown: ")


def test_a_line_of_another_thread_is_written_once():
    """One comes while this one is being given."""
    out = io.StringIO()
    stream = logs.Stream(out)
    other = threading.Thread(target=stream.write, args=("second by Kostas\n",))

    class Held(list):
        def clear(self):
            if not other.ident:
                other.start()
                other.join(0.3)  # it waits for this one to end
            super().clear()

    stream._held = Held()
    stream.write("first by Kostas\n")
    other.join()
    assert out.getvalue() == "first by [PERSON_1.2]\nsecond by [PERSON_1.2]\n"


def test_a_stream_is_put_in_once(monkeypatch):
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    logs.hide("stderr")
    stream = sys.stderr
    logs.hide("stderr")
    assert isinstance(stream, logs.Stream) and sys.stderr is stream


# ── The servers ──────────────────────────────────────────────────────────

# What each of them would say once it runs: by a logger of this package and by one of a library, by
# the warnings of Python, and by what ends a thread and the process.
_SAYS = """
import logging, sys, threading, warnings
def says(*given, **more):
    logging.getLogger("mempalace.searcher").warning("one %s", "harbour-box")
    logging.getLogger("library").warning("two %s", "Kostas Vren")
    warnings.warn("three Kostas")
    def fails():
        raise ValueError("four Kostas")
    thread = threading.Thread(target=fails)
    thread.start()
    thread.join()
    raise RuntimeError("five Kostas")
"""
SERVERS = {
    "full": "from mempalace import mcp_server as s\ns._run_stdio_loop = says\ns.main()",
    "http": "from mempalace import mcp_server as s\ns._run_http_loop = says\ns.main()",
    "light": "from mempalace import mcp_light_server as s\ns._hub_for_light_session = says\ns.main()",
    "proxy": "from mempalace import mcp_proxy as s\ns.HubClient.discover = lambda palace: palace\n"
    "s._run_proxy_loop = says\ns.main()",
    "daemon": "from mempalace import daemon as s\n"
    "def serves(args):\n"
    "    s._ensure_lifecycle_logging()\n"
    "    s._LIFECYCLE_LOGGER.info('zero %s', 'Kostas')\n"
    "    print('out Kostas')\n"
    "    says()\n"
    "s._cmd_serve = serves\ns.main()",
}
ARGUMENTS = {"http": ["--transport", "http"], "daemon": ["serve", "--palace", "p"]}


def _start(name, cfg, **more):
    """One of the servers, up to where it would begin to serve, in a process of its own."""
    return subprocess.run(
        [sys.executable, "-c", _SAYS + SERVERS[name], *ARGUMENTS.get(name, [])],
        env={**os.environ, "PYTHONPATH": str(Path(mempalace.__file__).parents[1]), **more},
        cwd=cfg.palace,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


@pytest.mark.parametrize("name", SERVERS)
def test_no_server_writes_a_name(cfg, name):
    file = cfg.palace / "server.log"
    done = _start(name, cfg, MEMPALACE_LOG_FILE=str(file))
    assert done.returncode == 1
    said = done.stderr + done.stdout
    for words in ("one [HOST_1]", "two [PERSON_1]", "three [PERSON_1.2]", "four [PERSON_1.2]"):
        assert words in said, said
    assert "RuntimeError: five [PERSON_1.2]" in done.stderr
    assert not _names(said)
    if name in ("full", "http"):  # the others have no file of their own
        written = file.read_text(encoding="utf-8")
        assert "WARNING one [HOST_1]" in written and not _names(written)
    if name == "daemon":
        assert "zero [PERSON_1.2]" in done.stdout and "out [PERSON_1.2]" in done.stdout


@pytest.mark.parametrize("name", SERVERS)
def test_a_damaged_config_does_not_name_the_home_folder(cfg, name):
    """That it is damaged is said before the filter is in, or while the filter reads its switch."""
    (cfg.folder / "config.json").write_text("{", encoding="utf-8")
    home = str(cfg.folder.parent)
    done = _start(name, cfg, HOME=home, USERPROFILE=home)
    said = done.stderr + done.stdout
    assert f"{os.path.join('~', cfg.folder.name, 'config.json')} does not parse" in said, said
    assert home not in said and not _names(said)


def test_with_the_switch_off_a_server_writes_what_it_did(cfg):
    done = _start("full", cfg, MEMPALACE_REDACT_PERSONAL="0")
    assert "one harbour-box\n" in done.stderr and "two Kostas Vren\n" in done.stderr


def test_an_application_that_loads_the_server_keeps_its_log(cfg):
    code = (
        "import logging, sys\n"
        "logging.basicConfig(format='host %(message)s')\n"
        "err = sys.stderr\n"
        "import mempalace.mcp_server\n"
        "assert sys.stderr is err and len(logging.getLogger().handlers) == 1\n"
        "logging.getLogger('application').warning('of Kostas')\n"
    )
    env = {**os.environ, "PYTHONPATH": str(Path(mempalace.__file__).parents[1])}
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    assert done.returncode == 0 and "host of Kostas\n" in done.stderr


def test_what_a_call_put_back_is_hidden_in_the_log_of_that_call(cfg, monkeypatch, log):
    """Also where the tool made something else of it, as an id."""
    (cfg.folder / "config.json").write_text(f'{{"palace_path": "{cfg.palace.as_posix()}"}}')
    kg = _serve(monkeypatch, cfg.palace.parent)
    monkeypatch.setattr(mcp_server, "logger", log)
    try:
        given = {"wing": "[PERSON_2]", "room": "general", "content": "by [PERSON_1]"}
        _call("mempalace_add_drawer", given)
        _call("mempalace_diary_write", {"agent_name": "[PERSON_1]", "entry": "saw [PERSON_2]"})
    finally:
        _close(kg)
        mcp_server.tool_reconnect()
    text = log.said()
    assert "Filed drawer: " in text and "Diary entry: " in text
    assert "[PERSON_2]" in text and "[PERSON_1]" in text and not _names(text)
