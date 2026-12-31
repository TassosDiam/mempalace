"""The second net under the network gate: an audit hook in each process that MemPalace starts.

What the hook lets through is asked of the function itself, so that no test sends anything. What
it does to a process is tried in a child: an audit hook cannot be taken out of the process of the
tests.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from test_egress import resolver, settings  # noqa: F401

import mempalace
from mempalace import egress

_ROOT = Path(mempalace.__file__).resolve().parents[1]

_SEND = ("socket.connect", "socket.sendto", "socket.sendmsg")
_ASK = ("socket.getaddrinfo", "socket.gethostbyname")
_ASK_BACK = ("socket.gethostbyaddr", "socket.getnameinfo")


def _event(event, host):
    """``event`` as Python raises it for ``host``; the port and flags do not count."""
    if event in _SEND:
        return event, (None, (host, 443))
    if event == "socket.getnameinfo":
        return event, ((host, 443),)
    return event, (host, 443, 0, 0, 0) if event == "socket.getaddrinfo" else (host,)


def _passes(event, host):
    try:
        egress._guard(*_event(event, host))
    except egress.EgressRefused:
        return False
    return True


@pytest.fixture(params=["local-only", "deny"])
def strict(request, settings):  # noqa: F811
    settings(egress_policy=request.param)
    return request.param


@pytest.fixture(autouse=True)
def _nothing_admitted(monkeypatch):
    monkeypatch.setattr(egress, "_admitted", set())
    monkeypatch.setattr(egress, "_admitted_names", set())


# ── What the hook lets through ───────────────────────────────────────────


@pytest.mark.parametrize("event", _SEND + _ASK + _ASK_BACK)
@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1", "localhost", "LOCALHOST.", b"127.0.0.1"],
)
def test_this_machine_passes(strict, event, host):
    assert _passes(event, host)


@pytest.mark.parametrize("event", _SEND)
@pytest.mark.parametrize("host", ["", "0.0.0.0", "::"])
def test_the_unspecified_address_leads_to_this_machine(strict, event, host):
    assert _passes(event, host)


@pytest.mark.parametrize("event", _SEND + _ASK_BACK)
@pytest.mark.parametrize(
    "host",
    [
        "8.8.8.8",
        "192.168.1.20",
        "fe80::1%eth0",
        "2606:4700::1",
        "gpu-box",
        b"8.8.8.8",
        "<broadcast>",
    ],
)
def test_another_machine_does_not_pass(strict, event, host):
    assert not _passes(event, host)


@pytest.mark.parametrize("event", _ASK)
@pytest.mark.parametrize("host", ["gpu-box", "nas.local", "api.openai.com", b"gpu-box"])
def test_the_lookup_of_a_name_does_not_pass(strict, event, host):
    assert not _passes(event, host)


@pytest.mark.parametrize("event", _ASK)
@pytest.mark.parametrize("host", [None, "", b"", "8.8.8.8", "fe80::1%eth0"])
def test_a_lookup_that_asks_nobody_passes(strict, event, host):
    assert _passes(event, host)


@pytest.mark.parametrize(
    "event, address",
    [
        ("socket.connect", "/run/user/1000/x.sock"),
        ("socket.connect", b"\0abstract"),
        ("socket.sendto", "/run/x.sock"),
        ("socket.sendmsg", None),
    ],
)
def test_a_unix_socket_and_an_open_connection_pass(strict, event, address):
    """``privacy check`` starts its workers over one (the fork server of Python 3.14)."""
    egress._guard(event, (None, address))


def test_other_events_are_not_looked_at(settings, monkeypatch):  # noqa: F811
    settings(egress_policy="deny")
    monkeypatch.setattr(egress, "policy", lambda: pytest.fail("asked for the level"))
    for event in ("open", "import", "socket.bind", "socket.__new__", "socket.gethostname"):
        egress._guard(event, ("8.8.8.8", 443))


def test_a_private_address_passes_only_after_the_gate_let_it_through(settings):  # noqa: F811
    settings(egress_policy="local-only")
    assert not _passes("socket.connect", "192.168.1.20")
    egress.admit("http://192.168.1.20:8000", "embeddings")
    assert _passes("socket.connect", "192.168.1.20")
    assert _passes("socket.connect", "::ffff:192.168.1.20")
    assert not _passes("socket.connect", "192.168.1.21")
    settings(egress_policy="deny")
    assert not _passes("socket.connect", "192.168.1.20")


@pytest.mark.resolves_dns
def test_an_address_with_an_interface_passes_as_the_socket_names_it(settings, resolver):  # noqa: F811
    settings(egress_policy="local-only")
    resolver.answers["nas.local"] = [("fe80::1", "eth0")]
    egress.admit("http://nas.local", "embeddings")
    assert _passes("socket.connect", "fe80::1")


@pytest.mark.resolves_dns
def test_the_gate_may_look_a_name_up_and_nobody_else(settings, monkeypatch):  # noqa: F811
    settings(egress_policy="local-only")
    during = []

    def getaddrinfo(host, *_args, **_kwargs):
        during.append(_passes("socket.getaddrinfo", host))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.20", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    egress.admit("http://gpu-box", "embeddings")
    assert during == [True]
    assert not _passes("socket.getaddrinfo", "gpu-box")


@pytest.mark.resolves_dns
def test_a_library_may_look_up_the_name_that_it_was_let_through_with(settings, resolver):  # noqa: F811
    settings(egress_policy="local-only")
    resolver.answers.update(
        {"gpu-box": ["192.168.1.20"], "gpu-box.": ["192.168.1.20"], "nas": ["10.0.0.9", "8.8.8.8"]}
    )
    egress.admit("http://gpu-box", "embeddings")
    assert not _passes("socket.getaddrinfo", "gpu-box")  # pinned: nobody has to ask
    egress.admit("http://GPU-box.:80", "embeddings", pinned=False)
    for event in _ASK:
        for written in ("gpu-box", "GPU-BOX", "gpu-box.", b"gpu-box"):
            assert _passes(event, written)
        assert not _passes(event, "gpu-box.example.com")
    for event in _ASK_BACK:
        assert not _passes(event, "gpu-box")
    assert _passes("socket.connect", "192.168.1.20")
    assert not _passes("socket.connect", "gpu-box")
    with pytest.raises(egress.EgressRefused):
        egress.admit("http://nas", "embeddings", pinned=False)
    assert not _passes("socket.getaddrinfo", "nas")
    settings(egress_policy="deny")
    assert not _passes("socket.getaddrinfo", "gpu-box")


def test_the_hook_follows_the_level_that_holds_now(settings):  # noqa: F811
    for level, passes in (("deny", False), ("ask", True), ("local-only", False)):
        settings(egress_policy=level)
        assert _passes("socket.connect", "8.8.8.8") is passes


def test_the_refusal_names_the_host_and_blames_nobody_elses_setting(settings):  # noqa: F811
    path = settings(egress_policy="deny")
    with pytest.raises(egress.EgressRefused) as refused:
        egress._guard(*_event("socket.connect", "8.8.8.8"))
    assert str(refused.value) == (
        'Refused: a connection to 8.8.8.8 (external, egress_policy "deny", '
        "which is a setting of the user)."
    )
    assert "did not pass the network gate" in refused.value.remedy
    assert str(path) in refused.value.remedy
    with pytest.raises(egress.EgressRefused, match="a lookup of gpu-box .a name, "):
        egress._guard(*_event("socket.getaddrinfo", "gpu-box"))


# ── In a process of its own ──────────────────────────────────────────────


# A server takes standard output for itself, so the answer goes to a copy of it.
_ANSWER = """
import json, os
_out = os.dup(1)
def answer(value):
    os.write(_out, b"\\n" + json.dumps(value).encode())
"""


def _child(code, folder, **variables):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MEMPALACE_", "HF_", "ORT_"))}
    env.update(PYTHONPATH=str(_ROOT), MEMPALACE_CONFIG_DIR=str(folder), **variables)
    done = subprocess.run(
        [sys.executable, "-c", _ANSWER + code], env=env, capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.splitlines()[-1])


_TRY = """
import socket, sys
from mempalace import egress
{before}
said = {{}}
server = socket.create_server(("127.0.0.1", 0))
port = server.getsockname()[1]
def attempt(name, call):
    try:
        call()
        said[name] = "passed"
    except Exception as exc:
        said[name] = type(exc).__name__
def udp(address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"x", address)
attempt("here", lambda: socket.create_connection(("127.0.0.1", port), 2).close())
attempt("by name", lambda: socket.create_connection(("localhost", port), 2).close())
attempt("datagram here", lambda: udp(("127.0.0.1", port)))
if {refused!r}:
    # TEST-NET-1, nobody's address. Tried only where the hook has to stop it.
    attempt("out", lambda: socket.create_connection(("192.0.2.1", 9), 2))
    attempt("datagram out", lambda: udp(("192.0.2.1", 9)))
    attempt("name", lambda: socket.getaddrinfo("no-such-host.invalid", 80))
answer(said)
"""


@pytest.mark.parametrize("level", ["local-only", "deny"])
def test_the_hook_holds_a_whole_process(settings, level):  # noqa: F811
    folder = settings(egress_policy=level).parent
    said = _child(_TRY.format(before="egress.install_guard()", refused=True), folder)
    assert said == {
        "here": "passed",
        "by name": "passed",
        "datagram here": "passed",
        "out": "EgressRefused",
        "datagram out": "EgressRefused",
        "name": "EgressRefused",
    }


_HOOKS = """
import sys
added = []
real = sys.addaudithook
sys.addaudithook = lambda hook: (added.append(1), real(hook))
from mempalace import egress
{calls}
answer(len(added))
"""


@pytest.mark.parametrize(
    "level, calls, hooks",
    [
        ("deny", "egress.install_guard()", 1),
        ("deny", "egress.install_guard(); egress.install_guard()", 1),
        # As the library of another program.
        ("deny", "import mempalace.mcp_server", 0),
        ("ask", "egress.install_guard()", 0),
    ],
)
def test_the_hook_is_put_in_once_and_only_where_it_is_asked_for(
    settings,  # noqa: F811
    level,
    calls,
    hooks,
):
    folder = settings(egress_policy=level).parent
    assert _child(_HOOKS.format(calls=calls), folder) == hooks


_VARIABLES = """{first}
from mempalace import egress
egress.install_guard()
from huggingface_hub import constants
names = ("ANONYMIZED_TELEMETRY", "ORT_DISABLE_TELEMETRY", "HF_HUB_DISABLE_TELEMETRY")
answer([[os.environ[n] for n in names], constants.HF_HUB_OFFLINE])
"""


@pytest.mark.parametrize("first", ["", "import huggingface_hub.constants"])
@pytest.mark.parametrize(
    "level, telemetry, offline",
    [
        ("deny", ["False", "1", "1"], True),
        ("local-only", ["False", "1", "1"], True),
        # What the shell says still counts here.
        ("ask", ["True", "0", "0"], False),
    ],
)
def test_the_libraries_send_nothing_whatever_the_shell_says(
    settings,  # noqa: F811
    first,
    level,
    telemetry,
    offline,
):
    folder = settings(egress_policy=level).parent
    shell = {
        "ANONYMIZED_TELEMETRY": "True",
        "ORT_DISABLE_TELEMETRY": "0",
        "HF_HUB_DISABLE_TELEMETRY": "0",
    }
    assert _child(_VARIABLES.format(first=first), folder, **shell) == [telemetry, offline]


_HOST = """
from huggingface_hub import constants
from mempalace import egress
answer([egress.hub_offline(), constants.HF_HUB_OFFLINE, "HF_HUB_OFFLINE" in os.environ])
"""


def test_a_program_that_has_mempalace_as_a_library_keeps_its_hub(settings):  # noqa: F811
    folder = settings(egress_policy="deny").parent
    assert _child(_HOST, folder) == [False, False, False]
    assert _child(_HOST, folder, HF_HUB_OFFLINE="1") == [True, True, True]


_TOKEN = """
{first}
from huggingface_hub.utils import build_hf_headers
answer(["authorization" in build_hf_headers(token=token) for token in (None, "hf_given")])
"""


@pytest.mark.parametrize("level", ["ask", "deny"])
@pytest.mark.parametrize(
    "first, shell, sent",
    [
        ("from mempalace import egress; egress.install_guard()", {}, False),
        # For a mirror that asks for one.
        (
            "from mempalace import egress; egress.install_guard()",
            {"HF_HUB_DISABLE_IMPLICIT_TOKEN": "0"},
            True,
        ),
        # As the library of a program that may need its token for a model of its own.
        ("import mempalace.mcp_server", {}, True),
    ],
)
def test_the_token_of_the_hub_goes_with_a_request_only_where_it_is_wanted(
    settings,  # noqa: F811
    level,
    first,
    shell,
    sent,
):
    folder = settings(egress_policy=level).parent
    assert _child(_TOKEN.format(first=first), folder, HF_TOKEN="hf_stored", **shell) == [sent, True]


# ── Every way in ─────────────────────────────────────────────────────────


def _modules_that_run():
    """Each module of the package that can be started, but for the one that uses only the standard
    library and starts without the package (``python -I -S``)."""
    found = []
    for path in sorted((_ROOT / "mempalace").rglob("*.py")):
        module = ".".join(path.relative_to(_ROOT).with_suffix("").parts)
        if path.name == "__main__.py":
            found.append(module.removesuffix(".__main__"))
        elif re.search(r"^if __name__ == .__main__.:", path.read_text("utf-8"), re.MULTILINE):
            found.append(module)
    found.remove("mempalace._mine_exit_watchdog")
    return found


def _scripts():
    project = (_ROOT / "pyproject.toml").read_text("utf-8")
    table = project.partition("[project.scripts]\n")[2].partition("\n[")[0]
    return re.findall(r'^[\w-]+ = "([\w.]+:\w+)"$', table, re.MULTILINE)


_ENTER = """
import runpy, sys
from mempalace import egress
class Called(BaseException):
    pass
def install_guard():
    raise Called
egress.install_guard = install_guard
sys.argv = ["entry"]
try:
    {start}
except Called:
    answer("called")
except BaseException as exc:
    answer(type(exc).__name__)
else:
    answer("not called")
"""


def _enter(start, folder):
    return _child(_ENTER.format(start=start), folder, MEMPALACE_HOME=str(folder))


@pytest.mark.parametrize("module", _modules_that_run())
def test_a_module_that_can_be_started_puts_the_guard_in_first(tmp_path, module):
    """Before it reads its arguments: here it has none, and most stop on that."""
    assert _enter(f"runpy.run_module({module!r}, run_name='__main__')", tmp_path) == "called"


@pytest.mark.parametrize("script", _scripts())
def test_a_console_script_puts_the_guard_in_first(tmp_path, script):
    module, name = script.split(":")
    start = f"import {module} as entry; entry.{name}()"
    assert _enter(start, tmp_path) == "called"


def test_the_child_that_files_the_diary_puts_the_guard_in_first(tmp_path):
    """The hooks start it with ``python -c``, and it loads the whole server."""
    start = "from mempalace import hooks_cli; hooks_cli.run_detached_diary_checkpoint('none')"
    assert _enter(start, tmp_path) == "called"


def test_the_module_without_the_guard_opens_no_socket():
    code = (_ROOT / "mempalace" / "_mine_exit_watchdog.py").read_text("utf-8")
    imported = set(re.findall(r"^\s*(?:import|from) ([\w.]+)", code, re.MULTILINE))
    assert imported == {"ctypes", "os", "pathlib", "signal", "subprocess", "sys", "time"}


def test_the_sidecar_of_the_plugin_puts_the_guard_in_first(tmp_path):
    bridge = _ROOT / "plugins" / "mempalace" / "sidecars" / "palace" / "bridge.py"
    assert _enter(f"runpy.run_path({str(bridge)!r}, run_name='__main__')", tmp_path) == "called"
