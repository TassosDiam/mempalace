"""``mempalace personal``: what it writes, what it asks, and what it does not print."""

from __future__ import annotations

import json
import os
import stat
import subprocess

import pytest

from mempalace import _agents
from mempalace.cli import main
from mempalace.personal import entries, palace_record


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """A user with nothing that can be suggested."""
    folder = tmp_path / "home"
    (folder / "config").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder / "config"))
    monkeypatch.setenv("MEMPALACE_PALACE_PATH", str(tmp_path / "palace"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(folder / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(name, "ubuntu")
    monkeypatch.setattr("socket.gethostname", lambda: "localhost")
    for name in _agents.VARIABLES:
        monkeypatch.delenv(name, raising=False)
    return folder


class Terminal:
    """Runs the command and answers its questions: by a part of the question, else with Enter."""

    def __init__(self, monkeypatch, capsys):
        self.monkeypatch, self.capsys = monkeypatch, capsys
        self.asked: list = []

    def __call__(self, *argv, answers=None, lines=None):
        self.asked = []
        given = iter(lines or [])

        def answer(question=""):
            self.asked.append(question)
            if answers is None and lines is None:
                raise EOFError
            if lines is not None:
                try:
                    return next(given)
                except StopIteration:
                    raise EOFError from None
            return next((a for part, a in answers.items() if part in question), "")

        self.monkeypatch.setattr("builtins.input", answer)
        self.monkeypatch.setattr("sys.argv", ["mempalace", *map(str, argv)])
        code = 0
        try:
            main()
        except SystemExit as exc:
            code = exc.code
        out = self.capsys.readouterr()
        return code, out.out, out.err


@pytest.fixture
def run(monkeypatch, capsys):
    return Terminal(monkeypatch, capsys)


def stored():
    return {name: list(forms) for name, forms in entries.current().entries.items()}


# ── add ──────────────────────────────────────────────────────────────────


def test_a_kind_starts_an_entry_and_its_name_takes_more(run):
    code, out, err = run("personal", "add", "person", "Kostas Vren", "Vren")
    assert (code, err) == (0, "")
    assert "PERSON_1 added" in out and "PERSON_1.2 added" in out
    assert run("personal", "add", "PERSON_1", "kostasvren")[0] == 0
    assert run("personal", "add", "host", "85.72.14.9")[0] == 0
    assert stored() == {"PERSON_1": ["Kostas Vren", "Vren", "kostasvren"], "HOST_1": ["85.72.14.9"]}


def test_a_form_can_be_typed_so_that_the_shell_does_not_keep_it(run):
    code, out, err = run("personal", "add", "person", lines=["Kostas Vren", "Vren", "", "no more"])
    assert code == 0 and stored() == {"PERSON_1": ["Kostas Vren", "Vren"]}
    assert len(run.asked) == 3


def test_forms_can_come_from_a_pipe(run):
    assert run("personal", "add", "person", lines=["Kostas Vren", "Vren"])[0] == 0
    assert stored() == {"PERSON_1": ["Kostas Vren", "Vren"]}


@pytest.mark.parametrize("lines", [[], [""]])
def test_nothing_typed_is_nothing_added(run, home, lines):
    code, out, err = run("personal", "add", "person", lines=lines)
    assert code == 1 and "nothing was added" in err.lower()
    assert not (home / "config" / "personal.json").exists()


def test_no_form_is_printed(run):
    for argv in (
        ("add", "person", "Kostas Vren", "Kostas"),
        ("add", "client", "KOSTAS VREN"),
        ("add", "PERSON_1", "kostas vren"),
        ("add", "host", "nas"),
        ("list",),
        ("remove", "PERSON_1"),
    ):
        _, out, err = run("personal", *argv)
        assert "vren" not in (out + err).lower() and "kostas" not in (out + err).lower(), argv
        assert "nas" not in out.replace("names", ""), argv


def test_all_the_forms_are_taken_or_none(run):
    run("personal", "add", "client", "Lantern Inc.")
    code, out, err = run("personal", "add", "person", "Kostas Vren", "lantern inc")
    assert code == 1 and "form 2" in err and "CLIENT_1" in err
    assert stored() == {"CLIENT_1": ["Lantern Inc."]}


def test_a_form_that_is_there_already_is_no_error(run):
    run("personal", "add", "person", "Kostas Vren")
    code, out, err = run("personal", "add", "PERSON_1", "KOSTAS VREN", "Vren")
    assert code == 0 and "PERSON_1 is that form already" in out
    assert stored() == {"PERSON_1": ["Kostas Vren", "Vren"]}


def test_a_form_that_hides_more_is_taken_with_a_word_about_it(run):
    code, out, err = run("personal", "add", "host", "nas")
    assert code == 0 and "HOST_1 can also be a word" in out and stored() == {"HOST_1": ["nas"]}


# ── remove and list ──────────────────────────────────────────────────────


def test_what_is_removed_keeps_its_place(run):
    run("personal", "add", "person", "Kostas Vren", "Vren")
    run("personal", "add", "person", "Zoe Lanterna")
    assert run("personal", "remove", "PERSON_1.2")[0] == 0
    assert stored()["PERSON_1"] == ["Kostas Vren", ""]
    code, out, _ = run("personal", "remove", "PERSON_2")
    assert code == 0 and "PERSON_2 removed" in out
    run("personal", "add", "person", "Nora Quill")
    assert stored() == {"PERSON_1": ["Kostas Vren", ""], "PERSON_2": [], "PERSON_3": ["Nora Quill"]}


def test_removing_what_is_not_there_is_an_error(run):
    code, _, err = run("personal", "remove", "PERSON_1")
    assert code == 1 and "no such entry" in err


def test_the_list_shows_names_only_when_it_is_asked_to(run):
    run("personal", "add", "person", "Kostas Vren", "Vren")
    run("personal", "add", "user", "=zoe")
    run("personal", "add", "person", "Zoe Lanterna")
    run("personal", "remove", "PERSON_2")
    _, out, _ = run("personal", "list")
    rows = [line.split() for line in out.splitlines()]
    assert ["PERSON_1", "2", "forms"] in rows and ["USER_1", "1", "form"] in rows
    assert ["PERSON_2", "removed"] in rows
    _, out, _ = run("personal", "list", "--show")
    rows = [line.split() for line in out.splitlines()]
    assert ["PERSON_1", "Kostas", "Vren"] in rows and ["PERSON_1.2", "Vren"] in rows
    assert ["USER_1", "=zoe"] in rows
    assert "Lanterna" not in out


def test_an_empty_list_says_how_to_start(run):
    code, out, _ = run("personal", "list")
    assert code == 0 and "mempalace personal init" in out


# ── Everywhere ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "argv", [("list",), ("add", "person", "Zoe"), ("remove", "PERSON_1"), ("init",)]
)
def test_a_damaged_list_is_not_written_over(run, home, argv):
    path = home / "config" / "personal.json"
    path.write_text('{"PERSON_1": ["Kostas Vren",]}')
    code, out, err = run("personal", *argv, answers={})
    assert code == 1 and "~/config/personal.json" in err and "line 1" in err
    assert "Kostas" not in out + err and str(home) not in out + err
    assert path.read_text() == '{"PERSON_1": ["Kostas Vren",]}'


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes that hold")
def test_a_list_that_cannot_be_written_is_an_error(run, home):
    (home / "config").chmod(0o500)
    try:
        code, out, err = run("personal", "add", "person", "Kostas Vren")
    finally:
        (home / "config").chmod(0o700)
    assert code == 1 and "Traceback" not in err and "added" not in out and "Kostas" not in err


@pytest.mark.skipif(os.name == "nt", reason="no file modes")
def test_only_the_user_can_read_the_list(run, home):
    run("personal", "add", "person", "Kostas Vren")
    assert stat.S_IMODE((home / "config" / "personal.json").stat().st_mode) == 0o600


def test_without_an_action_it_says_what_there_is(run):
    code, out, _ = run("personal")
    assert code == 2 and "add" in out and "init" in out and "remove" in out and "list" in out


def test_the_palace_is_told_how_long_the_list_is(run, tmp_path):
    palace, other = tmp_path / "palace", tmp_path / "other"
    run("personal", "add", "person", "Kostas Vren")
    assert not palace.exists()
    palace.mkdir()
    other.mkdir()
    run("personal", "add", "host", "harbour-box")
    assert palace_record.entries_seen(str(palace)) == 2
    assert palace_record.entries_seen(str(other)) == 0
    run("--palace", other, "personal", "list")  # a palace that came after the list
    assert palace_record.entries_seen(str(other)) == 2


@pytest.mark.parametrize("argv", [("list",), ("add", "person", "Nora Quill"), ("init",)])
def test_a_list_that_lost_some_is_told_by_every_action(run, home, tmp_path, argv):
    """``PERSON_1`` of a new list is not the one that older answers meant."""
    (tmp_path / "palace").mkdir()
    run("personal", "add", "person", "Kostas Vren")
    run("personal", "add", "person", "Zoe Lanterna")
    assert "was used with" not in run("personal", *argv, answers={})[2]
    (home / "config" / "personal.json").unlink()
    code, _, err = run("personal", *argv, answers={})
    assert code == 0 and "This palace was used with a personal list of" in err


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs file modes that hold")
def test_a_palace_that_cannot_be_told_does_not_stop_the_command(run, tmp_path):
    palace = tmp_path / "palace"
    palace.mkdir()
    palace.chmod(0o500)
    try:
        code, out, err = run("personal", "add", "person", "Kostas Vren")
    finally:
        palace.chmod(0o700)
    assert code == 0 and stored() and "palace" in err and "Traceback" not in err


@pytest.mark.parametrize("argv", [("init",), ("list", "--show")])
@pytest.mark.parametrize("variable", _agents.VARIABLES)
def test_an_agent_is_not_shown_the_names(run, monkeypatch, argv, variable):
    """What an agent reads goes to its provider."""
    run("personal", "add", "person", "Kostas Vren")
    monkeypatch.setenv(variable, "1")
    code, out, err = run("personal", *argv, answers={})
    assert code == 1 and "your own terminal" in err and "Vren" not in out + err
    assert variable in err  # for a user whose own terminal has it
    assert run.asked == []


def test_an_empty_variable_is_no_agent(run, monkeypatch):
    run("personal", "add", "person", "Kostas Vren")
    monkeypatch.setenv("CODEX_THREAD_ID", "")
    assert "Kostas Vren" in run("personal", "list", "--show")[1]


def test_what_shows_no_name_runs_for_an_agent(run, monkeypatch):
    monkeypatch.setenv("CODEX_THREAD_ID", "1")
    assert run("personal", "add", "person", "Kostas Vren")[0] == 0
    code, out, err = run("personal", "list")
    assert code == 0 and "PERSON_1" in out and "Vren" not in out + err


# ── init ─────────────────────────────────────────────────────────────────


def git(name=None, email=None):
    for key, value in (("user.name", name), ("user.email", email)):
        if value:
            subprocess.run(["git", "config", "--global", key, value], check=True)


def registry(home, **people):
    folder = home / ".mempalace"
    folder.mkdir()
    (folder / "entity_registry.json").write_text(json.dumps({"people": people}), encoding="utf-8")


def test_it_suggests_what_it_finds_about_the_user(run, monkeypatch):
    git("Kostas Vren", "kostas@lantern.example.gr")
    monkeypatch.setenv("LOGNAME", "zoeuser")
    monkeypatch.setattr("socket.gethostname", lambda: "harbour-box.local")
    code, out, err = run("personal", "init", answers={})
    assert (code, err) == (0, "")
    assert stored() == {
        "PERSON_1": ["Kostas Vren", "Vren"],
        "ACCOUNT_1": ["kostasvren"],
        "USER_1": ["=zoeuser"],
        "HOST_1": ["harbour-box"],
        "EMAIL_1": ["kostas@lantern.example.gr"],
    }
    assert "5 entries" in out and "redact_personal is off: agents see the names" in out


def test_it_never_suggests_the_first_name_of_the_user(run):
    git("Kostas Vren")
    run("personal", "init", answers={})
    assert not any("Kostas" in q and "Vren" not in q for q in run.asked)


def test_it_does_not_suggest_it_as_a_person_either(run, home):
    git("Kostas Vren")
    registry(home, Kostas={"source": "onboarding", "aliases": []})
    run("personal", "init", answers={})
    assert stored() == {"PERSON_1": ["Kostas Vren", "Vren"], "ACCOUNT_1": ["kostasvren"]}


def test_a_name_in_greek_letters_makes_no_account(run):
    git("Κώστας Βρέντος")
    run("personal", "init", answers={})
    assert stored() == {"PERSON_1": ["Κώστας Βρέντος", "Βρέντος"]}


def test_every_suggestion_can_be_left_out(run, monkeypatch, home):
    git("Kostas Vren", "kostas@lantern.example.gr")
    code, out, _ = run(
        "personal", "init", answers={"Kostas Vren": "n", "kostasvren": "N", "@": "no"}
    )
    assert code == 0 and not (home / "config" / "personal.json").exists()
    assert "nothing was written" in out.lower()
    # Without the full name its parts are not asked for.
    assert not any("Vren alone" in q or q.strip().startswith("Vren") for q in run.asked)


def test_an_answer_that_is_none_is_asked_for_again(run):
    git("Kostas Vren")
    run("personal", "init", lines=["what", "y", "n", "n"])
    assert stored() == {"PERSON_1": ["Kostas Vren"]}
    assert run.asked[0] == run.asked[1]


def test_a_break_in_the_middle_writes_nothing(run, home):
    git("Kostas Vren", "kostas@lantern.example.gr")
    code, _, err = run("personal", "init", lines=["y"])
    assert code == 1 and "nothing was written" in err.lower()
    assert not (home / "config" / "personal.json").exists()


@pytest.mark.parametrize("answer, kept", [("y", {"ACCOUNT_1": ["zoecodes"]}), ("n", {}), ("", {})])
def test_one_word_in_git_can_be_an_account_or_a_first_name(run, answer, kept):
    git("zoecodes")
    run("personal", "init", answers={"zoecodes": answer})
    assert stored() == kept
    assert "account" in run.asked[0]


def test_an_address_that_hides_the_user_names_the_account(run):
    git(email="12345+zoecodes@users.noreply.github.com")
    run("personal", "init", answers={})
    assert stored() == {"ACCOUNT_1": ["zoecodes"]}


@pytest.mark.parametrize("name", ["root", "user", "ubuntu", "admin", "node", "runner"])
def test_a_user_name_that_many_have_is_not_suggested(run, monkeypatch, name):
    monkeypatch.setenv("LOGNAME", name)
    assert run("personal", "init", answers={})[0] == 0
    assert run.asked == []


def test_a_machine_with_a_common_word_for_a_name_is_hidden_as_it_is_spelled(run, monkeypatch):
    monkeypatch.setattr("socket.gethostname", lambda: "nas")
    run("personal", "init", answers={})
    assert stored() == {"HOST_1": ["=nas"]}


def test_people_that_the_user_had_named_are_suggested(run, home):
    told = {"source": "onboarding", "aliases": []}
    registry(
        home,
        **{
            "Μαρία Λανάρη": {**told, "aliases": ["Μαίρη"]},
            "Μαίρη": {**told, "aliases": ["Μαρία Λανάρη"], "canonical": "Μαρία Λανάρη"},
            "Mark": told,
            "Nora": told,
            "Guessed": {"source": "learned", "aliases": []},
        },
    )
    run("personal", "init", answers={})
    assert stored() == {
        "PERSON_1": ["Μαρία Λανάρη", "Λανάρη", "Μαίρη"],
        "PERSON_2": ["=Mark"],  # a word too
        "PERSON_3": ["Nora"],
    }


def test_another_name_of_a_person_is_not_asked_for_without_the_person(run, home):
    told = {"source": "onboarding"}
    registry(
        home,
        **{
            "Μαρία Λανάρη": {**told, "aliases": ["Μαίρη"]},
            "Μαίρη": {**told, "aliases": [], "canonical": "Μαρία Λανάρη"},
        },
    )
    run("personal", "init", answers={"Μαρία Λανάρη": "n"})
    assert stored() == {} and len(run.asked) == 1


def test_a_name_that_is_in_the_list_as_something_else_stays_that(run, home):
    """Her other names would become accounts, which stay visible in a repository."""
    registry(home, Nora={"source": "onboarding", "aliases": ["Nora Quill"]})
    run("personal", "add", "account", "nora")
    run("personal", "init", answers={})
    assert stored() == {"ACCOUNT_1": ["nora"]} and run.asked == []


@pytest.mark.parametrize(
    "content",
    ["{", "[]", '{"people": []}', '{"people": ["Nora"]}', '{"people": {"Nora": 5}}'],
)
def test_a_registry_that_cannot_be_read_suggests_nothing(run, home, content):
    (home / ".mempalace").mkdir()
    path = home / ".mempalace" / "entity_registry.json"
    path.write_text(content)
    assert run("personal", "init", answers={})[0] == 0
    assert run.asked == [] and path.read_text() == content


def test_what_is_in_the_list_is_not_asked_for(run):
    git("Kostas Vren", "kostas@lantern.example.gr")
    run("personal", "add", "person", "Kostas Vren", "Vren")
    run("personal", "init", answers={})
    assert stored() == {
        "PERSON_1": ["Kostas Vren", "Vren"],
        "ACCOUNT_1": ["kostasvren"],
        "EMAIL_1": ["kostas@lantern.example.gr"],
    }
    run("personal", "init", answers={})
    assert run.asked == []


def test_the_surname_goes_to_the_entry_that_has_the_full_name(run):
    git("Kostas Vren")
    run("personal", "add", "person", "Kostas Vren")
    run("personal", "init", answers={"kostasvren": "n"})
    assert stored() == {"PERSON_1": ["Kostas Vren", "Vren"]}


SSH = """
Host pier
    HostName 85.72.14.9
Host lamp
  hostname=lamp.lantern.example.gr
Host again
    HostName 85.72.14.9
Host inside
    HostName 192.168.1.20
Host tail
    HostName 100.101.102.103
Host github.com
    HostName ssh.github.com
Host many
    HostName %h.lantern.example.gr
Host quoted
    HostName "box.lantern.example.gr"
# HostName old.lantern.example.gr
"""


def test_servers_of_ssh_are_suggested_only_when_asked_for(run, home):
    (home / ".ssh").mkdir()
    (home / ".ssh" / "config").write_text(SSH)
    _, out, _ = run("personal", "init", answers={})
    assert run.asked == [] and "--ssh" in out
    run("personal", "init", "--ssh", answers={})
    assert stored() == {
        "HOST_1": ["85.72.14.9"],
        "HOST_2": ["lamp.lantern.example.gr"],
        "HOST_3": ["box.lantern.example.gr"],
    }
    # The name that the user gave a server is what an agent can still call it by.
    assert not any("pier" in q or "lamp " in q for q in run.asked)


def test_no_ssh_config_is_told(run):
    code, _, err = run("personal", "init", "--ssh", answers={})
    assert code == 0 and "~/.ssh/config" in err


@pytest.fixture
def tailscale(tmp_path, monkeypatch):
    """A ``tailscale`` in PATH that prints what it is given."""
    if os.name == "nt":
        pytest.skip("needs a script as a program")
    folder = tmp_path / "bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", str(folder), prepend=os.pathsep)

    def says(text, code=0):
        (folder / "answer").write_text(text)
        program = folder / "tailscale"
        program.write_text(
            f'#!/bin/sh\necho "$@" > {folder}/asked\ncat {folder}/answer\nexit {code}\n'
        )
        program.chmod(0o755)
        return folder / "asked"

    return says


def test_machines_of_tailscale_are_suggested_only_when_asked_for(run, tailscale):
    def machine(name):
        return {
            "HostName": name,
            "DNSName": f"{name.lower()}.tail1a2b.ts.net.",
            "TailscaleIPs": ["100.101.102.103"],
        }

    asked = tailscale(
        json.dumps(
            {
                "MagicDNSSuffix": "tail1a2b.ts.net",
                "Self": machine("harbour-box"),
                "Peer": {
                    **{"k1": machine("nas"), "k2": machine("Zoe-Phone"), "k3": None},
                    "k4": machine("Ubuntu"),
                    "k5": {"DNSName": "gr-ath-wg-001.mullvad.ts.net."},
                },
            }
        )
    )
    run("personal", "init", answers={})
    assert not asked.exists()
    assert run("personal", "init", "--tailscale", answers={})[0] == 0
    assert asked.read_text().split() == ["status", "--json"]
    assert stored() == {
        "TAILNET_1": ["tail1a2b.ts.net"],
        "HOST_1": ["harbour-box"],
        "HOST_2": ["=nas"],
        "HOST_3": ["zoe-phone"],
    }


@pytest.mark.parametrize(
    "text, code",
    [
        *(("", 1), ("{", 0), ("[]", 0), ('{"Peer": 5, "Self": 5}', 0)),
        ('{"Self": {"DNSName": "harbour-box.tail1a2b.ts.net."}}', 1),
    ],
)
def test_a_tailscale_that_gives_no_answer_is_told(run, tailscale, text, code):
    tailscale(text, code)
    status, _, err = run("personal", "init", "--tailscale", answers={})
    assert status == 0 and "tailscale" in err and "Traceback" not in err
    assert run.asked == []


def test_a_tailscale_that_does_not_answer_is_not_waited_for(run, tailscale, monkeypatch):
    monkeypatch.setattr("mempalace.personal.suggest._WAIT", 0.2)
    program = tailscale("").parent / "tailscale"
    program.write_text("#!/bin/sh\nexec sleep 20\n")
    status, _, err = run("personal", "init", "--tailscale", answers={})
    assert status == 0 and "TimeoutExpired" in err
