"""What ``mempalace personal init`` suggests for the list: what this machine says of its user, and
the people that the user had named. Nothing here opens a connection; ``tailscale status`` asks the
program that runs on this machine.

The user's own first name is not suggested. Hidden, it would tell an agent that it works for
``[PERSON_1]``.
"""

from __future__ import annotations

import getpass
import ipaddress
import json
import re
import socket
import subprocess
from typing import Any, Iterator, List, NamedTuple, Tuple

from .. import paths
from .listed import EXACT
from .reading import WORD, fold

# Names of a user or a machine that say nothing about who it is.
_COMMON = frozenset({"root", "user", "ubuntu", "admin", "node", "runner", "localhost"})
_FORGES = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
_NOREPLY = re.compile(r"(?:\d+\+)?([\w-]+)@users\.noreply\.github\.com", re.IGNORECASE)
_HOSTNAME = re.compile(
    r"^[ \t]*HostName(?:[ \t]*=[ \t]*|[ \t]+)\"?([^\"\s#]+)\"?[ \t]*$", re.IGNORECASE | re.MULTILINE
)
_WAIT = 10.0  # seconds for an answer of ``tailscale``
# Servers of a provider that Tailscale lists as machines, hundreds of them.
_RENTED = ".mullvad.ts.net"


class Suggestion(NamedTuple):
    """One entry: its kind, and its forms with the reason for each. The user is asked for the first
    form, and for each of the others when the first was taken."""

    kind: str
    forms: Tuple[Tuple[str, str], ...]
    unsure: bool = False  # one word, which can be an account or a first name


class NoAnswer(RuntimeError):
    """A place that the user asked to look in gave nothing; the message says which."""


def suggestions() -> Iterator[Suggestion]:
    """What can be suggested without being asked for more."""
    from ..project_scanner import _global_git_identity

    name, email = _global_git_identity()
    words = name.split()
    if len(words) > 1:
        yield Suggestion("PERSON", _full_name(name, "your name in git"))
        together = "".join(WORD.findall(fold(name)))
        if together.isascii():
            yield Suggestion("ACCOUNT", ((together, "your name without a blank"),))
    elif words:
        yield Suggestion("ACCOUNT", ((name, "your name in git"),), unsure=True)
    account = _NOREPLY.fullmatch(email)
    if account:
        yield Suggestion("ACCOUNT", ((account[1], "your account on GitHub"),))
    user = _user_name()
    if user and user.lower() not in _COMMON:
        yield Suggestion("USER", ((EXACT + user, "your user name here, only as it is spelled"),))
    machine = socket.gethostname().partition(".")[0]
    if machine and machine.lower() not in _COMMON:
        yield Suggestion("HOST", ((_machine(machine), "this machine"),))
    if email and not account:
        yield Suggestion("EMAIL", ((email, "your address in git"),))
    yield from _people(own_first_name=words[0] if len(words) > 1 else "")


def _full_name(name: str, why: str) -> Tuple[Tuple[str, str], ...]:
    surname = name.split()[-1]
    return ((name, why), (surname, "the surname alone"))


def _user_name() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError):
        return ""


def _machine(name: str) -> str:
    """A name such as ``nas`` is also a word in code, and is hidden only as it is spelled."""
    return EXACT + name if re.fullmatch("[a-z]+", name) else name


def _people(own_first_name: str) -> Iterator[Suggestion]:
    """Those that the user had named, not those that were guessed from text."""
    from ..entity_registry import COMMON_ENGLISH_WORDS, EntityRegistry

    people = EntityRegistry.load(paths.state_home()).people
    for name, told in people.items() if isinstance(people, dict) else ():
        if not isinstance(told, dict) or told.get("source") != "onboarding":
            continue
        if told.get("canonical") or fold(name) == fold(own_first_name):
            continue
        why = "a person you named to MemPalace"
        if len(name.split()) > 1:
            forms = _full_name(name, why)
        elif name.lower() in COMMON_ENGLISH_WORDS:
            forms = ((EXACT + name, f"{why}; also a word, so only as it is spelled"),)
        else:
            forms = ((name, why),)
        aliases = told.get("aliases")
        others = aliases if isinstance(aliases, list) else []
        yield Suggestion("PERSON", (*forms, *((a, f"also {name}") for a in others if a)))


# ── Only when the user asks for it ───────────────────────────────────────


def from_ssh() -> List[Suggestion]:
    """The addresses in ``~/.ssh/config``, without the names that the user gave them: by those an
    agent can still call a server."""
    try:
        text = (paths.Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise NoAnswer(f"~/.ssh/config cannot be read ({type(exc).__name__})") from None
    found = dict.fromkeys(_HOSTNAME.findall(text))
    return [
        Suggestion("HOST", ((_machine(address), "a server in ~/.ssh/config"),))
        for address in found
        if _is_of_the_user(address)
    ]


def _is_of_the_user(address: str) -> bool:
    try:
        # An address inside a network says nothing outside it.
        return ipaddress.ip_address(address).is_global
    except ValueError:
        pass
    name = address.lower()
    forge = any(name == forge or name.endswith("." + forge) for forge in _FORGES)
    return not forge and "%" not in name and name not in _COMMON


def from_tailscale() -> List[Suggestion]:
    """The name of the user's network and of each machine in it. Their addresses stay visible."""
    status = _tailscale_status()
    peers = status.get("Peer")
    machines = [status.get("Self"), *(peers.values() if isinstance(peers, dict) else ())]
    names = [_dns_name(machine) for machine in machines]
    names = [name for name in names if name and not name.endswith(_RENTED)]
    if not names:
        raise NoAnswer("tailscale names no machine")
    networks = dict.fromkeys(name.partition(".")[2] for name in names)
    labels = dict.fromkeys(name.partition(".")[0] for name in names)
    return [
        Suggestion("TAILNET", ((network, "your network in Tailscale"),))
        for network in networks
        if network
    ] + [
        Suggestion("HOST", ((_machine(label), "a machine in Tailscale"),))
        for label in labels
        if label not in _COMMON
    ]


def _dns_name(machine: Any) -> str:
    name = machine.get("DNSName") if isinstance(machine, dict) else None
    return name.rstrip(".").lower() if isinstance(name, str) else ""


def _tailscale_status() -> dict:
    try:
        done = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            timeout=_WAIT,
            check=True,
            encoding="utf-8",
            errors="replace",
        )
        status = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise NoAnswer(f"`tailscale status` gave no answer ({type(exc).__name__})") from None
    if not isinstance(status, dict):
        raise NoAnswer("`tailscale status` gave no answer that can be read")
    return status
