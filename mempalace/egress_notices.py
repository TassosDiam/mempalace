"""What the user is told about the machines that MemPalace connects to.

``mempalace status`` has a table, a mine and a server have a line when they start, and the MCP
status tool has a field. All of it comes from :func:`connections`, which reads the settings with the
code that opens the connection and asks the gate that decides about it. So a notice cannot say
something else than what happens.

It never asks a resolver and opens nothing: a name that only the resolver could judge is shown as
written. And it never stops what it is a notice for: settings that cannot be read are said so,
without their content, and the use itself gives the error.

It is about what MemPalace opens. Where text ends is another matter: a server on this machine can
send it on.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Callable, Iterable, Iterator, List, NamedTuple, Optional, Tuple

from . import egress

logger = logging.getLogger(__name__)

_JUDGED_LATER = "a name, judged when it is used"
_UNREADABLE = "its settings cannot be read"


class Connection(NamedTuple):
    what: str  # what goes there
    server: str  # ``scheme://host:port``, or empty when it is not known
    where: str  # what the gate says that is, or why it is not known
    setting: str  # the variable, or the key and file, that names it
    refused: bool


# ── Each kind of connection ──────────────────────────────────────────────


def _judged(
    what: str, url: Optional[str], setting: str, gate: Callable[[], Any]
) -> Iterator[Connection]:
    """The connection to ``url``, unless that is this machine. ``gate`` is what is asked before
    the connection is opened."""
    from ._net import url_origin

    with egress.without_lookups():
        where = _where(url)
        if where == egress.THIS_MACHINE:
            return
        try:
            gate()
            refused = False
        except egress.NotLookedUp:
            refused = False
        except egress.Refused:
            refused = True
    yield Connection(what, url_origin(url), where, setting, refused)


def _where(url: Optional[str]) -> str:
    if not egress.names_a_server(url):
        return "not a usable address"
    try:
        found = egress.judge(url)
    except egress.NotLookedUp:
        return _JUDGED_LATER
    if found.where != egress.EXTERNAL:
        return found.where
    return "a name" if found.name else "external host"


def _palace(palace_path: str) -> Iterator[Connection]:
    from . import _add_ons
    from .backends.base import BackendError
    from .backends.registry import selected_class
    from .palace import selected_backend_name

    try:
        name = selected_backend_name(palace_path)
    except egress.Refused as exc:
        yield Connection("the palace", "", str(exc), "", True)
        return
    what, cls = f"the palace (backend {name})", selected_class(name)
    if cls is None:
        return
    if not _add_ons.is_own_class(cls):
        yield from _palace_of_an_add_on(what, name, cls)
        return
    try:
        servers, gate = cls._servers_in_use()
    except BackendError as exc:  # it says what is wrong, and repeats no setting
        yield Connection(what, "", str(exc), "", True)
        return
    for url, setting in servers:
        yield from _judged(what, url, setting, gate)


def _palace_of_an_add_on(what: str, name: str, cls: type) -> Iterator[Connection]:
    from . import _add_ons

    def gate() -> None:
        _add_ons.check("backend", name, cls)

    said = "what the package says"
    targets = cls.egress_targets()
    for url in targets or ():
        yield from _judged(what, url, said, gate)
    if targets is None:
        try:
            gate()
            refused = False
        except egress.Refused:
            refused = True
        yield Connection(what, "", "the package does not say where it connects", "", refused)


def _embeddings(_palace_path: str) -> Iterator[Connection]:
    from .config import MempalaceConfig
    from .llm_client import admit_model, resolve_openai_url

    config = MempalaceConfig()
    if config.embedding_model != "openai-compat" or not config.embedding_api_url:
        return
    what, url = "text to embed", resolve_openai_url(config.embedding_api_url, "embeddings")
    yield from _judged(
        what,
        url,
        config.where_set("MEMPALACE_EMBEDDING_API_URL", "embedding_api_url"),
        lambda: admit_model(
            url,
            config.embedding_api_model,
            what,
            key=config.embedding_api_key,
            has_to_be_listed=True,
        ),
    )


def _sync(palace_path: str) -> Iterator[Connection]:
    from functools import partial

    from .transport import PEERS_FILENAME, admit_peer, load_peers

    for peer in load_peers(palace_path):
        gate = partial(admit_peer, peer["url"], bool(peer.get("token") or peer.get("token_file")))
        yield from _judged("sync with a peer", peer["url"], PEERS_FILENAME, gate)


def _new_version(_palace_path: str) -> Iterator[Connection]:
    from .update_awareness import admit_check, checks_at

    url = checks_at()
    if url:
        yield from _judged("check for a new version, no text", url, "updates.json", admit_check)


def _model(_palace_path: str) -> Iterator[Connection]:
    """The download of a model that is not here yet, which only "ask" allows, and the question
    about ``embeddinggemma2`` at each load."""
    from .config import MempalaceConfig
    from .embedding import download_needed

    if egress.policy().level != egress.ASK:
        return
    config = MempalaceConfig()
    model = config.embedding_model
    needed = download_needed(model)
    if needed is not None:
        what, url = f"download of the model {model}, no text", needed.url
    elif model == "embeddinggemma2":
        from huggingface_hub import constants

        if constants.HF_HUB_OFFLINE:
            return
        what, url = f"question about the model {model}, no text", constants.ENDPOINT
    else:
        return
    setting = config.where_set("MEMPALACE_EMBEDDING_MODEL", "embedding_model")
    yield from _judged(what, url, setting, lambda: None)


def _closet_llm(_palace_path: str) -> Iterator[Connection]:
    from ._env import env_str
    from .llm_client import admit_model
    from .secret_env import read_secret_env

    url, what = env_str("MEMPALACE_LLM_ENDPOINT"), "drawers for the LLM of closet_llm"
    if url:
        model, key = env_str("MEMPALACE_LLM_MODEL"), read_secret_env("MEMPALACE_LLM_KEY")
        yield from _judged(
            what, url, "MEMPALACE_LLM_ENDPOINT", lambda: admit_model(url, model, what, key=key)
        )


# Each with its name, for when its settings cannot be read.
Kinds = Tuple[Tuple[str, Callable[[str], Iterable[Connection]]], ...]
MINE: Kinds = (("the palace", _palace), ("text to embed", _embeddings))
SERVER: Kinds = (*MINE, ("sync with a peer", _sync), ("check for a new version", _new_version))
ALL: Kinds = (*SERVER, ("the embedding model", _model), ("drawers for an LLM", _closet_llm))


def connections(palace_path: str, kinds: Kinds = ALL) -> List[Connection]:
    """Every connection to another machine that the settings lead to, also one that the gate
    refuses."""
    found = []
    for name, kind in kinds:
        try:
            found += kind(os.path.expanduser(str(palace_path)))
        except Exception as exc:  # noqa: BLE001 - the message can repeat a setting with a password
            logger.debug("no notice about %s: %s", name, type(exc).__name__)
            found.append(Connection(name, "", _UNREADABLE, "", False))
    return found


# ── How it is said ───────────────────────────────────────────────────────


def _verdict(one: Connection) -> str:
    return f"{one.where}, refused" if one.refused else one.where


def line(palace_path: str, kinds: Kinds) -> Optional[str]:
    """One line for the start of a mine or a server; None when there is nothing to say."""
    found = connections(palace_path, kinds)
    if not found:
        return None
    return "Network: " + "; ".join(
        f"{one.what}: " + (f"{one.server} ({_verdict(one)})" if one.server else _verdict(one))
        for one in found
    )


def print_line(palace_path: str) -> None:
    """Print :func:`line` in the header of a mine; nothing when there is none."""
    said = line(palace_path, MINE)
    if said:
        print(f"  {said}")


def log_line(palace_path: str, log: logging.Logger = logger) -> None:
    """Write :func:`line` in the log of a server that starts."""
    said = line(palace_path, SERVER)
    if said:
        log.info("%s", said)


def for_an_agent(palace_path: str) -> dict:
    """The field of the MCP status tool. It names no file and no key: with a value they would be
    an instruction, and what may leave the machine is for the user to decide."""
    found = []
    for one in connections(palace_path, SERVER):
        said = {"what": one.what, "to": one.server, "where": one.where}
        found.append({**said, "refused": True} if one.refused else said)
    return {
        "egress_policy": egress.policy().level,
        "set_by": egress.set_by(),
        "connections": found,
    }


def status_lines(palace_path: str) -> List[str]:
    """The level, the table of the connections, and what else listens or has another level."""
    found = connections(palace_path)
    said = [egress.status_line()]
    if found:
        said.append("Connections to other machines:")
        said += _table([(o.what, o.server, _verdict(o), o.setting) for o in found])
        if any(one.refused for one in found):
            said.append(
                "Nothing is sent where it says refused. The command that needs it says why."
            )
    else:
        said.append("MemPalace opens no connection to another machine.")
    return said + _milvus_lite(palace_path) + _servers_of(palace_path)


def _table(rows: List[Tuple[str, ...]]) -> List[str]:
    widths = [max(map(len, column)) for column in zip(*rows)]
    return [
        "  " + "  ".join(f"{cell:<{width}}" for cell, width in zip(row, widths)).rstrip()
        for row in rows
    ]


def _milvus_lite(palace_path: str) -> List[str]:
    try:
        from .backends.milvus import MilvusBackend, serves_a_file
        from .backends.registry import selected_class
        from .palace import selected_backend_name

        used = selected_class(selected_backend_name(palace_path)) is MilvusBackend
        if not used or not serves_a_file():
            return []
    except Exception as exc:  # noqa: BLE001 - as in connections()
        logger.debug("no notice about Milvus Lite: %s", type(exc).__name__)
        return []
    return [
        "While the palace is open, Milvus Lite serves it on a port of this machine, without a token."
    ]


# ── The servers of the palace ────────────────────────────────────────────

_ASK_FOR_S = 2.0


def _servers_of(palace_path: str) -> List[str]:
    """For the hub and the daemon that run, how their network settings differ from those here."""
    said = []
    for name, ask in (("hub", _hub_policy), ("daemon", _daemon_policy)):
        try:
            theirs = ask(palace_path)
        except Exception as exc:  # noqa: BLE001 - one that does not answer is no matter for this
            logger.debug("the palace %s did not say its level: %s", name, type(exc).__name__)
            continue
        differs = _differs(theirs) if theirs is not None else None
        if differs:
            said.append(f"The palace {name} {differs}")
    return said


def _hub_policy(palace_path: str):
    from .hub_client import HubClient

    hub = HubClient.discover(palace_path)
    if hub is None:
        return None
    try:
        hub.healthy(_ASK_FOR_S)
    except egress.EgressRefused:
        pass  # its level is looser, and it has said so
    return hub.policy


def _daemon_policy(palace_path: str):
    from .daemon import get_client_if_running

    client = get_client_if_running(palace_path, health_timeout=_ASK_FOR_S)
    return None if client is None else client.policy


def _differs(theirs) -> Optional[str]:
    own = egress.policy().level
    if theirs.level not in egress.LEVELS:
        return "is of a version that knows no egress_policy. Restart it with this one."
    if theirs.level != own:
        looser = egress.LEVELS.index(theirs.level) < egress.LEVELS.index(own)
        restart = " Restart it with the level above." if looser else ""
        return f'has egress_policy "{theirs.level}".{restart}'
    if own != egress.ASK and not theirs.guarded:
        return (
            "started with a looser egress_policy, so it has no second net: what a library opens "
            "by itself is not refused. Restart it."
        )
    return None
