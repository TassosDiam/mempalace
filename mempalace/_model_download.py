"""The files of a model in the cache of the Hugging Face Hub: where each one is, and how one that is
missing gets there.

``huggingface_hub`` names the file that it writes after an answer of the server. That can be a mirror
(``HF_ENDPOINT``) or a proxy in its place, which could so write a new file anywhere in the home of the
user. Here the server decides nothing but the bytes. They go to a temporary file, and to their place
only when their SHA-256 is the published one.

The folders are those of the library: what it downloaded before is used, and other programs find what
is downloaded here.
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
from contextlib import contextmanager
from http.client import HTTPException
from typing import Dict, Iterable, Mapping, Optional, Tuple
from urllib.error import HTTPError, URLError

from . import _net, egress
from .fsio import open_new_temp_file, replace_with_retry, unlink_quietly

# How long a server may send nothing.
_SILENCE_S = 30
# Far above the largest file of these models, which has 1.5 GB: a server that never ends would fill
# the disk.
_MOST_BYTES = 4 << 30
_BLOCK = 1 << 18


class DownloadFailed(Exception):
    """A file could not be fetched or stored. The text also reaches an agent, so it repeats nothing
    that the server wrote. ``advice`` is what the user can do, for the start of a sentence."""

    def __init__(self, said: str, advice: str = "Check the network or proxy settings and retry"):
        super().__init__(said)
        self.advice = advice


# ── Where the files are ──────────────────────────────────────────────────


def hub_cache_folder(repo: str) -> str:
    from huggingface_hub import constants

    name = "models--" + repo.replace("/", "--")
    return os.path.abspath(os.path.join(constants.HF_HUB_CACHE, name))


def snapshot_folder(repo: str, revision: str) -> str:
    """The folder of the files of ``revision``, a commit.

    When a mirror answered the library with another commit, the files are in the folder of that one,
    and the library noted its name. It is taken only for the name of a folder."""
    folder = hub_cache_folder(repo)
    try:
        with open(os.path.join(folder, "refs", revision), encoding="utf-8") as f:
            noted = f.read(100)
    except (OSError, ValueError):
        noted = ""
    commit = noted if re.fullmatch(r"\w[\w.-]{0,98}", noted, re.ASCII) else revision
    return os.path.join(folder, "snapshots", commit)


def in_hub_cache(repo: str, revision: str, names: Iterable[str]) -> Dict[str, str]:
    """The path of each file of ``names`` that is on this machine. Only the disk is asked."""
    folder = snapshot_folder(repo, revision)
    paths = {name: os.path.join(folder, *name.split("/")) for name in names}
    return {name: path for name, path in paths.items() if os.path.isfile(path)}


# ── The download ─────────────────────────────────────────────────────────


def download(
    repo: str, revision: str, published: Mapping[str, Optional[str]]
) -> Optional[Tuple[str, str]]:
    """Put each file of ``published`` that is missing in its place.

    ``published`` has the SHA-256 of each name, or None for a revision whose files nobody checked.
    Returns the first file that the server does not have, or gives with another content, with what is
    wrong with it, and then the files before it stay. Raises :class:`DownloadFailed` for anything
    else, and ``egress.EgressRefused`` for a request that may not be sent."""
    from huggingface_hub import constants

    if constants.HF_HUB_OFFLINE:
        raise DownloadFailed("HF_HUB_OFFLINE is set", "Run it once without HF_HUB_OFFLINE")
    try:
        with _one_at_a_time(repo):
            here = in_hub_cache(repo, revision, published)
            for name, sha256 in published.items():
                if name not in here and (wrong := _fetch(repo, revision, name, sha256)):
                    return name, wrong
    except egress.EgressRefused:
        raise
    except OSError as exc:  # of the disk: those of the network have become a DownloadFailed
        raise DownloadFailed(
            _in_plain_words(exc), "Check that the folder can be written and has room, and retry"
        ) from exc
    return None


@contextmanager
def _one_at_a_time(repo: str):
    """Another process that needs the same files waits, and then finds them. It saves a download and
    no more than that: where there are no locks, each writes to a file of its own."""
    from filelock import FileLock

    cache, name = os.path.split(hub_cache_folder(repo))
    folder = os.path.join(cache, ".locks", name)  # where the library has its own
    lock = None
    try:
        os.makedirs(folder, exist_ok=True)
        waiting = FileLock(os.path.join(folder, "mempalace.lock"))
        waiting.acquire()
        lock = waiting
    except (OSError, NotImplementedError):
        pass
    try:
        yield
    finally:
        if lock is not None:
            lock.release()


def _fetch(repo: str, revision: str, name: str, sha256: Optional[str]) -> Optional[str]:
    """Download one file into its place. What is wrong with what the server gave, or None."""
    from huggingface_hub import constants

    url = f"{constants.ENDPOINT}/{repo}/resolve/{revision}/{name}"
    try:
        answer = _net.open_download(url, max(_SILENCE_S, constants.HF_HUB_DOWNLOAD_TIMEOUT))
    except HTTPError as exc:
        exc.close()
        if exc.code == 404:
            return "is not among the files that the server has"
        raise DownloadFailed(f"the server answered {exc.code}") from None
    except egress.EgressRefused:
        raise
    except (OSError, HTTPException) as exc:
        raise DownloadFailed(_in_plain_words(exc)) from None

    target = os.path.join(snapshot_folder(repo, revision), *name.split("/"))
    # The library takes a file of that name there for one of a download that was killed, and its
    # command for the cache removes it.
    unfinished = os.path.join(hub_cache_folder(repo), "blobs")
    with answer:
        for folder in (unfinished, os.path.dirname(target)):
            os.makedirs(folder, exist_ok=True)
        # With the permissions of any new file: the users of a machine can share the cache.
        handle, temporary = open_new_temp_file(
            unfinished, os.path.basename(name) + ".", ".incomplete", mode=0o666
        )
        try:
            with os.fdopen(handle, "wb") as f:
                found = _receive(answer, f, name)
            if sha256 is not None and found != sha256:
                return "is not the published file on the server (its SHA-256 is another)"
            replace_with_retry(temporary, target)
        finally:
            unlink_quietly(temporary)
    return None


def _receive(answer, f, name: str) -> str:
    """Write what the server sends into ``f``. Its SHA-256."""
    from huggingface_hub.utils import tqdm  # with the switches of the library

    found, size = hashlib.sha256(), 0
    with tqdm(total=answer.length, unit="B", unit_scale=True, desc=name, disable=None) as bar:
        while True:
            try:
                block = answer.read(_BLOCK)
            except (OSError, HTTPException) as exc:
                raise DownloadFailed(_in_plain_words(exc)) from None
            if not block:
                break
            size += len(block)
            if size > _MOST_BYTES:
                raise DownloadFailed("the server sent more than any file of a model has")
            f.write(block)
            found.update(block)
            bar.update(len(block))
        if answer.length:  # http.client says nothing of it
            raise DownloadFailed("the connection broke off")
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass  # not every file system has it
    return found.hexdigest()


def _in_plain_words(exc: BaseException) -> str:
    """What went wrong, in words of this machine alone."""
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, str):
        return reason  # of _net and of urllib
    if through_proxy := re.match(r"Tunnel connection failed: (\d+)", str(reason)):
        return f"the proxy answered {through_proxy[1]}"
    said = type(reason).__name__
    if isinstance(reason, ssl.SSLCertVerificationError):
        # After the comma is the name of the host.
        return f"{said}: {reason.verify_message.partition(',')[0]}"
    if isinstance(reason, OSError) and reason.errno and reason.strerror:
        return f"{said}: {reason.strerror}"
    return said
