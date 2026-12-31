"""Whether the files of a local model are the ones that were published.

A model comes from the Hugging Face Hub, or from a mirror (``HF_ENDPOINT``) or a proxy in its place,
which decides what it gives for a name and a revision. ``huggingface_hub`` compares only the size of
what it downloads. Another model gives other vectors, and nothing else would show it: a search just
finds less.

This is no protection from somebody who can write to the files of the user, and so to the record.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Any, Dict, Mapping, Optional, Tuple

from . import paths
from .fsio import atomic_write_json

logger = logging.getLogger(__name__)

FILENAME = "model_files.json"


def first_wrong(files: Mapping[str, str]) -> Optional[Tuple[str, str]]:
    """The first path of ``files`` whose content does not have the SHA-256 given for it, with what
    is wrong with it, or None.

    Reading a model of 330 MB takes some 0.3 s, so what was found right is recorded in the config
    folder, with all that changes when a file does, and read again only then.
    """
    record = _read()
    checked = dict(record)
    for path, sha256 in files.items():
        # Not every file system numbers its files, and there a link that leads to another file with
        # the same size and time shows only by where it leads.
        real = os.path.realpath(path)
        # Before the content, so that a change while it is read shows the next time.
        entry = [sha256, *(paths.file_signature(real) or ())]
        if record.get(real) == entry:
            continue
        try:
            found = _sha256(real)
        except OSError as exc:
            return path, f"cannot be read ({type(exc).__name__})"
        if found != sha256:
            return path, "is not the published file (its SHA-256 is another)"
        checked[real] = entry
    if checked != record:
        _write(checked)
    return None


def _sha256(path: str) -> str:
    found = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            found.update(block)
    return found.hexdigest()


def _read() -> Dict[str, Any]:
    try:
        record = json.loads((paths.config_dir() / FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def _write(record: Dict[str, Any]) -> None:
    """Without a record the files are only read again. The config folder is not made for it: the
    hooks take a folder that is there for an install that is in use."""
    folder = paths.config_dir()
    if not folder.is_dir():
        return
    try:
        atomic_write_json(folder / FILENAME, record, follow_symlinks=False)
    except OSError as exc:
        logger.debug("the check of the model files was not recorded: %s", exc)
