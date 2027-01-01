"""Whether the hub behind a session hides the same names as the session.

Both read what an agent is shown, and the hub alone runs the tool, so it is the one that puts a name
back (:mod:`mempalace.personal.reveal`). That is right only while ``[PERSON_1]`` is the same person
for both. So with the proof of who it is a hub says which names it hides: some digits that are of its
list, of its home folder and of this one question, and that nobody can take a name from without the
key of the hub. One that is older than this, or shows names, says nothing.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Iterable, Mapping, Optional, Sequence

logger = logging.getLogger(__name__)

SAME, OTHER = "same", "other"
_DIGITS = 8


def digest(key: str, nonce: str, entries: Mapping[str, Sequence[str]], homes: Iterable[str]) -> str:
    what = json.dumps(["mempalace-hidden-names-v1", nonce, entries, list(homes)], sort_keys=True)
    return hmac.new(key.encode(), what.encode(), hashlib.sha256).hexdigest()[:_DIGITS]


def said(key: str, nonce: str) -> Optional[str]:
    """What this process says of the names it hides; None where it could not put one back."""
    from .. import redact_gates
    from . import mask

    try:
        if not redact_gates.personal_enabled():
            return None
        known = mask.current()
        return digest(key, nonce, known.entries, known.homes)
    except Exception as exc:  # noqa: BLE001 - whoever asks who this is still gets that answer
        logger.warning("the list of hidden names cannot be used: %s", type(exc).__name__)
        return None


def compared(key: str, nonce: str, theirs: Optional[str]) -> Optional[str]:
    """:data:`SAME` or :data:`OTHER` for what a hub ``said``; None when one of the two says nothing."""
    if not theirs:
        return None
    ours = said(key, nonce)
    if ours is None:
        return None
    return SAME if hmac.compare_digest(ours.encode(), theirs.encode()) else OTHER
