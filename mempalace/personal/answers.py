"""What a model said of stored text, with the real words in it.

A model reads stand-ins, and some of what it answers is stored: a line of a closet, a fact, what
belongs in a room. So each stand-in in it gets back what was stored where the model read it
(:mod:`mempalace.personal.before`), and one of no such place the words of the list. What can be stored
only with a stand-in in it is not stored: a closet is searched by the name.

An answer says which fact or room it is about by its number, for two names can be shown the same.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional, Sequence

from . import rules
from .before import Before
from .mask import Mask
from .reveal import Arguments
from .spans import HOME, NotOpened

# A model can leave the brackets out.
_BARE = re.compile(rf"(?<![\w\[]){rules.WITHOUT_BRACKETS}(?![\w\]])")


class Answers:
    """Opens what was said of ``read``, the texts as they are stored."""

    def __init__(self, mask: Mask, read: Sequence[str]):
        self._mask, self._read = mask, read
        self._before: Optional[Before] = None

    def __call__(self, said: str, length: Optional[int] = None) -> Optional[str]:
        """``said`` with the real words, or its first ``length`` characters, and fewer where a name
        would be cut; None where a stand-in cannot be put back. One that was stored as it is stays."""
        bare = {word for word in _BARE.findall(said) if self._mask.form(word) is not None}
        out = said
        if bare or "[" in said or HOME in said:
            if self._before is None:
                self._before = Before(self._mask, *self._read)
            bare.difference_update(_BARE.findall(self._before.shown))  # these are in the text
            said = _BARE.sub(lambda m: f"[{m[0]}]" if m[0] in bare else m[0], said)
            way = Arguments({}, writes=True, mask=self._mask, in_a_drawer=False)
            try:
                out = way.put_in(said, self._before)
            except NotOpened:
                return None
            stored = {mark.shown for mark in self._before.marks if not mark.is_hidden}
            if not way.kept.keys() <= stored:
                return None
        if length is None or len(out) <= length:
            return out
        for hit in self._mask.found(out, names=False):
            if hit.start < length < hit.end:
                length = hit.start
        return out[:length].rstrip()


_BETWEEN_WORDS = r"[\W_]*"


def called_by(name: str, stand_ins: Iterable[str]) -> Optional[str]:
    """Which of these ``stand_ins`` a model called something by, if any: a name that is to be in
    small letters with a "-" between the words is ``person-1-notes`` for one of ``[PERSON_1]``."""
    for stand_in in stand_ins:
        words = _BETWEEN_WORDS.join(re.findall(r"[^\W_]+", stand_in))
        if re.search(rf"(?i)(?<![^\W_]){words}(?![0-9])", name):
            return stand_in
    return None
