"""What a command prints and a hook says, with the user's own data hidden.

A command shows stored text through :mod:`mempalace.redact_gates`, each value by its key. It also
prints the files it reads, the folders it works on, what it was given and what went wrong, and an
agent reads those too. So while names are hidden, all that a command prints passes here, a line at a
time, whichever command it is and whoever wrote the line.
"""

from __future__ import annotations

import contextlib
import sys
import traceback
from typing import TYPE_CHECKING, Any, Dict, Iterable, Iterator, List, Optional

if TYPE_CHECKING:
    from .mask import Mask

# ``personal`` prints to the user alone, and says so itself. What a hook says does not pass
# ``sys.stdout``, and is read by :func:`of_a_hook`.
_NOT_HERE = {"hook", "personal"}
# Without a list these say what is wrong with it, or that is said by what they start.
_RUN_WITH_NO_LIST = {"serve", "status", "wake-up"}
# The hooks start these, and a session that they do not keep can be gone before the list is back. So
# they go on, and print nothing. All others stop.
_KEEP_A_SESSION = {"mine", "sweep"}


class Screen:
    """A text stream that hides names in what is written to it. It keeps the start of a line until
    the rest of it comes, or a flush: ``print`` writes each of its arguments apart. With no mask it
    writes nothing."""

    def __init__(self, out, mask: "Optional[Mask]"):
        self._out, self._mask = out, mask
        self._held: List[str] = []

    def write(self, text: str) -> int:
        line_ends = text.rfind("\n") + 1
        if line_ends:
            self._held.append(text[:line_ends])
            self._give()
        if line_ends < len(text):
            self._held.append(text[line_ends:])
        return len(text)

    def writelines(self, lines: Iterable[str]) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        self._give()
        self._out.flush()

    @property
    def buffer(self):
        """For bytes that are to go as they are; whoever writes them has read them."""
        self.flush()
        return self._out.buffer

    def _give(self) -> None:
        text = "".join(self._held)
        self._held.clear()
        if text and self._mask is not None:
            self._out.write(self._mask.text(text, said=True))

    def __getattr__(self, name: str):
        return getattr(self._out, name)


def hide(command: str) -> None:
    """From now on hide names in what ``command`` prints, where they are to be hidden. Raises
    :class:`~mempalace.redact.PersonalListUnavailable` when it is not known which, for a command that
    would not say so itself: then it has done nothing yet."""
    if command in _NOT_HERE:
        return
    from .. import paths
    from ..redact import PersonalListUnavailable, why_unavailable
    from ..redact_gates import personal_enabled

    if not personal_enabled():
        return
    from .listed import Listed
    from .mask import Known, Mask, current

    mask: Optional[Mask]
    try:
        mask = current()
    except PersonalListUnavailable as exc:
        if command in _KEEP_A_SESSION:
            why = f"{why_unavailable(exc)}; the command goes on, and prints nothing more"
            print(f"mempalace: {why}", file=sys.stderr)
            mask = None
        elif command in _RUN_WITH_NO_LIST:
            mask = Mask(Known({}, Listed({}), paths.home_folders()))
        else:
            raise
    sys.stdout, sys.stderr = Screen(sys.stdout, mask), Screen(sys.stderr, mask)


def hide_alone() -> None:
    """:func:`hide` for a module that is run alone, until it ends."""
    from ..redact import SecretPatternsUnavailable, why_unavailable

    try:
        hide("python -m")
    except SecretPatternsUnavailable as exc:
        raise SystemExit(f"mempalace: {why_unavailable(exc)}; the command stopped there") from None


def of_a_hook(said: Dict[str, Any]) -> Dict[str, Any]:
    """What a hook tells its host, which can hand it to the model. It has the words a session was
    about, and the name of its wing."""
    from ..redact import PersonalListUnavailable, why_unavailable
    from ..redact_gates import personal_enabled

    if not said or not personal_enabled():
        return said
    from .mask import current

    try:
        mask = current()
    except PersonalListUnavailable as exc:
        return {"systemMessage": f"MemPalace: {why_unavailable(exc)}"}
    return {k: mask.text(v, said=True) if type(v) is str else v for k, v in said.items()}


@contextlib.contextmanager
def put_back() -> Iterator[None]:
    """Undo :func:`hide` at the end of the block. What ends the block is printed first, which Python
    would do after it."""
    streams = sys.stdout, sys.stderr
    try:
        yield
    except SystemExit as stopped:
        if not isinstance(sys.stderr, Screen) or stopped.code is None or type(stopped.code) is int:
            raise
        print(stopped.code, file=sys.stderr)
        raise SystemExit(1) from None
    except Exception:
        if not isinstance(sys.stderr, Screen):
            raise
        traceback.print_exc()
        raise SystemExit(1) from None
    finally:
        for stream in (sys.stdout, sys.stderr):
            if isinstance(stream, Screen):
                stream.flush()
        sys.stdout, sys.stderr = streams
