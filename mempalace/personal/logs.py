"""What a server writes in its log, with the user's own data hidden.

A server works with the real words and says what it did with them. Whoever started it keeps that in a
file, and a line of it is what goes into a report of a bug. So a line of a log is read as one that a
command prints is, by the list as it is at that moment and with what the call put back.

What MemPalace sets up as a handler has a :class:`Formatter`. All else that reaches the stderr of a
server, of a library or of Python itself, passes a :class:`Stream`. An application that loads the
server keeps its own handlers, and they get the records as they are.
"""

from __future__ import annotations

import logging
import sys
import threading

from .terminal import Screen

_own = threading.local()


class _NotShown(Exception):
    """Why a line is left out. Holds no name."""


def _hidden(text: str) -> str:
    """``text`` as an agent would see it, while names are hidden."""
    from .. import redact_gates
    from ..redact import PersonalListUnavailable, why_unavailable

    reading = getattr(_own, "reading", None)
    if reading:
        # The settings or the list are being read for another line, and this is what is said of them.
        return reading(text)
    _own.reading = _as_it_is
    try:
        if not redact_gates.personal_enabled():
            return text
        _own.reading = _without_a_list
        return redact_gates.personal_line(text)
    except PersonalListUnavailable as exc:
        raise _NotShown(why_unavailable(exc)) from None
    except Exception as exc:  # a log that fails would print the record itself
        raise _NotShown(f"it could not be read for names ({type(exc).__name__})") from None
    finally:
        _own.reading = None


def _as_it_is(text: str) -> str:
    return text


def _without_a_list(text: str) -> str:
    from .mask import without_a_list

    return without_a_list().text(text, said=True)


class Formatter(logging.Formatter):
    """A formatter that hides names in the whole of an entry, its traceback too."""

    def format(self, record: logging.LogRecord) -> str:
        try:
            return _hidden(super().format(record))
        except _NotShown as exc:
            said = {"msg": f"(not shown: {exc})", "args": None}
            bare = {"exc_info": None, "exc_text": None, "stack_info": None}
            return super().format(logging.makeLogRecord({**record.__dict__, **said, **bare}))


class Stream(Screen):
    """What a process writes to one of its streams, a line at a time, from any thread."""

    def __init__(self, out):
        super().__init__(out, None)
        self._lock = threading.RLock()

    def write(self, text: str) -> int:
        with self._lock:
            return super().write(text)

    def flush(self) -> None:
        with self._lock:
            super().flush()

    def _give(self) -> None:
        text = "".join(self._held)
        self._held.clear()
        if text:
            try:
                text = _hidden(text)
            except _NotShown as exc:
                text = f"(not shown: {exc})\n"
            self._out.write(text)


def hide(*names: str) -> None:
    """From now on hide names in what this process writes to these streams of :mod:`sys`, for a
    process that is a server and nothing else."""
    for name in names:
        out = getattr(sys, name)
        if out is not None and not isinstance(out, Stream):
            setattr(sys, name, Stream(out))
