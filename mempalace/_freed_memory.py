"""Overwrite the memory a MemPalace process frees, so that old text cannot reach an index file.

ChromaDB saves an HNSW index with its unused part as it found it in memory. There it can hold what the
process freed before, such as text of a palace that it had open earlier, and nothing that redacts text
sees it. glibc can fill every block that it hands out or takes back (``M_PERTURB``), and then there is
nothing left to save.

The setting covers the whole process. So it is turned on by the entry points of MemPalace only, before
they open a palace. ``import mempalace`` does not touch the memory of the application that hosts it.
It is a call and not the variable ``MALLOC_PERTURB_``, which every program started from here would
inherit.

Not covered: blocks of up to about 1 KB, which glibc keeps apart and does not fill, memory that was
freed before the call, and macOS, Windows and musl, which have no such setting.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator, Sized

_M_PERTURB = -6
# Freed memory gets this byte and memory handed out its complement: zeros, as fresh memory has.
_FILL = 0xFF
# To try it: its complement is not what a block holds by chance. The size is beyond the small ones.
_TRY = 0x5A
_TRY_SIZE = 65536

_lock = threading.Lock()
_works: bool | None = None  # None: not turned on
_libc = None
_pauses = 0


def overwrite_freed_memory() -> bool:
    """Turn it on for this process. Whether it works, which is tried once and not assumed."""
    global _works
    with _lock:
        if _works is None:
            try:
                _works = _turn_on()
            except Exception:  # no C library to ask, or none with this setting
                _works = False
        return _works


def _turn_on() -> bool:
    global _libc
    import ctypes

    _libc = ctypes.CDLL(None)
    _libc.malloc.restype, _libc.malloc.argtypes = ctypes.c_void_p, [ctypes.c_size_t]
    _libc.free.argtypes = [ctypes.c_void_p]
    # With another allocator loaded in front of glibc's, mallopt() returns 1 and changes nothing.
    _libc.mallopt(_M_PERTURB, _TRY)
    block = _libc.malloc(_TRY_SIZE)
    works = ctypes.string_at(block, _TRY_SIZE) == bytes([_TRY ^ 0xFF]) * _TRY_SIZE
    _libc.free(block)
    _libc.mallopt(_M_PERTURB, _FILL if works else 0)
    return works


@contextlib.contextmanager
def paused_for(texts: Sized) -> Iterator[None]:
    """No fill while a model embeds ``texts``, if they are several.

    Each tensor of a run is a block of its own, up to 100 MB, and filling them made a mine take half
    as long again. What a run frees is numbers and the texts of the palace being written. An index
    made after it still gets its memory filled, when that is handed out.

    One text, such as the query of a search, costs little, and a server embeds it while another
    thread may write.
    """
    if not _works or len(texts) < 2:
        yield
        return
    _count_pause(1)
    try:
        yield
    finally:
        _count_pause(-1)


def _count_pause(step: int) -> None:
    global _pauses
    with _lock:
        _pauses += step
        _libc.mallopt(_M_PERTURB, 0 if _pauses else _FILL)


def status_line() -> str:
    """For ``mempalace status``: whether it works in this process."""
    if _works:
        return "Freed memory: overwritten, so index files get no old text from it."
    return (
        "Freed memory: not overwritten, since that needs Linux and glibc's allocator. A process that"
        " opens several palaces can leave text of one in an index file of another."
    )
