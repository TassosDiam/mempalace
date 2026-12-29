"""What ChromaDB saves of this process's memory: is it overwritten, and which files can hold it."""

import ctypes
import platform
import sys
from pathlib import Path

from mempalace._freed_memory import overwrite_freed_memory

GLIBC = sys.platform.startswith("linux") and platform.libc_ver()[0] == "glibc"

# ChromaDB saves the unused part of these as it found it in memory.
_INDEX_FILES = ("data_level0.bin", "length.bin")


def fills() -> bool:
    """Whether glibc overwrites a block between two owners, seen from outside the package."""
    libc = ctypes.CDLL(None)
    libc.malloc.restype, libc.malloc.argtypes = ctypes.c_void_p, [ctypes.c_size_t]
    libc.free.argtypes = [ctypes.c_void_p]
    size, seen = 50_000, []
    for mark in (b"A", None):
        blocks = [libc.malloc(size) for _ in range(8)]
        for block in blocks:
            if mark:
                ctypes.memset(block, ord(mark), size)
            else:
                seen.append(ctypes.string_at(block, size))
        for block in blocks:
            libc.free(block)
    return not any(b"A" * 1000 in block for block in seen)


def written_files(*folders) -> list:
    """Every file under ``folders``. Where freed memory cannot be overwritten, less the index files
    of ChromaDB, which may hold the palace of an earlier test."""
    files = [p for folder in folders for p in Path(folder).rglob("*") if p.is_file()]
    return files if overwrite_freed_memory() else [p for p in files if p.name not in _INDEX_FILES]
