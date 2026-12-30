"""Memory that a process frees must not reach an index file of a palace it writes later."""

import ast
import contextlib
import ctypes
import os
import re
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from _index_memory import GLIBC, fills

import mempalace
from mempalace import _freed_memory

PACKAGE = Path(mempalace.__file__).resolve().parent
ROOT = PACKAGE.parent
BRIDGE = ROOT / "plugins/mempalace/sidecars/palace/bridge.py"
needs_glibc = pytest.mark.skipif(not GLIBC, reason="only glibc can overwrite freed memory")


def _child(tmp_path, code, **env):
    """What a new process that runs ``code`` prints on its last line."""
    # PYTHONPATH would do for the first import only: the package takes it out of sys.path.
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r})\n{code}"
    environ = {k: v for k, v in os.environ.items() if not k.startswith(("MEMPALACE_", "MALLOC_"))}
    environ |= {"HOME": str(tmp_path), "MEMPALACE_CONFIG_DIR": str(tmp_path / "config"), **env}
    done = subprocess.run(
        [sys.executable, "-c", code],
        **{"env": environ, "cwd": tmp_path, "stdin": subprocess.DEVNULL, "timeout": 120},
        **{"capture_output": True, "text": True},
    )
    lines = done.stdout.splitlines()
    assert lines, done.stderr[-2000:]
    return lines[-1]


# ── What it is for ──────────────────────────────────────────────────────

_A_PALACE_AFTER_OLD_TEXT = """
import contextlib, ctypes
from pathlib import Path
from mempalace import _freed_memory
from mempalace.palace import _DEFAULT_BACKEND, get_collection
from mempalace.repair import _close_chroma_handles

libc = ctypes.CDLL(None)
libc.malloc.restype, libc.malloc.argtypes = ctypes.c_void_p, [ctypes.c_size_t]
libc.free.argtypes = [ctypes.c_void_p]
MARK = b"palimpsest quay "


def write(name):
    col = get_collection(name, create=True)
    row = {"wing": "w", "room": "r"}
    col.add(ids=["a"], documents=["marigold"], metadatas=[row], embeddings=[[0.1] * 384])
    _close_chroma_handles(name, backend=_DEFAULT_BACKEND)
    return [p for p in Path(name).rglob("*") if p.is_file()]


def free_old_text(size):
    for _ in range(2):
        blocks = [libc.malloc(size) for _ in range(6)]
        for block in blocks:
            ctypes.memmove(block, MARK * (size // len(MARK)), size // len(MARK) * len(MARK))
        for block in blocks:
            libc.free(block)


if WAY != "off":
    assert _freed_memory.overwrite_freed_memory()
index = next(p for p in write("first") if p.name == "data_level0.bin").stat().st_size
for n in range(1, PALACES + 1):
    paused = _freed_memory.paused_for(["a", "b"]) if WAY == "paused" else contextlib.nullcontext()
    with paused:
        free_old_text(index)
    if any(b"palimpsest" in p.read_bytes() for p in write(f"palace{n}")):
        print(f"old text in palace {n}")
        break
else:
    print("none")
"""

# Without the setting the first palaces of a process are often clean, up to nine on a busy machine,
# and then nearly each of the next ten holds old text. So the other two ways write that many too.
_PALACES = {"off": 60, "on": 20, "paused": 20}


@needs_glibc
@pytest.mark.parametrize("way", ["off", "on", "paused"])
def test_an_index_file_holds_no_old_text_of_the_process(tmp_path, way):
    """``paused``: the text was freed while a model ran, so it was not overwritten at that time."""
    # One arena, so that the threads of ChromaDB get the blocks that this one freed.
    given = f"WAY, PALACES = {way!r}, {_PALACES[way]}\n"
    found = _child(tmp_path, given + _A_PALACE_AFTER_OLD_TEXT, MALLOC_ARENA_MAX="1")
    if way == "off":
        assert found != "none", "nothing leaks without it, so the two other ways prove nothing"
    else:
        assert found == "none"


# ── Where it is turned on ───────────────────────────────────────────────


def _module(name, *args):
    return (
        f"import runpy; sys.argv = {['x', *args]!r}\n"
        f"runpy.run_module({name!r}, run_name='__main__', alter_sys=True)"
    )


ENTRY_POINTS = {
    "cli/__main__.py": _module("mempalace.cli", "--version"),
    "__main__.py": _module("mempalace", "--version"),
    "mcp_server/__main__.py": _module("mempalace.mcp_server", "--help"),
    "mcp_light_server.py": _module("mempalace.mcp_light_server", "--help"),
    "daemon.py": _module("mempalace.daemon", "--help"),
    "repair.py": _module("mempalace.repair", "--help"),
    "closet_llm.py": _module("mempalace.closet_llm", "--help"),
    "diary_ingest.py": _module("mempalace.diary_ingest", "--help"),
    "layers.py": _module("mempalace.layers"),
    # The console scripts, by the function that pyproject.toml names.
    "cli.main": "from mempalace.cli import main; sys.argv = ['x', '--version']; main()",
    "mcp_light_server.main": (
        "from mempalace.mcp_light_server import main; sys.argv = ['x', '--help']; main()"
    ),
    # Behind a hub the full server is not started; without it this process opens the palace.
    "mcp_proxy.main": (
        "from mempalace import mcp_proxy\n"
        "mcp_proxy.HubClient.discover = classmethod(lambda cls, palace: object())\n"
        "mcp_proxy._run_proxy_loop = lambda *args: None\n"
        "sys.argv = ['mempalace-mcp']; mcp_proxy.main()"
    ),
    "hooks_cli.run_detached_diary_checkpoint": (
        "from mempalace.hooks_cli import run_detached_diary_checkpoint\n"
        "run_detached_diary_checkpoint('/no/such/file')"
    ),
    "bridge.py": f"import runpy; runpy.run_path({str(BRIDGE)!r}, run_name='__main__')",
}

# What can be run and writes no index file.
NO_PALACE = {
    "integrity_check._child_main",  # it repairs the full-text index, with sqlite3 alone
    *("_mine_exit_watchdog.py", "dialect.py", "entity_detector.py", "fact_checker.py"),
    *("general_extractor.py", "normalize.py", "project_scanner.py", "split_mega_files.py"),
}

_SAY_AT_EXIT = """
import atexit, os
from tests._index_memory import fills
def say():
    sys.__stdout__.flush()
    os.write(OUT, f"\\n{fills()} {'MALLOC_PERTURB_' in os.environ}\\n".encode())
OUT = os.dup(1)
atexit.register(say)
"""


@needs_glibc
@pytest.mark.parametrize("entry", list(ENTRY_POINTS))
def test_an_entry_point_turns_it_on_for_itself_only(tmp_path, entry):
    # Not through the environment, which each program started from here would inherit.
    assert _child(tmp_path, _SAY_AT_EXIT + ENTRY_POINTS[entry]) == "True False"


@needs_glibc
def test_importing_the_package_leaves_the_memory_of_the_host_alone(tmp_path):
    names = "cli mcp_proxy mcp_light_server mcp_server daemon hooks_cli searcher repair layers"
    imports = "".join(f"import mempalace.{name}\n" for name in [*names.split(), "backends.chroma"])
    code = f"{_SAY_AT_EXIT}{imports}import mempalace.integrations.hermes"
    assert _child(tmp_path, code) == "False False"


def _run_as_a_module(path):
    return path.name == "__main__.py" or re.search(
        r"^if __name__ == .__main__.:", path.read_text("utf-8"), re.M
    )


def _run_by_a_child(source):
    """``module.function`` of each program for ``python -c`` that calls one of the package."""
    tree = ast.parse(source)
    said = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}  # docstrings
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in said:
            call = r"from mempalace\.([\w.]+) import (\w+)\b.*\b\2\("
            yield from (".".join(found) for found in re.findall(call, node.value, re.S))


def test_everything_that_can_be_run_is_known_here():
    """A new one goes to ``ENTRY_POINTS``, or to ``NO_PALACE`` if it writes no index file."""
    paths = list(PACKAGE.rglob("*.py"))
    can_run = {p.relative_to(PACKAGE).as_posix() for p in paths if _run_as_a_module(p)}
    can_run |= {name for p in paths for name in _run_by_a_child(p.read_text("utf-8"))}
    settings = (ROOT / "pyproject.toml").read_text("utf-8")
    lines = settings.split("\n[project.scripts]\n", 1)[1].split("\n[", 1)[0].split("\n")
    scripts = [re.fullmatch(r'[\w-]+ = "mempalace\.([\w.]+):(\w+)"', x) for x in lines if x]
    can_run |= {".".join(script.groups()) for script in scripts}
    assert can_run | {"bridge.py"} == set(ENTRY_POINTS) | NO_PALACE


# ── Whether it works is tried, not assumed ──────────────────────────────


@pytest.fixture
def fresh(monkeypatch):
    """The module as in a process that has not called it, over a C library that a test gives."""
    monkeypatch.setattr(_freed_memory, "_works", None)
    monkeypatch.setattr(_freed_memory, "_libc", None)

    def with_library(library):
        calls = []

        def load(name):
            calls.append(name)
            if isinstance(library, Exception):
                raise library
            return library

        monkeypatch.setattr(ctypes, "CDLL", load)
        return calls

    return with_library


class _Library:
    """A C library whose ``malloc`` returns ``block``, and which remembers what it was asked."""

    def __init__(self, block):
        self.buffer = ctypes.create_string_buffer(block, len(block))
        self.asked = []
        self.malloc = self._function(lambda size: ctypes.addressof(self.buffer))
        self.mallopt = self._function(lambda *args: self.asked.append(args) or 1)
        self.free = self._function(lambda block: self.asked.append("free"))

    @staticmethod
    def _function(call):
        def function(*args):
            return call(*args)

        return function


@pytest.mark.parametrize(
    "library",
    [
        *(OSError("no such library"), TypeError("Windows"), SimpleNamespace(malloc=None)),
        *(_Library(b"\0" * 65536), _Library(b"\xa5" * 65535 + b"\0")),
    ],
    ids=["cannot load", "windows", "no mallopt", "ignored", "part of a block"],
)
def test_where_it_does_not_work_it_says_so_and_does_nothing_more(fresh, library):
    """Another allocator in front of glibc's leaves ``mallopt`` in place, and it returns 1."""
    loads = fresh(library)
    assert _freed_memory.overwrite_freed_memory() is False
    assert _freed_memory.overwrite_freed_memory() is False
    assert len(loads) == 1
    assert _freed_memory.status_line().startswith("Freed memory: not overwritten")
    asked = list(getattr(library, "asked", []))
    if asked:
        assert asked[-1] == (-6, 0)
    with _freed_memory.paused_for(["a", "b"]):
        pass
    assert getattr(library, "asked", []) == asked


def test_it_is_tried_once_and_then_stays_on(fresh):
    library = _Library(b"\xa5" * 65536)
    loads = fresh(library)
    assert _freed_memory.status_line().startswith("Freed memory: not overwritten")
    assert _freed_memory.overwrite_freed_memory() is True
    assert _freed_memory.overwrite_freed_memory() is True
    assert len(loads) == 1
    # Memory handed out then reads as zeros, as fresh memory does.
    assert library.asked == [(-6, 0x5A), "free", (-6, 0xFF)]
    assert _freed_memory.status_line().startswith("Freed memory: overwritten")


# ── Paused while a model runs ───────────────────────────────────────────


@needs_glibc
def test_a_pause_ends_with_its_block():
    assert _freed_memory.overwrite_freed_memory() and fills()
    with _freed_memory.paused_for(["a", "b"]):
        assert not fills()
    assert fills()
    with contextlib.suppress(KeyboardInterrupt), _freed_memory.paused_for(["a", "b"]):
        raise KeyboardInterrupt
    assert fills()


@needs_glibc
@pytest.mark.parametrize("texts", [[], ["a query"]])
def test_there_is_no_pause_for_one_text(texts):
    """A server embeds each query alone while another thread may write a palace."""
    assert _freed_memory.overwrite_freed_memory()
    with _freed_memory.paused_for(texts):
        assert fills()


@needs_glibc
def test_of_two_pauses_the_last_one_counts():
    assert _freed_memory.overwrite_freed_memory()
    inside, leave = threading.Event(), threading.Event()

    def other():
        with _freed_memory.paused_for(["a", "b"]):
            inside.set()
            leave.wait(30)

    thread = threading.Thread(target=other)
    with _freed_memory.paused_for(["a", "b"]):
        thread.start()
        assert inside.wait(30)
    assert not fills()
    leave.set()
    thread.join(30)
    assert fills()


def _minilm(monkeypatch, seen):
    from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

    from mempalace import embedding

    def forward(self, documents, batch_size=32):
        seen.append(fills())
        return [[0.0]] * len(documents)

    monkeypatch.setattr(ONNXMiniLM_L6_V2, "_forward", forward)
    return embedding._build_ef_class()(preferred_providers=["CPUExecutionProvider"])._forward


def _embeddinggemma(monkeypatch, seen):
    np = pytest.importorskip("numpy")
    from mempalace import embedding

    def forward(session, tokenizer, output_idx, np_, texts):
        seen.append(fills())
        return np.ones((len(texts), 4), dtype=np.float32)

    monkeypatch.setattr(embedding, "_embeddinggemma_forward", forward)
    model = embedding.EmbeddinggemmaONNX()
    monkeypatch.setattr(model, "_lazy_load", lambda: setattr(model, "_np", np))
    return model


def _embeddinggemma2(monkeypatch, seen):
    np = pytest.importorskip("numpy")
    from mempalace.embeddinggemma2 import EmbeddingGemma2EmbeddingFunction

    def encode(texts, **kwargs):
        seen.append(fills())
        return np.ones((len(texts), 768), dtype=np.float32)

    model = EmbeddingGemma2EmbeddingFunction(device="cpu")
    model._model, model._resolved_device = SimpleNamespace(encode=encode), "cpu"
    monkeypatch.setattr(model, "_load_and_check", lambda: None)
    return model


@needs_glibc
@pytest.mark.parametrize("model", [_minilm, _embeddinggemma, _embeddinggemma2])
def test_a_model_embeds_a_batch_with_the_fill_paused(monkeypatch, model):
    """Each tensor is a block of its own, so filling them made a mine take half as long again."""
    assert _freed_memory.overwrite_freed_memory()
    seen = []
    embed = model(monkeypatch, seen)
    assert len(embed(["one", "two"])) == 2
    assert len(embed(["a query"])) == 1
    assert seen == [False, True] and fills()
