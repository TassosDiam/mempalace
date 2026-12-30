"""Importing mempalace turns the Hugging Face Hub library's telemetry off.

With it on, ``huggingface_hub`` asks the Hub for a list of known agents before
it looks at its cache, so a process whose model is already on the disk still
contacts ``huggingface.co``. Checked in a fresh interpreter, since the library
reads the variable when it is imported.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from mempalace import embedding

IMPORT_PROBE = (
    "import os, sys, mempalace; "
    "print(os.environ.get('HF_HUB_DISABLE_TELEMETRY'), 'huggingface_hub' in sys.modules)"
)

# Loads the embedder from a cached snapshot, with everything after the file
# lookup faked, and prints each name lookup and connection that was tried.
CACHED_LOAD_PROBE = """
import hashlib, sys

tried = []

def watch(event, args):
    if event in ("socket.getaddrinfo", "socket.connect"):
        tried.append(event)
        raise OSError("no network in this test")

from mempalace import embedding
import onnxruntime, tokenizers

class Output:
    name = "sentence_embedding"

class Session:
    def get_outputs(self):
        return [Output()]

class Tokenizer:
    def __getattr__(self, name):
        return lambda *args, **kwargs: None

class Tokenizers:
    from_file = staticmethod(lambda path: Tokenizer())

for name in embedding._EMBEDDINGGEMMA_SHA256:
    content = b"{}" if name == "tokenizer.json" else b"x"
    embedding._EMBEDDINGGEMMA_SHA256[name] = hashlib.sha256(content).hexdigest()
embedding._embeddinggemma_gather_patch = lambda path: None
embedding._new_embeddinggemma_session = lambda *args: Session()
tokenizers.Tokenizer = Tokenizers

sys.addaudithook(watch)
model = embedding.EmbeddinggemmaONNX()
model._lazy_load()
print("loaded", type(model._session).__name__, "tried", len(tried))
"""


def _run(code, **changes):
    """Run ``code`` with no Hugging Face setting but ``changes``."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("HF_") and k not in ("DISABLE_TELEMETRY", "DO_NOT_TRACK")
    }
    # The package under test, also when it is not the installed one.
    env["PYTHONPATH"] = str(Path(embedding.__file__).parents[1])
    env.update(changes)
    out = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120
    )
    assert out.returncode == 0, out.stderr
    return out.stdout.split()


@pytest.fixture
def cached_model(tmp_path):
    """A Hugging Face home that holds the three files, as a download leaves them."""
    repo = "models--" + embedding._EMBEDDINGGEMMA_REPO.replace("/", "--")
    snapshot = tmp_path / "hub" / repo / "snapshots" / embedding._EMBEDDINGGEMMA_REVISION
    (snapshot / "onnx").mkdir(parents=True)
    (snapshot / "tokenizer.json").write_text("{}")
    for name in (embedding._EMBEDDINGGEMMA_ONNX, embedding._EMBEDDINGGEMMA_ONNX + "_data"):
        (snapshot / "onnx" / name).write_bytes(b"x")
    return tmp_path


def test_import_disables_hub_telemetry_before_the_library_loads():
    value, loaded = _run(IMPORT_PROBE)
    assert value == "1"
    assert loaded == "False"  # set before anything imported huggingface_hub


def test_an_exported_value_wins():
    value, _ = _run(IMPORT_PROBE, HF_HUB_DISABLE_TELEMETRY="0")
    assert value == "0"


def test_a_cached_model_loads_without_any_connection(cached_model):
    result = _run(CACHED_LOAD_PROBE, HF_HOME=str(cached_model))
    assert result == ["loaded", "Session", "tried", "0"]
