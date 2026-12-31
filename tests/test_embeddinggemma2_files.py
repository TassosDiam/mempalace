"""Which files ``embeddinggemma2`` is loaded from, and where they come from.

The model is 1.5 GB and its libraries are an extra, so the files here are a few bytes, the published
SHA-256 are set to theirs, and a stand-in takes the place of ``SentenceTransformer``.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_model_hub import open_download_of
from test_egress import settings  # noqa: F401

from mempalace import _net, egress, embedding, embeddinggemma2
from mempalace.embeddinggemma2 import (
    DEFAULT_REVISION,
    MODEL_ID,
    EmbeddingGemma2EmbeddingFunction,
)

_NAMES = [
    "1_Pooling/config.json",
    "2_Normalize/config.json",
    "README.md",
    "chat_template.jinja",
    "config.json",
    "config_sentence_transformers.json",
    "model.safetensors",
    "modules.json",
    "preprocessor_config.json",
    "processor_config.json",
    "sentence_bert_config.json",
    "tokenizer.json",
    "tokenizer.model",
    "tokenizer_config.json",
]
_STRICT = ["local-only", "deny"]
_OTHER = "b" * 40


@pytest.fixture
def hub(monkeypatch, tmp_path):
    """An empty cache of the Hub library, a server that has the published files, and the library
    that loads the model."""
    from huggingface_hub import constants

    cache = tmp_path / "hub"
    given = {name: name.encode() for name in _NAMES}
    asked, loaded = [], []

    def folder(revision=DEFAULT_REVISION):
        return cache / ("models--" + MODEL_ID.replace("/", "--")) / "snapshots" / revision

    def put(name, content=None, revision=DEFAULT_REVISION):
        path = folder(revision) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode() if content is None else content)
        return path

    def load(model, **options):
        loaded.append((model, options))
        return SimpleNamespace(max_seq_length=None)

    monkeypatch.setattr(constants, "HF_HUB_CACHE", str(cache))
    monkeypatch.setattr(_net, "open_download", open_download_of(given, asked))
    monkeypatch.setattr(embedding, "_not_given", {})
    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", False)
    monkeypatch.setattr(egress, "_own_process", True)
    monkeypatch.setenv("HF_HUB_OFFLINE", "0")
    monkeypatch.delenv("HF_ENDPOINT", raising=False)
    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace(float32="float32"))
    monkeypatch.setitem(
        sys.modules, "sentence_transformers", SimpleNamespace(SentenceTransformer=load)
    )
    monkeypatch.setattr(
        embeddinggemma2,
        "_SHA256",
        {name: hashlib.sha256(name.encode()).hexdigest() for name in _NAMES},
    )
    return SimpleNamespace(
        cache=cache, folder=folder, put=put, given=given, asked=asked, loaded=loaded
    )


def _load(revision=None):
    return EmbeddingGemma2EmbeddingFunction(device="cpu", revision=revision)._load_model_for("cpu")


def _refusal(revision=None):
    with pytest.raises(embedding.EmbeddingModelFileError) as raised:
        _load(revision)
    return str(raised.value), raised.value.remedy


def test_the_published_files_are_all_listed():
    assert sorted(embeddinggemma2._SHA256) == _NAMES
    for sha256 in embeddinggemma2._SHA256.values():
        assert len(sha256) == 64 and set(sha256) <= set("0123456789abcdef")


# ── The download ─────────────────────────────────────────────────────────


def test_a_missing_model_is_downloaded_first_and_loaded_from_the_disk(settings, hub, caplog):  # noqa: F811
    settings(egress_policy="ask")
    _load()
    assert sorted(asked.name for asked in hub.asked) == _NAMES
    assert {(asked.repo, asked.revision) for asked in hub.asked} == {(MODEL_ID, DEFAULT_REVISION)}
    ((folder, options),) = hub.loaded
    assert folder == str(hub.folder())
    assert options["local_files_only"] is True and "revision" not in options
    (said,) = [r.getMessage() for r in caplog.records]
    assert "embeddinggemma2 is not on this machine yet" in said
    assert "Downloading it (about 1.5 GB) from https://huggingface.co. No text" in said


def test_only_the_listed_files_are_downloaded(settings, hub):  # noqa: F811
    """A mirror can offer one more that the libraries look for."""
    settings(egress_policy="ask")
    hub.given["adapter_config.json"] = b"{}"
    _load()
    found = [
        p.relative_to(hub.folder()).as_posix() for p in hub.folder().rglob("*.*") if p.is_file()
    ]
    assert sorted(found) == _NAMES


@pytest.mark.parametrize("name", _NAMES)
def test_only_what_is_missing_is_downloaded(settings, hub, name):  # noqa: F811
    settings(egress_policy="ask")
    for other in _NAMES:
        if other != name:
            hub.put(other)
    assert embedding.download_needed("embeddinggemma2").size == "about 1.5 GB"
    _load()
    assert [asked.name for asked in hub.asked] == [name] and len(hub.loaded) == 1


def test_a_file_that_the_library_recorded_as_missing_is_missing(settings, hub):  # noqa: F811
    """It does so when a server did not have it once."""
    for name in _NAMES[1:]:
        hub.put(name)
    recorded = hub.folder().parents[1] / ".no_exist" / DEFAULT_REVISION / _NAMES[0]
    recorded.parent.mkdir(parents=True)
    recorded.touch()
    assert embedding.download_needed("embeddinggemma2") is not None
    settings(egress_policy="deny")
    with pytest.raises(embedding.EmbeddingRefused, match="download of"):
        _load()


@pytest.mark.parametrize("level", egress.LEVELS)
def test_a_model_on_the_disk_asks_nobody(settings, hub, caplog, level):  # noqa: F811
    settings(egress_policy=level)
    for name in _NAMES:
        hub.put(name)
    assert embedding.download_needed("embeddinggemma2") is None
    _load()
    assert hub.asked == [] and not caplog.records
    ((folder, options),) = hub.loaded
    assert folder == str(hub.folder()) and options["local_files_only"] is True


@pytest.mark.parametrize("name", _NAMES)
@pytest.mark.parametrize("level", _STRICT)
def test_a_model_that_is_not_all_there_is_not_downloaded_in_a_strict_level(
    settings,  # noqa: F811
    hub,
    level,
    name,
):
    settings(egress_policy=level)
    for other in _NAMES:
        if other != name:
            hub.put(other)
    with pytest.raises(embedding.EmbeddingRefused, match="download of .* embeddinggemma2 ") as said:
        _load()
    assert not isinstance(said.value, embedding.EmbeddingModelFileError)
    assert str(hub.folder().parents[1]) in said.value.remedy
    assert hub.asked == hub.loaded == []


def test_a_file_that_the_server_does_not_have_is_named(settings, hub, monkeypatch):  # noqa: F811
    settings(egress_policy="ask")
    del hub.given["1_Pooling/config.json"], hub.given["tokenizer.json"]
    said, remedy = _refusal()
    assert said.startswith("Refused: 1_Pooling/config.json of the embedding model embeddinggemma2 ")
    assert "is not among the files that the server has" in said
    assert "Copy it from a machine that has the published model" in remedy
    assert str(hub.folder()) in remedy and "https://huggingface.co" in remedy
    monkeypatch.setenv("HF_ENDPOINT", "https://bob:letmein@mirror.example.com/hf")
    assert "HF_ENDPOINT (https://mirror.example.com)" in _refusal()[1]
    assert hub.loaded == []


def test_a_revision_without_one_of_the_files_is_told_which_one_has_them(settings, hub):  # noqa: F811
    settings(egress_policy="ask")
    del hub.given["1_Pooling/config.json"]
    said, remedy = _refusal(_OTHER)
    assert said.startswith("Refused: 1_Pooling/config.json of")
    assert remedy == (
        f"MemPalace knows the files of revision {DEFAULT_REVISION}, which it takes without "
        "embeddinggemma2_revision."
    )


# ── The check ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("level", egress.LEVELS)
@pytest.mark.parametrize("name", _NAMES)
def test_another_file_is_refused_before_anything_reads_it(settings, hub, level, name):  # noqa: F811
    """The small ones too: they say how the vectors are made."""
    settings(egress_policy=level)
    for other in _NAMES:
        hub.put(other)
    changed = hub.put(name, b"other")
    for _ in range(2):
        said, remedy = _refusal()
    assert said.startswith(f"Refused: {name} of the embedding model embeddinggemma2 ")
    assert "is not the published file" in said and "Nothing was embedded" in said
    # It also reaches an agent, and the folder names the user.
    assert str(hub.cache) not in said and str(changed) in remedy
    assert changed.read_bytes() == b"other"
    assert hub.asked == hub.loaded == []


def test_what_a_mirror_gave_is_checked_before_it_is_kept(settings, hub, monkeypatch):  # noqa: F811
    settings(egress_policy="ask")
    monkeypatch.setenv("HF_ENDPOINT", "https://bob:letmein@mirror.example.com/hf")
    hub.given["modules.json"] = b"[]"
    said, remedy = _refusal()
    assert "modules.json of" in said and "mirror" not in said
    assert "HF_ENDPOINT (https://mirror.example.com)" in remedy and "letmein" not in remedy
    assert "Remove" not in remedy
    assert hub.loaded == [] and not (hub.folder() / "modules.json").exists()


def test_the_file_at_the_end_of_a_link_is_not_named(settings, hub):  # noqa: F811
    """A server chose where the link leads, and that can be a file of the user. Without the link,
    the file is downloaded to its place."""
    settings(egress_policy="ask")
    for name in _NAMES:
        hub.put(name)
    link, blob = hub.folder() / "config.json", hub.cache / "blobs" / "00"
    blob.parent.mkdir()
    blob.write_bytes(b"other")
    link.unlink()
    try:
        link.symlink_to(blob)
    except (OSError, NotImplementedError) as exc:  # Windows without the privilege
        pytest.skip(f"no symlinks here: {exc}")
    said, remedy = _refusal()
    assert f"Remove {link}, then run this again to download" in remedy
    assert str(blob) not in said + remedy
    link.unlink()
    _load()
    assert [asked.name for asked in hub.asked] == ["config.json"]
    assert blob.read_bytes() == b"other" and not link.is_symlink()


@pytest.mark.parametrize("name", ["adapter_config.json", "3_Dense/config.json"])
def test_a_file_that_was_not_published_is_refused(settings, hub, name):  # noqa: F811
    """An older download can have brought it, and the libraries take some of them by their name."""
    settings(egress_policy="deny")
    for published in _NAMES:
        hub.put(published)
    hub.put(".gitattributes")  # published, and of no use to a loader
    hub.put("1_Pooling/.DS_Store")
    hub.put(".cache/huggingface/config.json")
    _load()
    hub.put(name)
    said, remedy = _refusal()
    assert "embeddinggemma2 holds a file that is not one of the published ones" in said
    # Whoever put it there chose its name, and this text reaches an agent.
    assert name not in said and str(hub.cache) not in said
    assert remedy == f'Remove the file "{name}" from {hub.folder()}, then run this again.'
    assert len(hub.loaded) == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows has no file with such a name")
def test_a_name_that_was_not_published_cannot_write_to_the_terminal(settings, hub):  # noqa: F811
    settings(egress_policy="deny")
    for published in _NAMES:
        hub.put(published)
    hub.put("a\x1b[2J\n\u202eb.json")
    said, remedy = _refusal()
    assert '"a?[2J??b.json"' in remedy and remedy.isprintable() and said.isprintable()


def test_a_folder_with_the_name_of_the_model_is_not_taken_for_it(
    settings,  # noqa: F811
    hub,
    tmp_path,
    monkeypatch,
):
    """The name of the repository is a relative path too, and a mine runs inside a project."""
    from huggingface_hub import constants

    settings(egress_policy="deny")
    for name in _NAMES:
        hub.put(name)
    (tmp_path / MODEL_ID).mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    # As the library has it when HF_HOME is relative.
    monkeypatch.setattr(constants, "HF_HUB_CACHE", "hub")
    _load()
    ((folder, _options),) = hub.loaded
    assert os.path.isabs(folder) and Path(folder).samefile(hub.folder())


def test_a_program_that_has_the_hub_library_online_is_told_so(settings, hub, monkeypatch):  # noqa: F811
    """One that uses MemPalace as a library has its own network, and that is for it to say."""
    from huggingface_hub import constants

    monkeypatch.setattr(egress, "_own_process", False)
    for name in _NAMES:
        hub.put(name)
    settings(egress_policy="deny")
    with pytest.raises(embedding.EmbeddingRefused, match="online") as raised:
        _load()
    assert "HF_HUB_OFFLINE=1" in raised.value.remedy and hub.loaded == []
    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", True)
    _load()
    assert len(hub.loaded) == 1


@pytest.mark.parametrize("level", egress.LEVELS)
def test_the_hub_library_goes_offline_in_a_strict_level_alone(settings, hub, level):  # noqa: F811
    """For the whole process, which in "ask" may have another model to download."""
    from huggingface_hub import constants

    settings(egress_policy=level)
    for name in _NAMES:
        hub.put(name)
    _load()
    assert constants.HF_HUB_OFFLINE is (level != "ask")
    assert os.environ["HF_HUB_OFFLINE"] == ("0" if level == "ask" else "1")


# ── Another revision ─────────────────────────────────────────────────────


def test_the_files_of_another_revision_are_not_checked_and_that_is_said(settings, hub, caplog):  # noqa: F811
    settings(egress_policy="ask")
    hub.given["config.json"] = b"of another revision"
    for _ in range(2):
        _load(_OTHER)
    assert sorted(asked.name for asked in hub.asked) == _NAMES
    assert {asked.revision for asked in hub.asked} == {_OTHER}
    assert [folder for folder, _options in hub.loaded] == [str(hub.folder(_OTHER))] * 2
    download, unchecked = [r.getMessage() for r in caplog.records]
    assert "Downloading" in download
    assert _OTHER in unchecked and "are not checked" in unchecked
    # The pinned one is another folder, and it is checked.
    assert "config.json of" in _refusal()[0]


def test_the_download_of_another_revision_is_said_when_the_pinned_one_is_there(
    settings,  # noqa: F811
    hub,
    caplog,
):
    settings(egress_policy="ask")
    for name in _NAMES:
        hub.put(name)
    _load(_OTHER)
    assert "Downloading it" in caplog.records[0].getMessage()


@pytest.mark.parametrize("level", _STRICT)
def test_another_revision_that_is_not_there_is_refused_in_a_strict_level(settings, hub, level):  # noqa: F811
    settings(egress_policy=level)
    for name in _NAMES:
        hub.put(name)
    with pytest.raises(embedding.EmbeddingRefused, match="download of"):
        _load(_OTHER)
    assert hub.asked == hub.loaded == []
