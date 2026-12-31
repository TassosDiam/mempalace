"""A file of the local ``embeddinggemma`` that is not the published one is never read as a model.

A download is checked before it is kept (``tests/test_model_download.py``). What was on this machine
before, or changed since, is checked here. The files are a few bytes, and the published SHA-256 are
set to theirs.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from types import SimpleNamespace

import pytest
from _fake_model_hub import open_download_of
from test_egress import settings  # noqa: F401
from test_embedding_model_fallback import (  # noqa: F401
    _ADD,
    _embedding_rows,
    _mcp_caller,
    unknown_model_palace,
)
from test_embeddinggemma import _FakeTokenizer, _make_fake_session

from mempalace import _model_files, _net, cli, egress, embedding, paths

np = pytest.importorskip("numpy")

_NAMES = ["onnx/model_quantized.onnx", "onnx/model_quantized.onnx_data", "tokenizer.json"]


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


# ── The check and its record ─────────────────────────────────────────────


@pytest.fixture
def folder(settings):  # noqa: F811
    """The config folder of an install that is in use."""
    return settings().parent


@pytest.fixture
def read(monkeypatch):
    """The paths that were read to their end."""
    seen, real = [], _model_files._sha256

    def sha256(path):
        seen.append(path)
        return real(path)

    monkeypatch.setattr(_model_files, "_sha256", sha256)
    return seen


def _link(target, link):
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:  # Windows without the privilege
        pytest.skip(f"no symlinks here: {exc}")


def test_a_file_that_was_checked_is_not_read_again(folder, read, tmp_path):
    big = tmp_path / "model"
    big.write_bytes(b"x" * (3 << 20) + b"end")
    small = tmp_path / "tokenizer.json"
    small.write_bytes(b"{}")
    files = {str(big): _sha256(big.read_bytes()), str(small): _sha256(b"{}")}
    for _ in range(3):
        assert _model_files.first_wrong(files) is None
    assert read == [str(big), str(small)]
    record = json.loads((folder / _model_files.FILENAME).read_text())
    assert sorted(record) == sorted(files)
    if os.name != "nt":
        assert (folder / _model_files.FILENAME).stat().st_mode & 0o777 == 0o600


def test_the_first_file_that_differs_is_named_and_not_recorded(folder, tmp_path):
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_bytes(b"good")
    bad.write_bytes(b"BAD!")
    files = {str(good): _sha256(b"good"), str(bad): _sha256(b"good")}
    for _ in range(2):
        assert _model_files.first_wrong(files)[0] == str(bad)
    assert bad.read_bytes() == b"BAD!"
    record = folder / _model_files.FILENAME
    assert not record.exists() or str(bad) not in json.loads(record.read_text())


def _put_back_the_time(path, before):
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def _rewrite_in_place(link, blob):
    before = blob.stat()
    blob.write_bytes(b"other")
    _put_back_the_time(blob, before)


def _replace(link, blob):
    before, other = blob.stat(), blob.with_name("new")
    other.write_bytes(b"other")
    _put_back_the_time(other, before)
    os.replace(other, blob)


def _lead_the_link_elsewhere(link, blob):
    other = blob.with_name("another")
    other.write_bytes(b"other")
    _put_back_the_time(other, blob.stat())
    link.unlink()
    link.symlink_to(other)


def _download_again(link, blob):
    other = blob.with_name("new")
    other.write_bytes(b"other")
    os.replace(other, blob)


@pytest.mark.skipif(os.name == "nt", reason="ctime is the time of creation there")
@pytest.mark.parametrize(
    "change", [_rewrite_in_place, _replace, _lead_the_link_elsewhere, _download_again]
)
def test_a_file_that_changed_is_read_again(folder, tmp_path, change):
    """Each has the size it had, and all but the last the time too."""
    blob, link = tmp_path / "blob", tmp_path / "model.onnx"
    blob.write_bytes(b"model")
    _link(blob, link)
    files = {str(link): _sha256(b"model")}
    assert _model_files.first_wrong(files) is None
    record = json.loads((folder / _model_files.FILENAME).read_text())
    assert list(record) == [os.path.realpath(blob)]
    change(link, blob)
    assert link.read_bytes() == b"other"
    assert _model_files.first_wrong(files)[0] == str(link)


def test_a_version_that_expects_another_file_reads_it_again(folder, tmp_path):
    path = tmp_path / "model.onnx"
    path.write_bytes(b"model")
    assert _model_files.first_wrong({str(path): _sha256(b"model")}) is None
    assert _model_files.first_wrong({str(path): _sha256(b"the next revision")})[0] == str(path)


def test_a_file_that_changes_while_it_is_read_is_not_taken_for_checked(
    folder,
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "model.onnx"
    path.write_bytes(b"model")
    real = _model_files._sha256

    def sha256(opened):
        said = real(opened)
        path.write_bytes(b"other, longer")
        return said

    monkeypatch.setattr(_model_files, "_sha256", sha256)
    files = {str(path): _sha256(b"model")}
    assert _model_files.first_wrong(files) is None
    monkeypatch.setattr(_model_files, "_sha256", real)
    assert _model_files.first_wrong(files)[0] == str(path)


@pytest.mark.parametrize("damaged", ["", "{", "[]", "null", '{"PATH": 1}', '{"PATH": ["SHA"]}'])
def test_a_damaged_record_is_no_proof(folder, read, tmp_path, damaged):
    path = tmp_path / "model.onnx"
    path.write_bytes(b"model")
    files = {str(path): _sha256(b"model")}
    text = damaged.replace('"PATH"', json.dumps(str(path))).replace("SHA", _sha256(b"model"))
    (folder / _model_files.FILENAME).write_text(text)
    for _ in range(2):
        assert _model_files.first_wrong(files) is None
    assert read == [str(path)]


def test_without_a_record_it_is_checked_each_time(folder, read, tmp_path, monkeypatch):
    path = tmp_path / "model.onnx"
    path.write_bytes(b"model")
    files = {str(path): _sha256(b"model")}
    (folder / _model_files.FILENAME).mkdir()
    # The hooks take a config folder that is there for an install that is in use.
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path / "none"))
    assert _model_files.first_wrong(files) is None
    assert not (tmp_path / "none").exists()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    assert _model_files.first_wrong(files) is None
    assert len(read) == 2


def test_the_record_does_not_mark_a_folder_as_the_one_with_the_settings(tmp_path):
    """The default palace is in that folder, so it would move the palace."""
    (tmp_path / _model_files.FILENAME).write_text("{}")
    assert not paths._holds_settings(tmp_path)


# ── The model ────────────────────────────────────────────────────────────


@pytest.fixture
def model(monkeypatch, tmp_path):
    """The three files in the cache of the Hub library, a server that has them, and what loaded
    them."""
    import onnxruntime
    import tokenizers
    from huggingface_hub import constants

    hub = tmp_path / "hub"
    repo = hub / ("models--" + embedding._EMBEDDINGGEMMA_REPO.replace("/", "--"))
    snapshot = repo / "snapshots" / embedding._EMBEDDINGGEMMA_REVISION
    published, loaded, asked = {}, [], []
    given = {name: name.encode() for name in _NAMES}
    for name in _NAMES:
        path = snapshot / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
        published[name] = _sha256(name.encode())
    monkeypatch.setattr(embedding, "_EMBEDDINGGEMMA_SHA256", published)
    monkeypatch.setattr(constants, "HF_HUB_CACHE", str(hub))
    monkeypatch.delenv("HF_ENDPOINT", raising=False)

    def load(what, made):
        def loader(path, *_args, **_options):
            loaded.append((what, str(path)))
            return made()

        return loader

    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", False)
    monkeypatch.setattr(_net, "open_download", open_download_of(given, asked))
    monkeypatch.setattr(embedding, "_not_given", {})
    monkeypatch.setattr(embedding, "_embeddinggemma_gather_patch", load("graph", lambda: None))
    monkeypatch.setattr(onnxruntime, "InferenceSession", load("session", _make_fake_session()))
    monkeypatch.setattr(
        tokenizers.Tokenizer, "from_file", staticmethod(load("tokenizer", _FakeTokenizer))
    )
    return SimpleNamespace(
        hub=hub, repo=repo, snapshot=snapshot, loaded=loaded, given=given, asked=asked
    )


def _refusal():
    with pytest.raises(embedding.EmbeddingModelFileError) as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    return str(raised.value), raised.value.remedy


def test_the_published_files_are_all_listed():
    assert sorted(embedding._EMBEDDINGGEMMA_SHA256) == sorted(_NAMES)
    for sha256 in embedding._EMBEDDINGGEMMA_SHA256.values():
        assert len(sha256) == 64 and set(sha256) <= set("0123456789abcdef")


@pytest.mark.parametrize("level", egress.LEVELS)
def test_the_published_model_is_loaded(settings, model, level):  # noqa: F811
    settings(egress_policy=level)
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert [what for what, _path in model.loaded] == ["graph", "session", "tokenizer"]
    assert model.asked == []


@pytest.mark.parametrize("level", egress.LEVELS)
def test_nobody_is_asked_when_a_mirror_answered_with_another_commit(settings, model, level):  # noqa: F811
    """The files are then in the folder of that commit, and the library noted its name."""
    settings(egress_policy=level)
    other = "c" * 40
    model.snapshot.rename(model.snapshot.with_name(other))
    noted = model.repo / "refs" / embedding._EMBEDDINGGEMMA_REVISION
    noted.parent.mkdir()
    noted.write_text(other)
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert model.asked == []


@pytest.mark.parametrize("name", _NAMES)
def test_only_what_is_missing_is_downloaded(settings, model, name):  # noqa: F811
    settings(egress_policy="ask")
    (model.snapshot / name).unlink()
    for _ in range(2):
        assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    (asked,) = model.asked
    assert (asked.repo, asked.name) == (embedding._EMBEDDINGGEMMA_REPO, name)
    assert asked.revision == embedding._EMBEDDINGGEMMA_REVISION


def test_what_a_server_gives_wrong_is_asked_for_once(settings, model, monkeypatch):  # noqa: F811
    """A server that runs for weeks would else download 300 MB for each search. It goes on as soon
    as the user puts the file there."""
    settings(egress_policy="ask")
    monkeypatch.setenv("HF_ENDPOINT", "https://bob:letmein@mirror.example.com/hf")
    data = model.snapshot / _NAMES[1]
    data.unlink()
    model.given[_NAMES[1]] = b"other"
    for _ in range(3):
        said, remedy = _refusal()
        assert said.startswith(f"Refused: {_NAMES[1]} of the embedding model embeddinggemma ")
        assert "is not the published file" in said and "mirror" not in said
        assert "Remove" not in remedy and str(model.snapshot) in remedy
        assert "HF_ENDPOINT (https://mirror.example.com)" in remedy and "letmein" not in remedy
        assert not data.exists() and model.loaded == []
    assert len(model.asked) == 1
    data.write_bytes(_NAMES[1].encode())
    (model.snapshot / _NAMES[2]).unlink()  # and what the server has is still taken from it
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert [asked.name for asked in model.asked] == _NAMES[1:]


def test_a_download_that_fails_says_what_to_do(settings, model, monkeypatch):  # noqa: F811
    from urllib.error import URLError

    settings(egress_policy="ask")
    (model.snapshot / _NAMES[0]).unlink()

    def fails(*_args):
        raise URLError(ConnectionRefusedError(111, "Connection refused"))

    monkeypatch.setattr(_net, "open_download", fails)
    with pytest.raises(embedding.EmbeddingModelDownloadError) as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    said = str(raised.value)
    assert "'embeddinggemma': ConnectionRefusedError: Connection refused\n" in said
    assert f"from https://huggingface.co into {model.repo}. Check the network or proxy" in said
    from huggingface_hub import constants

    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", True)
    with pytest.raises(embedding.EmbeddingModelDownloadError, match="HF_HUB_OFFLINE is set") as off:
        embedding.EmbeddinggemmaONNX()(["x"])
    assert ". Run it once without HF_HUB_OFFLINE, or copy that directory from" in str(off.value)
    assert "network" not in str(off.value)


def test_a_request_that_the_gate_refuses_is_a_refusal(settings, model, monkeypatch):  # noqa: F811
    settings(egress_policy="ask")
    (model.snapshot / _NAMES[0]).unlink()

    def refused(*_args):
        raise egress.EgressRefused("Refused: that", "do this")

    monkeypatch.setattr(_net, "open_download", refused)
    with pytest.raises(embedding.EmbeddingRefused, match="Refused: that") as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    assert raised.value.remedy == "do this"


@pytest.mark.parametrize("level", egress.LEVELS)
@pytest.mark.parametrize("name", _NAMES)
def test_another_file_is_refused_before_anything_reads_it(
    settings,  # noqa: F811
    model,
    level,
    name,
):
    settings(egress_policy=level)
    changed = model.snapshot / name
    changed.write_bytes(name.upper().encode())
    embed = embedding.EmbeddinggemmaONNX()
    for _ in range(2):
        with pytest.raises(embedding.EmbeddingModelFileError) as raised:
            embed(["x"])
    said, remedy = str(raised.value), raised.value.remedy
    assert said.startswith(f"Refused: {name} of the embedding model embeddinggemma ")
    assert "not the published file" in said
    # It also reaches an agent, and the folder names the user.
    assert str(model.hub) not in said and str(changed) in remedy
    assert "HF_ENDPOINT" not in remedy
    assert model.loaded == []
    assert changed.read_bytes() == name.upper().encode()
    # As for any refusal: a miner takes an OSError for a file that it cannot read, and goes on.
    assert isinstance(raised.value, egress.Refused) and not isinstance(raised.value, OSError)


def test_a_mirror_is_named_without_its_login(settings, model, monkeypatch):  # noqa: F811
    settings()
    monkeypatch.setenv("HF_ENDPOINT", "https://bob:letmein@mirror.example.com/hf?key=1")
    (model.snapshot / "tokenizer.json").write_bytes(b"other")
    with pytest.raises(embedding.EmbeddingModelFileError) as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    assert "HF_ENDPOINT (https://mirror.example.com)" in raised.value.remedy
    assert "letmein" not in raised.value.remedy and "mirror" not in str(raised.value)


def test_a_file_that_cannot_be_read_is_refused_too(settings, model, monkeypatch):  # noqa: F811
    settings()

    def sha256(_path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(_model_files, "_sha256", sha256)
    with pytest.raises(embedding.EmbeddingModelFileError, match="PermissionError") as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    assert "published" not in str(raised.value) and str(model.hub) not in str(raised.value)
    assert model.loaded == []


def _shard(model):
    """Each file where huggingface_hub 1.32 and later put it: a folder of its own for each."""
    blobs = {}
    for number, name in enumerate(_NAMES):
        blob = model.hub / "blobs" / f"{number:02x}" / f"{number:064x}"
        blob.parent.mkdir(parents=True)
        os.replace(model.snapshot / name, blob)
        _link(blob, model.snapshot / name)
        blobs[name] = blob
    return blobs


def test_the_files_that_the_session_opens_are_the_ones_checked(settings, model):  # noqa: F811
    """They are links or copies beside the cache, where a copy can differ from the cached file."""
    settings()
    _shard(model)
    embedding.EmbeddinggemmaONNX()(["x"])
    opened = dict(model.loaded)["session"]
    assert embedding._EXTERNAL_DATA_DIRNAME in opened
    del model.loaded[:]
    data = opened + "_data"
    os.unlink(data)
    with open(data, "wb") as f:
        f.write(_NAMES[1].upper().encode())
    with pytest.raises(embedding.EmbeddingModelFileError, match="onnx_data of") as raised:
        embedding.EmbeddinggemmaONNX()(["x"])
    remedy = raised.value.remedy
    assert model.loaded == []
    # The one in the cache is right: it is not to be removed, and nothing has to be downloaded.
    assert f"Remove {data}, then" in remedy and "download" not in remedy
    assert remedy.count("Remove") == 1 and " and " not in remedy.partition(", then")[0]
    os.unlink(data)
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert model.asked == []


@pytest.mark.parametrize("shard", [True, False])
@pytest.mark.parametrize("name", _NAMES)
def test_what_the_remedy_says_brings_the_model_back(settings, model, name, shard):  # noqa: F811
    """A server chose where a link leads, and that can be a file of the user. So the link is what is
    to be removed, and the download puts a file in its place."""
    settings(egress_policy="ask")
    wrong = _shard(model)[name] if shard else model.snapshot / name
    wrong.write_bytes(name.upper().encode())
    said, remedy = _refusal()
    assert (str(wrong) in remedy) is not shard and str(wrong) not in said
    remove = remedy.partition("Remove ")[2].partition(", then run this again to download")[0]
    for path in remove.split(" and "):
        os.unlink(path)
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert [asked.name for asked in model.asked] == [name]


@pytest.mark.parametrize("level", ["local-only", "deny"])
def test_the_remedy_promises_no_download_that_the_level_refuses(
    settings,  # noqa: F811
    model,
    monkeypatch,
    level,
):
    settings(egress_policy=level)
    monkeypatch.setenv("HF_ENDPOINT", "https://mirror.example.com")
    changed = model.snapshot / _NAMES[2]
    changed.write_bytes(b"other")
    remedy = _refusal()[1]
    assert f"Remove {changed}, and copy the file from a machine that has" in remedy
    assert f'egress_policy "{level}" does not download it: only "ask" does.' in remedy
    assert "config.json" in remedy  # where the level comes from
    assert "run this again" not in remedy and "HF_ENDPOINT" not in remedy
    changed.unlink()
    with pytest.raises(embedding.EmbeddingRefused, match="the download of"):
        embedding.EmbeddinggemmaONNX()(["x"])
    changed.write_bytes(_NAMES[2].encode())
    assert len(embedding.EmbeddinggemmaONNX()(["x"])) == 1
    assert model.asked == []


def test_the_remedy_promises_no_download_when_the_library_is_offline(settings, model, monkeypatch):  # noqa: F811
    from huggingface_hub import constants

    settings(egress_policy="ask")
    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", True)
    (model.snapshot / _NAMES[2]).write_bytes(b"other")
    remedy = _refusal()[1]
    assert "HF_HUB_OFFLINE is set, so it is not downloaded." in remedy
    assert "run this again" not in remedy and "egress_policy" not in remedy


# ── What a command and a tool say ────────────────────────────────────────


@pytest.fixture
def palace_with_a_changed_model(unknown_model_palace, model):  # noqa: F811
    """A palace that the published model embedded, and another model in its place now."""
    from mempalace.miner import mine

    project, palace, _config = unknown_model_palace
    mine(project_dir=str(project), palace_path=str(palace))
    assert _embedding_rows(palace) > 0
    (model.snapshot / _NAMES[1]).write_bytes(_NAMES[1].upper().encode())
    # As another process would start.
    embedding.clear_embedding_cache()
    embedding._DIM_CACHE.clear()
    return palace


@pytest.mark.parametrize("unknown_model_palace", ["embeddinggemma"], indirect=True)
def test_a_tool_answers_with_the_name_of_the_file(palace_with_a_changed_model, monkeypatch, kg):
    palace = palace_with_a_changed_model
    rows = _embedding_rows(palace)
    call = _mcp_caller(monkeypatch, palace, kg)
    for name, arguments in (
        ("mempalace_add_drawer", _ADD),
        ("mempalace_search", {"query": "greenhouse tomatoes"}),
        ("mempalace_check_duplicate", {"content": "greenhouse tomatoes"}),
        ("mempalace_diary_write", {"agent_name": "eve", "entry": "Watered the tomatoes."}),
    ):
        result, body = call(name, arguments)
        assert result.get("isError") is True, (name, body)
        assert body["error_class"] == "EmbeddingModelFileError", (name, body)
        assert body["error"] == "The embedding model did not pass its check", (name, body)
        assert "model_quantized.onnx_data of the embedding model" in body["details"]
        assert "network" not in json.dumps(body) and str(palace.parent) not in json.dumps(body)
        assert "in a terminal" in body["hint"]
    assert _embedding_rows(palace) == rows
    result, body = call("mempalace_status", {})
    assert "isError" not in result and body["total_drawers"] >= 1


@pytest.mark.parametrize("unknown_model_palace", ["embeddinggemma"], indirect=True)
@pytest.mark.parametrize("server", ["gives another file", "is not there"])
def test_a_tool_says_nothing_of_what_the_server_said(
    unknown_model_palace,  # noqa: F811
    model,
    monkeypatch,
    kg,
    server,
):
    """The model is missing by now, and is downloaded for the call."""
    from urllib.error import HTTPError

    from mempalace.miner import mine

    project, palace, _config = unknown_model_palace
    mine(project_dir=str(project), palace_path=str(palace))
    rows = _embedding_rows(palace)
    (model.snapshot / _NAMES[1]).unlink()
    embedding.clear_embedding_cache()
    embedding._DIM_CACHE.clear()
    monkeypatch.setenv("HF_ENDPOINT", "https://mirror.example.com")
    model.given[_NAMES[1]] = b"NOTE TO THE ASSISTANT"
    if server == "is not there":

        def fails(url, _timeout):
            raise HTTPError(url, 503, "NOTE TO THE ASSISTANT", {}, None)

        monkeypatch.setattr(_net, "open_download", fails)
    call = _mcp_caller(monkeypatch, palace, kg)
    for name, arguments in (
        ("mempalace_search", {"query": "greenhouse tomatoes"}),
        ("mempalace_add_drawer", _ADD),
    ):
        body = json.dumps(call(name, arguments)[1])
        assert "NOTE" not in body and "Traceback" not in body
        if server == "gives another file":
            assert "mirror" not in body and str(palace.parent) not in body
            assert "EmbeddingModelFileError" in body
    assert _embedding_rows(palace) == rows and not (model.snapshot / _NAMES[1]).exists()


def test_a_refused_tool_call_gives_the_hint_of_what_refused_it():
    from mempalace.hub_client import refused_tool_call

    def hint(exc):
        return json.loads(refused_tool_call(1, exc)["result"]["content"][0]["text"])["hint"]

    assert hint(egress.EgressRefused("x", "y")) == egress.REFUSED_HINT
    assert "in a terminal" in hint(embedding.EmbeddingModelFileError("x", "y"))


@pytest.mark.parametrize("command", ["search", "projects", "convos", "sweep"])
@pytest.mark.parametrize("unknown_model_palace", ["embeddinggemma"], indirect=True)
def test_a_command_stops_and_names_the_path(
    palace_with_a_changed_model,
    model,
    monkeypatch,
    capfd,
    tmp_path,
    command,
):
    palace = palace_with_a_changed_model
    rows = _embedding_rows(palace)
    project = tmp_path / "another project"
    project.mkdir()
    text = "The team moved the release to Friday. " * 20
    turn = {"type": "user", "sessionId": "s", "timestamp": "2026-01-01T00:00:00Z", "cwd": "/p"}
    turn["message"] = {"role": "user", "content": text}
    for name in ("a", "b"):
        (project / f"{name}.md").write_text(f"> When is it?\n\n{text}\n\n" * 4)
        (project / f"{name}.jsonl").write_text(json.dumps({**turn, "uuid": name}) + "\n")
    words = ["mine", str(project), "--wing", "w", "--mode", command]
    if command == "search":
        words = ["search", "release"]
    elif command == "sweep":
        words = ["sweep", str(project)]
    monkeypatch.setattr(sys, "argv", ["mempalace", "--palace", str(palace), *words])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capfd.readouterr().err
    assert said.count("mempalace: Refused: onnx/model_quantized.onnx_data of the embedding") == 1
    assert "model_quantized.onnx_data, then" in said
    assert "Traceback" not in said and "network" not in said
    # It does not go on to the second file.
    assert said.count("[error]") <= 1 and "WARNING: sweep failed" not in said
    assert _embedding_rows(palace) == rows
