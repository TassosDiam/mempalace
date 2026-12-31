"""What a language model or an embedding model gets, and downloads, at each ``egress_policy``."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest
from test_egress import settings  # noqa: F401
from test_embedding_model_fallback import (  # noqa: F401
    _ADD,
    _embedding_rows,
    _mcp_caller,
    _openai_compat_palace_with_a_dead_endpoint,
    unknown_model_palace,
)

from mempalace import _net, cli, closet_llm, egress, embedding, llm_client
from mempalace.embeddinggemma2 import EmbeddingGemma2EmbeddingFunction
from mempalace.llm_client import LLMError, OllamaProvider, OpenAICompatProvider, get_provider

_STRICT = ["local-only", "deny"]


@pytest.fixture(autouse=True)
def _nothing_is_sent(monkeypatch):
    def urlopen(request, timeout=None):
        pytest.fail("a request was made")

    monkeypatch.setattr(llm_client, "urlopen", urlopen)
    monkeypatch.setattr(embedding, "_EF_CACHE", {})
    monkeypatch.setattr(embedding, "_DIM_CACHE", {})


# ── Language models ──────────────────────────────────────────────────────


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize(
    "provider",
    [
        OllamaProvider("m", endpoint="https://llm.example.com"),
        OpenAICompatProvider("m", endpoint="https://llm.example.com/v1", api_key="k"),
        get_provider("anthropic", "m", api_key="k"),
    ],
    ids=lambda provider: provider.name,
)
def test_an_external_provider_gets_nothing_also_after_a_yes(settings, provider, level):  # noqa: F811
    settings(egress_policy=level)
    with pytest.raises(egress.EgressRefused, match="text for the LLM to https://"):
        provider.admit()
    for accepted in (False, True):
        provider.external_use_accepted = accepted
        with pytest.raises(LLMError) as raised:
            provider.classify("s", "u")
        assert str(raised.value).startswith("Refused: text for the LLM to https://")
        assert "--accept-external-llm" not in str(raised.value)


def test_a_server_on_the_network_is_refused_in_deny_only(settings):  # noqa: F811
    provider = OllamaProvider("m", endpoint="http://192.168.1.20:11434")
    settings(egress_policy="local-only")
    provider.admit()
    settings(egress_policy="deny")
    with pytest.raises(egress.EgressRefused, match="private network"):
        provider.admit()
    with pytest.raises(LLMError, match="private network"):
        provider.classify("s", "u")


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize("model", ["gpt-oss:120b-cloud", "glm-4.6:cloud", " GLM-4.6:Cloud "])
def test_a_model_that_ollama_passes_on_is_refused_on_this_machine_too(
    settings,  # noqa: F811
    level,
    model,
):
    settings(egress_policy=level)
    local = "http://127.0.0.1:11434"
    for provider in (OllamaProvider(model), OpenAICompatProvider(model, endpoint=local)):
        with pytest.raises(egress.EgressRefused) as raised:
            provider.admit()
        assert "ollama.com" in raised.value.remedy
        with pytest.raises(LLMError, match="to the model"):
            provider.classify("s", "u")
    embed = embedding.OpenAICompatEmbeddingFunction(local, model)
    with pytest.raises(embedding.EmbeddingRefused, match="text to embed to the model"):
        embed(["x"])


@pytest.mark.parametrize(
    "level, model",
    [("ask", "glm-4.6:cloud"), ("deny", "gemma4:e4b"), ("deny", "cloud"), ("deny", None)],
)
def test_other_models_on_this_machine_are_used(settings, level, model):  # noqa: F811
    settings(egress_policy=level)
    OllamaProvider(model).admit()


@pytest.mark.parametrize("level", _STRICT)
def test_the_closet_command_says_what_would_allow_it(settings, capsys, level):  # noqa: F811
    path = settings(egress_policy=level)
    cfg = closet_llm.LLMConfig("https://llm.example.com/v1", "k", "m", accept_external=True)
    assert closet_llm._call_llm(cfg, "notes.md", "w", "r", "text") == (None, None)
    assert closet_llm.regenerate_closets("/none", cfg=cfg)["error"] == "external-endpoint"
    said = capsys.readouterr().out
    assert "Refused: drawer content to https://llm.example.com" in said
    assert 'Only "ask" allows an external host.' in said and str(path) in said


@pytest.mark.parametrize("command", [["rooms", "propose"], ["kg", "normalize"]])
def test_a_command_with_an_external_llm_stops(
    settings,  # noqa: F811
    monkeypatch,
    capsys,
    tmp_path,
    command,
):
    path = settings(egress_policy="deny")
    palace = tmp_path / "palace"
    palace.mkdir()
    words = ["mempalace", "--palace", str(palace), *command]
    if command[0] == "rooms":
        words += ["--wing", "w"]
    else:
        from mempalace.knowledge_graph import KnowledgeGraph

        kg = KnowledgeGraph(str(palace / "knowledge_graph.sqlite3"))
        kg.add_triple("Alice", "works with", "Bob")
        kg.add_triple("Alice", "worked_with", "Carol")
        kg.close()
    words += ["--llm-provider", "openai-compat", "--llm-endpoint", "https://llm.example.com/v1"]
    monkeypatch.setattr(sys, "argv", [*words, "--llm-model", "m", "--accept-external-llm"])
    monkeypatch.setattr(egress, "install_guard", lambda: None)
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    said = capsys.readouterr()
    assert "mempalace: Refused: text for the LLM to https://llm.example.com" in said.err
    assert f"The level comes from {path}." in said.err
    assert "EXTERNAL" not in said.out


# ── Embeddings ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("level", _STRICT)
def test_no_text_is_sent_to_be_embedded_elsewhere(settings, monkeypatch, level):  # noqa: F811
    """The function that was made before the level changed asks again at each call."""
    settings(egress_policy="ask")
    made = embedding.OpenAICompatEmbeddingFunction("https://embed.example.com", "m", "k")
    settings(egress_policy=level)
    with pytest.raises(embedding.EmbeddingRefused) as raised:
        made(["The team moved the release to Friday."])
    assert str(raised.value).startswith("Refused: text to embed to https://embed.example.com")
    assert 'Only "ask"' in raised.value.remedy
    # A miner takes an OSError for a file that it cannot read, and goes on.
    assert not isinstance(raised.value, OSError)


@pytest.fixture
def palace_with_a_remote_embedder(unknown_model_palace, monkeypatch, request):  # noqa: F811
    """A palace that a server on this machine embedded. Its endpoint is an external one now, which
    ``deny`` does not allow, and ``ask`` only when the user listed it."""
    monkeypatch.setattr(llm_client, "urlopen", _net.urlopen)
    palace = _openai_compat_palace_with_a_dead_endpoint(unknown_model_palace, monkeypatch)
    monkeypatch.setattr(llm_client, "urlopen", lambda *_a, **_k: pytest.fail("a request was made"))
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", "https://embed.example.com/v1")
    monkeypatch.setenv("MEMPALACE_EGRESS_POLICY", request.param)
    return palace


@pytest.mark.parametrize("palace_with_a_remote_embedder", ["deny", "ask"], indirect=True)
@pytest.mark.parametrize("unknown_model_palace", ["minilm"], indirect=True)
def test_a_tool_that_embeds_answers_with_the_refusal(
    palace_with_a_remote_embedder,
    monkeypatch,
    kg,
):
    palace = palace_with_a_remote_embedder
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
        assert body["error_class"] == "EmbeddingRefused", (name, body)
        assert "Refused: text to embed to https://embed.example.com" in body["details"]
        said = json.dumps(body)
        for instruction in ("MEMPALACE_EGRESS_POLICY", "config.json", "egress_hosts"):
            assert instruction not in said, name
    assert _embedding_rows(palace) == rows
    result, body = call("mempalace_status", {})
    assert "isError" not in result and body["total_drawers"] >= 1


@pytest.mark.parametrize("command", ["search", "projects", "convos", "extract", "sweep"])
@pytest.mark.parametrize("palace_with_a_remote_embedder", ["deny", "ask"], indirect=True)
@pytest.mark.parametrize("unknown_model_palace", ["minilm"], indirect=True)
def test_a_command_that_embeds_stops(
    palace_with_a_remote_embedder,
    monkeypatch,
    capfd,
    tmp_path,
    command,
):
    palace = palace_with_a_remote_embedder
    rows = _embedding_rows(palace)
    project = tmp_path / "another project"
    project.mkdir()
    said = "The team moved the release to Friday. " * 20
    for name in ("a.md", "b.md", "a.docx", "b.docx"):
        (project / name).write_text(f"> When is it?\n\n{said}\n\n" * 4)
    monkeypatch.setattr("mempalace.format_miner._extract_via_markitdown", lambda _path: said)
    turn = {"type": "user", "sessionId": "s", "timestamp": "2026-01-01T00:00:00Z", "cwd": "/p"}
    turn["message"] = {"role": "user", "content": said}
    for uuid in ("a", "b"):
        (project / f"{uuid}.jsonl").write_text(json.dumps({**turn, "uuid": uuid}) + "\n")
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
    assert said.count("mempalace: Refused: text to embed to https://embed.example.com") == 1
    asks = egress.policy().level == egress.ASK
    assert ("The level comes from MEMPALACE_EGRESS_POLICY" in said) is not asks
    assert ('To allow it, add "embed.example.com" to egress_hosts in ' in said) is asks
    assert "Traceback" not in said
    # It does not go on to the second file.
    assert said.count("[error]") <= 1 and "WARNING: sweep failed" not in said
    assert _embedding_rows(palace) == rows


# ── Models that are downloaded ───────────────────────────────────────────


@pytest.fixture
def minilm(monkeypatch, tmp_path):
    """The class and the folder of a model that is all there, with files that hold nothing."""
    from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

    monkeypatch.setattr(ONNXMiniLM_L6_V2, "DOWNLOAD_PATH", tmp_path / "minilm")
    monkeypatch.setattr(ONNXMiniLM_L6_V2, "_download", lambda *_a, **_k: pytest.fail("download"))
    folder = tmp_path / "minilm" / ONNXMiniLM_L6_V2.EXTRACTED_FOLDER_NAME
    folder.mkdir(parents=True)
    for name in embedding._MINILM_FILES:
        (folder / name).touch()
    made = embedding._build_ef_class()(preferred_providers=["CPUExecutionProvider"])
    monkeypatch.setattr(type(made), "_forward", lambda self, texts, **_k: [[0.0]] * len(texts))
    return made, folder


@pytest.mark.parametrize("level", _STRICT)
@pytest.mark.parametrize("missing", embedding._MINILM_FILES)
def test_minilm_is_not_downloaded(settings, minilm, level, missing):  # noqa: F811
    settings(egress_policy=level)
    embed, folder = minilm
    (folder / missing).unlink()
    for use in (embed, embed.embed_query):
        with pytest.raises(embedding.EmbeddingRefused, match="the download of .* minilm") as raised:
            use(["x"])
    assert str(folder) in raised.value.remedy and str(folder) not in str(raised.value)


@pytest.mark.parametrize("level", ["ask", *_STRICT])
def test_minilm_that_is_on_the_disk_is_used(settings, minilm, level):  # noqa: F811
    """Also a test that chromadb looks for no other file: it would call ``_download``."""
    settings(egress_policy=level)
    embed, _folder = minilm
    embed._download_model_if_not_exists()
    assert len(embed(["x"])) == 1


@pytest.fixture
def hub_cache(monkeypatch, tmp_path):
    """An empty cache of ``huggingface_hub``, and a way to put a file of a model in it."""
    import huggingface_hub
    from huggingface_hub import constants

    monkeypatch.setattr(constants, "HF_HUB_CACHE", str(tmp_path / "hub"))
    monkeypatch.setattr(
        huggingface_hub, "hf_hub_download", lambda *_a, **_k: pytest.fail("asked for a download")
    )

    def put(repo, revision, name):
        repo = "models--" + repo.replace("/", "--")
        path = tmp_path / "hub" / repo / "snapshots" / revision / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return str(path)

    return put


@pytest.mark.parametrize("level", _STRICT)
def test_embeddinggemma_comes_from_the_disk_or_not_at_all(
    settings,  # noqa: F811
    hub_cache,
    tmp_path,
    level,
):
    settings(egress_policy=level)
    names = ["onnx/model_quantized.onnx", "onnx/model_quantized.onnx_data", "tokenizer.json"]
    found = []
    for name in names:
        with pytest.raises(embedding.EmbeddingRefused, match="embeddinggemma ") as raised:
            embedding.EmbeddinggemmaONNX()(["x"])
        repo = tmp_path / "hub" / "models--onnx-community--embeddinggemma-300m-ONNX"
        assert str(repo) in raised.value.remedy
        found.append(
            hub_cache(embedding._EMBEDDINGGEMMA_REPO, embedding._EMBEDDINGGEMMA_REVISION, name)
        )
    assert embedding._embeddinggemma_from_cache() == found


@pytest.fixture
def sentence_transformers(monkeypatch):
    """Stands in for the library; gives what it was called with."""
    calls = []

    def load(model, **options):
        calls.append(options)
        return SimpleNamespace(max_seq_length=None, tokenizer=None)

    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace(float32="float32"))
    monkeypatch.setitem(
        sys.modules, "sentence_transformers", SimpleNamespace(SentenceTransformer=load)
    )
    return calls


@pytest.mark.parametrize("level", _STRICT)
def test_embeddinggemma2_comes_from_the_disk_or_not_at_all(
    settings,  # noqa: F811
    hub_cache,
    sentence_transformers,
    monkeypatch,
    level,
):
    from mempalace.embeddinggemma2 import DEFAULT_REVISION, MODEL_ID

    settings(egress_policy=level)
    monkeypatch.setattr(egress, "hub_offline", lambda: True)
    made = EmbeddingGemma2EmbeddingFunction(device="cpu")
    with pytest.raises(embedding.EmbeddingRefused, match="download of .* embeddinggemma2 "):
        made._load_model_for("cpu")
    hub_cache(MODEL_ID, DEFAULT_REVISION, "config.json")
    made._load_model_for("cpu")
    assert [call["local_files_only"] for call in sentence_transformers] == [True]

    # A program that uses MemPalace as a library has the hub library online, and that is its own.
    monkeypatch.setattr(egress, "hub_offline", lambda: False)
    with pytest.raises(embedding.EmbeddingRefused, match="online") as raised:
        made._load_model_for("cpu")
    assert "HF_HUB_OFFLINE=1" in raised.value.remedy
    assert len(sentence_transformers) == 1
