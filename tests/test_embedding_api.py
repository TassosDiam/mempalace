"""Tests for the OpenAI-compatible embedding API backend (issue #1559).

Covers ``OpenAICompatEmbeddingFunction``, the ``embedding_model ==
"openai-compat"`` selection branch in ``get_embedding_function``, and the
``MempalaceConfig`` properties that are the single source of truth for the
endpoint settings. No server required — ``llm_client``'s ``urlopen`` is mocked.
"""

import json
import secrets
import string

import pytest

import mempalace.embedding as embedding
from mempalace import _once
from mempalace.config import MempalaceConfig


@pytest.fixture(autouse=True)
def isolate_embedding_cache(monkeypatch):
    monkeypatch.setattr(embedding, "_EF_CACHE", {})


@pytest.fixture
def listed(monkeypatch, tmp_path):
    """An external server that the user listed, so that text is sent to it."""
    (tmp_path / "config.json").write_text(json.dumps({"egress_hosts": ["203.0.113.9"]}))
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    return "https://203.0.113.9/v1"


# ── Fake HTTP layer ───────────────────────────────────────────────────────


class _FakeResp:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


def _fake_urlopen(*, dim=4, one_hot=False, shuffle=False, captured=None):
    """Return a urlopen stand-in that echoes one embedding per input text.

    ``one_hot`` makes each vector a unit vector at its own index (so order is
    observable); ``shuffle`` reverses the returned rows to prove the EF
    re-sorts by ``index``; ``captured`` collects the Request objects.
    """

    def fake(req, timeout=None):
        if captured is not None:
            captured.append(req)
        body = json.loads(req.data.decode())
        n = len(body["input"])
        rows = []
        for i in range(n):
            if one_hot:
                vec = [0.0] * max(dim, n)
                vec[i] = 1.0
            else:
                vec = [float(i + 1)] * dim
            rows.append({"index": i, "embedding": vec})
        if shuffle:
            rows = list(reversed(rows))
        return _FakeResp(json.dumps({"data": rows, "model": body["model"]}).encode())

    return fake


# ── OpenAICompatEmbeddingFunction ─────────────────────────────────────────


def test_external_embedding_url_warns_once(caplog, listed):
    with caplog.at_level("WARNING"):
        embedding.OpenAICompatEmbeddingFunction(listed, "m")
        embedding.OpenAICompatEmbeddingFunction(listed, "m")
    warnings = [rec.message for rec in caplog.records if "203.0.113.9" in rec.message]
    assert len(warnings) == 1
    _once.reset()
    with caplog.at_level("WARNING"):
        embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1:11434/v1", "m")
    assert not any("127.0.0.1" in rec.message for rec in caplog.records)


def test_resolve_url_variants():
    ef = embedding.OpenAICompatEmbeddingFunction
    assert ef("http://127.0.0.1:8420", "m")._url == "http://127.0.0.1:8420/v1/embeddings"
    assert ef("http://127.0.0.1:8420/", "m")._url == "http://127.0.0.1:8420/v1/embeddings"
    assert ef("http://127.0.0.1:8420/v1", "m")._url == "http://127.0.0.1:8420/v1/embeddings"
    assert (
        ef("http://127.0.0.1:8420/v1/embeddings", "m")._url == "http://127.0.0.1:8420/v1/embeddings"
    )


def test_name_encodes_model():
    ef = embedding.OpenAICompatEmbeddingFunction
    assert ef("http://127.0.0.1", "small").name() == "openai_compat_emb_small"
    # HF-style ids with slashes are flattened to a safe identifier
    assert ef("http://127.0.0.1", "Qwen/Qwen3-Embedding-0.6B").name() == (
        "openai_compat_emb_Qwen_Qwen3-Embedding-0.6B"
    )


def test_embeds_and_l2_normalizes(monkeypatch):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(dim=4))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1:8420", "small")
    out = ef(["a", "b"])
    assert len(out) == 2
    assert len(out[0]) == 4
    for vec in out:
        assert abs(sum(x * x for x in vec) ** 0.5 - 1.0) < 1e-6


def test_sorts_response_by_index(monkeypatch):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(one_hot=True, shuffle=True))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    out = ef(["x", "y", "z"])
    # Server returned rows reversed; the EF must realign by index so out[i]
    # is the one-hot vector for position i.
    for i, vec in enumerate(out):
        assert max(range(len(vec)), key=lambda j: vec[j]) == i


@pytest.mark.parametrize("secrets", ["1", "0"])
def test_a_name_of_the_personal_list_is_not_sent(monkeypatch, tmp_path, secrets):
    """It follows its own switch, also to an endpoint on this machine: that one can send it on."""
    from mempalace.personal import entries

    # A palace remembers the list, and no later test has one.
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", secrets)
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "1")
    entries.save({"PERSON_1": ("Kostas Vren",), "HOST_1": ("harbour-box",)})
    sent, answers = [], _fake_urlopen()

    def urlopen(request, **kwargs):
        sent.extend(json.loads(request.data)["input"])
        return answers(request, **kwargs)

    monkeypatch.setattr("mempalace.llm_client.urlopen", urlopen)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    # A drawer can begin and end inside a name; a question is whole.
    ef(["Kostas Vren keeps it", "ren on harbour"])
    ef.embed_query(["where is Kostas Vren of harbour"])
    assert sent == [
        "[PERSON_1] keeps it",
        "[PERSON_1] on [HOST_1]",
        "where is [PERSON_1] of harbour",
    ]
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    ef(["Kostas Vren"])
    assert sent[-1] == "Kostas Vren"


def test_sends_bearer_header_when_key_set(monkeypatch):
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m", api_key="sk-secret")
    ef(["a"])
    assert captured[0].get_header("Authorization") == "Bearer sk-secret"


def test_no_auth_header_without_key(monkeypatch):
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    ef(["a"])
    assert captured[0].get_header("Authorization") is None


def test_batches_large_input(monkeypatch):
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    out = ef([f"t{i}" for i in range(130)])  # > _EF_API_BATCH (64)
    assert len(out) == 130
    assert len(captured) == 3  # 64 + 64 + 2


def test_embed_query_delegates_to_call(monkeypatch):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(dim=4))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    assert ef.embed_query(["q"]) == ef(["q"])


def test_raises_on_count_mismatch(monkeypatch):
    def short(req, timeout=None):
        return _FakeResp(json.dumps({"data": [{"index": 0, "embedding": [1.0]}]}).encode())

    monkeypatch.setattr("mempalace.llm_client.urlopen", short)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(RuntimeError, match="embeddings for"):
        ef(["a", "b"])


def test_raises_on_transport_error(monkeypatch):
    from urllib.error import URLError

    def boom(req, timeout=None):
        raise URLError("connection refused")

    monkeypatch.setattr("mempalace.llm_client.urlopen", boom)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(RuntimeError, match="failed"):
        ef(["a"])


# ── What the endpoint is sent ─────────────────────────────────────────────
#
# Every text the endpoint embeds (documents, search queries, the dimension
# probe's word) passes the secret detector first, whatever the endpoint, so a
# caller that does not redact cannot send a secret. The fake secrets are built
# at run time, so no file in the repository holds one.


def _fake_secrets() -> tuple[str, str, str, str]:
    """A GitHub token and an AWS key id, each with the random run that gives it away."""
    token_run = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    aws_run = "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    return "gh" + "p_" + token_run, token_run, "AK" + "IA" + aws_run, aws_run


def _sent_texts(captured) -> list:
    return [text for req in captured for text in json.loads(req.data)["input"]]


@pytest.mark.parametrize("url", [None, "http://127.0.0.1:8420"])
def test_secrets_are_redacted_before_they_are_sent(monkeypatch, listed, url):
    token, token_run, aws, aws_run = _fake_secrets()
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction(url or listed, "m")

    out = ef([f"deploy with {token}", "plain notes", f"the key id is {aws}"])

    assert len(out) == 3
    sent = _sent_texts(captured)
    assert token_run not in "\n".join(sent) and aws_run not in "\n".join(sent)
    assert sent[0].startswith("deploy with [redacted ")
    assert sent[1] == "plain notes"
    assert sent[2].startswith("the key id is [redacted ")


def test_a_search_query_is_redacted_before_it_is_sent(monkeypatch, listed):
    token, token_run, _aws, _aws_run = _fake_secrets()
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction(listed, "m")

    ef.embed_query([f"what is the deploy token {token}"])

    (sent,) = _sent_texts(captured)
    assert token_run not in sent
    assert sent.startswith("what is the deploy token [redacted ")


def test_text_stored_redacted_is_sent_as_stored(monkeypatch, listed):
    from mempalace.redact_gates import redact_text

    token, _run, _aws, _aws_run = _fake_secrets()
    stored = redact_text(f"deploy with {token}")
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))

    embedding.OpenAICompatEmbeddingFunction(listed, "m")([stored])

    # A drawer's vector is the vector of the text the drawer holds.
    assert _sent_texts(captured) == [stored]


def _break_detector(monkeypatch, how: str) -> None:
    from mempalace import redact

    if how == "raises":

        def fail(text, *args, **kwargs):
            raise ValueError(f"could not scan {text!r}")

        monkeypatch.setattr(redact, "redact", fail)
    else:

        def unavailable(*args, **kwargs):
            raise redact.SecretPatternsUnavailable("secret_patterns: one does not compile")

        monkeypatch.setattr(redact, "patterns", unavailable)


@pytest.mark.parametrize("how", ["raises", "unavailable"])
def test_nothing_is_sent_when_the_detector_fails(monkeypatch, listed, how):
    from mempalace.redact import SecretPatternsUnavailable

    token, token_run, _aws, _aws_run = _fake_secrets()
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    ef = embedding.OpenAICompatEmbeddingFunction(listed, "m")
    _break_detector(monkeypatch, how)

    with pytest.raises(SecretPatternsUnavailable) as excinfo:
        ef([f"deploy with {token}"])

    assert captured == []
    assert token_run not in str(excinfo.value)


def test_with_redaction_off_the_text_is_sent_as_it_is(monkeypatch, listed):
    token, _run, _aws, _aws_run = _fake_secrets()
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))

    embedding.OpenAICompatEmbeddingFunction(listed, "m")([token])

    assert _sent_texts(captured) == [token]


# ── get_embedding_function selection branch ───────────────────────────────


class _FakeCfg:
    _file_config, _file_config_state = {}, "read"

    def __init__(self, url=None, model=None, key=None, embedding_model="openai-compat"):
        self.embedding_api_url = url
        self.embedding_api_model = model
        self.embedding_api_key = key
        self.embedding_model = embedding_model


def test_get_embedding_function_selects_openai_compat(monkeypatch):
    monkeypatch.setattr(
        "mempalace.config.MempalaceConfig",
        lambda *a, **k: _FakeCfg("http://127.0.0.1:8420", "small"),
    )
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(dim=4))
    ef = embedding.get_embedding_function(device="cpu", model="openai-compat")
    assert isinstance(ef, embedding.OpenAICompatEmbeddingFunction)
    assert ef.name() == "openai_compat_emb_small"
    assert len(ef(["hi"])[0]) == 4


def test_openai_compat_requires_url(monkeypatch):
    monkeypatch.setattr("mempalace.config.MempalaceConfig", lambda *a, **k: _FakeCfg(None, "small"))
    with pytest.raises(ValueError, match="requires an endpoint"):
        embedding.get_embedding_function(device="cpu", model="openai-compat")


def test_openai_compat_requires_model(monkeypatch):
    monkeypatch.setattr(
        "mempalace.config.MempalaceConfig", lambda *a, **k: _FakeCfg("http://127.0.0.1", None)
    )
    with pytest.raises(ValueError, match="requires a model"):
        embedding.get_embedding_function(device="cpu", model="openai-compat")


# ── MempalaceConfig endpoint settings (single source of truth) ────────────


def test_config_api_url_from_file(tmp_path, monkeypatch):
    monkeypatch.delenv("MEMPALACE_EMBEDDING_API_URL", raising=False)
    (tmp_path / "config.json").write_text(json.dumps({"embedding_api_url": "http://host:8420"}))
    assert MempalaceConfig(config_dir=str(tmp_path)).embedding_api_url == "http://host:8420"


def test_config_api_env_overrides_file(tmp_path, monkeypatch):
    (tmp_path / "config.json").write_text(json.dumps({"embedding_api_url": "http://from-config"}))
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", "  http://from-env  ")
    assert MempalaceConfig(config_dir=str(tmp_path)).embedding_api_url == "http://from-env"


def test_config_api_unset_is_none(tmp_path, monkeypatch):
    for var in ("MEMPALACE_EMBEDDING_API_URL", "MEMPALACE_EMBEDDING_API_MODEL"):
        monkeypatch.delenv(var, raising=False)
    cfg = MempalaceConfig(config_dir=str(tmp_path))
    assert cfg.embedding_api_url is None
    assert cfg.embedding_api_model is None


def test_config_api_blank_value_is_none(tmp_path, monkeypatch):
    monkeypatch.delenv("MEMPALACE_EMBEDDING_API_MODEL", raising=False)
    (tmp_path / "config.json").write_text(json.dumps({"embedding_api_model": "   "}))
    assert MempalaceConfig(config_dir=str(tmp_path)).embedding_api_model is None


def test_config_api_model_and_key_preserve_case(tmp_path, monkeypatch):
    for var in ("MEMPALACE_EMBEDDING_API_MODEL", "MEMPALACE_EMBEDDING_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    (tmp_path / "config.json").write_text(
        json.dumps({"embedding_api_model": "Qwen3-Embedding", "embedding_api_key": "AbC-XyZ"})
    )
    cfg = MempalaceConfig(config_dir=str(tmp_path))
    assert cfg.embedding_api_model == "Qwen3-Embedding"
    assert cfg.embedding_api_key == "AbC-XyZ"


def test_config_api_blank_env_falls_through_to_file(tmp_path, monkeypatch):
    (tmp_path / "config.json").write_text(json.dumps({"embedding_api_url": "http://from-config"}))
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", "   ")  # blank must not mask the file value
    assert MempalaceConfig(config_dir=str(tmp_path)).embedding_api_url == "http://from-config"


# ── request shape + malformed-response hardening (review findings) ────────


def test_request_targets_v1_embeddings_with_expected_body(monkeypatch):
    captured = []
    monkeypatch.setattr("mempalace.llm_client.urlopen", _fake_urlopen(captured=captured))
    embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1:8420", "small")(["a", "b"])
    req = captured[0]
    assert req.full_url == "http://127.0.0.1:8420/v1/embeddings"
    assert req.get_header("Content-type") == "application/json"
    # Custom User-Agent so Cloudflare-fronted endpoints don't 403 us (#1570).
    assert req.get_header("User-agent", "").startswith("mempalace/")
    assert json.loads(req.data) == {
        "model": "small",
        "input": ["a", "b"],
        "encoding_format": "float",
    }


def test_embedding_api_error_is_runtimeerror():
    assert issubclass(embedding.EmbeddingAPIError, RuntimeError)


def test_raises_on_missing_embedding_key(monkeypatch):
    def bad(req, timeout=None):
        return _FakeResp(json.dumps({"data": [{"index": 0}]}).encode())  # no "embedding"

    monkeypatch.setattr("mempalace.llm_client.urlopen", bad)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="malformed embeddings"):
        ef(["a"])


def test_raises_on_non_contiguous_indices(monkeypatch):
    # Count matches (2 rows for 2 inputs) but the indices are absolute, not
    # 0..n-1 — sort+positional-zip would silently misalign vectors with texts.
    def bad(req, timeout=None):
        rows = [{"index": 64, "embedding": [1.0]}, {"index": 65, "embedding": [2.0]}]
        return _FakeResp(json.dumps({"data": rows}).encode())

    monkeypatch.setattr("mempalace.llm_client.urlopen", bad)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="non-contiguous"):
        ef(["a", "b"])


def test_raises_on_http_protocol_exception(monkeypatch):
    # BadStatusLine / IncompleteRead — common with local/overloaded servers.
    from http.client import HTTPException

    def boom(req, timeout=None):
        raise HTTPException("incomplete read")

    monkeypatch.setattr("mempalace.llm_client.urlopen", boom)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="failed"):
        ef(["a"])


def test_raises_on_value_error_from_urlopen(monkeypatch):
    # urlopen raises ValueError on an invalid/missing URL scheme.
    def boom(req, timeout=None):
        raise ValueError("unknown url type")

    monkeypatch.setattr("mempalace.llm_client.urlopen", boom)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="failed"):
        ef(["a"])


def test_raises_on_non_object_response(monkeypatch):
    def bad(req, timeout=None):
        return _FakeResp(json.dumps([1, 2, 3]).encode())  # JSON list, not an object

    monkeypatch.setattr("mempalace.llm_client.urlopen", bad)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="non-object response"):
        ef(["a"])


def test_raises_and_surfaces_server_error_body(monkeypatch):
    # HTTP 200 with an OpenAI-style error envelope (no "data") — surface it.
    def err(req, timeout=None):
        return _FakeResp(json.dumps({"error": {"message": "model not found"}}).encode())

    monkeypatch.setattr("mempalace.llm_client.urlopen", err)
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError, match="model not found"):
        ef(["a"])


# A configured endpoint can carry its credential in the URL itself.
SECRET_URL = (
    "https://user:hunter2pass@emb.example/v1"
    "?key=SECRETKEY1&api_key=SECRETKEY2&access_token=SECRETKEY3"
)
URL_SECRETS = ("hunter2pass", "SECRETKEY1", "SECRETKEY2", "SECRETKEY3")


def _assert_masked(text):
    for secret in URL_SECRETS:
        assert secret not in text, text
    assert "emb.example" in text, text


def _responding(body):
    def respond(req, timeout=None):
        return _FakeResp(json.dumps(body).encode())

    return respond


def test_transport_error_masks_endpoint_credentials(monkeypatch):
    def boom(req, timeout=None):
        raise OSError("connection refused")

    monkeypatch.setattr("mempalace.llm_client.urlopen", boom)
    ef = embedding.OpenAICompatEmbeddingFunction(SECRET_URL, "m")
    with pytest.raises(embedding.EmbeddingAPIError) as raised:
        ef(["a"])
    _assert_masked(str(raised.value))


@pytest.mark.parametrize(
    "body",
    [
        [1, 2, 3],  # non-object response
        {"error": {"message": "bad"}},  # no "data" array
        {"data": []},  # wrong count
    ],
)
def test_invalid_response_errors_mask_endpoint_credentials(monkeypatch, body):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _responding(body))
    ef = embedding.OpenAICompatEmbeddingFunction(SECRET_URL, "m")
    with pytest.raises(embedding.EmbeddingAPIError) as raised:
        ef(["a"])
    _assert_masked(str(raised.value))


@pytest.mark.parametrize(
    "body",
    [
        ["Incorrect API key provided: sk-ECHOEDSECRET123"],  # non-object response
        {"error": {"message": "Incorrect API key provided: sk-ECHOEDSECRET123"}},
    ],
)
def test_echoed_response_body_is_masked(monkeypatch, body):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _responding(body))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError) as raised:
        ef(["a"])
    assert "ECHOEDSECRET123" not in str(raised.value)
    assert "Incorrect API key" in str(raised.value)


# Invented, and joined here so that no scanner takes this file for a leak.
GITHUB_KEY = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gH3jK5"


@pytest.mark.parametrize("lead", [0, 470], ids=["whole", "where the reply is cut"])
@pytest.mark.parametrize(
    "envelope", [list, lambda parts: {"error": "".join(parts)}], ids=["no object", "no data"]
)
def test_echoed_response_body_hides_the_key_of_any_provider(monkeypatch, envelope, lead):
    body = envelope(["." * lead + f" refused {GITHUB_KEY} here"])
    monkeypatch.setattr("mempalace.llm_client.urlopen", _responding(body))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError) as raised:
        ef(["a"])
    assert GITHUB_KEY[:12] not in str(raised.value)
    assert " refused " in str(raised.value)


def test_echoed_response_body_is_truncated(monkeypatch):
    monkeypatch.setattr("mempalace.llm_client.urlopen", _responding({"error": "x" * 5000}))
    ef = embedding.OpenAICompatEmbeddingFunction("http://127.0.0.1", "m")
    with pytest.raises(embedding.EmbeddingAPIError) as raised:
        ef(["a"])
    assert len(str(raised.value)) < 1000


def test_get_embedding_function_caches_instance(monkeypatch):
    monkeypatch.setattr(
        "mempalace.config.MempalaceConfig",
        lambda *a, **k: _FakeCfg("http://127.0.0.1:8420", "small", "k"),
    )
    a = embedding.get_embedding_function(device="cpu", model="openai-compat")
    b = embedding.get_embedding_function(device="cpu", model="openai-compat")
    assert a is b


def test_describe_device_reports_openai_compat_endpoint(monkeypatch):
    monkeypatch.setattr(
        "mempalace.config.MempalaceConfig",
        lambda *a, **k: _FakeCfg("http://10.0.0.1:8420", "small"),
    )
    assert embedding.describe_device() == "openai-compat (http://10.0.0.1:8420)"


def test_describe_device_openai_compat_without_url(monkeypatch):
    monkeypatch.setattr("mempalace.config.MempalaceConfig", lambda *a, **k: _FakeCfg(None, "small"))
    assert embedding.describe_device() == "openai-compat"
