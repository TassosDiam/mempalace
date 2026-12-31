"""What an external host needs before it gets text, and where a key may travel.

``egress_hosts`` in ``config.json`` is the consent for embeddings and for the storage backends. A
variable, a command or an agent gives none. What is not encrypted needs an ``http://`` entry: text
to an external host, and a key to every other machine.
"""

from __future__ import annotations

import json
import logging
import socket
from types import SimpleNamespace
from urllib.request import Request

import pytest
from test_egress import resolver, settings  # noqa: F401
from test_egress_backends import (  # noqa: F401
    _Answered,
    _answered,
    _no_postgres_variables,
    _open_milvus,
    add_ons,
    libraries,
)

from mempalace import (
    _net,
    _once,
    closet_llm,
    egress,
    embedding,
    llm_client,
    server_registry,
    transport,
)
from mempalace.backends import PalaceRef, _libpq
from mempalace.backends.base import BackendRefused
from mempalace.backends.milvus import _MilvusConfig
from mempalace.backends.pgvector import _PgVectorClient, _PgVectorConfig
from mempalace.backends.qdrant import QdrantBackend, _QdrantConfig, _QdrantRESTClient
from mempalace.config import MempalaceConfig
from mempalace.egress import EXTERNAL, PRIVATE_NETWORK, EgressRefused
from mempalace.hub_client import HubClient
from mempalace.llm_client import AnthropicProvider, LLMError, OllamaProvider, OpenAICompatProvider
from tests._hub_fakes import ProvingHub

pytestmark = pytest.mark.resolves_dns

_STRICT = ["local-only", "deny"]
_LAN = "192.168.1.20"


@pytest.fixture(autouse=True)
def _public_names(resolver):  # noqa: F811
    """A listed name is looked up, to see whether it is one of the private network."""
    names = ("a", "api", "b", "db", "embed", "hub", "in01-global-cluster", "llm", "once", "qdrant")
    resolver.answers.update({f"{name}.example.com": ["203.0.113.9"] for name in (*names, "x")})


# ── Text ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "url, entries, refused",
    [
        ("http://127.0.0.1:8000", [], None),
        ("http://localhost:8000", [], None),
        (f"http://{_LAN}:8000", [], None),
        ("tcp://10.0.0.5:19530", [], None),
        # An external host has to be listed.
        ("https://api.example.com/v1", [], "external host, egress_policy"),
        ("https://api.example.com/v1", ["example.com"], "external host, egress_policy"),
        ("https://api.example.com/v1", ["api.example.com:8443"], "external host, egress_policy"),
        ("https://api.example.com/v1", ["backend:api.example.com"], "external host, egress_policy"),
        ("https://api.example.com/v1", ["api.example.com"], None),
        ("https://api.example.com/v1", ["API.example.com:443"], None),
        ("HTTPS://api.example.com/v1", ["api.example.com"], None),
        ("https://api.example.com/v1", ["http://api.example.com"], None),
        ("https://8.8.8.8", ["8.8.8.8"], None),
        # Only an http:// entry allows what is not encrypted.
        ("http://api.example.com", [], "external host, not encrypted"),
        ("http://api.example.com", ["api.example.com"], "external host, not encrypted"),
        ("http://api.example.com", ["http://api.example.com:81"], "external host, not encrypted"),
        ("http://api.example.com", ["http://api.example.com"], None),
        ("tcp://8.8.8.8:19530", ["8.8.8.8"], "external host, not encrypted"),
        ("tcp://8.8.8.8:19530", ["http://8.8.8.8:19530"], None),
        ("postgresql://8.8.8.8:5432", ["8.8.8.8"], "external host, not encrypted"),
    ],
)
def test_text_goes_to_an_external_host_only_when_it_is_listed(settings, url, entries, refused):  # noqa: F811
    settings(egress_hosts=entries)
    if refused is None:
        assert egress.admit_content(url, "embeddings") == egress.judge(url)
        return
    with pytest.raises(EgressRefused) as raised:
        egress.admit_content(url, "embeddings")
    assert f"Refused: embeddings to {_net.url_origin(url)} ({refused}" in str(raised.value)


@pytest.mark.parametrize("level", _STRICT)
def test_a_listed_host_is_still_refused_outside_ask(settings, level):  # noqa: F811
    settings(egress_policy=level, egress_hosts=["http://api.example.com"])
    for accepted in (False, True):
        with pytest.raises(EgressRefused, match=f'egress_policy "{level}"'):
            egress.admit_content("https://api.example.com", "embeddings", accepted=accepted)


def test_a_host_accepted_for_one_run_does_not_have_to_be_listed(settings):  # noqa: F811
    """The commands with an LLM ask at each run. That is no answer about encryption."""
    settings()
    egress.admit_content("https://api.example.com", "text", accepted=True)
    settings(egress_hosts=["api.example.com"])
    with pytest.raises(EgressRefused, match="not encrypted"):
        egress.admit_content("http://api.example.com", "text", accepted=True)
    settings(egress_hosts=["http://api.example.com"])
    egress.admit_content("http://api.example.com", "text", accepted=True)


def test_a_caller_that_encrypts_by_itself_needs_no_http_entry(settings):  # noqa: F811
    settings(egress_hosts=["8.8.8.8"])
    egress.admit_content("postgresql://8.8.8.8:5432", "text", tls=True)
    with pytest.raises(EgressRefused, match="external host, egress_policy"):
        egress.admit_content("postgresql://8.8.4.4:5432", "text", tls=True)


@pytest.mark.resolves_dns
def test_text_to_a_name_follows_its_addresses(settings, resolver):  # noqa: F811
    resolver.answers.update(
        {
            "box": ["10.0.0.5"],
            "mixed": ["10.0.0.6", "8.8.8.8"],
            "public": ["8.8.8.8"],
            "box.tail1.ts.net": ["100.101.102.103"],
        }
    )
    settings()
    assert egress.admit_content("http://box:1", "text").where == PRIVATE_NETWORK
    assert egress.admit_content("http://mixed:1", "text").addresses == ("10.0.0.6",)
    # A library that looks it up again can end at the other address.
    with pytest.raises(EgressRefused, match="external host"):
        egress.admit_content("http://mixed:1", "text", pinned=False)
    for url in ("http://public:1", "http://box.tail1.ts.net:1"):
        with pytest.raises(EgressRefused, match="external host, not encrypted"):
            egress.admit_content(url, "text")
    settings(egress_hosts=["box.tail1.ts.net"])
    assert egress.admit_content("http://box.tail1.ts.net:1", "text").where == PRIVATE_NETWORK


@pytest.mark.resolves_dns
@pytest.mark.parametrize("level", ["ask", "local-only"])
def test_a_name_that_was_not_found_is_not_called_external(settings, resolver, level):  # noqa: F811
    """A machine of the network that is off. To list it as an external host is not the answer."""
    settings(egress_policy=level)
    with pytest.raises(EgressRefused) as raised:
        egress.admit_content("http://gpu-box:8000", "text")
    assert "http://gpu-box:8000 (a name that was not found" in str(raised.value)
    assert "egress_hosts" not in raised.value.remedy and "that its machine is on" in (
        raised.value.remedy
    )
    # Behind a proxy that knows the name, the user can still list it.
    settings(egress_hosts=["http://gpu-box"])
    assert egress.admit_content("http://gpu-box:8000", "text").where == EXTERNAL


@pytest.mark.parametrize(
    "url, entries, remedy",
    [
        (
            "https://api.example.com/v1?key=hunter2",
            [],
            'To allow it, add "api.example.com" to egress_hosts in {path}.',
        ),
        (
            "https://api.example.com:8443",
            [],
            'To allow it, add "api.example.com:8443" to egress_hosts in {path}.',
        ),
        (
            "https://[2001:DB8::1]:1",
            [],
            'To allow it, add "[2001:db8::1]:1" to egress_hosts in {path}.',
        ),
        (
            "http://8.8.8.8:8000",
            [],
            'Use https, or add "http://8.8.8.8:8000" to egress_hosts in {path}: then it travels '
            "unencrypted.",
        ),
        (
            "http://gpu-box.tail1.ts.net:8000",
            [],
            'If all its addresses are private, add "gpu-box.tail1.ts.net:8000" to egress_hosts in '
            '{path}. If not, use https, or add "http://gpu-box.tail1.ts.net:8000" to egress_hosts '
            "in {path}: then it travels unencrypted.",
        ),
        (
            "http://api.example.com",
            ["api.example.com"],
            'Use https, or add "http://api.example.com" to egress_hosts in {path}: then it travels '
            "unencrypted.",
        ),
        (
            "tcp://8.8.8.8:19530",
            [],
            'To allow it, add "http://8.8.8.8:19530" to egress_hosts in {path}: then it travels '
            "unencrypted.",
        ),
        ("redis://8.8.8.8", [], "The address must start with http:// or https://."),
        ("https://", [], "The address cannot be read."),
    ],
)
def test_the_remedy_names_the_entry_to_write(settings, resolver, url, entries, remedy):  # noqa: F811
    path = settings(egress_hosts=entries)
    with pytest.raises(EgressRefused) as raised:
        egress.admit_content(url, "embeddings")
    assert raised.value.remedy == remedy.format(path=path)
    assert "hunter2" not in str(raised.value)


def test_the_entry_in_the_remedy_allows_it(settings):  # noqa: F811
    for url in (
        "https://a.example.com",
        "http://8.8.8.8:1",
        "https://[2001:db8::1]:1",
        "tcp://8.8.8.8:2",
    ):
        settings()
        with pytest.raises(EgressRefused) as raised:
            egress.admit_content(url, "embeddings")
        settings(egress_hosts=[raised.value.remedy.split('"')[1]])
        egress.admit_content(url, "embeddings")


@pytest.mark.parametrize("url", ["https://api.example.com", "http://8.8.8.8", f"http://{_LAN}"])
def test_the_text_of_such_a_refusal_is_no_instruction_for_an_agent(settings, url):  # noqa: F811
    path = settings()
    with pytest.raises(EgressRefused) as raised:
        egress.admit_content(url, "embeddings")
        egress.admit_credential(url, "a key")
    for instruction in ("config.json", str(path), "egress_hosts", '"http://', "add "):
        assert instruction not in str(raised.value)
    assert "only the user can allow it" in str(raised.value)


# ── Keys ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("level", ["ask", "local-only"])
@pytest.mark.parametrize(
    "url, entries, allowed",
    [
        ("http://127.0.0.1:8000", [], True),
        (f"https://{_LAN}:8000", [], True),
        (f"http://{_LAN}:8000", [], False),
        (f"http://{_LAN}:8000", [_LAN], False),
        (f"http://{_LAN}:8000", [f"http://{_LAN}:1"], False),
        (f"http://{_LAN}:8000", [f"http://{_LAN}"], True),
        ("http://100.101.102.103", [], False),
        ("tcp://10.0.0.5:19530", [], False),
        ("tcp://10.0.0.5:19530", ["http://10.0.0.5"], True),
    ],
)
def test_a_key_to_another_machine_is_encrypted(settings, level, url, entries, allowed):  # noqa: F811
    path = settings(egress_policy=level, egress_hosts=entries)
    if allowed:
        egress.admit_credential(url, "a key")
        return
    with pytest.raises(EgressRefused) as raised:
        egress.admit_credential(url, "a key")
    assert str(raised.value) == (
        f"Refused: a key to {url} (private network, not encrypted: only the user can allow it)."
    )
    assert f'" to egress_hosts in {path}: then it travels unencrypted.' in raised.value.remedy


def test_a_key_to_an_external_host_is_encrypted(settings):  # noqa: F811
    settings()
    egress.admit_credential("https://api.example.com", "a key")
    with pytest.raises(EgressRefused, match="external host, not encrypted"):
        egress.admit_credential("http://api.example.com", "a key")
    settings(egress_hosts=["http://api.example.com"])
    egress.admit_credential("http://api.example.com", "a key")


@pytest.mark.parametrize(
    "header", ["Authorization", "authorization", "api-key", "X-API-Key", "Proxy-Authorization"]
)
def test_no_request_carries_a_key_in_the_clear(settings, monkeypatch, header):  # noqa: F811
    """Also from a caller that does not ask for the key itself."""
    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_k: _answered())
    settings()
    for add in (Request.add_header, Request.add_unredirected_header):
        request = Request(f"http://{_LAN}:8000/v1")
        add(request, header, "Bearer hunter2")
        with pytest.raises(EgressRefused, match="a key or token to http://192.168.1.20:8000 "):
            _net.urlopen(request, timeout=1)
        settings(egress_hosts=[f"http://{_LAN}:8000"])
        with pytest.raises(_Answered):
            _net.urlopen(request, timeout=1)
        settings()
    with pytest.raises(_Answered):
        _net.urlopen(Request(f"http://{_LAN}:8000/v1", headers={"User-Agent": "x"}), timeout=1)


def test_the_token_of_a_peer_is_encrypted(settings, monkeypatch):  # noqa: F811
    sent = []

    def urlopen(request, timeout):
        sent.append(request)
        raise TimeoutError

    monkeypatch.setattr("mempalace._net.urlopen", urlopen)
    settings()
    with pytest.raises(transport.TransportRefused) as raised:
        transport.http_request("http://100.101.102.103:8765", "hunter2", "/sync/ops")
    assert "Refused: the token of a peer to http://100.101.102.103:8765 (" in str(raised.value)
    assert '"http://100.101.102.103:8765"' in raised.value.remedy
    assert not sent
    for url, token in (
        ("http://100.101.102.103:8765", ""),
        # ``peers.json`` is the consent for the host.
        ("https://hub.example.com", "hunter2"),
    ):
        with pytest.raises(transport.TransportError):
            transport.http_request(url, token, "/sync/ops")
    assert len(sent) == 2


# ── The hub ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "own, other, here",
    [
        (("127.0.0.1", 1), ("127.0.0.2", 2), True),
        (("192.168.1.5", 1), ("192.168.1.5", 2), True),
        (("192.168.1.5", 1), ("192.168.1.20", 2), False),
        (("fd00::1", 1, 0, 0), ("fd00::1", 2, 0, 0), True),
        (("fe80::1%eth0", 1, 0, 2), ("fe80::1%eth0", 2, 0, 2), True),
        (("::ffff:10.0.0.1", 1, 0, 0), ("10.0.0.1", 2), True),
        (("fd00::1", 1, 0, 0), ("fd00::2", 2, 0, 0), False),
    ],
)
def test_a_connection_to_an_address_of_this_machine_does_not_leave_it(own, other, here):
    connection = SimpleNamespace(getsockname=lambda: own, getpeername=lambda: other)
    assert egress.stays_here(connection) is here


def test_the_token_of_the_hub_does_not_leave_this_machine_in_the_clear(
    settings,  # noqa: F811
    monkeypatch,
    tmp_path,
):
    """A hub that listens on an address of the network is used from its own machine as before.
    The address of the stand-in is taken for one of the network."""
    monkeypatch.setattr(egress, "_where", lambda _address: PRIVATE_NETWORK)
    monkeypatch.setattr(server_registry, "load_server_tokens", lambda _palace: ("hunter2",))
    settings()
    hub = ProvingHub(level="ask")
    try:
        client = HubClient(str(tmp_path), hub.info(pid=1))
        client.call_tool("mempalace_status", {})
        assert hub.tokens == ["Bearer hunter2"]
        monkeypatch.setattr(egress, "stays_here", lambda _connection: False)
        with pytest.raises(EgressRefused, match="the token of the palace hub to http://127") as r:
            client.call_tool("mempalace_status", {})
        assert "hunter2" not in str(r.value) and len(hub.tokens) == 1
        settings(egress_hosts=["http://127.0.0.1"])
        client.call_tool("mempalace_status", {})
        assert len(hub.tokens) == 2
        # Without a token there is nothing to protect that the hub does not give to anybody.
        settings()
        monkeypatch.setattr(server_registry, "load_server_tokens", lambda _palace: ())
        client.call_tool("mempalace_status", {})
    finally:
        hub.stop()


# ── Embeddings ───────────────────────────────────────────────────────────


@pytest.fixture
def requests(monkeypatch):
    """Every request that got as far as the network; each is answered with one vector."""
    sent = []

    class Reply(SimpleNamespace):
        def read(self):
            return json.dumps({"data": [{"index": 0, "embedding": [1.0, 0.0]}]}).encode()

        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda self, *_: None  # noqa: E731

    def urlopen(request, timeout=None):
        sent.append(request)
        return Reply()

    monkeypatch.setattr(llm_client, "urlopen", urlopen)
    monkeypatch.setattr(embedding, "_EF_CACHE", {})
    return sent


def test_a_listed_name_is_not_looked_up_for_each_question(settings, resolver, monkeypatch):  # noqa: F811
    """One request asks several times, and an embedding server gets many requests. A verdict that
    the name is external does not hold for ever: the network it belongs to can come up."""
    now = [100.0]
    monkeypatch.setattr(egress, "time", SimpleNamespace(monotonic=lambda: now[0]))
    settings(egress_hosts=["embed.example.com", "box.tail1.ts.net"])
    for _ in range(3):
        assert egress.judge("https://embed.example.com").where == EXTERNAL
        assert egress.judge("https://box.tail1.ts.net").where == EXTERNAL
    assert resolver.asked == ["embed.example.com", "box.tail1.ts.net"]
    resolver.answers["box.tail1.ts.net"] = ["100.101.102.103"]
    now[0] += 29
    assert egress.judge("https://box.tail1.ts.net").where == EXTERNAL
    now[0] += 2
    assert egress.judge("https://box.tail1.ts.net").where == PRIVATE_NETWORK


def test_text_is_embedded_only_where_the_user_listed(settings, requests):  # noqa: F811
    path = settings()
    embed = embedding.OpenAICompatEmbeddingFunction("https://embed.example.com", "m", "k")
    with pytest.raises(embedding.EmbeddingRefused) as raised:
        embed(["The team moved the release to Friday."])
    assert str(raised.value).startswith("Refused: text to embed to https://embed.example.com (")
    assert raised.value.remedy == (
        f'To allow it, add "embed.example.com" to egress_hosts in {path}.'
    )
    assert not requests
    settings(egress_hosts=["embed.example.com"])
    assert len(embed(["The team moved the release to Friday."])) == 1
    assert requests[0].full_url == "https://embed.example.com/v1/embeddings"
    # The function keeps no answer: it is refused again once the entry is gone.
    settings()
    with pytest.raises(embedding.EmbeddingRefused):
        embed(["x"])


def test_the_key_of_an_embedding_server_is_encrypted(settings, requests):  # noqa: F811
    settings()
    url = f"http://{_LAN}:8000"
    embedding.OpenAICompatEmbeddingFunction(url, "m")(["x"])
    embed = embedding.OpenAICompatEmbeddingFunction(url, "m", "k")
    with pytest.raises(embedding.EmbeddingRefused, match="not encrypted") as raised:
        embed(["x"])
    assert f'"http://{_LAN}:8000"' in raised.value.remedy
    assert len(requests) == 1
    settings(egress_hosts=[url])
    embed(["x"])
    assert requests[1].get_header("Authorization") == "Bearer k"


def test_variables_alone_send_no_text(settings, requests, monkeypatch):  # noqa: F811
    settings()
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_URL", "https://embed.example.com")
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_MODEL", "m")
    monkeypatch.setenv("MEMPALACE_EMBEDDING_API_KEY", "k")
    embed = embedding.get_embedding_function(model="openai-compat")
    with pytest.raises(embedding.EmbeddingRefused):
        embed(["x"])
    assert not requests


def test_only_a_listed_embedding_server_is_said_to_get_the_text(settings, caplog, monkeypatch):  # noqa: F811
    monkeypatch.setattr(embedding, "first_time", lambda *_: True)
    settings()
    with caplog.at_level(logging.WARNING):
        embedding.OpenAICompatEmbeddingFunction("https://embed.example.com", "m")
        assert "leaves this machine" not in caplog.text
        settings(egress_hosts=["embed.example.com"])
        embedding.OpenAICompatEmbeddingFunction("https://embed.example.com", "m")
    assert "https://embed.example.com is outside" in caplog.text


# ── Language models ──────────────────────────────────────────────────────


def test_a_yes_to_an_external_llm_is_no_yes_to_plain_http(settings, requests):  # noqa: F811
    settings(egress_hosts=["llm.example.com"])
    for provider in (
        OllamaProvider("m", endpoint="http://llm.example.com"),
        OpenAICompatProvider("m", endpoint="http://llm.example.com/v1"),
    ):
        provider.external_use_accepted = True
        with pytest.raises(EgressRefused, match="not encrypted"):
            provider.admit()
        with pytest.raises(LLMError, match="Refused: text for the LLM .*not encrypted"):
            provider.classify("s", "u")
    assert not requests


def test_a_listed_host_is_no_consent_for_an_llm(settings, requests):  # noqa: F811
    """What goes to an LLM is other text, and each run needs its own yes."""
    settings(egress_hosts=["http://llm.example.com"])
    for scheme in ("http", "https"):
        provider = OllamaProvider("m", endpoint=f"{scheme}://llm.example.com")
        provider.admit()
        with pytest.raises(LLMError, match="Pass --accept-external-llm"):
            provider.classify("s", "u")
    cfg = closet_llm.LLMConfig("https://llm.example.com/v1", "k", "m")
    assert "Pass --accept-external-llm" in cfg.egress_error()
    assert not requests


def test_an_external_llm_that_was_accepted_does_not_have_to_be_listed(settings, requests):  # noqa: F811
    settings()
    provider = OpenAICompatProvider("m", endpoint="https://llm.example.com/v1", api_key="k")
    provider.external_use_accepted = True
    provider.admit()
    with pytest.raises(LLMError, match="(?i)empty|shape|unexpected|content"):  # it is no chat
        provider.classify("s", "u")
    assert [request.get_header("Authorization") for request in requests] == ["Bearer k"]


def test_the_key_of_an_llm_is_encrypted(settings, requests):  # noqa: F811
    url = f"http://{_LAN}:8000"
    made = (
        OpenAICompatProvider("m", endpoint=url, api_key="k"),
        AnthropicProvider("m", endpoint=url, api_key="k"),
    )
    settings()
    for provider in made:
        with pytest.raises(EgressRefused, match="a key with text for the LLM to http://192"):
            provider.admit()
        with pytest.raises(LLMError, match="not encrypted"):
            provider.classify("s", "u")
    cfg = closet_llm.LLMConfig(f"{url}/v1", "k", "m")
    assert "not encrypted" in cfg.egress_error() and "egress_hosts" in cfg.egress_error()
    assert closet_llm._call_llm(cfg, "notes.md", "w", "r", "text") == (None, None)
    assert not requests
    settings(egress_hosts=[url])
    for provider in made:
        provider.admit()
    assert cfg.egress_error() is None
    settings()
    OpenAICompatProvider("m", endpoint=url).admit()
    assert closet_llm.LLMConfig(f"{url}/v1", None, "m").egress_error() is None


# ── Backends ─────────────────────────────────────────────────────────────


def _uses(backend, server, key):
    if backend == "qdrant":
        config = _QdrantConfig(url=f"http://{server}", api_key=key)
        return (
            lambda: QdrantBackend()._client(config),
            lambda: _QdrantRESTClient(config).request("GET", "/collections"),
        )
    from mempalace.backends.milvus import MilvusBackend

    made = MilvusBackend()
    return tuple(
        lambda config=config: made._client(config)
        for config in (
            _MilvusConfig(uri=f"http://{server}", token=key),
            _MilvusConfig(uri=f"tcp://{server}", token=key),
            *([_MilvusConfig(uri=f"http://me:{key}@{server}")] if key else []),
        )
    )


@pytest.mark.parametrize("backend", ["qdrant", "milvus"])
@pytest.mark.parametrize("level", ["ask", "local-only"])
def test_the_key_of_a_backend_is_encrypted(settings, libraries, backend, level):  # noqa: F811
    server = f"{_LAN}:7000"
    path = settings(egress_policy=level)
    for use in _uses(backend, server, "hunter2"):
        with pytest.raises(BackendRefused) as raised:
            use()
        assert f"Refused: the key of backend {backend} to " in str(raised.value)
        assert "(private network, not encrypted: " in str(raised.value)
        assert "hunter2" not in str(raised.value) + raised.value.remedy
        assert f'"http://{server}" to egress_hosts in {path}' in raised.value.remedy
    assert not libraries.opened
    here = _uses(backend, "127.0.0.1:7000", "hunter2")
    settings(egress_policy=level, egress_hosts=[f"http://{server}"])
    for use in (*here, *_uses(backend, server, "hunter2")):
        try:
            use()
        except _Answered:
            pass
    settings(egress_policy=level)
    for use in _uses(backend, server, None):
        try:
            use()
        except _Answered:
            pass
    assert libraries.opened


def test_a_milvus_global_cluster_has_to_be_listed(settings, libraries):  # noqa: F811
    uri = "https://in01-global-cluster.example.com:443"
    settings()
    with pytest.raises(BackendRefused, match="the palace, backend milvus, to https://in01"):
        _open_milvus(libraries, uri)
    settings(egress_hosts=["in01-global-cluster.example.com"])
    assert _open_milvus(libraries, uri) == {"uri": uri}


@pytest.mark.parametrize(
    "dsn, variables, refused",
    [
        ({"host": _LAN, "password": "pw"}, {}, False),
        ({"hostaddr": _LAN, "password": "pw"}, {"PGHOST": "db"}, False),
        ({"password": "pw"}, {"PGHOST": _LAN}, True),
        ({"host": "localhost", "password": "pw"}, {"PGHOSTADDR": _LAN}, True),
        ({"host": "localhost", "password": "pw"}, {"PGHOST": _LAN}, False),
        ({"password": "pw"}, {"PGHOST": "127.0.0.1"}, False),
        ({"password": "pw"}, {"PGHOST": "/run/pg"}, False),
        ({"password": "pw"}, {}, False),
        # The password comes from the same place as the server, or there is none.
        ({}, {"PGHOST": _LAN, "PGPASSWORD": "pw"}, False),
        ({"password": ""}, {"PGHOST": _LAN}, False),
    ],
)
def test_a_password_in_the_dsn_goes_to_the_server_of_the_dsn(
    settings,  # noqa: F811
    monkeypatch,
    dsn,
    variables,
    refused,
):
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    for level in ("ask", "local-only"):
        path = settings(egress_policy=level)
        if not refused:
            _libpq.target(dsn)
            continue
        with pytest.raises(BackendRefused) as raised:
            _libpq.target(dsn)
        assert "Refused: the password in the pgvector DSN to postgresql://192.168" in str(
            raised.value
        )
        assert "pw" not in str(raised.value) + raised.value.remedy
        assert "Write the server in the DSN" in raised.value.remedy
        assert f'"{_LAN}:5432" to egress_hosts in {path}' in raised.value.remedy
        settings(egress_policy=level, egress_hosts=[_LAN])
        _libpq.target(dsn)


# ── A key that config.json holds ─────────────────────────────────────────

_KEYS = {
    "embedding_api_key": ("embedding_api_url", "MEMPALACE_EMBEDDING_API_URL"),
    "qdrant_api_key": ("qdrant_url", "MEMPALACE_QDRANT_URL"),
    "milvus_token": ("milvus_uri", "MEMPALACE_MILVUS_URI"),
}


def _made(name):
    """The key as the setting gives it, and as the code that sends it gets it."""
    config = MempalaceConfig()
    if name == "qdrant_api_key":
        return getattr(config, name), _QdrantConfig.from_options().api_key
    if name == "milvus_token":
        return getattr(config, name), _MilvusConfig.from_options().token
    return (getattr(config, name),)


@pytest.mark.parametrize("name", _KEYS)
@pytest.mark.parametrize(
    "stored, variable, entries, sent",
    [
        ("https://a.example.com", None, [], True),
        ("https://a.example.com", "https://b.example.com", [], False),
        ("https://a.example.com", f"http://{_LAN}:8000", [], False),
        ("https://a.example.com", "http://127.0.0.1:8000", [], False),
        ("https://a.example.com", "https://a.example.com:8443", [], False),
        ("https://a.example.com", "http://a.example.com:443", [], False),
        (None, "https://b.example.com", [], False),
        # The variable says the same server, or one that the user listed.
        ("https://a.example.com/x", "https://A.example.com.:443/y", [], True),
        ("https://a.example.com", "https://b.example.com", ["b.example.com"], True),
        (None, f"http://{_LAN}:8000", [_LAN], True),
        (None, f"http://{_LAN}:8000", [f"http://{_LAN}:8000"], True),
    ],
)
def test_a_stored_key_goes_to_the_server_that_is_stored_beside_it(
    settings,  # noqa: F811
    monkeypatch,
    caplog,
    name,
    stored,
    variable,
    entries,
    sent,
):
    beside, environment = _KEYS[name]
    values = {name: "hunter2", "egress_hosts": entries}
    if stored:
        values[beside] = stored
    settings(**values)
    if variable:
        monkeypatch.setenv(environment, variable)
    monkeypatch.setattr("mempalace.config.first_time", lambda *_: True)
    for given in _made(name):
        assert given == ("hunter2" if sent else None)
    said = [record.getMessage() for record in caplog.records]
    assert bool(said) is (not sent)
    for line in said:
        assert f"{name} in config.json is not sent to {_net.url_origin(variable)}" in line
        assert "hunter2" not in line and f"MEMPALACE_{name.upper()}" in line
    # A key from the environment is for the server from the environment.
    monkeypatch.setenv(f"MEMPALACE_{name.upper()}", "own")
    assert set(_made(name)) == {"own"}


def test_a_stored_key_goes_to_the_server_that_is_the_default(settings):  # noqa: F811
    settings(qdrant_api_key="hunter2", milvus_token="hunter2")
    assert set(_made("qdrant_api_key")) == set(_made("milvus_token")) == {"hunter2"}


def test_a_stored_key_does_not_go_to_a_server_that_a_caller_names(settings):  # noqa: F811
    settings(
        qdrant_url="https://a.example.com",
        qdrant_api_key="hunter2",
        milvus_uri="https://a.example.com",
        milvus_token="hunter2",
    )
    elsewhere = "https://b.example.com"
    assert _QdrantConfig.from_options({"url": elsewhere}).api_key is None
    assert _MilvusConfig.from_options({"uri": elsewhere}).token is None
    assert _QdrantConfig.from_options({"url": "https://a.example.com"}).api_key == "hunter2"
    assert _MilvusConfig.from_options({"uri": "https://a.example.com"}).token == "hunter2"
    assert _QdrantConfig.from_options({"url": elsewhere, "api_key": "k"}).api_key == "k"


def test_the_answer_about_a_stored_key_is_said_once(settings, monkeypatch, caplog):  # noqa: F811
    _once.reset()
    settings(qdrant_api_key="hunter2")
    monkeypatch.setenv("MEMPALACE_QDRANT_URL", "https://once.example.com")
    for _ in range(3):
        assert MempalaceConfig().qdrant_api_key is None
    assert len(caplog.records) == 1


# ── Code of other packages ───────────────────────────────────────────────


def test_an_add_on_has_to_be_listed(settings, add_ons):  # noqa: F811
    kind = "backend" if add_ons.get.__name__ == "get_backend" else "source"
    path = settings()
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises((BackendRefused, EgressRefused)) as raised:
            get("silent")
        assert '"silent" of another package' in str(raised.value)
        assert "only the user can allow it" in str(raised.value)
        assert raised.value.remedy == (
            "The package does not say where it connects. To allow it, add "
            f'"{kind}:silent" to egress_hosts in {path}.'
        )
        assert (kind == "backend") is isinstance(raised.value, BackendRefused)
    settings(egress_hosts=[f"{kind}:silent"])
    assert add_ons.get("silent") and add_ons.get_class("silent") is add_ons.silent
    other = "source" if kind == "backend" else "backend"
    settings(egress_hosts=[f"{other}:silent", "silent"])
    with pytest.raises((BackendRefused, EgressRefused)):
        add_ons.get("silent")


def test_an_add_on_that_says_where_it_connects_needs_those_hosts(settings, add_ons):  # noqa: F811
    kind = "backend" if add_ons.get.__name__ == "get_backend" else "source"
    settings()
    add_ons.saying = ["http://10.0.0.5:1", "tcp://127.0.0.1:2"]
    assert add_ons.get("acme")
    add_ons.saying = ["http://10.0.0.5:1", "https://x.example.com/v1?key=hunter2"]
    for get in (add_ons.get, add_ons.get_class):
        with pytest.raises((BackendRefused, EgressRefused), match="https://x.example.com ") as r:
            get("acme")
        assert "hunter2" not in str(r.value) and '"x.example.com"' in r.value.remedy
    for entry in ("x.example.com", f"{kind}:acme"):
        settings(egress_hosts=[entry])
        assert add_ons.get("acme")


def test_a_listed_add_on_is_judged_outside_ask_all_the_same(settings, add_ons):  # noqa: F811
    add_ons.saying = ["https://x.example.com"]
    for level in _STRICT:
        settings(
            egress_policy=level, egress_hosts=["backend:silent", "source:silent", "backend:acme"]
        )
        for name in ("silent", "acme"):
            with pytest.raises((BackendRefused, EgressRefused)):
                add_ons.get(name)


# ── One question for each server ─────────────────────────────────────────


@pytest.mark.parametrize("backend", ["qdrant", "pgvector", "milvus"])
def test_a_palace_goes_to_an_external_server_only_when_it_is_listed(
    settings,  # noqa: F811
    libraries,  # noqa: F811
    monkeypatch,
    backend,
):
    server = "db.example.com:7000"
    config = {
        "qdrant": lambda: _uses("qdrant", server, None),
        "milvus": lambda: _uses("milvus", server, None),
        "pgvector": lambda: (_pgvector(server)._connect,),
    }[backend]
    path = settings()
    for use in config():
        with pytest.raises(BackendRefused) as raised:
            use()
        assert f"Refused: the palace, backend {backend}, to " in str(raised.value)
        assert f" to egress_hosts in {path}" in raised.value.remedy
    settings(egress_hosts=[server])
    if backend == "pgvector":
        _pgvector(server)._connect()
        # The palace travels on the same connection, with or without a password.
        assert libraries.opened[-1]["sslmode"] == "require"
        return
    for use in config():
        with pytest.raises(BackendRefused, match="external host, not encrypted"):
            use()
    assert not libraries.opened
    settings(egress_hosts=[f"http://{server}"])
    for use in config():
        try:
            use()
        except _Answered:
            pass
    assert libraries.opened


def _pgvector(server):
    return _PgVectorClient(_PgVectorConfig(dsn=f"postgresql://{server}/x"))


def test_an_open_connection_is_closed_once_the_entry_is_gone(settings, libraries, monkeypatch):  # noqa: F811
    settings(egress_hosts=["db.example.com"])
    client = _pgvector("db.example.com:7000")
    client._connect()
    client._connect()
    assert len(libraries.opened) == 1
    settings()
    with pytest.raises(BackendRefused):
        client._connect()
    assert libraries.closed


def test_a_qdrant_palace_is_created_only_where_the_user_listed(settings, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr("mempalace._net.urlopen", lambda *_a, **_k: pytest.fail("a request"))
    settings()
    monkeypatch.setenv("MEMPALACE_QDRANT_URL", "https://qdrant.example.com")
    palace = tmp_path / "palace"
    with pytest.raises(BackendRefused):
        QdrantBackend().get_collection(
            palace=PalaceRef(id=str(palace), local_path=str(palace)),
            collection_name="mempalace_drawers",
            create=True,
        )
    assert not palace.exists()
