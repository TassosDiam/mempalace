"""What the docs say about the network settings, checked against the code."""

import ipaddress
import json
import logging
import re
from pathlib import Path

import pytest

from mempalace import egress, egress_notices

ROOT = Path(__file__).resolve().parent.parent
GUIDE = "website/guide/network.md"
OF_EACH_PLACE = {
    "This machine": "https://127.0.0.1",
    "Private network": "https://192.168.1.20",
    "External hosts": "https://203.0.113.5",
}


def _doc(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _section(title: str, page: str = GUIDE) -> str:
    return _doc(page).split(f"\n## {title}\n", 1)[1].split("\n## ", 1)[0]


def _table(text: str) -> list:
    """The first table of ``text``: its header and rows, each a list of cells."""
    tables = [part.strip() for part in text.split("\n\n") if part.lstrip().startswith("|")]
    lines = tables[0].split("\n")
    rows = [[cell.strip() for cell in line.strip().strip("|").split(" | ")] for line in lines]
    return [rows[0], *rows[2:]]


def _blocks(kind: str, text: str) -> list:
    return re.findall(rf"```{kind}\n(.*?)```", text, re.DOTALL)


def _code(cell: str) -> list:
    return re.findall(r"`([^`]+)`", cell)


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """Writes ``config.json``; each call replaces it."""
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(tmp_path))
    monkeypatch.delenv(egress.POLICY_ENV, raising=False)

    def write(**values):
        (tmp_path / "config.json").write_text(json.dumps(values), encoding="utf-8")
        return tmp_path

    return write


@pytest.fixture
def no_resolver(monkeypatch):
    def asked(host, *_args, **_kwargs):
        raise AssertionError(f"looked up {host}")

    monkeypatch.setattr("socket.getaddrinfo", asked)


# ── The guide ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("page", [GUIDE, "website/guide/configuration.md"])
def test_both_settings_the_variable_and_each_level_are_described(page):
    text = _doc(page)
    for name in ("egress_policy", "egress_hosts", egress.POLICY_ENV):
        assert f"`{name}`" in text, name
    for level in egress.LEVELS:
        assert re.search(rf'`"?{level}"?`', text), level


def test_the_table_of_levels_is_what_the_gate_does(settings, no_resolver):
    header, *rows = _table(_section("The Levels"))
    assert {_code(row[0])[0] for row in rows} == set(egress.LEVELS)
    assert header[1:] == list(OF_EACH_PLACE)
    for row in rows:
        level = _code(row[0])[0]
        for place, said in zip(header[1:], row[1:]):
            url = OF_EACH_PLACE[place]
            settings(egress_policy=level)
            allowed = _allowed(url)
            settings(egress_policy=level, egress_hosts=["203.0.113.5"])
            listed = _allowed(url)
            expected = {(True, True): "yes", (False, False): "no"}.get((allowed, listed), "listed")
            assert (said if said in ("yes", "no") else "listed") == expected, (level, place)


def _allowed(url: str) -> bool:
    try:
        egress.admit_content(url, "text")
        return True
    except egress.EgressRefused:
        return False


def test_the_default_is_the_level_that_is_marked_so(settings):
    settings()
    marked = [row[0] for row in _table(_section("The Levels"))[1:] if "default" in row[0]]
    assert [_code(cell)[0] for cell in marked] == [egress.policy().level]


def test_the_ranges_are_those_the_gate_uses():
    text = _section("This Machine, Private Network, External")
    local, private = re.search(
        r"\*\*This machine\*\*(.*?)\n- \*\*Private network\*\*(.*?)\n", text
    ).groups()
    assert {n for n in _networks(local)} == set(egress._LOOPBACK + egress._UNSPECIFIED)
    assert {n for n in _networks(private)} == set(egress._PRIVATE)


def _networks(line: str) -> list:
    names = [name for name in _code(line) if re.search(r"[:.]", name) and name[0] in "0123456789f:"]
    return [ipaddress.ip_network(name) for name in names]


def test_each_entry_of_egress_hosts_in_the_page_can_be_read():
    header, *rows = _table(_section("Allowing a Server"))
    entries = [entry for row in rows for entry in _code(row[0])]
    assert len(entries) >= 5
    hosts, add_ons = egress._read_hosts(entries)
    assert len(hosts) + len(add_ons) == len(entries)
    assert add_ons and any(host.unencrypted for host in hosts) and any(host.port for host in hosts)


def test_the_example_settings_load_without_a_warning(settings, caplog, no_resolver):
    config = json.loads(_blocks("json", _doc(GUIDE))[0])
    settings(**config)
    with caplog.at_level(logging.WARNING, logger="mempalace.egress"):
        assert egress.policy().level == config["egress_policy"]
        assert len(egress._settings().hosts) == len(config["egress_hosts"])
    assert not caplog.records


def test_the_refusal_it_quotes_is_the_one_that_is_printed(settings, monkeypatch, no_resolver):
    quoted = _blocks("text", _section("When a Connection Is Refused"))[0].strip()
    folder = settings()
    with pytest.raises(egress.EgressRefused) as refused:
        egress.admit_content("https://embeddings.example.com/v1/embeddings", "text to embed")
    printed = f"mempalace: {egress.with_remedy(refused.value)}"
    assert printed.replace(egress.home_as_tilde(str(folder)), "~/.config/mempalace") == quoted


def test_the_status_it_quotes_is_the_one_that_is_printed(settings, no_resolver, monkeypatch):
    section = _section("Seeing What Connects")
    folder = settings(**json.loads(_blocks("json", section)[0]))
    monkeypatch.setattr("mempalace.embedding.download_needed", lambda *_args: None)
    printed = "\n".join(egress_notices.status_lines(str(folder / "palace")))
    printed = printed.replace(egress.home_as_tilde(str(folder)), "~/.config/mempalace")
    assert printed == _blocks("text", section)[0].strip()


def test_the_models_and_their_sizes_are_those_of_the_code(monkeypatch, tmp_path):
    from huggingface_hub import constants

    from mempalace import embedding

    monkeypatch.setattr(constants, "HF_HUB_OFFLINE", False)
    monkeypatch.setattr(constants, "HF_HUB_CACHE", str(tmp_path))
    monkeypatch.setattr(embedding, "in_hub_cache", lambda *_args: {})
    monkeypatch.setattr(embedding.Path, "home", lambda: tmp_path)
    rows = _table(_section("Model Files"))[1:]
    assert {_code(row[0])[0] for row in rows} == {"minilm", "embeddinggemma", "embeddinggemma2"}
    for name, size, *_rest in rows:
        assert embedding.download_needed(_code(name)[0]).size == size


def test_the_other_texts_give_the_same_size_for_minilm():
    from mempalace import embedding

    size = re.search(r'Download\("about (\d+ MB)"', _doc("mempalace/embedding.py"))[1]
    assert embedding._minilm_download("/nonexistent", "").size == f"about {size}"
    for page in ("README.md", "website/reference/cli.md", "mempalace/cli/parser.py"):
        assert re.findall(r"English-only\W{1,3}~(\d+ MB)", _joined(page)) == [size], page


def _joined(page: str) -> str:
    """The text of a page or a module, with the strings that go over a line end put together."""
    return re.sub(r'"\n\s*"', "", _doc(page))


def test_each_setting_that_names_a_server_is_in_the_table_of_connections():
    from mempalace.config import _SERVER_OF_KEY

    text = _section("What Connects")
    servers = {beside for beside, _default in _SERVER_OF_KEY.values()}
    for name in servers | {"pgvector_dsn", "MEMPALACE_LLM_ENDPOINT", "peers.json"}:
        assert f"`{name}`" in text, name


def test_the_keys_of_providers_and_where_they_go():
    source = _doc("mempalace/llm_client.py")
    section = _section("Keys and Tokens")
    pairs = set(re.findall(r'_provider_key\(\s*"([A-Z_]+)",[^)]*?"([a-z.]+)"\s*\)', source))
    assert len(pairs) == 2
    for variable, host in pairs:
        assert f"`{variable}`" in section and f"`{host}`" in section


# ── The other pages ──────────────────────────────────────────────────────


def test_the_page_can_be_found():
    assert "link: '/guide/network'" in _doc("website/.vitepress/config.mts")
    for page in (
        "README.md",
        "website/guide/configuration.md",
        "website/guide/local-models.md",
        "website/guide/redaction.md",
        "website/guide/remote-server.md",
        "website/guide/shared-brain.md",
        "website/reference/cli.md",
        "website/reference/mcp-tools.md",
    ):
        assert "guide/network" in _doc(page), page


def _anchors(page: str) -> set:
    """The anchors that VitePress gives the headings of a page."""
    text = re.sub(r"```.*?```", "", _doc(page), flags=re.DOTALL)
    titles = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {re.sub(r"[\W_]+", "-", title.lower()).strip("-") for title in titles}


def test_every_link_from_and_to_the_page_leads_to_a_heading():
    pages = [GUIDE, *(str(p.relative_to(ROOT)) for p in (ROOT / "website").rglob("*.md"))]
    followed = 0
    for page in {p for p in pages if "node_modules" not in p}:
        for target, anchor in re.findall(r"\]\((/[a-z/-]+)(?:#([\w-]+))?\)", _doc(page)):
            if page != GUIDE and target != "/guide/network":
                continue
            followed += 1
            there = f"website{target}.md"
            assert (ROOT / there).is_file(), (page, target)
            assert not anchor or anchor in _anchors(there), (page, target, anchor)
    assert followed > 10


def test_the_field_of_the_status_tool_is_described(settings, no_resolver):
    config = dict(embedding_model="openai-compat", embedding_api_model="m")
    folder = settings(**config, embedding_api_url="https://203.0.113.5/v1")
    said = egress_notices.for_an_agent(str(folder / "palace"))
    text = _section("Palace — Read Tools", "website/reference/mcp-tools.md")
    text = text.split("### `mempalace_status`", 1)[1].split("\n---", 1)[0]
    shape = re.search(r"`network` is `(\{.*?\})`", text)[1]
    assert set(re.findall(r"\w+", shape)) == set(said) | set(said["connections"][0])
    assert ", network" in re.search(r"\*\*Returns:\*\*.*", text)[0]


def test_an_example_with_a_remote_server_says_that_it_has_to_be_listed():
    """A reader who copies the example would otherwise meet a refusal."""
    for page, example, host in (
        ("website/guide/remote-server.md", "MEMPALACE_MILVUS_URI=https://", r"https://([\w.-]+)"),
        ("website/guide/configuration.md", "@db.internal", r"@([\w.-]+):5432"),
    ):
        text = _doc(page)
        line = next(line for line in text.split("\n") if example in line)
        name = re.search(host, line)[1]
        assert f'"egress_hosts": ["{name}"]' in text, page


@pytest.mark.parametrize("number", ["001-storage-backend", "002-source-adapter"])
def test_the_spec_for_authors_of_packages_has_the_method(number):
    from mempalace.backends.base import BaseBackend
    from mempalace.sources.base import BaseSourceAdapter

    text = _doc(f"docs/rfcs/{number}-plugin-spec.md")
    for cls in (BaseBackend, BaseSourceAdapter):
        assert cls.egress_targets() is None
    assert "def egress_targets(cls)" in text
    kind = "backend" if number[2] == "1" else "source"
    assert f"`{kind}:<name>`" in text and "`egress_hosts`" in text
