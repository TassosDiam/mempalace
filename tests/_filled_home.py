"""A home folder with a palace that was filled past every gate, for the tests of
``mempalace privacy scan``. Every value here is random and made at run time.
"""

import base64
import json
from pathlib import Path

import chromadb
import pytest
from _old_palace import _ALNUM, _rand

from mempalace.knowledge_graph import KnowledgeGraph
from mempalace.privacy_check.scan import scan
from mempalace.privacy_check.scan_report import render


def _jwt():
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    return ".".join(
        (
            part({"alg": "HS256", "typ": "JWT"}),
            part({"sub": _rand(700), "iat": 1700000000}),
            _rand(43),
        )
    )


def _private_key(lines=26):
    word = "PRIVATE" + " KEY"
    body = "\n".join(_rand(64, _ALNUM + "+/") for _ in range(lines))
    return f"-----BEGIN {word}-----\n{body}\n-----END {word}-----"


class Home:
    """A home folder with a palace in it, filled as it was before the gates."""

    def __init__(self, folder: Path):
        self.state = folder / ".mempalace"
        self.palace = self.state / "palace"
        self.palace.mkdir(parents=True)
        (self.state / "config.json").write_text("{}")
        self.values = []

    def drawers(self, rows, name="mempalace_drawers", palace=None):
        """``rows`` of (id, text, metadata), written as Chroma writes them, past every gate."""
        client = chromadb.PersistentClient(str(palace or self.palace))
        client.get_or_create_collection(name).add(
            ids=[row[0] for row in rows],
            documents=[row[1] for row in rows],
            metadatas=[{"wing": "shop", "room": "general", **row[2]} for row in rows],
            embeddings=[[1.0, float(i)] for i in range(len(rows))],
        )

    def graph(self, *facts, path=None):
        graph = KnowledgeGraph(db_path=str(path or self.palace / "knowledge_graph.sqlite3"))
        for fact in facts:
            graph.add_triple(*fact)
        graph.close()

    def secret(self, value):
        self.values.append(value)
        return value

    def scan(self, **options):
        """The report, with no value of the palace in it, nor in what is printed."""
        report = scan(str(self.palace), **options)
        self.assert_shows_none(json.dumps(report) + render(report))
        return report

    def assert_shows_none(self, text):
        for value in self.values:
            lines = [line for line in value.splitlines() if "-----" not in line]
            for piece in (line[i : i + 8] for line in lines for i in range(len(line) - 7)):
                assert piece.lower() not in text.lower(), "a piece of a value is in it"


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    monkeypatch.setenv("DSH_HOME", str(tmp_path / "home" / ".dsh"))
    monkeypatch.delenv("MEMPALACE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "0")
    yield Home(tmp_path / "home")
