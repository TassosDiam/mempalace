"""Who says that secret redaction is off: every route a mine takes, and the MCP status tool.

``mempalace status`` and the hook log have their own tests in test_cli.py and test_hooks_cli.py.
"""

from __future__ import annotations

import json

import pytest
from _mcp_server_helpers import _patch_mcp_server

CONFIG_OFF = '{"redact_secrets": false}'
NOTICE = (
    "Secret redaction is off (redact_secrets is false in config.json):"
    " secrets in new text are stored as they are."
)
LINE = f"  Note:    {NOTICE}"


@pytest.fixture(autouse=True)
def cfg(tmp_path, monkeypatch):
    folder = tmp_path / "redaction-config"
    folder.mkdir()
    monkeypatch.setenv("MEMPALACE_CONFIG_DIR", str(folder))
    monkeypatch.delenv("MEMPALACE_REDACT_SECRETS", raising=False)
    return folder


@pytest.fixture
def off(cfg):
    (cfg / "config.json").write_text(CONFIG_OFF)


@pytest.fixture
def source(tmp_path):
    folder = tmp_path / "source"
    folder.mkdir()
    (folder / "notes.md").write_text("The spire keeps its lamp lit through the night.\n" * 8)
    return folder


def _said(text: str) -> list:
    return [line for line in text.splitlines() if "redaction" in line or "Note:" in line]


def _mine(mode, source, palace, dry_run=False):
    if mode == "projects":
        from mempalace.miner import mine

        mine(str(source), str(palace), dry_run=dry_run)
    elif mode == "convos":
        from mempalace.convo_miner import mine_convos

        mine_convos(str(source), str(palace), dry_run=dry_run)
    else:
        from mempalace.format_miner import mine_formats

        mine_formats(str(source), str(palace), dry_run=dry_run)


# ── The three miners ─────────────────────────────────────────────────────

modes = pytest.mark.parametrize("mode", ["projects", "convos", "extract"])


@modes
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_mine_says_in_its_header_that_redaction_is_off(
    off, source, tmp_path, capsys, mode, dry_run
):
    _mine(mode, source, tmp_path / "palace", dry_run)
    out = capsys.readouterr().out
    assert _said(out) == [LINE]
    # In the header, so it is read before the first file is filed and Ctrl-C still helps.
    assert out.index("  Palace:") < out.index(LINE) < out.index("-" * 55)


@modes
def test_a_mine_names_the_variable_that_turned_redaction_off(
    source, tmp_path, monkeypatch, capsys, mode
):
    monkeypatch.setenv("MEMPALACE_REDACT_SECRETS", "off")
    _mine(mode, source, tmp_path / "palace", dry_run=True)
    (line,) = _said(capsys.readouterr().out)
    assert line.startswith("  Note:    Secret redaction is off (MEMPALACE_REDACT_SECRETS=off):")


@modes
@pytest.mark.parametrize("config", ["{}", '{"redact_secrets": "off"}'])
def test_a_mine_says_nothing_while_redaction_is_on(cfg, source, tmp_path, capsys, mode, config):
    (cfg / "config.json").write_text(config)
    _mine(mode, source, tmp_path / "palace")
    assert _said(capsys.readouterr().out) == []


# ── A source adapter has no header of its own ────────────────────────────


@pytest.fixture
def adapter():
    from mempalace.sources import (
        AdapterSchema,
        BaseSourceAdapter,
        DrawerRecord,
        register,
        reset_adapters,
        unregister,
    )

    class _OneRecord(BaseSourceAdapter):
        name = "one-record"
        adapter_version = "0.1.0"

        @classmethod
        def egress_targets(cls):
            return ()

        def ingest(self, *, source, palace):
            print("ingest begins")
            yield DrawerRecord(content="adapter content", source_file="one://record")

        def describe_schema(self):
            return AdapterSchema(version="1.0", fields={})

    register("one-record", _OneRecord)
    yield "one-record"
    unregister("one-record")
    reset_adapters()


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_source_adapter_mine_says_it_before_the_adapter_runs(
    off, adapter, tmp_path, capsys, dry_run
):
    from mempalace import cli

    cli.mine_source_adapter(
        source_name=adapter,
        source_path=str(tmp_path),
        palace_path=str(tmp_path / "palace"),
        dry_run=dry_run,
    )
    out = capsys.readouterr().out
    assert _said(out) == [LINE]
    assert out.index(LINE) < out.index("ingest begins")


def test_a_source_adapter_mine_says_nothing_while_redaction_is_on(adapter, tmp_path, capsys):
    from mempalace import cli

    cli.mine_source_adapter(
        source_name=adapter,
        source_path=str(tmp_path),
        palace_path=str(tmp_path / "palace"),
        dry_run=True,
    )
    assert _said(capsys.readouterr().out) == []


# ── Routes that run the mine in another process ──────────────────────────


@pytest.mark.parametrize("extra", [{}, {"source_adapter": "one-record"}])
def test_a_daemon_job_hands_the_line_back_to_the_terminal(
    off, adapter, source, tmp_path, capsys, extra
):
    from mempalace import service

    job = {"source": str(source), "palace_path": str(tmp_path / "palace"), "dry_run": True}
    result = service.execute_job("mine", {**job, **extra})
    assert result["success"], result
    assert _said(capsys.readouterr().out) == []
    service.print_job_result(result)
    assert _said(capsys.readouterr().out) == [LINE]


@pytest.fixture
def server(monkeypatch, config, kg):
    from mempalace import mcp_server

    _patch_mcp_server(monkeypatch, config, kg)
    return mcp_server


def test_the_mcp_mine_says_it_once_in_a_short_summary(off, server, source):
    result = server.tool_mine(source=str(source), mode="convos", dry_run=True)
    assert result["success"], result
    assert _said(result["output"]) == [LINE]


@pytest.mark.parametrize("state", ["off", "on"])
def test_the_mcp_mine_keeps_it_when_the_header_is_cut_away(server, cfg, source, monkeypatch, state):
    # Only the end of a long summary is returned, and the line is at its start. A terminal mine
    # sent to a hub prints this same field.
    if state == "off":
        (cfg / "config.json").write_text(CONFIG_OFF)

    def long_mine(*args, **kwargs):
        print(LINE if state == "off" else "")
        print("  + filed\n" * 1000)

    monkeypatch.setattr("mempalace.miner.mine", long_mine)
    result = server.tool_mine(source=str(source))
    assert result["output_truncated"] is True
    assert _said(result["output"]) == ([LINE] if state == "off" else [])
    assert result["output"].endswith("  + filed\n\n")
    if state == "off":
        assert result["output"].startswith(LINE + "\n")


# ── The MCP status tool ──────────────────────────────────────────────────


def _status(server) -> dict:
    call = {"name": "mempalace_status", "arguments": {}}
    response = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
    )
    return json.loads(response["result"]["content"][0]["text"])


@pytest.fixture(params=["fast", "client", "sqlite", "no palace"])
def status_path(request, server, monkeypatch):
    """Each way ``tool_status`` can answer."""
    if request.param != "no palace":
        request.getfixturevalue("seeded_collection")
    if request.param == "client":
        monkeypatch.setattr(server, "_sqlite_taxonomy", lambda: None)
    if request.param == "sqlite":
        monkeypatch.setattr(server, "_refresh_vector_disabled_flag", lambda: None)
        monkeypatch.setattr(server, "_vector_disabled", True)
    return request.param


def test_the_mcp_status_says_that_redaction_is_off(off, server, status_path):
    status = _status(server)
    assert status["redaction"] == NOTICE
    assert ("error" in status) == (status_path == "no palace")


def test_the_mcp_status_has_no_such_field_while_redaction_is_on(server, status_path):
    assert "redaction" not in _status(server)
