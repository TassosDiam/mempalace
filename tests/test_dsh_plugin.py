"""Run the DeepSeek Harness plugin's own Node test suite (``.dsh-plugin/test``).

The plugin is JavaScript, so its behaviour is tested with ``node --test``. This
wrapper puts that suite on the same ``pytest`` path CI already runs, so the
plugin cannot silently rot next to the Python it drives.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PLUGIN_DIR = Path(__file__).resolve().parent.parent / ".dsh-plugin"
NODE = shutil.which("node")


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_dsh_plugin_node_suite():
    suite = sorted(str(path) for path in (PLUGIN_DIR / "test").glob("*.test.mjs"))
    assert suite, "the DSH plugin ships a Node test suite"

    result = subprocess.run(
        [NODE, "--test", *suite],
        cwd=PLUGIN_DIR,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )

    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_plugin_reads_what_wake_up_says_of_the_wings(tmp_path):
    """The fake host has the line by hand, so here the command itself writes it."""
    project = tmp_path / "work" / "Shop-Site"
    project.mkdir(parents=True)
    (project / "mempalace.yaml").write_text("wing: St. Mary's Billing\n")
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    env.update(CLAUDE_PROJECT_DIR=str(project), MEMPALACE_SEARCH_SCOPE="project")
    env["PYTHONPATH"] = str(PLUGIN_DIR.parent)
    command = [sys.executable, "-m", "mempalace", "wake-up"]
    said = subprocess.run(
        command, cwd=tmp_path, env=env, capture_output=True, encoding="utf-8", timeout=120
    )
    assert said.returncode == 0, said.stderr
    script = (
        "import { wingsRead } from './lib/recall.js'\n"
        "console.log(JSON.stringify(wingsRead(process.argv[1])))"
    )
    read = subprocess.run(
        [NODE, "--input-type=module", "-e", script, said.stderr],
        cwd=PLUGIN_DIR,
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )
    assert json.loads(read.stdout) == ["shop_site", "St. Mary's Billing"], read.stderr
