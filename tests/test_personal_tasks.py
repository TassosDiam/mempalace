"""The id of a task is made of its goal, and that of its stream of its project. Both are cut, and half a
name matches no rule."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from mempalace import tasks
from mempalace.personal import entries
from tests.test_personal_reveal import LIST, cfg  # noqa: F401


class _Log:
    def append_event(self, **event):
        return event


def _made(goal="a goal", project="shop"):
    given = {"from_agent": "a", "to_agent": "b", "branch": "main", "done": "done"}
    made = tasks.create_task(_Log(), project=project, goal=goal, base_commit="a" * 40, **given)
    return made["task"]


@pytest.mark.parametrize(
    "goal, slug",
    [
        ("Ask Kostas Vren for the keys", "ask_person_1_for_the_keys"),
        ("ask kostas-vren, then Kostas", "ask_person_1_then_person_1_2"),
        ("x" * 30 + " Kostas Vren", "x" * 30 + "_person_1"),
        ("x" * 35 + " Kostas Vren", "x" * 35 + "_pers"),
        ("mark it as done", "person_3_it_as_done"),  # an id is read as a name, in any case
        ("write the docs", "write_the_docs"),
        ("Ξένια", "work"),
    ],
)
def test_the_id_of_a_task_has_no_part_of_a_name(goal, slug):
    event = _made(goal)
    assert event["correlation_id"].rpartition("_")[0] == f"task_{slug}"
    assert goal in event["body"]


def test_nor_has_it_where_an_id_drops_a_letter_of_it():
    entries.save({**LIST, "PERSON_6": ("Örvzyk",)})
    assert _made("ask Örvzyk now")["correlation_id"].rpartition("_")[0] == "task_ask_person_6_now"


def test_such_an_id_can_be_given_back():
    from mempalace.mcp_server import validate_tool_arguments
    from mempalace.redact_gates import output_value

    for goal in ("Ask Kostas Vren", "mark it", "on harbour-box"):
        told = output_value(_made(goal))["correlation_id"]
        assert validate_tool_arguments("mempalace_event_list", {"correlation_id": told})


@pytest.mark.parametrize(
    "project, stream",
    [
        ("Kostas Vren shop", "kostas_vren_shop"),  # as it was before, for who waits there
        ("x" * 29 + " Kostas Vren shop", "x" * 29 + "_person_1_s"),
        ("x" * 60, "x" * 40),
    ],
)
def test_only_a_project_that_is_cut_changes(project, stream):
    assert _made(project=project)["stream"] == f"project/{stream}"


def test_without_the_list_it_says_nothing(cfg):  # noqa: F811
    cfg.list.write_text("{")
    event = _made("Ask Kostas Vren")
    assert event["correlation_id"].rpartition("_")[0] == "task_work"


def test_with_the_switch_off_it_is_as_before(monkeypatch):
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    entries.save({"PERSON_1": ("Kostas Vren",)})
    event = _made("Ask Kostas Vren for the keys of the harbour box")
    assert (
        event["correlation_id"].rpartition("_")[0]
        == "task_ask_kostas_vren_for_the_keys_of_the_harb"
    )


OLD = {"correlation_id": "task_ask_kostas_to_go_0a1b2c3d", "to_agent": "kostas-vren-codex"}


def _as_shown():
    from mempalace.redact_gates import output_value

    shown = output_value(OLD)
    assert shown["correlation_id"] == "task_ask_[PERSON_1.2]_to_go_0a1b2c3d"
    assert shown["to_agent"].startswith("[PERSON_1]-codex~")
    return f"Open MemPalace task {shown['correlation_id']} as {shown['to_agent']}. Claim it, "


def test_the_line_that_wakes_an_agent_has_what_that_agent_can_give_back(monkeypatch):
    assert tasks.task_handoff(*OLD.values()).startswith(_as_shown())
    given = {"project": "shop", "from_agent": "a", "goal": "ask Kostas", "branch": "main"}
    given.update(base_commit="a" * 40, done="done", to_agent=OLD["to_agent"])
    made = tasks.create_task(_Log(), **given)
    assert made["task"]["to_agent"] == OLD["to_agent"]
    assert _as_shown().partition(" as ")[2] in made["handoff"]
    monkeypatch.setenv("MEMPALACE_REDACT_PERSONAL", "0")
    line = tasks.task_handoff(*OLD.values())
    assert line.startswith("Open MemPalace task {} as {}. ".format(*OLD.values()))


def test_without_the_list_no_agent_is_told_anything(cfg):  # noqa: F811
    from mempalace.redact import SecretPatternsUnavailable

    cfg.list.write_text("{")
    with pytest.raises(SecretPatternsUnavailable):
        tasks.task_handoff(*OLD.values())


def test_a_launched_agent_is_told_what_it_can_give_back(tmp_path, monkeypatch, capsys):
    from mempalace.cli import cmd_task

    task = {**OLD, "type": "task.request", "body": "go", "branch": "main", "base_commit": "a" * 40}
    file = tmp_path / "task.json"
    file.write_text(json.dumps(task))
    ran = []
    monkeypatch.setattr("mempalace.egress.environment_of_the_user", lambda: {})
    monkeypatch.setattr("mempalace.tasks.validate_task_request", lambda task, source="": task)
    monkeypatch.setattr("mempalace.cli._validate_task_workspace", lambda *given: None)
    done = SimpleNamespace(returncode=0)
    monkeypatch.setattr("subprocess.run", lambda command, **how: ran.append(command) or done)
    given = {"palace": str(tmp_path), "task_action": "launch", "task_file": str(file)}
    given.update(correlation_id=None, runner="codex", workspace=str(tmp_path), agent=None)
    cmd_task(SimpleNamespace(**given, json=False))
    ((*_, prompt),) = ran
    assert prompt.startswith(_as_shown()) and "ostas" not in prompt + capsys.readouterr().out
