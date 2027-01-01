"""High-level task envelopes shared by CLI and remote MCP clients."""

import re
import secrets

_IMMUTABLE_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _required_text(value, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"task {field_name} must not be empty")
    return value.strip()


def validate_task_base_commit(value: str) -> str:
    """Require an immutable abbreviated or full Git object id."""
    value = _required_text(value, "base commit")
    if not _IMMUTABLE_COMMIT_RE.fullmatch(value):
        raise ValueError(
            "task base commit must be a hexadecimal Git object id "
            "(at least 7 characters), not a branch or tag"
        )
    return value.lower()


def validate_task_request(task, *, source: str = "task request") -> dict:
    """Validate every field the controlled launcher relies on."""
    if not isinstance(task, dict) or task.get("type") != "task.request":
        raise ValueError(f"{source} must contain one task.request event object")
    required = ("correlation_id", "to_agent", "branch", "base_commit")
    missing = [field for field in required if field not in task]
    if missing:
        raise ValueError(f"{source} is missing required field(s): {', '.join(missing)}")

    _required_text(task["correlation_id"], "correlation id")
    _required_text(task["branch"], "branch")
    validate_task_base_commit(task["base_commit"])
    addressed_agent = task["to_agent"]
    if addressed_agent is not None:
        _required_text(addressed_agent, "destination agent")
    return task


_SLUG = 40  # characters of a slug in an id


def task_slug(value: str, fallback: str = "work") -> str:
    """Return a short routing-safe label for task ids and project streams."""
    if not isinstance(value, str):
        raise ValueError("task labels must be strings")
    return _slug(value)[:_SLUG].rstrip("_") or fallback


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _shown_slug(value: str, fallback: str = "work") -> str:
    """:func:`task_slug` of ``value`` as an agent is shown it. The cut can leave half of a hidden
    name, which no rule finds."""
    from .personal.names import parted
    from .redact import SecretPatternsUnavailable
    from .redact_gates import output_value, personal_enabled, without_names

    if not personal_enabled():
        return task_slug(value, fallback)
    try:
        # Read twice: in a text a name can be spelled as a word, which in an id is a name.
        shown = output_value({"id": _slug(without_names(value))})["id"]
        return task_slug(parted(shown)[0], fallback)
    except SecretPatternsUnavailable:
        return fallback


def task_handoff(correlation_id: str, agent: str) -> str:
    """Render the portable one-line wake-up prompt for a stored task.

    It is for an agent, so it has the id and the name as an agent can give them back. Raises
    :class:`~mempalace.redact.SecretPatternsUnavailable` when names are hidden and the list of them
    cannot be read.
    """
    from .redact_gates import names_as_shown

    shown = names_as_shown({"correlation_id": correlation_id, "to_agent": agent})
    return _handoff(shown["correlation_id"], shown["to_agent"])


def _handoff(correlation_id: str, agent: str) -> str:
    return (
        f"Open MemPalace task {correlation_id} as {agent}. "
        "Claim it, follow its exact definition of done, and deliver through the logstream."
    )


def create_task(
    logstream,
    *,
    project: str,
    from_agent: str,
    to_agent: str,
    goal: str,
    branch: str,
    base_commit: str,
    done: str,
) -> dict:
    """Append one canonical task request and return it with its handoff line."""
    project = _required_text(project, "project")
    from_agent = _required_text(from_agent, "requesting agent")
    to_agent = _required_text(to_agent, "destination agent")
    branch = _required_text(branch, "branch")
    base_commit = validate_task_base_commit(base_commit)
    if not isinstance(goal, str) or not goal.strip():
        raise ValueError("task goal must not be empty")
    if not isinstance(done, str) or not done.strip():
        raise ValueError("task definition of done must not be empty")
    correlation_id = f"task_{_shown_slug(goal)}_{secrets.token_hex(4)}"
    # A stream is where others wait, so its name changes only where it is cut.
    slug = task_slug if len(_slug(project)) <= _SLUG else _shown_slug
    body = (
        f"Goal:\n{goal}\n\n"
        f"Definition of done:\n{done}\n\n"
        "Delivery:\n"
        "Close the loop through MemPalace: claim the request, then submit a patch "
        "with mempalace_patch_submit or reply with blocked/failed evidence."
    )
    event = logstream.append_event(
        type="task.request",
        stream=f"project/{slug(project, 'project')}",
        room="delegation",
        from_agent=from_agent,
        to_agent=to_agent,
        correlation_id=correlation_id,
        branch=branch,
        base_commit=base_commit,
        status="open",
        body=body,
    )
    from .redact import SecretPatternsUnavailable

    try:
        handoff = task_handoff(correlation_id, to_agent)
    except SecretPatternsUnavailable:
        # The task is stored. Whoever shows the answer reads it again, and says what is wrong.
        handoff = _handoff(correlation_id, to_agent)
    return {"task": event, "handoff": handoff}
