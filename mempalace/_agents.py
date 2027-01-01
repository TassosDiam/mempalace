"""Whether a command was started by an agent, for what is shown to the user alone.

An agent reads what its commands print, and sends it to its provider. Most agents leave a variable in
the shells that they open. One that leaves none of these cannot be told from the user.
"""

from __future__ import annotations

from typing import Optional

from ._env import env_str

# None of them is in a terminal that the user opens, also not in one inside an editor: CURSOR_TRACE_ID
# is, so it is not here.
VARIABLES = (
    "CLAUDECODE",
    "CODEX_THREAD_ID",
    "CODEX_CI",
    "CODEX_SANDBOX",
    "CURSOR_AGENT",
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_CONVERSATION_ID",
    "GEMINI_CLI",
    "OPENCODE",
    "AI_AGENT",
)


def variable() -> Optional[str]:
    """The name of the variable that an agent left; None where none of them is set."""
    return next((name for name in VARIABLES if env_str(name) is not None), None)
