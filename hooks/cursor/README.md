# MemPalace Cursor IDE Hooks

Auto-save and session-recall hooks for the [Cursor](https://cursor.com) IDE,
matching the behaviour of the existing Claude Code + Codex hooks at the repo
root and adding two Cursor-only capabilities (`sessionStart` recall and a
preCompact transcript snapshot).

For the rendered documentation see
[`website/guide/cursor-hooks.md`](../../website/guide/cursor-hooks.md) or
the published version at
[mempalaceofficial.com/guide/cursor-hooks](https://mempalaceofficial.com/guide/cursor-hooks.html).

## What's here

| File                                | Role                                                                |
|-------------------------------------|---------------------------------------------------------------------|
| `lib/common.sh`                     | Shared bash helpers (parse, log, counter, wing inference, kill switch). Sourced by all three hooks. |
| `mempal_save_hook_cursor.sh`        | Cursor `stop` hook. Mines the transcript in the background after every turn and shows nothing. Asks the agent to file the session, with a `followup_message`, only while the transcript cannot be stored or if you want it to. |
| `mempal_precompact_hook_cursor.sh`  | Cursor `preCompact` hook. Runs `mempalace mine` synchronously on the transcript before compaction, then drops a `.pending` marker so the next stop saves again whatever its counter says. |
| `mempal_wake_hook_cursor.sh`        | Cursor `sessionStart` hook. Returns `additional_context` telling the agent to recall scoped to the wing inferred from the workspace root. Cursor-only — Claude Code has no equivalent. |
| `install.sh`                        | Optional installer. Copies the scripts to `~/.mempalace/hooks/cursor/` and merges entries into `~/.cursor/hooks.json` (or `.cursor/hooks.json` for project scope). Supports `--dry-run` and `--uninstall`. |
| `STDIN_SHAPE.md`                    | Reference. Per-event stdin / stdout schema with citations to the official Cursor docs. |

## Quick install

Preview first (writes nothing, prints the would-be JSON to stdout):

```bash
hooks/cursor/install.sh --scope user --dry-run
```

Apply — writes `~/.cursor/hooks.json` and copies the scripts to `~/.mempalace/hooks/cursor/`:

```bash
hooks/cursor/install.sh --scope user
```

Pass `--scope project --target <repo>` to write `<repo>/.cursor/hooks.json` instead.
The installer never auto-runs — it is a documented opt-in step. We do not
modify your Cursor config on `pip install mempalace` because editor config
is sacred and should never be touched without explicit consent.

## Manual install (no installer)

The minimum wiring is `stop` only. Add to `~/.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "stop": [
      {
        "command": "/absolute/path/to/hooks/cursor/mempal_save_hook_cursor.sh",
        "loop_limit": 1
      }
    ]
  }
}
```

For the full triple (recommended), also wire `sessionStart` and `preCompact`
— see [`examples/cursor/hooks.json`](../../examples/cursor/hooks.json).

After editing the file, Cursor watches `hooks.json` and reloads
automatically. If hooks still do not fire, restart Cursor and check the
Hooks panel in Settings.

## Configuration

All knobs are env vars; defaults match the Claude Code hooks where
possible so a single hook-state directory works for both editors.

| Variable                       | Default                            | Purpose |
|--------------------------------|------------------------------------|---------|
| `MEMPAL_SAVE_INTERVAL`         | (unset)                            | Number of `stop` events between saves, and between followups where the agent is asked. Unset, every turn is saved and a followup comes every 15. |
| `MEMPAL_CURSOR_SILENT`         | (unset)                            | Set to `1`/`true`/`yes` to never get a `followup_message`, not even when the transcript cannot be stored. Set to `0`/`false`/`no` to get one every 15 turns. `MEMPAL_VERBOSE=false` and `MEMPAL_VERBOSE=true` do the same, and so does `{"hooks": {"silent_save": false}}` in `config.json` for the second. See "When the agent is asked" below. |
| `MEMPAL_DIR`                   | (unset)                            | Optional project directory to also mine, every 15 turns or every `MEMPAL_SAVE_INTERVAL`. Additive — never replaces the transcript mine. |
| `MEMPAL_PYTHON`                | auto-detected                      | Path to a Python 3 interpreter. Fallback order: `$MEMPAL_PYTHON` → `command -v python3` → bare `python3`. Useful when Cursor is launched from a GUI on macOS and the inherited PATH lacks your installed `python3`. |
| `MEMPAL_STATE_DIR`             | `$HOME/.mempalace/hook_state`      | Where the hook keeps its per-conversation counter files, pending-save markers, and `cursor_hook.log`. |
| `MEMPAL_STATE_TTL_DAYS`        | `30`                               | Age (days) after which stale `cursor_*.count` / `cursor_*.pending` / `cursor_*.unsaved` state files are garbage-collected. A daily-throttled sweep runs from the hooks; only Cursor state is touched (shared logs and other editors' state are left alone). |
| `MEMPAL_DISABLE_HOOK`          | (unset)                            | Set to `1`/`true`/`yes` to disable all three hooks. Emergency kill switch. |
| `MEMPALACE_HOOKS_AUTO_SAVE`    | (unset)                            | Set to `false`/`0`/`no` to disable. Same semantics as the Claude Code hooks. Also honoured via `config.json` → `{"hooks": {"auto_save": false}}`. |

To save nothing of some projects only, list their folders in `exclude_projects` in
`~/.mempalace/config.json`: `{"exclude_projects": ["~/work/infra"]}`. The save and precompact
hooks then ask `mempalace hook excluded` first, and save nothing when it is not on `PATH`.

## Debugging

Everything appends to:

```bash
cat ~/.mempalace/hook_state/cursor_hook.log
```

Example log lines (ISO 8601 + event + conversation id):

```
[2026-05-27T02:16:01Z] [event=sessionStart] [conv=abc123] workspace=/Users/me/proj wing=proj
[2026-05-27T02:21:33Z] [event=stop]         [conv=abc123] counter 0 -> 1 (interval=1)
[2026-05-27T02:21:33Z] [event=stop]         [conv=abc123] TRIGGERING SAVE at counter=1
```

What `mempalace mine` prints goes there too. A conversation that is not stored leaves a line
with the reason, `WARN: not stored: …`.

When a hook can't parse its stdin (corrupt payload, future Cursor schema
change), the raw input (capped at 4096 bytes, mode 0600) lands at:

```
~/.mempalace/hook_state/cursor_last_input.log
~/.mempalace/hook_state/cursor_last_python_err.log
```

These are overwritten on each failure, never appended, so a repeating
misconfiguration cannot grow disk usage.

## What differs from the Claude Code hooks

| Aspect                  | Claude Code hooks (`hooks/mempal_*.sh`)        | Cursor hooks (`hooks/cursor/*.sh`)                  |
|-------------------------|------------------------------------------------|-----------------------------------------------------|
| Counter key             | `session_id`                                   | `conversation_id` (Cursor's stable per-conv id)     |
| Loop guard              | `stop_hook_active` flag in stdin               | `loop_count` field in stdin                         |
| Saves                   | Every 15 user messages and when the session ends | After every turn: `sessionEnd` did not fire when tried, and many conversations end before 15 turns |
| Capture path            | Background `mine --mode convos`                | Same. The agent is asked only while that cannot store the transcript |
| Save default            | Silent, with a diary entry; `hooks.silent_save: false` makes it ask | Silent, without a diary entry; `hooks.silent_save: false` or `MEMPAL_VERBOSE=true` makes it ask |
| PreCompact behaviour    | `decision: block` forces save before compaction | Pre-mine + pending-save marker (Cursor preCompact is observational-only) |
| sessionStart            | n/a (Claude Code has no equivalent)            | `additional_context` injects recall guidance        |
| State dir               | `$HOME/.mempalace/hook_state` (hardcoded)      | Same default, plus `MEMPAL_STATE_DIR` env override  |
| Kill switch             | `MEMPALACE_HOOKS_AUTO_SAVE=false`              | Same, plus `MEMPAL_DISABLE_HOOK=1` alias            |
| Log file                | `hook.log`                                     | `cursor_hook.log` (kept separate to avoid cross-tool log churn) |

See [`STDIN_SHAPE.md`](STDIN_SHAPE.md) for the per-event schema and
[`website/guide/cursor-hooks.md`](../../website/guide/cursor-hooks.md) for
the full walkthrough with diagrams.

## When the agent is asked

The save hook mines the transcript in the background and answers `{}`: nothing
shows in the chat, no token is spent. What it stores goes to the wing of the
workspace, the one the wake hook tells the next session to search.

Cursor's transcript format is **undocumented**. `mempalace/normalize.py` reads the
one of version 3.36, checked on transcripts of its Agent, and stores nothing of a
file with a line of another form. So that a new format does not go unnoticed, the
hook goes back to asking the agent, every 15 turns, with a `followup_message` to
file its own in-context verbatim quotes, while

- the last mine of the conversation stored nothing of it (unknown format, or an error),
- Cursor gives no transcript, as when transcripts are switched off, or
- `mempalace` is not on the `PATH` Cursor was started with.

`cursor_hook.log` has the reason from the first turn on. With
`MEMPAL_CURSOR_SILENT=1` the agent is never asked, and then a conversation that
cannot be stored is only in the log.

A silent save writes no diary entry. Set `MEMPAL_VERBOSE=true` to be asked every
15 turns as well, as before; the transcript is mined all the same.

## Cost

Zero extra LLM tokens spent by the hooks themselves. The hooks are local
bash scripts that run on your machine. A save is a `mempalace mine` in the
background, a second or two for most conversations. A `followup_message`, where the
hook sends one, is a normal user turn and counts the same as any other user message.
