# Cursor IDE Hooks

Three hooks for the [Cursor](https://cursor.com) IDE that save memories
automatically and inject recall context at session start. No manual "save"
commands needed.

These are additive to the existing [Claude Code + Codex hooks](/guide/hooks).
You can run both — they share the same `~/.mempalace/hook_state/`
directory and the same kill switches.

::: tip Pair this with the Cursor plugin
The hooks here only handle the auto-save side. To also get MemPalace's
MCP server, slash commands (`/mempalace-search`, etc.), and the
guided `mempalace` skill, install the bundled
[Cursor plugin](https://github.com/MemPalace/mempalace/blob/main/.cursor-plugin/README.md) —
it's the `.cursor-plugin/` folder at the repo root, dropped into
`~/.cursor/plugins/local/mempalace`. The plugin and the hooks are
orthogonal: install whichever you want, in any order. The plugin
deliberately does **not** wire hooks itself because Cursor's hooks
system is configured per-user/per-project (in `~/.cursor/hooks.json`),
not per-plugin.
:::

## Three layers of recall

The `sessionStart` wake hook is one of three orthogonal ways MemPalace
gets the agent to read the palace before answering. Install any
combination — they reinforce each other and all reference the same
canonical protocol in
[`integrations/shared/recall-protocol.md`](https://github.com/MemPalace/mempalace/blob/develop/integrations/shared/recall-protocol.md).

| Layer | Fires | Scope | Get it from |
|-------|-------|-------|-------------|
| **`sessionStart` hook** | Once per new conversation | Injects wing-scoped recall context up front | The hooks on this page |
| **`mempalace-recall` skill** | When a request matches its description, or when attached | Full search-before-answer protocol | The [Cursor plugin](https://github.com/MemPalace/mempalace/blob/main/.cursor-plugin/README.md) (`skills/`) |
| **Recall rule** | When Cursor's matcher judges the turn recall-relevant | A short nudge to search first | The plugin (`rules/mempalace-recall.mdc`, `alwaysApply: false`) or [`examples/cursor/rules/`](https://github.com/MemPalace/mempalace/blob/develop/examples/cursor/rules/README.md) |

The hook is the only layer that fires *automatically and exactly once*
per chat. The skill and rule are demand-driven: they kick in when the
user actually asks about past work, people, or prior decisions, and stay
out of the way on greenfield coding. For recall forced into every
conversation, copy the `alwaysApply: true` variant from
`examples/cursor/rules/` into `~/.cursor/rules/` — a heavier, deliberate
opt-in.

## What They Do

| Hook | When It Fires | What Happens |
|------|---------------|--------------|
| **Wake Hook** | `sessionStart` — when a new Cursor conversation opens | Returns `additional_context` telling the agent to recall scoped to the wing inferred from the workspace root. Cursor-only — Claude Code has no equivalent. |
| **Save Hook** | `stop` — after every agent turn | Mines the transcript in the background and shows nothing in the chat. Asks the agent to file the session only [while the transcript cannot be stored](#when-the-agent-is-asked), or if you want it to. |
| **PreCompact Hook** | `preCompact` — right before context compaction | Runs `mempalace mine` synchronously on the transcript before compaction summarises it. Drops a pending-save marker so the next stop saves again whatever its counter says. |

What is stored of a transcript is what a
[mine of it](/guide/mining) stores, in the wing of the
workspace: the one the wake hook tells the next session to search.

In a workspace that is in `exclude_projects` in `config.json` the save and
precompact hooks do neither, see
[Projects That Are Never Stored](/guide/mining#projects-that-are-never-stored).
With that setting they need `mempalace` on `PATH` to compare the folders;
without it they save nothing and say so in the hook log.

## Install — Cursor

The fastest path is the installer that ships in the repo.

Preview the change first (writes nothing, just prints the would-be JSON):

```bash
hooks/cursor/install.sh --scope user --dry-run
```

User scope — applies globally, writes `~/.cursor/hooks.json`:

```bash
hooks/cursor/install.sh --scope user
```

Or project scope — only this repo, writes `<repo>/.cursor/hooks.json`:

```bash
hooks/cursor/install.sh --scope project --target /path/to/your/repo
```

The installer copies the three hook scripts to `~/.mempalace/hooks/cursor/`,
merges the entries into your `hooks.json`, and preserves any unrelated
hooks already in that file. Re-running is idempotent. Pass `--variant
minimal` for the `stop`-only setup, or `--uninstall` to remove the
MemPalace entries (leaves other hooks intact).

### Manual install — `~/.cursor/hooks.json` (user scope)

```json
{
  "version": 1,
  "hooks": {
    "sessionStart": [
      { "command": "/absolute/path/to/hooks/cursor/mempal_wake_hook_cursor.sh" }
    ],
    "stop": [
      {
        "command": "/absolute/path/to/hooks/cursor/mempal_save_hook_cursor.sh",
        "loop_limit": 1
      }
    ],
    "preCompact": [
      { "command": "/absolute/path/to/hooks/cursor/mempal_precompact_hook_cursor.sh" }
    ]
  }
}
```

### Manual install — `.cursor/hooks.json` (project scope)

Identical content. Project hooks load in any trusted workspace and are
checked into version control with the project. Cloud agents also load
project hooks.

Make the scripts executable once:

```bash
chmod +x hooks/cursor/mempal_save_hook_cursor.sh \
         hooks/cursor/mempal_precompact_hook_cursor.sh \
         hooks/cursor/mempal_wake_hook_cursor.sh
```

Cursor watches `hooks.json` and reloads automatically after a save. If
hooks still do not fire, restart Cursor and check the Hooks panel in
Settings → Hooks.

## Configuration

All knobs are environment variables. Defaults match the Claude Code hooks
where they overlap.

- **`MEMPAL_SAVE_INTERVAL`** — number of `stop` events between saves, and
  between followups where the agent is asked. Unset, every turn is saved and
  a followup comes every 15.
- **`MEMPAL_CURSOR_SILENT=1`** — never send a `followup_message`, not even
  when the transcript cannot be stored. `MEMPAL_VERBOSE=false`/`0`/`no` is
  equivalent.
- **`MEMPAL_VERBOSE=true`** — ask the agent every 15 turns as well, for
  drawers and a diary entry of its own. `MEMPAL_CURSOR_SILENT=0` is
  equivalent, and so is `{ "hooks": { "silent_save": false } }` in
  `config.json`, which the Claude Code hooks read too.
- **`MEMPAL_STATE_DIR`** — where the hook keeps counter files, the
  pending-save marker, and `cursor_hook.log`. Defaults to
  `~/.mempalace/hook_state/`.
- **`MEMPAL_STATE_TTL_DAYS=30`** — age after which stale
  `cursor_*.count` / `cursor_*.pending` / `cursor_*.unsaved` files are swept. The hooks run a
  daily-throttled garbage collection so per-conversation state can't grow
  unbounded; only Cursor's own state is touched.
- **`MEMPAL_DIR`** — optional project directory (code, notes, docs) to
  also mine, with `--mode projects`, every 15 turns or every
  `MEMPAL_SAVE_INTERVAL`. The transcript is always mined regardless —
  `MEMPAL_DIR` is purely additive.
- **`MEMPAL_PYTHON`** — path to a Python 3 interpreter. The hook's own
  JSON parsing and the install script's JSON merge use this. Resolution
  order: `$MEMPAL_PYTHON` → `command -v python3` → bare `python3`. Set
  this when Cursor is launched from a GUI on macOS and the inherited
  PATH lacks the Python where you installed MemPalace.
- **`MEMPAL_DISABLE_HOOK=1`** — emergency kill switch. Disables all
  three hooks; they emit `{}` and exit 0.
- **`MEMPALACE_HOOKS_AUTO_SAVE=false`** — same effect as
  `MEMPAL_DISABLE_HOOK=1`. Also honoured via `config.json`:

  ```json
  { "hooks": { "auto_save": false } }
  ```

## How It Works

### Wake Hook (`sessionStart`)

```
Cursor opens new conversation → sessionStart fires
                                       ↓
                          Hook reads workspace_roots[0]
                                       ↓
                          Infers wing = basename(workspace_root)
                                       ↓
                {"additional_context": "scope recall to wing=<...>"}
                                       ↓
                Agent reads additional_context before first turn
                                       ↓
                Agent calls mempalace_search + mempalace_diary_read
                wing-scoped on the first relevant question
```

Cursor's `sessionStart` is fire-and-forget — the agent loop does not wait
for a blocking response and does not consume `continue` / `user_message`.
But it does honour `additional_context`, and that is the only field
MemPalace emits.

### Save Hook (`stop` event)

```
User sends message → agent responds → Cursor fires stop hook
                                              ↓
                              Hook reads loop_count from stdin
                                              ↓
                  ┌─── loop_count > 0 (our own followup running) ──→ echo "{}"
                  │
                  └─── loop_count == 0
                                  ↓
                  Atomic counter++ for this conversation_id
                                  ↓
       ┌── MEMPAL_SAVE_INTERVAL set and not reached, and no
       │   pending-save marker from preCompact ──→ echo "{}"
       │
       └── otherwise
                                  ↓
           Background: mempalace mine <transcript> --wing <workspace>
                                  ↓
       ┌── the transcript can be stored ──→ echo "{}"
       │
       └── it cannot, or you want to be asked: every 15 turns
                                  ↓
                  Emit {"followup_message": "save key topics..."}
                                  ↓
                  Cursor auto-submits followup as next user turn
                                  ↓
                  Agent files drawers + writes diary
                                  ↓
                  Agent stops; stop fires again with loop_count = 1
                                  ↓
                  Hook sees loop_count > 0 → echo "{}" → agent stops
```

The palace takes one writer at a time. While another one has it, the
background mine waits and tries again for some ten minutes, unless a later
turn has started a save of its own: each reads the whole conversation.

The `loop_count > 0` short-circuit prevents infinite loops: emit once →
agent saves → stops → we see `loop_count = 1` → we let it through. This
is the Cursor equivalent of Claude Code's `stop_hook_active` flag. The
`loop_limit: 1` in `hooks.json` is defense-in-depth on top.

### PreCompact Hook

```
Context window near full → Cursor fires preCompact (observational)
                                       ↓
                Synchronously: mempalace mine <transcript>
                                       ↓
                Drop pending-save marker for this conversation_id
                                       ↓
        {"user_message": "transcript snapshotted..." or "not saved yet..."}
                                       ↓
                Compaction proceeds (we cannot block it)
                                       ↓
                Next stop event picks up the marker → saves again
```

Cursor's `preCompact` is documented as **observational only** — its only
output field is `user_message`, with no `followup_message` and no way to
block. That is fundamentally different from Claude Code's `PreCompact`
which can block until the AI has saved. We work around the limitation by
mining the verbatim transcript synchronously (zero LLM cost) and saving
again after the next agent turn.

::: tip Why synchronous (and what happens on a slow mine)
The pre-compaction mine runs **synchronously** on purpose: compaction is
irreversible, so we must finish ingesting before the hook returns —
background mining would race the compaction. On a very large transcript
this can exceed Cursor's per-hook timeout, in which case Cursor kills the
mine mid-run. That is safe: `mempalace mine` is incremental and
append-only, so a killed mine resumes cleanly on the next invocation
rather than corrupting the palace, and the pending-save marker still
forces a re-mine on the next `stop`.
:::

## Cursor-only extras

The features below are not available in the Claude Code or Codex hooks
because their hook surfaces do not expose the necessary events.

- **Session-start recall via `sessionStart`.** The wake hook injects
  wing-scoped recall guidance into the conversation's initial system
  context, so the agent searches the palace before answering anything
  that touches past work. Verified output field — see the [Cursor hooks
  reference](https://cursor.com/docs/hooks.md) section "sessionStart".
- **Per-script `loop_limit`.** Cursor's `loop_limit` (default 5,
  configurable per script) is a hard cap on how many auto-followups
  Cursor will issue. MemPalace sets it to `1` in the example
  `hooks.json` as defense-in-depth on top of its own `loop_count`
  check.
- **Inferred wing from `workspace_roots`.** Both the wake hook and the
  save hook use `basename(workspace_roots[0])` to scope memory
  operations. A user with multiple Cursor workspaces gets per-project
  wings without any manual configuration.

## Debugging

```bash
cat ~/.mempalace/hook_state/cursor_hook.log
```

Example output (ISO-8601 timestamps, event + conversation id, message):

```
[2026-05-27T02:16:01Z] [event=sessionStart] [conv=abc123] workspace=/Users/me/proj wing=proj
[2026-05-27T02:21:33Z] [event=stop]         [conv=abc123] counter 0 -> 1 (interval=1)
[2026-05-27T02:21:33Z] [event=stop]         [conv=abc123] TRIGGERING SAVE at counter=1
[2026-05-27T03:05:44Z] [event=preCompact]   [conv=abc123] trigger=auto transcript=/Users/me/.cursor/.../transcript.txt
[2026-05-27T03:05:46Z] [event=stop]         [conv=abc123] consumed pending-save marker (post-compaction)
```

What `mempalace mine` prints goes there too. A conversation that is not
stored leaves a line with the reason, `WARN: not stored: …`.

When a hook can't parse its stdin (corrupt payload, future Cursor schema
change), the raw input — capped at 4096 bytes, mode 0600 — lands at:

```
~/.mempalace/hook_state/cursor_last_input.log
~/.mempalace/hook_state/cursor_last_python_err.log
```

Both are overwritten on each failure, never appended, so a repeating
misconfiguration cannot grow disk usage.

## Cost

**Zero extra tokens spent by the hooks themselves.** The hooks are bash
scripts that run locally. They do not call any API. A save is a
`mempalace mine` in the background, a second or two for most conversations.
A `followup_message`, where the save hook sends one, is a normal user turn
and counts the same as any other user message.

## When the agent is asked

The save hook answers `{}`, so nothing shows in the chat. But Cursor's transcript
format is **undocumented**, and MemPalace stores nothing of a file with a line it
does not know. So that a new format does not go unnoticed, the hook goes back to
asking the agent, every 15 turns, with a `followup_message` to file its own
in-context verbatim quotes, while

- the last mine of the conversation stored nothing of it (unknown format, or an error),
- Cursor gives no transcript, as when transcripts are switched off, or
- `mempalace` is not on the `PATH` Cursor was started with.

`cursor_hook.log` has the reason from the first turn on. The message itself is not
stored as one of yours. With `MEMPAL_CURSOR_SILENT=1` the agent is never asked, and
then a conversation that cannot be stored is only in the log.

A silent save writes no diary entry. `MEMPAL_VERBOSE=true` brings back the question
every 15 turns; the transcript is mined all the same.

## Known limitations

- **Hooks load at session start.** Cursor watches `hooks.json` and reloads
  the wiring when the file changes, but for the freshly-loaded hook
  scripts to take effect on an existing conversation you usually have to
  start a new conversation. This matches the behaviour of Claude Code's
  hook lifecycle.
- **`preCompact` cannot block.** See the diagram above. The
  pending-save marker is the workaround.
- **Transcript file format is undocumented.** The reader in
  `mempalace/normalize.py` knows the format of version 3.36. A file with a
  line of any other form is counted by `mempalace mine --mode convos` as one
  of unknown format, and none of it is stored. The agent is asked then, see
  [above](#when-the-agent-is-asked).
- **A mine of your own stores a second copy.** The hooks file a conversation
  in the wing of its workspace, `mempalace mine ~/.cursor/projects --mode convos`
  in `wing_api`, and each wing keeps its own. Give the mine the same `--wing`, or
  leave conversations the hooks saw to them.
- **Transcripts do not name their folder.** For
  [`exclude_projects`](/guide/mining#projects-that-are-never-stored) the hook
  goes by the folders Cursor gives it. A mine you start yourself goes by the
  name of the folder Cursor keeps for the project, as in
  `~/.cursor/projects/<name>/`, and by the paths the tools were given. The name
  does not say where it ends, so with `/w/foo` excluded `/w/foo-bar` is left
  out too.

## Related

- [Auto-Save Hooks (Claude Code + Codex)](/guide/hooks) — the analogous
  feature for those tools.
- [`hooks/cursor/STDIN_SHAPE.md`](https://github.com/MemPalace/mempalace/blob/develop/hooks/cursor/STDIN_SHAPE.md)
  — per-event JSON schema with citations.
- [Claude Code Retention](/guide/claude-code-retention) — broader
  setup checklist if you mix Cursor with Claude Code.
