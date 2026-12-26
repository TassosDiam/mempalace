# Mining Your Data

MemPalace ingests your data by **mining** — scanning files and filing their content as verbatim drawers in the palace.

## Mining Modes

### Projects Mode (default)

Scans code, docs, and notes. Respects `.gitignore` by default.

```bash
mempalace mine ~/projects/myapp
```

Each file becomes a drawer, tagged with a wing (project name) and room (topic). Rooms are auto-detected from your folder structure during `mempalace init`.

Session transcripts of Claude Code, Codex, Gemini CLI, Antigravity and Pi are left out, wherever they are and whatever they are called, and so are the folders kept beside them (`tool-results/` and `subagents/` of Claude Code, `tool-outputs/` of Gemini CLI, what Antigravity keeps in `.system_generated/`). They hold tool output and the files the agent read, not only your conversation. The summary counts the transcripts, and `~/.claude/projects` itself is refused: mine it with `--mode convos`.

Options:
```bash
# Override wing name
mempalace mine ~/projects/myapp --wing myapp

# Ignore .gitignore rules
mempalace mine ~/projects/myapp --no-gitignore

# Include specific ignored paths
mempalace mine ~/projects/myapp --include-ignored dist,build

# Limit number of files
mempalace mine ~/projects/myapp --limit 100

# Preview without filing
mempalace mine ~/projects/myapp --dry-run
```

### Conversations Mode

Indexes conversation exports from Claude, ChatGPT, Slack, and other tools. Chunks by exchange pair (human + assistant turns).

```bash
mempalace mine ~/chats/ --mode convos
```

Repeated runs pick up appended or rewritten transcripts. Files that change or fail
during reading keep their stored data and are retried on the next run. Existing
transcripts without a verified source fingerprint are reprocessed once; subsequent
runs skip unchanged, verified files.

Supports five chat formats automatically:
- Claude JSON exports
- ChatGPT exports
- Slack exports
- Markdown conversations
- Plain text transcripts

A session of Claude Code, Codex, Antigravity or Pi is never stored as the JSON it is written in, which holds every tool output whole. Only its conversation is, also when that is a single message; a session without one stores nothing. Neither does a Codex session of a sub-agent. A Codex session in a form this version cannot read is reported and tried again at the next run.

### What Is Stored

By default a conversation is stored as its messages: what you wrote and what the assistant answered, without the output of tools. Command output, file contents and API answers are where a session holds things nobody meant to keep.

| Part of a session | Stored |
|---|---|
| Your messages, also those typed while the assistant was working, and the assistant's text | yes |
| Your answers to questions and plans, and your words when you turn a tool call down | yes, whole |
| A `Bash` command, up to 200 characters; the path of `Read`, `Edit` and `Write`; the pattern of `Grep` and `Glob` | one line |
| A call to any other tool | its name |
| The output of tools, and of commands typed with `!` or `/` | no |
| Sub-agents (`--include-subagents` alone does not add them) | no |
| What Claude Code or an IDE adds to your messages: reminders, selected lines, opened files, notifications of tasks, summaries, messages of other sessions | no |

A `.json` or `.jsonl` file in a format MemPalace does not know, a Gemini CLI or Cursor session for example, is not stored either, since nobody can tell which part of it is the output of a tool. The summary of the run counts these files, and what was left out of your messages by reason.

The settings are in `~/.mempalace/config.json`:

```json
{
  "convo": {
    "capture": "messages",
    "keep_tool_output": ["Agent"]
  }
}
```

- `capture`: `"messages"`, or `"all"` to store the output of tools too (shortened) and files of unknown format as they are. `MEMPALACE_CONVO_CAPTURE` wins over it. Any other value is taken as `"messages"`, with a warning.
- `keep_tool_output`: tools whose output is stored with `"messages"` too, by the name the session has for them. `"Agent"` also brings back the messages of sub-agents, and with `--include-subagents` their own files.

A change applies to files mined from then on: a file that did not change is not read again, and what is already stored stays.

The other ways a conversation is stored on its own follow the same setting:

- `mempalace sweep` stores each message by itself, with the text a mine stores of it, and also counts what was left out. With `"all"` it stores every part of a message whole.
- The entry that the Stop hook writes in the diary names only what you typed.
- The Hermes provider reads the setting when a session starts. `"Agent"` also brings back the task and the answer of a delegated sub-agent.

What an agent decides to store itself, through MCP, does not follow it.

### General Extraction

Auto-classifies conversation content into five memory types:

```bash
mempalace mine ~/chats/ --mode convos --extract general
```

Memory types:
- **Decisions** — choices made, options rejected
- **Preferences** — habits, likes, opinions
- **Milestones** — sessions completed, goals reached
- **Problems** — bugs, blockers, issues encountered
- **Emotional context** — reactions, concerns, excitement

## Splitting Mega-Files

Some transcript exports concatenate multiple sessions into one huge file. Split them first:

```bash
# Preview what would be split
mempalace split ~/chats/ --dry-run

# Split files with 2+ sessions (default)
mempalace split ~/chats/

# Only split files with 3+ sessions
mempalace split ~/chats/ --min-sessions 3

# Output to a different directory
mempalace split ~/chats/ --output-dir ~/chats-split/
```

::: tip
Always run `mempalace split` before mining conversation files. It's a no-op if files don't need splitting.
:::

## Multi-Project Setup

Mine each project into its own wing:

```bash
mempalace mine ~/chats/orion/  --mode convos --wing orion
mempalace mine ~/chats/nova/   --mode convos --wing nova
mempalace mine ~/chats/helios/ --mode convos --wing helios
```

Six months later:
```bash
# Project-specific search
mempalace search "database decision" --wing orion

# Cross-project search
mempalace search "rate limiting approach"
# → finds your approach in Orion AND Nova, shows the differences
```

## Team Usage

Mine Slack exports and AI conversations for team history:

```bash
mempalace mine ~/exports/slack/ --mode convos --wing driftwood
mempalace mine ~/.claude/projects/ --mode convos
```

Then search across people and projects:
```bash
mempalace search "Soren sprint" --wing driftwood
# → 14 closets: OAuth refactor, dark mode, component library migration
```

## Agent Tag

Every drawer is tagged with the agent that filed it:

```bash
# Default agent name
mempalace mine ~/data/ --agent mempalace

# Custom agent name
mempalace mine ~/data/ --agent reviewer
```

This is used by [Specialist Agents](/concepts/agents) to partition memories.
