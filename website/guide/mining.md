# Mining Your Data

MemPalace ingests your data by **mining** — scanning files and filing their content as verbatim drawers in the palace. Only secrets are replaced, see [Secret Redaction](/guide/redaction).

## Mining Modes

### Projects Mode (default)

Scans code, docs, and notes. Respects `.gitignore` by default, also the ones above the folder you give, up to the root of the git checkout. A folder that git ignores as a whole is mined when you give that folder itself; the other rules, such as `*.local.md`, still count in it.

```bash
mempalace mine ~/projects/myapp
```

Each file becomes a drawer, tagged with a wing (project name) and room (topic). Rooms are auto-detected from your folder structure during `mempalace init`.

Session transcripts of Claude Code, Codex, Gemini CLI, Antigravity, Cursor and Pi are left out, wherever they are and whatever they are called. So is `.aider.chat.history.md`, which Aider keeps in the folder of the project; under a name of your own (`--chat-history-file`) it is a document like any other. And so are the folders kept beside them (`tool-results/` and `subagents/` of Claude Code, `tool-outputs/` of Gemini CLI, what Antigravity keeps in `.system_generated/`, what Cursor keeps in `~/.cursor/projects/` and `~/.grok/agent-host-daemon/projects/`). They hold tool output and the files the agent read, not only your conversation. The summary counts the transcripts, and those folders of projects of Claude Code (`~/.claude/projects`) and Cursor themselves are refused: mine them with `--mode convos`.

Options:
```bash
# Override wing name
mempalace mine ~/projects/myapp --wing myapp

# One folder of a project, into the wing of the project
mempalace mine ~/projects/myapp/docs --wing myapp

# Ignore .gitignore rules
mempalace mine ~/projects/myapp --no-gitignore

# Include specific ignored paths
mempalace mine ~/projects/myapp --include-ignored dist,build

# Limit number of files
mempalace mine ~/projects/myapp --limit 100

# Preview without filing
mempalace mine ~/projects/myapp --dry-run
```

Without `--wing`, the folder you give is the project: `~/projects/myapp/docs` becomes the wing `docs`, which the `docs` of every other project shares. Into the wing of the project it is in, a folder without a `mempalace.yaml` of its own gets the rooms and the `exclude_patterns` of the project. When the patterns leave out that whole folder, nothing is filed there.

`mempalace init` keeps `mempalace.yaml` out of git, so a linked git worktree has none. A mine of the worktree, or of a folder in it, goes by the one in the main checkout: its rooms and its `exclude_patterns`, which start from the worktree. The wing is still that of the worktree's folder. The output names the file in `Config:`. A `mempalace.yaml` in the worktree comes first, also one that `init` writes there. A folder is a worktree of a project only when git's own files in that project say so. After moving one by hand, run `git worktree repair`.

An agent's `mempalace_mine` finds the right wing itself, see [`mempalace_mine`](/reference/mcp-tools#mempalace-mine).

### Conversations Mode

Indexes conversation exports from Claude, ChatGPT, Slack, and other tools. Chunks by exchange pair (human + assistant turns).

```bash
mempalace mine ~/chats/ --mode convos
```

`~/.claude/projects/` holds the sessions of every project. Mined whole without `--wing`, they all go to the wing `wing_api`, and a search from inside a project does not look there. To keep them by project, mine the folder of one project into its wing, or let `sweep` find the wing of each:

```bash
mempalace mine ~/.claude/projects/-home-me-projects-myapp --mode convos --wing myapp
mempalace sweep ~/.claude/projects/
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

A session of Claude Code, Codex, Antigravity, Cursor or Pi is never stored as the JSON it is written in, which holds every tool output whole. Only its conversation is, also when that is a single message; a session without one stores nothing. Neither does a Codex session of a sub-agent. A Codex session in a form this version cannot read is reported and tried again at the next run.

Cursor writes the transcripts of its editor in `~/.cursor/projects/<name>/agent-transcripts/` and those of its Agents Window in `~/.grok/agent-host-daemon/projects/<name>/agent-transcripts/`; mine each of the two. It documents their form nowhere, so the reader knows the one of version 3.36 and what others have described. It guesses nothing: a file with one line of another form counts as one of unknown format, and none of it is stored. Older versions wrote no transcript: their conversations are only in Cursor's database, which MemPalace does not read.

Aider keeps all its chats about a project in one file, `.aider.chat.history.md`, and writes in it too: its command line, token counts, the edits it applied, what `/git diff` and `/map` printed. With `"messages"` those are left out and counted (`output of Aider`), and what you typed and the answers are stored. A line of an answer that starts with `> ` and ends in two blanks looks the same and is left out with them.

### What Is Stored

By default a conversation is stored as its messages: what you wrote and what the assistant answered, without the output of tools. Command output, file contents and API answers are where a session holds things nobody meant to keep.

| Part of a session | Stored |
|---|---|
| Your messages, also those typed while the assistant was working, and the assistant's text | yes |
| Your answers to questions and plans, and your words when you turn a tool call down | yes, whole |
| A `Bash` command, up to 200 characters and without the long random values in it; the path of `Read`, `Edit` and `Write`; the pattern of `Grep` and `Glob` | one line |
| A call to any other tool | its name |
| The output of tools, and of commands typed with `!` or `/` | no |
| Sub-agents (`--include-subagents` alone does not add them) | no |
| What Claude Code or an IDE adds to your messages: reminders, selected lines, opened files, notifications of tasks, summaries, messages of other sessions | no |

A `.json` or `.jsonl` file in a format MemPalace does not know, a Gemini CLI session for example, is not stored either, since nobody can tell which part of it is the output of a tool. Each run reads these files again, so a later version or another setting can take them. It names them, and its summary counts them, and what was left out of your messages by reason. The long outputs that Gemini CLI keeps beside its sessions, in `tool-outputs/`, are not read at all.

What applied is in the header of the run, and in `mempalace sweep`, `mempalace status` and `mempalace privacy check`:

```
  Capture: messages only (tool output left out of transcripts)
```

The settings are in [`config.json`](/guide/configuration#global-config):

```json
{
  "convo": {
    "capture": "messages",
    "keep_tool_output": ["Agent"]
  }
}
```

- `capture`: `"messages"`, or `"all"` to store the output of tools too (shortened) and files of unknown format as they are. `MEMPALACE_CONVO_CAPTURE` wins over it. Any other value is taken as `"messages"`, with a warning.
- `keep_tool_output`: tools whose output is stored with `"messages"` too, by the name the session has for them. `"Agent"` also brings back the messages of sub-agents, and with `--include-subagents` their own files. Without it that option adds nothing, and the run says so.

A change applies to files mined from then on: what is already stored stays, and a file that was mined and did not change is not read again. The files of sub-agents are the exception: once the setting takes them, the next `--include-subagents` stores them.

The other ways a conversation is stored on its own follow the same setting:

- `mempalace sweep` stores each message by itself, with the text a mine stores of it, and also counts what was left out. With `"all"` it stores every part of a message whole.
- The entry that the Stop hook writes in the diary names only what you typed, never what a sub-agent was told. With `"all"` it can also quote what Claude Code itself wrote in your name.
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

## Projects That Are Never Stored

List the folders of the projects MemPalace should store nothing of in [`config.json`](/guide/configuration#global-config):

```json
{
  "exclude_projects": ["~/work/infra", "~/clients"]
}
```

Everything inside a folder of the list goes with it. A folder is absolute or starts with `~`; patterns like `~/work/*` are not taken. It does not have to exist, so a project that was renamed or deleted can stay in the list under its old name.

A conversation is left out whole when any part of it has to do with one of the folders:

- it was held there, or went on there for a while, also in a linked worktree of the project;
- a tool was given a path in the folder, or a command names it (`cd ~/work/infra && cat .env`) or goes up to it (`cat ../infra/.env`), also one you typed with `!`, in a session that was held elsewhere;
- a sub-agent of the session did any of that. A session and its sub-agents go together.

Only talking about the project does not count. When MemPalace cannot tell, because a file cannot be read for example, it stores nothing of it.

What each route does:

- `mine --mode convos` and `sweep` skip those files, and the summary counts them: `Files of excluded projects, not stored: N`.
- `mine` and `mine --mode extract` do not go into the folder. Pointed at the folder itself they stop with a message and exit `1`, and so does `init`. From a folder above, `init` learns no names from it.
- The hooks of Claude Code, Codex, Cursor and Antigravity save nothing in such a session and do not ask the agent to. The hook log says `excluded project`, without the path.
- The MCP server refuses the tools that write, and those that delete, in a session of the project: the one Claude Code names in `CLAUDE_PROJECT_DIR`, or the folder the client started the server in. The agent is told why, with error `-32006`. The tools that read work. This holds with a hub or a daemon behind the server too.
- The Hermes provider stores no turn and no memory there, and refuses the same tools. Its searches work.
- `mempalace privacy check` does not read those files, and counts them.

Limits:

- What is already stored stays. The list applies from the next mine or hook on.
- A command that reaches the folder without writing its path is not recognized: through a pattern such as `infr*`, a variable, or in two steps, as in `cd ~/work && cat infra/.env`. Of a link to the folder, list the path too. The path a tool is given is always recognized, links included.
- The MCP server knows the folder a session started in, not what the session did. An agent that reads the folder from a session of another project can still store what it read, with a tool that writes. The conversation itself is left out.
- A client connected straight to the URL of a hub is not checked, since the hub cannot tell which project it works in. Nor is one that starts its server in another folder, or in a container. Connect it with `mempalace-mcp`, started in the folder of the project.
- What you write yourself from the command line is not checked, with `mempalace kg` for example.
- A session file that names no folder goes by the name of its folder under `~/.claude/projects/`, or in a copy of it, where `/w/foo` and `/w/foo-bar` look alike: with the first in the list, such a file of the second is left out too. Gemini CLI names no folder at all, so its sessions are left out only by the paths of its tools.

A list that cannot be read, or an entry that is no such folder, stops everything that stores until it is fixed, and the message says which entry it is.

`mempalace status` shows how many files of sessions on this machine each folder of the list keeps out:

```
  Projects in exclude_projects, and the files of their sessions here:
    ~/work/infra  12
    ~/old/name    none: a wrong folder, or nothing is left to keep out
```

Keep a folder in the list as long as it has any, also after you delete the project: without it the next mine stores them. When Claude Code runs the command it sees `entry 1`, `entry 2` in place of the folders, since what it reads goes to its provider.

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
mempalace sweep ~/.claude/projects/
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
