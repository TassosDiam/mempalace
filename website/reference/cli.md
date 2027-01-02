# CLI Commands

All commands accept `--palace <path>` to override the default palace location.
The top-level command also accepts `--backend <name>` to select a storage
backend such as `sqlite_exact`, `milvus`, `qdrant`, or `pgvector`.

## `mempalace update`

Release checks are disabled by default. Enable weekly checks explicitly with
`mempalace update configure --enable --installer uv-tool` (using `pipx` or
`pip` when that is how the runtime was installed), or disable them with `--disable`.
`mempalace update check` performs an explicit check regardless of that setting.
It asks `https://pypi.org`, so [`egress_policy`](/guide/network#the-levels) has to be `ask`.
`mempalace update plan` prints the runtime, skill, restart, and tool-refresh
actions but never executes them. Command actions use structured `argv`; for a
`pip` installation the first argument is the exact interpreter running
MemPalace, not whichever `python` happens to be on `PATH`. For an explicit check made without saved setup
state, pass the matching installer to `plan --installer`. Cached state appears in `mempalace_status` so
agents can ask the user to authorize an upgrade without blocking on a network
request.

## `mempalace init`

Scan a project directory for people, projects, and rooms, and set up the palace.

```bash
mempalace init <dir>                 # <dir> is required
mempalace init <dir> --yes           # non-interactive mode
mempalace init ~/projects/myapp      # example
mempalace init .                     # initialize from the current directory
```

| Option  | Description                                                                  |
|---------|------------------------------------------------------------------------------|
| `<dir>` | **Required.** Project directory to scan. Pass `.` for the current directory. |
| `--yes` | Auto-accept all detected entities                                            |
| `--embedding-model` | Record the embedding model in `config.json`: `embeddinggemma` (multilingual, ~300 MB download), `minilm` (English-only, ~80 MB), `embeddinggemma2` or `openai-compat` |
| `--no-llm` | Do not use an LLM to sort what was found. Without it, `init` uses Ollama on this machine if it answers |
| `--llm-provider`, `--llm-model` | `ollama` (default), `openai-compat` or `anthropic`, and the model |
| `--llm-endpoint` | Address of the LLM. Default for Ollama: `http://localhost:11434` |
| `--llm-api-key` | Key of the LLM. Without it, `ANTHROPIC_API_KEY` is used for `https://api.anthropic.com`. With `OPENAI_API_KEY` alone `init` skips the LLM and says so |
| `--accept-external-llm` | Answer yes ahead to the question below, for runs that cannot answer |

What it does:

1. Scans `<dir>` for people and projects in file content
2. Detects rooms from `<dir>`'s folder structure
3. Saves detected entities to `<dir>/entities.json`
4. Ensures the global `~/.mempalace/` config directory exists

Running `mempalace init` with no argument will exit with
`error: the following arguments are required: dir`.

An LLM outside your network gets excerpts of the files in `<dir>`. `init` asks
before it sends anything, and no answer means no. See
[Network Access](/guide/network#llms).

## `mempalace mine`

Mine files into the palace.

```bash
mempalace mine <dir>
mempalace mine <dir> --mode convos
mempalace mine <dir> --mode convos --extract general
mempalace mine <dir> --wing myapp
```

| Option | Default | Description |
|--------|---------|-------------|
| `<dir>` | — | Directory to mine |
| `--mode` | `projects` | `projects` for code/docs, `convos` for chat exports |
| `--wing` | directory name | Wing name override. Without it, a conversation file already filed in another wing stays there |
| `--keep-wing` | — | With `--mode convos --wing`: only new files go to that wing; files already filed elsewhere are updated where they are instead of filed a second time |
| `--agent` | `mempalace` | Agent name tag |
| `--limit` | `0` (all) | Max files to process |
| `--dry-run` | — | Preview without filing |
| `--extract` | `exchange` | `exchange` or `general` (for convos mode) |
| `--no-gitignore` | — | Don't respect `.gitignore`, in the folder or above it |
| `--include-ignored` | — | Always scan these paths even if ignored |

`projects` mode leaves session transcripts of Claude Code, Codex, Gemini CLI, Antigravity, Cursor, Pi and Aider out and counts them (`Session transcripts skipped: N`). It refuses the folders where Claude Code and Cursor keep them, `~/.claude/projects`, `~/.cursor/projects` and `~/.grok/agent-host-daemon/projects`, and exits `1`: use `--mode convos`. After `mempalace init` on such a folder, the mine it offers is one of conversations.

No mode stores anything of a folder in `exclude_projects`, see [Projects That Are Never Stored](/guide/mining#projects-that-are-never-stored).

Exits `1` when one or more files could not be mined (a stale-drawer purge failed). The summary shows `Files failed: N`, and stderr reports the failed files. Those files keep their existing drawers and are retried by the next mine.

## `mempalace search`

Find anything by semantic search.

```bash
mempalace search "query"
mempalace search "query" --wing myapp
mempalace search "query" --wing myapp --room auth
mempalace search "query" --results 10
mempalace search "query" --max-distance 0.8
```

| Option | Default | Description |
|--------|---------|-------------|
| `"query"` | — | What to search for |
| `--wing` | all | Filter by wing. When Claude Code runs the command, the default is the project of the folder and `'*'` is every wing, see [Where a Search Looks](/guide/searching#where-a-search-looks) |
| `--room` | all | Filter by room |
| `--results` | `5` | Number of results |
| `--max-distance` | no cutoff | Drop results further than this on the cosine scale (0 = identical, 2 = opposite), the same cutoff as the MCP `max_distance` parameter. Lower is stricter and may return no results |

## `mempalace split`

Split concatenated transcript mega-files into per-session files.

```bash
mempalace split <dir>
mempalace split <dir> --dry-run
mempalace split <dir> --min-sessions 3
mempalace split <dir> --output-dir ~/split-output/
```

| Option | Default | Description |
|--------|---------|-------------|
| `<dir>` | — | Directory with transcript files |
| `--output-dir` | same dir | Write split files here |
| `--dry-run` | — | Preview without writing |
| `--min-sessions` | `2` | Only split files with N+ sessions |

## `mempalace wake-up`

Show L0 + L1 wake-up context (~600–900 tokens).

```bash
mempalace wake-up
mempalace wake-up --wing driftwood
mempalace wake-up --wing '*'
```

| Option | Description |
|--------|-------------|
| `--wing` | Wake up on this wing. The default is the project of the folder, whose wings it then names on stderr, and `'*'` is every wing. In no project it shows the identity alone |

## `mempalace compress`

Compress drawers using AAAK Dialect. Summaries go to the `mempalace_aaak`
collection, keyed by drawer id, and never into the closets that search reads.
Drawers are not changed.

```bash
mempalace compress --wing myapp
mempalace compress --wing myapp --dry-run
mempalace compress --config entities.json
```

| Option | Description |
|--------|-------------|
| `--wing` | Wing to compress (default: all) |
| `--dry-run` | Preview without storing |
| `--config` | Entity config JSON file |

## `mempalace status`

Show what's been filed — drawer count, wing/room breakdown. It also says which [`convo.capture`](/guide/mining#what-is-stored) applies and, for each folder in [`exclude_projects`](/guide/mining#projects-that-are-never-stored), how many files of sessions on this machine it keeps out. That count reads all of them, so with a list the command takes a few seconds more. One line says when [`mempalace privacy scan`](#mempalace-privacy-scan) last ran on this palace, by which rules, and what it found. Another says whether this process overwrites the memory it frees. ChromaDB saves the unused part of an index file as it found it in memory, and without that it can hold text of another palace that the same process had open. It works on Linux with glibc's allocator, in every MemPalace command and server; an application that loads MemPalace as a library keeps its own setting. The part `Network` lists [each connection to another machine](/guide/network#seeing-what-connects), what goes there and which setting names it, and names other copies of MemPalace on this machine. It looks up no name. A line says how many entries your [personal list](#mempalace-personal) has and whether `redact_personal` is on, and a note says when the list is damaged or shorter than the one this palace was used with. The next line names the kinds of [personal data that are hidden without a list](/guide/personal-data#known-by-its-form), and those that `personal_rules_off` shows.

```bash
mempalace status
```

## `mempalace privacy check`

Count what secret redaction would do to your conversations before you mine them. It reads the files `mine --mode convos` reads, stores nothing, and prints numbers only. It counts even while redaction is off, so you can look before you turn it on. It follows `convo.capture` and `exclude_projects` as a mine does: the report names the capture setting, and counts the files and the parts of messages that would not be stored.

```bash
mempalace privacy check                                  # Claude Code's sessions
mempalace privacy check ~/exports/chats                  # another folder, or one file
mempalace privacy check --samples ~/privacy-samples.txt  # also write lines to judge
mempalace privacy check --known-secrets ~/app/.env       # do these values survive?
```

| Option | Description |
|--------|-------------|
| `<dir>` | Conversation folder or file (default: `~/.claude/projects`, or `projects` under `CLAUDE_CONFIG_DIR`) |
| `--include-subagents` | Also read Claude Code's `subagents/` folders |
| `--samples FILE` | Write a few lines per kind to a new file only you can read. Long random values are masked, short passwords are not: read it yourself, then delete it |
| `--known-secrets FILE` | Read a file of secrets (`.env`, `.netrc`, `.pgpass`, JSON, or one per line) and count where their values stand before and after redaction. Repeatable. The values are never printed or written |
| `--jobs N` | Processes to read with (default: half the cores) |
| `--json` | Print the report as JSON |

In a file of secrets with one value per line, a line with blanks in it is one value. In a file with names, such as `.env`, it can be anything, so it is counted as not understood and not looked for: give it a name, as in `PASSPHRASE="plum kettle 42"`.

The report has three parts: what is replaced, by the rule names `secret_rules_off` takes; what is replaced only once the text is cut into drawers; and what is left where a secret would stand, such as after a password's name, or as a long random-looking run with no word such as `key` or `token` near it. Most of the last part is code, prose, digests and ids, so read it as a place to look, not as a count of leaks.

It also checks that the ids Claude Code writes still have the form redaction leaves alone. If a later version changes it, the report names the new form by its prefix, its length and the version that first wrote it, never by an id.

Long random-looking runs are replaced only near a word that says they may be a secret. To replace every one, names in code and digests included, set `"secret_shapes": "all"` in the palace's `config.json`.

A shell command is the exception, since an argument has no word beside it: in a `Bash` call, or a command typed with `!`, random runs of 20 characters or more are replaced (17 in quotes, when they mix capitals, small letters and digits), all but a few that read like a name. So is `0x` with 64 hex digits, even when it is a hash, as in `cast tx 0x…`: a private key looks the same. Names, paths, git commits, UUIDs, addresses and digests with their label stay. This follows `redact_secrets` and `secret_rules_off` like every other rule. A shorter value with nothing beside it stays, as in `./login.sh maria sunflower42`.

## `mempalace privacy scan`

Count the secrets a palace already holds. Redaction works on new text, so what was stored before it, or while it was off, is still there: tools hide it when they answer, and the files keep it. The scan judges every stored row as if it were written now. It changes no stored data, prints no value, and can run while a server is up. SQLite keeps files of its own beside a database, with the endings `-wal` and `-shm`: reading can make them, change them or leave them there.

```bash
mempalace privacy scan                                   # numbers only
mempalace privacy scan --ids                             # also the ids of the drawers
mempalace privacy scan --known-secrets ~/app/.env --ids  # where do these values stand?
mempalace --palace ~/other-palace privacy scan           # another palace, or an old copy
```

| Option | Description |
|--------|-------------|
| `--palace DIR` | The palace to scan (default: the configured one) |
| `--ids` | Also print the ids of the drawers with something to hide |
| `--known-secrets FILE` | Read a file of secrets, as `privacy check` does, and look for the values in every row and in every file. Repeatable. The values are never printed or written |
| `--jobs N` | Processes to read with (default: half the cores) |
| `--json` | Print the report as JSON |

It exits with 1 when a store or a file could not be read, since the numbers are then not complete, and when the folder holds no palace.

The report counts rows and values by store, by rule and by wing. The stores are every collection, the knowledge graph the server reads, events and artifacts, tunnels, hallways, earlier texts of drawers, and MemPalace's own files, such as the write log and the hook state. Three kinds of secret do not show in a row of their own and are counted apart:

- **Cut by the end of a drawer.** A long key or a signed address can stand in two drawers, so the drawers of a file are also read as one text.
- **Hidden in one place and left in another.** A password is known by the word beside it. The scan takes each value it would hide in a drawer and looks for it in every other row, where it can stand alone. Some it does not look for, because they would be found by chance: a value under 8 characters, a number, an address, or one word of fewer than 16 letters. The report counts those. It also says how many of the values it found read as words, as `correct-horse-battery` does.
- **Files.** Old copies of the palace are named with their size, and so is any file MemPalace does not know. They are not read as rows. Other palaces are named too, with what the daemon and the hub keep for them: a palace that was moved leaves its log and its queue behind.

With `--known-secrets` the scan also searches the files byte by byte, copies included, because SQLite keeps deleted text until it uses the page again. A long value is looked for in pieces, so "in part" means that at least 8 characters of it are there.

It does not see the vectors, nor what a database server keeps besides the rows it returns.

### A value that leaked

Change the secret itself first, where it is used. Then take it out of the file it was mined from, or add its form to `secret_patterns`, or the next mine brings it back. After that:

1. Run `mempalace privacy scan --known-secrets FILE --ids`. It prints three lists.
2. Let an agent delete by id. For each entry of the third list, use `mempalace_delete_by_source` with `source_of_drawer`, or with `source_file` where the list has a path or a label. This deletes **every** drawer of that file, or with that label. For the first two lists, use `mempalace_delete_drawers`.
3. Close the sessions, the hub and the daemon, and run `mempalace repair --mode from-sqlite --archive-existing --yes`. A delete alone leaves the text in the files of the database.
4. Delete the folder `<palace>.pre-rebuild-<timestamp>`: it is the whole old palace.
5. Run the scan of step 1 again.

The knowledge graph, the events and the write log have no delete, so the scan goes on to show a value there.

## `mempalace personal`

Keep a list of the names you want hidden from agents: people, clients, accounts, servers. An agent sees a stand-in such as `[PERSON_1]` in place of each, unless you turn `redact_personal` off. See [Personal Data](/guide/personal-data).

```bash
mempalace personal init                  # suggest what this machine knows about you
mempalace personal add person            # a new entry; asks for the name
mempalace personal add PERSON_1          # another form of the same person
mempalace personal list                  # the entries and how many forms each has
mempalace personal list --show           # also the names, in your own terminal
mempalace personal remove PERSON_1.2     # take out one form, or a whole entry with PERSON_1
```

The list is `personal.json`, beside `config.json`, and only you can read it. Keep a copy of it with your backups.

| Command | Description |
|---------|-------------|
| `init` | Suggest your name, accounts and machine, and the people you named to MemPalace, and ask for each. It connects to nothing |
| `init --ssh` | Also suggest the addresses in `~/.ssh/config` |
| `init --tailscale` | Also suggest the names of your machines, as `tailscale status` gives them |
| `add KIND` | Make an entry. The kind is a word such as `person`, `account`, `user`, `host` or `client` |
| `add ENTRY` | Add a form to an entry |
| `remove ENTRY` | Empty an entry, or take out one form. Its number is not given to another |
| `list` | Show the entries. `--show` also prints what they stand for |

A name after `add KIND` or `add ENTRY` is taken too, but then your shell keeps it in its history.

How a form is found in a text:

- Case and accents do not count, and what stands between two words of the form is also `_`, `-` or `.`.
- A Greek name is found in its other cases too.
- A form with `=` before it is found only as it is spelled, for a name that is also a word: `"=zoe"`.
- Anything else is a form of its own, such as a nickname or the name in Latin letters.
- An `account` stays visible in `owner/repository`, where an agent needs it.

`init` and `list --show` print names, so they do not run for an agent. They know one by a variable that it leaves in the shells it opens: Claude Code, Codex, Cursor, Antigravity, Gemini CLI, OpenCode, and any that sets `AI_AGENT`. An agent that leaves none of these is not told from you. The other commands never repeat a name.

## `mempalace export`

Write the palace out as a folder of markdown files: an `index.md` table of
contents, then one folder per wing and one file per room, with each drawer's
text as a section. Drawers are streamed in batches, so memory stays bounded on
large palaces.

```bash
mempalace export ~/palace-export
mempalace --palace ~/other-palace export ./out
```

The files leave the palace, so secrets in stored text are hidden in them, and the command says how many. [Personal data](/guide/personal-data) is hidden too, also in the names of the folders and files. A drawer's source is the name of its file, without the folders. See [Secret Redaction](/guide/redaction).

| Option | Description |
|--------|-------------|
| `<output_dir>` | **Required.** Directory to write the markdown tree into |

## `mempalace repair`

Rebuild palace vector index from stored data. Fixes segfaults after database corruption.

```bash
mempalace repair
```

Creates a backup at `<palace_path>.backup` before rebuilding, replacing any backup already there.

| Flag | Description |
|------|-------------|
| `rebuild-index` | Positional alias for `--mode from-sqlite --archive-existing` |
| `--mode` | `legacy` (default), `max-seq-id`, `from-sqlite`, `fts-rebuild`, or offline `salvage-sqlite` |
| `--dry-run` | Print what the repair would do and exit without modifying the palace |
| `--yes` | Skip confirmation for destructive changes |
| `--backup` | Back up SQLite before mutation (default: on) |
| `--source` | Source palace for `from-sqlite` (defaults to `--palace`); required archived source for `salvage-sqlite` |
| `--salvage-timeout` | Combined SQLite subprocess timeout for `salvage-sqlite`, in seconds (default: 300) |
| `--archive-existing` | Rename the existing palace to `<palace>.pre-rebuild-<timestamp>` first |
| `--segment` | Segment UUID filter for `--mode max-seq-id` |
| `--from-sidecar` | Pre-corruption `chroma.sqlite3` to copy clean `max_seq_id` values from |
| `--confirm-truncation-ok` | Override the truncation safety guard. Disables the abort that protects you when the collection layer returns fewer drawers than SQLite holds |

### Rebuilding only the full-text index

When search or `repair` reports a malformed FTS5 index (`malformed inverted
index for FTS5 table`, or `fts5: corruption found reading blob ...`), rebuild
just that index:

```bash
mempalace repair --mode fts-rebuild --dry-run   # show status, write nothing
mempalace repair --mode fts-rebuild
```

This mode touches only the FTS5 index inside `chroma.sqlite3`: drawers,
embeddings and HNSW files are left alone, and no backup is written because the
work runs in one SQLite transaction. It holds the palace writer lease (exit 2 if
another writer has it), restores any FTS5 content row that disagrees with the
stored drawer text before rebuilding from it, and prints quick_check and FTS5
`integrity-check` status before and after. It succeeds only when both checks
are clean afterwards. If quick_check reports damage anywhere outside the FTS5
index, it refuses and changes nothing; use the recovery steps it prints instead.

### Unreadable SQLite: offline salvage

If a damaged `chroma.sqlite3` header prevents SQLite from opening it, preserve
the original palace and stop its writers. Try recovery from an archived copy
into a **new, absent directory**:

```bash
mempalace repair --mode salvage-sqlite --source /path/to/archived-palace \
  --palace /path/to/new-salvage --dry-run
# Remove --dry-run to attempt recovery.
```

This optional mode uses a local `sqlite3` CLI with working `.recover` and `-safe`
support. It snapshots SQLite and any WAL/SHM sidecars under the existing writer
lease, detects file changes during copying, and runs recovery against that
private copy. A live cooperating writer prevents the snapshot. Paths cannot
alias or nest inside one another; database and sidecar symlinks are refused.
Dry-run writes nothing and launches no SQLite process.

Some system SQLite builds list `.recover` in help but lack its required
`sqlite_dbpage` extension. Such a build cannot perform salvage; the command
reports the SQLite error and preserves its forensic snapshot. Use a local CLI
with the recovery extension enabled, as described in
[SQLite's recovery build requirements](https://www.sqlite.org/recovery.html#source_code_files).

The result contains `chroma.sqlite3`, `recovery.sql`, the source snapshot, and
`salvage-manifest.json` with input/output hashes, integrity results, recovered
collection/text counts and queued/unassigned record counts. Failures leave
forensic staging files at the printed location. The command never opens Chroma,
loads an embedding model, overwrites the source, or activates the result.

Recovery is best effort: [SQLite's recovery documentation](https://www.sqlite.org/recovery.html)
explains that records may be missing, changed, or resurrected. A clean integrity
check proves database structure, not complete original text. Compare the
recovered text with backups and transcripts, and review queued writes before
using `repair --mode from-sqlite --source /path/to/new-salvage --palace
/path/to/another-new-palace`. Knowledge graph and media files need separate
recovery. Missing document text cannot be reconstructed from HNSW vectors.

## `mempalace mcp`

Helper command that outputs setup syntax (like `claude mcp add...`) to connect MemPalace to your AI client, automatically handling paths.

```bash
mempalace mcp
mempalace mcp --palace ~/.custom-palace
```

## `mempalace hook`

Run hook logic for Claude Code / Codex integration.

```bash
mempalace hook run --hook stop --harness claude-code
mempalace hook run --hook precompact --harness claude-code
mempalace hook run --hook session-start --harness codex
mempalace hook excluded      # reads the hook's JSON from stdin, prints excluded or allowed
mempalace hook excluded --folders      # the same by the folders alone, without reading the transcript
```

| Option | Values | Description |
|--------|--------|-------------|
| `--hook` | `session-start`, `stop`, `precompact` | Hook name |
| `--harness` | `claude-code`, `codex` | Harness type |

## `mempalace instructions`

Output skill instructions to stdout.

```bash
mempalace instructions init
mempalace instructions search
mempalace instructions mine
mempalace instructions help
mempalace instructions status
```

## `mempalace rules`

Render the canonical shared-brain system-prompt block, marker-wrapped so
a later re-render can replace it in place. Identity is
`host:harness:project` (stable lowercase tokens). `--project` is the
example workspace name; the block tells the agent to compose the project
component from the current workspace.

```bash
mempalace rules --host mac --harness claude --project myapp
mempalace rules --host windows --harness grok --project mempalace --mcp light
mempalace rules --host mac --harness claude --project myapp --coordination skill
```

`--mcp full` (default) names the 47-tool `mempalace-mcp` tools.
`--mcp light` names the 3-tool triad. Prose is identical.

`--coordination inline` (default) renders the whole block. `--coordination
skill` keeps the identity, memory rules and declared-idle rule in the block
and replaces the rest of the logstream rules with a pointer to the
`mempalace-logstream` skill, so an agent loads them only when it starts
coordinating. Install that skill before using it.

## `mempalace logstream`

Agent coordination events — delegate work, wait for replies, acknowledge
outcomes (RFC 003). Operates on `logstream.sqlite3` in the palace directory;
safe to run alongside a live hub. See [Agent Logstream](/concepts/agent-logstream).

```bash
mempalace logstream append --type task.request --stream project/myapp \
  --room delegation --from-agent mac --to-agent windows \
  --correlation-id task_123 --body "Please fix the flaky test."

mempalace logstream list --stream project/myapp --room delegation --json
mempalace logstream wait --correlation-id task_123 --type patch.ready \
  --timeout-ms 300000 --json
mempalace logstream ack evt_... --from-agent mac --status applied

# Background watcher: blocks, wakes on what needs you, exits 0 on a match
mempalace logstream watch --agent mac:claude:myapp --type task.request --type task.reply --type patch.ready \
  --json
```

| Subcommand | Description |
|------------|-------------|
| `append` | Append an immutable event (`--type`, `--stream`, `--room`, `--from-agent` required; `--body`/`--body-file`, `--artifact-id` repeatable) |
| `list` | List events, oldest first (all routing fields as filters, `--since-event-id`, `--limit`) |
| `wait` | Long-poll until a match or timeout (`--timeout-ms`, max 300000; exits `2` on timeout) |
| `watch` | Background watcher: re-arms past the `wait` cap, carries the cursor, and exits `0` on a match / `2` on `--idle-exit-ms`. `--agent ID` is shorthand for `--to-agent ID --exclude-from-agent ID` so your own `*` broadcasts never wake you. Filters repeat to mean "or"; `--state-file` resumes exactly (defaults from `--agent`, with `_` doubled and `:` sanitized to `_`); `--follow` stays alive past the first match; a cursorless first run starts at the tip (`--from-start` to replay); exits `130` if interrupted; `--follow --json` emits NDJSON — one batch envelope per line (`{"events": [...], "count": N, "cursor": ...}`), not one event per line |
| `ack` | Append an `event.ack` for an event (`--from-agent` required, `--status`, `--body`) |
| `sync` | Pull missing events/artifacts from peer replicas (`--peer URL --token T`, or all peers in `peers.json`). An event that holds a secret, that cannot be read or whose id is taken is refused, see [Coordinating across machines](/guide/shared-brain#coordinating-across-machines); `--retry-refused` asks again only for those |

All subcommands accept `--json` for scriptable output.

## `mempalace task`

High-level task creation and controlled execution over the logstream. This
interface creates the complete canonical `task.request` envelope and prints a
short handoff that can be pasted into a destination agent; callers do not need
to construct event fields or correlation ids themselves. Like the other
logstream CLI commands, it operates on the local palace. A client connected to
a remote shared-brain hub should call the equivalent
`mempalace_task_create` MCP tool so the task is appended on the hub.

```bash
mempalace task create \
  --project myapp \
  --from-agent mac-claude \
  --to-agent windows-codex \
  --goal "Fix the flaky integration test." \
  --branch fix/flaky-integration \
  --base-commit 2668053 \
  --done "The focused test passes and a patch is submitted."
```

The command appends an immutable `task.request`, generates a
`task_<goal>_<entropy>` correlation id, and prints a `Ready to paste` line.
Use `--goal-file` or `--done-file` when the exact text is multiline. `--json`
returns `{"task": <event>, "handoff": <line>}`.
`--base-commit` must be an immutable hexadecimal object id (abbreviated or
full), not a branch or tag whose target could move after the event is stored.

An explicitly controlled workflow can start a supported headless runner from
the stored task:

```bash
mempalace task launch task_fix_the_flaky_integration_test_7f3a9c10 \
  --runner codex --workspace /path/to/trusted/checkout
```

For a remote-only MCP client, fetch the full single `task.request` event through
`mempalace_event_list`, save the exact event object as JSON on the destination
machine, and use `--task-file` instead of a task id. This avoids accidentally
resolving the task from an unrelated local palace:

```bash
mempalace task launch --task-file task-request.json \
  --runner codex --workspace /path/to/trusted/checkout
```

Supported runners are `codex` and `claude`. The launcher verifies the task's
addressed identity, refuses to override it, rejects a runner that conflicts
with a conventional `*-codex` or `*-claude` identity, releases its logstream
connection, and starts the runner without a shell. Broadcast tasks require a
concrete `--agent`. It does not add permission-bypass flags or weaken the
runner's sandbox and approval policy.

The runner sends what it reads to its own provider, so `launch` works only with
[`egress_policy`](/guide/network#what-connects) set to `ask`.

| Subcommand | Description |
|------------|-------------|
| `create` | Append a canonical task request and print a pasteable handoff (`--project`, `--from-agent`, `--to-agent`, `--goal`/`--goal-file`, `--branch`, `--base-commit`, and `--done`/`--done-file`) |
| `launch` | Resolve and execute an existing task with `--runner codex\|claude` in a trusted `--workspace`; `--agent` accepts broadcasts but cannot impersonate an addressed worker |

## `mempalace artifact`

Exact artifact exchange for agent handoffs — unified diffs, files, logs.
Content is stored verbatim with a SHA-256. Secrets are the exception: they are
replaced before it is stored, and `put` returns the SHA-256 of what was stored.

```bash
git diff | mempalace artifact put --kind patch --created-by windows --json
mempalace artifact get art_... | git apply --3way
mempalace artifact get art_... --out /tmp/handoff.patch
```

| Subcommand | Description |
|------------|-------------|
| `put` | Store content (`--kind patch\|file\|log\|json\|note`, `--created-by` required; `--content`, `--file`, or stdin) |
| `get` | Print exact content to stdout, or `--out FILE`; `--json` for metadata. `--allow-redacted` also gives content with something hidden in it |

An artifact stored before [redaction](/guide/redaction) can hold secrets, which are hidden when it is shown. `get` then stops with an error, because a patch with a placeholder in it could be applied without anyone noticing. `--allow-redacted` prints it anyway, with a warning: its size and SHA-256 are not those of the stored content.

`get` stops the same way when [personal data](/guide/personal-data) in the content is hidden. When nothing else is, `--out FILE` writes the exact content, since the file stays on your machine.
