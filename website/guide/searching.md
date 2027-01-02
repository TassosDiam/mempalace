# Searching Memories

MemPalace uses ChromaDB's semantic vector search to find relevant memories. When you search, you get **verbatim text** — the exact words, never summaries. Only [secrets](/guide/redaction), your home folder and the names in your [personal list](/guide/redaction#personal-data) are hidden.

## CLI Search

```bash
# Search everything
mempalace search "why did we switch to GraphQL"

# Filter by wing (project)
mempalace search "database decision" --wing myapp

# Filter by room (topic)
mempalace search "auth decisions" --room auth-migration

# Filter by both
mempalace search "pricing" --wing driftwood --room costs

# More results
mempalace search "deploy process" --results 10
```

## Where a Search Looks

One palace holds all your projects. You search all of them at a terminal, unless you give `--wing`. An agent searches the project it works in:

- **The MCP tools over stdio.** `mempalace_search`, `mempalace_list_drawers`, `mempalace_list_rooms`, `mempalace_list_hallways`, `mempalace_list_tunnels`, `mempalace_find_tunnels` and `mempalace_diary_read` look in the wings of the session's project when they are given no wing, or a blank one. `wing="*"` is every wing. The answer names the wings that were searched.
- **Commands that Claude Code runs**, also those you type there with `!`: `mempalace search` and `mempalace hallways` do the same, and `--wing '*'` is every wing.
- **`mempalace wake-up`**, whoever runs it, since its text goes into a prompt.

A project can have more than one wing: that of the hooks (the folder of the main checkout, also from a worktree), that of the folder which is open, that of the worktree it is in, and the `wing:` of a `mempalace.yaml`. All of them are searched, and the results are ranked together. A diary entry with no wing goes to the first.

- In a folder that is no project, such as one of downloads, a tool asks for a wing and lists those there are. The diary there is the agent's own, `wing_<agent>`.
- `wing_api`, `wing_general` and the wings of the agents, such as `wing_claude`, are shared by all projects. A project in a folder named `api` does not read `wing_api`. An agent that asks for `api` gets both, as before.
- `mempalace_check_duplicate` still compares with every wing. A match in another project comes without its text.
- The knowledge graph and the events have no wings, so they are not divided by project.
- An agent can still ask for another wing, or for all. This keeps projects from being mixed by accident; it is not an access control.
- A client that connects to the URL of a shared server has no session there, so its calls search everything unless they name a wing.

To search every wing by default, as older versions do, set `"search_scope": "all"` in `config.json`, or `MEMPALACE_SEARCH_SCOPE=all`.

## How Search Works

1. Your query is embedded using the vector store's default model (`all-MiniLM-L6-v2` with the default ChromaDB backend).
2. The embedding is compared against all drawers using cosine similarity.
3. Optional wing/room filters narrow the search scope — standard metadata filtering in the underlying vector store.
4. Results are returned with similarity scores and source metadata.

### Why Scoping Matters

Wing/room filtering is useful when a single palace contains many unrelated projects or people. Narrowing the search to a specific wing (or wing + room) means the vector store only scores candidates inside that scope, which keeps retrieval predictable as the palace grows.

This is a metadata-filter feature of the vector store, not a novel retrieval mechanism. Treat it as an operational convenience: clear scoping rules that a human or an agent can apply predictably.

## Programmatic Search

Use the Python API for integration:

```python
from mempalace.searcher import search_memories

results = search_memories(
    query="auth decisions",
    palace_path="~/.mempalace/palace",
    wing="myapp",
    room="auth",
    n_results=5,
)

for hit in results["results"]:
    print(f"[{hit['similarity']}] {hit['wing']}/{hit['room']}")
    print(f"  {hit['text'][:200]}")
```

The `search_memories()` function returns a dict:

```python
{
    "query": "auth decisions",
    "filters": {"wing": "myapp", "room": "auth"},
    "results": [
        {
            "text": "We decided to migrate auth to Clerk because...",
            "wing": "myapp",
            "room": "auth-migration",
            "source_file": "session_2026-01-15.md",
            "similarity": 0.892,
        },
        # ...
    ],
}
```

## MCP Search

When connected via MCP, your AI chooses a retrieval tool for your question. These are alternative starting points; stop as soon as the returned evidence answers the question.

For a known entity's relationships or a fact at a requested date, use `mempalace_kg_query`. Set `as_of` only when the question specifies a date. For current relationships without a date, use the returned `active_facts`; the query also returns historical and future facts.

For example, to look up Alice's relationships on March 1, 2026:

```json
{
  "name": "mempalace_kg_query",
  "arguments": {"entity": "Alice", "as_of": "2026-03-01"}
}
```

For narrative recall or the original source words, use `mempalace_search` with a short query and a small result limit. Add a wing or room only when its scope is known. For *"Why did we change authentication?"* in the known `myapp` wing:

```json
{
  "name": "mempalace_search",
  "arguments": {"query": "why we changed authentication", "wing": "myapp", "limit": 3}
}
```

For recent continuity, read a few diary rows directly using the name of the agent that wrote them:

```json
{
  "name": "mempalace_diary_read",
  "arguments": {"agent_name": "claude", "last_n": 3}
}
```

With no `wing` it reads the diary of the current project, and with `wing="*"` that of every project. `last_n` bounds stored rows, so a long diary entry may span multiple results.

Expand retrieval only if the first result leaves the question unanswered. Search returns stored text; quote relevant passages verbatim, never summarize or paraphrase them. See the [Recall Protocol](https://github.com/MemPalace/mempalace/blob/develop/integrations/shared/recall-protocol.md#retrieve-only-the-context-you-need) for the shared workflow.

See [MCP Integration](/guide/mcp-integration) for setup.

## Wake-Up Context

Instead of searching, you can load a compact context of your world:

```bash
# Load identity + top memories of this folder's project (~600-900 tokens in typical use)
mempalace wake-up

# Of another project, or of all
mempalace wake-up --wing driftwood
mempalace wake-up --wing '*'
```

This loads Layer 0 (identity) and Layer 1 (essential story) as bounded startup context before the first retrieval call.

See [Memory Stack](/concepts/memory-stack) for details on the 4-layer architecture.
