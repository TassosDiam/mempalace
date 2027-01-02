# Network Access

The palace, the search and the default embedding model are on your machine, and with the default settings no text leaves it. MemPalace connects to another machine when you set one up: a storage server, an embedding server, an LLM elsewhere, or a second machine to sync with. Each of these connections is checked before it is opened.

Two settings in [`config.json`](/guide/configuration#global-config) decide:

```json
{
  "egress_policy": "ask",
  "egress_hosts": ["embeddings.example.com", "http://192.168.1.20:6333"]
}
```

`egress_policy` says how far MemPalace may connect. `egress_hosts` lists the servers you allow by name.

## The Levels

| `egress_policy` | This machine | Private network | External hosts |
|-----------------|--------------|-----------------|----------------|
| `ask` (default) | yes | yes | text only to those in `egress_hosts` |
| `local-only` | yes | yes | no |
| `deny` | yes | no | no |

- **`ask`** does not stop to ask you. It refuses, and the message says what to write to allow the server. A command that uses an LLM is the exception: it wants your consent [at each run](#llms). What carries no text needs no entry: the download of a model that is missing, and the check for a new version, which is off until you turn it on.
- **`local-only`** keeps everything inside the network you are on. That is any network, also the one of a café.
- **`deny`** is for a machine where everything is local. No name is looked up either, since the question itself goes to the network. Write `localhost` or `127.0.0.1` for a server on this machine.

`MEMPALACE_EGRESS_POLICY` sets the level for one shell or service, and what that starts. It can only make the level of the file stricter, so a variable left over from another day opens nothing.

A value that is none of the three counts as `deny`, and so does a `config.json` that cannot be read, also one behind a symlink that leads nowhere. A change in the file counts from the next connection on, also in a server that is running. After you made the level stricter, restart the servers all the same: `local-only` and `deny` have a second check for what a library opens by itself, and a server gets that when it starts. Restart them after you made it looser too, if `embeddinggemma` or `embeddinggemma2` still has to be downloaded: a server that started in `local-only` or `deny` does not download those two, and says that `HF_HUB_OFFLINE` is set.

## What Connects

| What | What goes there | Set with |
|------|-----------------|----------|
| Storage server | The whole palace: text, metadata and vectors | `qdrant_url`, `milvus_uri`, `pgvector_dsn` |
| Embedding server | Each text that is stored, and each search | `embedding_api_url` |
| LLM | From `init`, excerpts of the files of a project. From `rooms propose`, `kg normalize` and `closet_llm`, text or facts of the palace | `--llm-endpoint`, and for `closet_llm` `MEMPALACE_LLM_ENDPOINT` |
| Peer | The names of replicas and the number of the last event of each. In turn the peer asks the hub here for events and artifacts | `peers.json` |
| Client of `mempalace serve` | What it asks for | `--host` |
| Download of a model | No text | Starts when the model is missing |
| Check for a new version | No text | `mempalace update` |
| Agent that `mempalace task launch` starts | What it reads goes to its own provider. Only `ask` allows it | The command |

Secrets are [taken out](/guide/redaction) of text before it is sent, unless you turned that off. [Personal data](/guide/personal-data#who-gets-what) is hidden from an embedding server and an LLM. A storage server, and a peer that asks for events, get it as it is stored.

## This Machine, Private Network, External

The address of a server decides, not how its name looks:

- **This machine**: `localhost`, `127.0.0.0/8`, `::1/128`, and as a destination also `0.0.0.0` and `::`.
- **Private network**: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, which Tailscale uses, `fc00::/7`, `fe80::/10`.
- **External**: every other address.

A name of one word such as `gpu-box`, a name that ends in `.local`, and `host.docker.internal` count by their addresses. Of one that has external addresses too, only the private ones are used.

A full name such as `gpu-box.tail1234.ts.net` is external until it is in `egress_hosts` and all its addresses are private. Some networks answer a private address for a public name, and the connection would still end at the public service.

A connection goes only to the addresses that were checked.

## Allowing a Server

| Entry in `egress_hosts` | What it allows |
|-------------------------|----------------|
| `embeddings.example.com` | Text to this host with `https`, on any port. For a full name on your private network: to count as private |
| `embeddings.example.com:8443` | The same, on one port |
| `http://192.168.1.20:6333` | Also what is not encrypted: a key or token to this server, and text when it is external |
| `backend:acme`, `source:acme` | A storage backend or a source adapter of another package, by its name |

Write the host as it is in the setting that opens the connection. An IPv6 address goes in brackets. An entry with `https://`, a path, a login or a wildcard is left out, with a warning.

`local-only` reads only the entries for servers on the private network, and `deny` reads none.

### LLMs

An entry in the list is no consent for an LLM. When it is external, `init` asks you at each run, and `rooms propose`, `kg normalize` and `closet_llm` need `--accept-external-llm` on the command line. A variable does not count as consent: `MEMPALACE_ACCEPT_EXTERNAL_LLM` no longer has an effect.

## Keys and Tokens

- **Encrypted, or not at all.** A key, a token or a login in the URL goes to another machine only with `https`, at every level and also on the private network. An `http://` entry is the exception.
- **Postgres on another machine always uses TLS.** No entry changes that. Without an `sslmode` in the DSN it is `require`, which encrypts but does not check who answers. `verify-full` does.
- **A key of a provider goes to that provider.** `OPENAI_API_KEY` is sent only to `api.openai.com`, and `ANTHROPIC_API_KEY` only to `api.anthropic.com`. For another endpoint give its key with `--llm-api-key`.
- **A key in `config.json` goes to the server beside it.** `qdrant_api_key`, `milvus_token` and `embedding_api_key` are sent to the server that the file names, or to one in `egress_hosts`. A variable that names another server does not get them.

## When a Connection Is Refused

```text
mempalace: Refused: text to embed to https://embeddings.example.com (external host, egress_policy "ask": only the user can allow it).
To allow it, add "embeddings.example.com" to egress_hosts in ~/.config/mempalace/config.json.
```

A mine stops there. MemPalace never goes on with another model or backend instead.

An agent that meets a refusal through a tool gets the first line, and that the decision is yours. It is not told what to write.

A command also refuses to hand its work to a hub or a daemon that runs with a looser level. Restart that server with the same setting.

## Seeing What Connects

`mempalace status` lists each connection to another machine, what goes there and which setting names it. With these settings:

```json
{
  "backend": "qdrant",
  "qdrant_url": "http://192.168.1.20:6333",
  "embedding_model": "openai-compat",
  "embedding_api_url": "https://embeddings.example.com/v1",
  "embedding_api_model": "bge-m3"
}
```

it prints:

```text
Network: egress_policy "ask" (default, not set in ~/.config/mempalace/config.json).
Connections to other machines:
  the palace (backend qdrant)  http://192.168.1.20:6333        private network         qdrant_url in config.json
  text to embed                https://embeddings.example.com  external host, refused  embedding_api_url in config.json
Nothing is sent where it says refused. The command that needs it says why.
```

No name is looked up for this. Where only a lookup could tell, it says `a name, judged when it is used`. It also names other copies of MemPalace on this machine, since an older one does not know these settings.

A mine and a server write one line when they start, if they have such a connection. An agent finds the same in the `network` field of [`mempalace_status`](/reference/mcp-tools#mempalace-status).

## Model Files

| Model | Download | Checked |
|-------|----------|---------|
| `minilm` | about 80 MB | By ChromaDB, when it is downloaded |
| `embeddinggemma` | about 300 MB | When they are downloaded, and before the files are read |
| `embeddinggemma2` | about 1.5 GB | When they are downloaded, and before the files are read |

A model is downloaded once, when it is first needed, and a line says so. After that no request is made for it. The files are compared with the published SHA-256. One that differs is refused by name, and nothing is deleted.

MemPalace downloads the files of `embeddinggemma` and `embeddinggemma2` itself, into the cache of Hugging Face. A file of those that you already have there is used. A new one goes to its place only after the check, and the server does not choose where that is. If the connection breaks off, that file starts again from the beginning. No Hugging Face token is sent.

They come from `huggingface.co`, or from the mirror in `HF_ENDPOINT`. The Hub hands large files on to another server of its choice, and the line about the download names only the first one. A login in that address goes to that mirror alone, and like any key only with `https` unless an `http://` entry allows it.

`local-only` and `deny` do not download, also not from a mirror on the private network. Copy the folder that the message names from a machine that has the model, or use `ask` for the first run.

## Serving Other Machines

| `egress_policy` | Who [`mempalace serve`](/guide/remote-server) answers |
|-----------------|------------------------------------------------------|
| `ask` | Whoever reaches it and has the token |
| `local-only` | This machine and the private network. An external address gets `403` |
| `deny` | This machine |

Behind a proxy, such as `tailscale serve` or nginx, the server sees only the address of the proxy. So with `local-only` it does not start with `MEMPALACE_MCP_EXTRA_ALLOWED_HOSTS`, and refuses requests that carry the headers of a proxy. Let the clients connect to the server itself, or use `ask`.

## What Stops After an Upgrade

These worked before the check was there. Each stops with a message that says what to do:

- An external embedding or storage server. Add its host to `egress_hosts`.
- A key or token over `http://` to another machine or container, on a LAN or a tailnet too, and that of a peer. Use `https`, or add an `http://` entry.
- Postgres on another machine without TLS, or through a service file (`PGSERVICE`). Write the host in the DSN.
- `MEMPALACE_ACCEPT_EXTERNAL_LLM` in a script. Write `--accept-external-llm`.
- `OPENAI_API_KEY` for another service with the same API. Use `--llm-api-key`.
- A storage backend or source adapter of another package that does not say where it connects. Add `backend:<name>` or `source:<name>`. Its authors can add [`egress_targets()`](https://github.com/MemPalace/mempalace/blob/develop/docs/rfcs/001-storage-backend-plugin-spec.md).

## What It Does Not Do

- **Your agent.** What it reads goes to the provider of its model, also what it finds in the palace. This page is about what MemPalace itself opens.
- **What a server on this machine does next.** A gateway, an SSH tunnel or a synced folder can send text on. Ollama sends what a cloud model gets to ollama.com: a model whose name ends in `:cloud` or `-cloud` is refused in `local-only` and `deny`, but one with an alias is not seen.
- **Another settings folder.** `MEMPALACE_CONFIG_DIR` can lead to a folder without a `config.json`, and then the level is `ask`. `mempalace status` names the file that counts.
- **A program that uses MemPalace as a library.** Its connections through MemPalace are checked. The second check, for what a library opens by itself, is only in MemPalace's own commands and servers.
- **Compiled code.** The second check sees what is opened through Python, not what a compiled library opens by itself.
- **Another package.** What a backend or an adapter says about where it connects is taken as true. Its code also has to be loaded before it can be asked. So with `ask`, one that is selected but not allowed is refused only after that, and what it opens while it loads is not stopped. `local-only` and `deny` stop what it opens through Python.
- **Somebody who can write to your files.** The check of the model files is there for a mirror or a proxy that gives another model. Who can change your cache or your settings folder can get past it.
- **A forwarder that adds no header.** `ssh -R`, `socat`, a NAT and some proxies hide where a client is.
- **Milvus Lite.** While the palace is open, it serves it on a port of this machine without a token.
