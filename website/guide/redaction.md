# Secret Redaction

A session holds keys and passwords nobody meant to keep: a pasted token, a config file, a command with a password in it. MemPalace takes them out twice.

- **Before text is stored**, each secret becomes a placeholder. The text around it stays word for word.
- **When stored text is shown**, it is read again. This hides what was stored before redaction, or while it was off.

Both are on by default. They run on your machine, without a model and without the network.

## What It Looks Like

| Text | Stored as |
|------|-----------|
| `DB_PASSWORD=kettle-9-orchard` | `DB_PASSWORD=[redacted assignment]` |
| `password: kettle9orchard` | `password: [redacted assignment]` |
| `postgres://app:kettle9orchard@db.example.com/shop` | `postgres://app:[redacted assignment]@db.example.com/shop` |
| `Authorization: Bearer kettle9orchardkettle9orchard` | `Authorization: Bearer [redacted assignment]` |
| `{"name": "DB_PASSWORD", "value": "kettle9orchard"}` | `{"name": "DB_PASSWORD", "value": "[redacted assignment]"}` |
| `Your Google verification code is 482913` | `Your Google verification code is [redacted code]` |
| `The plan is ready. <private>Maria is ill.</private>` | `The plan is ready. [private]` |
| `API_KEY=${API_KEY}` | `API_KEY=${API_KEY}` |

| Placeholder | Stands for |
|-------------|------------|
| `[redacted github hmac:5d429766]` | A value with a form of its own. The word is the rule that knew it |
| `[redacted assignment]` | A value known by the name beside it |
| `[redacted env GH_TOKEN]` | The value of a variable that is exported where MemPalace runs |
| `[redacted code]` | A one-time code |
| `[redacted custom]` | A match of one of your own patterns |
| `[private]` | What you put between `<private>` and `</private>` |

The eight digits after `hmac:` are made from the value with a key that only your machine has. The same value always gives the same digits, so you can tell that two places held the same secret. Without the key they confirm no guess.

## Where It Applies

**When stored:** mines, `sweep`, the hooks, the diary, every MCP tool that writes, the knowledge graph, events, artifacts, the log of writes, the journal of replaced drawers and the job queue of the daemon. The whole text is read before it is cut into drawers and before anything is sent out: to a hub, to an embedding endpoint or to a model you configured.

**From another machine:** an event that a peer of the agent logstream sends is not rewritten, since the other machines hold it too. With a secret in it, it is [refused](/guide/shared-brain#coordinating-across-machines), and an event here that holds one is not given to a peer.

**When shown:** the answers of the MCP servers, what commands print, `wake-up`, what hooks give an agent, and the files of `mempalace export`. What is stored does not change. An MCP answer with something hidden says so in a second block:

```json
{"redacted_on_read": 3, "hint": "hidden here but still stored; `mempalace privacy scan` counts what the palace holds"}
```

When you see it, the palace holds secrets from before redaction. [`mempalace privacy scan`](/reference/cli#mempalace-privacy-scan) counts them, and [A value that leaked](/reference/cli#a-value-that-leaked) tells how to take one out.

## Personal Data

Names, addresses and numbers of people are stored as they are. An agent sees a stand-in such as `[PERSON_1]` or `[EMAIL_3f9ac001]` in place of each, by a list of your own and by what has a form that a rule can know. That is on by default too, with settings of its own: see [Personal Data](/guide/personal-data).

## Private Text

Put anything you do not want stored between `<private>` and `</private>`, whatever it is. This is the way for text that no rule can know, such as a name or a password in a sentence. A tag whose other half is missing hides everything on its side of the message.

The tag works where text is stored. The assistant still reads the message.

## Settings

They go in [`config.json`](/guide/configuration#global-config):

```json
{
  "secret_patterns": ["acme-[0-9]{4}-[a-z]{4,20}"],
  "secret_rules_off": ["bcrypt"],
  "secret_env_names": ["SHOP_LOGIN"],
  "secret_env_ignore": ["KEYBOARD_*"]
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `redact_secrets` | `true` | Replace secrets before text is stored |
| `redact_output` | `true` | Hide secrets in stored text when it is shown. `false` shows [personal data](/guide/personal-data) too |
| `redact_private_spans` | `true` | Replace `<private>` text before it is stored |
| `secret_patterns` | `[]` | Your own patterns, as Python regular expressions. Write the form of a secret, never a secret. Keep to a prefix and a set of characters, without numbered group references. Write a flag as `(?i:…)` |
| `secret_rules_off` | `[]` | Rules to turn off, by the names [below](#rules) |
| `secret_shapes` | `"hinted"` | `"hinted"` takes a long random run only near a word such as `key` or `token`. `"all"` takes every one, also digests and names in code |
| `secret_env` | `true` | Replace the values of exported variables whose name says secret, such as `GH_TOKEN` |
| `secret_env_names` | `[]` | More variables whose value is a secret. `*` stands for any text |
| `secret_env_ignore` | `[]` | Variables to leave alone. It wins over the other two |

A change counts from the next text on, also in a server that is running. What is already stored stays as it is.

Three variables win over the file. They take `0`, `false`, `no` or `off`, and `1`, `true`, `yes` or `on`:

| Variable | Setting |
|----------|---------|
| `MEMPALACE_REDACT_SECRETS` | `redact_secrets` |
| `MEMPALACE_REDACT_OUTPUT` | `redact_output` |
| `MEMPALACE_REDACT_PRIVATE_SPANS` | `redact_private_spans` |

To see one stored text as it is, turn the output filter off for one command, in your own terminal:

```bash
MEMPALACE_REDACT_OUTPUT=0 mempalace search "billing database"
```

In the file only the JSON value `false` turns off `redact_secrets`, `redact_output` or `secret_env`. While redaction is off, `mempalace status` and each mine say so.

### Rules

- Tokens and keys of a provider: `anthropic`, `aws`, `canvas`, `databricks`, `digitalocean`, `docker`, `github`, `gitlab`, `google`, `hashicorp`, `huggingface`, `langsmith`, `litellm`, `mailgun`, `newrelic`, `notion`, `npm`, `openai`, `pulumi`, `pypi`, `sendgrid`, `sentry`, `shopify`, `slack`, `stripe`, `supabase`, `tailscale`, `telegram`, and `pat` for others that start with it
- Keys, hashes and signed tokens: `agekey`, `bcrypt`, `blob`, `ethkey`, `jwt`, `keypair`, `mnemonic`, `otpauth`, `pem`, `ppk`
- Values known by what stands beside them: `assignment`, `code`, `http`, `k8s`, `netrc`, `pgpass`, `webhook`
- Values exported where MemPalace runs: `env`
- Long random runs: `encoded`, `hex`, `quoted`, `token`
- A token that was cut short: `cut`

To see what the rules take out of your own sessions before you store them, run [`mempalace privacy check`](/reference/cli#mempalace-privacy-check). It prints numbers, never a value.

## When It Cannot Work

A pattern that does not compile, an unknown name in `secret_rules_off`, or a `config.json` that does not parse stops every write and every search. The message names the setting to fix. Nothing is stored or shown unread. `mempalace status` still answers and says what is wrong. Once the setting is fixed, a session that is open goes on.

The key for the digits is in `redaction.key`, beside `config.json`. MemPalace makes it, and only you can read it. Keep it out of backups that others can read. If it is damaged, nothing is stored until you repair or remove it, while reading works and the placeholders have no digits. A new key gives other digits for the same secret.

## With a Shared Server

Your machine takes secrets out before it sends text to a hub, and hides them in what the hub answers. Two cases depend on the hub alone:

- **A hub that is older, or has the output filter off.** It shortens previews itself, and no rule knows half a value. Update the hub and restart it.
- **A client that connects to the URL of the hub.** It has only the filter of the hub, with the hub's settings.

For personal data the hub needs the [same list as your session](/guide/personal-data#with-a-shared-server).

## What It Does Not Do

- **A password alone.** `kettle9orchard` in a sentence looks like any other word. It goes only beside a name such as `password`, in a URL, in a login such as `curl -u`, or between `<private>` tags.
- **A number in a data field.** `{"pin": 4821}` stays, `{"pin": "4821"}` does not.
- **Personal data.** It is stored, and [hidden from agents](/guide/personal-data) when its form or your list says what it is. Where stored text can go is a setting of its own, see [Network Access](/guide/network).
- **What the assistant already read.** The output of a tool went to the provider of your model during the session. MemPalace changes only what it stores and shows.
- **Long secrets that are already stored.** A key longer than one drawer, stored before redaction, can still be shown in parts. `mempalace privacy scan` finds those.
- **Logs of errors.** `hook.log` and the other logs of hooks and servers get no stored text, but an error can quote what caused it. When a Cursor or Antigravity hook cannot parse its input, it keeps the first 4,096 bytes as they came, in `cursor_last_input.log` or `antigravity_last_input.log` under `~/.mempalace/hook_state`. Only you can read those files.
- **Every form there is.** A provider can change the form of its tokens. When a secret did leak, change it where it is used.

It can also take out something that is no secret, such as a random-looking id beside the word `key`. The original is not kept. Turn that rule off, or read the source again after the change.
