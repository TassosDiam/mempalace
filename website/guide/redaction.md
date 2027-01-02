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

Names have no form that a rule could know, so you list them: [`mempalace personal`](/reference/cli#mempalace-personal) keeps the people, clients, accounts and machines that you want hidden from agents. An agent sees a stand-in in place of each, and `~` in place of your home folder:

| Stored | Shown |
|--------|-------|
| `Maria Lanari called about harbour-box` | `[PERSON_1] called about [HOST_1]` |
| `Maria will call again` | `[PERSON_1.2] will call again` |
| `/home/zoe/shop/plan.md` | `~/shop/plan.md` |
| the wing `harbour_box` | `[HOST_1]` |

The number tells the entries apart, and the digit after the dot says which form of the name was there. What is stored keeps the real words, so your own search finds them, and a backup or an export with the filter off has them. It covers all that is shown to an agent, and what a command prints of files and folders too.

Some personal data does have a form, and is hidden without a list:

| Rule | Stored | Shown |
|------|--------|-------|
| `email` | `write to maria@kettle.gr` | `write to [EMAIL_3f9ac001]` |
| `ip` | `the office is 85.72.14.9` | `the office is [IP_c01d92be]` |
| `mac` | `the printer d8:bb:c1:0a:7e:52` | `the printer [MAC_77b0e4f2]` |
| `phone` | `call +44 20 7946 0958` | `call [PHONE_0be51c9d]` |
| `iban` | `to GR16 0110 1250 0000 0001 2300 695` | `to [IBAN_e2a6180b]` |
| `card` | `paid with 4539 1488 0343 6467` | `paid with [CARD_5d3c7f14]` |
| `afm` | `ΑΦΜ 094019245` | `ΑΦΜ [AFM_a90c27e1]` |
| `amka` | `ΑΜΚΑ 01017012343` | `ΑΜΚΑ [AMKA_41be0d96]` |
| `idcard` | `ταυτότητα ΑΒ 123987` | `ταυτότητα [IDCARD_7e02c5fb]` |
| `passport` | `passport AK1239875` | `passport [PASSPORT_93d1fa08]` |
| `plate` | `plate IZX-4821` | `plate [PLATE_c6507b3e]` |
| `birth` | `born 12/03/1984` | `born [BIRTH_28fa4d17]` |
| `place` | `gps 37.98381, 23.72754` | `gps [PLACE_f4b86a92]` |

The digits are made of the value with a [key that only your machine has](#when-it-cannot-work), so the same address looks the same everywhere. `"personal_rules_off": ["ip"]` in `config.json` turns single rules off.

- **What belongs to nobody stays:** `no-reply@` and `git@` addresses, private networks such as `192.168.1.5`, the addresses of Tailscale, `8.8.8.8`, the version of a program, and the MAC that a container made up.
- **The first six need no word beside them.** A phone is found with the code of its country, as `+44` or `0044`, and with as many digits as numbers have there. An IBAN and a card are found when their check digits are right.
- **The others, and a phone without the code, need a word that says what they are:** up to 40 characters before, on the same line, as in `ΑΦΜ`, `"phone": "…"` or `born on`. The same value is then hidden in all of that text. Put any other number in your list.
- **Each country has its own forms.** `"personal_countries": ["GR"]` in `config.json` says which are looked for, and `[]` none. Without it all that MemPalace knows are, and now that is Greece: a phone without the code, `afm`, `amka`, `idcard`, `passport` and `plate`. The other kinds are of no country.
- **Where a drawer begins or ends inside a value**, the part that is there is hidden when it is long enough to be known: ten digits of a card in its groups, three numbers of an IP. What is before the `@` of an address or behind it, or the end of a phone without its country code, can be seen there, and so can the end of a number that needs a word.

`redact_personal` is on by default, and without a list these and the home folder are hidden. `"redact_personal": false` in `config.json` shows the names again, and `MEMPALACE_REDACT_PERSONAL=0` does so for one command or one server.

- **An agent can use a stand-in as the name.** In a question, in the name of a wing or an agent, and in a text to store, MemPalace puts the real words back. What is stored holds the name, and the answer shows the stand-in again.
- **Some stay as they are written.** In `x[PERSON_1]y` the name would be shown, so the stand-in is stored, and the answer lists it under `kept_as_text`. The same goes for one that stands for nothing in your list. Where that would change what a call means, as in an id, a path or the name of a wing, the call is refused and the message says why.
- **The same holds in the terminal and in Hermes.** `mempalace search "where is [PERSON_1]" --wing "[PERSON_1]"` looks for the name, and `mempalace logstream append` stores it. A folder of yours that is really called `[PERSON_1]` stays that folder.
- **A model that helps with your palace reads stand-ins too.** What it says of them is kept with the real words: in a closet, in the plan of `mempalace kg normalize`, and in what `mempalace rooms propose` says of a room. A room that it names after a stand-in is refused.
- **One from a rule is known to the server that showed it, until that stops.** Nothing of it is written to a file. In a later session the agent has to read the drawer again first: until then the stand-in is kept as text, or the call is refused. One that is already in the drawer that an agent changes stays what it was.
- **Names come back only from your own list and from what was shown.** What a hook stores from a conversation stays word for word.
- **A patch is refused too** when names in it are hidden, since it would not apply. `mempalace artifact get ID --out FILE` writes it to a file as it was stored.
- **Another machine of yours gets the real words** when it asks for the agent logstream.
- **The log of a server has no names either**, so you can copy lines of it into a report. That holds for its stderr and for `MEMPALACE_LOG_FILE`. An application that loads the server itself keeps its own log as it is, and so does `hook.log`.
- **Without the list nothing is shown.** When `personal.json` is damaged, or the palace was used with a list that is now missing or shorter, no stored text is shown and the message says what to do. Your sessions are still stored.

At the end of a drawer a name can be cut in two. Three letters or more of it are hidden there, and with them a whole word that ends or begins like one of your names. When an agent adds text on that side of the drawer, a word that was cut is stored as the whole name, and a whole word as it was. From then on it is shown there, as anywhere else: with only `Maria Lanari` in your list, `Maria` alone is not hidden. Add the first name as a form of its own if it should be.

With embeddings from [an API](/guide/configuration), the vectors are made of what is shown. Those from before a name was in your list were made of the name, so the two match a little less well.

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
| `redact_output` | `true` | Hide secrets in stored text when it is shown |
| `redact_private_spans` | `true` | Replace `<private>` text before it is stored |
| `redact_personal` | `true` | Hide the names in your [personal list](/reference/cli#mempalace-personal) and your home folder when stored text is shown, see [Personal Data](#personal-data). `redact_output: false` turns this off too |
| `personal_rules_off` | `[]` | Kinds of personal data to show, by the names [above](#personal-data): `["ip", "mac"]` |
| `personal_countries` | all | Countries whose [own forms](#personal-data) of personal data are looked for: `["GR"]` |
| `secret_patterns` | `[]` | Your own patterns, as Python regular expressions. Write the form of a secret, never a secret. Keep to a prefix and a set of characters, without numbered group references. Write a flag as `(?i:…)` |
| `secret_rules_off` | `[]` | Rules to turn off, by the names [below](#rules) |
| `secret_shapes` | `"hinted"` | `"hinted"` takes a long random run only near a word such as `key` or `token`. `"all"` takes every one, also digests and names in code |
| `secret_env` | `true` | Replace the values of exported variables whose name says secret, such as `GH_TOKEN` |
| `secret_env_names` | `[]` | More variables whose value is a secret. `*` stands for any text |
| `secret_env_ignore` | `[]` | Variables to leave alone. It wins over the other two |

A change counts from the next text on, also in a server that is running. What is already stored stays as it is.

Four variables win over the file. They take `0`, `false`, `no` or `off`, and `1`, `true`, `yes` or `on`:

| Variable | Setting |
|----------|---------|
| `MEMPALACE_REDACT_SECRETS` | `redact_secrets` |
| `MEMPALACE_REDACT_OUTPUT` | `redact_output` |
| `MEMPALACE_REDACT_PRIVATE_SPANS` | `redact_private_spans` |
| `MEMPALACE_REDACT_PERSONAL` | `redact_personal` |

To see one stored text as it is, turn the output filter off for one command, in your own terminal:

```bash
MEMPALACE_REDACT_OUTPUT=0 mempalace search "billing database"
```

In the file only the JSON value `false` turns off `redact_secrets`, `redact_output`, `redact_personal` or `secret_env`. While redaction is off, `mempalace status` and each mine say so.

### Rules

- Tokens and keys of a provider: `anthropic`, `aws`, `canvas`, `databricks`, `digitalocean`, `docker`, `github`, `gitlab`, `google`, `hashicorp`, `huggingface`, `langsmith`, `litellm`, `mailgun`, `newrelic`, `notion`, `npm`, `openai`, `pulumi`, `pypi`, `sendgrid`, `sentry`, `shopify`, `slack`, `stripe`, `supabase`, `tailscale`, `telegram`, and `pat` for others that start with it
- Keys, hashes and signed tokens: `agekey`, `bcrypt`, `blob`, `ethkey`, `jwt`, `keypair`, `mnemonic`, `otpauth`, `pem`, `ppk`
- Values known by what stands beside them: `assignment`, `code`, `http`, `k8s`, `netrc`, `pgpass`, `webhook`
- Values exported where MemPalace runs: `env`
- Long random runs: `encoded`, `hex`, `quoted`, `token`
- A token that was cut short: `cut`

To see what the rules take out of your own sessions before you store them, run [`mempalace privacy check`](/reference/cli#mempalace-privacy-check). It prints numbers, never a value.

## When It Cannot Work

A pattern that does not compile, an unknown name in `secret_rules_off`, `personal_rules_off` or `personal_countries`, or a `config.json` that does not parse stops every write and every search. The message names the setting to fix. Nothing is stored or shown unread. `mempalace status` still answers and says what is wrong. Once the setting is fixed, a session that is open goes on.

The key for the digits is in `redaction.key`, beside `config.json`. MemPalace makes it, and only you can read it. Keep it out of backups that others can read. If it is damaged, nothing is stored until you repair or remove it, while reading works and the placeholders have no digits. A new key gives other digits for the same secret.

## With a Shared Server

Your machine takes secrets out before it sends text to a hub, and hides them in what the hub answers. Two cases depend on the hub alone:

- **A hub that is older, or has the output filter off.** It shortens previews itself, and no rule knows half a value. Update the hub and restart it.
- **A client that connects to the URL of the hub.** It has only the filter of the hub, with the hub's settings.

With `redact_personal` on, the hub is the one that puts a name back, so it needs the same list as your session. Your session asks it before each call and sends nothing when the lists differ. To a hub that is older, or has `redact_personal` off, it sends no call with a stand-in. Restart the hub with the same settings folder.

## What It Does Not Do

- **A password alone.** `kettle9orchard` in a sentence looks like any other word. It goes only beside a name such as `password`, in a URL, in a login such as `curl -u`, or between `<private>` tags.
- **A number in a data field.** `{"pin": 4821}` stays, `{"pin": "4821"}` does not.
- **Personal data that you did not list.** Names, addresses and customers stay, unless they are in your [personal list](#personal-data). So do a phone number without its country code, and the number of an identity card or of a tax office. Where stored text can go is a setting of its own, see [Network Access](/guide/network).
- **What the assistant already read.** The output of a tool went to the provider of your model during the session. MemPalace changes only what it stores and shows.
- **Long secrets that are already stored.** A key longer than one drawer, stored before redaction, can still be shown in parts. `mempalace privacy scan` finds those.
- **Logs of errors.** `hook.log` and the other logs of hooks and servers get no stored text, but an error can quote what caused it. When a Cursor or Antigravity hook cannot parse its input, it keeps the first 4,096 bytes as they came, in `cursor_last_input.log` or `antigravity_last_input.log` under `~/.mempalace/hook_state`. Only you can read those files.
- **Every form there is.** A provider can change the form of its tokens. When a secret did leak, change it where it is used.

It can also take out something that is no secret, such as a random-looking id beside the word `key`. The original is not kept. Turn that rule off, or read the source again after the change.
