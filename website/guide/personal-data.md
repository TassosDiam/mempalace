# Personal Data

Your palace keeps the names of people, clients, accounts and machines as you wrote them. An agent can work without them, and what it reads goes to the provider of its model. So it sees a stand-in such as `[PERSON_1]` in place of each, and MemPalace puts the real word back where the agent writes one.

This is on by default. It runs on your machine, without a model and without the network. [Secrets](/guide/redaction) are another matter: they are taken out before text is stored. Personal data stays in the palace, and is hidden when it is shown.

## What an Agent Sees

| Stored | Shown |
|--------|-------|
| `Maria Lanari called about harbour-box` | `[PERSON_1] called about [HOST_1]` |
| `Maria will call again` | `[PERSON_1.2] will call again` |
| `write to maria@kettle.gr` | `write to [EMAIL_3f9ac001]` |
| `/home/zoe/shop/plan.md` | `~/shop/plan.md` |

- **`[PERSON_1]` is from [your list](#your-list).** The number tells the entries apart, and the digit after the dot says which form of the name was there.
- **`[EMAIL_3f9ac001]` needs no list**, because an address is [known by its form](#known-by-its-form). The digits are made of the value with a key that only your machine has, so the same address looks the same everywhere.
- **`~` is your home folder**, with the name of your account in it.
- **`[HOST_1]~6011` is the name of a wing, a room or an agent.** Two rooms can be called `harbour-box` and `Harbour Box`. One that the stand-in alone does not bring back has such a mark behind it, and the agent gives it back as it is.

What is stored keeps the real words. Your own search finds them, a change of your list counts at once for all that is stored, and nothing has to be mined again.

## Getting Started

Without a list, your home folder and what is known by its form are hidden already. For names:

1. **Copy the folder of your palace**, if it holds something, while no session and no hub is running. From here on MemPalace puts names back in what an agent writes, and a copy is the way back from a mistake.
2. **Run `mempalace personal init`** in your own terminal. It suggests what this machine knows about you, and the people you named to MemPalace, and asks for each.
3. **Add the others:** `mempalace personal add client` asks for the name.
4. **Look at `mempalace status`.** It says what is on:

```text
  Personal list: 3 entries in ~/.config/mempalace/personal.json; redact_personal is on: agents see stand-ins in place of the names

  Hidden by their form, in no list: email, ip, mac, phone, iban, card, afm, amka, idcard, passport, plate, birth, place
```

After an update of MemPalace, close your sessions and restart the hub.

An agent now says `[PERSON_1]` to you too. `mempalace personal list --show` tells who that is, in your own terminal and not for an agent.

## Your List

No rule can know a name, so you list the people, clients, accounts and machines that you want hidden. The list is `personal.json`, beside `config.json`. Only you can read it, and [`mempalace personal`](/reference/cli#mempalace-personal) keeps it.

- **Case, accents and what stands between two words do not count**, and a Greek name is found in its other cases too. So `Maria Lanari` also hides `maria_lanari`.
- **Another way to write a name is a form of its own:** a nickname, the first name alone, or the name in Latin letters. With only `Maria Lanari` in the list, `Maria` alone stays.
- **A name that is also a word** goes in with `=` before it, and is hidden only as you spelled it.
- **An account stays visible in `owner/repository`**, where an agent needs it.
- **Your own first name is not suggested.** An agent would then work for `[PERSON_1]`.

## Known by Its Form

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

- **The first six need no word beside them.** A phone is found with the code of its country, as `+44` or `0044`, and with as many digits as numbers have there. An IBAN and a card are found when their check digits are right.
- **The others, and a phone without the code, need a word that says what they are:** up to 40 characters before, on the same line, as in `ΑΦΜ`, `"phone": "…"` or `born on`. The same value is then hidden in all of that text.
- **Each country has its own forms.** MemPalace knows those of Greece: a phone without the code, `afm`, `amka`, `idcard`, `passport` and `plate`. The other kinds are of no country.
- **What belongs to nobody stays:** `no-reply@` and `git@` addresses, private networks such as `192.168.1.5`, the addresses of Tailscale, `8.8.8.8`, the version of a program, and the MAC that a container made up.

Put any other number in your list.

## What an Agent Writes

An agent uses a stand-in as the name: in a question, in the name of a wing or an agent, and in a text to store. What is stored holds the name, and the answer shows the stand-in again.

- **A drawer that an agent changes keeps its words.** A stand-in between the same words as before stands for what was stored there, with its case and spelling.
- **Some stay as they are written.** In `x[PERSON_1]y` the name would be shown, so the stand-in is stored, and the answer lists it under `kept_as_text`. The same goes for one that stands for nothing in your list. Where that would change what a call means, as in an id, a path or the name of a wing, the call is refused and the message says why.
- **One from a rule is known to the server that showed it, until that stops.** Nothing of it is written to a file. In a later session the agent has to read the drawer again first: until then the stand-in is kept as text, or the call is refused. One that is already in the drawer that an agent changes stays what it was.
- **A long text is stored in pieces** of 800 characters, which can be read one by one. It is cut a little earlier where that is needed, never inside a value that was put back. Each piece is read by itself, so in such a text a value that needs a word needs it beside each place where it is written. Else the stand-in is stored as text there, or the call is refused where the drawer would lose the value.
- **An example is taken for the name.** `the docs show [PERSON_1]` is stored with the name in it. Agents are told to write `[PERSON_n]` about the stand-ins themselves.
- **What a hook stores from a conversation stays word for word**, with the stand-ins that the agent said.
- **A patch or another artifact is stored as it is given.** One with names in it is not shown to an agent as a patch that applies. `mempalace artifact get ID --out FILE` writes it to a file as it was stored.

The same holds in the terminal and in Hermes. `mempalace search "where is [PERSON_1]" --wing "[PERSON_1]"` looks for the name, and `mempalace logstream append` stores it. A folder of yours that is really called `[PERSON_1]` stays that folder.

## Who Gets What

| Who | Gets |
|-----|------|
| An agent, from an MCP server, a hook, `wake-up` or Hermes | stand-ins |
| Who reads what a command prints, or the files of `mempalace export` | stand-ins |
| A model that helps with your palace, and an [embedding API](/guide/configuration), also on your own machine | stand-ins |
| The log of a server: its stderr and `MEMPALACE_LOG_FILE` | stand-ins |
| The palace itself, its copies, the write log and the job queue | the real words |
| A storage server: Qdrant, Milvus or PostgreSQL | the real words |
| A peer, when it asks for the agent logstream | the real words. What its agents see is up to its own list and settings |
| A file from `mempalace artifact get ID --out FILE` | the real words |
| A program that calls [`search_memories`](/reference/python-api) | the real words |

- **What a model says of stand-ins is kept with the real words:** in a closet, in the plan of `mempalace kg normalize`, and in what `mempalace rooms propose` says of a room. A room that it names after a stand-in is refused.
- **With an embedding API** the vectors are made of what is shown. Those from before a name was in your list were made of the name, so the two match a little less well.
- **You can copy lines of a server's log into a report.** An application that loads the server itself keeps its own log as it is, and so does `hook.log`.

Where text can go at all is a setting of its own, see [Network Access](/guide/network).

## Settings

They go in [`config.json`](/guide/configuration#global-config):

```json
{
  "personal_rules_off": ["ip", "mac"],
  "personal_countries": ["GR"]
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `redact_personal` | `true` | Hide personal data when stored text is shown. Only the JSON value `false` turns it off |
| `personal_rules_off` | `[]` | Kinds to show, by the names [above](#known-by-its-form) |
| `personal_countries` | all | Countries whose own forms are looked for. `[]` is none |

`MEMPALACE_REDACT_PERSONAL=0` shows personal data for one command or one server, and wins over the file:

```bash
MEMPALACE_REDACT_PERSONAL=0 mempalace search "harbour-box"
```

`redact_output: false` and `MEMPALACE_REDACT_OUTPUT=0` turn this off too: they show [all that is stored](/guide/redaction#settings) as it is.

## When It Cannot Work

Without the list nothing is shown. That is so when `personal.json` is damaged, and when the palace was used with a list that is now missing or shorter. An unknown name in `personal_rules_off` or `personal_countries` does the same. The message says what to do, and `mempalace status` says it too.

Your sessions are still stored. An agent can still write, and is told that the call ran and that its answer is not shown. What it writes with a stand-in is refused.

If you began a new list on purpose, delete `.mempalace/personal_list.json` in the folder of the palace. MemPalace keeps there how long your list was, and no name.

The digits come from `redaction.key`, the same key as [for secrets](/guide/redaction#when-it-cannot-work). While it is damaged, a value is shown as `[EMAIL]` and a mark as `~?`, and two addresses look the same. In the drawer that an agent changes, each `[EMAIL]` goes back where the words beside it say which value it was. Where they do not, the call is refused and the drawer stays as it is. Anywhere else `[EMAIL]` is stored as text, and a name with `~?` cannot be put back.

## With a Shared Server

The hub is the one that puts a name back, so it needs the same list as your session. Your session asks it before each call and sends nothing when the lists differ. To a hub that is older, or has `redact_personal` off, it sends no call with a stand-in. Restart the hub with the same settings folder.

## What It Does Not Do

- **Make you anonymous.** What is said of `[PERSON_1]` can tell who that is, and an agent that searches for a name sees what comes back. Under the GDPR it is still personal data.
- **Keep a guess from being tried.** The digits tell nobody the value. But an agent that writes `born 12/03/1984` itself is shown the stand-in of that date, and so learns whether a drawer has the same one. The score of a search tells it too, also of a part of the value. So an agent that sets out to can find a value that it nearly knows, or one with few possibilities, as a date of birth.
- **Hide what an agent learns elsewhere.** Your message, a file it opens, `git log` and the folder it works in show what they hold. An agent with a shell can also read the palace and `personal.json` as files.
- **Know a name that is not in your list**, or the home folder of somebody else, as `/home/nikos/plan.md`.
- **Tell two people of one name apart.** With `Maria` in your list, `Maria Pappa` is shown as `[PERSON_1.2] Pappa`.
- **Find a number without its word.** `094019245 is the ΑΦΜ` stays, since the word is behind it, and so does a number whose word is on another line or only in the head of a table. `ID: 123987` and `call me at 694 731 5528` stay too, since many other numbers are written like that.
- **Know every way to write one.** `born 19840312`, a birthday without its year, and `37°58'45"N` stay. The number of an identity card is known as one or two letters and six digits.
- **Hide all of what was cut.** A drawer that was mined, or written with the real words, can end inside a name or a number. Three letters or more of a name are hidden there, and with them a whole word that ends or begins like one of your names. Of a number, the part that is there is hidden when it is long enough to be known: ten digits of a card in its groups, three numbers of an IP. What is before the `@` of an address or behind it can be seen there, and so can the end of a phone without its country code and of a number that needs a word.
- **Keep a whole word at such an edge hidden for good.** When an agent adds text on that side of the drawer, a name that was cut is stored whole, and a whole word as it was. From then on `Maria` is shown there if only `Maria Lanari` is in your list.

It can also hide what is not personal: a date near the word `born`, a number in the first 40 characters of a drawer, or the name of your account in the address of a page. Turn that rule off, or take that form out of your list. Nothing is lost, since the palace has the real words.

For what no rule and no list can know, such as an illness, use [`<private>`](/guide/redaction#private-text). It keeps the text out of the palace.
