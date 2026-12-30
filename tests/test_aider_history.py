"""``.aider.chat.history.md``: what the user and the model said, and what Aider wrote itself.

Aider keeps the file in the folder of the project. What it writes itself (its banner and command line,
token counts, the output of ``/git diff``) stands between the messages, as ``> `` and the text, with two
blanks after the last character: one mark for the whole text, however many lines it has. HISTORY is what
Aider 0.86.2 wrote in a chat with a model that gave these answers. "·" is a blank at the end of a line.
"""

import json

import pytest
from _index_memory import written_files

from mempalace import capture, miner
from mempalace.capture import ALL, MESSAGES, Capture
from mempalace.convo_miner import mine_convos
from mempalace.normalize import normalize, normalize_conversations, recording_transforms

NAME = ".aider.chat.history.md"
BANNER = """
# aider chat started at 2026-12-01 10:00:00

> /opt/aider/__main__.py --model openai/fake --openai-api-key ...none notes.md··
> Aider v0.86.2··
> Model: openai/fake with whole edit format··
> Added notes.md to the chat.··
"""
TOKENS = """
> Tokens: 2.4k sent, 300 cache write, 900 cache hit, 120 received.
Cost: $0.0027 message, $0.0081 session.··
"""
HISTORY = f"""{BANNER}
#### Where does the lantern hang?··

The notes say:

> The lantern hangs by the gate.
> Nobody moved it.

So it is by the gate.
{TOKENS}
#### Add the winter hours··
#### and keep the rest··

I add the winter hours.
{TOKENS}> Applied edit to notes.md··
> Commit 19bd07c #### Hours

Closed in winter, open again in spring.··
> You can use /undo to undo and discard each aider commit.··

#### /git log --stat -1··
> commit 19bd07c0bf0a993ea25fd6fc4b0393649132fa7a
Author: probe <probe@example.invalid>

    #### Hours
    ··
    Closed in winter.
····
 notes.md | 1 +
 1 file changed, 1 insertion(+)··

#### /git diff HEAD~1··
> diff --git a/notes.md b/notes.md
@@ -1 +1,2 @@
 The lantern hangs by the gate.
+In winter it is closed.··

#### /run echo harbour··
> Add 0.0k tokens of command output to the chat? (Y)es/(N)o [Yes]: y··
> Added 2 lines of output to the chat.··

#### And the hours?··

The command printed two lines about the harbour.
{TOKENS}"""
SAID = """> Where does the lantern hang?
The notes say:

> The lantern hangs by the gate.
> Nobody moved it.

So it is by the gate.

> Add the winter hours
and keep the rest
I add the winter hours.

> /git log --stat -1

> /git diff HEAD~1

> /run echo harbour

> And the hours?
The command printed two lines about the harbour.
"""


@pytest.fixture
def history(tmp_path):
    def write(text, folder="shop"):
        path = tmp_path / folder / NAME
        path.parent.mkdir(exist_ok=True)
        path.write_text(text.replace("·", " "))
        return path

    return write


def _read(path, mode=MESSAGES):
    """What is stored of a history, and what the run says of the rest."""
    with recording_transforms(capture=Capture(mode)) as run:
        conversations = normalize_conversations(str(path))
    text = "\n".join(line.rstrip() for line in "\n--\n".join(conversations).split("\n"))
    return text, run


# ── messages only ───────────────────────────────────────────────────────


def test_only_what_was_said(history):
    text, run = _read(history(HISTORY))
    assert text == SAID
    assert run.left_out == {"output of Aider": 15} and not run.unknown_format


def test_a_second_chat_in_the_file(history):
    text, _ = _read(history(HISTORY + BANNER + "\n#### Again··\n\nAgain.\n" + TOKENS))
    assert text == SAID + "\n> Again\nAgain.\n"


@pytest.mark.parametrize("asked", ["Where?", "/git status"])
def test_one_question_is_enough(history, asked):
    """No other format can have the name, so nothing has to be told apart."""
    text, _ = _read(history(f"{BANNER}\n#### {asked}··\n> On branch main\nnothing to commit··\n"))
    assert text == f"> {asked}\n"


@pytest.mark.parametrize("text", [BANNER, BANNER + BANNER])
def test_a_chat_in_which_nothing_was_said(history, text):
    """It is one that is known, and has nothing to store."""
    text, run = _read(history(text))
    assert text == "" and not run.unknown_format


def test_a_file_with_no_prompt_is_not_stored_as_it_is(history):
    text, run = _read(history(f"{BANNER}\nSome notes.\n\n> a\n> b\n> c\n"))
    assert text == "" and run.unknown_format


def test_what_is_no_output_of_aider_stays(history):
    """A quote in a reply, text that never gets its two blanks, and the end of a chat that was cut."""
    replies = [
        "> a quote\n> of two lines\n\nAnd more.",
        "Tokens: a word.\n\n> Tokens: a quote\n\nMore.",
    ]
    for reply in replies:
        assert _read(history(f"\n#### Why?··\n\n{reply}\n"))[0] == f"> Why?\n{reply}\n"
    text, _ = _read(
        history("\n#### /git diff··\n> diff --git\n+a line\n\n#### Why?··\n\nBecause.\n")
    )
    assert "+a line" in text


@pytest.mark.parametrize(
    "inside",
    [
        "+A line that ends in two blanks··\n+and more",  # a diff of markdown
        "\n    Title\n    ··\n\n notes.md | 1 +",  # an empty line of a message, as git log indents it
        "··\n\n more",
    ],
)
def test_output_with_blanks_of_its_own(history, inside):
    """The two that end it have a character before them, and an empty line or more output after."""
    text, _ = _read(history(f"\n#### /lint··\n> diff\n{inside}\n the last··\n\n#### So?··\n"))
    assert text == "> /lint\n\n> So?\n"


@pytest.mark.parametrize("command", ["/git show HEAD:notes.md", "/map"])
def test_a_file_that_a_command_shows(history, command):
    """It can have two blanks before an empty line. What comes after is no answer: the model was not
    asked."""
    file = "> # Notes\nFirst··\n\nThe plan.··\n\nMore of it.··\n"
    for after in ("\n#### So?··\n", BANNER + "\n#### So?··\n"):
        text, _ = _read(history(f"\n#### {command}··\n{file}{after}\nThis is one.\n{TOKENS}"))
        assert text == f"> {command}\n\n> So?\nThis is one.\n"
    text, _ = _read(history(f"\n#### {command}··\n{file}{BANNER}\n#### So?··\n"), ALL)
    lines = text.split("\n")
    assert "→ More of it." in lines and "# aider chat started at 2026-12-01 10:00:00" in lines


def test_an_answer_to_what_was_pasted(history):
    """``/paste`` shows the text, and then the model is asked about it."""
    text, _ = _read(history("\n#### /paste··\n> Is it open?··\n\nIt is: two  \nhours.··\n\nYes.\n"))
    assert text == "> /paste\nIt is: two\nhours.\n\nYes.\n"


def test_a_quote_after_output_that_only_looks_like_it(history):
    """A quote with two blanks at the end of a line is taken for output of Aider. That one line is
    lost then, and not the rest of the reply with it."""
    reply = "Look:\n\n> one··\n> two\n\nThe rest of the reply."
    text, _ = _read(history(f"\n#### Why?··\n\n{reply}\n{TOKENS}"))
    assert text == "> Why?\nLook:\n\n> two\n\nThe rest of the reply.\n"


def test_a_reply_that_quotes_the_token_count(history):
    """The real one has two lines at most, so the text up to it is not taken for a part of it."""
    reply = "It says:\n\n> Tokens: 2k sent.\n\nThat is the count."
    text, run = _read(history(f"\n#### Why?··\n\n{reply}\n{TOKENS}"))
    assert text == f"> Why?\n{reply}\n" and run.left_out == {"output of Aider": 1}


def test_prompts_with_nothing_between_them_are_one(history):
    """As when the answer to the first was stopped before it began."""
    text, _ = _read(history("\n#### Why?··\n\n#### Go on··\n\nBecause.\n"))
    assert text == "> Why?\nGo on\nBecause.\n"


def test_a_heading_in_a_reply(history):
    text, _ = _read(
        history(f"\n#### Plan··\n\n#### Step 1\n\nSplit it.\n{TOKENS}\n#### Thanks··\n")
    )
    assert text == "> Plan\n#### Step 1\n\nSplit it.\n\n> Thanks\n"


def test_it_does_not_take_long(history):
    """Each line that begins as output does is looked at once, also when none ever ends."""
    import time

    begun = time.perf_counter()
    _read(history("\n#### Why?··\n\n" + "> Tokens: none\n\n" * 60_000))
    assert time.perf_counter() - begun < 5


# ── everything ──────────────────────────────────────────────────────────


def test_all_keeps_it_and_marks_every_line(history):
    path = history(HISTORY)
    text, run = _read(path, ALL)
    lines = text.split("\n")
    assert [line for line in lines if line.startswith(">")] == [
        line for line in SAID.split("\n") if line.startswith(">")
    ]
    for line in (
        "Aider v0.86.2",
        "Cost: $0.0027 message, $0.0081 session.",
        "commit 19bd07c0bf0a993ea25fd6fc4b0393649132fa7a",
        " 1 file changed, 1 insertion(+)",
        "+In winter it is closed.",
        "Closed in winter, open again in spring.",
    ):
        assert f"→ {line}" in lines
    assert "# aider chat started at 2026-12-01 10:00:00" in lines
    assert not run.left_out
    assert [line.rstrip() for line in normalize(str(path)).split("\n")] == lines


def test_without_the_blanks_the_file_is_read_as_before(history):
    """An editor can take them off. Then nobody can tell output from a quote."""
    text = "\n#### Why?\n\n> a quote\n\nBecause.\n\n#### And?\n\nSo.\n"
    assert (
        _read(history(text))[0]
        == _read(history(text), ALL)[0]
        == text[1:].replace("#### Why?\n", "> Why?").replace("#### And?\n", "> And?")
    )


# ── the two kinds of mine ───────────────────────────────────────────────


def test_a_mine_of_conversations(history, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("MEMPALACE_CONVO_CAPTURE", raising=False)
    path = history(HISTORY)
    mine_convos(str(path.parent), str(tmp_path / "palace"))
    out = capsys.readouterr().out
    assert "Left out, not typed by you: output of Aider 15" in out
    stored = b"".join(path.read_bytes() for path in written_files(tmp_path / "palace"))
    assert b"by the gate" in stored
    for word in (b"Aider v0.86.2", b"api-key", b"cache hit", b"diff --git", b"insertion"):
        assert word not in stored


def test_a_mine_of_the_project_leaves_the_file_out(history, tmp_path, capsys):
    path = history(HISTORY)
    (path.parent / "notes.md").write_text("The harbour lantern hangs by the gate. " * 20)
    for more in ({}, {"include_ignored": [NAME]}, {"files": [path, path.parent / "notes.md"]}):
        miner.mine(str(path.parent), str(tmp_path / "palace"), **more)
        out = capsys.readouterr().out
        assert "Session transcripts skipped: 1 (mine them with --mode convos)" in out
    stored = b"".join(path.read_bytes() for path in written_files(tmp_path / "palace"))
    assert b"harbour lantern" in stored and b"winter hours" not in stored


def test_which_file_is_one(history, tmp_path):
    path = history("")
    assert capture.file_platform(path) == capture.AIDER and capture.is_transcript_file(path)
    other = tmp_path / "aider.chat.history.md"
    other.write_text(HISTORY)
    assert not capture.is_transcript_file(other)


def test_init_does_not_sample_it(history):
    from mempalace.entity_detector import scan_for_detection

    path = history(HISTORY)
    (path.parent / "notes.md").write_text("The harbour lantern.")
    assert [p.name for p in scan_for_detection(str(path.parent))] == ["notes.md"]


def test_a_secret_in_what_is_kept_is_still_hidden(history, tmp_path):
    token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    path = history(f"\n#### Use {token} here··\n\nDone with it.\n{TOKENS}")
    mine_convos(str(path.parent), str(tmp_path / "palace"))
    stored = b"".join(path.read_bytes() for path in written_files(tmp_path / "palace"))
    assert b"Done with it" in stored and token.encode() not in stored
    assert token not in json.dumps(stored.decode("latin-1"))
