"""The report of ``mempalace privacy check`` as text: numbers and fixed labels only."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional

from ..convo_miner import not_stored_lines
from .suspects import SHAPES

_WIDTH = 52


def _row(label: str, *numbers: Any) -> str:
    return f"    {label:<{_WIDTH}}" + "".join(f"{n:>10,}" for n in numbers)


def _head(label: str, *columns: str) -> str:
    return f"  {label:<{_WIDTH + 2}}" + "".join(f"{c:>10}" for c in columns)


def _count(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _files(files: Dict[str, Any]) -> str:
    text = f"{files['read']:,} read"
    if files["failed"]:
        errors = ", ".join(f"{name}: {n}" for name, n in sorted(files["failed"].items()))
        text += f", {sum(files['failed'].values()):,} not ({errors})"
    return text


def _looked_for(known: Dict[str, Any]) -> List[str]:
    """What was made of the files of secrets."""
    values, skipped = _count(known["values"], "value"), known["skipped"]
    lines = [f"{values} looked for, {skipped:,} too short or too plain to look for"]
    if known["not_understood"]:
        lines.append(
            f"{_count(known['not_understood'], 'line')} not understood, so not looked for: a value "
            "with a blank in it needs a name, as in NAME=value"
        )
    return lines


def _known(known: Dict[str, Any]) -> List[str]:
    lines = [_head("Known secrets", "values", "times", "files")]
    lines += [f"    {line}" for line in _looked_for(known)]
    for name, label in (
        ("found", "in the transcripts"),
        ("whole", "still whole once redacted"),
        ("half", "one half left once redacted"),
    ):
        row = known[name]
        lines.append(_row(label, row["values"], row["times"], row["files"]))
    return [*lines, ""]


def _claude_ids(ids: Dict[str, Any]) -> List[str]:
    """Whether the ids of the transcripts still have the form the detector leaves alone."""
    if not ids["other"]:
        if not ids["known"]:
            return []
        return [
            f"  Claude ids:  {ids['known']:,} read, every one in the form the detector knows",
            "",
        ]
    lines = [
        f"  Claude ids:  {ids['known']:,} in the form the detector knows, and these in a new one:"
    ]
    for row in ids["other"]:
        since = f", since Claude Code {row['since']}" if row["since"] else ""
        lines.append(f"               {row['ids']:,} ids: {row['form']}{since}")
    return [
        *lines,
        "               They are no secrets, but may be replaced as one. Please report the form.",
        "",
    ]


def render(
    report: Dict[str, Any], source: str, *, samples: Optional[str] = None, agent: bool = False
) -> str:
    """The report for a terminal. ``samples`` is the file the lines went to; ``agent`` says that
    an AI agent runs the command and reads what is printed."""
    would = "would be " if report["off"] else ""
    lines = [
        "",
        "  MemPalace privacy check: a report only, nothing is stored",
        f"  Source:      {source}",
        f"  Files:       {_files(report['files'])}",
        f"  Text:        {report['characters'] / 1e6:,.1f} M characters, "
        f"{_count(report['drawers']['count'], 'drawer')}",
        f"  Capture:     {report['capture']}",
    ]
    out = report["not_stored"]
    for line in not_stored_lines(out["excluded"], out["unknown_format"], Counter(out["left_out"])):
        lines.append(f"  {line}")
    if report["off"]:
        lines.append(f"  Note:        {report['off']}")
        lines.append("               The numbers below are for when it is on.")
    if report["rules_off"]:
        lines.append(f"  Rules off:   {', '.join(report['rules_off'])}")
    lines += ["", _head(f"What {would or 'is '}replaced, by rule", "values", "files")]
    for name, row in report["hidden"].items():
        lines.append(_row(name, row["values"], row["files"]))
    if report["private"]["spans"]:
        lines.append(_row("<private> spans", *report["private"].values()))
    if not report["hidden"] and not report["private"]["spans"]:
        lines.append("    nothing")
    lines.append("")
    if report["drawers"]["hidden"]:
        lines.append(_head("Replaced only once the text is cut into drawers", "values", "files"))
        for name, row in report["drawers"]["hidden"].items():
            lines.append(_row(name, row["values"], row["files"]))
        lines.append("")
    lines.append(_head("What is left in a secret's place", "values", "files", "mixed"))
    for name, row in report["left"].items():
        lines.append(_row(SHAPES[name], row["values"], row["files"], row["mixed"]))
    if report["left"]:
        lines += [
            '    Most of it is code and prose. "mixed" counts the values that join letters with',
            "    digits or symbols, as a password does.",
        ]
    else:
        lines.append("    nothing")
    lines.append("")
    lines += _claude_ids(report["claude_ids"])
    if report["known"]:
        lines += _known(report["known"])
    if samples:
        lines.append(f"  Samples:     {samples}")
        lines.append(
            "               They may hold real passwords. Delete the file when you are done."
        )
        if agent:
            lines.append(
                "               An agent is running this. Open the file yourself: what the agent"
            )
            lines.append("               reads goes to its provider.")
    else:
        lines.append("  To judge the lines behind a number, add --samples FILE.")
    lines += [
        "  In config.json, secret_rules_off turns a rule off and secret_patterns adds your own.",
        "",
    ]
    return "\n".join(lines)
