"""The report of ``mempalace privacy scan`` as text: numbers, ids and names only."""

from __future__ import annotations

from typing import Any, Dict, List

from .needles import HIDDEN
from .report import _count, _head, _looked_for, _row

_FILES = 20  # names of one list that are printed; --json has all
_NOT_SEEN = (
    "the vectors: they are numbers, but a text near the original can be made from one",
    "text left in free pages and in index files, unless --known-secrets says what to look for",
    "what a server (qdrant, milvus, pgvector) keeps besides the rows it returns",
)


def _size(n: int) -> str:
    for unit in ("bytes", "kB", "MB"):
        if n < 1000:
            return f"{n:,.0f} {unit}"
        n /= 1000
    return f"{n:,.1f} GB"


def _names(title: str, names: List[str]) -> List[str]:
    if not names:
        return []
    more = [f"    … and {len(names) - _FILES:,} more"] if len(names) > _FILES else []
    return [f"  {title}", *(f"    {name}" for name in names[:_FILES]), *more, ""]


def _stores(report: Dict[str, Any]) -> List[str]:
    lines = [_head("Would be hidden today, if it were written now", "rows", "with some", "values")]
    several = len({row["file"] for row in report["stores"]}) > 1
    for row in report["stores"]:
        named = several and row["file"] != row["store"]
        label = f"{row['store']} ({row['file']})" if named else row["store"]
        lines.append(_row(label, row["rows"], row["with"], row["values"]))
    lines.append("")
    if not report["kinds"]:
        return [*lines, "  Nothing found by the rules.", ""]
    lines.append(_head("By kind", "values", "rows"))
    lines += [_row(name, kind["values"], kind["rows"]) for name, kind in report["kinds"].items()]
    wings = {name: wing for name, wing in report["wings"].items() if wing["with"]}
    if wings:
        lines += ["", _head("Drawers by wing", "drawers", "with some", "values")]
        for name, wing in wings.items():
            lines.append(_row(name or "(no wing)", wing["rows"], wing["with"], wing["values"]))
            kinds = ", ".join(f"{kind} {n:,}" for kind, n in wing["kinds"].items())
            lines.append(f"      {kinds}")
    return [*lines, ""]


def _between(report: Dict[str, Any]) -> List[str]:
    """What no row shows alone."""
    lines = []
    cut, elsewhere = report["cut"], report["elsewhere"]
    if cut["values"]:
        lines.append(
            f"  Cut by the end of a drawer: {_count(cut['values'], 'value')} in "
            f"{_count(cut['drawers'], 'drawer')}, seen only when a file's drawers are read together"
        )
    if cut["not_joined"]:
        lines.append(
            f"  Read drawer by drawer: {_count(cut['not_joined'], 'text')} with a drawer missing "
            "or two in one place; a value cut in two would not show"
        )
    if elsewhere["values"]:
        where = ", ".join(f"{name} {n:,}" for name, n in elsewhere["stores"].items())
        lines.append(
            f"  Hidden in one place and left in another: "
            f"{_count(elsewhere['values'], 'value')}. Rows that show one: {where}"
        )
    if elsewhere["words"]:
        reads = "reads" if elsewhere["words"] == 1 else "read"
        lines.append(
            f"    {elsewhere['words']:,} of them {reads} as words, so a row can hold them by chance"
        )
    if elsewhere["not_looked_for"]:
        lines.append(
            f"  Not looked for in other places: {_count(elsewhere['not_looked_for'], 'value')} "
            "hidden in a drawer: short, a number, an address or one plain word"
        )
    if report["tool_outputs"]:
        lines.append(
            f"  Old tool outputs: {_count(report['tool_outputs'], 'drawer')} of conversations with "
            'a line that begins with "→ ", as they were once stored; a sign, not a proof'
        )
    return [*lines, ""] if lines else []


def _known(known: Dict[str, Any]) -> List[str]:
    first, *more = _looked_for(known)
    lines = [f"  Known secrets: {first}", *(f"    {line}" for line in more)]
    if known["stores"]:
        where = ", ".join(f"{name} {n:,}" for name, n in known["stores"].items())
        lines.append(f"    rows that hold one, or a part: {where}")
    else:
        lines.append("    no row holds one")
    if known["files"]:
        lines.append(_head("  in the files, byte by byte", "whole", "in part"))
        lines += [_row(row["file"], row["whole"], row["part"]) for row in known["files"]]
    else:
        lines.append("    no file holds one")
    return [*lines, ""]


def _files(files: Dict[str, Any]) -> List[str]:
    copies = [f"{copy['file']} ({_size(copy['size'])})" for copy in files["copies"]]
    return [
        *_names(
            "Copies and files set aside, not read as rows (delete them when unneeded):", copies
        ),
        *_names("Can hold secrets by design, not read:", files["by_design"]),
        *_names("Files MemPalace does not know, not read:", files["unknown"]),
        *_names(
            "Other palaces, and what is kept for one, not read (--palace scans another palace):",
            files["others"],
        ),
    ]


def _ids(ids: Dict[str, Any]) -> List[str]:
    lines = []
    known = ids.get("known")
    if known is not None:
        lines += _all("Known secrets: drawers that hold one", known["drawers"])
        lines += _all("Known secrets: drawers whose earlier text holds one", known["revised"])
        sources = [f"{key} {value}" for one in known["sources"] for key, value in one.items()]
        lines += _all("Known secrets: files whose replaced text holds one", sources)
    lines += _all("Drawers with something to hide", ids["drawers"])
    lines += _all("Drawers that show a value hidden in another place", ids["elsewhere"])
    if any(mark in line for line in lines for mark in ("[redacted", HIDDEN)):
        lines += [
            "  An id with a secret in it is not shown whole, so no tool takes it as it is.",
            "",
        ]
    return lines


def _all(title: str, items: List[str]) -> List[str]:
    return [f"  {title}: {len(items):,}", *(f"    {item}" for item in items), ""]


def render(report: Dict[str, Any]) -> str:
    """The report for a terminal."""
    lines = [
        "",
        "  MemPalace privacy scan: a report only, no stored data is changed",
        f"  {report['palace']}",
        "",
    ]
    if report["off"]:
        lines += [f"  Note: {report['off']}", ""]
    if report["rules_off"]:
        lines += [f"  Switched off by secret_rules_off: {', '.join(report['rules_off'])}", ""]
    lines += [*_stores(report), *_between(report)]
    if report["known"]:
        lines += _known(report["known"])
    lines += _files(report["files"])
    if report["ids"]:
        lines += _ids(report["ids"])
    if report["not_read"]:
        lines.append("  NOT READ, so the numbers above are not complete:")
        for row in report["not_read"]:
            rows = f", {_count(row['rows'], 'row')}" if "rows" in row else ""
            file = f" ({row['file']})" if row["file"] else ""
            lines.append(f"    {row['store']}{file}: {row['error']}{rows}")
        lines.append("")
    lines += ["  Not seen by this scan:", *(f"    - {what}" for what in _NOT_SEEN), ""]
    return "\n".join(lines)
