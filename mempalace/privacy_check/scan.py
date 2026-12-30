"""What a palace that is filled already holds: numbers for ``mempalace privacy scan``.

Every row of every store is judged by the gate it would pass if it were written now. The drawers of
one file are also read as one text, for a secret that a cut went through. Then each value that was
hidden in a drawer is looked for where nothing hides it: a password is known by the word beside it,
and an index line or a fact can hold it alone. The values the user knows are looked for in every
row and in every file, byte by byte, because SQLite keeps deleted text until a page is used again.

Values stay in memory. The report has numbers, ids and names, and each name is read by the detector
before it goes in.
"""

from __future__ import annotations

import bisect
import collections
import os
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Counter, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .. import paths, redact, redact_gates
from ..revisions import is_remine_revision
from . import judge
from .known import KnownSecrets
from .needles import Needles, says_something
from .samples import _HASH
from .stores import DRAWERS, REVISIONS, Contents, contents, files_in

_BATCH = 200  # rows judged in one go
_BLOCK = 32_000_000  # bytes of a file searched in one go
_TOOL_OUTPUT = "→ "


def _judge_rows(gate: str, values: List[Any]) -> List[Any]:
    """What the gate hides in each row, None where that is nothing, and the name of the error in
    place of a row that could not be judged."""
    judged: List[Any] = []
    for value in values:
        try:
            found = judge.judge(gate, value)
            judged.append(found if found.kinds else None)
        except redact.SecretPatternsUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 - its message can quote the row
            judged.append(type(exc).__name__)
    return judged


def _judge_series(batch: List[List[judge.Drawer]]) -> List[Any]:
    judged: List[Any] = []
    for drawers in batch:
        try:
            judged.append(judge.judge_series(drawers))
        except redact.SecretPatternsUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001
            judged.append(type(exc).__name__)
    return judged


def _search(path: str, start: int, needles: Needles) -> Tuple[Set[int], Set[int], str]:
    """The values in one block of a file, whole and in part, and the name of the error if any."""
    try:
        return (*needles.find_in_file(path, start, _BLOCK), "")
    except FileNotFoundError:
        return set(), set(), ""  # gone since it was listed
    except OSError as exc:
        return set(), set(), type(exc).__name__


class _Workers:
    """Runs a function over many arguments, in processes when there is enough to do."""

    def __init__(self, jobs: int):
        self.pool = ProcessPoolExecutor(max_workers=jobs) if jobs > 1 else None

    def map(self, function, *arguments: Sequence[Any]) -> Iterator[Any]:
        return self.pool.map(function, *arguments) if self.pool else map(function, *arguments)

    def __enter__(self) -> "_Workers":
        return self

    def __exit__(self, *exc: Any) -> None:
        if self.pool:
            self.pool.shutdown(cancel_futures=True)


def _batches(items: List[Any], size: int) -> List[List[Any]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _text(value: Any) -> str:
    return "\n".join(_strings(value))


class _Scan:
    def __init__(self, found: Contents, known: Optional[KnownSecrets], workers: _Workers):
        self.found = found
        self.known = known
        self.workers = workers
        self.not_read: List[Dict[str, Any]] = []
        for store in found.stores:
            if store.error:
                self.failed(store.name, store.file, store.error)
        self.stores = [store for store in found.stores if not store.error]
        self.needles = Needles(known.values if known else ())
        self.values: Dict[str, None] = {}  # hidden in a drawer, in the order they were found
        self.drawers: Set[str] = set()  # ids with a finding

    def name(self, key: str, text: str) -> str:
        """A name for the report: a wing or a file can be called by a secret."""
        with redact.trial():
            text = redact_gates.redact_value({key: text})[key]
        text = _HASH.sub("]", text)  # of a key made for this one name
        return self.known.hide(text) if self.known else text

    def failed(self, store: str, file: str, error: str, **more: int) -> None:
        store, file = self.name("store", store), self.name("source_file", file)
        entry = {"store": store, "file": file, "error": error, **more}
        if entry not in self.not_read:
            self.not_read.append(entry)

    # ── Rows ─────────────────────────────────────────────────────────────

    def judge(self) -> List[List[Any]]:
        """Each row of each store as its gate would write it, None where nothing changes."""
        work = [
            (store.gate, [row.value for row in batch])
            for store in self.stores
            for batch in _batches(store.rows, _BATCH)
        ]
        done = self.workers.map(_judge_rows, [gate for gate, _ in work], [rows for _, rows in work])
        judged = []
        for store in self.stores:
            rows: List[Any] = []
            for _ in _batches(store.rows, _BATCH):
                rows += next(done)
            errors = collections.Counter(row for row in rows if isinstance(row, str))
            for error, n in sorted(errors.items()):
                self.failed(store.name, store.file, error, rows=n)
            judged.append([None if isinstance(row, str) else row for row in rows])
        return judged

    def store_rows(self, judged: List[List[Any]]) -> List[Dict[str, Any]]:
        out = []
        for store, rows in zip(self.stores, judged):
            kinds = _total(rows)
            out.append(
                {
                    "store": self.name("store", store.name),
                    "file": self.name("source_file", store.file),
                    "rows": len(rows),
                    "with": sum(row is not None for row in rows),
                    "values": kinds.total(),
                    "kinds": _sorted(kinds),
                }
            )
            if store.name == DRAWERS:
                for row, found in zip(store.rows, rows):
                    if found is not None:
                        self.drawers.add(row.id)
                        self.values.update(dict.fromkeys(found.values))
        return out

    def kinds(self, judged: List[List[Any]]) -> Dict[str, Dict[str, int]]:
        values: Counter[str] = collections.Counter()
        rows: Counter[str] = collections.Counter()
        for found in (row for store in judged for row in store if row is not None):
            values.update(found.kinds)
            rows.update(found.kinds.keys())
        return {name: {"values": n, "rows": rows[name]} for name, n in _sorted(values).items()}

    def wings(self, judged: List[List[Any]]) -> Dict[str, Dict[str, Any]]:
        of_wing: Dict[str, List[Any]] = collections.defaultdict(list)
        for store, rows in zip(self.stores, judged):
            if store.name == DRAWERS:
                for row, found in zip(store.rows, rows):
                    of_wing[row.wing].append(found)
        out = {}
        for wing, rows in sorted(of_wing.items()):
            kinds = _total(rows)
            name = shown = self.name("wing", wing)
            while shown in out:
                shown = f"{name} ({len(out) + 1})"
            out[shown] = {
                "rows": len(rows),
                "with": sum(row is not None for row in rows),
                "values": kinds.total(),
                "kinds": _sorted(kinds),
            }
        return out

    def tool_outputs(self) -> int:
        """Drawers of conversations with a line as the output of a tool was written once."""
        return sum(
            isinstance(row.value[0], str)
            and (row.value[1] or {}).get("ingest_mode") == "convos"
            and any(line.startswith(_TOOL_OUTPUT) for line in row.value[0].split("\n"))
            for store in self.stores
            if store.name == DRAWERS
            for row in store.rows
        )

    # ── Drawers read together ────────────────────────────────────────────

    def series(self) -> Tuple[List[List[judge.Drawer]], int]:
        found, gaps = [], 0
        for store in self.stores:
            if store.name == DRAWERS:
                some, missing = judge.series(judge.Drawer(r.id, *r.value) for r in store.rows)
                found += some
                gaps += missing
        return found, gaps

    def cut(self, series: List[List[judge.Drawer]], gaps: int) -> Dict[str, Any]:
        kinds: Counter[str] = collections.Counter()
        ids: Set[str] = set()
        done = self.workers.map(_judge_series, _batches(series, 10))
        for found in (one for batch in done for one in batch):
            if isinstance(found, str):
                self.failed(DRAWERS, "", found)
                continue
            kinds.update(found.kinds)
            ids |= found.ids
            self.values.update(dict.fromkeys(found.values))
        alone = len(ids - self.drawers)
        self.drawers |= ids
        return {
            "values": kinds.total(),
            "drawers": len(ids),
            "alone": alone,  # the drawers with no other finding
            "kinds": _sorted(kinds),
            "not_joined": gaps,
        }

    # ── Values hidden in a drawer and left elsewhere ─────────────────────

    def elsewhere(self, judged: List[List[Any]]) -> Tuple[Dict[str, Any], List[str]]:
        values = {v.lower() for v in self.values if says_something(v)}
        seen: Set[str] = set()
        stores: Counter[str] = collections.Counter()
        ids: List[str] = []
        for store, rows in zip(self.stores, judged):
            texts = [
                _text(row.value if found is None else found.clean).lower()
                for row, found in zip(store.rows, rows)
            ]
            hits: Set[int] = set()
            for value, n in _places(values, texts):
                seen.add(value)
                hits.add(n)
            if hits:
                stores[self.name("store", store.name)] += len(hits)
            if store.name == DRAWERS:
                ids += [store.rows[n].id for n in sorted(hits)]
        return {"values": len(seen), "stores": dict(stores)}, ids

    # ── Values the user knows ────────────────────────────────────────────

    def known_rows(self) -> List[List[int]]:
        """The rows of each store that hold a known value or a piece of one."""
        out = []
        for store in self.stores:
            texts = (_text(row.value).encode("utf-8", "surrogatepass") for row in store.rows)
            out.append([n for n, text in enumerate(texts) if any(self.needles.find(text))])
        return out

    def known_report(self, rows: List[List[int]]) -> Dict[str, Any]:
        stores: Counter[str] = collections.Counter()
        for store, hits in zip(self.stores, rows):
            if hits:
                stores[self.name("store", store.name)] += len(hits)
        return {
            "values": len(self.known.values),
            "skipped": self.known.skipped,
            "stores": dict(stores),
            "files": self.known_files(),
        }

    def known_files(self) -> List[Dict[str, Any]]:
        blocks = [
            (path, shown, start)
            for path, shown in self.found.search
            for start in range(0, _size(path), _BLOCK)
        ]
        if not self.known.values:
            return []
        done = self.workers.map(
            _search,
            [path for path, _, _ in blocks],
            [start for _, _, start in blocks],
            [self.needles] * len(blocks),
        )
        files: Dict[str, Tuple[Set[int], Set[int]]] = {}
        for (_, shown, _), (whole, part, error) in zip(blocks, done):
            if error:
                self.failed("files", shown, error)
            if whole or part:
                all_whole, all_part = files.setdefault(shown, (set(), set()))
                all_whole |= whole
                all_part |= part
        return [
            {
                "file": self.name("source_file", shown),
                "whole": len(whole),
                "part": len(part - whole),
            }
            for shown, (whole, part) in sorted(files.items())
        ]

    def known_ids(self, rows: List[List[int]], series: List[List[judge.Drawer]]) -> Dict[str, Any]:
        """What to delete for a value that leaked: the drawers that hold it, the drawers whose
        earlier text does, and for text that a new mine replaced the file it came from, by a drawer
        of it or by its path when none is left. A label in place of a path is given as it is: by a
        drawer it would be only what that drawer's wing has now."""
        holding: Dict[str, None] = {}
        of_file: Dict[str, str] = {}
        live: Set[str] = set()
        for store, hits in zip(self.stores, rows):
            if store.name != DRAWERS:
                continue
            holding.update((store.rows[n].id, None) for n in hits)
            for row in store.rows:
                live.add(row.id)
                source = (row.value[1] or {}).get("source_file")
                if judge.is_bookkeeping(row.value[1], row.id):
                    continue
                if isinstance(source, str) and paths.is_full_path(source):
                    of_file.setdefault(source, row.id)
        for drawers in series:
            holding.update(dict.fromkeys(self.cut_known(drawers)))
        revised: Dict[str, None] = {}
        sources: Dict[str, None] = {}
        for store, hits in zip(self.stores, rows):
            if store.name != REVISIONS:
                continue
            for revision in (store.rows[n].value for n in hits):
                if not isinstance(revision, dict):
                    continue
                drawer = str(revision.get("drawer_id"))
                meta = revision.get("metadata")
                source = meta.get("source_file") if isinstance(meta, dict) else None
                if source and (is_remine_revision(revision) or drawer not in live):
                    sources[source] = None
                else:
                    revised[drawer] = None
        return {
            "drawers": self.ids(holding),
            "revised": self.ids(revised),
            "sources": [
                {"source_of_drawer": self.name("id", of_file[source])}
                if source in of_file
                else {"source_file": self.name("source_file", source)}
                for source in sources
            ],
        }

    def cut_known(self, drawers: List[judge.Drawer]) -> Iterator[str]:
        """The drawers on both sides of a cut that went through a known value."""
        size = self.needles.longest
        for one, two in zip(drawers, drawers[1:]):
            end = one.document.encode("utf-8", "surrogatepass")[-size:]
            start = two.document.encode("utf-8", "surrogatepass")[:size]
            whole = self.needles.find(end + start)[0]
            if whole - self.needles.find(end)[0] - self.needles.find(start)[0]:
                yield one.id
                yield two.id

    # ── The report ───────────────────────────────────────────────────────

    def ids(self, ids: Any) -> List[str]:
        return [self.name("id", one) for one in ids]

    def files(self) -> Dict[str, Any]:
        copies = [
            {
                "file": self.name("source_file", shown),
                "size": sum(map(_size, files_in(path))),
            }
            for path, shown in self.found.copies
        ]
        return {
            "copies": copies,
            "by_design": [self.name("source_file", name) for name in self.found.by_design],
            "unknown": [self.name("source_file", name) for name in self.found.unknown],
        }

    def report(self, ids: bool) -> Dict[str, Any]:
        judged = self.judge()
        stores = self.store_rows(judged)
        series, gaps = self.series()
        cut = self.cut(series, gaps)
        elsewhere, left_in = self.elsewhere(judged)
        report: Dict[str, Any] = {
            "stores": stores,
            "kinds": self.kinds(judged),
            "wings": self.wings(judged),
            "cut": cut,
            "elsewhere": elsewhere,
            "tool_outputs": self.tool_outputs(),
            "files": self.files(),
            "known": None,
            "ids": None,
        }
        if ids:
            found = [
                row.id
                for store in self.stores
                if store.name == DRAWERS
                for row in store.rows
                if row.id in self.drawers
            ]
            report["ids"] = {"drawers": self.ids(found), "elsewhere": self.ids(left_in)}
        if self.known:
            rows = self.known_rows()
            report["known"] = self.known_report(rows)
            if ids:
                report["ids"]["known"] = self.known_ids(rows, series)
        return {"incomplete": bool(self.not_read), "not_read": self.not_read, **report}


def _places(values: Set[str], texts: List[str]) -> Iterator[Tuple[str, int]]:
    """Each value with the number of each text that it stands in."""
    starts, at = [], 0
    for text in texts:
        starts.append(at)
        at += len(text) + 1
    whole = "\0".join(texts)
    for value in values:
        found = whole.find(value)
        while found != -1:
            n = bisect.bisect_right(starts, found) - 1
            yield value, n
            following = starts[n + 1] if n + 1 < len(starts) else len(whole)
            found = whole.find(value, following)


def _total(rows: List[Any]) -> Counter[str]:
    kinds: Counter[str] = collections.Counter()
    for row in rows:
        if row is not None:
            kinds.update(row.kinds)
    return kinds


def _sorted(kinds: Counter[str]) -> Dict[str, int]:
    return dict(sorted(kinds.items(), key=lambda item: (-item[1], item[0])))


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def scan(
    palace: str,
    *,
    explicit: bool = False,
    ids: bool = False,
    known_secrets: Sequence[str] = (),
    jobs: int = 1,
) -> Dict[str, Any]:
    """What the palace at ``palace`` holds that a write would hide today, as the report's numbers.

    ``explicit`` says that the palace was named by its path; ``ids`` adds the ids of the drawers;
    ``known_secrets`` are files whose values are looked for in every row and file. Nothing is
    written. Raises ``FileNotFoundError`` without a palace, ``OSError`` for a file of secrets it
    cannot read, and :class:`~mempalace.redact.SecretPatternsUnavailable` for a config that would
    stop a write."""
    redact.patterns()
    judge.forget()
    known = KnownSecrets.read(known_secrets) if known_secrets else None
    found = contents(palace, explicit)
    secrets = [os.path.realpath(path) for path in known_secrets]
    found = found._replace(
        search=[entry for entry in found.search if os.path.realpath(entry[0]) not in secrets]
    )
    with _Workers(jobs) as workers:
        run = _Scan(found, known, workers)
        report = run.report(ids)
        where = run.name("palace_path", paths.home_as_tilde(paths.canonical_palace_path(palace)))
    return {
        "palace": where,
        "off": redact_gates.off_notice(),
        "rules_off": redact.rules_off(),
        **report,
    }
