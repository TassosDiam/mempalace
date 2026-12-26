"""What redaction does to local transcripts, as numbers (``mempalace privacy check``).

Redaction before storage cannot be undone, and it errs both ways: it can hide text that is no
secret and leave a secret it does not know. Which rules suit a user shows only on that user's own
text, and best before the first mine, while the palace is empty and a setting costs nothing to
change. So this module takes conversation files through the steps ``mine --mode convos`` takes
(the same scan, normalizer, ``<private>`` pass, detector and chunker) and reports what was
replaced. It opens no palace and writes nothing: the detector runs in a trial
(:func:`mempalace.redact.trial`), which makes no ``redaction.key`` either.

The report holds numbers and fixed labels, never a value, a line or a file name, so an agent that
runs the command learns nothing from the transcripts.
"""

from __future__ import annotations

import collections
import dataclasses
import os
import re
from concurrent.futures import ProcessPoolExecutor
from typing import Any, Counter, Dict, Iterable, Iterator, List, Optional, Sequence, TextIO, Tuple

from .. import redact, redact_gates
from ..capture import Capture
from ..config import MempalaceConfig
from ..convo_miner import MIN_CHUNK_SIZE, chunk_exchanges, scan_convos
from ..exclusion import ExcludedProjects
from ..normalize import NormalizeRun, normalize_conversations_with_mtime, recording_transforms
from ..privacy import PRIVATE_MARKER, redact_private_spans
from . import claude_ids, known as known_values, samples as sample_lines
from .known import KnownSecrets
from .samples import SAMPLES_PER_KIND
from .suspects import SHAPES, suspects

__all__ = ["SAMPLES_PER_KIND", "SHAPES", "check", "suspects"]


_CUT_PLACEHOLDER = re.compile(r"\[redacted\b[^\]\n]{0,120}\Z")


@dataclasses.dataclass(frozen=True)
class _Options:
    """What a file is read with: the settings a mine would take from ``config.json``, and what
    the user asked for."""

    chunk_size: int
    min_chunk_size: int
    spellcheck: bool
    redact_private: bool
    capture: Capture
    excluded: ExcludedProjects
    samples: bool
    known: Optional[KnownSecrets]


@dataclasses.dataclass
class _Found:
    """The numbers of one file."""

    failed: Optional[str] = None  # the type of the error that stopped it
    excluded: bool = False  # of a project in exclude_projects, so not read
    unknown_format: bool = False
    left_out: Counter[str] = dataclasses.field(default_factory=collections.Counter)
    characters: int = 0
    drawers: int = 0
    private: int = 0
    hidden: Counter[str] = dataclasses.field(default_factory=collections.Counter)
    hidden_in_drawers: Counter[str] = dataclasses.field(default_factory=collections.Counter)
    left: Counter[str] = dataclasses.field(default_factory=collections.Counter)
    left_mixed: Counter[str] = dataclasses.field(default_factory=collections.Counter)
    known: Dict[str, Counter[int]] = dataclasses.field(default_factory=dict)
    ids: claude_ids.Forms = dataclasses.field(default_factory=dict)
    samples: Dict[str, sample_lines.Section] = dataclasses.field(default_factory=dict)


def _options(samples: bool, known: Optional[KnownSecrets]) -> _Options:
    config = MempalaceConfig()
    explicit_min = config.min_chunk_size_explicit
    return _Options(
        chunk_size=config.chunk_size,
        min_chunk_size=MIN_CHUNK_SIZE if explicit_min is None else explicit_min,
        spellcheck=config.convo_spellcheck,
        redact_private=bool(config.redact_private_spans),
        capture=config.convo_capture,
        excluded=config.exclude_projects,
        samples=samples,
        known=known,
    )


def _joined(
    path: str, options: _Options, redact_private: bool, redact_as_read: bool = False
) -> Tuple[str, NormalizeRun]:
    with recording_transforms(
        options.spellcheck, redact_private, options.capture, redact_as_read=redact_as_read
    ) as run:
        conversations, _ = normalize_conversations_with_mtime(path)
    return "\n\n".join(c for c in conversations if c), run


def _read(path: str, options: _Options) -> _Found:
    found = _Found()
    if options.excluded.leaves_out(path):
        found.excluded = True
        return found
    with redact.trial() as hidden:
        # The reader redacts commands and what it cuts, so what was there before is read again.
        text, run = _joined(path, options, options.redact_private, redact_as_read=True)
        source = _joined(path, options, options.redact_private)[0] if hidden else text
        text = redact_private_spans(text, enabled=options.redact_private, transcript=True)
        found.hidden.update(hidden)
        # A drawer is redacted again when it is stored, and a value judged by a word that the
        # cut left in another drawer can be judged differently there.
        chunks = chunk_exchanges(
            text, chunk_size=options.chunk_size, min_chunk_size=options.min_chunk_size
        )
        # The cut can also fall inside a placeholder: its first half is no value.
        drawers = [_CUT_PLACEHOLDER.sub("", chunk["content"]) for chunk in chunks]
        stored = redact_gates.redact_documents(drawers)
        found.hidden_in_drawers.update(hidden - found.hidden)
    found.unknown_format, found.left_out = run.unknown_format, run.left_out
    left = suspects(text)
    for suspect in left:
        found.left[suspect.shape] += 1
        found.left_mixed[suspect.shape] += suspect.mixed
    if options.known is not None:
        found.known = known_values.compare(options.known, source, text)
    if options.samples:
        changed = [(a, b) for a, b in zip(drawers, stored) if a != b]
        found.samples = sample_lines.collect(source, text, changed, left, _hider(options.known))
    found.ids = claude_ids.read(path)
    found.characters = len(source)
    found.drawers = len(chunks)
    if PRIVATE_MARKER in text:
        # The text may hold the marker itself, as this file does.
        found.private = text.count(PRIVATE_MARKER)
        found.private -= _joined(path, options, False)[0].count(PRIVATE_MARKER)
    return found


def _hider(known: Optional[KnownSecrets]):
    """What takes the exported and the known secrets out of a sample line."""

    def hide(text: str) -> str:
        text = redact.redact_exported(text)
        return text if known is None else known.hide(text)

    return hide


def _check_file(path: str, options: _Options) -> _Found:
    try:
        return _read(path, options)
    except Exception as exc:  # noqa: BLE001 - one bad file does not end the check
        return _Found(failed=type(exc).__name__)  # a message can quote the text


def _results(files: List[str], options: _Options, jobs: int) -> Iterator[_Found]:
    if jobs <= 1 or len(files) <= 1:
        for path in files:
            yield _check_file(path, options)
        return
    with ProcessPoolExecutor(max_workers=min(jobs, len(files))) as pool:
        yield from pool.map(_check_file, files, [options] * len(files))


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _rows(counters: Iterable[Counter[str]]) -> Dict[str, Dict[str, int]]:
    """Values and files by name, the most values first."""
    values: Counter[str] = collections.Counter()
    files: Counter[str] = collections.Counter()
    for counter in counters:
        values.update(counter)
        files.update(counter.keys())
    return {
        name: {"values": n, "files": files[name]}
        for name, n in sorted(values.items(), key=lambda item: (-item[1], item[0]))
    }


def check(
    source: str,
    *,
    include_subagents: bool = False,
    jobs: int = 1,
    samples: Optional[str] = None,
    known_secrets: Sequence[str] = (),
) -> Dict[str, Any]:
    """What a mine of ``source`` would replace, as the report's numbers.

    ``samples`` names a new file for lines of the transcripts, for the user to judge;
    ``known_secrets`` files whose values are counted before and after. Raises ``OSError`` for a
    file it cannot read or that is there already, and what would stop the mine too:
    :class:`~mempalace.redact.SecretPatternsUnavailable` for a config or a key, and
    :class:`~mempalace.exclusion.ExcludeProjectsInvalid` for ``exclude_projects``."""
    redact.patterns()
    known = KnownSecrets.read(known_secrets) if known_secrets else None
    if samples is None:
        return _check(source, include_subagents, jobs, None, known)
    out = sample_lines.create(samples)
    try:
        with out:
            return _check(source, include_subagents, jobs, out, known)
    except BaseException:
        os.unlink(samples)  # an empty or half a file, made above
        raise


def _check(
    source: str,
    include_subagents: bool,
    jobs: int,
    samples: Optional[TextIO],
    known: Optional[KnownSecrets],
) -> Dict[str, Any]:
    options = _options(samples is not None, known)
    paths = [str(path) for path in scan_convos(source, include_subagents=include_subagents)]
    paths.sort(key=_size, reverse=True)  # the longest first, so no worker ends late
    found = list(_results(paths, options, jobs))
    read = [f for f in found if f.failed is None and not f.excluded]
    if samples is not None:
        sample_lines.write(samples, [f.samples for f in read])
    private = [f.private for f in read if f.private > 0]
    left = _rows(f.left for f in read)
    for name, row in left.items():
        row["mixed"] = sum(f.left_mixed[name] for f in read)
    return {
        "files": {
            "read": len(read),
            "failed": dict(collections.Counter(f.failed for f in found if f.failed)),
        },
        "capture": options.capture.described,
        "not_stored": {
            "excluded": sum(f.excluded for f in found),
            "unknown_format": sum(f.unknown_format for f in read),
            "left_out": dict(sum((f.left_out for f in read), collections.Counter())),
        },
        "characters": sum(f.characters for f in read),
        "off": redact_gates.off_notice(),
        "rules_off": redact.rules_off(),
        "hidden": _rows(f.hidden for f in read),
        "private": {"spans": sum(private), "files": len(private)},
        "drawers": {
            "count": sum(f.drawers for f in read),
            "hidden": _rows(f.hidden_in_drawers for f in read),
        },
        "left": left,
        "claude_ids": claude_ids.report(claude_ids.merge(f.ids for f in read)),
        "known": known_values.rows(known, [f.known for f in read]) if known else None,
    }
