"""
llm_refine.py — Optional LLM refinement of regex-detected entities.

Takes the candidate set produced by phase-1 detection (manifests, git
authors, regex on prose) and asks an LLM to reclassify each candidate as
PERSON / PROJECT / TOPIC / COMMON_WORD / AMBIGUOUS.

Design constraints:
- Opt-in. Default init path never imports this module.
- Local-first by default (Ollama).
- Interactive UX: visible progress, clean cancellation (Ctrl-C returns
  whatever was classified before the interrupt).
- Don't feed the raw corpus to the LLM — feed candidates + a few sampled
  context lines each. Keeps total input to ~50-100K tokens even for huge
  prose corpora.
- The corpus text passes the secret detector before any of it is quoted to
  the model, local or not, and the model's reasons pass it before they are
  shown or kept (``read_for_model``, ``_parse_response``).

Public:
    refine_entities(detected, corpus_text, provider, ...) -> dict
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass

from mempalace.llm_client import LLMError, LLMProvider, parse_json_reply

BATCH_SIZE = 25  # candidates per LLM call; tuned for 4B local models
CONTEXT_LINES_PER_CANDIDATE = 3
CONTEXT_WINDOW_CHARS = 240  # max chars per context line to keep tokens bounded
# How far past a cut the detector reads, so a secret the cut falls inside is
# still replaced whole: a key cut in two matches no rule.
REDACT_LOOKAHEAD_CHARS = 4096
# How many times read_for_model reads twice as far, when a file starts with long
# secrets or inline images that leave less than the limit once replaced.
_READ_ROUNDS = 5

# Valid labels the LLM is allowed to return. Anything else is treated as
# AMBIGUOUS so the user reviews it.
VALID_LABELS = {"PERSON", "PROJECT", "TOPIC", "COMMON_WORD", "AMBIGUOUS"}


SYSTEM_PROMPT = """You are helping organize a user's memory palace by classifying capitalized tokens found in their files.

For each candidate, pick exactly ONE label:
- PERSON: a specific real person the user knows (colleague, family, character they write about)
- PROJECT: a named product, codebase, or effort the user works on
- TOPIC: a recurring theme or subject (not a person, not a project) — cities, technologies, concepts
- COMMON_WORD: an English word, verb, or fragment that isn't a named entity at all (e.g. "Created", "Before", "Never")
- AMBIGUOUS: context is insufficient to decide between two of the above

Frameworks, runtimes, APIs, cloud services, vendors, and third-party products
(e.g. Angular, OpenAPI, Terraform, Bun, Google) are TOPIC unless the context
clearly says this is the user's own named codebase, product, or active effort.

Use the provided context lines to disambiguate. A capitalized word that only appears in metadata ("Created: 2026-04-24") is COMMON_WORD. A name that appears with pronouns and dialogue is PERSON.

Respond with JSON only. Schema:
{"classifications": [{"name": "<exact candidate name>", "label": "<LABEL>", "reason": "<one short sentence>"}]}

One entry per candidate, same order as the input."""


@dataclass
class RefineResult:
    merged: dict  # updated detected dict
    reclassified: int  # entries whose type changed
    dropped: int  # entries removed from the merged result (COMMON_WORD only)
    errors: list[str]  # per-batch error messages (transport/parse failures)
    batches_completed: int
    batches_total: int
    cancelled: bool


def _collect_contexts(
    corpus_lines: list[str], name: str, max_lines: int = CONTEXT_LINES_PER_CANDIDATE
) -> list[str]:
    """Return up to `max_lines` distinct lines from the corpus that mention `name`.

    Case-insensitive token-boundary match. Lines are truncated to
    CONTEXT_WINDOW_CHARS chars to keep token usage bounded, and have no
    personal data in them: they are for a model.
    """
    from mempalace.redact_gates import without_names

    needle = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)", re.IGNORECASE)
    seen: set[str] = set()
    out: list[str] = []
    for line in corpus_lines:
        if not needle.search(line):
            continue
        # The corpus is cut itself, so a line can begin or end inside a name.
        trimmed = without_names(line.strip(), CONTEXT_WINDOW_CHARS, piece=True)
        if not trimmed or trimmed in seen:
            continue
        seen.add(trimmed)
        out.append(trimmed)
        if len(out) >= max_lines:
            break
    return out


def _build_user_prompt(candidates_with_contexts: list[tuple[str, str, list[str]]]) -> str:
    """Shape: for each candidate, list its current type guess + sampled contexts."""
    parts: list[str] = ["CANDIDATES:"]
    for i, (name, current_type, contexts) in enumerate(candidates_with_contexts, 1):
        parts.append(f"\n{i}. {name}  (currently: {current_type})")
        if contexts:
            for c in contexts:
                parts.append(f"   > {c}")
        else:
            parts.append("   > (no context available)")
    return "\n".join(parts)


def _parse_response(text: str, expected_names: list[str]) -> dict[str, tuple[str, str]]:
    """Parse the LLM's JSON response into {name: (label, reason)}.

    Robust to the model occasionally wrapping JSON in text or returning
    slight schema variations. Falls back to matching by candidate name.
    """
    try:
        data = parse_json_reply(text, expect=(dict, list))
    except ValueError:
        return {}

    entries = data.get("classifications") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        return {}

    name_to_label: dict[str, tuple[str, str]] = {}
    expected_set = {n.lower(): n for n in expected_names}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name") or entry.get("candidate")
        label = entry.get("label") or entry.get("type") or entry.get("classification")
        reason = entry.get("reason") or ""
        if not isinstance(name, str) or not isinstance(label, str):
            continue
        # Restore canonical casing from expected_names
        canonical = expected_set.get(name.lower(), name)
        lbl = label.strip().upper()
        if lbl not in VALID_LABELS:
            lbl = "AMBIGUOUS"
        name_to_label[canonical] = (lbl, _redacted_reason(reason.strip())[:120])
    return name_to_label


def _redacted_reason(reason: str) -> str:
    """A model's reason as it may be printed and kept: a model can repeat a secret it read.

    Redacted before it is cut, and dropped when the detector cannot run or it
    is about a hidden name.
    """
    from mempalace import redact_gates
    from mempalace.redact import SecretPatternsUnavailable

    try:
        reason = redact_gates.redact_text(reason)
        return "" if redact_gates.stand_in_in(reason) else reason
    except SecretPatternsUnavailable:
        return ""


def _apply_classifications(
    detected: dict,
    decisions: dict[str, tuple[str, str]],
    allow_project_promotions: bool = True,
) -> tuple[dict, int, int]:
    """Merge LLM decisions back into the detected dict.

    Returns (new_detected, reclassified_count, dropped_count).

    Topics get their own bucket so the caller can persist them as
    cross-wing tunnel signal. ``AMBIGUOUS`` still falls back to
    ``uncertain`` for human review.
    """
    label_to_bucket = {
        "PERSON": "people",
        "PROJECT": "projects",
        "TOPIC": "topics",
        "AMBIGUOUS": "uncertain",
    }
    bucket_to_type = {
        "people": "person",
        "projects": "project",
        "topics": "topic",
        "uncertain": "uncertain",
    }

    # Index every entity by name for in-place update
    all_entries: list[tuple[str, dict]] = []
    for bucket, items in detected.items():
        for e in items:
            all_entries.append((bucket, e))

    reclassified = 0
    dropped = 0
    new_detected: dict[str, list[dict]] = {
        "people": [],
        "projects": [],
        "topics": [],
        "uncertain": [],
    }

    for old_bucket, entry in all_entries:
        decision = decisions.get(entry["name"])
        if decision is None:
            # No LLM opinion — keep as-is
            new_detected.setdefault(old_bucket, []).append(entry)
            continue

        label, reason = decision
        if label == "COMMON_WORD":
            dropped += 1
            continue

        target_bucket = label_to_bucket[label]
        if (
            label == "PROJECT"
            and not allow_project_promotions
            and not _is_authoritative_project(entry)
        ):
            target_bucket = "uncertain"
        updated = dict(entry)
        # Append the LLM's reason as a new signal so the user sees why it moved
        signals = list(updated.get("signals", []))
        signals.append(f"LLM: {label.lower()} — {reason}" if reason else f"LLM: {label.lower()}")
        updated["signals"] = signals
        if target_bucket != old_bucket:
            reclassified += 1
            updated["type"] = bucket_to_type.get(target_bucket, "uncertain")
        new_detected[target_bucket].append(updated)

    return new_detected, reclassified, dropped


def _build_corpus_origin_preamble(corpus_origin: dict | None) -> str:
    """Build a system-prompt preamble carrying corpus-origin context.

    When the corpus has been identified as AI-dialogue with known persona
    names, this preamble lets the LLM disambiguate ambiguous candidates
    with knowledge that this is AI-dialogue. It does NOT add a new label
    or change the classification schema — the post-refine sweep in
    project_scanner.discover_entities still moves persona names into
    ``agent_personas``. The preamble is purely classification context for
    the OTHER candidates (ambiguous, common-word) that benefit from
    knowing the corpus shape.

    Returns ``""`` when no usable origin context is available, so callers
    can concatenate unconditionally without changing the v3.3.3 prompt
    shape for opt-out paths.
    """
    if not corpus_origin:
        return ""
    result = corpus_origin.get("result") or {}
    if not result.get("likely_ai_dialogue"):
        return ""

    lines = ["\n\nCORPUS CONTEXT (corpus-origin detection):"]
    platform = result.get("primary_platform")
    if platform:
        lines.append(f"- This corpus is AI-dialogue from {platform}.")
    user_name = result.get("user_name")
    if user_name:
        lines.append(
            f"- The corpus author (the human user) is named '{user_name}'. "
            f"Treat this name as PERSON."
        )
    personas = result.get("agent_persona_names") or []
    if personas:
        lines.append(
            "- The user has assigned these persona names to AI agents in "
            f"this corpus: {', '.join(personas)}."
        )
        lines.append(
            "- Persona names refer to AI agents, not biological people. "
            "Classify them as PERSON (a downstream step tags them as "
            "agent personas)."
        )
    return "\n".join(lines)


def _is_authoritative_person(entry: dict) -> bool:
    """Return True for git-author people that should not be second-guessed."""
    signals = " ".join(entry.get("signals", [])).lower()
    return "commit" in signals and "repo" in signals


def _is_authoritative_project(entry: dict) -> bool:
    """Return True for manifest/git-backed projects that are already source-backed."""
    signals = " ".join(entry.get("signals", [])).lower()
    manifest_markers = ("package.json", "pyproject.toml", "cargo.toml", "go.mod")
    return any(marker in signals for marker in manifest_markers) or "commit" in signals


def _print_progress(batch_idx: int, total: int, current_name: str) -> None:
    """Overwrite-line progress indicator."""
    width = 40
    filled = int(width * batch_idx / total) if total else 0
    bar = "█" * filled + "░" * (width - filled)
    msg = f"\r  LLM refine: [{bar}] batch {batch_idx}/{total}  current: {current_name[:30]:<30}"
    sys.stderr.write(msg)
    sys.stderr.flush()


def refine_entities(
    detected: dict,
    corpus_text: str,
    provider: LLMProvider,
    batch_size: int = BATCH_SIZE,
    show_progress: bool = True,
    allow_project_promotions: bool = True,
    corpus_origin: dict | None = None,
) -> RefineResult:
    """Reclassify detected entities using the LLM provider.

    Only regex-derived candidates are sent for refinement. Git authors and
    manifest/git-backed projects are already source-backed and don't benefit
    from LLM second-guessing.

    Ctrl-C during refinement: cancels the remaining batches, returns a
    RefineResult with ``cancelled=True`` and whatever was classified before
    the interrupt. The partial result is safe to pass straight to
    ``confirm_entities``.

    Transport or parse failures in individual batches are recorded in
    ``errors`` and do not abort the run.

    ``allow_project_promotions=False`` keeps LLM-only project guesses in the
    uncertain bucket. This is useful when manifest/git signal already supplied
    canonical projects and regex/LLM hits are likely tools, vendors, or topics.
    """
    candidates: list[tuple[str, str]] = []
    current_type = {"people": "person", "projects": "project", "uncertain": "uncertain"}
    for bucket in ("people", "projects", "uncertain"):
        for e in detected.get(bucket, []):
            if bucket == "people" and _is_authoritative_person(e):
                continue
            if bucket == "projects" and _is_authoritative_project(e):
                continue
            candidates.append((e["name"], current_type[bucket]))

    corpus_lines = corpus_text.splitlines() if corpus_text else []

    # Deduplicate candidate names while preserving order
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for name, kind in candidates:
        if name not in seen:
            seen.add(name)
            unique.append((name, kind))

    if not unique:
        return RefineResult(
            merged=detected,
            reclassified=0,
            dropped=0,
            errors=[],
            batches_completed=0,
            batches_total=0,
            cancelled=False,
        )

    # Build batches
    batches: list[list[tuple[str, str, list[str]]]] = []
    for i in range(0, len(unique), batch_size):
        chunk = unique[i : i + batch_size]
        enriched = [(name, kind, _collect_contexts(corpus_lines, name)) for name, kind in chunk]
        batches.append(enriched)

    all_decisions: dict[str, tuple[str, str]] = {}
    errors: list[str] = []
    completed = 0
    cancelled = False

    from mempalace.redact_gates import without_names

    # The model is asked about what stands for a hidden name, and its answer
    # goes to the name.
    system_prompt = SYSTEM_PROMPT + without_names(_build_corpus_origin_preamble(corpus_origin))

    for idx, batch in enumerate(batches, 1):
        if show_progress and batch:
            _print_progress(idx - 1, len(batches), batch[0][0])
        asked = {name: without_names(name) for name, _, _ in batch}
        user_prompt = _build_user_prompt([(asked[name], *more) for name, *more in batch])
        try:
            resp = provider.classify(system_prompt, user_prompt, json_mode=True)
        except KeyboardInterrupt:
            cancelled = True
            break
        except LLMError as e:
            errors.append(f"batch {idx}: {e}")
            continue
        said = _parse_response(resp.text, list(asked.values()))
        decisions = said | {name: said[shown] for name, shown in asked.items() if shown in said}
        if not decisions:
            errors.append(f"batch {idx}: could not parse response")
        all_decisions.update(decisions)
        completed += 1
        if show_progress:
            _print_progress(idx, len(batches), batch[-1][0])

    if show_progress:
        sys.stderr.write("\n")
        sys.stderr.flush()

    merged, reclassified, dropped = _apply_classifications(
        detected,
        all_decisions,
        allow_project_promotions=allow_project_promotions,
    )

    return RefineResult(
        merged=merged,
        reclassified=reclassified,
        dropped=dropped,
        errors=errors,
        batches_completed=completed,
        batches_total=len(batches),
        cancelled=cancelled,
    )


def read_for_model(path, limit: int):
    """The first ``limit`` characters of ``path`` as a model may be given them, else ``None``.

    The text passes the secret detector before it is cut, with
    ``REDACT_LOOKAHEAD_CHARS`` more read past the cut, so a key that straddles
    the cut is replaced whole rather than left half there. While the file goes
    on, that many characters at the end of the redacted text are never kept: the
    end of the read may itself have cut a key in two. Raises
    :class:`~mempalace.redact.SecretPatternsUnavailable` when the detector
    cannot run: the caller then sends nothing. ``None`` for a file that cannot
    be read or is not a regular file.
    """
    from mempalace import redact_gates

    try:
        # Selected by suffix, so a FIFO named ``notes.md`` can get here, and a
        # blocking open of one waits for a writer that may never come.
        # Inside the try: is_file() raises on an unreadable directory.
        if not path.is_file():
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            size, text = limit + REDACT_LOOKAHEAD_CHARS, ""
            for _ in range(_READ_ROUNDS):
                text += f.read(size - len(text))
                kept = redact_gates.redact_text(text)
                if len(text) < size:
                    break  # the end of the file: nothing is cut there
                kept = kept[:-REDACT_LOOKAHEAD_CHARS]
                if len(kept) >= limit:
                    break
                size *= 2
    except OSError:
        return None
    return kept[:limit]


def collect_corpus_text(
    project_dir: str,
    max_files: int = 30,
    max_bytes_per_file: int = 20_000,
) -> str:
    """Gather prose text from ``project_dir`` for use as LLM context source.

    Stratified: reads up to ``max_files`` prose files (``.md``, ``.txt``,
    ``.rst``), preferring recently-modified. Each file capped at
    ``max_bytes_per_file`` to bound total input.

    Only prose that ``mempalace mine`` would read is a candidate (see
    ``entity_detector.scan_for_detection``), and each file's text is redacted
    before it is cut (:func:`read_for_model`). Raises
    :class:`~mempalace.redact.SecretPatternsUnavailable` when the detector
    cannot run.
    """
    from pathlib import Path

    from mempalace.entity_detector import scan_for_detection

    root = Path(project_dir).expanduser().resolve()
    if not root.is_dir():
        return ""
    candidates: list[tuple[float, Path]] = []
    for p in scan_for_detection(str(root), max_files=sys.maxsize, prose_only=True):
        # Hidden folders hold tool state, not the user's prose.
        if any(part.startswith(".") for part in p.relative_to(root).parts[:-1]):
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        candidates.append((mtime, p))
    candidates.sort(reverse=True)
    selected = [p for _, p in candidates[:max_files]]
    chunks: list[str] = []
    for p in selected:
        text = read_for_model(p, max_bytes_per_file)
        if text is not None:
            chunks.append(text)
    return "\n".join(chunks)
