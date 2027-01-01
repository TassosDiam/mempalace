# Loaded into mempalace.cli via exec (see __init__.py). Not a standalone module.
if __name__ != "mempalace.cli":
    raise ImportError(f"{__name__} is an implementation fragment; import mempalace.cli")


def _shown(value):
    """Stored text, or a dict of it, as a command prints it: with its secrets hidden, each value by
    the key it sits under. An agent runs these commands too."""
    from ..redact_gates import output_value

    return output_value(value)


def _shown_as(key: str, value):
    """One value read by the rule of ``key``: a wing, a room or a file keeps its shape."""
    return _shown({key: value})[key]


def _check_shown() -> None:
    """Stop now if stored text cannot be read for secrets, before a command does half its work."""
    from ..redact_gates import check_output

    check_output()


def _names_put_back(text: str, holds: str = "text") -> str:
    """A text that a command read from a file, as its arguments are: with the real words in the place
    of the stand-ins that an agent wrote. ``holds`` is "exact" for one that is kept as it is."""
    from ..redact_gates import reveal_arguments

    opened, why = reveal_arguments("", {"text": text}, {holds: "text"}, writes=True)
    if why:
        raise ValueError(why)
    return opened["text"]


def _error_text(exc) -> str:
    """What an error says, or another text that must not stop the command, for the terminal. It can
    quote stored text, and an error of the detector's own a configured pattern."""
    from ..redact import SecretPatternsUnavailable, why_unavailable

    try:
        if not isinstance(exc, SecretPatternsUnavailable):
            return _shown(paths.home_as_tilde(with_remedy(exc)))
    except SecretPatternsUnavailable as broken:
        exc = broken
    return why_unavailable(exc)


def _backend_arg(args):
    """Return a CLI-selected backend from subcommand or global flags."""
    return getattr(args, "backend", None) or getattr(args, "global_backend", None)


def _apply_backend_arg(args) -> None:
    backend = _backend_arg(args)
    if not backend:
        return
    backend = str(backend).strip().lower()
    from ..backends import get_backend_class

    get_backend_class(backend)
    os.environ[_EXPLICIT_BACKEND_ENV] = backend
    os.environ["MEMPALACE_BACKEND"] = backend


def _selected_backend_for_palace(palace_path: str) -> str:
    from ..palace import resolve_backend_name

    return resolve_backend_name(palace_path, explicit=os.environ.get(_EXPLICIT_BACKEND_ENV))


def _maintenance_requires_chroma(palace_path: str, command_name: str) -> bool:
    try:
        backend_name = _selected_backend_for_palace(palace_path)
    except Exception as exc:  # noqa: BLE001 - user-facing guard before maintenance imports
        print(f"\n  {command_name} cannot resolve the palace backend: {exc}", file=sys.stderr)
        return False
    if backend_name == "chroma":
        return True
    print(
        f"\n  {command_name} is Chroma-only in this release (selected backend: {backend_name}).",
        file=sys.stderr,
    )
    return False


def _resolve_cli_write_routing_or_exit(args, operation: str):
    """Resolve routine CLI routing and render configuration errors."""
    try:
        return resolve_cli_write_routing(
            args,
            operation=operation,
        )
    except WriteRoutingError as exc:
        print(
            f"mempalace: invalid CLI write routing: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(2) from exc


def _origin_sample_files(project_dir) -> list:
    """The files corpus-origin detection reads, prose first (``scan_for_detection``)."""
    from ..entity_detector import scan_for_detection

    return scan_for_detection(project_dir, max_files=_PASS_ZERO_MAX_FILES)


def _transcripts_platform(project_dir, sampled):
    """The platform of most of the session transcripts that are the folder's content, or
    None when they are not (``capture.belongs_to_convos``).

    ``sampled`` is what :func:`_origin_sample_files` gave: with a file to sample
    there is more in the folder than transcripts, and it need not be walked again.
    """
    from collections import Counter

    from ..capture import CLAUDE_CODE, belongs_to_convos, file_platform
    from ..miner import scan_project

    transcripts: list = []
    files = sampled or scan_project(str(project_dir), quiet=True, transcripts=transcripts)
    if not belongs_to_convos(project_dir, files, transcripts):
        return None
    # None were listed when Claude Code's folder has a file to sample (``memory/``).
    counts = Counter(map(file_platform, transcripts)) or {CLAUDE_CODE: 1}
    return max(sorted(counts), key=counts.get)


def _gather_origin_samples(project_dir, files=None) -> list:
    """Collect Tier-1 samples for corpus-origin detection.

    Reads FULL file content (capped at ``_PASS_ZERO_PER_FILE_CAP`` per file
    and ``_PASS_ZERO_TOTAL_CAP`` overall). No front-bias sampling — AI
    signal that lives past the first N chars of a file must still trip
    detection, so we read the whole file up to the cap.

    ``scan_for_detection`` leaves out mempalace's own per-project files, so
    a re-run of ``mempalace init`` samples what the first run did and the
    Tier-1 density math stays the same.

    Returns a list of strings (one per readable file). Empty list when
    the project has no readable text. ``files`` is the list
    :func:`_origin_sample_files` gives, when the caller already has it.
    """
    if files is None:
        files = _origin_sample_files(project_dir)
    samples: list = []
    total_chars = 0
    for filepath in files:
        if total_chars >= _PASS_ZERO_TOTAL_CAP:
            break
        try:
            # ``scan_for_detection`` picks candidates by extension, so a FIFO
            # named ``notes.md`` reaches this loop; opening one for reading
            # blocks until a writer appears. ``is_file()`` stats instead.
            # It belongs inside the try: it raises PermissionError on an
            # unreadable directory, which the open below used to absorb.
            if not filepath.is_file():
                continue
            with open(filepath, encoding="utf-8", errors="replace") as f:
                content = f.read(_PASS_ZERO_PER_FILE_CAP)
        except OSError:
            continue
        if not content:
            continue
        samples.append(content)
        total_chars += len(content)
    return samples


def _model_origin_samples(files) -> list:
    """Tier-2 samples: what the model is given of ``files``.

    Prose only, with no fallback to config or code files, at most
    ``_PASS_ZERO_LLM_MAX_SAMPLES`` of ``_PASS_ZERO_LLM_PER_SAMPLE`` chars each,
    every one redacted before it is cut (``llm_refine.read_for_model``), the
    local model's included. Raises
    :class:`~mempalace.redact.SecretPatternsUnavailable` when the detector
    cannot run.
    """
    from ..entity_detector import PROSE_EXTENSIONS
    from ..llm_refine import read_for_model

    samples: list = []
    for filepath in files:
        if len(samples) >= _PASS_ZERO_LLM_MAX_SAMPLES:
            break
        if filepath.suffix.lower() not in PROSE_EXTENSIONS:
            continue
        text = read_for_model(filepath, _PASS_ZERO_LLM_PER_SAMPLE)
        if text:
            samples.append(text)
    return samples


def _run_pass_zero(project_dir, palace_dir, llm_provider) -> dict:
    """Pass 0: detect whether the corpus is AI-dialogue and persist the
    result to ``<palace>/.mempalace/origin.json``.

    Returns the wrapped result dict (same shape as origin.json) on success,
    or ``None`` when there are no readable samples to detect from. The
    return value is what cmd_init forwards to ``discover_entities`` via
    the ``corpus_origin`` kwarg.

    File-write failures (e.g. read-only palace) are caught and reported on
    stderr; init never blocks on them.
    """
    from pathlib import Path

    from .. import redact_gates
    from ..fsio import atomic_write_json
    from ..redact import SecretPatternsUnavailable, why_unavailable
    from ..timeutil import utc_now_iso

    files = _origin_sample_files(project_dir)
    samples = _gather_origin_samples(project_dir, files=files)
    platform = _transcripts_platform(project_dir, files)
    if platform:
        # Known by the format. The transcripts are not among the samples: they
        # hold tool outputs, which are not the user's prose.
        result = CorpusOriginResult(
            likely_ai_dialogue=True,
            confidence=1.0,
            primary_platform=platform,
            evidence=["the folder holds session transcripts"],
        )
    elif not samples:
        print("  Skipping corpus-origin detection -- no readable samples.")
        return None
    else:
        # Tier 1 — always runs. Cheap regex grep, no API.
        result = detect_origin_heuristic(samples)

    # Tier 2 — runs only when an LLM provider is available. The provider
    # contract is best-effort: corpus_origin internally falls back to a
    # conservative default on transport/parse failure, so we don't need a
    # try/except here, but we still keep one for any unforeseen exception.
    #
    # MERGE-FIELDS, NOT REPLACE: Tier 2's persona/user/platform extraction
    # is the whole reason to run it, but a weak local model (e.g. Ollama
    # gemma4:e4b) can return a wrong likely_ai_dialogue/confidence call
    # that overrides a confident heuristic answer. So keep the heuristic's
    # likely_ai_dialogue + confidence
    # (don't let a weak LLM flip a confident regex answer), and merge in
    # LLM's persona-related fields + combined evidence.
    model_samples: list = []
    if llm_provider is not None:
        try:
            model_samples = _model_origin_samples(files)
        except SecretPatternsUnavailable as exc:
            print(f"  Skipping the LLM corpus-origin tier: {why_unavailable(exc)}.")
    if model_samples:
        try:
            llm_result = detect_origin_llm(model_samples, llm_provider)
            # Heuristic owns: likely_ai_dialogue, confidence (do NOT touch).
            # LLM contributes: primary_platform, user_name, agent_persona_names
            # (heuristic doesn't extract any of these).
            if llm_result.primary_platform:
                result.primary_platform = llm_result.primary_platform
            if llm_result.user_name:
                result.user_name = llm_result.user_name
            if llm_result.agent_persona_names:
                result.agent_persona_names = list(llm_result.agent_persona_names)
            # Combine evidence — keep both signal trails for the audit record,
            # prefixed so the on-disk origin.json says which tier produced
            # each entry. Idempotent: re-prefixing an already-tagged entry
            # is a no-op.
            tier1_prefix = "Tier-1 heuristic: "
            tier2_prefix = "Tier-2 LLM: "
            heuristic_evidence = [
                s if s.startswith(tier1_prefix) else f"{tier1_prefix}{s}"
                for s in (str(e) for e in result.evidence)
            ]
            llm_evidence = [
                s if s.startswith(tier2_prefix) else f"{tier2_prefix}{s}"
                for s in (str(e) for e in llm_result.evidence)
            ]
            result.evidence = heuristic_evidence + llm_evidence
        except Exception as exc:  # noqa: BLE001 — never block init on LLM failure
            print(f"  LLM corpus-origin tier failed ({exc}); using heuristic only.")

    origin_path = Path(palace_dir).expanduser() / paths.DIRNAME / "origin.json"
    # The model's answer can repeat what it read, so the result passes the
    # detector before it is kept, printed or handed on; without a detector
    # nothing is kept.
    try:
        wrapped = redact_gates.redact_value(
            {
                "schema_version": 1,
                "detected_at": utc_now_iso(),
                "result": result.to_dict(),
            }
        )
    except SecretPatternsUnavailable as exc:
        print(f"  Not writing {origin_path}: {why_unavailable(exc)}", file=sys.stderr)
        return None

    try:
        origin_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(origin_path, wrapped)
    except OSError as exc:
        print(f"  Could not write {origin_path}: {exc}", file=sys.stderr)
        # Return the wrapped dict anyway so the in-memory pipeline still
        # benefits from the detection result this run.
        return wrapped

    # Banner — one line, two-space indent matching existing init style.
    res = wrapped["result"]
    if res.get("likely_ai_dialogue"):
        platform = res.get("primary_platform") or "AI dialogue (platform unidentified)"
        user = res.get("user_name") or "—"
        personas = res.get("agent_persona_names")
        agents = ", ".join(personas) if personas else "—"
        print(f"  Detected: {platform} (user: {user}, agents: {agents})")
    else:
        print(f"  Corpus origin: not AI-dialogue (confidence: {res.get('confidence', 0.0):.2f})")

    return wrapped


def _ensure_mempalace_files_gitignored(project_dir) -> bool:
    """If project_dir is a git repo, ensure MemPalace's per-project files
    are listed in .gitignore so they don't get committed by accident.

    Returns True if .gitignore was updated, False otherwise.
    `mempalace init` writes mempalace.yaml + entities.json into the
    project root, where they previously had no protection against being
    staged into git.
    """
    from pathlib import Path

    project_path = Path(project_dir).expanduser().resolve()
    if not (project_path / ".git").exists():
        return False
    gitignore = project_path / ".gitignore"
    # ``exists()`` is true for a FIFO, and both the read below and the append
    # at the end of this function would block in the kernel on one. It also
    # follows a symbolic link, and the project may be a checkout the user
    # does not control: a ``.gitignore`` linked at a file in their home would
    # be appended to through the link. Decide by ``lstat`` type instead: an
    # absent file still yields "" as before, a regular one is read, and
    # anything else is left untouched.
    from ..fsio import is_regular_or_absent

    if not is_regular_or_absent(gitignore):
        return False
    # Force UTF-8: Windows defaults to GBK and chokes on non-ASCII .gitignore
    # comments, killing auto-init even though the file is valid UTF-8.
    existing = (
        gitignore.read_text(encoding="utf-8", errors="replace") if gitignore.is_file() else ""
    )
    from ..project_config import ENTITIES_FILENAME, PROJECT_CONFIG_FILENAMES, find_project_config

    # The config the project actually uses: a kept ``mempalace.yml`` or a
    # legacy ``mempal.yaml`` needs the protection as much as the default name.
    config_path = find_project_config(project_path)
    config_name = config_path.name if config_path else PROJECT_CONFIG_FILENAMES[0]
    existing_lines = {line.strip() for line in existing.splitlines()}
    missing = [p for p in (config_name, ENTITIES_FILENAME) if p not in existing_lines]
    if not missing:
        return False
    prefix = "" if not existing or existing.endswith("\n") else "\n"
    block = prefix + "\n# MemPalace per-project files (issue #185)\n" + "\n".join(missing) + "\n"
    with open(gitignore, "a", encoding="utf-8") as f:
        f.write(block)
    print(f"  Added {', '.join(missing)} to {gitignore.name}")
    return True


def _exit_on_misspelled_embedding_model():
    """Refuse a misspelled embedding_model before a command starts work.

    ``mine`` and ``repair`` call this first, so the error is not preceded by
    a banner, a confirmation prompt or an archived palace. Prints the error
    and exits 1.
    """
    from ..embedding import UnknownEmbeddingModelError

    try:
        _ = MempalaceConfig().embedding_model  # reading it validates the name
    except UnknownEmbeddingModelError as exc:
        print(f"mempalace: {exc}", file=sys.stderr)
        sys.exit(1)


def _exit_on_refused_index(exc: RuntimeError) -> None:
    """Exit 1 with the reason and the repair when ``exc`` is a refused vector index.

    The damaged index was left untouched, so the operator needs the repair, not
    a traceback. Returns for any other error.
    """
    from ..backends.chroma import REBUILD_FROM_SQLITE_COMMAND, HNSWReplayIncompleteError

    if not isinstance(exc, HNSWReplayIncompleteError):
        return
    print(f"mempalace: {exc}", file=sys.stderr)
    print(
        f"To rebuild it in place, keeping the original palace: {REBUILD_FROM_SQLITE_COMMAND}",
        file=sys.stderr,
    )
    sys.exit(1)
