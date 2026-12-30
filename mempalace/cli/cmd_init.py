# Loaded into mempalace.cli via exec (see __init__.py). Not a standalone module.
if __name__ != "mempalace.cli":
    raise ImportError(f"{__name__} is an implementation fragment; import mempalace.cli")


def cmd_init(args):
    from pathlib import Path

    from ..entity_detector import confirm_entities
    from ..project_scanner import discover_entities
    from ..room_detector_local import detect_rooms_local

    # --palace goes through the environment, like mcp_server.py, so every
    # downstream read of ``cfg.palace_path`` (Pass 0, cfg.init(), the
    # post-init mine) uses it.
    explicit_palace = None
    if getattr(args, "palace", None):
        explicit_palace = os.path.abspath(os.path.expanduser(args.palace))
        os.environ["MEMPALACE_PALACE_PATH"] = explicit_palace

    _exit_on_excluded_folder(args.dir)
    cfg = MempalaceConfig()
    # Before any setter below writes the file, so a new config.json records
    # --palace too. Only explicit choices are written: a MEMPALACE_PALACE_PATH
    # set in the shell keeps applying from the environment, not frozen here.
    cfg.init(palace_path=explicit_palace)

    # Resolve entity-detection languages: --lang overrides config.
    lang_arg = getattr(args, "lang", None)
    if lang_arg:
        languages = [s.strip() for s in lang_arg.split(",") if s.strip()] or ["en"]
        cfg.set_entity_languages(languages)
    else:
        languages = cfg.entity_languages
    languages_tuple = tuple(languages)

    embedding_model = getattr(args, "embedding_model", None)
    if embedding_model:
        cfg.set_embedding_model(embedding_model)

    # --llm is ON by default. --no-llm is the explicit opt-out. Provider
    # precedence is unchanged (Ollama localhost first, then openai-compat,
    # then anthropic). Never block init on a missing LLM: when no provider
    # responds, print a one-line message pointing at --no-llm and fall
    # through to heuristics-only.
    llm_provider = None
    if not getattr(args, "no_llm", False):
        provider_name = getattr(args, "llm_provider", "ollama") or "ollama"
        provider_model = getattr(args, "llm_model", "gemma4:e4b") or "gemma4:e4b"
        try:
            candidate = get_provider(
                name=provider_name,
                model=provider_model,
                endpoint=getattr(args, "llm_endpoint", None),
                api_key=getattr(args, "llm_api_key", None),
            )
            candidate.admit()
            if (
                provider_name == "openai-compat"
                and getattr(candidate, "api_key_source", None) == "env"
                and candidate.is_external_service
            ):
                ok = False
                msg = "external openai-compat init requires explicit --llm-api-key"
                print(f"  LLM skipped: {msg}")
            elif candidate.is_external_service and not _external_llm_accepted(
                candidate, provider_name, args
            ):
                ok, msg = False, None
            else:
                ok, msg = candidate.check_available()
            if ok:
                llm_provider = candidate
                print(f"  LLM enabled: {provider_name}/{provider_model}")
            elif msg is not None:
                print(
                    f"  No LLM provider reachable ({msg}). "
                    f"Running heuristics-only — pass --no-llm to silence this."
                )
        except EgressRefused as exc:
            print(f"  LLM skipped: {exc}\n  {exc.remedy} Running heuristics-only.")
        except LLMError as e:
            print(
                f"  LLM init failed ({e}). Running heuristics-only — pass --no-llm to silence this."
            )

    # Pass 0: detect whether the corpus is AI-dialogue. Writes
    # <palace>/.mempalace/origin.json and supplies corpus context to the
    # entity classifier so it can correctly handle agent persona names
    # (e.g. "Echo", "Sparrow") without misclassifying them as people.
    corpus_origin = _run_pass_zero(
        project_dir=args.dir,
        palace_dir=cfg.palace_path,
        llm_provider=llm_provider,
    )

    # Pass 1: discover entities — manifests + git authors first, prose detection
    # as supplement for names mentioned only in docs/notes. Optional phase-2
    # LLM refinement runs inside discover_entities when llm_provider is given.
    print(f"\n  Scanning for entities in: {args.dir}")
    if languages_tuple != ("en",):
        print(f"  Languages: {', '.join(languages_tuple)}")
    detected = discover_entities(
        args.dir,
        languages=languages_tuple,
        llm_provider=llm_provider,
        corpus_origin=corpus_origin,
    )
    total = (
        len(detected["people"])
        + len(detected["projects"])
        + len(detected.get("topics", []))
        + len(detected["uncertain"])
    )
    if total > 0:
        confirmed = confirm_entities(detected, yes=getattr(args, "yes", False))
        # Save confirmed entities to <project>/entities.json (per-project
        # audit trail — user can inspect or hand-edit) AND merge into the
        # global registry the miner reads at mine time. Topics are kept
        # separately so the miner can later compute cross-wing tunnels
        # from shared topics (see palace_graph.compute_topic_tunnels).
        if confirmed["people"] or confirmed["projects"] or confirmed.get("topics"):
            from ..project_config import ENTITIES_FILENAME

            project_path = Path(args.dir).expanduser().resolve()
            _save_project_entities(project_path / ENTITIES_FILENAME, confirmed)

            from ..config import normalize_wing_name
            from ..miner import add_to_known_entities

            # Match the slug ``room_detector_local`` writes into
            # ``mempalace.yaml`` so the miner's tunnel lookup hits the
            # same key in ``topics_by_wing`` at mine time; without this,
            # hyphenated dirnames silently lose tunnels.
            wing = normalize_wing_name(project_path.name)
            registry_path = add_to_known_entities(confirmed, wing=wing)
            if registry_path:
                print(f"  Registry updated: {registry_path}")
            # ``None`` means the registry was left alone and said why on
            # stderr, so reporting an update here would contradict it.
    else:
        print("  No entities detected -- proceeding with directory-based rooms.")

    # Pass 2: detect rooms from folder structure
    try:
        detect_rooms_local(project_dir=args.dir, yes=getattr(args, "yes", False))
    except OSError as exc:
        # Writing mempalace.yaml is the point of init; a target it cannot
        # write (a pre-existing pipe, a full disk) is a hard failure, and a
        # message beats the traceback this used to produce.
        print(f"\n  ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    backend = _backend_arg(args)
    if backend:
        cfg.set_backend(backend)
    elif not cfg.recorded_backend:
        _record_env_backend(cfg)

    # Pass 3: protect git repos from accidentally committing per-project files
    _ensure_mempalace_files_gitignored(args.dir)

    # Pass 4: offer to run mine immediately. The directory just had its
    # rooms + entities set up, so 99% of users will mine next anyway —
    # asking here removes the "remember to type the next command" friction.
    # `--auto-mine` skips the prompt and mines automatically; `--yes` is
    # SCOPED to entity auto-accept and does NOT imply mining.
    _maybe_run_mine_after_init(args, cfg)


def _external_llm_accepted(candidate, provider_name: str, args) -> bool:
    """Warn that ``candidate`` is external and ask, before anything is sent to it.

    Asked before the availability probe too, so the endpoint hears nothing,
    not even the key, until there is a yes. The yes is needed wherever the key
    came from (``--llm-api-key``, the environment, or none), as for `rooms` and
    `kg normalize`; ``--accept-external-llm`` gives it ahead, for CI and other
    non-interactive runs, and no answer means no.
    """
    from ..llm_client import require_external_consent

    # Privacy warning: the configured endpoint sends data off the user's
    # machine/network. URL-based — Ollama on localhost, LM Studio on LAN,
    # etc. never get here; Anthropic / cloud OpenAI-compat / any non-local
    # endpoint do.
    print(
        f"  ⚠ {provider_name} is an EXTERNAL API. Your folder "
        f"content will be sent to the provider during init. "
        f"MemPalace does not control how the provider logs, "
        f"retains, or uses your data. Pass --no-llm to keep "
        f"init fully local."
    )
    if require_external_consent(
        candidate,
        accept=bool(getattr(args, "accept_external_llm", False)),
        interactive=True,
        prompt="  Send excerpts of this folder to the external LLM? [y/N] ",
    ):
        return True
    print(
        "  Declined — falling back to heuristics-only. Pass --accept-external-llm "
        "to skip this prompt."
    )
    return False


def _record_env_backend(cfg) -> None:
    """Record a backend chosen with ``MEMPALACE_BACKEND`` for init.

    The backend is read from config.json before the environment, and the palace
    init points at has nothing on disk yet to detect it from, so without this
    the first mine run without the variable would use the default backend.
    """
    from .._env import env_str

    backend = (env_str("MEMPALACE_BACKEND") or "").lower()
    if not backend:
        return
    from ..backends.registry import BackendUnavailableError

    try:
        cfg.set_backend(backend)
    except BackendUnavailableError as exc:
        print(f"  WARNING: MEMPALACE_BACKEND not recorded: {exc}", file=sys.stderr)


def _is_dialect_entity_config(path) -> bool:
    """True when ``path`` is an AAAK config (``{"entities": {...}}``), not
    the people/projects record ``mempalace init`` writes."""
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and "entities" in data and "people" not in data


def _save_project_entities(entities_path, confirmed: dict) -> None:
    """Write the confirmed entities to ``<project>/entities.json``, or say why not.

    The per-project copy is an audit trail the user can inspect or hand-edit;
    the global registry merge that follows is unaffected either way. Opening
    a pre-existing FIFO for writing blocks in the kernel until a reader
    appears, and opening a symbolic link writes through it: the project may
    be a checkout the user did not author, where ``entities.json`` linked at
    a file in their home would be replaced by this write. Only a regular file
    (or nothing) is written, decided by ``lstat`` so a link is seen as a link,
    and the publish never follows a link either.
    """
    import sys

    from ..fsio import atomic_write_json, is_regular_or_absent

    if not is_regular_or_absent(entities_path):
        print(
            f"  ! Not writing entities: {entities_path} is not a regular file",
            file=sys.stderr,
        )
    elif _is_dialect_entity_config(entities_path):
        # Same name as the AAAK entity codes ``mempalace compress``
        # reads; those are the user's own, so they are not replaced.
        print(
            f"  ! Not writing entities: {entities_path} holds AAAK entity "
            "codes for `mempalace compress`",
            file=sys.stderr,
        )
    else:
        atomic_write_json(entities_path, confirmed, private=False, follow_symlinks=False)
        print(f"  Entities saved: {entities_path}")


def _format_size_mb(num_bytes: int) -> str:
    """Render a byte count as a human-readable size for the mine estimate.

    < 1 MB rounds up to ``<1 MB`` so users never see a misleading ``0 MB``
    on small projects. Otherwise reports an integer megabyte count.
    """
    if num_bytes <= 0:
        return "<1 MB"
    mb = num_bytes / (1024 * 1024)
    if mb < 1:
        return "<1 MB"
    return f"{mb:.0f} MB"


def _maybe_run_mine_after_init(args, cfg) -> None:
    """Prompt the user to mine the directory just initialised, or auto-mine
    when ``--auto-mine`` was passed. Extracted so the prompt path is
    unit-testable.

    A folder of session transcripts is offered as a mine of conversations. In
    any other folder the transcripts are left out of the mine and counted.

    Behaviour matrix:

    - default (no flags) — prompt, default Yes, mine in-process if accepted
    - ``--yes`` — entity auto-accept only; STILL prompts for the mine step
    - ``--auto-mine`` — skip the mine prompt and mine directly
    - ``--yes --auto-mine`` — fully non-interactive

    Mine errors are surfaced (not swallowed): a failing mine exits with a
    non-zero status via :func:`sys.exit` so downstream scripts can see it.
    The pre-scan that produces the file-count estimate is reused as the
    mine input so we never walk the corpus twice.
    """
    from ..capture import belongs_to_convos
    from ..convo_miner import mine_convos, scan_convos
    from ..miner import mine, scan_project

    project_dir = args.dir
    convos = False
    transcripts: list = []
    auto_mine = bool(getattr(args, "auto_mine", False))

    # Single corpus walk: this scan feeds BOTH the "what would be mined"
    # estimate the user sees in the prompt AND the file list mine() will
    # process. We pass the result into mine() via the `files` kwarg so it
    # doesn't re-walk the tree.
    try:
        scanned_files = scan_project(project_dir, transcripts=transcripts)
        convos = belongs_to_convos(project_dir, scanned_files, transcripts)
        if convos:
            scanned_files = scan_convos(project_dir)
        file_count = len(scanned_files)
        total_bytes = 0
        for fp in scanned_files:
            try:
                total_bytes += fp.stat().st_size
            except OSError:
                # Skip files that vanished between scan and stat — mine()
                # will skip them too.
                continue
        size_str = _format_size_mb(total_bytes)
    except Exception:
        scanned_files = None
        file_count = None
        size_str = None

    # Show the scope estimate BEFORE the prompt so the user knows what
    # they are agreeing to. On a real corpus mine takes minutes; hitting
    # Enter on a default-Y prompt with no size cue is a footgun.
    if isinstance(file_count, int):
        if size_str:
            print(f"  ~{file_count} files (~{size_str}) would be mined into this palace.\n")
        else:
            print(f"  ~{file_count} files would be mined into this palace.\n")
    mode_flag = " --mode convos" if convos else ""
    if transcripts and not convos:
        count = len(transcripts)
        print(f"  Session transcripts skipped: {count} (mine them with --mode convos)\n")

    if not auto_mine:
        what = "the conversations in this directory" if convos else "this directory"
        try:
            answer = input(f"  Mine {what} now? [Y/n] ").strip().lower()
        except EOFError:
            # Non-interactive stdin (e.g. piped) — treat like decline so
            # we don't block. User can re-run with --auto-mine to opt in.
            answer = "n"
        if answer not in ("", "y", "yes"):
            print(
                f"\n  Skipped. Run `mempalace mine {shlex.quote(project_dir)}{mode_flag}` "
                "when ready."
            )
            return

    palace_path = cfg.palace_path
    routing = _resolve_cli_write_routing_or_exit(
        args,
        "init auto-mine",
    )
    if routing.use_daemon:
        payload = {
            "source": os.path.abspath(os.path.expanduser(project_dir)),
            "mode": "convos" if convos else "projects",
            "wing": None,
            "agent": "mempalace",
            "limit": 0,
            "dry_run": False,
            "extract": "exchange",
            "no_gitignore": False,
            "include_ignored": [],
            "max_chunks_per_file": None,
            "redetect_origin": False,
            "files": (
                [str(file_path) for file_path in scanned_files]
                if scanned_files is not None and not convos
                else None
            ),
        }
        _submit_daemon_cli_job(
            "mine",
            payload,
            args,
            background=False,
            auto_start=routing.decision.auto_start_daemon,
        )
        return
    try:
        if convos:
            mine_convos(convo_dir=project_dir, palace_path=palace_path)
        else:
            mine(
                project_dir=project_dir,
                palace_path=palace_path,
                files=scanned_files,
            )
    except KeyboardInterrupt:
        # mine() handles its own SIGINT summary + sys.exit(130); re-raise
        # any KeyboardInterrupt that escapes (shouldn't happen) so the
        # shell still sees a clean interrupt rather than a swallowed one.
        raise
    except Exception as e:
        print(f"\n  ERROR: mine failed: {_error_text(e)}", file=sys.stderr)
        sys.exit(1)
