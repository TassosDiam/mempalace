# Loaded into mempalace.cli via exec (see __init__.py). Not a standalone module.
if __name__ != "mempalace.cli":
    raise ImportError(f"{__name__} is an implementation fragment; import mempalace.cli")


def cmd_search(args):
    from ..query_sanitizer import sanitize_query, sanitizer_report
    from ..redact import SecretPatternsUnavailable, why_unavailable
    from ..redact_gates import redact_tool_arguments, reveal_query

    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    # The whole query passes the secret detector before anything reads it (the
    # sanitizer, a hub, the embedding endpoint, the terminal), as an MCP search's
    # does, so a secret in it matches the placeholder it was stored as.
    try:
        args.query = redact_tool_arguments("mempalace_search", {"query": args.query})["query"]
    except SecretPatternsUnavailable as exc:
        print(f"mempalace: {why_unavailable(exc)}; nothing was searched", file=sys.stderr)
        sys.exit(1)
    _check_shown()
    report = sanitizer_report(sanitize_query(args.query))
    if report:
        args.query = report["clean_query"]
        print(
            f"Query sanitized ({report['method']}): {report['original_length']} -> "
            f"{report['clean_length']} chars; searching for: {args.query}",
            file=sys.stderr,
        )
    # Last, as in the tool: what is said of the question is of the one that was asked.
    args.query = reveal_query(args.query)
    for wing in _wings_to_look_in(args, palace_path, "searched"):
        args.wing = wing
        _search_one_wing(args, palace_path)


def _run_by_an_agent() -> bool:
    """Claude Code sets CLAUDECODE for the commands it runs. Other agents say nothing."""
    from .._env import env_str

    return env_str("CLAUDECODE") is not None


def _wings_to_look_in(args, palace_path, done: str, exact: bool = False) -> list:
    """The wing filters of a command that takes ``--wing``, one after the other; None is every wing.

    A command that an agent runs and that names no wing looks in those of the project of its folder,
    and says so in its first line. ``exact``: the plain names, for what matches a wing by its name.
    """
    from ..session_wings import SessionWings, of_the_nearest_folder, wing_here

    wings = wing_here(args.wing, scoped=_run_by_an_agent())
    if not isinstance(wings, SessionWings):
        return [wings]
    stored = _stored_wings(args, palace_path)
    if stored:
        folder = ", ".join(wings.names)
        wings = of_the_nearest_folder(stored)
    if not wings.names:
        names = [_shown_as("wing", name) for name in sorted(stored)]
        more = f" and {len(names) - 50} more" if len(names) > 50 else ""
        why = f"has nothing stored ({folder})" if stored and folder else "is in no project"
        print(
            f"mempalace: this folder {why}, so nothing was {done}. Name a wing with --wing, or "
            f"--wing '*' for every wing. Wings: {', '.join(names[:50]) or 'none'}{more}",
            file=sys.stderr,
        )
        sys.exit(1)
    shown = ", ".join(_shown_as("wing", name) for name in wings.names)
    print(f"  Wings of this folder's project: {shown}. --wing '*' searches every wing.", flush=True)
    return list(wings.names if exact else wings.filters())


def _stored_wings(args, palace_path) -> frozenset:
    """The names of the palace's wings, or none when they cannot be read."""
    from ..palace import get_collection, resolve_backend_name
    from ..search_util import chroma_known_wings, known_wings

    try:
        if resolve_backend_name(palace_path, explicit=_backend_arg(args)) == "chroma":
            return chroma_known_wings(palace_path)
        return known_wings(get_collection(palace_path, create=False, read_only=True))
    except Exception:
        return frozenset()


def _search_one_wing(args, palace_path):
    if _search_args_forwardable(args) and _forward_search_to_hub(args, palace_path):
        return

    from ..searcher import SearchError, search

    experimental = {}
    if getattr(args, "include_media", False):
        experimental["include_media"] = True
    if getattr(args, "query_task", "search") != "search":
        experimental["query_task"] = args.query_task
    if getattr(args, "max_distance", None) is not None:
        experimental["max_distance"] = args.max_distance
    try:
        search(
            query=args.query,
            palace_path=palace_path,
            wing=args.wing,
            room=args.room,
            n_results=args.results,
            since=args.since,
            before=args.before,
            **experimental,
        )
    except SearchError:
        sys.exit(1)


def cmd_wakeup(args):
    """Show L0 (identity) + L1 (essential story) — the wake-up context.

    Without ``--wing`` it says beside the text whose wings these are; the DSH plugin goes by it.
    """
    from ..layers import MemoryStack
    from ..session_wings import SessionWings, wing_here

    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    stack = MemoryStack(palace_path=palace_path)

    wing = wing_here(args.wing)
    text = stack.wake_up(wing=wing)
    if isinstance(wing, SessionWings):
        shown = ", ".join(_shown_as("wing", name) for name in wing.names) or "none"
        print(
            f"Wings of this folder's project: {shown}. --wing '*' is every wing.", file=sys.stderr
        )
    tokens = len(text) // 4
    print(f"Wake-up text (~{tokens} tokens):")
    print("=" * 50)
    print(text)


def cmd_split(args):
    """Split concatenated transcript mega-files into per-session files."""
    import sys

    from ..split_mega_files import main as split_main

    # Rebuild argv for split_mega_files argparse
    # Expand ~ and resolve to absolute path so split_mega_files sees a real path
    argv = ["--source", str(Path(args.dir).expanduser().resolve())]
    if args.output_dir:
        argv += ["--output-dir", args.output_dir]
    if args.dry_run:
        argv.append("--dry-run")
    if args.min_sessions != 2:
        argv += ["--min-sessions", str(args.min_sessions)]

    old_argv = sys.argv
    sys.argv = ["mempalace split"] + argv
    try:
        split_main()
    finally:
        sys.argv = old_argv


def cmd_migrate(args):
    """Migrate palace from a different ChromaDB version."""
    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    if not _maintenance_requires_chroma(palace_path, "migrate"):
        raise SystemExit(2)
    from ..migrate import migrate

    ok = migrate(
        palace_path=palace_path,
        dry_run=args.dry_run,
        confirm=getattr(args, "yes", False),
    )
    if not ok:
        sys.exit(1)


def cmd_migrate_wings(args):
    """Normalize legacy wing names (strip leading/trailing separators)."""
    _check_shown()
    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    from ..migrate import migrate_wing_names

    migrate_wing_names(
        palace_path=palace_path,
        dry_run=args.dry_run,
        confirm=getattr(args, "yes", False),
    )


def cmd_hallways(args):
    """List within-wing entity hallways (the auto-built associative graph)."""
    from ..hallways import hallway_count, list_hallways

    _check_shown()
    palace_path = (
        os.path.expanduser(args.palace)
        if getattr(args, "palace", None)
        else MempalaceConfig().palace_path
    )
    config = MempalaceConfig(palace_path=palace_path)
    if getattr(args, "rebuild", False):
        from ..hallways import compute_hallways_for_wing
        from ..palace import get_collection
        from ..palace_graph import sqlite_grouped_counts_reader

        col = get_collection(palace_path, create=False, read_only=True)
        wing_filter = getattr(args, "wing", None)
        if wing_filter and wing_filter.strip() != "*":
            wings = [wing_filter]
        else:
            reader = sqlite_grouped_counts_reader(config)
            rows = reader(palace_path, config.collection_name) if reader else None
            if rows is None:
                print("  --rebuild without --wing needs a sqlite-readable palace.")
                sys.exit(1)
            wings = sorted({str(r[1]) for r in rows if r[1]})
        # Scan and replace under the palace writer lock, like the other repair
        # commands: the hallway-file lock alone lets a mine add drawers and
        # save a newer snapshot between this scan and its save, which would
        # then be overwritten with stale results.
        total = 0
        with _repair_lock(palace_path):
            for w in wings:
                created = compute_hallways_for_wing(w, col=col, config=config)
                total += len(created)
                print(f"  {_shown_as('wing', w):<36} {len(created):>7} hallways")
        print(f"  Rebuilt {total} hallways across {len(wings)} wing(s).")
        return
    if getattr(args, "prune_spellings", False):
        from ..hallways import prune_spelling_hallways

        apply = getattr(args, "yes", False)
        report = prune_spelling_hallways(config=config, apply=apply)
        doomed = report["self_links"] + report["duplicates"]
        print(
            f"  {doomed} of {report['total']} hallways are spelling artifacts: "
            f"{report['self_links']} self-links, {report['duplicates']} duplicate spellings."
        )
        for wing, n in list(report["by_wing"].items())[:8]:
            print(f"    {_shown_as('wing', wing)}: {n}")
        for label in report["sample"][:5]:
            print(f"    e.g. {_shown(label)}")
        if not doomed:
            return
        if apply:
            print(f"  Removed {report['removed']}.")
        else:
            print("  Dry run. Re-run with --yes to remove them.")
        return

    wings = _wings_to_look_in(args, palace_path, "listed", exact=True)
    rows = [row for wing in wings for row in list_hallways(wing, config=config)]
    if not rows:
        print("No hallways yet -- they are built from drawer entities when you mine.")
        return
    rows.sort(key=hallway_count, reverse=True)
    print(f"  {len(rows)} hallway(s):")
    for h in rows[: max(0, args.limit)]:
        label = h.get("label") or f"{h.get('entity_a', '?')} <-> {h.get('entity_b', '?')}"
        print(f"    {_shown(label)}")


def cmd_export(args):
    from ..exporter import export_palace

    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    export_palace(palace_path, os.path.expanduser(args.output_dir))


def cmd_status(args):
    from .. import _freed_memory
    from ..egress import Refused
    from ..knowledge_graph import knowledge_graph_notice
    from ..miner import status
    from ..redact_gates import off_notice, output_off_notice, problem_notice

    palace_path = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    try:
        status(palace_path=palace_path)
    except Refused:
        _print_network(palace_path)  # the user looks here for the reason
        raise
    notice = knowledge_graph_notice(palace_path, explicit=bool(args.palace))
    if notice:
        print(f"\n  Note: {notice}")
    for redaction in (off_notice() or problem_notice(), output_off_notice()):
        if redaction:
            print(f"\n  Note: {redaction}")
    from ..personal import status as personal_status

    listed, note = personal_status.line(palace_path), personal_status.note(palace_path)
    for text in (listed, personal_status.rules_line(), note and f"Note: {note}"):
        if text:
            print(f"\n  {text}")
    if os.path.isdir(palace_path):
        from ..logsync import kept_back_line, refusals_line
        from ..privacy_check import last_scan

        print(f"\n  {last_scan.line(palace_path)}")
        for sync in (refusals_line(palace_path), kept_back_line(palace_path)):
            if sync:
                print(f"\n  {sync}")
    _print_network(palace_path)
    print(f"\n  {_freed_memory.status_line()}")
    _print_what_is_left_out(MempalaceConfig())


def _print_network(palace_path: str) -> None:
    """The network settings and where they lead, and which copy of MemPalace keeps them."""
    from .. import _other_copies, egress_notices

    print()
    for line in egress_notices.status_lines(palace_path):
        print(f"  {line}")
    print()
    for line in _other_copies.lines(agent=_run_by_an_agent()):
        print(f"  {line}")


def _print_what_is_left_out(config) -> None:
    """``convo.capture``, and for each entry of ``exclude_projects`` how many files of sessions on
    this machine it keeps out. An entry is needed as long as there are any: without it the next
    mine stores them."""
    from ..exclusion import ExcludeProjectsInvalid, files_by_folder

    print(f"\n  {config.convo_capture.line}")
    try:
        folders = config.exclude_projects.folders
    except ExcludeProjectsInvalid as exc:
        print(f"\n  Note: {exc}: nothing is stored until that is fixed.")
        return
    if not folders:
        return
    print("\n  Projects in exclude_projects, and the files of their sessions here:", flush=True)
    files = _session_files()
    # A process takes longer to start than a few files to read.
    jobs = max(1, (os.cpu_count() or 2) // 2) if len(files) > 50 else 1
    # What an agent reads goes to its provider, so it gets no name.
    agent = _run_by_an_agent()
    names = [f"entry {n}" if agent else folder for n, folder in enumerate(folders, 1)]
    width = max(map(len, names))
    for name, count in zip(names, files_by_folder(folders, files, jobs)):
        said = f"{count:,}" if count else "none: a wrong folder, or nothing is left to keep out"
        print(f"    {name:<{width}}  {said}")


def _session_files() -> list:
    """The files a mine would take from the folders where agents keep their sessions."""
    import contextlib
    import io

    from ..capture import session_folders
    from ..convo_miner import scan_convos

    with contextlib.redirect_stderr(io.StringIO()):  # what it skips is news for a mine only
        return [file for folder in session_folders() for file in scan_convos(str(folder))]
