# Fragment of mempalace.cli — executed into the package namespace.
# `mempalace privacy check` and `scan`: what redaction does to local transcripts, and what a palace
# that is filled already holds (mempalace/privacy_check/).


def cmd_privacy(args):
    action = getattr(args, "privacy_action", None)
    if action == "check":
        return _privacy_check(args)
    if action == "scan":
        return _privacy_scan(args)
    print("usage: mempalace privacy check [DIR] [--samples FILE] [--known-secrets FILE]")
    print("       mempalace privacy scan [--ids] [--known-secrets FILE]")
    sys.exit(2)


def _privacy_scan(args):
    """Count the secrets that a palace holds. Changes no stored data, and exits with 1 when some
    of it could not be read."""
    from ..privacy_check import last_scan
    from ..privacy_check.scan import scan
    from ..privacy_check.scan_report import render
    from ..redact import SecretPatternsUnavailable, why_unavailable

    palace = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    try:
        report = scan(
            palace,
            explicit=bool(args.palace),
            ids=args.ids,
            known_secrets=[os.path.expanduser(path) for path in args.known_secrets],
            jobs=args.jobs,
        )
    except SecretPatternsUnavailable as exc:
        print(f"mempalace: {why_unavailable(exc)}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"mempalace: {exc}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        import json

        print(json.dumps(report, indent=2))
    else:
        print(render(report))
    try:
        last_scan.save(palace, report)
    except OSError as exc:
        why = type(exc).__name__
        print(f"mempalace: `mempalace status` will not show this scan ({why})", file=sys.stderr)
    if report["incomplete"]:
        sys.exit(1)


def _privacy_check(args):
    """Count what redaction would replace and what it would leave. Reads transcripts, opens no
    palace, writes nothing but the samples file it is asked for."""
    from .. import privacy_check
    from .._env import env_str
    from ..capture import claude_code_sessions
    from ..exclusion import ExcludeProjectsInvalid
    from ..privacy_check.report import render
    from ..redact import SecretPatternsUnavailable, why_unavailable

    source = os.path.expanduser(args.dir) if args.dir else claude_code_sessions()
    samples = os.path.abspath(os.path.expanduser(args.samples)) if args.samples else None
    try:
        report = privacy_check.check(
            source,
            include_subagents=args.include_subagents,
            jobs=args.jobs,
            samples=samples,
            known_secrets=[os.path.expanduser(path) for path in args.known_secrets],
        )
    except SecretPatternsUnavailable as exc:
        print(f"mempalace: {why_unavailable(exc)}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ExcludeProjectsInvalid) as exc:
        print(f"mempalace: {exc}", file=sys.stderr)
        sys.exit(1)
    if not any(report["files"].values()) and not report["not_stored"]["excluded"]:
        if samples:
            os.unlink(samples)
        print(f"mempalace: no conversation files in {source}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        import json

        print(json.dumps(report, indent=2))
        return
    # Claude Code sets CLAUDECODE in the shells it starts.
    print(render(report, source, samples=samples, agent=env_str("CLAUDECODE") is not None))
