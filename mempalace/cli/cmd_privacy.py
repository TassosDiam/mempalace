# Fragment of mempalace.cli — executed into the package namespace.
# `mempalace privacy check`: what redaction does to local transcripts (mempalace/privacy_check/).


def cmd_privacy(args):
    """Count what redaction would replace and what it would leave. Reads transcripts, opens no
    palace, writes nothing but the samples file it is asked for."""
    if getattr(args, "privacy_action", None) != "check":
        print("usage: mempalace privacy check [DIR] [--samples FILE] [--known-secrets FILE]")
        sys.exit(2)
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
