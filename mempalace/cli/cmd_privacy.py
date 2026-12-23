# Fragment of mempalace.cli — executed into the package namespace.
# `mempalace privacy check`: what redaction does to local transcripts (mempalace/privacy_check/).


def _claude_code_transcripts() -> str:
    """Where Claude Code keeps its sessions: under CLAUDE_CONFIG_DIR, or ~/.claude."""
    from .._env import env_str

    root = env_str("CLAUDE_CONFIG_DIR") or os.path.join("~", ".claude")
    return os.path.join(os.path.expanduser(root), "projects")


def cmd_privacy(args):
    """Count what redaction would replace and what it would leave. Reads transcripts, opens no
    palace, writes nothing but the samples file it is asked for."""
    if getattr(args, "privacy_action", None) != "check":
        print("usage: mempalace privacy check [DIR] [--samples FILE] [--known-secrets FILE]")
        sys.exit(2)
    from .. import privacy_check
    from .._env import env_str
    from ..privacy_check.report import render
    from ..redact import SecretPatternsUnavailable, why_unavailable

    source = os.path.expanduser(args.dir) if args.dir else _claude_code_transcripts()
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
    except OSError as exc:
        print(f"mempalace: {exc}", file=sys.stderr)
        sys.exit(1)
    if not report["files"]["read"] and not report["files"]["failed"]:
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
