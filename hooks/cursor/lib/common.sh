# shellcheck shell=bash
# MEMPALACE CURSOR HOOK — shared helpers
#
# Sourced by the three Cursor hooks (stop / preCompact / sessionStart).
# Mirrors the conventions of the existing Claude Code hook scripts
# (hooks/mempal_save_hook.sh, hooks/mempal_precompact_hook.sh) so a
# user who already debugs one knows how to debug the other:
#
#   * STATE_DIR layout under ~/.mempalace/hook_state/
#   * MEMPAL_PYTHON resolution order (override → $PATH → bare python3)
#   * MEMPALACE_HOOKS_AUTO_SAVE=false kill switch (config.json fallback)
#   * sentinel-guarded Python parser via `sed -n 'Np'` (bash 3.2 safe)
#   * fail-open on internal errors: emit `{}` and log, never crash the
#     hook host
#
# Cursor-specific additions on top of that contract:
#
#   * MEMPAL_DISABLE_HOOK=1 as an additional kill-switch alias
#   * MEMPAL_STATE_DIR env override for the state directory
#   * conversation_id (Cursor's stable per-conversation ID) replaces
#     Claude Code's session_id in the counter file names — Cursor `stop`
#     events do not carry a session_id, only conversation_id
#   * loop_count is the loop-prevention signal in place of Claude Code's
#     stop_hook_active flag (Cursor docs, "stop" event)
#
# This file is sourced, not executed, so it intentionally has no
# shebang. The `# shellcheck shell=bash` directive above tells
# shellcheck to treat it as bash when run standalone.

# ── State directory + log path ────────────────────────────────────────
#
# Honour MEMPAL_STATE_DIR (additive override introduced for Cursor)
# while keeping the default identical to the Claude Code hooks so a
# user running both keeps a single state directory.
MEMPAL_STATE_DIR="${MEMPAL_STATE_DIR:-$HOME/.mempalace/hook_state}"
mkdir -p "$MEMPAL_STATE_DIR" 2>/dev/null
MEMPAL_CURSOR_LOG="$MEMPAL_STATE_DIR/cursor_hook.log"

# Run mempalace with $MEMPAL_PYTHON when it can import it, else with the
# installed CLI. MEMPAL_PYTHON is documented as the interpreter that parses
# Cursor's input, so it may not have MemPalace installed. Same order as
# hooks/mempal_hook_run.sh.
mempal_python_has_mempalace() {
    [ -n "${MEMPAL_PYTHON:-}" ] && "$MEMPAL_PYTHON" -c 'import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import mempalace' </dev/null >/dev/null 2>&1
}

mempal_has_mempalace() {
    mempal_python_has_mempalace || command -v mempalace >/dev/null 2>&1
}

mempal_run_mempalace() {
    if mempal_python_has_mempalace; then
        "$MEMPAL_PYTHON" -c 'import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import runpy
runpy.run_module("mempalace", run_name="__main__", alter_sys=True)' "$@"
    else
        mempalace "$@"
    fi
}

mempal_cursor_mine() {
    mempal_run_mempalace mine --hook-routing "$@"
}

# ── Python interpreter resolution ─────────────────────────────────────
#
# Same contract as the Claude Code hooks:
#   1. $MEMPAL_PYTHON        — explicit user override (absolute path)
#   2. $(command -v python3) — first python3 on the hook's PATH
#   3. bare "python3"        — last-resort fallback
mempal_resolve_python() {
    local p="${MEMPAL_PYTHON:-}"
    if [ -n "$p" ] && [ -x "$p" ]; then
        printf '%s' "$p"
        return 0
    fi
    p="$(command -v python3 2>/dev/null || true)"
    if [ -n "$p" ]; then
        printf '%s' "$p"
        return 0
    fi
    printf '%s' "python3"
}
MEMPAL_PYTHON_BIN="$(mempal_resolve_python)"

# ── Running Python from an untrusted workspace ────────────────────────
#
# Cursor starts the hooks in the user's workspace, which may be a
# repository the user has only just cloned. `python -c` puts that
# directory first on sys.path, so a workspace `json.py` would run
# instead of the standard library, as the user, on every hook fire.
# PYTHONSAFEPATH stops that on Python 3.11+ for every interpreter the
# hooks start, the `mempalace` CLI included. Python 3.10 ignores the
# variable, so every `-c` helper in these hooks also starts by dropping
# the empty sys.path entry before its first other import. The working
# directory itself stays put. Same guard as hooks/mempal_hook_run.sh
# and hooks/antigravity/lib/common.sh.
export PYTHONSAFEPATH=1

# ── Logging ───────────────────────────────────────────────────────────
#
# Lines are `[ISO8601Z] [event=...] [conv=...] message`. ISO8601 keeps
# the format greppable across timezones (the Claude Code log uses
# %H:%M:%S which loses the date — we improve on that here without
# changing the existing log file).
mempal_log() {
    local event="${1:-?}"
    local conv="${2:-unknown}"
    local msg="${3:-}"
    local ts
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '[%s] [event=%s] [conv=%s] %s\n' "$ts" "$event" "$conv" "$msg" \
        >> "$MEMPAL_CURSOR_LOG" 2>/dev/null
}

# ── Config ────────────────────────────────────────────────────────────

# Expand a leading "~" the way Path.expanduser() does for the current user.
mempal_expand_home() {
    case "$1" in
        "~") printf '%s\n' "$HOME" ;;
        "~/"*) printf '%s\n' "$HOME/${1#"~/"}" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

mempal_holds_settings() {
    [ -f "$1/config.json" ] || [ -f "$1/people_map.json" ] \
        || mempal_behind_broken_link "$1/config.json" \
        || mempal_behind_broken_link "$1/people_map.json"
}

# Whether $1 is missing because it, or a folder on the way to it, is a
# symlink that leads nowhere, as to a disk that is not connected.
mempal_behind_broken_link() {
    local part="$1"
    until [ -e "$part" ] || [ -L "$part" ]; do
        case "$part" in
            */*) part="${part%/*}" ;;
            *) return 1 ;;
        esac
    done
    [ ! -e "$part" ]
}

# Print the config directory, resolved as mempalace.paths.config_dir does;
# hooks/antigravity/lib/common.sh has the same functions.
mempal_config_dir() {
    case "${MEMPALACE_CONFIG_DIR:-}" in
        *[![:space:]]*)
            mempal_expand_home "$MEMPALACE_CONFIG_DIR"
            return
            ;;
    esac
    local legacy="$HOME/.mempalace"
    if mempal_holds_settings "$legacy"; then
        printf '%s\n' "$legacy"
        return
    fi
    local xdg
    xdg="$(mempal_expand_home "${XDG_CONFIG_HOME:-}")"
    case "$xdg" in
        /*|[A-Za-z]:[\\/]*) xdg="$xdg/mempalace" ;;
        *) xdg="$HOME/.config/mempalace" ;;
    esac
    if [ -f "$legacy/palace/chroma.sqlite3" ] && ! mempal_holds_settings "$xdg" \
        && [ ! -f "$xdg/redaction.key" ] && [ ! -f "$xdg/personal.json" ]; then
        printf '%s\n' "$legacy"
        return
    fi
    printf '%s\n' "$xdg"
}

# True when config.json has "hooks": {"$1": false}. What the hooks read there
# is on by default, so a config that cannot be read means on.
mempal_hook_setting_is_off() {
    local cfg
    cfg="$(mempal_config_dir)/config.json"
    [ -f "$cfg" ] || return 1
    # Use python -c '...' with the config path as argv[1] rather
    # than a heredoc. A heredoc body that contains parens inside a
    # $(...) command substitution trips the bash 3.2.57 parser
    # bug (macOS /bin/bash default) — gh-PR review caught this.
    # The -c form is also consistent with mempal_parse_stdin below.
    [ "$("$MEMPAL_PYTHON_BIN" -c '
import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import json
try:
    with open(sys.argv[1]) as f:
        cfg = json.load(f)
    print(str(cfg.get("hooks", {}).get(sys.argv[2], True)).lower())
except Exception:
    print("true")
' "$cfg" "$1" 2>/dev/null)" = "false" ]
}

# ── Kill switch ───────────────────────────────────────────────────────
#
# Disabled if ANY of:
#   * MEMPAL_DISABLE_HOOK is a truthy string (Cursor-prompt addition)
#   * MEMPALACE_HOOKS_AUTO_SAVE is false/0/no (Claude Code convention)
#   * config.json has hooks.auto_save == false
#
# Returns 0 (true in shell) when disabled, 1 when enabled.
mempal_is_disabled() {
    case "${MEMPAL_DISABLE_HOOK:-}" in
        1|true|yes|on) return 0 ;;
    esac
    case "${MEMPALACE_HOOKS_AUTO_SAVE:-}" in
        false|0|no|off) return 0 ;;
    esac
    mempal_hook_setting_is_off auto_save
}

# ── Excluded projects ─────────────────────────────────────────────────
#
# Nothing is saved of a project in `exclude_projects` in config.json. The
# folders of a session are compared in Python, so this hands the hook's
# stdin ($1) to `mempalace hook excluded`. That costs a start of Python,
# so it runs only when a config names the setting: which config is the
# one in use is for Python to say, so any of them is enough to ask.
#
# With --folders as $3 it goes by the folders in stdin only. Without it the
# transcript is read too, which can take long: do that before a save.
#
# Returns 0 (true in shell) when nothing is to be saved, and says so in
# the log without the path. Only the answer "allowed" saves: a missing
# program, a setting that cannot be read or any other answer does not.
mempal_in_excluded_project() {
    local input="${1:-}" event="${2:-?}" how="${3:-}" cfg named="" answer=""
    for cfg in "${MEMPALACE_CONFIG_DIR:-}/config.json" \
        "$HOME/.mempalace/config.json" \
        "${XDG_CONFIG_HOME:-$HOME/.config}/mempalace/config.json" \
        "$HOME/.config/mempalace/config.json"; do
        cfg="${cfg/#\~/$HOME}"
        [ -f "$cfg" ] || continue
        # 1 is "not in there"; anything else is a match or a file grep cannot read.
        grep -q 'exclude_projects' "$cfg" 2>/dev/null
        [ $? -eq 1 ] || named="1"
    done
    [ -n "$named" ] || return 1
    answer="$(printf '%s' "$input" | mempal_run_mempalace hook excluded ${how:+"$how"} 2>/dev/null)"
    case "$answer" in
        allowed) return 1 ;;
        excluded)
            mempal_log "$event" "$MEMPAL_CONV_ID" "excluded project; nothing saved"
            ;;
        *)
            mempal_log "$event" "$MEMPAL_CONV_ID" \
                "WARN: exclude_projects could not be checked; nothing saved. Is mempalace on PATH, and is the setting a list of folders?"
            ;;
    esac
    return 0
}

# ── Stdin parser ──────────────────────────────────────────────────────
#
# Reads Cursor's hook JSON from $1 and exports:
#   MEMPAL_CONV_ID    — conversation_id, falls back to "unknown"
#   MEMPAL_LOOP_COUNT — integer (0 if absent / non-numeric)
#   MEMPAL_TRANSCRIPT — transcript_path, may be empty
#   MEMPAL_WORKSPACE  — first workspace_roots entry, falls back to
#                       CURSOR_PROJECT_DIR env var, then $PWD
#   MEMPAL_TRIGGER    — preCompact trigger ("auto" | "manual"), empty otherwise
#   MEMPAL_STATUS     — stop status ("completed" | "aborted" | "error"),
#                       empty otherwise
#   MEMPAL_PARSE_OK   — "1" if parser ran cleanly, "0" otherwise
#
# Uses the same sentinel + `sed -n 'Np'` extraction as the Claude Code
# hooks for bash 3.2 compatibility (mapfile/readarray are unavailable
# on macOS /bin/bash 3.2.57). Each line of output is
# pre-sanitised by the Python side to a shell-safe character set.
mempal_parse_stdin() {
    local input="${1:-}"
    local parsed
    # We invoke Python via -c with a single-quoted multi-line string
    # rather than ``python3 - <<'PYEOF'`` because the heredoc form
    # would shadow Python's stdin with the heredoc body, leaving
    # ``json.load(sys.stdin)`` to read nothing and silently fail. The
    # parser body deliberately uses only double-quoted Python strings
    # so the surrounding bash single-quote is safe verbatim. Identifier
    # and enum tokens use safe_str, while filesystem paths strip ASCII
    # control characters via safe_path so newlines cannot shift line
    # offsets and spaces / Windows separators / Unicode names survive.
    parsed="$(
        umask 077
        printf '%s' "$input" | PYTHONSAFEPATH=1 "$MEMPAL_PYTHON_BIN" -c '
import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import json, re

def safe_str(value):
    return re.sub(r"[^a-zA-Z0-9_/.\-~]", "", str(value or ""))

def safe_path(value):
    return "".join(
        c for c in str(value or "")
        if ord(c) >= 32 and ord(c) != 127 and not (0xD800 <= ord(c) <= 0xDFFF)
    )

def safe_int(value):
    try:
        return str(int(value))
    except (TypeError, ValueError):
        return "0"

try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
if not isinstance(data, dict):
    sys.exit(1)

conv = safe_str(data.get("conversation_id") or data.get("session_id"))
loop_count = safe_int(data.get("loop_count", 0))
transcript = safe_path(data.get("transcript_path", ""))
trigger = safe_str(data.get("trigger", ""))
status = safe_str(data.get("status", ""))

roots = data.get("workspace_roots") or []
workspace = ""
if isinstance(roots, list) and roots:
    workspace = safe_path(roots[0])

print("__MEMPAL_PARSE_OK__")
print(conv)
print(loop_count)
print(transcript)
print(workspace)
print(trigger)
print(status)
' 2>"$MEMPAL_STATE_DIR/cursor_last_python_err.log"
    )"

    # Drop empty stderr capture on success; lock it to 0600 on failure
    # (mirrors the privacy contract in the Claude Code hooks — the
    # traceback can echo back transcript_path / home layout).
    if [ -s "$MEMPAL_STATE_DIR/cursor_last_python_err.log" ]; then
        chmod 600 "$MEMPAL_STATE_DIR/cursor_last_python_err.log" 2>/dev/null
    else
        rm -f "$MEMPAL_STATE_DIR/cursor_last_python_err.log" 2>/dev/null
    fi

    local marker
    marker="$(printf '%s\n' "$parsed" | sed -n '1p')"
    if [ "$marker" = "__MEMPAL_PARSE_OK__" ]; then
        MEMPAL_PARSE_OK="1"
        MEMPAL_CONV_ID="$(printf '%s\n' "$parsed" | sed -n '2p')"
        MEMPAL_LOOP_COUNT="$(printf '%s\n' "$parsed" | sed -n '3p')"
        MEMPAL_TRANSCRIPT="$(printf '%s\n' "$parsed" | sed -n '4p')"
        MEMPAL_WORKSPACE="$(printf '%s\n' "$parsed" | sed -n '5p')"
        MEMPAL_TRIGGER="$(printf '%s\n' "$parsed" | sed -n '6p')"
        MEMPAL_STATUS="$(printf '%s\n' "$parsed" | sed -n '7p')"
    else
        MEMPAL_PARSE_OK="0"
        MEMPAL_CONV_ID=""
        MEMPAL_LOOP_COUNT="0"
        MEMPAL_TRANSCRIPT=""
        MEMPAL_WORKSPACE=""
        MEMPAL_TRIGGER=""
        MEMPAL_STATUS=""
    fi

    # Defaults and environment fallbacks. The Cursor docs guarantee
    # CURSOR_TRANSCRIPT_PATH and CURSOR_PROJECT_DIR env vars are set
    # for every hook execution; if JSON parsing failed for any reason
    # (sentinel missing, malformed payload, missing interpreter) we
    # still have a usable workspace.
    MEMPAL_CONV_ID="${MEMPAL_CONV_ID:-unknown}"
    case "$MEMPAL_LOOP_COUNT" in
        ''|*[!0-9]*) MEMPAL_LOOP_COUNT="0" ;;
    esac
    if [ -z "$MEMPAL_TRANSCRIPT" ] && [ -n "${CURSOR_TRANSCRIPT_PATH:-}" ]; then
        MEMPAL_TRANSCRIPT="${CURSOR_TRANSCRIPT_PATH}"
    fi
    if [ -z "$MEMPAL_WORKSPACE" ]; then
        if [ -n "${CURSOR_PROJECT_DIR:-}" ]; then
            MEMPAL_WORKSPACE="${CURSOR_PROJECT_DIR}"
        elif [ -n "${CLAUDE_PROJECT_DIR:-}" ]; then
            MEMPAL_WORKSPACE="${CLAUDE_PROJECT_DIR}"
        else
            MEMPAL_WORKSPACE="${PWD:-/}"
        fi
    fi

    # Expand a leading ~ in the transcript path so downstream
    # ``[ -f "$path" ]`` checks resolve correctly.
    case "$MEMPAL_TRANSCRIPT" in
        '~/'*) MEMPAL_TRANSCRIPT="$HOME/${MEMPAL_TRANSCRIPT#\~/}" ;;
    esac
}

# ── Defense-in-depth: dump unparseable stdin ──────────────────────────
#
# Same shape as the Claude Code hooks' last_input.log: bounded to 4096
# bytes, overwritten (never appended) so a misconfiguration loop cannot
# grow disk usage, 0600 perms because the dump mirrors the raw hook
# payload (transcript_path reveals the user's home + project layout).
mempal_dump_bad_input() {
    local input="${1:-}"
    if [ -z "$input" ]; then
        return 0
    fi
    mempal_log "${2:-?}" "${MEMPAL_CONV_ID:-unknown}" \
        "WARN: input parse failed (sentinel missing); see $MEMPAL_STATE_DIR/cursor_last_input.log + cursor_last_python_err.log"
    (
        umask 077
        printf '%s' "$input" | head -c 4096 > "$MEMPAL_STATE_DIR/cursor_last_input.log"
    )
    chmod 600 "$MEMPAL_STATE_DIR/cursor_last_input.log" 2>/dev/null
}

# ── Counter helpers ───────────────────────────────────────────────────
#
# One counter file per conversation_id. Atomic write via temp file
# inside the same directory (rename is atomic on POSIX) so concurrent
# hook invocations cannot half-write the file. Read tolerates a
# corrupted or empty file by returning 0, never crashing.
_mempal_counter_path() {
    local conv="${1:-unknown}"
    # Sanitise the conv id one more time: it has already been through
    # the Python sanitiser, but be defensive in case a caller passes a
    # raw string. Strip any character outside [a-zA-Z0-9_.-].
    local safe_conv
    safe_conv="$(printf '%s' "$conv" | tr -cd 'a-zA-Z0-9_.-')"
    if [ -z "$safe_conv" ]; then
        safe_conv="unknown"
    fi
    printf '%s/cursor_%s.count' "$MEMPAL_STATE_DIR" "$safe_conv"
}

mempal_read_counter() {
    local path="$1"
    if [ ! -f "$path" ]; then
        printf '0'
        return 0
    fi
    local raw
    raw="$(cat "$path" 2>/dev/null)"
    case "$raw" in
        ''|*[!0-9]*) printf '0' ;;
        *) printf '%s' "$raw" ;;
    esac
}

mempal_write_counter_atomic() {
    local path="$1"
    local value="$2"
    case "$value" in
        ''|*[!0-9]*) value="0" ;;
    esac
    local tmp="${path}.tmp.$$"
    printf '%s' "$value" > "$tmp" 2>/dev/null || return 1
    mv "$tmp" "$path" 2>/dev/null || {
        rm -f "$tmp" 2>/dev/null
        return 1
    }
}

# ── Pending-save marker ───────────────────────────────────────────────
#
# Dropped by the preCompact hook (which cannot itself emit a
# followup_message — Cursor's preCompact is observational-only) and
# consumed by the next stop invocation, which then saves whatever the
# counter says, and asks the agent if it is to be asked at all.
_mempal_pending_path() {
    local conv="${1:-unknown}"
    local safe_conv
    safe_conv="$(printf '%s' "$conv" | tr -cd 'a-zA-Z0-9_.-')"
    if [ -z "$safe_conv" ]; then
        safe_conv="unknown"
    fi
    printf '%s/cursor_%s.pending' "$MEMPAL_STATE_DIR" "$safe_conv"
}

mempal_set_pending() {
    local conv="${1:-unknown}"
    local path
    path="$(_mempal_pending_path "$conv")"
    : > "$path" 2>/dev/null || return 1
    chmod 600 "$path" 2>/dev/null
}

mempal_consume_pending() {
    local conv="${1:-unknown}"
    local path
    path="$(_mempal_pending_path "$conv")"
    if [ -f "$path" ]; then
        rm -f "$path" 2>/dev/null
        return 0
    fi
    return 1
}

# ── State-file TTL ────────────────────────────────────────────────────
#
# Per-conversation state artifacts (cursor_<conv>.count, .pending and
# .unsaved) accumulate one set per conversation and are never otherwise
# removed, so they would grow without bound. Reads
# MEMPAL_STATE_TTL_DAYS (default 30), validated
# digits-only and leading-zero-stripped (mirrors the SAVE_INTERVAL
# sanitiser) so `find -mtime` never sees a bad or octal token. Empty or
# non-numeric floors to 30; a value of 0 means "sweep everything older
# than today".
mempal_state_ttl_days() {
    local raw="${MEMPAL_STATE_TTL_DAYS:-30}"
    case "$raw" in
        ''|*[!0-9]*) printf '30'; return 0 ;;
    esac
    while [ "${raw}" != "${raw#0}" ] && [ "${#raw}" -gt 1 ]; do
        raw="${raw#0}"
    done
    printf '%s' "$raw"
}

# ── Stale state GC ────────────────────────────────────────────────────
#
# Opportunistic sweep of per-conversation Cursor state older than the
# TTL. Throttled to at most once per 24h via the cursor_last_sweep
# marker, so it costs a single mtime comparison on the vast majority of
# fires. When it does run, a `find` pass for each removes the stale
# counter files and markers.
#
# The globs are Cursor-specific and suffix-anchored (cursor_*.count,
# cursor_*.pending, cursor_*.unsaved), so the shared logs (cursor_hook.log,
# cursor_last_input.log, cursor_last_python_err.log), the
# cursor_last_sweep marker itself, and any antigravity_*/Claude state
# sharing the same directory are never touched. BSD find (macOS default)
# and GNU find both accept -maxdepth, -mtime +N, and -exec ... +.
#
# Fail-open: every step is best-effort; a missing state dir, a find that
# errors, or a permission problem must never abort the caller.
mempal_gc_stale_state() {
    [ -d "$MEMPAL_STATE_DIR" ] || return 0

    local marker="$MEMPAL_STATE_DIR/cursor_last_sweep"
    if [ -f "$marker" ]; then
        local mtime now
        if mtime=$("$MEMPAL_PYTHON_BIN" -c 'import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import os
print(int(os.path.getmtime(sys.argv[1])))' "$marker" 2>/dev/null) \
           && now=$(date '+%s' 2>/dev/null) \
           && [ -n "$mtime" ] \
           && [ "$((now - mtime))" -lt 86400 ]; then
            return 0
        fi
    fi
    # Touch the marker first so a crash mid-sweep still throttles the
    # next fire (better to skip a sweep than to hammer the disk).
    : > "$marker" 2>/dev/null

    local ttl
    ttl=$(mempal_state_ttl_days)

    find "$MEMPAL_STATE_DIR" -maxdepth 1 -type f \
        -name 'cursor_*.count' -mtime +"$ttl" \
        -exec rm -f {} + 2>/dev/null
    find "$MEMPAL_STATE_DIR" -maxdepth 1 -type f \
        -name 'cursor_*.pending' -mtime +"$ttl" \
        -exec rm -f {} + 2>/dev/null
    find "$MEMPAL_STATE_DIR" -maxdepth 1 -type f \
        -name 'cursor_*.unsaved' -mtime +"$ttl" \
        -exec rm -f {} + 2>/dev/null

    return 0
}

# ── Workspace → wing inference ────────────────────────────────────────
#
# basename(workspace_root), slugged like normalize_wing_name. Edge cases:
#   /              → "root"
#   /path/         → trailing slash stripped, then basename
#   "/foo bar/"    → "foo_bar" (spaces and hyphens become underscores)
#   ""             → "cursor_session"
#   "C:\\proj"     → "proj" (Windows-style path; basename via tr fallback)
#
# We intentionally keep this in pure bash + POSIX tools so the
# inference is identical across the hook scripts and the test suite
# can target it as a function via `bash -c 'source ...; ...'`.
mempal_infer_wing() {
    local raw="${1:-}"
    if [ -z "$raw" ]; then
        printf 'cursor_session'
        return 0
    fi
    # Strip trailing slashes and backslashes (but preserve the lone "/" case).
    while [ "$raw" != "/" ] && { [ "${raw%/}" != "$raw" ] || [ "${raw%\\}" != "$raw" ]; }; do
        raw="${raw%/}"
        raw="${raw%\\}"
    done
    if [ "$raw" = "/" ]; then
        printf 'root'
        return 0
    fi
    local base="${raw##*/}"
    # On Windows-style paths with backslashes, fall back to splitting
    # on backslash too so we don't return the whole path verbatim.
    case "$base" in
        *\\*) base="${base##*\\}" ;;
    esac
    # The same slug mempalace.config.normalize_wing_name gives, so a
    # workspace lands in the wing `mempalace mine` and the other harness
    # hooks use (tests/test_wing_slug.py pins parity). tr and sed work on
    # bytes, so a name with non-ASCII bytes asks Python itself, keeping
    # the workspace directory off sys.path as mempal_hook_run.sh does.
    local slug=""
    if printf '%s' "$base" | LC_ALL=C grep -q '[^ -~]'; then
        slug="$(PYTHONSAFEPATH=1 "$MEMPAL_PYTHON_BIN" -c 'import sys
if sys.path and sys.path[0] == "": del sys.path[0]
try:
    from mempalace.config import normalize_wing_name
    slug = normalize_wing_name(sys.argv[1])
except Exception:
    import re
    slug = sys.argv[1].lower().replace(" ", "_").replace("-", "_")
    slug = re.sub(r"[^\w.\x27]+", "_", slug)
    slug = re.sub(r"\.{2,}", ".", slug)[:120].strip("_.\x27")
sys.stdout.buffer.write(slug.encode("utf-8", "surrogateescape"))' "$base" 2>/dev/null)" || slug=""
    fi
    if [ -z "$slug" ]; then
        slug="$(printf '%s' "$base" \
            | LC_ALL=C tr 'A-Z' 'a-z' \
            | LC_ALL=C tr ' -' '__' \
            | LC_ALL=C sed -e "s/[^a-z0-9_.']\{1,\}/_/g" -e 's/\.\{2,\}/./g' \
            | cut -c1-120 \
            | LC_ALL=C sed -e "s/^[_.']*//" -e "s/[_.']*\$//")"
    fi
    base="$slug"
    if [ -z "$base" ]; then
        printf 'cursor_session'
        return 0
    fi
    printf '%s' "$base"
}

# ── Transcript path validation ────────────────────────────────────────
#
# Mirrors hooks/mempal_save_hook.sh::is_valid_transcript_path so the
# Cursor and Claude Code hooks reject the same shapes:
#   * non-empty
#   * .json or .jsonl suffix
#   * no .. traversal segments
mempal_is_valid_transcript() {
    local path="${1:-}"
    [ -n "$path" ] || return 1
    case "$path" in
        *.json|*.jsonl) ;;
        *) return 1 ;;
    esac
    case "/$path/" in
        */../*) return 1 ;;
    esac
    return 0
}

# ── Saving the conversation ───────────────────────────────────────────
#
# `mempalace mine` reads the whole transcript every time and replaces what
# it stored of it before. Cursor rewrites the file when it compacts, and a
# message that was queued may end without a `stop` of its own, so there is
# no place in the file to go on from.

# Print why the conversation cannot even be tried, or fail when it can.
mempal_nothing_to_mine() {
    if ! mempal_has_mempalace; then
        printf 'mempalace CLI not on PATH'
    elif [ -z "$MEMPAL_TRANSCRIPT" ]; then
        printf 'Cursor gave no transcript'
    elif ! mempal_is_valid_transcript "$MEMPAL_TRANSCRIPT"; then
        printf 'invalid transcript path: %s' "$MEMPAL_TRANSCRIPT"
    elif [ ! -f "$MEMPAL_TRANSCRIPT" ]; then
        printf 'no such transcript: %s' "$MEMPAL_TRANSCRIPT"
    else
        return 1
    fi
}

# The palace takes one writer at a time. These are the words of
# mempalace.palace.palace_lock for the second one.
mempal_says_busy() {
    case "$1" in
        *"wait for it to finish or stop the holder"*) return 0 ;;
    esac
    return 1
}

# There while the last mine of a conversation stored nothing of it.
_mempal_unsaved_path() {
    local counter
    counter="$(_mempal_counter_path "$1")"
    printf '%s.unsaved' "${counter%.count}"
}

# Mine the transcript, for the event $1. Returns 0 when the palace has the
# conversation, or an excluded project keeps it out, 1 when it could not be
# stored and 2 when another writer has the palace.
mempal_mine_transcript() {
    local event="$1" why="" said="" code=0 note
    note="$(_mempal_unsaved_path "$MEMPAL_CONV_ID")"
    if why="$(mempal_nothing_to_mine)"; then
        mempal_log "$event" "$MEMPAL_CONV_ID" "WARN: not stored: $why"
        return 1
    fi
    # The wing the wake hook tells the next session to search.
    said="$(mempal_cursor_mine "$MEMPAL_TRANSCRIPT" --mode convos \
        --wing "$(mempal_infer_wing "$MEMPAL_WORKSPACE")" 2>&1 </dev/null)" || code=$?
    printf '%s\n' "$said" >> "$MEMPAL_CURSOR_LOG" 2>/dev/null
    if [ "$code" -ne 0 ]; then
        mempal_says_busy "$said" && return 2
        why="mempalace mine exited with $code"
    else
        case "$said" in
            *"unknown format, not stored"*) why="unknown transcript format" ;;
            # The summary of a mine that came to its end, in this process, a
            # daemon or a hub. An exit code alone does not say that one ran.
            *"Drawers filed:"*)
                rm -f "$note" 2>/dev/null
                return 0
                ;;
            *) why="mempalace mine did not say what it stored" ;;
        esac
    fi
    ( umask 077; : > "$note" ) 2>/dev/null
    mempal_log "$event" "$MEMPAL_CONV_ID" "WARN: not stored: $why"
    return 1
}

# The same for stop number $1 of a conversation that is saved every $2, in
# the background: waits while another writer has the palace, for some ten
# minutes, unless a later stop has started a save, which reads all of this.
# The pauses differ by chance, or conversations that end together would keep
# meeting at the lock.
mempal_save_transcript() {
    local number="$1" interval="$2" pause now
    for pause in 2 4 8 15 30 60 120 240 ""; do
        mempal_mine_transcript "stop"
        [ $? -eq 2 ] || return 0
        if [ -z "$pause" ]; then
            mempal_log "stop" "$MEMPAL_CONV_ID" \
                "WARN: palace still busy; left for the next save"
            return 0
        fi
        sleep "$((pause + RANDOM % pause))"
        now="$(mempal_read_counter "$(_mempal_counter_path "$MEMPAL_CONV_ID")")"
        [ "$((now / interval))" -le "$((number / interval))" ] || return 0
    done
}

# ── Asking the agent to save ──────────────────────────────────────────
#
# When the agent is asked to file the session itself:
#   never    MEMPAL_CURSOR_SILENT=1 or MEMPAL_VERBOSE=false
#   always   MEMPAL_CURSOR_SILENT=0, MEMPAL_VERBOSE=true or
#            "hooks": {"silent_save": false} in config.json
#   unsaved  by default: only while the transcript cannot be stored
mempal_ask_mode() {
    case "${MEMPAL_CURSOR_SILENT:-}" in
        1|true|yes|on) printf 'never'; return 0 ;;
    esac
    case "${MEMPAL_VERBOSE:-}" in
        false|0|no|off) printf 'never'; return 0 ;;
        true|1|yes|on) printf 'always'; return 0 ;;
    esac
    case "${MEMPAL_CURSOR_SILENT:-}" in
        0|false|no|off) printf 'always'; return 0 ;;
    esac
    if mempal_hook_setting_is_off silent_save; then
        printf 'always'
    else
        printf 'unsaved'
    fi
}

mempal_should_ask() {
    case "$(mempal_ask_mode)" in
        always) return 0 ;;
        never) return 1 ;;
    esac
    mempal_nothing_to_mine >/dev/null || [ -f "$(_mempal_unsaved_path "$MEMPAL_CONV_ID")" ]
}

# ── JSON emit ─────────────────────────────────────────────────────────
#
# Final stdout write. Uses ``printf '%s'`` instead of ``echo`` because
# echo interprets ``-n``/``-e``/``-E`` as flags and varies in backslash
# handling between builtin and /bin/echo (xpg_echo shopt). Matches the
# Claude Code hook's documented rationale.
mempal_emit() {
    printf '%s\n' "${1:-{\}}"
}
