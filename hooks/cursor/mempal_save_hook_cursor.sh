#!/bin/bash
# MEMPALACE CURSOR SAVE HOOK — Saves the conversation after every turn
#
# Cursor "stop" hook. After every agent loop ends, this hook:
#   1. Counts stop invocations per conversation_id (each stop ≈ one
#      assistant turn ≈ roughly one user message — see plan rationale).
#   2. Mines the transcript of the conversation in the background and
#      answers `{}`, so nothing shows in the chat and no token is spent.
#   3. Only if the transcript cannot be stored, or if the user wants it,
#      returns a followup_message every 15 stops telling the agent to file
#      the session into MemPalace and write a diary entry. Cursor
#      auto-submits that as the next user message.
#   4. On the next stop, loop_count > 0 so we let the agent finish
#      without re-firing — Cursor's loop_count is the equivalent of
#      Claude Code's stop_hook_active flag.
#   5. If the preCompact hook has left a `.pending` marker, saves
#      regardless of the counter and clears the marker.
#
# === WHY EVERY TURN (differs from the Claude hook) ===
#
# The Claude Code hook saves every 15 messages and once more when the
# session ends. Cursor has a sessionEnd event too, but it did not fire in
# any of the conversations it was tried with (3.36), and many conversations
# end long before 15 turns. A mine takes a second or two, in the background.
#
# === WHEN THE AGENT IS ASKED ===
#
# Cursor does not document the format of its transcripts and may change it.
# mempalace/normalize.py stores nothing of a file with a line it does not
# know, and a mine that stored nothing leaves a `.unsaved` marker. While that
# is there, or there is no transcript or no `mempalace` on PATH, the agent is
# asked to save from its context, as every install did before there was a
# reader. See mempal_ask_mode in lib/common.sh for the settings that make it
# always or never ask.
#
# Companion files in this directory:
#   * lib/common.sh                       — shared helpers (sourced)
#   * mempal_precompact_hook_cursor.sh    — preCompact event
#   * mempal_wake_hook_cursor.sh          — sessionStart event
#
# === INSTALL ===
#
# Recommended path: run `hooks/cursor/install.sh` from a cloned repo,
# which copies the scripts to ~/.mempalace/hooks/cursor/ and merges
# the wiring into your ~/.cursor/hooks.json. See hooks/cursor/README.md
# for the full walkthrough, or website/guide/cursor-hooks.md for the
# rendered version.
#
# Manual wiring (user scope: ~/.cursor/hooks.json):
#
#   {
#     "version": 1,
#     "hooks": {
#       "stop": [
#         {
#           "command": "/absolute/path/to/mempal_save_hook_cursor.sh",
#           "loop_limit": 1
#         }
#       ]
#     }
#   }
#
# The `loop_limit: 1` cap is defense-in-depth — even if our own
# loop_count check below regresses, Cursor itself will stop emitting
# our followup after one auto-iteration.
#
# === KILL SWITCHES ===
#
#   MEMPAL_DISABLE_HOOK=1          — Cursor-prompt addition
#   MEMPALACE_HOOKS_AUTO_SAVE=false — matches the Claude Code hooks
#   config.json "hooks.auto_save": false
#
# Any one of these short-circuits the hook to `{}` and exits 0. So does a
# session of a project in "exclude_projects" in config.json.

# Resolve the directory this script lives in so we can source the
# sibling lib/common.sh whether the user invoked us by absolute path,
# by relative path, or via a symlink.
_mempal_self="${BASH_SOURCE[0]:-$0}"
_mempal_dir="$(cd "$(dirname "$_mempal_self")" 2>/dev/null && pwd)"
# shellcheck source=lib/common.sh
. "$_mempal_dir/lib/common.sh"

# Every how many stops the transcript is mined, and every how many the
# agent is asked and MEMPAL_DIR is mined. MEMPAL_SAVE_INTERVAL is for both.
# Coerce empty, non-numeric, AND zero to the default. An interval of 0
# would otherwise crash bash on the modulo check below ($((NEXT % 0))
# is "division by 0"). gh-PR review caught this edge case. 10# because
# bash reads 08 as octal.
MINE_INTERVAL=0
case "${MEMPAL_SAVE_INTERVAL:-}" in
    ''|*[!0-9]*) ;;
    *) MINE_INTERVAL="$((10#$MEMPAL_SAVE_INTERVAL))" ;;
esac
ASK_INTERVAL="$MINE_INTERVAL"
if [ "$MINE_INTERVAL" -eq 0 ]; then
    MINE_INTERVAL=1
    ASK_INTERVAL=15
fi

# Optional additional project directory to mine (parity with the Claude
# Code hook's MEMPAL_DIR knob — purely additive, never an override for the
# transcript mine).
MEMPAL_DIR="${MEMPAL_DIR:-}"

# Kill switch — emit `{}` so Cursor proceeds with normal stop.
if mempal_is_disabled; then
    mempal_emit '{}'
    exit 0
fi

# Opportunistic, daily-throttled GC of stale per-conversation state.
# Placed after the kill switch so a disabled hook touches nothing.
mempal_gc_stale_state

INPUT="$(cat)"
mempal_parse_stdin "$INPUT"

if [ "$MEMPAL_PARSE_OK" != "1" ]; then
    mempal_dump_bad_input "$INPUT" "stop"
    # Fail-open: don't block the host on a parse error.
    mempal_emit '{}'
    exit 0
fi

# Before anything is logged of the workspace, counted or mined. The
# transcript is read below, where it can be mined.
if mempal_in_excluded_project "$INPUT" "stop" --folders; then
    mempal_emit '{}'
    exit 0
fi

mempal_log "stop" "$MEMPAL_CONV_ID" \
    "loop_count=$MEMPAL_LOOP_COUNT status=${MEMPAL_STATUS:-?} workspace=$MEMPAL_WORKSPACE"

# ── Loop-prevention ────────────────────────────────────────────────
#
# Cursor's loop_count indicates how many times THIS stop hook has
# already triggered an automatic followup for this conversation
# (starts at 0). If it is > 0, our own previous followup is currently
# being consumed by the agent — let it finish without re-firing.
if [ "$MEMPAL_LOOP_COUNT" -gt 0 ] 2>/dev/null; then
    mempal_log "stop" "$MEMPAL_CONV_ID" "loop_count>0; letting agent stop"
    mempal_emit '{}'
    exit 0
fi

# Constructed via Python -c (rather than a heredoc) so we can pass the
# inferred wing as argv[1] and so the JSON encoding is correct even for
# wings whose name would otherwise need shell quoting.
_mempal_build_followup() {
    "$MEMPAL_PYTHON_BIN" -c '
import sys
if sys.path and sys.path[0] == "": del sys.path[0]
import json
wing = sys.argv[1] if len(sys.argv) > 1 else "cursor_session"
msg = (
    "MemPalace save checkpoint. Call mempalace_checkpoint ONCE with: "
    "items=[{wing: " + wing + ", room: <short topic>, content: <verbatim "
    "quote>}, ...] for the key topics, decisions, and verbatim quotes from "
    "this session; and diary={agent_name: cursor-ide, wing: " + wing + ", "
    "entry: <AAAK-format summary>}. It dedups, files non-duplicates, and "
    "writes the diary in one call. Then stop."
)
print(json.dumps({"followup_message": msg}))
' "$(mempal_infer_wing "$MEMPAL_WORKSPACE")"
}

# ── Pending-save marker from preCompact ───────────────────────────
#
# preCompact cannot itself emit a followup_message (Cursor docs:
# preCompact is observational-only, output supports only user_message),
# so it drops a marker file and we consume it here. Forces a save
# regardless of the counter.
FORCED=""
if mempal_consume_pending "$MEMPAL_CONV_ID"; then
    FORCED="1"
    mempal_log "stop" "$MEMPAL_CONV_ID" \
        "consumed pending-save marker (post-compaction)"
fi

# ── Counter ───────────────────────────────────────────────────────
COUNTER_FILE="$(_mempal_counter_path "$MEMPAL_CONV_ID")"
CURRENT="$(mempal_read_counter "$COUNTER_FILE")"
NEXT=$((CURRENT + 1))
mempal_write_counter_atomic "$COUNTER_FILE" "$NEXT" || \
    mempal_log "stop" "$MEMPAL_CONV_ID" "WARN: counter write failed for $COUNTER_FILE"

mempal_log "stop" "$MEMPAL_CONV_ID" \
    "counter $CURRENT -> $NEXT (interval=$MINE_INTERVAL)"

# Trigger when we hit a multiple of the interval. Modulo arithmetic
# keeps the counter monotonically growing (no reset) so the log file
# is greppable for total turns across a conversation.
MINE_NOW="$FORCED"
ASK_NOW="$FORCED"
[ "$((NEXT % MINE_INTERVAL))" -ne 0 ] || MINE_NOW="1"
[ "$((NEXT % ASK_INTERVAL))" -ne 0 ] || ASK_NOW="1"

if [ -z "$MINE_NOW" ]; then
    mempal_emit '{}'
    exit 0
fi

mempal_log "stop" "$MEMPAL_CONV_ID" "TRIGGERING SAVE at counter=$NEXT"

# Before the mine below starts: it takes the marker of the last one away.
ASK=""
if [ -n "$ASK_NOW" ] && mempal_should_ask; then
    # Not of a session that went into an excluded project.
    if mempal_in_excluded_project "$INPUT" "stop"; then
        mempal_emit '{}'
        exit 0
    fi
    ASK="1"
fi

# ── Background mine ───────────────────────────────────────────────
#
# Two independent targets:
#   1. transcript_path → --mode convos
#   2. MEMPAL_DIR (user-configured project) → --mode projects
#
# One after the other, because the palace refuses a second writer. The
# whole subshell is cut off from the hook's stdin, stdout and stderr:
# Cursor reads the answer until the last process that holds it is gone.
# The transcript is searched for excluded projects here, where nobody
# waits for it, unless that was done above.
(
    if [ -z "$ASK" ] && mempal_in_excluded_project "$INPUT" "stop"; then
        exit 0
    fi
    mempal_save_transcript "$NEXT" "$MINE_INTERVAL"
    if [ -n "$ASK_NOW" ] && [ -n "$MEMPAL_DIR" ] && [ -d "$MEMPAL_DIR" ] \
        && command -v mempalace >/dev/null 2>&1; then
        mempalace mine "$MEMPAL_DIR" --mode projects >> "$MEMPAL_CURSOR_LOG" 2>&1
    fi
) </dev/null >/dev/null 2>&1 &

if [ -n "$ASK" ]; then
    mempal_log "stop" "$MEMPAL_CONV_ID" "asking the agent to save"
    _mempal_build_followup
else
    mempal_emit '{}'
fi
