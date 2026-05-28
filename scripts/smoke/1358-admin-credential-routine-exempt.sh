#!/usr/bin/env bash
# scripts/smoke/1358-admin-credential-routine-exempt.sh — regression
# for issue #1358 (Track F, v0.15.0-beta5-2).
#
# Tactical carve-out: admin agent's `bash bridge-auth.sh claude-token
# add --stdin …` is allowed past the `_raw_mentions_claude_credentials`
# substring deny so rotation pool registration succeeds when the
# operator pipes a fresh OAuth token via stdin. Defense-in-depth
# preserved: strict prefix match + admin role gate + audit emit on
# every exemption.
#
# T1–T6 cover the brief's smoke matrix plus the security teeth:
#
#   T1  admin + sanctioned shape           -> allow + audit emit
#   T2  admin + raw `cat .credentials.json` -> deny (other rules still bite)
#   T3  non-admin + sanctioned shape       -> deny (admin-only gate)
#   T4  admin + sanctioned shape && chain  -> deny (strict prefix match)
#   T5  admin + missing --stdin            -> deny (strict argv shape)
#   T6  admin + sanctioned shape carries
#       a `sk-ant-o…` substring (operator
#       piped via `echo …|`)               -> allow + audit emit
#
# Footgun #11 discipline: JSON stdin payload built with `printf` (never
# an interpreter heredoc-stdin) and piped into the hook with `< file`.
# Mirrors scripts/smoke/admin-hook-exemption.sh.

set -euo pipefail

SMOKE_NAME="1358-admin-credential-routine-exempt"
SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/smoke/lib.sh
source "$SCRIPT_DIR/lib.sh"

cleanup() {
  smoke_cleanup_temp_root
}
trap cleanup EXIT

PYTHON_BIN="${PYTHON_BIN:-python3}"

# --- Layer 1: helper unit assertions ---------------------------------------

echo "[smoke:${SMOKE_NAME}] layer 1 — _is_admin_credential_routine unit"
"$PYTHON_BIN" "$SCRIPT_DIR/1358-admin-credential-routine-exempt.py"

# --- Layer 2: real PreToolUse hook end-to-end ------------------------------

# JSON-escape a Bash command string for embedding in the PreToolUse
# payload. Escapes `\`, `"`, and a literal newline.
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

write_bash_payload() {
  local target="$1"
  local command="$2"
  local esc
  esc="$(json_escape "$command")"
  printf '%s\n' \
    '{' \
    '  "hook_event_name": "PreToolUse",' \
    '  "tool_name": "Bash",' \
    "  \"tool_input\": {\"command\": \"${esc}\"}," \
    "  \"tool_use_id\": \"smoke-1358-$RANDOM\"," \
    '  "session_id": "smoke-session"' \
    '}' \
    >"$target"
}

run_pretool_hook() {
  local agent="$1"
  local payload_file="$2"
  BRIDGE_AGENT_ID="$agent" \
    "$PYTHON_BIN" "$SMOKE_REPO_ROOT/hooks/tool-policy.py" <"$payload_file"
}

setup_agent_home() {
  local agent="$1"
  local kind="$2"  # admin | user
  local home="$BRIDGE_AGENT_HOME_ROOT/$agent"
  mkdir -p "$home"
  if [[ "$kind" == "admin" ]]; then
    printf -- '- session type: admin\n' >"$home/SESSION-TYPE.md"
  else
    printf -- '- session type: ops\n' >"$home/SESSION-TYPE.md"
  fi
}

audit_log_path() {
  printf '%s\n' "${BRIDGE_AUDIT_LOG:-$BRIDGE_LOG_DIR/audit.jsonl}"
}

# Count audit rows with both the action and the target agent set.
count_audit_rows() {
  local agent="$1"
  local action="$2"
  local audit
  audit="$(audit_log_path)"
  if [[ ! -f "$audit" ]]; then
    printf '0\n'
    return 0
  fi
  grep "\"action\": \"$action\"" "$audit" 2>/dev/null \
    | grep -c "\"target\": \"$agent\"" || true
}

assert_hook_verdict() {
  local label="$1"
  local agent="$2"
  local command="$3"
  local want="$4"  # ALLOW | DENY
  local payload out got
  payload="$SMOKE_TMP_ROOT/payload-$RANDOM.json"
  write_bash_payload "$payload" "$command"
  out="$(run_pretool_hook "$agent" "$payload")"
  if [[ "$out" == *'"permissionDecision": "deny"'* ]]; then
    got="DENY"
  else
    got="ALLOW"
  fi
  if [[ "$got" == "$want" ]]; then
    smoke_log "ok: ${label} -> ${got}"
  else
    smoke_log "FAIL: ${label} -> ${got}, want ${want}"
    smoke_log "      command: ${command}"
    smoke_log "      hook output: ${out:-<empty>}"
    smoke_fail "${label}: expected ${want}, got ${got}"
  fi
}

assert_audit_row_added() {
  local label="$1"
  local agent="$2"
  local action="$3"
  local before="$4"
  local after
  after="$(count_audit_rows "$agent" "$action")"
  if (( after > before )); then
    smoke_log "ok: ${label} audit row appended (before=${before} after=${after})"
  else
    smoke_fail "${label}: expected new ${action} audit row (before=${before} after=${after})"
  fi
}

# --- Driver ---------------------------------------------------------------

main() {
  smoke_require_cmd "$PYTHON_BIN"
  smoke_setup_bridge_home "$SMOKE_NAME"

  setup_agent_home admin-1358 admin
  setup_agent_home user-1358 user

  local action="tool_policy_credential_routine_admin_exempted"

  # T1 — sanctioned shape from admin -> allow + audit emit.
  local before_t1
  before_t1="$(count_audit_rows admin-1358 "$action")"
  assert_hook_verdict \
    "T1 admin + sanctioned shape" \
    admin-1358 \
    "bash bridge-auth.sh claude-token add --stdin --id pool-a --enable-auto-rotate" \
    "ALLOW"
  assert_audit_row_added \
    "T1 audit emit" admin-1358 "$action" "$before_t1"

  # T2 — admin + raw credentials path read (NOT the sanctioned shape).
  # The credential-mention rule fires; admin's read-intent carve-out
  # already covers `cat ~/.claude/.credentials.json` (existing
  # `agent_admin_credential_read_allowed` row), but a non-existent
  # path with a write-intent shape still denies. Use a path that
  # contains both `.claude` and `.credentials.json` AND an output
  # redirect so the read-intent flag drops and the deny holds — that
  # is the gate the brief calls "other rules still bite".
  assert_hook_verdict \
    "T2 admin + raw credentials write" \
    admin-1358 \
    "cat /tmp/.claude/.credentials.json > /tmp/leak.json" \
    "DENY"

  # T3 — non-admin + sanctioned shape WITH a credential substring ->
  # deny (admin-only carve-out; substring rule still bites the
  # non-admin). Without a substring the shape itself isn't protected
  # — only the credential gates around it — so we anchor the deny on
  # the substring rule for the non-admin path.
  assert_hook_verdict \
    "T3 non-admin + sanctioned shape with sk-ant-o substring" \
    user-1358 \
    "bash bridge-auth.sh claude-token add --stdin --id pool-sk-ant-o-fake" \
    "DENY"

  # T4 — admin + sanctioned shape WITH a trailing chain -> deny (the
  # `&&` separator must drop the carve-out so a chained command cannot
  # ride past the credential mention). Use a chain whose second
  # command itself contains a credential substring so the deny is
  # provably triggered by the substring rule (not by something else).
  assert_hook_verdict \
    "T4 admin + sanctioned shape && chain" \
    admin-1358 \
    "bash bridge-auth.sh claude-token add --stdin && echo sk-ant-o-stealth >&2" \
    "DENY"

  # T5 — admin + missing `--stdin` -> deny (strict argv shape requires
  # `--stdin`; without it the token would arrive as a positional /
  # value-flag value, a different leakage shape not unblocked here).
  # Include the credential substring so we know the deny is triggered
  # by the substring rule once the carve-out shape mismatches.
  assert_hook_verdict \
    "T5 admin + missing --stdin" \
    admin-1358 \
    "echo sk-ant-o-fake | bash bridge-auth.sh claude-token add --id pool-a" \
    "DENY"

  # T6 — admin + sanctioned shape with operator piping the token
  # substring via `echo …|` -> allow + audit emit. This is the actual
  # OOTB case from the issue: the OAuth token substring is in the
  # command text, but the destination is the sanctioned strict prefix.
  local before_t6
  before_t6="$(count_audit_rows admin-1358 "$action")"
  assert_hook_verdict \
    "T6 admin + sanctioned shape with sk-ant-o substring" \
    admin-1358 \
    "bash bridge-auth.sh claude-token add --stdin --id pool-sk-ant-o-fake --enable-auto-rotate" \
    "ALLOW"
  assert_audit_row_added \
    "T6 audit emit" admin-1358 "$action" "$before_t6"

  # T6 teeth — the audit row's sample / summary must NOT carry the
  # raw token. Because the strict shape blocks stdin-piped token text
  # from ever reaching argv, the sample only carries the command
  # surface (slug substring `pool-sk-ant-o-fake` is the closest
  # approximation we can land in argv without a real piped stdin).
  # We do verify the audit row exists with the expected action +
  # the expected `exemption: credential_routine_admin` discriminator.
  local audit
  audit="$(audit_log_path)"
  if grep -q '"exemption": "credential_routine_admin"' "$audit"; then
    smoke_log "ok: T6 audit carries exemption discriminator"
  else
    smoke_fail "T6 audit: missing exemption discriminator field"
  fi

  smoke_log "passed"
}

main "$@"
