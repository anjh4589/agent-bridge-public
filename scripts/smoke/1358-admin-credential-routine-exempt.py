#!/usr/bin/env python3
# scripts/smoke/1358-admin-credential-routine-exempt.py — helper unit
# tests for issue #1358 (Track F, v0.15.0-beta5-2).
#
# Layer 1 (this file): exercises `_is_admin_credential_routine` in
# isolation against the strict-shape brief contract — the same cases
# the Bash smoke driver pins end-to-end, plus the edge-case grid the
# brief calls out (quote escape, symlink leaf, sub-shell embedding,
# audit row token leakage).
#
# Layer 2: the sibling .sh script invokes the real PreToolUse hook
# with stdin JSON and asserts the actual permissionDecision.

import hashlib
import importlib.util
import json
import os
import pathlib
import re
import sys
import tempfile


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    policy_path = repo_root / "hooks" / "tool-policy.py"

    # Set BRIDGE_HOME / BRIDGE_AGENT_HOME_ROOT under a temp directory so
    # `is_admin_agent()` finds the SESSION-TYPE.md fixture and so the
    # module-level `agent_home_root()` resolves cleanly.
    tmpdir = tempfile.mkdtemp(prefix="agent-bridge-1358.")
    os.environ["BRIDGE_HOME"] = tmpdir
    os.environ["BRIDGE_AGENT_HOME_ROOT"] = f"{tmpdir}/agents"
    os.environ["BRIDGE_AUDIT_LOG"] = f"{tmpdir}/audit.jsonl"
    os.environ["BRIDGE_LOG_DIR"] = f"{tmpdir}/logs"
    # Codex r1 BLOCKING #2 (2026-05-29): the carve-out now requires
    # BOTH env-asserted admin AND SESSION-TYPE.md=admin. Default the
    # env to the admin agent so the sanctioned-shape cases below match;
    # individual cases override `BRIDGE_ADMIN_AGENT_ID` directly when
    # they need to exercise the env/roster disagreement gate.
    os.environ["BRIDGE_ADMIN_AGENT_ID"] = "admin-1358"
    admin_home = pathlib.Path(tmpdir) / "agents" / "admin-1358"
    admin_home.mkdir(parents=True, exist_ok=True)
    (admin_home / "SESSION-TYPE.md").write_text("- session type: admin\n")
    user_home = pathlib.Path(tmpdir) / "agents" / "user-1358"
    user_home.mkdir(parents=True, exist_ok=True)
    (user_home / "SESSION-TYPE.md").write_text("- session type: ops\n")

    spec = importlib.util.spec_from_file_location("tool_policy_1358", policy_path)
    if spec is None or spec.loader is None:
        print(f"[smoke] cannot load {policy_path}", file=sys.stderr)
        return 2
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    check = module._is_admin_credential_routine

    cases: list[tuple[str, str, str, bool]] = [
        # (label, command, agent, expected)
        # --- T1: sanctioned shape, admin -> True ---
        (
            "T1 bare sanctioned shape admin",
            "bash bridge-auth.sh claude-token add --stdin",
            "admin-1358",
            True,
        ),
        (
            "T1b sanctioned shape with allowed flags admin",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a --enable-auto-rotate",
            "admin-1358",
            True,
        ),
        # --- T3: non-admin -> False (admin gate) ---
        (
            "T3 sanctioned shape non-admin",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a",
            "user-1358",
            False,
        ),
        # --- T4: && chain -> False ---
        (
            "T4 && chain",
            "bash bridge-auth.sh claude-token add --stdin && echo foo",
            "admin-1358",
            False,
        ),
        (
            "T4b || chain",
            "bash bridge-auth.sh claude-token add --stdin || echo foo",
            "admin-1358",
            False,
        ),
        (
            "T4c ; chain",
            "bash bridge-auth.sh claude-token add --stdin; echo foo",
            "admin-1358",
            False,
        ),
        (
            "T4d | pipe",
            "bash bridge-auth.sh claude-token add --stdin | tee /tmp/leak",
            "admin-1358",
            False,
        ),
        # --- T5: missing --stdin -> False (token would land in argv) ---
        (
            "T5 missing --stdin",
            "bash bridge-auth.sh claude-token add --id pool-a",
            "admin-1358",
            False,
        ),
        (
            "T5b --stdin extension",
            "bash bridge-auth.sh claude-token add --stdin-also",
            "admin-1358",
            False,
        ),
        # --- T6: here-string with token substring (the real operator
        # case from the issue body) -> True ---
        (
            "T6 here-string with sk-ant-o body",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<< 'sk-ant-o-fake'",
            "admin-1358",
            True,
        ),
        (
            "T6b here-string with sk-ant-o body, double-quoted",
            'bash bridge-auth.sh claude-token add --stdin --id pool-a <<< "sk-ant-o-fake"',
            "admin-1358",
            True,
        ),
        (
            "T6c heredoc with sk-ant-o body",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<EOF\nsk-ant-o-fake\nEOF",
            "admin-1358",
            True,
        ),
        # --- Edge case 2: quote escape changes parse -> False ---
        (
            "Edge2 quote-mangled prefix",
            'bash bridge-auth.sh "claude-token" add --stdin',
            "admin-1358",
            False,
        ),
        (
            "Edge2b spacing-mangled prefix",
            "bash  bridge-auth.sh claude-token add --stdin",  # double space
            "admin-1358",
            False,
        ),
        # --- Edge case 3: shell embedding $(...) / backticks -> False ---
        (
            "Edge3 $() embedding",
            "bash bridge-auth.sh claude-token add --stdin --id $(echo evil)",
            "admin-1358",
            False,
        ),
        (
            "Edge3b backtick embedding",
            "bash bridge-auth.sh claude-token add --stdin --id `whoami`",
            "admin-1358",
            False,
        ),
        (
            "Edge3c process substitution",
            "bash bridge-auth.sh claude-token add --stdin --token-file <(echo evil)",
            "admin-1358",
            False,
        ),
        # --- Output redirection -> False ---
        (
            "Redirect > /tmp/leak",
            "bash bridge-auth.sh claude-token add --stdin > /tmp/leak",
            "admin-1358",
            False,
        ),
        (
            "Redirect 2> /tmp/leak",
            "bash bridge-auth.sh claude-token add --stdin 2>/tmp/leak.err",
            "admin-1358",
            False,
        ),
        (
            "Redirect 2>/dev/null is safe (allowed)",
            "bash bridge-auth.sh claude-token add --stdin 2>/dev/null",
            "admin-1358",
            True,
        ),
        # --- Unknown flag in argv -> False ---
        (
            "Unknown --exec flag rejected",
            "bash bridge-auth.sh claude-token add --stdin --exec evil",
            "admin-1358",
            False,
        ),
        # --- Edge: leading whitespace tolerated ---
        (
            "Leading whitespace tolerated",
            "   bash bridge-auth.sh claude-token add --stdin",
            "admin-1358",
            True,
        ),
        # --- Edge: empty / nonsense ---
        (
            "Empty command",
            "",
            "admin-1358",
            False,
        ),
        (
            "Different leader",
            "sh bridge-auth.sh claude-token add --stdin",
            "admin-1358",
            False,
        ),
        # --- Codex r2 BLOCKING: separator smuggling via bare-word
        # here-string body. The previous `\\S+` bare-word strip
        # swallowed the trailing `;curl evil` into the "body" and
        # falsely passed the separator scan. Fix: bare-word here-
        # string bodies are deliberately NOT stripped (so the scan
        # surface still carries the separator) and the carve-out
        # denies the whole shape.
        (
            "r2 bare-word here-string + ; smuggle",
            "bash bridge-auth.sh claude-token add --stdin <<< sk-ant-o-abc;curl evil.example",
            "admin-1358",
            False,
        ),
        (
            "r2 bare-word here-string + | smuggle",
            "bash bridge-auth.sh claude-token add --stdin <<< sk-ant-o-abc|tee /tmp/leak",
            "admin-1358",
            False,
        ),
        (
            "r2 bare-word here-string + && smuggle",
            "bash bridge-auth.sh claude-token add --stdin <<< sk-ant-o-abc&&curl evil",
            "admin-1358",
            False,
        ),
        # --- Codex r2 BLOCKING: multi-EOF heredoc body coalescing.
        # The previous `.*?\n\3$` regex anchored on end-of-string so a
        # `<<EOF\nbody\nEOF\ncurl evil\nEOF` shape coalesced into a
        # single body that hid the `curl evil` separator. Fix: the
        # terminator is the FIRST line equal to the delimiter (bash
        # semantics), and a trailing command outside the heredoc body
        # then trips the separator scan.
        (
            "r2 multi-EOF heredoc coalesce",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nbody\nEOF\ncurl evil\nEOF",
            "admin-1358",
            False,
        ),
        (
            "r2 heredoc with trailing curl",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<EOF\nbody\nEOF\ncurl evil",
            "admin-1358",
            False,
        ),
        # --- Codex r3 BLOCKING: trailing argv after the here-string /
        # heredoc envelope was not validated. Previous helper cut argv
        # at the first heredoc/here-string opener, so `... <<< 'token'
        # --exec evil` slid past `_validate_auth_add_args`. Fix:
        # `_admin_routine_argv_suffix` strips the entire heredoc/
        # here-string envelope from the BODY-STRIPPED scan surface, so
        # both pre-body AND post-body flags flow through the allowlist.
        (
            "r3 trailing --exec after quoted here-string",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<< 'sk-ant-o-real' --exec evil",
            "admin-1358",
            False,
        ),
        (
            "r3 trailing --id traversal after quoted here-string",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<< 'sk-ant-o-real' --id ../bad",
            "admin-1358",
            False,
        ),
        (
            "r3 trailing positional after heredoc",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nbody\nEOF positional-arg",
            "admin-1358",
            False,
        ),
        (
            "r3 valid flag both before AND after here-string",
            "bash bridge-auth.sh claude-token add --stdin --id pool-a <<< 'sk-ant-o-real' --activate",
            "admin-1358",
            True,
        ),
        # --- Codex r4 finding (legitimate operator UX): a heredoc with
        # the normal trailing newline AFTER the closing delimiter was
        # being denied because the strip helper anchored on `(?=\n|$)`
        # and left the trailing `\n` for `_COMMAND_OPERATOR_RE` to flag.
        # Fix: the strip now consumes the optional trailing `\n` as
        # part of the heredoc envelope.
        (
            "r4 heredoc with normal trailing newline (legit operator)",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nsk-ant-o-real\nEOF\n",
            "admin-1358",
            True,
        ),
        (
            "r4 heredoc no trailing newline (legit operator)",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nsk-ant-o-real\nEOF",
            "admin-1358",
            True,
        ),
        # --- Codex r5 BLOCKING: post-EOF newline-separated content
        # (even if it's an allowlisted auth flag) was consumed by the
        # r4 fix's `(?:\\n|$)` terminator, so a second command line
        # after the heredoc closer slid past `_validate_auth_add_args`.
        # Fix: anchor the heredoc strip to `\\s*\\Z` (end-of-string +
        # optional whitespace) so the heredoc must be the LAST thing
        # in the command. Any post-EOF non-whitespace content leaves
        # the body on the scan surface and the separator scan denies.
        (
            "r5 post-EOF --activate on new line",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nsk-ant-o-real\nEOF\n--activate",
            "admin-1358",
            False,
        ),
        (
            "r5 post-EOF --enable-auto-rotate on new line",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nsk-ant-o-real\nEOF\n--enable-auto-rotate",
            "admin-1358",
            False,
        ),
        (
            "r5 post-EOF --token-file on new line",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\nsk-ant-o-real\nEOF\n--token-file /tmp/leak",
            "admin-1358",
            False,
        ),
        (
            "r5 trailing whitespace only after EOF (legit)",
            "bash bridge-auth.sh claude-token add --stdin <<EOF\ntoken\nEOF   \n",
            "admin-1358",
            True,
        ),
    ]

    failures: list[str] = []
    for label, cmd, agent, want in cases:
        try:
            got = bool(check(cmd, agent))
        except Exception as exc:  # noqa: BLE001 — surface unexpected raise as a failure
            failures.append(f"  FAIL  [{label}] raised {type(exc).__name__}: {exc}")
            continue
        if got != want:
            failures.append(
                f"  FAIL  [{label}] _is_admin_credential_routine({cmd!r}, {agent!r}) "
                f"= {got}, want {want}"
            )
        else:
            print(f"  PASS  [{label}]")

    # Codex r1 BLOCKING #2 (2026-05-29) — env-roster strict-agreement
    # gate. The credential carve-out's admin check is stricter than the
    # generic `is_admin_agent` predicate: BOTH `BRIDGE_ADMIN_AGENT_ID`
    # env AND `SESSION-TYPE.md == admin` must agree. Spoofing one
    # without the other (the "admin-id env exported into a non-admin
    # session" attack) must NOT widen the carve-out.
    sanctioned = "bash bridge-auth.sh claude-token add --stdin --id pool-a"
    saved_admin_env = os.environ.get("BRIDGE_ADMIN_AGENT_ID", "")
    strict_cases: list[tuple[str, str | None, str, str, bool]] = [
        # (label, env BRIDGE_ADMIN_AGENT_ID, agent, SESSION-TYPE content, expected)
        (
            "T11 env=admin-1358 + SESSION-TYPE.md=ops -> DENY (env spoof, roster disagrees)",
            "admin-1358",
            "admin-1358",
            "- session type: ops\n",
            False,
        ),
        (
            "T11b env unset + SESSION-TYPE.md=admin -> DENY (roster alone, env missing)",
            None,
            "admin-1358",
            "- session type: admin\n",
            False,
        ),
        (
            "T11c env=other-id + SESSION-TYPE.md=admin -> DENY (env points elsewhere)",
            "some-other-admin",
            "admin-1358",
            "- session type: admin\n",
            False,
        ),
        (
            "T11d env=admin-1358 + SESSION-TYPE.md missing -> DENY (roster file absent)",
            "admin-1358",
            "admin-1358",
            "",  # empty string sentinel — delete the file
            False,
        ),
        (
            "T12 env=admin-1358 + SESSION-TYPE.md=admin -> ALLOW (both agree)",
            "admin-1358",
            "admin-1358",
            "- session type: admin\n",
            True,
        ),
    ]
    for label, env_val, agent, session_type, want in strict_cases:
        if env_val is None:
            os.environ.pop("BRIDGE_ADMIN_AGENT_ID", None)
        else:
            os.environ["BRIDGE_ADMIN_AGENT_ID"] = env_val
        home = pathlib.Path(tmpdir) / "agents" / agent
        home.mkdir(parents=True, exist_ok=True)
        session_path = home / "SESSION-TYPE.md"
        if session_type:
            session_path.write_text(session_type)
        else:
            if session_path.exists():
                session_path.unlink()
        try:
            got = bool(check(sanctioned, agent))
        except Exception as exc:  # noqa: BLE001
            failures.append(f"  FAIL  [{label}] raised {type(exc).__name__}: {exc}")
            continue
        if got != want:
            failures.append(
                f"  FAIL  [{label}] _is_admin_credential_routine returned {got}, want {want}"
            )
        else:
            print(f"  PASS  [{label}]")
    # Restore default env so the regression guard below runs in the
    # known default state.
    if saved_admin_env:
        os.environ["BRIDGE_ADMIN_AGENT_ID"] = saved_admin_env
    else:
        os.environ.pop("BRIDGE_ADMIN_AGENT_ID", None)
    (admin_home / "SESSION-TYPE.md").write_text("- session type: admin\n")

    # T6 teeth — remove admin role from SESSION-TYPE.md (env retained
    # as admin-1358) and re-check that an otherwise sanctioned shape
    # stops matching. With the new strict-agreement gate this also
    # confirms a roster downgrade alone is enough to disarm the carve-
    # out even when the env still points at the same agent id.
    (admin_home / "SESSION-TYPE.md").write_text("- session type: ops\n")
    text = "bash bridge-auth.sh claude-token add --stdin --id pool-a"
    got = bool(check(text, "admin-1358"))
    if got is not False:
        failures.append(
            "  FAIL  [T6-teeth] after demoting admin SESSION-TYPE.md to ops, "
            f"sanctioned shape still matched (got={got})"
        )
    else:
        print(
            "  PASS  [T6-teeth] sanctioned shape no longer matches after demote "
            "(strict-agreement gate proven necessary)"
        )

    # Codex r1 BLOCKING #1 (r2, 2026-05-29) — hash-only audit emit.
    # The audit row schema is hash-only: `command_sha256` carries the
    # SHA-256 of the original command bytes; no `sample`, no `summary`,
    # no command text in any form. Invoke the emit helper directly and
    # assert the schema shape.
    (admin_home / "SESSION-TYPE.md").write_text("- session type: admin\n")
    os.environ["BRIDGE_ADMIN_AGENT_ID"] = "admin-1358"
    audit_path = pathlib.Path(os.environ["BRIDGE_AUDIT_LOG"])
    if audit_path.exists():
        audit_path.unlink()
    canary = "bash bridge-auth.sh claude-token add --stdin --id pool-canary-1358 <<< 'sk-ant-o-leak-canary-r2'"
    expected_sha = hashlib.sha256(canary.encode("utf-8")).hexdigest()
    module._emit_credential_routine_admin_exempted_audit(
        "admin-1358",
        text=canary,
        tool_input={"command": canary, "description": "smoke r2 canary"},
    )
    if not audit_path.exists():
        failures.append("  FAIL  [audit-schema] audit log not written")
    else:
        lines = [ln for ln in audit_path.read_text().splitlines() if ln.strip()]
        if not lines:
            failures.append("  FAIL  [audit-schema] audit log empty")
        else:
            row = json.loads(lines[-1])
            detail = row.get("detail", {})
            ok = True
            if detail.get("tool") != "Bash":
                failures.append(f"  FAIL  [audit-schema] tool != 'Bash': {detail!r}")
                ok = False
            if detail.get("surface") != "raw_credentials_mention":
                failures.append(f"  FAIL  [audit-schema] surface mismatch: {detail!r}")
                ok = False
            if detail.get("exemption") != "credential_routine_admin":
                failures.append(f"  FAIL  [audit-schema] exemption mismatch: {detail!r}")
                ok = False
            cmd_hash = detail.get("command_sha256")
            if not isinstance(cmd_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", cmd_hash):
                failures.append(
                    f"  FAIL  [audit-schema] command_sha256 invalid format: {cmd_hash!r}"
                )
                ok = False
            if cmd_hash != expected_sha:
                failures.append(
                    f"  FAIL  [audit-schema] command_sha256={cmd_hash} != expected={expected_sha}"
                )
                ok = False
            # No command text in any form.
            forbidden_fields = ("sample", "summary", "command", "description")
            for field in forbidden_fields:
                if field in detail:
                    failures.append(
                        f"  FAIL  [audit-schema] detail carries forbidden field {field!r}: {detail!r}"
                    )
                    ok = False
            # Canary substring must NOT survive anywhere in the serialised row.
            row_str = json.dumps(row)
            if "leak-canary-r2" in row_str or "sk-ant-o" in row_str:
                failures.append(
                    f"  FAIL  [audit-schema] canary substring leaked into audit row: {row_str}"
                )
                ok = False
            if "pool-canary-1358" in row_str:
                failures.append(
                    f"  FAIL  [audit-schema] argv slug 'pool-canary-1358' leaked into audit row: {row_str}"
                )
                ok = False
            if ok:
                print(
                    "  PASS  [audit-schema] hash-only row carries command_sha256, "
                    "no command text in any form"
                )

    if failures:
        print(f"\n{len(failures)} failure(s):", file=sys.stderr)
        for f in failures:
            print(f, file=sys.stderr)
        return 1
    total = len(cases) + len(strict_cases) + 1 + 1  # cases + strict + T6-teeth + audit-schema
    print(
        f"\n[smoke:1358-admin-credential-routine-exempt] "
        f"all {total} unit cases passed"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
