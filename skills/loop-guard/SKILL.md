---
name: loop-guard
description: >-
  Inspect Loop Guard AGY settings, run an offline self-test, configure Bark or
  webhook notifications, or view and reset session state. Activate when the
  user asks about Loop Guard configuration, status, notifications, or resetting
  a stopped conversation.
---

# Loop Guard AGY (v1.3.3)

Locate `loop_guard.py` relative to this skill directory (`../../scripts/loop_guard.py`), whether installed globally (`~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py`) or in a workspace (`.agents/plugins/loop-guard-agy/scripts/loop_guard.py`). Compatible with Python `>= 3.8` standard library (`python3`, `python`, or `py -3`).

All hook executions and CLI commands share a single unified state directory at `~/.gemini/antigravity/plugin_data/loop-guard-agy` (`state_v13.sqlite3` and `config.json`, supporting UTF-8 with or without BOM and falling back to fail-open `dry_run` mode if `config.json` is corrupted), overridable via `AGY_LOOP_GUARD_DATA_DIR`.

## Default Tiered Enforcement (`enforce_rules`)

- **Hard-enforced by default** (`enforce_rules="empty_continuation,verbatim_repeat,readonly_file_loop"`):
  - `empty_continuation`: Unprompted substantive-tool-free self-continuation.
  - `verbatim_repeat`: Consecutive near-identical or alternating `A -> B` substantive-tool-free replies.
  - `readonly_file_loop`: Unchanged file-slice re-reads (`PreToolUse` `deny` at `#3`–`#4`, `PreInvocation` `terminate` at `#5`).
- **Observe-and-alert by default** (logs `[loop-guard-agy observe]` to `stderr` and triggers optional Bark/Webhook alert once per `alert_cooldown_sec` without terminating; enable hard-blocking via `--set enforce_rules=all`, comma-separated rule names, or runtime env `AGY_LOOP_GUARD_ENFORCE_RULES`):
  - `identical_tool_spin`: Stagnant identical tool/command/overwrite or rapid poll loops (respecting explicit-wait budget `max_wait_seconds`).
  - `tool_cycle_spin`: Stagnant 2-step or 3-step tool cycles (respecting explicit-wait budget `max_wait_seconds`).
  - `wakeup_loop`: Repetitive async `[Message]` ping-pong with a subagent or `< 60s` timer (`>= 60s` scheduled cron/timer checks remain observe-only even under `enforce_rules=all`).

## Commands

1. **Show current rules and session state**:
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --status
   ```

2. **Run offline self-test**:
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --selftest
   ```

3. **Configure Bark or Webhook notifications**:
   Notification URLs can be stored in disk config via `--set` (credentials and paths are masked on terminal output) or injected at runtime via environment variables `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` (never persisted to disk). Outbound alerts are rate-limited per session by `alert_cooldown_sec` (default `300`s), queued per channel `(trip_id, channel)` in SQLite, and delivered by a detached background worker. By default, outbound payloads include only a short anonymized session hash, rule name, and count (`include_details_in_alerts=false`).
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --set bark_url=https://api.day.app/YOUR_KEY
   python3 "<plugin-dir>/scripts/loop_guard.py" --set webhook_url=https://example.com/webhook
   ```

4. **Configurable keys (`--set key=value`)**:
   - `enabled` (default `true`) & `dry_run` (default `false`: pure exit-layer observation mode that evaluates all rules and logs detections to `stderr` without locking or sending alerts).
   - `enforce_rules` (default `"empty_continuation,verbatim_repeat,readonly_file_loop"`): Comma-separated set of hard-blocking rules, `"all"` (`"*"`), or `"none"`. Overridable in memory via `AGY_LOOP_GUARD_ENFORCE_RULES`.
   - `max_wait_seconds` (default `5400`, range `60..86400`): Cumulative explicit-wait budget (90 minutes) for loops with verified wait evidence (`Completed At - Created At >= 30s`, explicit `sleep` / `Start-Sleep` / `timeout >= 15s`, or `>= 30s` timer wakeup interval; inter-call model thinking time is never counted as wait).
   - `max_wakeup_loop_repeats` (default `6`, range `3..50`): Consecutive matching async `[Message]` wakeup ping-pong turns before triggering `wakeup_loop`.
   - `alert_cooldown_sec` (default `300`, range `0..86400`): Minimum seconds between outbound Bark/Webhook notifications for the same session (`0` disables cooldown).
   - `max_empty_continuations` (default `5`, range `2..50`): Consecutive complete substantive-tool-free replies before stopping.
   - `max_long_split_continuations` (default `8`, range `3..100`): Safety budget when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`.
   - `long_output_tokens_threshold` (default `7000`, range `500..100000`).
   - `read_deny_threshold` (default `3`, range `2..30`): Unchanged slice reads within `read_window_steps` (once `>= 1` read has completed) before `PreToolUse` returns `deny` (#3–#4).
   - `read_terminate_threshold` (default `5`, range `3..50`): Unchanged slice reads (`completed + denied`) within `read_window_steps` before `PreInvocation` re-verifies disk state and stops the turn (#5).
   - `read_window_steps` (default `40`, range `5..500`): Sliding trajectory-step window for unchanged file-slice read accounting.
   - `max_similar_replies` (default `3`, range `2..20`) & `similarity_threshold` (default `0.78`, range `0.50..0.99`): Applied strictly to unprompted substantive-tool-free turns (including 2-step alternating ping-pong).
   - `max_identical_command_calls` (default `15`, range `3..200`): Consecutive identical non-waiting commands with unchanging or non-zero exit output; commands producing changing output are not capped.
   - `max_stagnant_poll_calls` (default `30`, range `5..500`): Rapid unchanging `manage_task(status/list)`, `command_status`, or `read_terminal` polls (resets on output change or `>= 15s` interval).
   - `max_identical_tool_calls` (default `5`, range `3..50`) & `max_tool_cycle_repeats` (default `4`, range `2..30`): Stagnant identical non-waiting MCP/other tools, same-content file overwrites, or 2/3-step stagnant cycles.
   - `include_details_in_alerts` (default `false`): Include diagnostic detail strings in webhook/Bark payloads.

5. **Manually reset session state** (pass `all` or an **exact** `conversationId`):
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset all
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset conv-01
   ```
