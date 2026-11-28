---
name: loop-guard
description: >-
  Inspect Loop Guard AGY settings, run an offline self-test, configure Bark or
  webhook notifications, or view and reset session state. Activate when the
  user asks about Loop Guard configuration, status, notifications, or resetting
  a stopped conversation.
---

# Loop Guard AGY (v1.3.1)

Locate `loop_guard.py` relative to this skill directory (`../../scripts/loop_guard.py`), whether installed globally (`~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py`) or in a workspace (`.agents/plugins/loop-guard-agy/scripts/loop_guard.py`). Compatible with Python `>= 3.8` standard library (`python3`, `python`, or `py -3`).

All hook executions and CLI commands share a single unified state directory at `~/.gemini/antigravity/plugin_data/loop-guard-agy` (`state_v13.sqlite3` and `config.json`, supporting UTF-8 with or without BOM and falling back to fail-open `dry_run` mode if `config.json` is corrupted), overridable via `AGY_LOOP_GUARD_DATA_DIR`.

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
   Notification URLs can be stored in disk config via `--set` (credentials and paths are masked on terminal output) or injected at runtime via environment variables `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` (never persisted to disk). Outbound alerts are queued per channel `(trip_id, channel)` in SQLite and delivered by a detached background worker. By default, outbound payloads include only a short anonymized session hash, rule name, and count (`include_details_in_alerts=false`).
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --set bark_url=https://api.day.app/YOUR_KEY
   python3 "<plugin-dir>/scripts/loop_guard.py" --set webhook_url=https://example.com/webhook
   ```

4. **Configurable keys (`--set key=value`)**:
   - `enabled` (default `true`) & `dry_run` (default `false`: pure exit-layer observation mode that evaluates all rules and logs detections to `stderr` while always emitting `allow` / `{}` and bypassing prior locks).
   - `max_empty_continuations` (default `5`, range `2..50`): Consecutive complete substantive-tool-free replies before stopping.
   - `max_long_split_continuations` (default `8`, range `3..100`): Safety budget when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`.
   - `long_output_tokens_threshold` (default `7000`, range `500..100000`).
   - `read_deny_threshold` (default `3`, range `2..30`): Unchanged slice reads within `read_window_steps` (once `>= 1` read has completed) before `PreToolUse` returns `deny` (#3–#4).
   - `read_terminate_threshold` (default `5`, range `3..50`): Unchanged slice reads (`completed + denied`) within `read_window_steps` before `PreInvocation` re-verifies disk state and stops the turn (#5).
   - `read_window_steps` (default `40`, range `5..500`): Sliding trajectory-step window for unchanged file-slice read accounting.
   - `max_similar_replies` (default `3`, range `2..20`) & `similarity_threshold` (default `0.78`, range `0.50..0.99`): Applied strictly to substantive-tool-free turns (including 2-step alternating ping-pong).
   - `max_identical_command_calls` (default `15`, range `3..200`): Consecutive identical commands with unchanging or non-zero exit output; commands producing changing output are not capped.
   - `max_stagnant_poll_calls` (default `30`, range `5..500`): Rapid unchanging `manage_task(status/list)`, `command_status`, or `read_terminal` polls (resets on output change or `>= 15s` interval).
   - `max_identical_tool_calls` (default `5`, range `3..50`) & `max_tool_cycle_repeats` (default `4`, range `2..30`): Stagnant identical MCP/other tools, same-content file overwrites, or 2/3-step stagnant cycles.
   - `include_details_in_alerts` (default `false`): Include diagnostic detail strings in webhook/Bark payloads.

5. **Manually reset session state** (pass `all` or an **exact** `conversationId`):
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset all
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset conv-01
   ```
