---
name: loop-guard
description: >-
  Inspect Loop Guard AGY settings, run an offline self-test, configure Bark or
  webhook notifications, or view and reset session state. Activate when the
  user asks about Loop Guard configuration, status, notifications, or resetting
  a stopped conversation.
---

# Loop Guard AGY (v1.2.0)

Locate `loop_guard.py` relative to this skill directory (`../../scripts/loop_guard.py`), whether installed globally (`~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py`) or in a workspace (`.agents/plugins/loop-guard-agy/scripts/loop_guard.py`). Choose `python3`, `python`, or `py -3` according to the host OS.

If `PLUGIN_DATA` is set in the environment, pass the same `PLUGIN_DATA` when running management commands so CLI inspection and hook execution share the same SQLite state directory (`~/.gemini/antigravity/plugin_data/loop-guard-agy` by default).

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
   Notification URLs can be stored in disk config via `--set` (output is masked on terminal) or injected at runtime via environment variables `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` (never persisted to disk). By default, outbound payloads include only a short anonymized session hash, rule name, and count (`include_details_in_alerts=false`).
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --set bark_url=https://api.day.app/YOUR_KEY
   python3 "<plugin-dir>/scripts/loop_guard.py" --set webhook_url=https://example.com/webhook
   ```

4. **Configurable keys (`--set key=value`)**:
   - `enabled` (default `true`) & `dry_run` (default `false`: when `true`, logs detections to `stderr` without denying or terminating).
   - `max_empty_continuations` (default `5`, range `2..50`): Consecutive non-similar complete tool-free replies before stopping.
   - `max_long_split_continuations` (default `8`, range `3..100`): Safety budget when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`.
   - `long_output_tokens_threshold` (default `7000`, range `500..100000`).
   - `read_deny_threshold` (default `3`, range `2..30`): Cumulative unchanged `(path, lines, ByteOffset, mtime_ns, size, content_fp)` reads via `PreToolUse` before returning `deny` (#3–#4).
   - `read_terminate_threshold` (default `5`, range `3..50`): Cumulative unchanged reads before `PreInvocation` stops the turn (#5).
   - `max_similar_replies` (default `3`) & `similarity_threshold` (default `0.78`, range `0.50..0.99`).
   - `max_identical_command_calls` (default `15`): Limit for stagnant identical `run_command` calls with unchanging/error output; evolving command outputs are governed only by `max_polling_command_budget` (default `60`).
   - `max_identical_tool_calls` (default `5`) & `max_tool_cycle_repeats` (default `4`).
   - `include_details_in_alerts` (default `false`): Include diagnostic detail strings (which may contain filenames) in webhook/Bark payloads.

5. **Manually reset session state** (pass `all` or an **exact** `conversationId`):
   ```bash
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset all
   python3 "<plugin-dir>/scripts/loop_guard.py" --reset <exact-conversation-id>
   ```
