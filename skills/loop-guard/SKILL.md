---
name: loop-guard
description: >-
  Inspect Loop Guard AGY settings, run an offline self-test, configure Bark or
  webhook notifications, or view and reset session state. Activate when the
  user asks about Loop Guard configuration, status, notifications, or resetting
  a stopped conversation.
---

# Loop Guard AGY (v1.1.0)

Use the bundled `loop_guard.py` script (`~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py`) to run self-tests, inspect state, or update configuration.

## Commands

1. **Show current rules and session state**:
   ```bash
   python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status || python ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status
   ```

2. **Run offline self-test**:
   ```bash
   python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest || python ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest
   ```

3. **Configure Bark or Webhook notifications**:
   ```bash
   python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
   python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook
   ```

4. **Configurable keys (`--set key=value`)**:
   - `max_empty_continuations` (default `5`): Consecutive non-similar complete tool-free replies before stopping.
   - `max_long_split_continuations` (default `8`): Limit when continuing an unclosed ```` ``` ```` code block or `output_tokens >= 7000`.
   - `long_output_tokens_threshold` (default `7000`): Output token threshold for multi-part code/text continuations.
   - `read_deny_threshold` (default `3`): Cumulative unchanged `(path, lines, ByteOffset, mtime_ns, size)` reads before `PreToolUse` returns `deny` (#3–#4).
   - `read_terminate_threshold` (default `5`): Cumulative unchanged reads before `PreInvocation` stops the turn (#5).
   - `max_similar_replies` (default `3`) & `similarity_threshold` (default `0.78`).
   - `max_identical_command_calls` (default `15`): Separate limit for `run_command`.
   - `max_identical_tool_calls` (default `5`) & `max_tool_cycle_repeats` (default `4`).

5. **Manually reset session state**:
   ```bash
   python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
   ```
