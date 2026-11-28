# loop-guard-agy

[简体中文](./README_CN.md)

A lifecycle hook plugin for Google Antigravity (Desktop, CLI, Web `remote-control`, and IDE extensions) that detects and stops repetitive execution loops per conversation.

Implemented with the Python `>= 3.8` standard library (`sqlite3`, `json`, `difflib`, `hashlib`, `urllib` — no third-party packages). During normal execution, `PreToolUse` returns `{"decision": "allow"}` and `PostToolUse` / `PreInvocation` / `PostInvocation` return `{}` without injecting messages into the conversation context.

## Requirements

- Python `>= 3.8` (`python3`, `python`, or `py -3` on PATH; falls back to static allow/empty JSON if no interpreter is present)

## Installation

### Prompt Install (Paste into Antigravity Chat)

```text
Install https://github.com/kitsch258/loop-guard-agy into my global plugins directory ~/.gemini/config/plugins/loop-guard-agy (use `agy plugin install` if available, otherwise `git clone`), run `scripts/loop_guard.py --selftest` to verify, and share the `customization://loop-guard-agy` link once active.
```

### CLI

```bash
agy plugin install https://github.com/kitsch258/loop-guard-agy
```

### Manual / Desktop

Clone into your global Antigravity plugins directory:

- **macOS / Linux**: `~/.gemini/config/plugins/loop-guard-agy`
- **Windows**: `C:\Users\<User>\.gemini\config\plugins\loop-guard-agy`

```bash
git clone https://github.com/kitsch258/loop-guard-agy.git ~/.gemini/config/plugins/loop-guard-agy
```

Manage its enabled state under **Customizations → Installed** in Antigravity Desktop.

## How It Works

Each hook entry in `hooks.json` uses POSIX `sh` / `||` fallback chaining verified on POSIX shells and on the default `cmd.exe` hook runner of Windows Antigravity Desktop (note: Antigravity's official docs do not mandate a Windows hook shell, and if an environment overrides the hook shell to Windows PowerShell 5.1 — which lacks `||` — `||` fallback chaining is not supported there). Each hook spawns Python once with `--hook-event` (`PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`), performs incremental `transcript.jsonl` byte-offset ingestion and file hashing outside SQLite write locks, and stores per-session state in `~/.gemini/antigravity/plugin_data/loop-guard-agy/state_v13.sqlite3` (`config.json` supports UTF-8 with or without BOM and falls back to fail-open `dry_run` mode if corrupted):

| Rule | Default Condition | Default Tier (`enforce_rules`) |
| :--- | :--- | :--- |
| **`verbatim_repeat`**<br>Repeated text output (tool-free) | `3` consecutive unprompted substantive-tool-free replies with `>= 78%` multi-window similarity, `4` identical short replies, or `3` cycles (`6` turns) of alternating `A -> B` ping-pong | **Hard-enforced**: Terminates the current turn (`PreInvocation` / `PostInvocation`) |
| **`empty_continuation`**<br>Unprompted self-continuation | `5` unjustified substantive-tool-free replies without new user input or async wakeups (`8` total safety budget when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`; paired `BROWSER_HOST_FACTS` + subagent replies coalesce into a single continuation credit) | **Hard-enforced**: Terminates the current turn |
| **`readonly_file_loop`**<br>Unchanged file-slice re-reads | Four-state ledger (`inflight`, `completed`, `errored`, `denied`) tracking the same `(path, line range, ByteOffset, version SHA-1)` within a `40`-step sliding window once `>= 1` read has completed | **Hard-enforced**:<br>**3rd–4th read**: `PreToolUse` returns `deny` advising a new range or next step;<br>**5th read**: `PreInvocation` re-verifies `read_events` and live disk SHA-1, then terminates the turn |
| **`identical_tool_spin`**<br>Stagnant identical tool / command / overwrite | `5` consecutive unchanging non-waiting MCP/other tool calls or same-content file overwrites, `15` consecutive unchanging/erroring non-waiting shell commands, `30` rapid unchanging status polls (`< 15s` gap), or `>= 3` consecutive unchanging/failing explicit-wait calls exceeding `max_wait_seconds` (`5400s` = 90m) or `max_wait_calls` (`90` calls) | **Observe** by default: logs `[loop-guard-agy observe]` to `stderr` and records state in `--status` without Bark/Webhook pushes unless `--set alert_on_observe=true` is enabled (hard-stop via `--set enforce_rules=all`) |
| **`tool_cycle_spin`**<br>Stagnant 2/3-step tool cycles | `4` stagnant non-waiting 2-step or 3-step tool cycles without progress, or explicit-wait cycles (`check_ci -> sleep 60`, `>= 3` consecutive stagnant steps) exceeding `max_wait_seconds` (`5400s`) or `max_wait_calls` (`90` calls) | **Observe** by default: logs to `stderr` and `--status` without pushes unless `--set alert_on_observe=true` is enabled (hard-stop via `--set enforce_rules=all`) |
| **`wakeup_loop`**<br>Async wakeup ping-pong & background task re-runs | `6` consecutive matching async `[Message]` wakeup turns with the same subagent, one-off background command completion (`Task id "..." finished with result:`, normalizing ephemeral `task-N` IDs and `.system_generated/steps/<N>/output.txt` paths), or `< 60s` timer and unchanging response/tool signature (exempting advancing bounded progress reports like `1 of 10` -> `2 of 10`) | **Observe** by default: logs to `stderr` and `--status` without pushes unless `--set alert_on_observe=true` is enabled (recurring `>= 60s` `schedule`/cron timers remain observe-only even under `enforce_rules=all`) |
| **Post-termination re-entry** | Zero-step-growth retries or repeated identical wakeups on an already-stopped turn | Blocks locally; unlocks automatically on new user input, `/btw` user-queued messages, checkpoint, `/rewind`, distinct subagent completion wakeup (when not stopped for `wakeup_loop`), or `invocationNum == 0` with incremented `initialNumSteps` |

### False-Positive Safeguards

- **Tiered enforcement (`enforce_rules`) & quiet-by-default observation (`alert_on_observe=false`)**: High-confidence pathological loops (`empty_continuation`, `verbatim_repeat`, `readonly_file_loop`) hard-stop out of the box, while legitimate-adjacent workflows (`identical_tool_spin`, `tool_cycle_spin`, `wakeup_loop`) default to **observe mode** — logging `[loop-guard-agy observe]` to `stderr` and recording observation state in `--status` **without** killing long jobs or sending Bark/Webhook pushes by default. Users who want mobile/webhook pushes for observe-mode detections can enable `--set alert_on_observe=true` (which sends `[Observe] Observed ... (not stopped)` payloads with an independent `alert_cooldown_sec` cooldown), or opt into hard-blocking via `--set enforce_rules=all`.
- **Explicit-wait & single-call safeguards (never model thinking time)**: Only verified single-step execution duration (`Completed At - Created At >= 30s`, capped by actual measured wall-clock duration when start/end timestamps are present), explicit sleep commands (`sleep` / `Start-Sleep >= 15s` or Windows `cmd` `timeout /t >= 15s` — never POSIX `timeout <sec> <cmd>` command deadlines!), or `>= 30s` scheduled `schedule`/cron timer intervals count as explicit waiting. Explicit-wait loops require **`>= 3` consecutive unchanging/failing calls** and stop only when exceeding either `max_wait_seconds` (`5400s` default) or `max_wait_calls` (`90` calls default) — so a single long-running command (e.g. a 100-minute training run) never triggers a false loop detection, and inter-call gap thinking from slow high-reasoning models never grants wait exemptions.
- **Background task re-run & async wakeup precision (`v1.3.4`)**: Distinguishes one-off background command completions (`Task id "..." finished with result:`) from recurring `schedule`/cron timers, normalizes ephemeral `task-N` IDs and `.system_generated/steps/<N>/output.txt` truncation paths, excludes model thinking time from background-task wait budgets, coalesces paired `BROWSER_HOST_FACTS` + subagent replies into a single continuation credit, exempts advancing bounded progress reports (e.g. `1 of 10` -> `2 of 10`), and unlocks stopped sessions on `/btw` user-queued messages.
- **Tool-call & progress isolation**: Turns invoking substantive tools never feed text-similarity counters. Confirmed content-changing writes, commands/MCP calls with changing output, and first reads of new files/slices reset both text repetition windows and tool stagnation counters; iterative `edit -> test` loops and evolving training logs run without a hard call cap.
- **Completion-verified sliding read window & exact SHA-1**: Concurrent `PreToolUse` calls before `PostToolUse` completes (`completed == 0`) and failed reads do not trigger denials, re-reads beyond `read_window_steps` (`40` steps) are allowed, and full/slice SHA-1 hashing catches in-place edits even when `mtime_ns` is preserved.
- **Cooldown-gated per-channel outbox**: Hard-stop Bark/webhook notifications (and opt-in `alert_on_observe=true` `[Observe] Observed ... (not stopped)` notifications, tracked under an independent cooldown) are rate-limited per session (`alert_cooldown_sec=300`), stored as independent `(trip_id, channel)` rows, and delivered by a detached background worker with credential-masked CLI output and anonymized session hashes by default.

## Configuration

```bash
# Run offline self-test
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# Show current configuration and session state
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# Adjust tiered enforcement ('all', 'none', or comma-separated rule names) or wait/wakeup budgets
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set enforce_rules=all
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wait_seconds=5400
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wait_calls=90
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wakeup_loop_repeats=6
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set alert_cooldown_sec=300

# Adjust read window or enable pure exit-layer dry-run mode (no lock, no alerts)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_window_steps=40
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=true

# Optional: configure Bark or generic JSON webhook alerts (credentials/paths masked in CLI output;
# outbound payloads omit file paths unless include_details_in_alerts=true; observe-mode pushes require alert_on_observe=true)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set alert_on_observe=true

# Reset state ('all' or exact conversationId)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(On Windows, use `python` or `py -3`. `AGY_LOOP_GUARD_BARK_URL`, `AGY_LOOP_GUARD_WEBHOOK`, `AGY_LOOP_GUARD_ENFORCE_RULES`, and `AGY_LOOP_GUARD_ALERT_ON_OBSERVE` override settings in memory without writing to disk; `AGY_LOOP_GUARD_DATA_DIR` overrides the state directory.)*

## Tests

```bash
python3 tests/test_loop_guard.py
```

## License

[MIT](./LICENSE)
