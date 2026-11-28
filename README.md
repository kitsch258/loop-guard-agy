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

Each hook entry in `hooks.json` runs under the host's standard shell (`sh` on Linux/macOS, `cmd.exe` on Windows), spawns Python once with `--hook-event` (`PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`), performs incremental `transcript.jsonl` byte-offset ingestion and file hashing outside SQLite write locks, and stores per-session state in `~/.gemini/antigravity/plugin_data/loop-guard-agy/state_v13.sqlite3` (`config.json` supports UTF-8 with or without BOM and falls back to fail-open `dry_run` mode if corrupted):

| Condition | Default Rule | Action |
| :--- | :--- | :--- |
| **Repeated text output (tool-free)** | `3` consecutive substantive-tool-free replies with `>= 78%` multi-window similarity, `4` identical short replies, or `3` cycles (`6` turns) of alternating `A -> B` ping-pong | Terminates the current turn (`PreInvocation` / `PostInvocation`) |
| **Unprompted self-continuation** | `5` unjustified substantive-tool-free replies without new user input or async wakeups (`8` total safety budget when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`) | Terminates the current turn |
| **Unchanged file-slice re-reads** | Four-state ledger (`inflight`, `completed`, `errored`, `denied`) tracking the same `(path, line range, ByteOffset, version SHA-1)` within a `40`-step sliding window once `>= 1` read has completed | **3rd–4th read**: `PreToolUse` returns `deny` advising a new range or next step;<br>**5th read**: `PreInvocation` re-verifies `read_events` and live disk SHA-1, then terminates the turn |
| **Stagnant tool / command / overwrite loops** | `5` consecutive unchanging MCP/other tool calls or same-content file overwrites, `15` consecutive unchanging/erroring identical shell commands, `30` rapid unchanging status polls (`< 15s` gap), or `4` stagnant 2/3-step tool cycles | Terminates the current turn |
| **Post-termination re-entry** | Zero-step-growth retries on an already-stopped turn | Blocks locally; unlocks automatically on new user input, checkpoint, async `[Message]` / `BROWSER_HOST_FACTS` wakeup, `/rewind`, or `invocationNum == 0` with incremented `initialNumSteps` |

### False-Positive Safeguards

- **Tool-call & progress isolation**: Turns invoking substantive tools (such as paginated `read_file`, multi-directory commands, MCP polling, or `edit_file`) never feed text-similarity counters. Confirmed content-changing writes, commands/MCP calls with changing output, and first reads of new files/slices reset both text repetition windows and tool stagnation counters; iterative `edit -> test` loops and evolving training logs run without a hard call cap.
- **Completion-verified sliding read window**: Concurrent `PreToolUse` calls before `PostToolUse` completes (`completed == 0`) and failed reads (`error` in `PostToolUse`) do not trigger denials, and re-reading a file beyond `read_window_steps` (`40` steps) is allowed.
- **Exact content SHA-1**: Full reads of files `<= 4 MiB` hash the entire file and partial reads hash the requested line or `ByteOffset` window, catching in-place edits even when `mtime_ns` is preserved.
- **Non-blocking per-channel outbox**: Optional Bark and webhook notifications are stored as independent `(trip_id, channel)` rows and delivered by a detached background worker with credential-masked CLI output and anonymized session hashes by default.

## Configuration

```bash
# Run offline self-test
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# Show current configuration and session state
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# Adjust thresholds or enable pure exit-layer dry-run mode
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_window_steps=40
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=true

# Optional: configure Bark or generic JSON webhook alerts (credentials/paths masked in CLI output;
# outbound payloads omit file paths unless include_details_in_alerts=true)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook

# Reset state ('all' or exact conversationId)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(On Windows, use `python` or `py -3`. `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` override notification endpoints in memory without writing secrets to disk; `AGY_LOOP_GUARD_DATA_DIR` overrides the state directory.)*

## Tests

```bash
python3 tests/test_loop_guard.py
```

## License

[MIT](./LICENSE)
