# loop-guard-agy

[简体中文](./README_CN.md)

A lifecycle hook plugin for Google Antigravity (Desktop, CLI, Web `remote-control`, and IDE extensions) that detects and stops repetitive execution loops per conversation.

Implemented with the Python 3 standard library (`sqlite3`, `json`, `difflib`, `urllib` — no third-party packages). During normal execution, `PreToolUse` returns `{"decision": "allow"}` and `PostToolUse` / `PreInvocation` / `PostInvocation` return `{}` without injecting messages into the conversation context.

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

Each hook entry in `hooks.json` binds `--hook-event` explicitly (`PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`) with static JSON fallbacks and stores per-session state in a local SQLite database (version-gated `WAL` or `DELETE` journal + `BEGIN IMMEDIATE`):

| Condition | Default Rule | Action |
| :--- | :--- | :--- |
| **Repeated text output** | `3` consecutive non-progressing replies with `>= 78%` multi-window (`head`/`mid`/`tail`) similarity (or `4` identical short replies) | Terminates the current turn (`PreInvocation` / `PostInvocation`) |
| **Unprompted self-continuation** | `5` consecutive substantive-tool-free replies without new user input or async task wakeups (`8` when continuing an unclosed ```` ``` ```` / `~~~` code fence or `output_tokens >= 7000`) | Terminates the current turn |
| **Unchanged file-slice re-reads** | Idempotent `PreToolUse` count of the same `(path, line range, ByteOffset, mtime_ns, size, content sample)` since the last confirmed write to that path, `CHECKPOINT`, `/rewind`, or `USER_INPUT` | **3rd–4th read**: `PreToolUse` returns `deny` with a hint to paginate or advance;<br>**5th read**: `PreInvocation` verifies the file is still unchanged on disk and terminates the turn |
| **Stagnant tool / command loops** | `5` consecutive identical non-read tool calls (`15` for stagnant identical commands with unchanging/error output; `60` total single-turn polling budget) or `4` stagnant two/three-step cycles | Terminates the current turn |
| **Post-termination re-entry** | Repeated invocations on a turn already marked terminated | Blocks locally until a new user message, `/rewind`, or `--reset` occurs |

### False-Positive Safeguards

- **Progress priority**: Confirmed file edits, commands producing evolving outputs, and deduplicated async subagent/task wakeups reset repetition streaks—so iterative `edit → test` workflows and repeated status boilerplate alongside distinct edits do not trigger false stops.
- **Disk version & content fingerprint**: Re-reading a file modified externally on disk (detected via `mtime_ns`, `size`, or bounded content sample—even across same-size edits) produces a new version key, and un-stat-able paths fail open.
- **Pagination (`ByteOffset` / line ranges)**: Progressive file slices produce distinct signatures.
- **Non-blocking alerts**: Optional Bark/webhook notifications are dispatched in a detached background process after the hook has already flushed its JSON response, with anonymized session hashes by default.

## Configuration

```bash
# Run offline self-test
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# Show current configuration and session state
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# Adjust thresholds or enable dry-run observation mode
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_empty_continuations=5
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=false

# Optional: configure Bark or generic JSON webhook alerts (URLs are masked in CLI output;
# outbound payloads omit file paths unless include_details_in_alerts=true)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook

# Reset state ('all' or exact conversationId)
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(On Windows, use `python` or `py -3`. Runtime environment variables `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` override disk settings without writing secrets to disk.)*

## Tests

```bash
python3 tests/test_loop_guard.py
```

## License

[MIT](./LICENSE)
