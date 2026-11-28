# loop-guard-agy

[简体中文](./README_CN.md)

A lightweight lifecycle hook plugin for Google Antigravity (Desktop, CLI, Web `remote-control`, and IDE extensions) that detects and stops repetitive execution loops per conversation.

Written with the Python 3 standard library only (no third-party dependencies). During normal sessions it returns `{}` with no UI output or context overhead, and only intervenes when a loop condition is met.

## Installation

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

Once placed in the plugins directory, you can enable or disable it under **Customizations → Installed** in Antigravity Desktop.

## How It Works

The plugin registers `PreToolUse`, `PreInvocation`, and `PostInvocation` hooks and inspects the tail of the active conversation's `transcript.jsonl`:

| Condition | Default Rule | Action |
| :--- | :--- | :--- |
| **Repeated text output** | `3` consecutive replies with `>= 78%` text similarity | Terminates the current turn (`PreInvocation` / `PostInvocation`) |
| **Unprompted self-continuation** | `5` consecutive tool-free replies without new user input or async task wakeups (`8` when continuing an unclosed ```` ``` ```` code block or `output_tokens >= 7000`) | Terminates the current turn |
| **Unchanged file-slice re-reads** | Cumulative reads of the same `(path, line range, ByteOffset, mtime_ns, size)` since the last edit, non-readonly command, `CHECKPOINT`, or `USER_INPUT` | **3rd–4th read**: `PreToolUse` returns `deny` with a hint to advance or paginate;<br>**5th read**: `PreInvocation` terminates the turn |
| **Repeated non-read tool calls** | `5` consecutive identical calls or `4` two/three-step cycles with no file edits (`15` for shell commands) | Terminates the current turn |
| **Post-termination re-entry** | Repeated invocations on a turn that has already been terminated | Blocks locally until a new user message arrives |

### False-Positive Safeguards

- **Disk state check (`mtime_ns`, `size`)**: If a file is modified externally (by an editor, script, or another process), its `os.stat` signature changes and subsequent reads are treated as fresh.
- **Pagination (`ByteOffset` / line ranges)**: Reading progressive chunks of a large file uses distinct signatures.
- **Command polling**: Status polling commands (such as `nvidia-smi`, `git status`, or log checks) use a separate higher threshold (`max_identical_command_calls = 15`), and non-readonly commands reset static file read counts.
- **Async wakeups**: Background task and subagent completion messages reset the turn anchor.

## Configuration

No configuration is needed for default use. To inspect status or change settings:

```bash
# Run offline self-test
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# Show current configuration and session state
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# Adjust a threshold
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_empty_continuations=5
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_deny_threshold=3

# Optional: configure Bark or generic JSON webhook alerts when a turn is stopped
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook
```

*(On Windows, `python` can be used in place of `python3`. Environment variables `AGY_LOOP_GUARD_BARK_URL` and `AGY_LOOP_GUARD_WEBHOOK` are also supported.)*

## Tests

```bash
python3 tests/test_loop_guard.py
```

## License

[MIT](./LICENSE)
