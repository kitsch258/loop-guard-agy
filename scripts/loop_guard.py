#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Loop Guard AGY (v1.2.0) — Conversation loop guard plugin for Google Antigravity.

Standard-library Python 3 lifecycle hook (`PreToolUse`, `PostToolUse`,
`PreInvocation`, `PostInvocation`) compatible with Windows, macOS, and Linux
across Antigravity Desktop, Web Remote-Control, IDE, and CLI (`agy`).

Key v1.2.0 design guarantees:
  1. Explicit `--hook-event` binding before stdin read + static JSON fallbacks
     for missing/broken interpreters (`{"decision":"allow"}` for `PreToolUse`,
     `{}` for `PostToolUse` / `PreInvocation` / `PostInvocation`).
  2. SQLite version-aware transactional store (enables `WAL` only on SQLite
     releases patched against the 3.7.0–3.51.2 WAL-reset bug, otherwise uses
     `DELETE` journal + `BEGIN IMMEDIATE` + `busy_timeout`), seamless migration
     from legacy `v1.1.0` JSON session files, and periodic 7-day session GC.
  3. Idempotent call-keyed file-read ledger `(conversation_id, epoch, step_idx,
     tool_call_id)` pairing `PreToolUse` attempts with `PostToolUse` completion
     status, plus live `os.stat` + content-fingerprint re-verification before
     Stage 2 `PreInvocation` termination.
  4. Verified-progress priority: confirmed `PostToolUse` / transcript writes,
     timestamp-scrubbed evolving command outputs, and deduplicated async wakeup
     credits reset repetition counters; multi-window (`head`/`mid`/`tail`)
     similarity and stateful CommonMark fence parsing (` ``` ` & ` ~~~ `).
  5. Persistent SQLite `alert_outbox` drained by a detached background worker
     process with bounded retries and strict wall-clock deadlines.
"""

import argparse
import difflib
import hashlib
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "dry_run": False,
    "max_empty_continuations": 5,
    "max_long_split_continuations": 8,
    "long_output_tokens_threshold": 7000,
    "max_similar_replies": 3,
    "similarity_threshold": 0.78,
    "read_deny_threshold": 3,
    "read_terminate_threshold": 5,
    "max_identical_command_calls": 15,
    "max_polling_command_budget": 60,
    "max_identical_tool_calls": 5,
    "max_tool_cycle_repeats": 4,
    "reentry_backoff_after": 3,
    "reentry_max_sleep_sec": 1.5,
    "include_details_in_alerts": False,
    "bark_url": "",
    "webhook_url": "",
}

CONFIG_BOUNDS: Dict[str, Tuple[float, float]] = {
    "max_empty_continuations": (2, 50),
    "max_long_split_continuations": (3, 100),
    "long_output_tokens_threshold": (500, 100000),
    "max_similar_replies": (2, 20),
    "similarity_threshold": (0.50, 0.99),
    "read_deny_threshold": (2, 30),
    "read_terminate_threshold": (3, 50),
    "max_identical_command_calls": (3, 200),
    "max_polling_command_budget": (10, 500),
    "max_identical_tool_calls": (3, 50),
    "max_tool_cycle_repeats": (2, 30),
    "reentry_backoff_after": (1, 20),
    "reentry_max_sleep_sec": (0.0, 3.0),
}

BOUND_HOOK_EVENT: str = ""

IGNORED_UI_TOOLS: Set[str] = {
    "update_focus",
    "update_steps",
}

ALWAYS_POLLING_TOOLS: Set[str] = {
    "command_status",
    "read_terminal",
}

READONLY_FILE_TOOLS: Set[str] = {
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
}

COMMAND_TOOLS: Set[str] = {
    "run_command",
    "run_terminal_cmd",
    "bash",
    "execute_command",
}

MUTATING_TOOLS: Set[str] = {
    "edit_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write_to_file",
    "create_file",
    "delete_file",
}

SIMPLE_READONLY_VERBS: Set[str] = {
    "nvidia-smi",
    "ls",
    "dir",
    "get-childitem",
    "cat",
    "type",
    "head",
    "tail",
    "get-content",
    "grep",
    "rg",
    "select-string",
    "which",
    "where",
    "where.exe",
    "get-command",
    "pwd",
    "get-location",
    "echo",
    "write-output",
    "ps",
    "get-process",
    "top",
    "htop",
    "df",
    "du",
    "free",
    "uptime",
    "whoami",
    "id",
    "env",
    "printenv",
    "uname",
    "hostname",
    "date",
    "get-date",
    "netstat",
    "ss",
    "lsof",
    "wc",
    "measure-object",
    "select-object",
    "format-table",
    "format-list",
    "sort",
    "uniq",
    "jq",
}

FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
WAKEUP_ID_RE = re.compile(r"\[Message\]\s*timestamp=(\S+)\s+sender=(\S+)")
ERROR_RESULT_RE = re.compile(
    r"(?:Command exited with code [1-9]\d*|exit status [1-9]\d*|Traceback \(most recent call last\):|\bDENIED\b|Error:)",
    re.IGNORECASE,
)

# Timestamp / metadata lines injected by tool runners or status headers (stripped when comparing command output progress)
VOLATILE_OUTPUT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:Created|Completed)\s+At:\s+.*$", re.MULTILINE),
    re.compile(r"\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(
        r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+20\d{2}\b"
    ),
    re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b"),
)


def emit_json(obj: Dict[str, Any]) -> None:
    raw = json.dumps(obj, ensure_ascii=False)
    sys.stdout.buffer.write(raw.encode("utf-8"))
    sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def fallback_payload_for_event(event_name: str) -> Dict[str, Any]:
    if event_name == "PreToolUse":
        return {"decision": "allow"}
    return {}


def is_sqlite_wal_safe(ver: Optional[Tuple[int, ...]] = None) -> bool:
    """Avoid SQLite's WAL-reset bug (https://sqlite.org/wal.html#the_wal_reset_bug)
    affecting 3.7.0..3.51.2 except backports 3.44.6+ and 3.50.7+, fixed in 3.51.3+.
    """
    v = ver if ver is not None else sqlite3.sqlite_version_info
    if v >= (3, 51, 3):
        return True
    if (3, 50, 7) <= v < (3, 51, 0):
        return True
    if (3, 44, 6) <= v < (3, 45, 0):
        return True
    return False


def get_data_dir() -> str:
    env_dir = os.environ.get("PLUGIN_DATA", "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return env_dir
    home = os.path.expanduser("~")
    base = os.path.join(home, ".gemini", "antigravity", "plugin_data", "loop-guard-agy")
    os.makedirs(base, exist_ok=True)
    return base


def get_config_path() -> str:
    return os.path.join(get_data_dir(), "config.json")


def get_db_path() -> str:
    return os.path.join(get_data_dir(), "state_v12.sqlite3")


def sanitize_config_dict(raw: Dict[str, Any], strict: bool = False) -> Dict[str, Any]:
    clean = dict(DEFAULT_CONFIG)
    for k, v in raw.items():
        if k not in DEFAULT_CONFIG:
            if strict:
                raise ValueError(f"Unknown config key '{k}'")
            continue
        default_val = DEFAULT_CONFIG[k]
        if isinstance(default_val, bool):
            if isinstance(v, bool):
                clean[k] = v
            elif isinstance(v, str):
                low = v.strip().lower()
                if low in ("1", "true", "yes", "on"):
                    clean[k] = True
                elif low in ("0", "false", "no", "off"):
                    clean[k] = False
                elif strict:
                    raise ValueError(f"Invalid boolean value for '{k}': {v!r}")
            elif strict:
                raise ValueError(f"Invalid boolean type for '{k}'")
        elif isinstance(default_val, int):
            if isinstance(v, bool):
                if strict:
                    raise ValueError(f"Expected integer for '{k}', got boolean")
                continue
            try:
                fval = float(v)
                if not math.isfinite(fval):
                    raise ValueError("Non-finite number")
                ival = int(v) if isinstance(v, int) else int(round(fval))
            except Exception as exc:
                if strict:
                    raise ValueError(f"Invalid integer for '{k}': {v!r}") from exc
                continue
            lo, hi = CONFIG_BOUNDS.get(k, (-1e9, 1e9))
            if strict and not (lo <= ival <= hi):
                raise ValueError(f"Value for '{k}' must be between {int(lo)} and {int(hi)}")
            clean[k] = max(int(lo), min(int(hi), ival))
        elif isinstance(default_val, float):
            if isinstance(v, bool):
                if strict:
                    raise ValueError(f"Expected float for '{k}', got boolean")
                continue
            try:
                fval = float(v)
                if not math.isfinite(fval):
                    raise ValueError("Non-finite float")
            except Exception as exc:
                if strict:
                    raise ValueError(f"Invalid float for '{k}': {v!r}") from exc
                continue
            lo, hi = CONFIG_BOUNDS.get(k, (-1e9, 1e9))
            if strict and not (lo <= fval <= hi):
                raise ValueError(f"Value for '{k}' must be between {lo} and {hi}")
            clean[k] = max(float(lo), min(float(hi), fval))
        else:
            if isinstance(v, str):
                clean[k] = v.strip()
            elif strict:
                raise ValueError(f"Expected string for '{k}'")

    if clean["read_terminate_threshold"] <= clean["read_deny_threshold"]:
        clean["read_terminate_threshold"] = clean["read_deny_threshold"] + 1
    if clean["max_long_split_continuations"] < clean["max_empty_continuations"]:
        clean["max_long_split_continuations"] = clean["max_empty_continuations"]
    return clean


def load_disk_config() -> Dict[str, Any]:
    cfg_path = get_config_path()
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return sanitize_config_dict(data, strict=False)
        except Exception:
            pass
    return dict(DEFAULT_CONFIG)


def load_runtime_config() -> Dict[str, Any]:
    cfg = load_disk_config()
    env_bark = os.environ.get("AGY_LOOP_GUARD_BARK_URL", "").strip()
    if env_bark:
        cfg["bark_url"] = env_bark
    env_webhook = os.environ.get("AGY_LOOP_GUARD_WEBHOOK", "").strip()
    if env_webhook:
        cfg["webhook_url"] = env_webhook
    return cfg


def save_disk_config(cfg: Dict[str, Any]) -> str:
    path = get_config_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            if attempt == 4:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise
            time.sleep(0.03 * (attempt + 1))
    return path


def mask_url(url: str) -> str:
    if not url:
        return "(not set)"
    try:
        p = urllib.parse.urlparse(url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}/***"
    except Exception:
        pass
    return "<configured>"


def open_db() -> sqlite3.Connection:
    db_path = get_db_path()
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    if is_sqlite_wal_safe():
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    else:
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("PRAGMA synchronous=NORMAL;")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            conversation_id TEXT PRIMARY KEY,
            epoch INTEGER NOT NULL DEFAULT 0,
            cursor_step_idx INTEGER NOT NULL DEFAULT -1,
            last_seen_step_idx INTEGER NOT NULL DEFAULT -1,
            last_user_step_idx INTEGER NOT NULL DEFAULT -1,
            last_checkpoint_idx INTEGER NOT NULL DEFAULT -1,
            last_user_input_sig TEXT NOT NULL DEFAULT '',
            verified_progress_seq INTEGER NOT NULL DEFAULT 0,
            progress_anchor_step_idx INTEGER NOT NULL DEFAULT -1,
            tripped INTEGER NOT NULL DEFAULT 0,
            trip_id TEXT NOT NULL DEFAULT '',
            tripped_at REAL NOT NULL DEFAULT 0,
            tripped_rule TEXT NOT NULL DEFAULT '',
            tripped_count INTEGER NOT NULL DEFAULT 0,
            tripped_reason TEXT NOT NULL DEFAULT '',
            error_injected INTEGER NOT NULL DEFAULT 0,
            reentry_count INTEGER NOT NULL DEFAULT 0,
            total_trips INTEGER NOT NULL DEFAULT 0,
            pending_read_slice TEXT NOT NULL DEFAULT '',
            pending_read_version TEXT NOT NULL DEFAULT '',
            pending_read_path TEXT NOT NULL DEFAULT '',
            pending_read_label TEXT NOT NULL DEFAULT '',
            pending_read_count INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL DEFAULT 0
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS read_events (
            conversation_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            call_key TEXT NOT NULL,
            step_idx INTEGER NOT NULL DEFAULT -1,
            tool_call_id TEXT NOT NULL DEFAULT '',
            norm_path TEXT NOT NULL,
            slice_key TEXT NOT NULL,
            version_key TEXT NOT NULL,
            label TEXT NOT NULL,
            outcome TEXT NOT NULL,
            attempt_num INTEGER NOT NULL,
            created_at REAL NOT NULL,
            PRIMARY KEY (conversation_id, epoch, call_key)
        );
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_read_slice
        ON read_events (conversation_id, epoch, slice_key, version_key);
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_outbox (
            trip_id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL,
            rule TEXT NOT NULL,
            count INTEGER NOT NULL,
            detail TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        """
    )
    return conn


def migrate_legacy_v11_session_if_present(conn: sqlite3.Connection, conv_id: str) -> None:
    """Import legacy v1.1.0 `$PLUGIN_DATA/sessions/<safe_id>.json` into SQLite on first access."""
    safe_id = re.sub(r"[^a-zA-Z0-9_.-]", "_", conv_id or "unknown")
    legacy_path = os.path.join(get_data_dir(), "sessions", f"{safe_id}.json")
    if not os.path.isfile(legacy_path):
        return
    try:
        with open(legacy_path, "r", encoding="utf-8") as f:
            old = json.load(f)
        if not isinstance(old, dict):
            return
        now = time.time()
        conn.execute(
            """
            INSERT OR IGNORE INTO sessions (
                conversation_id, cursor_step_idx, last_seen_step_idx, last_user_step_idx,
                last_user_input_sig, tripped, trip_id, tripped_at, tripped_rule,
                tripped_count, tripped_reason, error_injected, reentry_count, total_trips, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                conv_id,
                int(old.get("manual_reset_step_idx", -1)),
                int(old.get("last_seen_step_idx", -1)),
                int(old.get("anchor_step_idx", -1)),
                str(old.get("user_input_sig") or ""),
                1 if old.get("tripped") else 0,
                f"legacy_{uuid.uuid4().hex[:8]}" if old.get("tripped") else "",
                float(old.get("tripped_at") or now),
                str(old.get("tripped_rule") or ""),
                int(old.get("tripped_count") or 0),
                str(old.get("tripped_reason") or ""),
                1 if old.get("error_injected") else 0,
                int(old.get("reentry_count") or 0),
                int(old.get("total_trips") or 0),
                float(old.get("updated_at") or now),
            ),
        )
        try:
            os.replace(legacy_path, legacy_path + ".migrated")
        except OSError:
            pass
    except Exception:
        pass


def ensure_session_row(conn: sqlite3.Connection, conv_id: str) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM sessions WHERE conversation_id = ?;", (conv_id,)).fetchone()
    if row is None:
        migrate_legacy_v11_session_if_present(conn, conv_id)
        conn.execute(
            "INSERT OR IGNORE INTO sessions (conversation_id, updated_at) VALUES (?, ?);",
            (conv_id, time.time()),
        )
        row = conn.execute("SELECT * FROM sessions WHERE conversation_id = ?;", (conv_id,)).fetchone()
    return dict(row)


def prune_expired_state(conn: sqlite3.Connection, max_age_sec: float = 7 * 86400.0, now: Optional[float] = None) -> int:
    """Garbage-collect expired sessions, their read ledgers, and old completed outbox records."""
    ref_now = now if now is not None else time.time()
    cutoff = ref_now - max_age_sec
    conn.execute(
        "DELETE FROM read_events WHERE conversation_id IN (SELECT conversation_id FROM sessions WHERE updated_at < ?);",
        (cutoff,),
    )
    cur = conn.execute("DELETE FROM sessions WHERE updated_at < ?;", (cutoff,))
    conn.execute("DELETE FROM alert_outbox WHERE updated_at < ? AND status != 'pending';", (cutoff,))
    return int(cur.rowcount or 0)


def short_sig(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", errors="replace")).hexdigest()[:16]


def has_cjk(text: str) -> bool:
    for ch in text[:2000]:
        if "\u4e00" <= ch <= "\u9fff":
            return True
    return False


def resolve_transcript_path(
    transcript_path: str = "",
    artifact_dir: str = "",
    conv_id: str = "",
) -> Optional[str]:
    candidates: List[str] = []
    if transcript_path:
        candidates.append(os.path.expanduser(transcript_path))
    if artifact_dir:
        candidates.append(
            os.path.join(os.path.expanduser(artifact_dir), ".system_generated", "logs", "transcript.jsonl")
        )
    if conv_id:
        home = os.path.expanduser("~")
        for surface in ("antigravity", "antigravity-cli", "antigravity-ide"):
            candidates.append(
                os.path.join(home, ".gemini", surface, "brain", conv_id, ".system_generated", "logs", "transcript.jsonl")
            )
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def unwrap_arg_value(val: Any) -> Any:
    if isinstance(val, str):
        s = val.strip()
        if (
            (s.startswith('"') and s.endswith('"'))
            or (s.startswith("{") and s.endswith("}"))
            or (s.startswith("[") and s.endswith("]"))
        ):
            try:
                return json.loads(s)
            except Exception:
                pass
    return val


def unwrap_args_dict(raw_args: Any) -> Dict[str, Any]:
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                raw_args = parsed
        except Exception:
            return {}
    if not isinstance(raw_args, dict):
        return {}
    return {k: unwrap_arg_value(v) for k, v in raw_args.items()}


def unwrap_str_arg(args: Dict[str, Any], *keys: str) -> str:
    for k in keys:
        if k in args and args[k] is not None:
            v = unwrap_arg_value(args[k])
            if isinstance(v, str) and v.strip():
                return v.strip()
    return ""


def unwrap_int_arg(args: Dict[str, Any], *keys: str, default: int = -1) -> int:
    for k in keys:
        if k in args and args[k] is not None:
            v = unwrap_arg_value(args[k])
            if isinstance(v, bool):
                continue
            try:
                f = float(v)
                if not math.isfinite(f):
                    continue
                return int(v) if isinstance(v, int) else int(f)
            except Exception:
                pass
    return default


def resolve_target_path(raw_path: str, cwd: str = "", workspace_paths: Optional[List[str]] = None) -> Tuple[str, str]:
    p = (raw_path or "").strip()
    if p.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(p)
        url_path = urllib.parse.unquote(parsed.path or "")
        netloc = parsed.netloc or ""
        if netloc and netloc.lower() != "localhost":
            p = f"//{netloc}{url_path}"
            if os.name == "nt":
                p = p.replace("/", "\\")
        else:
            if os.name == "nt" and re.match(r"^/[a-zA-Z]:", url_path):
                url_path = url_path[1:]
            p = url_path
    p = os.path.expanduser(p)
    if p and not os.path.isabs(p) and not p.startswith("\\\\") and not p.startswith("//"):
        base = cwd.strip() if cwd else ""
        if not base and workspace_paths:
            base = str(workspace_paths[0] or "").strip()
        if base:
            p = os.path.join(os.path.expanduser(base), p)
    norm_abs = os.path.normpath(p) if p else ""
    norm_key = os.path.normcase(norm_abs).replace("\\", "/")
    return norm_abs, norm_key


def compute_file_version_live(resolved_path: str, byte_offset: int = 0) -> Optional[str]:
    if not resolved_path:
        return None
    try:
        st = os.stat(resolved_path)
        if not os.path.isfile(resolved_path):
            return None
        size = int(st.st_size)
        mtime_ns = int(st.st_mtime_ns)
        ino = int(getattr(st, "st_ino", 0) or 0)
        h = hashlib.sha1()
        with open(resolved_path, "rb") as f:
            h.update(f.read(4096))
            if byte_offset > 0 and byte_offset < size:
                f.seek(byte_offset)
                h.update(f.read(2048))
            if size > 4096:
                f.seek(max(0, size - 2048))
                h.update(f.read(2048))
        return f"M={mtime_ns}|Z={size}|I={ino}|F={h.hexdigest()[:16]}"
    except OSError:
        return None


def build_readonly_slice_identity(
    tool_name: str,
    raw_args: Any,
    cwd: str,
    workspace_paths: List[str],
) -> Tuple[str, str, str, str, int]:
    tname = tool_name.strip().lower()
    args = unwrap_args_dict(raw_args)
    known_path_keys = {"Path", "AbsolutePath", "FilePath", "TargetFile", "File"}
    known_range_keys = {
        "StartLine", "StartLineNumber", "StartOffset",
        "EndLine", "EndLineNumber", "EndOffset",
        "ByteOffset", "Offset", "NodePaths", "NodePath",
    }

    raw_path = unwrap_str_arg(args, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
    resolved_path, norm_key = resolve_target_path(raw_path, cwd, workspace_paths)

    start_line = unwrap_int_arg(args, "StartLine", "StartLineNumber", "StartOffset", default=-1)
    end_line = unwrap_int_arg(args, "EndLine", "EndLineNumber", "EndOffset", default=-1)
    byte_offset = unwrap_int_arg(args, "ByteOffset", "Offset", default=0)

    extra_args = {
        k: v for k, v in args.items() if k not in known_path_keys and k not in known_range_keys and v is not None
    }
    extra_sig = short_sig(json.dumps(extra_args, sort_keys=True, ensure_ascii=True)) if extra_args else ""

    if tname == "view_file_outline":
        kind = "outline"
    elif tname == "view_code_item":
        nodes_val = args.get("NodePaths") if "NodePaths" in args else args.get("NodePath", "")
        try:
            nodes_canon = json.dumps(nodes_val, sort_keys=True, ensure_ascii=True)
        except Exception:
            nodes_canon = str(nodes_val)
        kind = f"item:{short_sig(nodes_canon)}"
    else:
        kind = "slice"

    slice_key = f"{kind}|{norm_key}|S={start_line}|E={end_line}|B={byte_offset}|X={extra_sig}"

    base_label = os.path.basename(resolved_path) or raw_path or "file"
    range_parts: List[str] = []
    if kind == "outline":
        range_parts.append("outline")
    elif kind.startswith("item:"):
        range_parts.append("code_item")
    else:
        if start_line >= 0 or end_line >= 0:
            s_lbl = str(start_line) if start_line >= 0 else "start"
            e_lbl = str(end_line) if end_line >= 0 else "end"
            range_parts.append(f"lines {s_lbl}-{e_lbl}")
        else:
            range_parts.append("full")
    if byte_offset > 0:
        range_parts.append(f"ByteOffset={byte_offset}")
    label = f"{base_label} ({', '.join(range_parts)})"
    return slice_key, label, resolved_path, norm_key, max(0, byte_offset)


def make_tool_call_key(hook_in: Dict[str, Any], slice_or_tool_sig: str) -> Tuple[str, int, str]:
    tool_call = hook_in.get("toolCall") if isinstance(hook_in.get("toolCall"), dict) else {}
    tc_id = str(tool_call.get("id") or "").strip()
    step_raw = hook_in.get("stepIdx")
    step_idx = step_raw if (isinstance(step_raw, int) and not isinstance(step_raw, bool) and step_raw >= 0) else -1
    if tc_id or step_idx >= 0:
        key = f"s:{step_idx}|id:{tc_id}|h:{short_sig(slice_or_tool_sig)}"
    else:
        key = f"anon:{uuid.uuid4().hex}"
    return key, step_idx, tc_id


def classify_shell_command(cmd_line: str) -> str:
    cmd = (cmd_line or "").strip()
    if not cmd:
        return "READONLY"

    scrubbed = re.sub(
        r"2>&1(?=\s|$|[;|&)'])|2>\s*(?:/dev/null|\$null)(?=\s|$|[;|&)'])",
        "",
        cmd,
        flags=re.IGNORECASE,
    )
    if os.name == "nt":
        scrubbed = re.sub(r"2>\s*nul(?=\s|$|[;|&)'])", "", scrubbed, flags=re.IGNORECASE)

    if re.search(r">>|<<|[<>]", scrubbed):
        return "MUTATING"

    segments = [seg.strip() for seg in re.split(r"\|\||&&|[;|]", scrubbed) if seg.strip()]
    if not segments:
        return "READONLY"

    saw_unknown = False
    for seg in segments:
        tokens = seg.lstrip("(@ ").split()
        if not tokens:
            continue
        verb = tokens[0].lower()

        if verb in (
            "rm", "mv", "cp", "mkdir", "rmdir", "touch", "chmod", "chown", "tee",
            "set-content", "out-file", "add-content", "copy-item", "move-item", "remove-item", "new-item",
        ):
            return "MUTATING"

        if verb in ("sed", "perl") and any(t.startswith("-i") for t in tokens[1:]):
            return "MUTATING"

        if verb == "git":
            idx = 1
            while idx < len(tokens):
                t = tokens[idx]
                if t in ("--no-pager", "--no-optional-locks", "--bare", "-p", "--paginate"):
                    idx += 1
                elif t in ("-C", "-c", "--git-dir", "--work-tree") and idx + 2 <= len(tokens):
                    idx += 2
                elif t.startswith("-c") or t.startswith("--git-dir=") or t.startswith("--work-tree="):
                    idx += 1
                else:
                    break
            if idx >= len(tokens):
                return "READONLY"
            sub = tokens[idx].lower()
            rest = tokens[idx + 1 :]
            if sub in ("checkout", "switch", "reset", "clean", "apply", "merge", "rebase", "pull", "commit", "stash", "cherry-pick", "tag", "mv", "rm"):
                return "MUTATING"
            if any(r.startswith("--output") or r == "-o" for r in rest):
                return "MUTATING"
            if sub in ("status", "diff", "log", "show", "rev-parse", "describe", "ls-files"):
                continue
            if sub == "branch":
                mut_branch_flags = {"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"}
                if any(r in mut_branch_flags for r in rest):
                    return "MUTATING"
                non_flag_args = [r for r in rest if not r.startswith("-")]
                if len(non_flag_args) == 0 or "--list" in rest or "-l" in rest:
                    continue
                return "MUTATING"
            if sub == "remote":
                if not rest or rest == ["-v"] or rest == ["--verbose"]:
                    continue
                return "UNKNOWN"
            saw_unknown = True
            continue

        if verb in SIMPLE_READONLY_VERBS:
            if verb == "find" and any(t in ("-delete", "-exec", "-execdir", "-fprint", "-fls") for t in tokens[1:]):
                return "MUTATING"
            continue

        saw_unknown = True

    return "UNKNOWN" if saw_unknown else "READONLY"


def scrub_volatile_timestamps(text: str) -> str:
    if not text:
        return ""
    s = text
    for pat in VOLATILE_OUTPUT_PATTERNS:
        s = pat.sub("", s)
    return re.sub(r"\s+", " ", s).strip()


def read_tail_steps(
    transcript_file: str,
    initial_bytes: int = 4 * 1024 * 1024,
    max_cap_bytes: int = 16 * 1024 * 1024,
) -> Tuple[List[Dict[str, Any]], bool]:
    size = os.path.getsize(transcript_file)
    if size == 0:
        return [], False

    window = min(size, initial_bytes)
    raw = b""
    truncated_front = False

    with open(transcript_file, "rb") as f:
        while True:
            offset = max(0, size - window)
            f.seek(offset)
            chunk = f.read(window + 65536)
            if offset > 0:
                nl_pos = chunk.find(b"\n")
                if nl_pos == -1 or not chunk[nl_pos + 1 :].strip():
                    if window < min(size, max_cap_bytes):
                        window = min(size, window * 2, max_cap_bytes)
                        continue
                    return [], True
                raw = chunk[nl_pos + 1 :]
                truncated_front = True
            else:
                raw = chunk
                truncated_front = False
            break

    raw_lines = raw.split(b"\n")
    steps: List[Dict[str, Any]] = []
    for bline in raw_lines:
        bline = bline.strip(b" \t\r")
        if not bline:
            continue
        try:
            obj = json.loads(bline.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                steps.append(obj)
        except Exception:
            continue

    return steps, (truncated_front and len(steps) == 0)


def normalize_reply_text(text: str) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", text).strip().lower()


def dice_3gram(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if len(a) < 200 and len(b) < 200:
        return difflib.SequenceMatcher(None, a, b).ratio()
    k = 3
    ga = {a[i : i + k] for i in range(len(a) - k + 1)}
    gb = {b[i : i + k] for i in range(len(b) - k + 1)}
    if not ga or not gb:
        return 0.0
    return (2.0 * len(ga & gb)) / float(len(ga) + len(gb))


def text_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    len_ratio = min(la, lb) / float(max(la, lb))
    if len_ratio < 0.45:
        return len_ratio * 0.5

    if la <= 1200 and lb <= 1200:
        if la < 400 and lb < 400:
            return difflib.SequenceMatcher(None, a, b).ratio()
        return dice_3gram(a, b)

    win = 500
    ha, hb = a[:win], b[:win]
    ma = a[max(0, la // 2 - win // 2) : la // 2 + win // 2]
    mb = b[max(0, lb // 2 - win // 2) : lb // 2 + win // 2]
    ta, tb = a[-win:], b[-win:]

    s_head = dice_3gram(ha, hb)
    s_mid = dice_3gram(ma, mb)
    s_tail = dice_3gram(ta, tb)

    if s_mid < 0.65 and s_tail < 0.65:
        return min(0.55, (s_head + s_mid + s_tail) / 3.0)
    return ((s_head + s_mid + s_tail) / 3.0) * (0.85 + 0.15 * len_ratio)


def advance_fence_state(text: str, open_fence: Optional[Tuple[str, int]]) -> Optional[Tuple[str, int]]:
    state = open_fence
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r")
        if state is None:
            m = FENCE_OPEN_RE.match(line)
            if m:
                marker, info = m.group(1), m.group(2)
                ch = marker[0]
                if ch == "`" and "`" in info:
                    continue
                state = (ch, len(marker))
        else:
            open_ch, open_len = state
            stripped = line.lstrip(" ")
            lead_spaces = len(line) - len(stripped)
            if lead_spaces <= 3 and stripped.startswith(open_ch * open_len):
                idx = 0
                while idx < len(stripped) and stripped[idx] == open_ch:
                    idx += 1
                if stripped[idx:].strip(" \t") == "":
                    state = None
    return state


def extract_wakeup_ids(step: Dict[str, Any]) -> List[str]:
    if step.get("type") != "SYSTEM_MESSAGE":
        return []
    content = str(step.get("content") or "")
    ids = [f"{m.group(2)}@{m.group(1)}" for m in WAKEUP_ID_RE.finditer(content)]
    if not ids and "BROWSER_HOST_FACTS" in content:
        ids.append(f"browser_facts:{step.get('step_index', 0)}")
    return ids


def classify_tool_call(tc: Dict[str, Any]) -> Optional[Tuple[str, str, str]]:
    name = str(tc.get("name") or "").strip().lower()
    if not name or name in IGNORED_UI_TOOLS:
        return None
    args = unwrap_args_dict(tc.get("args"))
    try:
        args_canon = json.dumps(args, sort_keys=True, ensure_ascii=True)
    except Exception:
        args_canon = str(args)
    sig = f"{name}:{short_sig(args_canon)}"

    if name in ALWAYS_POLLING_TOOLS:
        return ("POLLING", name, sig)
    if name == "manage_task":
        action = unwrap_str_arg(args, "Action", "action").lower()
        if action in ("status", "list", ""):
            return ("POLLING", name, sig)
        return ("OTHER", name, sig)
    if name in READONLY_FILE_TOOLS:
        return ("READONLY_FILE", name, sig)
    if name in MUTATING_TOOLS:
        return ("MUTATING", name, sig)
    if name in COMMAND_TOOLS:
        return ("COMMAND", name, sig)
    return ("OTHER", name, sig)


def is_step_max_tokens(step: Dict[str, Any], long_tok_thresh: int) -> bool:
    if int(step.get("output_tokens") or 0) >= long_tok_thresh:
        return True
    fr = str(step.get("finish_reason") or step.get("finishReason") or step.get("stop_reason") or "").upper()
    return "MAX_TOKENS" in fr or "LENGTH" in fr


def inspect_transcript_for_loops(
    steps: List[Dict[str, Any]],
    cfg: Dict[str, Any],
    cursor_step_idx: int = -1,
    progress_anchor_step_idx: int = -1,
) -> Dict[str, Any]:
    """Evaluate steps after `max(cursor_step_idx, progress_anchor_step_idx, latest USER_INPUT / CHECKPOINT)`."""
    anchor_step_idx = max(cursor_step_idx, progress_anchor_step_idx)
    latest_step_idx = -1
    cjk_samples: List[str] = []

    for st in steps:
        sidx = int(st.get("step_index", -1))
        if sidx > latest_step_idx:
            latest_step_idx = sidx
        if sidx <= cursor_step_idx:
            continue
        stype = st.get("type")
        if stype == "USER_INPUT":
            if sidx > anchor_step_idx:
                anchor_step_idx = sidx
            cjk_samples.append(str(st.get("content") or "")[:300])
        elif stype == "CHECKPOINT":
            if sidx > anchor_step_idx:
                anchor_step_idx = sidx

    active_steps = [st for st in steps if int(st.get("step_index", -1)) > anchor_step_idx]

    max_empty = int(cfg.get("max_empty_continuations", 5))
    max_long_split = int(cfg.get("max_long_split_continuations", 8))
    long_tok_thresh = int(cfg.get("long_output_tokens_threshold", 7000))
    max_similar = int(cfg.get("max_similar_replies", 3))
    sim_thresh = float(cfg.get("similarity_threshold", 0.78))
    max_cmd_ident = int(cfg.get("max_identical_command_calls", 15))
    max_poll_budget = int(cfg.get("max_polling_command_budget", 60))
    max_ident_tools = int(cfg.get("max_identical_tool_calls", 5))
    max_cycle_reps = int(cfg.get("max_tool_cycle_repeats", 4))

    planner_records: List[Dict[str, Any]] = []
    seen_wakeup_ids: Set[str] = set()
    pending_wakeup_credits = 0

    i = 0
    n = len(active_steps)
    while i < n:
        st = active_steps[i]
        stype = st.get("type")
        if stype == "SYSTEM_MESSAGE":
            wids = extract_wakeup_ids(st)
            new_wids = [w for w in wids if w not in seen_wakeup_ids]
            if new_wids:
                seen_wakeup_ids.update(new_wids)
                pending_wakeup_credits += len(new_wids)
            i += 1
            continue
        if stype != "PLANNER_RESPONSE":
            i += 1
            continue

        raw_tcs = st.get("tool_calls") or []
        classified_tcs: List[Tuple[str, str, str, Dict[str, Any]]] = []
        if isinstance(raw_tcs, list):
            for tc in raw_tcs:
                if isinstance(tc, dict):
                    c = classify_tool_call(tc)
                    if c is not None:
                        classified_tcs.append((c[0], c[1], c[2], tc))

        j = i + 1
        generic_outputs: List[str] = []
        while j < n and active_steps[j].get("type") == "GENERIC":
            generic_outputs.append(str(active_steps[j].get("content") or ""))
            j += 1

        content_str = str(st.get("content") or "")
        if content_str:
            cjk_samples.append(content_str[:200])

        consumed_wakeup = False
        if pending_wakeup_credits > 0:
            pending_wakeup_credits -= 1
            consumed_wakeup = True

        planner_records.append(
            {
                "step": st,
                "content": content_str,
                "substantive_tcs": classified_tcs,
                "generics": generic_outputs,
                "had_wakeup": consumed_wakeup,
            }
        )
        i = j if j > i + 1 else i + 1

    cjk_hint = has_cjk(" ".join(cjk_samples))

    last_mutation_by_path: Dict[str, str] = {}
    last_cmd_output_by_sig: Dict[str, str] = {}
    stagnant_tool_seq: List[str] = []
    total_cmd_counts: Dict[str, int] = {}

    text_repeat_window: List[Tuple[str, bool]] = []
    short_exact_window: List[str] = []
    running_fence: Optional[Tuple[str, int]] = None

    for rec in planner_records:
        tcs = rec["substantive_tcs"]
        generics = rec["generics"]
        made_progress = bool(rec["had_wakeup"])
        continuing_split = (running_fence is not None)

        turn_tool_sigs: List[str] = []
        for idx_tc, (cat, tname, sig, raw_tc) in enumerate(tcs):
            has_gen = idx_tc < len(generics) or (len(generics) == 1 and len(tcs) == 1)
            gen_out = generics[idx_tc] if idx_tc < len(generics) else (generics[0] if len(generics) == 1 else "")
            gen_errored = bool(ERROR_RESULT_RE.search(gen_out)) if gen_out else False

            if cat == "MUTATING":
                args_d = unwrap_args_dict(raw_tc.get("args"))
                target_p = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File") or "_"
                # Require confirmed non-error GENERIC result before treating an edit as verified progress
                if has_gen and not gen_errored and last_mutation_by_path.get(target_p) != sig:
                    last_mutation_by_path[target_p] = sig
                    made_progress = True
                elif has_gen:
                    turn_tool_sigs.append(sig)
            elif cat == "COMMAND":
                if not has_gen:
                    continue
                total_cmd_counts[sig] = total_cmd_counts.get(sig, 0) + 1
                scrubbed_out = scrub_volatile_timestamps(gen_out)
                out_sig = short_sig(scrubbed_out) if scrubbed_out else ""
                prev_out = last_cmd_output_by_sig.get(sig)
                last_cmd_output_by_sig[sig] = out_sig
                if out_sig and prev_out is not None and out_sig != prev_out and not gen_errored:
                    made_progress = True
                else:
                    turn_tool_sigs.append(sig)
            elif cat in ("POLLING", "READONLY_FILE"):
                continue
            else:
                if has_gen:
                    turn_tool_sigs.append(sig)

        if tcs:
            running_fence = None
        else:
            if is_step_max_tokens(rec["step"], long_tok_thresh):
                continuing_split = True
            running_fence = advance_fence_state(rec["content"], running_fence)

        if made_progress:
            stagnant_tool_seq.clear()
            text_repeat_window.clear()
            short_exact_window.clear()
        else:
            stagnant_tool_seq.extend(turn_tool_sigs)

        norm_txt = normalize_reply_text(rec["content"])
        distinct_new_tools = bool(tcs) and (
            made_progress
            or (len(set(turn_tool_sigs)) > 0 and len(stagnant_tool_seq) <= len(turn_tool_sigs))
        )
        if norm_txt and not made_progress and not distinct_new_tools:
            min_len = 10 if has_cjk(norm_txt) else 24
            pair_thresh = max(sim_thresh, 0.96) if continuing_split else sim_thresh
            if len(norm_txt) >= min_len:
                if text_repeat_window and text_similarity(text_repeat_window[-1][0], norm_txt) < pair_thresh:
                    text_repeat_window.clear()
                text_repeat_window.append((norm_txt, continuing_split))
                short_exact_window.clear()
            else:
                if short_exact_window and short_exact_window[-1] != norm_txt:
                    short_exact_window.clear()
                short_exact_window.append(norm_txt)
                text_repeat_window.clear()
        elif norm_txt and not distinct_new_tools:
            text_repeat_window.clear()
            short_exact_window.clear()

    if len(text_repeat_window) >= max_similar:
        tail_t = text_repeat_window[-max_similar:]
        req_thresh = max(sim_thresh, 0.96) if any(cs for _, cs in tail_t[1:]) else sim_thresh
        min_sim = min(text_similarity(tail_t[k][0], tail_t[k + 1][0]) for k in range(len(tail_t) - 1))
        if min_sim >= req_thresh:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "verbatim_repeat",
                "count": max_similar,
                "detail": f"{max_similar} consecutive near-identical replies (similarity {min_sim:.0%})",
            }

    if len(short_exact_window) >= max(4, max_similar + 1):
        return {
            "anchor_step_idx": anchor_step_idx,
            "latest_step_idx": latest_step_idx,
            "cjk_hint": cjk_hint,
            "tripped": True,
            "rule": "verbatim_repeat",
            "count": len(short_exact_window),
            "detail": f"{len(short_exact_window)} consecutive identical short replies",
        }

    # Trailing substantive-tool-free replies (respecting batched async wakeup credits!)
    trailing_empty_recs: List[Dict[str, Any]] = []
    wakeup_credits_in_tail = 0
    for rec in reversed(planner_records):
        if rec["substantive_tcs"]:
            break
        trailing_empty_recs.append(rec)
        if rec["had_wakeup"]:
            wakeup_credits_in_tail += 1
    trailing_empty_recs.reverse()

    total_empty = len(trailing_empty_recs)
    eff_max_empty = max_empty + wakeup_credits_in_tail
    eff_max_split = max_long_split + wakeup_credits_in_tail

    if total_empty >= eff_max_empty:
        fence_state: Optional[Tuple[str, int]] = None
        unjustified_streak = 1
        for idx in range(1, total_empty):
            prev_rec = trailing_empty_recs[idx - 1]
            curr_rec = trailing_empty_recs[idx]
            prev_txt = prev_rec["content"]
            curr_txt = curr_rec["content"]

            fence_state = advance_fence_state(prev_txt, fence_state)
            prev_incomplete_or_long = (
                (fence_state is not None)
                or is_step_max_tokens(prev_rec["step"], long_tok_thresh)
                or bool(curr_rec["had_wakeup"])
            )

            norm_p = normalize_reply_text(prev_txt)
            norm_c = normalize_reply_text(curr_txt)
            is_distinct = (text_similarity(norm_p, norm_c) < sim_thresh) if (norm_p and norm_c) else True

            if prev_incomplete_or_long and is_distinct:
                unjustified_streak = 1
            else:
                unjustified_streak += 1

        if unjustified_streak >= max_empty:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "empty_continuation",
                "count": unjustified_streak,
                "detail": f"{unjustified_streak} consecutive complete replies without substantive tool calls or user input",
            }
        if total_empty >= eff_max_split:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "empty_continuation",
                "count": total_empty,
                "detail": f"{total_empty} consecutive split continuations reached safety budget ({eff_max_split})",
            }

    for csig, ccount in total_cmd_counts.items():
        if ccount >= max_poll_budget:
            ctool = csig.split(":", 1)[0]
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": ccount,
                "detail": f"command '{ctool}' exceeded single-turn polling budget ({ccount}/{max_poll_budget})",
            }

    if stagnant_tool_seq:
        tail_sig = stagnant_tool_seq[-1]
        tail_tool = tail_sig.split(":", 1)[0]
        streak = 0
        for s in reversed(stagnant_tool_seq):
            if s == tail_sig:
                streak += 1
            else:
                break
        ident_limit = max_cmd_ident if tail_tool in COMMAND_TOOLS else max_ident_tools
        if streak >= ident_limit:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": streak,
                "detail": f"stagnant '{tail_tool}' repeated {streak}x with identical args and unchanging/error output",
            }

    for period in (2, 3):
        needed = period * max_cycle_reps
        if len(stagnant_tool_seq) >= needed:
            window = stagnant_tool_seq[-needed:]
            unit = window[:period]
            if len(set(unit)) > 1:
                if all(window[k * period : (k + 1) * period] == unit for k in range(1, max_cycle_reps)):
                    cycle_names = " -> ".join(u.split(":", 1)[0] for u in unit)
                    return {
                        "anchor_step_idx": anchor_step_idx,
                        "latest_step_idx": latest_step_idx,
                        "cjk_hint": cjk_hint,
                        "tripped": True,
                        "rule": "tool_cycle_spin",
                        "count": max_cycle_reps,
                        "detail": f"stagnant {period}-step tool cycle ({cycle_names}) repeated {max_cycle_reps}x without progress",
                    }

    return {
        "anchor_step_idx": anchor_step_idx,
        "latest_step_idx": latest_step_idx,
        "cjk_hint": cjk_hint,
        "tripped": False,
        "rule": "",
        "count": 0,
        "detail": "",
    }


def sync_session_epoch_and_mutations(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    steps: List[Dict[str, Any]],
    input_sig: str,
) -> Dict[str, Any]:
    conv_id = sess["conversation_id"]
    epoch = int(sess["epoch"])
    cursor_idx = int(sess["cursor_step_idx"])
    prev_latest = int(sess["last_seen_step_idx"])
    prev_user_idx = int(sess["last_user_step_idx"])
    prev_chk_idx = int(sess["last_checkpoint_idx"])
    prev_input_sig = str(sess["last_user_input_sig"] or "")

    curr_latest = max((int(s.get("step_index", -1)) for s in steps), default=-1)
    curr_user_idx = prev_user_idx
    curr_chk_idx = prev_chk_idx
    confirmed_written_paths: Set[str] = set()

    for i, st in enumerate(steps):
        sidx = int(st.get("step_index", -1))
        stype = st.get("type")
        if stype == "USER_INPUT" and sidx > curr_user_idx:
            curr_user_idx = sidx
        elif stype == "CHECKPOINT" and sidx > curr_chk_idx:
            curr_chk_idx = sidx
        elif stype == "PLANNER_RESPONSE" and sidx > cursor_idx:
            raw_tcs = st.get("tool_calls") or []
            if isinstance(raw_tcs, list):
                has_result = (i + 1 < len(steps)) and (steps[i + 1].get("type") == "GENERIC")
                result_txt = str(steps[i + 1].get("content") or "") if has_result else ""
                if has_result and not ERROR_RESULT_RE.search(result_txt):
                    for tc in raw_tcs:
                        if isinstance(tc, dict) and str(tc.get("name") or "").strip().lower() in MUTATING_TOOLS:
                            args_d = unwrap_args_dict(tc.get("args"))
                            rp = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
                            if rp:
                                _, nkey = resolve_target_path(rp)
                                if nkey:
                                    confirmed_written_paths.add(nkey)

    reset_triggered = False

    if 0 <= curr_latest < prev_latest:
        epoch += 1
        cursor_idx = curr_latest
        curr_user_idx = max((int(s.get("step_index", -1)) for s in steps if s.get("type") == "USER_INPUT"), default=-1)
        curr_chk_idx = max((int(s.get("step_index", -1)) for s in steps if s.get("type") == "CHECKPOINT"), default=-1)
        reset_triggered = True
    elif curr_user_idx > prev_user_idx or curr_chk_idx > prev_chk_idx:
        epoch += 1
        cursor_idx = max(cursor_idx, curr_user_idx, curr_chk_idx)
        reset_triggered = True
    elif input_sig and prev_input_sig and input_sig != prev_input_sig:
        epoch += 1
        if curr_latest >= 0:
            cursor_idx = max(cursor_idx, curr_latest)
        reset_triggered = True

    now = time.time()
    if reset_triggered:
        sess.update(
            {
                "epoch": epoch,
                "cursor_step_idx": cursor_idx,
                "last_seen_step_idx": max(curr_latest, -1),
                "last_user_step_idx": curr_user_idx,
                "last_checkpoint_idx": curr_chk_idx,
                "last_user_input_sig": input_sig or prev_input_sig,
                "progress_anchor_step_idx": cursor_idx,
                "tripped": 0,
                "trip_id": "",
                "tripped_rule": "",
                "tripped_count": 0,
                "tripped_reason": "",
                "error_injected": 0,
                "reentry_count": 0,
                "pending_read_slice": "",
                "pending_read_version": "",
                "pending_read_path": "",
                "pending_read_label": "",
                "pending_read_count": 0,
                "updated_at": now,
            }
        )
        conn.execute("DELETE FROM read_events WHERE conversation_id = ? AND epoch < ?;", (conv_id, epoch))
    else:
        if curr_latest > prev_latest:
            sess["last_seen_step_idx"] = curr_latest
        if input_sig and not prev_input_sig:
            sess["last_user_input_sig"] = input_sig
        sess["updated_at"] = now
        for nkey in confirmed_written_paths:
            conn.execute(
                "DELETE FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ?;",
                (conv_id, epoch, nkey),
            )

    conn.execute(
        """
        UPDATE sessions SET
            epoch = :epoch,
            cursor_step_idx = :cursor_step_idx,
            last_seen_step_idx = :last_seen_step_idx,
            last_user_step_idx = :last_user_step_idx,
            last_checkpoint_idx = :last_checkpoint_idx,
            last_user_input_sig = :last_user_input_sig,
            verified_progress_seq = :verified_progress_seq,
            progress_anchor_step_idx = :progress_anchor_step_idx,
            tripped = :tripped,
            trip_id = :trip_id,
            tripped_rule = :tripped_rule,
            tripped_count = :tripped_count,
            tripped_reason = :tripped_reason,
            error_injected = :error_injected,
            reentry_count = :reentry_count,
            pending_read_slice = :pending_read_slice,
            pending_read_version = :pending_read_version,
            pending_read_path = :pending_read_path,
            pending_read_label = :pending_read_label,
            pending_read_count = :pending_read_count,
            updated_at = :updated_at
        WHERE conversation_id = :conversation_id;
        """,
        sess,
    )
    return sess


def build_read_deny_reason(label: str, attempt: int, terminate_at: int, use_zh: bool) -> str:
    remaining = max(0, terminate_at - attempt)
    if use_zh:
        tail = (
            f"若继续重复读取同一未修改区间（再读 {remaining} 次达第 {terminate_at} 次），将自动中止当前轮次。"
            if remaining > 0
            else f"已达第 {terminate_at} 次重复读取上限，即将中止当前轮次。"
        )
        return (
            f"[Loop Guard AGY] 已拒绝第 {attempt} 次重复读取 `{label}`：该文件区间在磁盘上未发生修改，"
            f"且内容已在上方上下文中，请勿重复读取同一区间。若原本想往下翻页，请传入新的 StartLine 或 ByteOffset；"
            f"否则请直接基于已有上下文推进下一步（修改文件、执行命令或直接回复）。{tail}"
        )
    tail_en = (
        f"Repeating this unchanged read {remaining} more time(s) (at #{terminate_at}) will stop the current turn."
        if remaining > 0
        else f"Reached #{terminate_at} unchanged read limit; stopping current turn."
    )
    return (
        f"[Loop Guard AGY] Denied redundant read #{attempt} of `{label}`: this file range is unchanged on disk "
        f"and is already present in your context above. Do not read the same unchanged range again. "
        f"If you meant to paginate further down, pass a new StartLine or ByteOffset; otherwise proceed "
        f"directly to your next step (edit code, run commands, or answer the user). {tail_en}"
    )


def build_user_error_message(rule: str, count: int, detail: str, use_zh: bool) -> str:
    if use_zh:
        rule_labels = {
            "empty_continuation": f"连续 {count} 次无工具自续写",
            "verbatim_repeat": f"连续 {count} 次高度相似回复",
            "readonly_file_loop": f"累计 {count} 次重复读取未修改的文件区间（{detail}）",
            "identical_tool_spin": f"同一工具无进展重复调用 {count} 次",
            "tool_cycle_spin": f"工具无进展重复循环 {count} 轮",
        }
        reason_zh = rule_labels.get(rule, detail)
        return (
            f"Loop Guard AGY：检测到当前对话出现异常循环（{reason_zh}），已自动中止本轮执行。"
            f"发送新消息即可继续对话。"
        )
    return (
        f"Loop Guard AGY: Stopped repetitive loop ({detail}). "
        f"Send a new message to continue."
    )


def spawn_async_alert_worker(trip_id: str) -> None:
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | getattr(
            subprocess, "DETACHED_PROCESS", 0x00000008
        )
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True

    try:
        subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--deliver-alert", "--trip-id", trip_id],
            env=os.environ.copy(),
            **kwargs,
        )
    except Exception:
        pass


def post_json_with_hard_deadline(url: str, payload_bytes: bytes, deadline_sec: float = 2.5) -> bool:
    ok = [False]

    def _worker() -> None:
        try:
            req = urllib.request.Request(
                url,
                data=payload_bytes,
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=min(2.0, deadline_sec)) as resp:
                resp.read(512)
                if 200 <= int(getattr(resp, "status", 200)) < 400:
                    ok[0] = True
        except Exception:
            pass

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=deadline_sec)
    return ok[0]


def run_deliver_alert_worker(target_trip_id: str = "") -> int:
    """Drain pending notifications from SQLite `alert_outbox` with deduplication and bounded retry."""
    cfg = load_runtime_config()
    bark_url = str(cfg.get("bark_url") or "").strip().rstrip("/")
    webhook_url = str(cfg.get("webhook_url") or "").strip()
    if not bark_url and not webhook_url:
        return 0

    conn = open_db()
    claimed_rows: List[Dict[str, Any]] = []
    try:
        conn.execute("BEGIN IMMEDIATE;")
        if target_trip_id:
            rows = conn.execute(
                "SELECT * FROM alert_outbox WHERE trip_id = ? AND status = 'pending' AND attempts < 2;",
                (target_trip_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alert_outbox WHERE status = 'pending' AND attempts < 2 ORDER BY created_at ASC LIMIT 5;"
            ).fetchall()
        now = time.time()
        for r in rows:
            conn.execute(
                "UPDATE alert_outbox SET status = 'sending', attempts = attempts + 1, updated_at = ? WHERE trip_id = ?;",
                (now, r["trip_id"]),
            )
            claimed_rows.append(dict(r))
        conn.execute("COMMIT;")
    finally:
        conn.close()

    include_details = bool(cfg.get("include_details_in_alerts", False))
    for item in claimed_rows:
        tid = str(item["trip_id"])
        conv_id = str(item["conversation_id"])
        rule = str(item["rule"])
        count = int(item["count"])
        detail = str(item["detail"])
        anon_session = short_sig(conv_id)[:8]
        summary = detail if include_details else f"rule={rule}, count={count}"

        title = "Loop Guard AGY"
        body = f"[{anon_session}] {detail}" if (include_details and detail) else f"[{anon_session}] Stopped {rule} (count={count})"

        delivered_all = True
        for attempt_try in range(2):
            ok_bark = True
            ok_hook = True
            if bark_url:
                b_payload = json.dumps({"title": title, "body": body, "group": "loop-guard-agy"}).encode("utf-8")
                ok_bark = post_json_with_hard_deadline(bark_url, b_payload, deadline_sec=2.0)
            if webhook_url:
                w_payload = json.dumps(
                    {
                        "event": "loop_guard_tripped",
                        "tripId": tid,
                        "sessionHash": anon_session,
                        "rule": rule,
                        "count": count,
                        "summary": summary,
                        "text": f"{title}: {body}",
                        "content": f"{title}: {body}",
                    }
                ).encode("utf-8")
                ok_hook = post_json_with_hard_deadline(webhook_url, w_payload, deadline_sec=2.0)
            if ok_bark and ok_hook:
                delivered_all = True
                break
            delivered_all = False
            if attempt_try == 0:
                time.sleep(0.2)

        c2 = open_db()
        try:
            c2.execute("BEGIN IMMEDIATE;")
            c2.execute(
                "UPDATE alert_outbox SET status = ?, updated_at = ? WHERE trip_id = ?;",
                ("sent" if delivered_all else "failed", time.time(), tid),
            )
            c2.execute("COMMIT;")
        finally:
            c2.close()

    return 0


def handle_pretooluse(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    cfg: Dict[str, Any],
    hook_in: Dict[str, Any],
    use_zh: bool,
) -> Dict[str, Any]:
    tool_call = hook_in.get("toolCall")
    if not isinstance(tool_call, dict):
        return {"decision": "allow"}

    tname = str(tool_call.get("name") or "").strip().lower()
    if tname not in READONLY_FILE_TOOLS:
        return {"decision": "allow"}

    cwd = str(hook_in.get("cwd") or "")
    ws_raw = hook_in.get("workspacePaths")
    ws_paths = [str(x) for x in ws_raw] if isinstance(ws_raw, list) else []

    slice_key, label, resolved_path, norm_key, byte_offset = build_readonly_slice_identity(
        tname, tool_call.get("args"), cwd, ws_paths
    )
    version_key = compute_file_version_live(resolved_path, byte_offset=byte_offset)
    if version_key is None:
        return {"decision": "allow"}

    conv_id = sess["conversation_id"]
    epoch = int(sess["epoch"])
    call_key, step_idx, tc_id = make_tool_call_key(hook_in, slice_key)

    existing = conn.execute(
        "SELECT outcome, attempt_num FROM read_events WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
        (conv_id, epoch, call_key),
    ).fetchone()

    deny_at = int(cfg.get("read_deny_threshold", 3))
    term_at = int(cfg.get("read_terminate_threshold", 5))

    if existing is not None:
        attempt = int(existing["attempt_num"])
        if existing["outcome"] == "denied":
            return {"decision": "deny", "reason": build_read_deny_reason(label, attempt, term_at, use_zh)}
        return {"decision": "allow"}

    # Exclude reads that errored in PostToolUse (`outcome != 'errored'`)
    stats_row = conn.execute(
        """
        SELECT
            SUM(CASE WHEN outcome != 'errored' THEN 1 ELSE 0 END) AS active_cnt,
            SUM(CASE WHEN outcome IN ('allowed', 'completed') THEN 1 ELSE 0 END) AS in_ctx_cnt
        FROM read_events
        WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ?;
        """,
        (conv_id, epoch, slice_key, version_key),
    ).fetchone()

    prev_active = int(stats_row["active_cnt"] or 0)
    prev_in_ctx = int(stats_row["in_ctx_cnt"] or 0)
    attempt = prev_active + 1

    should_deny = (attempt >= deny_at) and (prev_in_ctx >= 1)
    if cfg.get("dry_run", False):
        if should_deny:
            sys.stderr.write(f"[loop-guard-agy dry_run] Would deny read #{attempt} of {label}\n")
        should_deny = False

    outcome = "denied" if should_deny else "allowed"
    conn.execute(
        """
        INSERT INTO read_events (
            conversation_id, epoch, call_key, step_idx, tool_call_id,
            norm_path, slice_key, version_key, label, outcome, attempt_num, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (conv_id, epoch, call_key, step_idx, tc_id, norm_key, slice_key, version_key, label, outcome, attempt, time.time()),
    )

    if should_deny and attempt >= term_at:
        conn.execute(
            """
            UPDATE sessions SET
                pending_read_slice = ?,
                pending_read_version = ?,
                pending_read_path = ?,
                pending_read_label = ?,
                pending_read_count = ?,
                updated_at = ?
            WHERE conversation_id = ?;
            """,
            (slice_key, version_key, resolved_path, label, attempt, time.time(), conv_id),
        )

    if should_deny:
        return {"decision": "deny", "reason": build_read_deny_reason(label, attempt, term_at, use_zh)}
    return {"decision": "allow"}


def handle_posttooluse(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    hook_in: Dict[str, Any],
) -> Dict[str, Any]:
    """Verify actual completion vs failure of read and mutating tools in `PostToolUse`."""
    tool_call = hook_in.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}

    tname = str(tool_call.get("name") or "").strip().lower()
    err_str = str(hook_in.get("error") or "").strip()
    conv_id = sess["conversation_id"]
    epoch = int(sess["epoch"])
    cwd = str(hook_in.get("cwd") or "")
    ws_raw = hook_in.get("workspacePaths")
    ws_paths = [str(x) for x in ws_raw] if isinstance(ws_raw, list) else []

    if tname in READONLY_FILE_TOOLS:
        slice_key, _, _, _, _ = build_readonly_slice_identity(tname, tool_call.get("args"), cwd, ws_paths)
        call_key, _, tc_id = make_tool_call_key(hook_in, slice_key)
        new_outcome = "errored" if err_str else "completed"
        if tc_id:
            conn.execute(
                """
                UPDATE read_events SET outcome = ?
                WHERE conversation_id = ? AND epoch = ? AND (call_key = ? OR tool_call_id = ?) AND outcome = 'allowed';
                """,
                (new_outcome, conv_id, epoch, call_key, tc_id),
            )
        else:
            conn.execute(
                """
                UPDATE read_events SET outcome = ?
                WHERE conversation_id = ? AND epoch = ? AND call_key = ? AND outcome = 'allowed';
                """,
                (new_outcome, conv_id, epoch, call_key),
            )
    elif tname in MUTATING_TOOLS and not err_str:
        # Verified successful write in PostToolUse -> invalidate target file's read ledger & advance progress anchor
        args_d = unwrap_args_dict(tool_call.get("args"))
        rp = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
        if rp:
            _, nkey = resolve_target_path(rp, cwd, ws_paths)
            if nkey:
                conn.execute(
                    "DELETE FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ?;",
                    (conv_id, epoch, nkey),
                )
        step_raw = hook_in.get("stepIdx")
        p_anchor = int(step_raw) if (isinstance(step_raw, int) and not isinstance(step_raw, bool)) else int(sess["last_seen_step_idx"])
        conn.execute(
            """
            UPDATE sessions SET
                verified_progress_seq = verified_progress_seq + 1,
                progress_anchor_step_idx = MAX(progress_anchor_step_idx, ?),
                pending_read_slice = '',
                pending_read_version = '',
                pending_read_count = 0,
                updated_at = ?
            WHERE conversation_id = ?;
            """,
            (p_anchor, time.time(), conv_id),
        )

    return {}


def run_hook_mode(explicit_event: str = "") -> int:
    global BOUND_HOOK_EVENT
    BOUND_HOOK_EVENT = explicit_event

    raw_bytes = sys.stdin.buffer.read(2 * 1024 * 1024)
    raw = raw_bytes.decode("utf-8", errors="replace").strip()
    if not raw:
        emit_json(fallback_payload_for_event(explicit_event))
        return 0

    try:
        hook_in = json.loads(raw)
    except Exception:
        emit_json(fallback_payload_for_event(explicit_event))
        return 0

    if not isinstance(hook_in, dict):
        emit_json(fallback_payload_for_event(explicit_event))
        return 0

    event_name = explicit_event or str(hook_in.get("hookEventName") or "").strip()
    if not event_name:
        event_name = "PreToolUse" if "toolCall" in hook_in else "PreInvocation"
    BOUND_HOOK_EVENT = event_name

    cfg = load_runtime_config()
    if not cfg.get("enabled", True):
        emit_json(fallback_payload_for_event(event_name))
        return 0

    conv_id = str(hook_in.get("conversationId") or "default").strip() or "default"
    last_user_input = str(hook_in.get("lastUserInput") or "")
    input_sig = short_sig(last_user_input) if last_user_input else ""

    transcript_path = resolve_transcript_path(
        transcript_path=str(hook_in.get("transcriptPath") or ""),
        artifact_dir=str(hook_in.get("artifactDirectoryPath") or ""),
        conv_id=conv_id,
    )

    steps: List[Dict[str, Any]] = []
    incomplete_tail = False
    if transcript_path:
        try:
            steps, incomplete_tail = read_tail_steps(transcript_path)
        except Exception:
            steps, incomplete_tail = [], False

    use_zh = has_cjk(last_user_input) or any(has_cjk(str(s.get("content") or "")) for s in steps[-6:])

    conn = open_db()
    sleep_needed = 0.0
    outbox_trip_id: str = ""
    response_payload: Dict[str, Any] = fallback_payload_for_event(event_name)

    try:
        conn.execute("BEGIN IMMEDIATE;")
        if uuid.uuid4().int % 64 == 0:
            prune_expired_state(conn)

        sess = ensure_session_row(conn, conv_id)
        sess = sync_session_epoch_and_mutations(conn, sess, steps, input_sig)

        if event_name == "PreToolUse":
            response_payload = handle_pretooluse(conn, sess, cfg, hook_in, use_zh)
            conn.execute("COMMIT;")
        elif event_name == "PostToolUse":
            response_payload = handle_posttooluse(conn, sess, hook_in)
            conn.execute("COMMIT;")
        else:
            # PreInvocation or PostInvocation
            if int(sess["tripped"]) == 1:
                reentry = int(sess["reentry_count"]) + 1
                backoff_after = int(cfg.get("reentry_backoff_after", 3))
                max_sleep = float(cfg.get("reentry_max_sleep_sec", 1.5))
                if event_name == "PreInvocation" and reentry >= backoff_after and max_sleep > 0:
                    sleep_needed = min(max_sleep, 0.25 * (reentry - backoff_after + 1))

                out_re: Dict[str, Any] = {"terminationBehavior": "terminate"}
                inj = int(sess["error_injected"])
                if inj == 0:
                    msg = build_user_error_message(
                        str(sess["tripped_rule"] or "loop"),
                        int(sess["tripped_count"] or 3),
                        str(sess["tripped_reason"] or "repetitive loop detected"),
                        use_zh,
                    )
                    out_re["injectSteps"] = [{"errorMessage": {"userMessage": msg}}]
                    inj = 1

                conn.execute(
                    "UPDATE sessions SET reentry_count = ?, error_injected = ?, updated_at = ? WHERE conversation_id = ?;",
                    (reentry, inj, time.time(), conv_id),
                )
                conn.execute("COMMIT;")
                response_payload = out_re
            else:
                analysis = (
                    inspect_transcript_for_loops(
                        steps,
                        cfg,
                        cursor_step_idx=int(sess["cursor_step_idx"]),
                        progress_anchor_step_idx=int(sess["progress_anchor_step_idx"]),
                    )
                    if (steps and not incomplete_tail)
                    else {
                        "anchor_step_idx": int(sess["cursor_step_idx"]),
                        "latest_step_idx": -1,
                        "cjk_hint": use_zh,
                        "tripped": False,
                        "rule": "",
                        "count": 0,
                        "detail": "",
                    }
                )
                use_zh = bool(analysis["cjk_hint"] or use_zh)

                # Stage 2 file-read termination runs ONLY on PreInvocation after re-statting the file on disk!
                term_at = int(cfg.get("read_terminate_threshold", 5))
                if (
                    event_name == "PreInvocation"
                    and not analysis["tripped"]
                    and int(sess["pending_read_count"]) >= term_at
                    and sess["pending_read_version"]
                ):
                    # Extract byte_offset from pending_read_slice (`...|B=<offset>|...`) for matching content sample
                    m_bo = re.search(r"\|B=(\d+)\|", str(sess["pending_read_slice"] or ""))
                    bo_val = int(m_bo.group(1)) if m_bo else 0
                    live_ver = compute_file_version_live(str(sess["pending_read_path"]), byte_offset=bo_val)
                    if live_ver is not None and live_ver == str(sess["pending_read_version"]):
                        analysis = {
                            "anchor_step_idx": analysis["anchor_step_idx"],
                            "latest_step_idx": analysis["latest_step_idx"],
                            "cjk_hint": use_zh,
                            "tripped": True,
                            "rule": "readonly_file_loop",
                            "count": int(sess["pending_read_count"]),
                            "detail": f"unchanged file range '{sess['pending_read_label']}' requested {sess['pending_read_count']}x",
                        }
                    else:
                        conn.execute(
                            """
                            UPDATE sessions SET
                                pending_read_slice = '',
                                pending_read_version = '',
                                pending_read_path = '',
                                pending_read_label = '',
                                pending_read_count = 0
                            WHERE conversation_id = ?;
                            """,
                            (conv_id,),
                        )

                if analysis["tripped"]:
                    rule = str(analysis["rule"])
                    count = int(analysis["count"])
                    detail = str(analysis["detail"])
                    if cfg.get("dry_run", False):
                        sys.stderr.write(f"[loop-guard-agy dry_run] Would terminate ({rule}): {detail}\n")
                        conn.execute("COMMIT;")
                        response_payload = {}
                    else:
                        now = time.time()
                        trip_id = uuid.uuid4().hex[:16]
                        msg = build_user_error_message(rule, count, detail, use_zh)
                        conn.execute(
                            """
                            UPDATE sessions SET
                                tripped = 1,
                                trip_id = ?,
                                tripped_at = ?,
                                tripped_rule = ?,
                                tripped_count = ?,
                                tripped_reason = ?,
                                error_injected = 1,
                                reentry_count = 0,
                                total_trips = total_trips + 1,
                                updated_at = ?
                            WHERE conversation_id = ?;
                            """,
                            (trip_id, now, rule, count, detail, now, conv_id),
                        )
                        if cfg.get("bark_url") or cfg.get("webhook_url"):
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO alert_outbox
                                    (trip_id, conversation_id, rule, count, detail, status, attempts, created_at, updated_at)
                                VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?);
                                """,
                                (trip_id, conv_id, rule, count, detail, now, now),
                            )
                            outbox_trip_id = trip_id
                        conn.execute("COMMIT;")
                        response_payload = {
                            "injectSteps": [{"errorMessage": {"userMessage": msg}}],
                            "terminationBehavior": "terminate",
                        }
                else:
                    conn.execute("COMMIT;")
                    response_payload = {}
    except Exception as exc:
        try:
            conn.execute("ROLLBACK;")
        except Exception:
            pass
        sys.stderr.write(f"[loop-guard-agy] state transaction warning: {type(exc).__name__}\n")
        response_payload = fallback_payload_for_event(event_name)
    finally:
        conn.close()

    if sleep_needed > 0:
        time.sleep(sleep_needed)

    # Flush protocol JSON BEFORE spawning detached outbox delivery worker
    emit_json(response_payload)

    if outbox_trip_id:
        spawn_async_alert_worker(outbox_trip_id)
    return 0


def run_selftest() -> int:
    cfg = dict(DEFAULT_CONFIG)

    # 1. SQLite WAL version gate verification (`3.50.4` -> False; `3.53.4` -> True)
    assert not is_sqlite_wal_safe((3, 50, 4)), "3.50.4 must NOT enable WAL"
    assert is_sqlite_wal_safe((3, 50, 7)), "3.50.7 backport is WAL-safe"
    assert is_sqlite_wal_safe((3, 51, 3)), "3.51.3+ is WAL-safe"
    assert is_sqlite_wal_safe((3, 53, 4)), "3.53.4 is WAL-safe"

    # 2. Verbatim repeat self-continuation -> stops at 3
    s_rep = [
        {"step_index": 0, "type": "USER_INPUT", "content": "请检查配置文件格式"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第1次）。"},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第2次）。"},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第3次）。"},
    ]
    r_rep = inspect_transcript_for_loops(s_rep, cfg)
    assert r_rep["tripped"] and r_rep["rule"] == "verbatim_repeat", f"Self-test 2 failed: {r_rep}"

    # 3. 5-chunk `~~~` code fence split (< 7000 tokens each) -> allowed
    s_tilde: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "输出完整示例模块"}]
    for idx in range(1, 5):
        pref = "~~~python\n" if idx == 1 else ""
        s_tilde.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 1800, "content": f"{pref}def f{idx}(): return 'chunk_{idx}'"})
    s_tilde.append({"step_index": 5, "type": "PLANNER_RESPONSE", "output_tokens": 900, "content": "def f5(): return 'chunk_5'\n~~~\n完成。"})
    assert not inspect_transcript_for_loops(s_tilde, cfg)["tripped"], "Self-test 3 failed on ~~~ fence continuation"

    # 4. 3 distinct edits accompanied by identical status prose -> allowed
    s_prog: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Update 3 modules"}]
    for idx in range(1, 4):
        s_prog.append(
            {
                "step_index": idx * 2 - 1,
                "type": "PLANNER_RESPONSE",
                "content": "Applying the module update and verifying syntax now.",
                "tool_calls": [{"name": "edit_file", "args": {"Path": f"m{idx}.py", "Replacement": f"V={idx}"}}],
            }
        )
        s_prog.append({"step_index": idx * 2, "type": "GENERIC", "content": "Made 1 replacement."})
    assert not inspect_transcript_for_loops(s_prog, cfg)["tripped"], "Self-test 4 false-positived on status boilerplate"

    # 5. Command classifier & timestamp scrubbing checks
    assert classify_shell_command("git --no-optional-locks status") == "READONLY"
    assert classify_shell_command("Get-Content ./mv.txt") == "READONLY"
    assert classify_shell_command("git branch review-example") == "MUTATING"
    assert classify_shell_command("git diff --output=changes.txt") == "MUTATING"
    assert classify_shell_command("ls 2>nul.log") == "MUTATING"
    assert scrub_volatile_timestamps("Created At: 2026-11-28T10:00:01+08:00\nGPU 40%") == "GPU 40%"

    print("Loop Guard AGY v1.2.0 self-test PASSED.")
    return 0


def run_cli_mode(args: argparse.Namespace) -> int:
    if args.selftest:
        return run_selftest()

    if args.deliver_alert:
        return run_deliver_alert_worker(args.trip_id or "")

    if args.set_param:
        if "=" not in args.set_param:
            print("Invalid format. Use: --set key=value (e.g. --set read_deny_threshold=3)")
            return 1
        k, v = [x.strip() for x in args.set_param.split("=", 1)]
        disk_cfg = load_disk_config()
        candidate = dict(disk_cfg)
        candidate[k] = v
        try:
            validated = sanitize_config_dict(candidate, strict=True)
        except ValueError as exc:
            print(f"Configuration error: {exc}")
            return 1
        saved_path = save_disk_config(validated)
        shown_val = mask_url(str(validated[k])) if k in ("bark_url", "webhook_url") else repr(validated[k])
        print(f"Updated {k} = {shown_val} ({saved_path})")
        return 0

    if args.reset is not None:
        target = args.reset.strip()
        conn = open_db()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            now = time.time()
            if target in ("", "all"):
                cur = conn.execute(
                    """
                    UPDATE sessions SET
                        epoch = epoch + 1,
                        cursor_step_idx = last_seen_step_idx,
                        progress_anchor_step_idx = last_seen_step_idx,
                        tripped = 0,
                        trip_id = '',
                        error_injected = 0,
                        reentry_count = 0,
                        pending_read_slice = '',
                        pending_read_version = '',
                        pending_read_count = 0,
                        updated_at = ?;
                    """,
                    (now,),
                )
                conn.execute("DELETE FROM read_events;")
                cleared = cur.rowcount
            else:
                cur = conn.execute(
                    """
                    UPDATE sessions SET
                        epoch = epoch + 1,
                        cursor_step_idx = last_seen_step_idx,
                        progress_anchor_step_idx = last_seen_step_idx,
                        tripped = 0,
                        trip_id = '',
                        error_injected = 0,
                        reentry_count = 0,
                        pending_read_slice = '',
                        pending_read_version = '',
                        pending_read_count = 0,
                        updated_at = ?
                    WHERE conversation_id = ?;
                    """,
                    (now, target),
                )
                conn.execute("DELETE FROM read_events WHERE conversation_id = ?;", (target,))
                cleared = cur.rowcount
            conn.execute("COMMIT;")
        finally:
            conn.close()
        print(f"Reset {cleared} session(s).")
        return 0

    cfg = load_runtime_config()
    conn = open_db()
    try:
        total_tracked = conn.execute("SELECT COUNT(*) AS c FROM sessions;").fetchone()["c"]
        tripped_rows = conn.execute(
            "SELECT * FROM sessions WHERE tripped = 1 OR total_trips > 0 ORDER BY updated_at DESC LIMIT 25;"
        ).fetchall()
    finally:
        conn.close()

    journal_mode = "WAL" if is_sqlite_wal_safe() else "DELETE (WAL-reset safe fallback)"
    print("=== Loop Guard AGY v1.2.0 Status ===")
    print(f"Enabled                        : {cfg.get('enabled', True)} (dry_run={cfg.get('dry_run', False)})")
    print(f"SQLite engine                  : {sqlite3.sqlite_version} ({journal_mode})")
    print(
        f"Empty continuations limit      : {cfg.get('max_empty_continuations')} replies "
        f"(relaxed to {cfg.get('max_long_split_continuations')} for unclosed ```/~~~ or >={cfg.get('long_output_tokens_threshold')} tok)"
    )
    print(
        f"Unchanged file-read guard      : PreToolUse deny at #{cfg.get('read_deny_threshold')}-#{int(cfg.get('read_terminate_threshold', 5)) - 1}, "
        f"PreInvocation terminate at #{cfg.get('read_terminate_threshold')}"
    )
    print(f"Max similar replies            : {cfg.get('max_similar_replies')} (>= {float(cfg.get('similarity_threshold', 0.78)):.0%} similarity)")
    print(
        f"Stagnant tool limits           : {cfg.get('max_identical_tool_calls')}x non-cmd, "
        f"{cfg.get('max_identical_command_calls')}x stagnant cmd (polling budget: {cfg.get('max_polling_command_budget')})"
    )
    print(f"Bark notification URL          : {mask_url(str(cfg.get('bark_url') or ''))}")
    print(f"Webhook notification URL       : {mask_url(str(cfg.get('webhook_url') or ''))}")
    print(f"Sessions tracked               : {total_tracked}")
    if tripped_rows:
        print("\nSessions with Loop History:")
        for st in tripped_rows:
            cid = str(st["conversation_id"])
            status_str = "STOPPED (LOCKED)" if int(st["tripped"]) == 1 else "ACTIVE"
            print(
                f"  - {cid}: {status_str} | total_stops={st['total_trips']} "
                f"| last_rule={st['tripped_rule'] or '-'} | retries_blocked={st['reentry_count']}"
            )
    else:
        print("Stopped sessions               : None")
    return 0


def main() -> int:
    global BOUND_HOOK_EVENT
    parser = argparse.ArgumentParser(description="Loop Guard AGY v1.2.0 CLI & lifecycle hook")
    parser.add_argument(
        "--hook-event",
        choices=["PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation"],
        default="",
        help="Explicitly bind lifecycle hook event before reading stdin",
    )
    parser.add_argument("--probe", action="store_true", help="Zero-stdin interpreter & module readiness probe")
    parser.add_argument("--status", action="store_true", help="Show rules and session history")
    parser.add_argument("--selftest", action="store_true", help="Run offline self-tests")
    parser.add_argument("--set", dest="set_param", type=str, default="", help="Update a setting (key=value)")
    parser.add_argument("--reset", nargs="?", const="all", default=None, help="Reset session state ('all' or exact conversationId)")
    parser.add_argument("--deliver-alert", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--conv", type=str, default="", help=argparse.SUPPRESS)
    parser.add_argument("--trip-id", type=str, default="", help=argparse.SUPPRESS)

    for idx, arg in enumerate(sys.argv[1:]):
        if arg == "--hook-event" and idx + 2 <= len(sys.argv[1:]):
            BOUND_HOOK_EVENT = sys.argv[idx + 2]
        elif arg.startswith("--hook-event="):
            BOUND_HOOK_EVENT = arg.split("=", 1)[1]

    args = parser.parse_args()
    if args.probe:
        return 0
    if args.hook_event:
        return run_hook_mode(explicit_event=args.hook_event)

    has_cli_flag = bool(
        args.status or args.selftest or args.set_param or (args.reset is not None) or args.deliver_alert
    )
    if has_cli_flag:
        return run_cli_mode(args)
    return run_hook_mode(explicit_event="")


if __name__ == "__main__":
    rc = 0
    try:
        rc = main()
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 0
        if rc != 0 and (BOUND_HOOK_EVENT or len(sys.argv) == 1):
            emit_json(fallback_payload_for_event(BOUND_HOOK_EVENT))
            rc = 0
    except BaseException:
        if BOUND_HOOK_EVENT or len(sys.argv) == 1:
            emit_json(fallback_payload_for_event(BOUND_HOOK_EVENT))
            rc = 0
        else:
            raise
    sys.exit(rc)
