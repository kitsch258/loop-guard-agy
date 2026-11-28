#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Loop Guard AGY (v1.3.4) — Conversation loop guard plugin for Google Antigravity.

Standard-library Python >= 3.8 lifecycle hook (`PreToolUse`, `PostToolUse`,
`PreInvocation`, `PostInvocation`) compatible with Windows, macOS, and Linux
across Antigravity Desktop, Web Remote-Control, IDE, and CLI (`agy`).

Key v1.3.4 design properties:
  1. Single-spawn `--hook-event` binding with static JSON fallbacks, 16 MiB
     stdin buffer, isolated path-derived fallback IDs when `conversationId` is
     absent, and unified state storage under `~/.gemini/antigravity/plugin_data/loop-guard-agy`
     (overridable via `AGY_LOOP_GUARD_DATA_DIR`).
  2. Incremental byte-offset `transcript.jsonl` ingestion outside SQLite locks,
     bounded chunk scanning past oversized (>8 MiB) JSONL lines, cross-window
     `detector_state_json` persistence, and append-invariant `/rewind` checks.
  3. Four-state file-read ledger (`inflight`, `completed`, `errored`, `denied`)
     requiring >= 1 confirmed completion within a sliding step window before
     denying (#3-#4) or Stage 2 live-disk re-verified termination (#5), with
     full-file SHA-1 (<= 4 MiB) or slice SHA-1 fingerprinting.
  4. Tiered per-rule enforcement (`enforce_rules` / `AGY_LOOP_GUARD_ENFORCE_RULES`),
     explicit-wait time & call budgets (`max_wait_seconds`, `max_wait_calls`,
     requiring `streak >= 3` and capping command sleep by measured duration),
     background task (`bg_task`) spawn/completion correlation, bounded-progress
     exemption, and async `[Message]` `wakeup_loop` detection (`>= 60s` scheduled
     timers stay observe-only even under `enforce_rules=all`).
  5. Same-wakeup lock retention, automatic unlock on new user input, `/btw`
     queued messages, checkpoints, distinct subagent wakeups, or new-turn step
     growth; opt-in observe alerts (`alert_on_observe` / `AGY_LOOP_GUARD_ALERT_ON_OBSERVE`)
     with cooldown-gated `(trip_id, channel)` outbox; and pure exit-layer `dry_run`.
"""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone, timedelta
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
from typing import Any, Dict, List, Optional, Pattern, Set, Tuple

CANONICAL_RULE_ORDER: Tuple[str, ...] = (
    "empty_continuation",
    "verbatim_repeat",
    "readonly_file_loop",
    "identical_tool_spin",
    "tool_cycle_spin",
    "wakeup_loop",
)

VALID_RULES: Set[str] = {
    "empty_continuation",
    "verbatim_repeat",
    "readonly_file_loop",
    "identical_tool_spin",
    "tool_cycle_spin",
    "wakeup_loop",
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "dry_run": False,
    "enforce_rules": "empty_continuation,verbatim_repeat,readonly_file_loop",
    "alert_on_observe": False,
    "max_empty_continuations": 5,
    "max_long_split_continuations": 8,
    "long_output_tokens_threshold": 7000,
    "max_similar_replies": 3,
    "similarity_threshold": 0.78,
    "read_deny_threshold": 3,
    "read_terminate_threshold": 5,
    "read_window_steps": 40,
    "max_identical_command_calls": 15,
    "max_stagnant_poll_calls": 30,
    "max_identical_tool_calls": 5,
    "max_tool_cycle_repeats": 4,
    "max_wait_seconds": 5400,
    "max_wait_calls": 90,
    "max_wakeup_loop_repeats": 6,
    "alert_cooldown_sec": 300,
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
    "read_window_steps": (5, 500),
    "max_identical_command_calls": (3, 200),
    "max_stagnant_poll_calls": (5, 500),
    "max_identical_tool_calls": (3, 50),
    "max_tool_cycle_repeats": (2, 30),
    "max_wait_seconds": (60, 86400),
    "max_wait_calls": (5, 1000),
    "max_wakeup_loop_repeats": (3, 50),
    "alert_cooldown_sec": (0, 86400),
    "reentry_backoff_after": (1, 20),
    "reentry_max_sleep_sec": (0.0, 3.0),
}

STDIN_MAX_BYTES: int = 16 * 1024 * 1024
MAX_JSONL_LINE_BYTES: int = 8 * 1024 * 1024
MAX_FULL_FILE_HASH_BYTES: int = 4 * 1024 * 1024
SLICE_BYTE_WINDOW: int = 64 * 1024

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

FENCE_OPEN_RE: Pattern[str] = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
WAKEUP_ID_RE: Pattern[str] = re.compile(r"\[Message\]\s*timestamp=(\S+)\s+sender=(\S+)")
WAKEUP_MSG_RE: Pattern[str] = re.compile(
    r"\[Message\]\s*timestamp=(\S+)\s+sender=(\S+)(?:\s+priority=\S+)?"
    r"(?:\s+content=(.*?)(?=\n\[Message\]\s*timestamp=|\Z))?",
    re.DOTALL,
)
RUNNER_HEADER_RE: Pattern[str] = re.compile(r"^(?:Created|Completed)\s+At:\s+[^\r\n]*(?:\r?\n|$)", re.MULTILINE)
RUNNER_TS_EXTRACT_RE: Pattern[str] = re.compile(r"^(?:Completed|Created)\s+At:\s+(\S+)", re.MULTILINE)
RUNNER_CREATED_AT_RE: Pattern[str] = re.compile(r"^Created\s+At:\s+(\S+)", re.MULTILINE)
RUNNER_COMPLETED_AT_RE: Pattern[str] = re.compile(r"^Completed\s+At:\s+(\S+)", re.MULTILINE)
RUNNER_TRUNC_PATH_RE: Pattern[str] = re.compile(
    r"(?:file:///)?(?![(\[])[^\s\"'<>]*?[/\\]\.system_generated[/\\]steps[/\\]\d+[/\\]output\.txt"
)
RUNNER_BG_SPAWN_RE: Pattern[str] = re.compile(
    r"^Tool is running as a background task with task id:\s*(\S+)",
    re.MULTILINE,
)
RUNNER_TASK_LOG_RE: Pattern[str] = re.compile(
    r"^(?:Task logs are available at:|Log:)\s*\S*[/\\]\.system_generated[/\\]tasks[/\\]task-\d+\.log[^\r\n]*(?:\r?\n|$)",
    re.MULTILINE,
)
BG_TASK_FINISH_RE: Pattern[str] = re.compile(
    r'^Task id\s+"([^"]+)"\s+finished with result:\s*',
    re.MULTILINE,
)
USER_BTW_RE: Pattern[str] = re.compile(r"(?:^|\n|<SYSTEM_MESSAGE>\s*)/btw\b", re.IGNORECASE)
BOUNDED_FRAC_RE: Pattern[str] = re.compile(
    r"(?<![/\w])(\d+)\s*(?:\b(?:of|out\s+of)\b|/)\s*(\d+)(?![/\w]|\.\d)",
    re.IGNORECASE,
)
BOUNDED_ZH_FRAC_RE: Pattern[str] = re.compile(r"第\s*(\d+)\s*(?:[/]|[^\d\r\n]{0,6}?共)\s*(\d+)")
BOUNDED_PCT_RE: Pattern[str] = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)\s*%")
RUNNER_EXIT_ERROR_RE: Pattern[str] = re.compile(r"^Command exited with code [1-9]\d*\b", re.MULTILINE)
RUNNER_STEP_ERROR_RE: Pattern[str] = re.compile(r"\AEncountered error in (?:step|tool) execution:", re.IGNORECASE)
CMD_POSIX_SLEEP_RE: Pattern[str] = re.compile(
    r"(?<![-\w.])sleep\s+(\d+(?:\.\d+)?)([smhd]?)\b",
    re.IGNORECASE,
)
CMD_PWSH_SLEEP_RE: Pattern[str] = re.compile(
    r"\bStart-Sleep\b(?:"
    r"[^;&|\r\n]*?(?:-Seconds|-s)\b\s*(\d+(?:\.\d+)?)"
    r"|[^;&|\r\n]*?(?:-Milliseconds|-m)\b\s*(\d+)"
    r"|\s+(\d+(?:\.\d+)?)"
    r")",
    re.IGNORECASE,
)
CMD_WIN_TIMEOUT_RE: Pattern[str] = re.compile(
    r"(?<![-\w./\\])timeout(?:\.exe)?\s+"
    r"(?:"
    r"(?:(?:/t|/nobreak)\s+)+(\d+)(?:\s+(?:/t|/nobreak))*(?=\s*(?:[;&|)\r\n]|2>&1|\d*>\s*\S+|$))"
    r"|(\d+)\s+/nobreak(?=\s*(?:[;&|)\r\n]|2>&1|\d*>\s*\S+|$))"
    r"|(\d+)(?=\s*(?:[;&|)\r\n]|$))"
    r")",
    re.IGNORECASE,
)
ISO_TS_RE: Pattern[str] = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|([+-])(\d{2}):?(\d{2}))?$"
)
OVERSIZED_STEP_IDX_RE: Pattern[bytes] = re.compile(rb'"step_index"\s*:\s*(-?\d+)')
OVERSIZED_STEP_TYPE_RE: Pattern[bytes] = re.compile(rb'"type"\s*:\s*"([A-Z_]+)"')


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
    """Unified state directory: ignore `PLUGIN_DATA` so CLI commands and hook runs
    always share the exact same database unless `AGY_LOOP_GUARD_DATA_DIR` is set.
    """
    override_dir = os.environ.get("AGY_LOOP_GUARD_DATA_DIR", "").strip()
    if override_dir:
        expanded = os.path.expanduser(override_dir)
        os.makedirs(expanded, exist_ok=True)
        return expanded
    home = os.path.expanduser("~")
    base = os.path.join(home, ".gemini", "antigravity", "plugin_data", "loop-guard-agy")
    os.makedirs(base, exist_ok=True)
    return base


def get_config_path() -> str:
    return os.path.join(get_data_dir(), "config.json")


def get_db_path() -> str:
    return os.path.join(get_data_dir(), "state_v13.sqlite3")


def parse_enforce_rules(raw_val: str, strict: bool = False) -> Set[str]:
    if not isinstance(raw_val, str):
        if strict:
            raise ValueError("Expected string for 'enforce_rules'")
        raw_val = str(raw_val or "")
    stripped = raw_val.strip().lower()
    if stripped in ("all", "*"):
        return set(VALID_RULES)
    if stripped in ("none", ""):
        return set()
    tokens = [t.strip().lower() for t in stripped.split(",") if t.strip()]
    if not tokens:
        if strict:
            raise ValueError(f"Invalid enforce_rules value: {raw_val!r}")
        return {"empty_continuation", "verbatim_repeat", "readonly_file_loop"}
    unknown = [t for t in tokens if t not in VALID_RULES]
    if unknown and strict:
        raise ValueError(
            f"Unknown rule(s) in 'enforce_rules': {', '.join(unknown)} "
            f"(valid: all, none, {', '.join(CANONICAL_RULE_ORDER)})"
        )
    valid = {t for t in tokens if t in VALID_RULES}
    if not valid:
        return {"empty_continuation", "verbatim_repeat", "readonly_file_loop"}
    return valid


def _canonicalize_enforce_rules_str(raw_val: str, strict: bool = False) -> str:
    stripped = raw_val.strip().lower()
    parsed = parse_enforce_rules(raw_val, strict=strict)
    if stripped in ("all", "*"):
        return "all"
    if stripped in ("none", "") or not parsed:
        return "none"
    return ",".join(r for r in CANONICAL_RULE_ORDER if r in parsed)


def sanitize_config_dict(raw: Dict[str, Any], strict: bool = False) -> Dict[str, Any]:
    clean = dict(DEFAULT_CONFIG)
    for k, v in raw.items():
        if k not in DEFAULT_CONFIG:
            if strict:
                raise ValueError(f"Unknown config key '{k}'")
            continue
        default_val = DEFAULT_CONFIG[k]
        if k == "enforce_rules":
            if isinstance(v, str):
                clean[k] = _canonicalize_enforce_rules_str(v, strict=strict)
            elif strict:
                raise ValueError("Expected string for 'enforce_rules'")
            continue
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


def load_disk_config_status() -> Tuple[Dict[str, Any], str]:
    cfg_path = get_config_path()
    if not os.path.exists(cfg_path):
        return dict(DEFAULT_CONFIG), ""
    try:
        with open(cfg_path, "r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        err_cfg = dict(DEFAULT_CONFIG)
        err_cfg["dry_run"] = True
        err_cfg["_config_error"] = err_msg
        return err_cfg, err_msg
    if not isinstance(data, dict):
        err_msg = "Top-level JSON must be an object"
        err_cfg = dict(DEFAULT_CONFIG)
        err_cfg["dry_run"] = True
        err_cfg["_config_error"] = err_msg
        return err_cfg, err_msg
    return sanitize_config_dict(data, strict=False), ""


def load_disk_config() -> Dict[str, Any]:
    return load_disk_config_status()[0]


def load_runtime_config() -> Dict[str, Any]:
    cfg, err_msg = load_disk_config_status()
    if err_msg:
        cfg["dry_run"] = True
        cfg["_config_error"] = err_msg
    env_bark = os.environ.get("AGY_LOOP_GUARD_BARK_URL", "").strip()
    if env_bark:
        cfg["bark_url"] = env_bark
    env_webhook = os.environ.get("AGY_LOOP_GUARD_WEBHOOK", "").strip()
    if env_webhook:
        cfg["webhook_url"] = env_webhook
    env_enforce = os.environ.get("AGY_LOOP_GUARD_ENFORCE_RULES")
    if env_enforce is not None and env_enforce.strip() != "":
        cfg["enforce_rules"] = _canonicalize_enforce_rules_str(env_enforce, strict=False)
    env_alert_obs = os.environ.get("AGY_LOOP_GUARD_ALERT_ON_OBSERVE")
    if env_alert_obs is not None and env_alert_obs.strip() != "":
        low_obs = env_alert_obs.strip().lower()
        if low_obs in ("1", "true", "yes", "on"):
            cfg["alert_on_observe"] = True
        elif low_obs in ("0", "false", "no", "off"):
            cfg["alert_on_observe"] = False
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
    """Mask URL path, query, and userinfo (`username:password@`) while keeping scheme, hostname, and port."""
    if not url:
        return "(not set)"
    try:
        p = urllib.parse.urlparse(url)
        host = p.hostname
        if p.scheme and host:
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = p.port
            except ValueError:
                port = None
            host_port = f"{host}:{port}" if port is not None else host
            return f"{p.scheme}://{host_port}/***"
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
            ingested_offset INTEGER NOT NULL DEFAULT 0,
            ingested_step_idx INTEGER NOT NULL DEFAULT -1,
            first_line_sig TEXT NOT NULL DEFAULT '',
            boundary_window_sig TEXT NOT NULL DEFAULT '',
            canonical_transcript_path TEXT NOT NULL DEFAULT '',
            last_initial_num_steps INTEGER NOT NULL DEFAULT -1,
            tripped_initial_num_steps INTEGER NOT NULL DEFAULT -1,
            cursor_step_idx INTEGER NOT NULL DEFAULT -1,
            last_seen_step_idx INTEGER NOT NULL DEFAULT -1,
            last_user_step_idx INTEGER NOT NULL DEFAULT -1,
            last_checkpoint_idx INTEGER NOT NULL DEFAULT -1,
            last_user_input_sig TEXT NOT NULL DEFAULT '',
            user_cjk INTEGER NOT NULL DEFAULT 0,
            verified_progress_seq INTEGER NOT NULL DEFAULT 0,
            progress_anchor_step_idx INTEGER NOT NULL DEFAULT -1,
            detector_state_json TEXT NOT NULL DEFAULT '{}',
            tripped INTEGER NOT NULL DEFAULT 0,
            trip_id TEXT NOT NULL DEFAULT '',
            tripped_at REAL NOT NULL DEFAULT 0,
            tripped_rule TEXT NOT NULL DEFAULT '',
            tripped_count INTEGER NOT NULL DEFAULT 0,
            tripped_reason TEXT NOT NULL DEFAULT '',
            error_injected INTEGER NOT NULL DEFAULT 0,
            reentry_count INTEGER NOT NULL DEFAULT 0,
            total_trips INTEGER NOT NULL DEFAULT 0,
            last_alert_at REAL NOT NULL DEFAULT 0,
            tripped_wakeup_sender TEXT NOT NULL DEFAULT '',
            tripped_wakeup_body TEXT NOT NULL DEFAULT '',
            pending_read_slice TEXT NOT NULL DEFAULT '',
            pending_read_version TEXT NOT NULL DEFAULT '',
            pending_read_path TEXT NOT NULL DEFAULT '',
            pending_read_norm_key TEXT NOT NULL DEFAULT '',
            pending_read_label TEXT NOT NULL DEFAULT '',
            pending_read_count INTEGER NOT NULL DEFAULT 0,
            updated_at REAL NOT NULL DEFAULT 0
        );
        """
    )
    existing_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(sessions);").fetchall()}
    if "canonical_transcript_path" not in existing_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN canonical_transcript_path TEXT NOT NULL DEFAULT '';")
    if "boundary_window_sig" not in existing_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN boundary_window_sig TEXT NOT NULL DEFAULT '';")
    if "last_alert_at" not in existing_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN last_alert_at REAL NOT NULL DEFAULT 0;")
    if "tripped_wakeup_sender" not in existing_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN tripped_wakeup_sender TEXT NOT NULL DEFAULT '';")
    if "tripped_wakeup_body" not in existing_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN tripped_wakeup_body TEXT NOT NULL DEFAULT '';")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS read_events (
            conversation_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            seq_num INTEGER NOT NULL DEFAULT 0,
            call_key TEXT NOT NULL,
            step_idx INTEGER NOT NULL DEFAULT -1,
            tool_call_id TEXT NOT NULL DEFAULT '',
            norm_path TEXT NOT NULL,
            slice_key TEXT NOT NULL,
            version_key TEXT NOT NULL,
            label TEXT NOT NULL,
            outcome TEXT NOT NULL,
            auth_done INTEGER NOT NULL DEFAULT 0,
            attempt_num INTEGER NOT NULL,
            created_at REAL NOT NULL,
            PRIMARY KEY (conversation_id, epoch, call_key)
        );
        """
    )
    existing_read_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(read_events);").fetchall()}
    if "auth_done" not in existing_read_cols:
        conn.execute("ALTER TABLE read_events ADD COLUMN auth_done INTEGER NOT NULL DEFAULT 0;")
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_read_slice_v13
        ON read_events (conversation_id, epoch, slice_key, version_key);
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_outbox (
            trip_id TEXT NOT NULL,
            channel TEXT NOT NULL,
            conversation_id TEXT NOT NULL,
            rule TEXT NOT NULL,
            count INTEGER NOT NULL,
            detail TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY (trip_id, channel)
        );
        """
    )
    return conn


def migrate_legacy_v11_session_if_present(conn: sqlite3.Connection, conv_id: str) -> None:
    """Import legacy v1.1.0 `<data_dir>/sessions/<safe_id>.json` into SQLite on first access."""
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
    """Garbage-collect expired sessions, their read ledgers, and old completed/failed outbox records."""
    ref_now = now if now is not None else time.time()
    cutoff = ref_now - max_age_sec
    conn.execute(
        "DELETE FROM read_events WHERE conversation_id IN (SELECT conversation_id FROM sessions WHERE updated_at < ?);",
        (cutoff,),
    )
    cur = conn.execute("DELETE FROM sessions WHERE updated_at < ?;", (cutoff,))
    conn.execute("DELETE FROM alert_outbox WHERE updated_at < ? AND status NOT IN ('pending', 'sending');", (cutoff,))
    return int(cur.rowcount or 0)


def short_sig(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", errors="replace")).hexdigest()[:16]


def has_cjk(text: str) -> bool:
    for ch in text[:2000]:
        if "\u4e00" <= ch <= "\u9fff":
            return True
    return False


def derive_conversation_id(hook_in: Dict[str, Any]) -> Optional[str]:
    """Derive isolated session key from `conversationId`, else `path:<sig>`, else `None` (fail-open)."""
    raw_cid = str(hook_in.get("conversationId") or "").strip()
    if raw_cid:
        return raw_cid
    raw_tp = str(hook_in.get("transcriptPath") or "").strip()
    raw_ad = str(hook_in.get("artifactDirectoryPath") or "").strip()
    fallback_path = raw_tp or raw_ad
    if fallback_path:
        norm_p = os.path.normcase(os.path.normpath(os.path.expanduser(fallback_path))).replace("\\", "/")
        return f"path:{short_sig(norm_p)}"
    return None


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
    if conv_id and not conv_id.startswith("path:"):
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
        candidate_bases: List[str] = []
        if cwd and cwd.strip():
            candidate_bases.append(os.path.expanduser(cwd.strip()))
        if workspace_paths:
            for wp in workspace_paths:
                w_str = str(wp or "").strip()
                if w_str:
                    exp_w = os.path.expanduser(w_str)
                    if exp_w not in candidate_bases:
                        candidate_bases.append(exp_w)
        matched = ""
        for base in candidate_bases:
            cand = os.path.join(base, p)
            try:
                if os.path.exists(cand):
                    matched = cand
                    break
            except OSError:
                continue
        if matched:
            p = matched
        elif candidate_bases:
            p = os.path.join(candidate_bases[0], p)
    norm_abs = os.path.normpath(p) if p else ""
    norm_key = os.path.normcase(norm_abs).replace("\\", "/")
    return norm_abs, norm_key


def compute_slice_version_live(
    resolved_path: str,
    start_line: int = -1,
    end_line: int = -1,
    byte_offset: int = 0,
) -> Optional[str]:
    """Compute exact content fingerprint for files <= 4 MiB (full read) or requested slice."""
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
        has_line_range = (start_line >= 0) or (end_line >= 0)

        with open(resolved_path, "rb") as f:
            if not has_line_range and byte_offset <= 0 and size <= MAX_FULL_FILE_HASH_BYTES:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            elif has_line_range:
                eff_start = max(1, start_line) if start_line >= 0 else 1
                eff_end = end_line if end_line >= eff_start else (eff_start + 1000 if end_line < 0 else eff_start)
                curr_line = 1
                scanned_bytes = 0
                max_scan_bytes = 16 * 1024 * 1024
                hashed_bytes = 0
                reached_target = False
                slice_buf = bytearray()
                while True:
                    if scanned_bytes >= max_scan_bytes:
                        if (
                            not reached_target
                            or (end_line >= 0 and curr_line <= eff_end)
                            or (end_line < 0 and curr_line <= eff_end)
                        ):
                            return None
                        break
                    raw_line = f.readline(262144)
                    if not raw_line:
                        break
                    scanned_bytes += len(raw_line)
                    ended_nl = raw_line.endswith(b"\n")
                    if eff_start <= curr_line <= eff_end:
                        reached_target = True
                        if hashed_bytes + len(raw_line) <= MAX_FULL_FILE_HASH_BYTES:
                            slice_buf.extend(raw_line)
                            hashed_bytes += len(raw_line)
                        else:
                            return None
                    if ended_nl:
                        curr_line += 1
                        if curr_line > eff_end:
                            break
                if byte_offset > 0 and byte_offset < len(slice_buf):
                    h.update(memoryview(slice_buf)[byte_offset : byte_offset + SLICE_BYTE_WINDOW])
                else:
                    h.update(slice_buf)
            elif byte_offset > 0:
                seek_pos = min(max(0, byte_offset), size)
                f.seek(seek_pos)
                h.update(f.read(SLICE_BYTE_WINDOW))
                if seek_pos >= size and size > 0:
                    f.seek(max(0, size - 4096))
                    h.update(f.read(4096))
            else:
                # Full-file request on a file > 4 MiB: hash initial 128 KiB window + mid 64 KiB + tail 64 KiB
                h.update(f.read(131072))
                f.seek(size // 2)
                h.update(f.read(65536))
                f.seek(max(0, size - 65536))
                h.update(f.read(65536))

        return f"M={mtime_ns}|Z={size}|I={ino}|F={h.hexdigest()[:20]}"
    except OSError:
        return None


def compute_file_version_live(resolved_path: str, byte_offset: int = 0) -> Optional[str]:
    return compute_slice_version_live(resolved_path, start_line=-1, end_line=-1, byte_offset=byte_offset)


def extract_content_digest(version_key: Optional[str]) -> str:
    """Extract `Z=<size>|F=<sha1>` from `version_key` so mtime-only overwrites are recognized as unchanged content."""
    if not version_key:
        return ""
    parts = [p for p in version_key.split("|") if p.startswith("Z=") or p.startswith("F=")]
    return "|".join(parts) if parts else version_key


def parse_slice_range_from_key(slice_key: str) -> Tuple[int, int, int]:
    m = re.search(r"\|S=(-?\d+)\|E=(-?\d+)\|B=(\d+)\|", slice_key or "")
    if not m:
        return -1, -1, 0
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def build_readonly_slice_identity(
    tool_name: str,
    raw_args: Any,
    cwd: str,
    workspace_paths: List[str],
) -> Tuple[str, str, str, str, int, int, int]:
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
    byte_offset = max(0, unwrap_int_arg(args, "ByteOffset", "Offset", default=0))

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
    return slice_key, label, resolved_path, norm_key, start_line, end_line, byte_offset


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


def scrub_runner_headers(text: str) -> str:
    """Strip Antigravity runner timestamps, background task headers/log paths, and
    step-specific truncated output paths while preserving actual tool output.
    """
    if not text:
        return ""
    s = BG_TASK_FINISH_RE.sub("Task finished with result:\n", text)
    s = RUNNER_HEADER_RE.sub("", s)
    s = RUNNER_TASK_LOG_RE.sub("", s)
    s = RUNNER_TRUNC_PATH_RE.sub("<truncated_step_output>", s)
    s = RUNNER_BG_SPAWN_RE.sub("Tool is running as a background task with task id: <bg_task>", s)
    return s.strip()


def is_tool_output_error(text: str) -> bool:
    """Judge command/tool error ONLY from runner non-zero exit footer or step/tool execution error prefix."""
    if not text:
        return False
    if RUNNER_EXIT_ERROR_RE.search(text):
        return True
    scrubbed = scrub_runner_headers(text)
    if scrubbed.startswith("Task finished with result:"):
        scrubbed = scrubbed[len("Task finished with result:") :].lstrip()
    return bool(scrubbed and RUNNER_STEP_ERROR_RE.search(scrubbed))


def parse_iso8601_epoch(raw_ts: str) -> Optional[float]:
    m = ISO_TS_RE.match((raw_ts or "").strip())
    if not m:
        return None
    try:
        yr, mo, dy, hh, mm, ss = (int(m.group(i)) for i in range(1, 7))
        frac = m.group(7) or ""
        us = int((frac + "000000")[:6])
        tz_part = m.group(8)
        if not tz_part or tz_part == "Z":
            tz = timezone.utc
        else:
            sign = 1 if m.group(9) == "+" else -1
            tz = timezone(sign * timedelta(hours=int(m.group(10)), minutes=int(m.group(11))))
        dt = datetime(yr, mo, dy, hh, mm, ss, us, tzinfo=tz)
        return dt.timestamp()
    except Exception:
        return None


def extract_step_or_runner_ts(step: Dict[str, Any], raw_output: str = "") -> Optional[float]:
    for key in ("timestamp", "created_at", "completed_at"):
        val = step.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return float(val)
        if isinstance(val, str) and val.strip():
            parsed = parse_iso8601_epoch(val)
            if parsed is not None:
                return parsed
    if raw_output:
        matches = RUNNER_TS_EXTRACT_RE.findall(raw_output[:512])
        for ts_str in reversed(matches):
            parsed = parse_iso8601_epoch(ts_str)
            if parsed is not None:
                return parsed
    return None


def extract_measured_exec_duration_sec(step: Dict[str, Any], raw_text: str = "") -> Optional[float]:
    """Return measured single-step execution duration (`>= 0.0`) ONLY when explicit
    start+end timestamps or `durationMs` are present; return `None` otherwise.
    """
    best: Optional[float] = None
    containers: List[Dict[str, Any]] = [step]
    tr = step.get("toolResponse")
    if isinstance(tr, dict):
        containers.append(tr)

    for container in containers:
        for ms_key in ("durationMs", "duration_ms"):
            ms_val = container.get(ms_key)
            if isinstance(ms_val, (int, float)) and not isinstance(ms_val, bool) and math.isfinite(ms_val) and ms_val >= 0:
                dur = float(ms_val) / 1000.0
                best = dur if best is None else max(best, dur)
        c_raw = container.get("created_at") if "created_at" in container else container.get("createdAt")
        e_raw = container.get("completed_at") if "completed_at" in container else container.get("completedAt")
        c_ts: Optional[float] = None
        e_ts: Optional[float] = None
        if isinstance(c_raw, (int, float)) and not isinstance(c_raw, bool) and math.isfinite(c_raw):
            c_ts = float(c_raw)
        elif isinstance(c_raw, str) and c_raw.strip():
            c_ts = parse_iso8601_epoch(c_raw)
        if isinstance(e_raw, (int, float)) and not isinstance(e_raw, bool) and math.isfinite(e_raw):
            e_ts = float(e_raw)
        elif isinstance(e_raw, str) and e_raw.strip():
            e_ts = parse_iso8601_epoch(e_raw)
        if c_ts is not None and e_ts is not None and e_ts >= c_ts:
            dur = e_ts - c_ts
            best = dur if best is None else max(best, dur)

    if raw_text:
        head = raw_text[:1024]
        m_cr = RUNNER_CREATED_AT_RE.search(head)
        m_co = RUNNER_COMPLETED_AT_RE.search(head)
        if m_cr and m_co:
            t_cr = parse_iso8601_epoch(m_cr.group(1))
            t_co = parse_iso8601_epoch(m_co.group(1))
            if t_cr is not None and t_co is not None and t_co >= t_cr:
                dur = t_co - t_cr
                best = dur if best is None else max(best, dur)

    return best


def extract_step_exec_duration_sec(obj: Dict[str, Any], raw_output: str = "") -> float:
    """Measure single-step execution duration ONLY from explicit start+end timestamps or durationMs."""
    val = extract_measured_exec_duration_sec(obj, raw_output)
    return float(val) if val is not None else 0.0


def extract_command_sleep_seconds(cmd_line: str) -> float:
    """Extract explicit sleep durations (`sleep`, `Start-Sleep`, Windows `timeout`) in seconds, capped at 86400s."""
    if not cmd_line:
        return 0.0
    total = 0.0
    mult_map = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    for m in CMD_POSIX_SLEEP_RE.finditer(cmd_line):
        try:
            val = float(m.group(1))
            unit = (m.group(2) or "").lower()
            if math.isfinite(val) and val > 0:
                total += val * mult_map.get(unit, 1.0)
        except Exception:
            pass
    for m in CMD_PWSH_SLEEP_RE.finditer(cmd_line):
        try:
            if m.group(1) is not None:
                val = float(m.group(1))
            elif m.group(2) is not None:
                val = float(m.group(2)) / 1000.0
            elif m.group(3) is not None:
                val = float(m.group(3))
            else:
                val = 0.0
            if math.isfinite(val) and val > 0:
                total += val
        except Exception:
            pass
    for m in CMD_WIN_TIMEOUT_RE.finditer(cmd_line):
        try:
            raw_num = m.group(1) or m.group(2) or m.group(3)
            val = float(raw_num) if raw_num is not None else 0.0
            if math.isfinite(val) and val > 0:
                total += val
        except Exception:
            pass
    return min(86400.0, total)


def compute_first_line_sig_from_head(head: bytes) -> str:
    """Append-invariant signature of the start of `transcript.jsonl`."""
    if not head:
        return ""
    nl = head.find(b"\n")
    if nl != -1:
        return hashlib.sha1(head[: nl + 1]).hexdigest()[:16]
    if len(head) >= 256:
        return hashlib.sha1(head[:256]).hexdigest()[:16]
    return ""


def _synthesize_oversized_step(head_bytes: bytes, stream_hash: str) -> Optional[Dict[str, Any]]:
    m_idx = OVERSIZED_STEP_IDX_RE.search(head_bytes)
    m_typ = OVERSIZED_STEP_TYPE_RE.search(head_bytes)
    if not m_idx and not m_typ:
        return None
    sidx = int(m_idx.group(1)) if m_idx else -1
    stype = m_typ.group(1).decode("ascii", errors="replace") if m_typ else "GENERIC"
    return {
        "step_index": sidx,
        "type": stype,
        "content": f"<oversized_jsonl_line_sha1:{stream_hash}>",
        "_oversized": True,
    }


def read_incremental_transcript(
    transcript_file: str,
    start_offset: int = 0,
    prev_first_sig: str = "",
    prev_boundary_sig: str = "",
) -> Tuple[bool, bool, str, str, int, int, List[Tuple[int, int, Dict[str, Any]]]]:
    """Incrementally read newly appended `\n`-delimited JSONL records starting at `start_offset`
    outside SQLite write locks. Oversized lines (> 8 MiB) are scanned in 256 KiB chunks to `\n`
    and summarized without blinding subsequent normal lines.

    Returns `(rewound, branch_replaced, first_line_sig, new_boundary_sig, file_size, new_offset, records)`.
    """
    with open(transcript_file, "rb") as f:
        st = os.fstat(f.fileno())
        file_size = int(st.st_size)
        if file_size == 0:
            rewound = start_offset > 0 or bool(prev_first_sig) or bool(prev_boundary_sig)
            return rewound, False, "", "", 0, 0, []

        def _boundary_sig_at(pos: int) -> str:
            if pos <= 0:
                return ""
            w = min(256, pos)
            f.seek(pos - w)
            return hashlib.sha1(f.read(w)).hexdigest()[:16]

        head = f.read(256)
        first_sig = compute_first_line_sig_from_head(head)

        rewound = False
        branch_replaced = False
        if start_offset < 0:
            actual_start = 0
        elif file_size < start_offset:
            rewound = True
            actual_start = 0
        elif prev_first_sig and first_sig and first_sig != prev_first_sig:
            rewound = True
            branch_replaced = file_size >= start_offset
            actual_start = 0
        else:
            actual_start = start_offset
            if start_offset > 0 and file_size >= start_offset and prev_boundary_sig:
                curr_b_sig = _boundary_sig_at(start_offset)
                if curr_b_sig != prev_boundary_sig:
                    rewound = True
                    branch_replaced = True
                    actual_start = 0

        if actual_start >= file_size:
            return (
                rewound,
                branch_replaced,
                (first_sig or prev_first_sig),
                _boundary_sig_at(actual_start),
                file_size,
                actual_start,
                [],
            )

        f.seek(actual_start)
        records: List[Tuple[int, int, Dict[str, Any]]] = []
        buf = bytearray()
        line_start = actual_start
        cursor = actual_start
        oversized = False
        oversized_head = b""
        oversized_tail = b""
        oversized_hasher = hashlib.sha1()

        while True:
            chunk = f.read(262144)
            if not chunk:
                break
            pos = 0
            clen = len(chunk)
            while pos < clen:
                nl = chunk.find(b"\n", pos)
                if nl == -1:
                    rem = chunk[pos:]
                    if not oversized:
                        if len(buf) + len(rem) <= MAX_JSONL_LINE_BYTES:
                            buf.extend(rem)
                        else:
                            oversized = True
                            combined_head = (bytes(buf[:512]) + rem[:512])[:512]
                            oversized_head = combined_head
                            if len(rem) >= 512:
                                oversized_tail = rem[-512:]
                            else:
                                need = 512 - len(rem)
                                oversized_tail = (bytes(buf[-need:]) if need > 0 else b"") + rem
                            oversized_hasher = hashlib.sha1()
                            oversized_hasher.update(buf)
                            oversized_hasher.update(rem)
                            buf.clear()
                    else:
                        oversized_hasher.update(rem)
                        oversized_tail = (oversized_tail + rem)[-512:]
                    cursor += len(rem)
                    break
                else:
                    seg = chunk[pos:nl]
                    line_end = cursor + (nl - pos) + 1
                    if not oversized:
                        if len(buf) + len(seg) <= MAX_JSONL_LINE_BYTES:
                            raw_line = (bytes(buf) + seg) if buf else seg
                            buf.clear()
                            stripped = raw_line.strip(b" \t\r")
                            if stripped:
                                try:
                                    obj = json.loads(stripped.decode("utf-8", errors="replace"))
                                    if isinstance(obj, dict):
                                        records.append((line_start, line_end, obj))
                                except Exception:
                                    pass
                        else:
                            combined_head = (bytes(buf[:512]) + seg[:512])[:512]
                            if len(seg) >= 512:
                                final_tail = seg[-512:]
                            else:
                                need = 512 - len(seg)
                                final_tail = (bytes(buf[-need:]) if need > 0 else b"") + seg
                            h = hashlib.sha1()
                            h.update(buf)
                            h.update(seg)
                            buf.clear()
                            syn = _synthesize_oversized_step(
                                combined_head + b"\n" + final_tail,
                                h.hexdigest()[:16],
                            )
                            if syn is not None:
                                records.append((line_start, line_end, syn))
                    else:
                        oversized_hasher.update(seg)
                        final_tail = (oversized_tail + seg)[-512:]
                        syn = _synthesize_oversized_step(
                            oversized_head + b"\n" + final_tail,
                            oversized_hasher.hexdigest()[:16],
                        )
                        if syn is not None:
                            records.append((line_start, line_end, syn))
                        oversized = False
                        oversized_head = b""
                        oversized_tail = b""
                    cursor = line_end
                    line_start = line_end
                    pos = nl + 1

        # Handle trailing bytes at EOF without `\n`: commit only if already valid complete JSON
        new_offset = line_start
        if not oversized and buf:
            stripped = bytes(buf).strip(b" \t\r")
            if stripped:
                try:
                    obj = json.loads(stripped.decode("utf-8", errors="replace"))
                    if isinstance(obj, dict):
                        records.append((line_start, cursor, obj))
                        new_offset = cursor
                except Exception:
                    # Leave `new_offset = line_start` so half-flushed line is re-read once completed
                    pass

        new_boundary_sig = _boundary_sig_at(new_offset)
        return (
            rewound,
            branch_replaced,
            (first_sig or prev_first_sig),
            new_boundary_sig,
            file_size,
            new_offset,
            records,
        )


def read_tail_steps(
    transcript_file: str,
    initial_bytes: int = 4 * 1024 * 1024,
    max_cap_bytes: int = 16 * 1024 * 1024,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Streaming helper to read steps from a JSONL transcript (including >8 MiB lines)."""
    size = os.path.getsize(transcript_file)
    if size == 0:
        return [], False
    start = 0
    if size > max_cap_bytes:
        with open(transcript_file, "rb") as f:
            seek_to = max(0, size - initial_bytes)
            f.seek(seek_to)
            probe = f.read(65536)
            nl = probe.find(b"\n")
            start = (seek_to + nl + 1) if nl != -1 else seek_to
    _, _, _, _, _, _, recs = read_incremental_transcript(transcript_file, start_offset=start)
    return [r[2] for r in recs], False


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


def is_user_queued_system_message(step: Dict[str, Any]) -> bool:
    if step.get("type") != "SYSTEM_MESSAGE":
        return False
    if str(step.get("source") or "").strip().upper() in ("USER_EXPLICIT", "USER_QUEUED", "USER"):
        return True
    content = str(step.get("content") or "")
    matches = list(WAKEUP_MSG_RE.finditer(content))
    if matches:
        for m in matches:
            sender_low = (m.group(2) or "").lower()
            if sender_low in ("user", "human", "client", "btw", "user-queued", "user_queued") or sender_low.startswith(
                "user:"
            ):
                return True
        return False
    if "BROWSER_HOST_FACTS" in content or "Reminder: work efficiently" in content:
        return False
    if (
        "<USER_REQUEST>" in content
        or "<USER_MESSAGE>" in content
        or "[User-queued" in content
        or "Queued user message" in content
        or bool(USER_BTW_RE.search(content))
    ):
        return True
    return False


def extract_wakeup_events(step: Dict[str, Any]) -> List[Dict[str, Any]]:
    if step.get("type") != "SYSTEM_MESSAGE":
        return []
    content = str(step.get("content") or "")
    matches = list(WAKEUP_MSG_RE.finditer(content))
    events: List[Dict[str, Any]] = []
    if matches:
        for m in matches:
            ts_str = m.group(1)
            sender = m.group(2)
            sender_low = sender.lower()
            raw_body = m.group(3) if m.group(3) is not None else ""
            parsed_ts = parse_iso8601_epoch(ts_str)
            if parsed_ts is None:
                parsed_ts = extract_step_or_runner_ts(step)
            norm_body = normalize_reply_text(raw_body)
            ev_dict: Dict[str, Any] = {}
            if sender_low in ("user", "human", "client", "btw", "user-queued", "user_queued") or sender_low.startswith(
                "user:"
            ):
                kind = "user_btw"
                peer = "user"
                wid = f"{sender}@{ts_str}:{short_sig(raw_body)[:8]}"
            elif sender == "system" and ("BROWSER_HOST_FACTS" in raw_body or "BROWSER_HOST_FACTS" in content):
                kind = "host_facts"
                peer = "system"
                wid = f"system@{ts_str}:{short_sig(content)[:8]}"
            else:
                m_bgf = BG_TASK_FINISH_RE.search(raw_body)
                if m_bgf is not None:
                    kind = "bg_task"
                    bg_tid = m_bgf.group(1)
                    peer = re.sub(r"(?:^|/)task-\d+$", "/task", sender)
                    scrubbed_bg = scrub_runner_headers(raw_body)
                    norm_body = normalize_reply_text(scrubbed_bg)
                    wid = f"{sender}@{ts_str}:{short_sig(bg_tid)[:8]}"
                    ev_dict["bg_task_id"] = bg_tid
                    ev_dict["bg_errored"] = is_tool_output_error(raw_body)
                    ev_dict["bg_out_sig"] = f"h:{short_sig(scrubbed_bg)}" if scrubbed_bg else "empty"
                elif "/task-" in sender or sender.startswith(("task-", "cron-", "schedule")):
                    kind = "timer"
                    peer = sender
                    wid = f"{sender}@{ts_str}"
                else:
                    kind = "agent"
                    peer = sender
                    wid = f"{sender}@{ts_str}"
            ev_dict.update(
                {
                    "id": wid,
                    "kind": kind,
                    "sender": sender,
                    "peer": peer,
                    "ts": parsed_ts,
                    "body": norm_body,
                }
            )
            events.append(ev_dict)
    elif "BROWSER_HOST_FACTS" in content:
        events.append(
            {
                "id": f"browser_facts:{step.get('step_index', 0)}:{short_sig(content)[:8]}",
                "kind": "host_facts",
                "sender": "system",
                "peer": "system",
                "ts": extract_step_or_runner_ts(step),
                "body": normalize_reply_text(content),
            }
        )
    return events


def extract_wakeup_ids(step: Dict[str, Any]) -> List[str]:
    return [str(ev["id"]) for ev in extract_wakeup_events(step)]


def _extract_bounded_progress_tokens(text: str) -> List[Tuple[str, float, float]]:
    if not text:
        return []
    tokens: List[Tuple[str, float, float]] = []
    for m in BOUNDED_FRAC_RE.finditer(text):
        try:
            num = int(m.group(1))
            denom = int(m.group(2))
            if 2 <= denom <= 10000 and 0 <= num <= denom:
                tok = ("frac", float(num), float(denom))
                if tok not in tokens:
                    tokens.append(tok)
        except Exception:
            pass
    for m in BOUNDED_ZH_FRAC_RE.finditer(text):
        try:
            num = int(m.group(1))
            denom = int(m.group(2))
            if 2 <= denom <= 10000 and 0 <= num <= denom:
                tok = ("frac", float(num), float(denom))
                if tok not in tokens:
                    tokens.append(tok)
        except Exception:
            pass
    for m in BOUNDED_PCT_RE.finditer(text):
        try:
            pct = float(m.group(1))
            if math.isfinite(pct) and 0.0 <= pct <= 100.0:
                tok = ("pct", round(pct, 4), 100.0)
                if tok not in tokens:
                    tokens.append(tok)
        except Exception:
            pass
    return tokens


def fuzzy_wakeup_match(a: str, b: str, is_txt: bool, sim_thresh: float = 0.78) -> bool:
    if not is_txt:
        return (a == b) and bool(a)
    bp_a = _extract_bounded_progress_tokens(a)
    bp_b = _extract_bounded_progress_tokens(b)
    if (bp_a or bp_b) and bp_a != bp_b:
        return False
    min_l = 10 if (has_cjk(a) or has_cjk(b)) else 24
    if len(a) < min_l or len(b) < min_l:
        return a == b
    eff_thresh = max(sim_thresh, 0.85)
    return text_similarity(a, b) >= eff_thresh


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


def new_empty_summary() -> Dict[str, Any]:
    return {
        "total_empty": 0,
        "wakeup_credits_in_tail": 0,
        "unjustified_streak": 0,
        "max_unjustified_seen": 0,
        "fence_state": None,
        "prev_incomplete_or_long": False,
        "prev_norm_txt": "",
    }


def new_detector_state(seen_wakeups: Optional[List[str]] = None) -> Dict[str, Any]:
    return {
        "text_repeat_window": [],
        "short_exact_window": [],
        "recent_toolfree_texts": [],
        "running_fence": None,
        "trailing_empty_summary": new_empty_summary(),
        "stagnant_tool_seq": [],
        "stagnant_poll_counts": {},
        "last_poll_ts_by_sig": {},
        "last_output_by_sig": {},
        "last_written_ver_by_path": {},
        "last_disk_digest_by_path": {},
        "seen_read_slices": [],
        "bg_tasks": {},
        "posttool_outcomes": {},
        "unconsumed_posttool_events": [],
        "seen_wakeup_ids": list(seen_wakeups[-256:]) if seen_wakeups else [],
        "pending_wakeup_credits": 0,
        "pending_wakeups": [],
        "wakeup_turn_window": [],
        "last_wakeup_ts": None,
        "last_timer_wakeup_ts": None,
        "last_step_ts": None,
        "last_wakeup_sender": "",
        "last_wakeup_body": "",
        "last_observe_alert_at": 0.0,
        "last_observe_alert_sig": "",
        "last_observed_rule": "",
        "last_observed_count": 0,
        "last_observed_detail": "",
        "last_observed_at": 0.0,
        "total_observed": 0,
        "pending_planner": None,
    }


def _preserve_observe_history(src_det: Dict[str, Any], dst_det: Dict[str, Any]) -> None:
    dst_det["last_observe_alert_at"] = float(src_det.get("last_observe_alert_at") or 0.0)
    dst_det["last_observed_rule"] = str(src_det.get("last_observed_rule") or "")
    dst_det["last_observed_count"] = int(src_det.get("last_observed_count") or 0)
    dst_det["last_observed_detail"] = str(src_det.get("last_observed_detail") or "")
    dst_det["last_observed_at"] = float(src_det.get("last_observed_at") or 0.0)
    dst_det["total_observed"] = int(src_det.get("total_observed") or 0)


def _unpack_stag_item(item: Any) -> Tuple[str, float, bool]:
    if isinstance(item, str):
        return item, 0.0, False
    if isinstance(item, (list, tuple)) and len(item) >= 1:
        s_sig = str(item[0])
        try:
            w_s = float(item[1]) if len(item) >= 2 and not isinstance(item[1], bool) else 0.0
            if not math.isfinite(w_s) or w_s < 0.0:
                w_s = 0.0
        except Exception:
            w_s = 0.0
        is_w = bool(item[2]) if len(item) >= 3 else False
        return s_sig, w_s, is_w
    return "", 0.0, False


def load_detector_state(raw_json: str) -> Dict[str, Any]:
    base = new_detector_state()
    if not raw_json:
        return base
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            for k in base:
                if k in parsed and type(parsed[k]) is type(base[k]):
                    base[k] = parsed[k]
                elif k in ("running_fence", "pending_planner") and k in parsed:
                    base[k] = parsed[k]
            for ts_key in (
                "last_wakeup_ts",
                "last_timer_wakeup_ts",
                "last_step_ts",
                "last_observe_alert_at",
                "last_observed_at",
            ):
                if ts_key in parsed and isinstance(parsed[ts_key], (int, float)) and not isinstance(parsed[ts_key], bool):
                    f_ts = float(parsed[ts_key])
                    if math.isfinite(f_ts):
                        base[ts_key] = f_ts
            for int_key in ("last_observed_count", "total_observed"):
                if int_key in parsed and isinstance(parsed[int_key], (int, float)) and not isinstance(parsed[int_key], bool):
                    if math.isfinite(float(parsed[int_key])):
                        base[int_key] = max(0, int(parsed[int_key]))
            bg_raw = base.get("bg_tasks")
            if isinstance(bg_raw, dict):
                norm_bg: Dict[str, Dict[str, Any]] = {}
                for bk, bv in list(bg_raw.items())[-32:]:
                    if isinstance(bv, dict) and bv.get("sig"):
                        raw_sp = bv.get("spawn_ts")
                        sp_ts = (
                            float(raw_sp)
                            if isinstance(raw_sp, (int, float))
                            and not isinstance(raw_sp, bool)
                            and math.isfinite(float(raw_sp))
                            else None
                        )
                        raw_cs = bv.get("cmd_sleep_sec", 0.0)
                        cs_val = (
                            float(raw_cs)
                            if isinstance(raw_cs, (int, float))
                            and not isinstance(raw_cs, bool)
                            and math.isfinite(float(raw_cs))
                            else 0.0
                        )
                        norm_bg[str(bk)] = {
                            "sig": str(bv.get("sig") or ""),
                            "cat": str(bv.get("cat") or "COMMAND"),
                            "tname": str(bv.get("tname") or "run_command"),
                            "spawn_ts": sp_ts,
                            "cmd_sleep_sec": max(0.0, cs_val),
                        }
                base["bg_tasks"] = norm_bg
            else:
                base["bg_tasks"] = {}
            if not isinstance(base.get("trailing_empty_summary"), dict):
                base["trailing_empty_summary"] = new_empty_summary()
            else:
                es = new_empty_summary()
                es.update(base["trailing_empty_summary"])
                base["trailing_empty_summary"] = es
            norm_stag: List[List[Any]] = []
            for raw_item in base.get("stagnant_tool_seq") or []:
                s_sig, w_s, is_w = _unpack_stag_item(raw_item)
                if s_sig:
                    norm_stag.append([s_sig, w_s, is_w])
            base["stagnant_tool_seq"] = norm_stag
            pt_raw = base.get("posttool_outcomes")
            if isinstance(pt_raw, dict):
                norm_pt: Dict[str, Any] = {}
                for pk, pv in pt_raw.items():
                    if str(pk).startswith("s:"):
                        if isinstance(pv, dict):
                            norm_pt[str(pk)] = [pv]
                        elif isinstance(pv, list):
                            cleaned_l = [x for x in pv if isinstance(x, dict)]
                            if cleaned_l:
                                norm_pt[str(pk)] = cleaned_l
                    elif isinstance(pv, dict):
                        norm_pt[str(pk)] = pv
                base["posttool_outcomes"] = norm_pt
    except Exception:
        pass
    return base


def clear_text_windows_on_progress(det: Dict[str, Any]) -> None:
    det["text_repeat_window"] = []
    det["short_exact_window"] = []
    det["recent_toolfree_texts"] = []


def record_verified_progress(det: Dict[str, Any]) -> None:
    det["stagnant_tool_seq"] = []
    det["wakeup_turn_window"] = []
    det["last_observe_alert_sig"] = ""
    clear_text_windows_on_progress(det)


def _record_tool_execution_in_detector(
    det: Dict[str, Any],
    cat: str,
    tname: str,
    sig: str,
    mutating_norm_key: str,
    has_result: bool,
    errored: bool,
    out_sig: Optional[str],
    call_ts: Optional[float],
    disk_changed_override: Optional[bool],
    confirmed_written_paths: Optional[List[Tuple[str, int]]] = None,
    step_idx: int = -1,
) -> Tuple[bool, List[str]]:
    """Apply a single tool execution's outcome to `det`.
    Returns `(made_progress, stagnant_sigs_to_append)`.
    """
    made_progress = False
    stagnant_sigs: List[str] = []

    if not has_result:
        return False, []

    if cat == "MUTATING":
        nkey = mutating_norm_key
        path_key = nkey or "_"
        last_written = det["last_written_ver_by_path"]

        if errored:
            stagnant_sigs.append(sig)
        else:
            if disk_changed_override is not None:
                is_changed = bool(disk_changed_override)
            else:
                prev_ver = last_written.get(path_key)
                ver_token = f"sig:{sig}"
                is_changed = (prev_ver is None) or (prev_ver != ver_token)
                last_written[path_key] = ver_token

            if is_changed:
                made_progress = True
                if nkey and nkey != "_":
                    det["seen_read_slices"] = [s for s in det.get("seen_read_slices", []) if f"|{nkey}|" not in s]
                    if confirmed_written_paths is not None:
                        confirmed_written_paths.append((nkey, step_idx))
                record_verified_progress(det)
            else:
                stagnant_sigs.append(sig)

    elif cat in ("COMMAND", "OTHER"):
        last_out = det["last_output_by_sig"]
        if errored:
            if out_sig is not None:
                last_out[sig] = out_sig
            stagnant_sigs.append(sig)
        elif out_sig is None:
            # Output is unobservable; neither claim progress nor assert unchanged stagnation
            pass
        else:
            prev_out = last_out.get(sig)
            last_out[sig] = out_sig
            if prev_out is not None and out_sig != prev_out:
                made_progress = True
            else:
                stagnant_sigs.append(sig)

    elif cat == "POLLING":
        last_out = det["last_output_by_sig"]
        last_ts = det["last_poll_ts_by_sig"]
        poll_counts = det["stagnant_poll_counts"]

        if not errored and out_sig is None:
            if call_ts is not None:
                last_ts[sig] = call_ts
        else:
            prev_out = last_out.get(sig)
            prev_ts = last_ts.get(sig)
            if out_sig is not None:
                last_out[sig] = out_sig
            if call_ts is not None:
                last_ts[sig] = call_ts

            output_changed = (
                (not errored)
                and (out_sig is not None)
                and (prev_out is not None)
                and (out_sig != prev_out)
            )
            gap_ok = (call_ts is not None) and (prev_ts is not None) and ((call_ts - prev_ts) >= 15.0)

            if output_changed:
                poll_counts[sig] = 0
                made_progress = True
            elif gap_ok:
                poll_counts[sig] = 1
            else:
                poll_counts[sig] = int(poll_counts.get(sig, 0)) + 1

    return made_progress, stagnant_sigs


def _commit_planner_record(
    det: Dict[str, Any],
    planner_rec: Dict[str, Any],
    cfg: Dict[str, Any],
    cwd: str = "",
    ws_paths: Optional[List[str]] = None,
    confirmed_written_paths: Optional[List[Tuple[str, int]]] = None,
    unambiguous_reads: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """Commit one `PLANNER_RESPONSE` + its paired `GENERIC` summaries into `det`."""
    ws = ws_paths or []
    sidx = int(planner_rec.get("step_index", -1))
    content = str(planner_rec.get("content") or "")
    raw_tcs = planner_rec.get("raw_tcs") or []
    generics = planner_rec.get("generics") or []
    had_wakeup = bool(planner_rec.get("had_wakeup", False))
    w_meta = planner_rec.get("wakeup_meta") if isinstance(planner_rec.get("wakeup_meta"), dict) else None
    w_kind = str(w_meta.get("kind") or "") if w_meta is not None else ""

    long_tok_thresh = int(cfg.get("long_output_tokens_threshold", 7000))
    max_empty = int(cfg.get("max_empty_continuations", 5))
    max_similar = int(cfg.get("max_similar_replies", 3))
    sim_thresh = float(cfg.get("similarity_threshold", 0.78))
    sim_win_cap = max(16, max_similar + 4)
    pp_win_cap = max(16, 2 * max_similar + 4)
    wakeup_win_cap = max(16, int(cfg.get("max_wakeup_loop_repeats", 6)) + 6)
    max_wait_calls_cfg = int(cfg.get("max_wait_calls", 90))
    stag_cap = max(
        1500,
        int(cfg.get("max_identical_command_calls", 15)) + 8,
        int(cfg.get("max_identical_tool_calls", 5)) + 8,
        max_wait_calls_cfg + 8,
        3 * max(int(cfg.get("max_tool_cycle_repeats", 4)), max_wait_calls_cfg) + 8,
    )

    pt_map: Dict[str, Any] = det.get("posttool_outcomes") or {}
    unconsumed: List[Dict[str, Any]] = det.get("unconsumed_posttool_events") or []

    substantive_count = 0
    tool_made_progress = False
    turn_stagnant_items: List[List[Any]] = []
    turn_stagnant_sigs: List[str] = []
    turn_called_sigs: List[str] = []
    send_msg_entries: List[Tuple[str, str]] = []

    turn_timer_wait_sec = (
        float(w_meta["interval_sec"])
        if (w_meta is not None and w_kind == "timer" and float(w_meta.get("interval_sec", -1.0)) >= 30.0)
        else 0.0
    )
    credited_timer_wait = False

    if had_wakeup:
        # Clear ONLY unprompted text repetition windows (NEVER clear `stagnant_tool_seq` on wakeups!)
        clear_text_windows_on_progress(det)

    exact_positional_match = (len(raw_tcs) > 0) and (len(generics) == len(raw_tcs))
    scan_span = max(5, len(raw_tcs) + 3)

    for idx_raw, raw_tc in enumerate(raw_tcs):
        if not isinstance(raw_tc, dict):
            continue
        c = classify_tool_call(raw_tc)
        if c is None:
            continue
        substantive_count += 1
        cat, tname, sig = c
        turn_called_sigs.append(sig)

        if tname == "send_message":
            args_sm = unwrap_args_dict(raw_tc.get("args"))
            sm_recip = unwrap_str_arg(args_sm, "Recipient", "recipient", "to", "target")
            sm_body = normalize_reply_text(unwrap_str_arg(args_sm, "Message", "message", "content", "Content"))
            send_msg_entries.append((sm_recip, sm_body))

        tc_id = str(raw_tc.get("id") or "").strip()
        pt_entry: Optional[Dict[str, Any]] = None
        if tc_id and f"id:{tc_id}" in pt_map:
            raw_id_val = pt_map.pop(f"id:{tc_id}", None)
            if isinstance(raw_id_val, dict):
                pt_entry = raw_id_val
            elif isinstance(raw_id_val, list) and raw_id_val:
                pt_entry = raw_id_val.pop(0)
            if pt_entry is not None:
                m_uid = pt_entry.get("uid")
                if m_uid:
                    for k_scan in list(pt_map.keys()):
                        if k_scan.startswith("s:"):
                            v_scan = pt_map.get(k_scan)
                            if isinstance(v_scan, list):
                                new_v = [x for x in v_scan if isinstance(x, dict) and x.get("uid") != m_uid]
                                if new_v:
                                    pt_map[k_scan] = new_v
                                else:
                                    pt_map.pop(k_scan, None)
                            elif isinstance(v_scan, dict) and v_scan.get("uid") == m_uid:
                                pt_map.pop(k_scan, None)
        elif sidx >= 0:
            for cand_s in range(sidx, sidx + scan_span):
                sk = f"s:{cand_s}|{sig}"
                if sk not in pt_map:
                    continue
                raw_s_val = pt_map.get(sk)
                if isinstance(raw_s_val, dict):
                    fifo_list = [raw_s_val]
                elif isinstance(raw_s_val, list):
                    fifo_list = [x for x in raw_s_val if isinstance(x, dict)]
                else:
                    fifo_list = []
                if fifo_list:
                    pt_entry = fifo_list.pop(0)
                    if fifo_list:
                        pt_map[sk] = fifo_list
                    else:
                        pt_map.pop(sk, None)
                    m_uid = pt_entry.get("uid")
                    if m_uid:
                        for k_id in list(pt_map.keys()):
                            if k_id.startswith("id:") and isinstance(pt_map.get(k_id), dict) and pt_map[k_id].get("uid") == m_uid:
                                pt_map.pop(k_id, None)
                    break

        if pt_entry is not None:
            pt_uid = pt_entry.get("uid")
            if pt_uid and unconsumed:
                det["unconsumed_posttool_events"] = [e for e in unconsumed if e.get("uid") != pt_uid]
                unconsumed = det["unconsumed_posttool_events"]

        gen_item = generics[idx_raw] if exact_positional_match else None
        has_res = (gen_item is not None) or (pt_entry is not None)

        if cat == "READONLY_FILE":
            read_errored = (
                bool(pt_entry["errored"])
                if pt_entry is not None
                else (bool(gen_item["errored"]) if gen_item is not None else False)
            )
            if has_res and not read_errored:
                r_skey = build_readonly_slice_identity(tname, raw_tc.get("args"), cwd, ws)[0]
                seen_rs = det.setdefault("seen_read_slices", [])
                if r_skey not in seen_rs:
                    seen_rs.append(r_skey)
                    if len(seen_rs) > 512:
                        del seen_rs[:-512]
                    tool_made_progress = True
                elif pt_entry is not None and pt_entry.get("disk_changed") is True:
                    tool_made_progress = True
            if len(raw_tcs) == 1 and len(generics) == 1 and unambiguous_reads is not None:
                unambiguous_reads.append(
                    {
                        "step_idx": sidx,
                        "tc": raw_tc,
                        "errored": read_errored,
                    }
                )
            continue

        if not has_res:
            continue

        # On an agent/timer/bg_task wakeup turn, `send_message` is peer communication tracked by `wakeup_turn_window`
        if had_wakeup and w_kind in ("agent", "timer", "bg_task") and tname == "send_message":
            continue

        call_ts = (
            gen_item.get("ts")
            if (gen_item is not None and gen_item.get("ts") is not None)
            else (pt_entry.get("ts") if pt_entry is not None else None)
        )

        bg_tid = str(
            (gen_item.get("bg_task_id") if gen_item is not None else "")
            or (pt_entry.get("bg_task_id") if pt_entry is not None else "")
            or ""
        )
        if cat == "COMMAND" and bg_tid:
            args_bg_cmd = unwrap_args_dict(raw_tc.get("args"))
            bg_cmd_str = unwrap_str_arg(
                args_bg_cmd, "CommandLine", "command", "Command", "cmd", "Cmd", "command_line", "script", "Script"
            )
            bg_cmd_sleep = extract_command_sleep_seconds(bg_cmd_str)
            bg_map = det.setdefault("bg_tasks", {})
            if any(isinstance(entry, dict) and entry.get("sig") == sig for entry in bg_map.values()):
                turn_stagnant_sigs.append(sig)
                turn_stagnant_items.append([sig, 0.0, False])
            bg_map[bg_tid] = {
                "sig": sig,
                "cat": cat,
                "tname": tname,
                "spawn_ts": call_ts,
                "cmd_sleep_sec": bg_cmd_sleep,
            }
            if len(bg_map) > 32:
                for old_bg_k in list(bg_map.keys())[:-32]:
                    bg_map.pop(old_bg_k, None)
            continue

        errored = bool(pt_entry["errored"]) if pt_entry is not None else bool(gen_item["errored"])  # type: ignore[index]
        if gen_item is not None:
            out_sig: Optional[str] = str(gen_item.get("sig") or "empty")
        elif pt_entry is not None:
            raw_pt_sig = pt_entry.get("out_sig")
            out_sig = str(raw_pt_sig) if isinstance(raw_pt_sig, str) and raw_pt_sig else None
        else:
            out_sig = None

        disk_changed_override = pt_entry.get("disk_changed") if pt_entry is not None else None

        if cat == "MUTATING":
            if pt_entry is not None and pt_entry.get("norm_key"):
                mut_nkey = str(pt_entry["norm_key"])
            else:
                args_d = unwrap_args_dict(raw_tc.get("args"))
                rp = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
                mut_nkey = resolve_target_path(rp, cwd, ws)[1] if rp else ""
        else:
            mut_nkey = ""

        prog, stag = _record_tool_execution_in_detector(
            det=det,
            cat=cat,
            tname=tname,
            sig=sig,
            mutating_norm_key=mut_nkey,
            has_result=True,
            errored=errored,
            out_sig=out_sig,
            call_ts=call_ts,
            disk_changed_override=disk_changed_override,
            confirmed_written_paths=(confirmed_written_paths if pt_entry is None else None),
            step_idx=sidx,
        )
        if prog:
            tool_made_progress = True
        if stag:
            exec_dur_sec = max(
                float(gen_item.get("exec_dur_sec") or 0.0) if gen_item is not None else 0.0,
                float(pt_entry.get("exec_dur_sec") or 0.0) if pt_entry is not None else 0.0,
            )
            gen_meas = gen_item.get("measured_exec_dur_sec") if gen_item is not None else None
            pt_meas = pt_entry.get("measured_exec_dur_sec") if pt_entry is not None else None
            if gen_meas is not None and pt_meas is not None:
                measured_dur: Optional[float] = max(float(gen_meas), float(pt_meas))
            elif gen_meas is not None:
                measured_dur = float(gen_meas)
            elif pt_meas is not None:
                measured_dur = float(pt_meas)
            else:
                measured_dur = None

            if cat == "COMMAND":
                args_cmd = unwrap_args_dict(raw_tc.get("args"))
                cmd_str = unwrap_str_arg(
                    args_cmd, "CommandLine", "command", "Command", "cmd", "Cmd", "command_line", "script", "Script"
                )
                cmd_sleep_sec = max(
                    extract_command_sleep_seconds(cmd_str),
                    float(pt_entry.get("cmd_sleep_sec") or 0.0) if pt_entry is not None else 0.0,
                )
                if measured_dur is not None:
                    cmd_sleep_sec = min(cmd_sleep_sec, float(measured_dur) + 2.0)
            else:
                cmd_sleep_sec = 0.0

            has_exec_w = exec_dur_sec >= 30.0
            has_sleep_w = cmd_sleep_sec >= 15.0
            has_timer_w = turn_timer_wait_sec >= 30.0
            is_exp_w = has_exec_w or has_sleep_w or has_timer_w
            if is_exp_w:
                own_w = max(exec_dur_sec if has_exec_w else 0.0, cmd_sleep_sec if has_sleep_w else 0.0)
                if has_timer_w and not credited_timer_wait:
                    w_sec = (own_w + turn_timer_wait_sec) if own_w > 0.0 else turn_timer_wait_sec
                    credited_timer_wait = True
                else:
                    w_sec = own_w
            else:
                w_sec = 0.0

            for s_sig in stag:
                turn_stagnant_sigs.append(s_sig)
                turn_stagnant_items.append([s_sig, float(w_sec), bool(is_exp_w)])

    if tool_made_progress:
        record_verified_progress(det)
    elif turn_stagnant_items:
        det["stagnant_tool_seq"] = (det["stagnant_tool_seq"] + turn_stagnant_items)[-stag_cap:]

    # Track wakeup-driven ping-pong (`wakeup_turn_window`) when consuming an `agent`, `timer`, or `bg_task` wakeup
    if had_wakeup and w_meta is not None and w_kind in ("agent", "timer", "bg_task"):
        w_win: List[Dict[str, Any]] = det.setdefault("wakeup_turn_window", [])
        peer_id = str(w_meta.get("peer") or w_meta.get("sender") or "")
        if bool(w_meta.get("bg_made_progress", False)) or tool_made_progress:
            det["wakeup_turn_window"] = []
            out_peer = ""
            out_text = ""
            is_text = False
            should_push_w = False
        elif send_msg_entries:
            out_peer = send_msg_entries[0][0] or peer_id
            out_text = "\n".join(m_txt for _, m_txt in send_msg_entries)
            is_text = True
            should_push_w = True
        elif substantive_count == 0:
            out_peer = peer_id
            out_text = normalize_reply_text(content)
            is_text = True
            should_push_w = True
        else:
            out_peer = peer_id
            out_text = ",".join(turn_stagnant_sigs) if turn_stagnant_sigs else ",".join(turn_called_sigs)
            is_text = False
            should_push_w = True

        if should_push_w:
            in_body = str(w_meta.get("body") or "")
            if w_win:
                prev_w = w_win[-1]
                same_peer = out_peer == str(prev_w.get("peer") or "")
                same_in = fuzzy_wakeup_match(in_body, str(prev_w.get("in_body") or ""), True, sim_thresh)
                same_out = (bool(prev_w.get("is_text", True)) == is_text) and fuzzy_wakeup_match(
                    out_text, str(prev_w.get("out_text") or ""), is_text, sim_thresh
                )
                if not (same_peer and same_in and same_out):
                    w_win.clear()
            w_win.append(
                {
                    "kind": w_kind,
                    "peer": out_peer,
                    "in_body": in_body,
                    "out_text": out_text,
                    "is_text": is_text,
                    "interval_sec": float(w_meta.get("interval_sec", -1.0)),
                }
            )
            if len(w_win) > wakeup_win_cap:
                del w_win[:-wakeup_win_cap]

    # Update fence state, empty_continuation summary, and verbatim_repeat windows
    if substantive_count > 0:
        # Substantive tool turn: NEVER feed text_repeat_window or empty_continuation!
        det["running_fence"] = None
        det["trailing_empty_summary"] = new_empty_summary()
        clear_text_windows_on_progress(det)
    else:
        prev_rf_raw = det.get("running_fence")
        prev_rf: Optional[Tuple[str, int]] = (str(prev_rf_raw[0]), int(prev_rf_raw[1])) if prev_rf_raw else None
        step_meta = {
            "output_tokens": planner_rec.get("output_tokens", 0),
            "finish_reason": planner_rec.get("finish_reason", ""),
        }
        continuing_split = (prev_rf is not None) or is_step_max_tokens(step_meta, long_tok_thresh)
        next_rf = advance_fence_state(content, prev_rf)
        det["running_fence"] = [next_rf[0], next_rf[1]] if next_rf is not None else None

        norm_txt = normalize_reply_text(content)

        # 1. Text repeat & 2-step ping-pong windows (substantive-tool-free turns ONLY)
        if norm_txt:
            min_len = 10 if has_cjk(norm_txt) else 24
            pair_thresh = max(sim_thresh, 0.96) if continuing_split else sim_thresh
            if len(norm_txt) >= min_len:
                trw = det["text_repeat_window"]
                if trw and text_similarity(trw[-1][0], norm_txt) < pair_thresh:
                    trw.clear()
                trw.append([norm_txt, bool(continuing_split)])
                if len(trw) > sim_win_cap:
                    del trw[:-sim_win_cap]
                det["short_exact_window"] = []
            else:
                sew = det["short_exact_window"]
                if sew and sew[-1] != norm_txt:
                    sew.clear()
                sew.append(norm_txt)
                if len(sew) > sim_win_cap:
                    del sew[:-sim_win_cap]
                det["text_repeat_window"] = []

            rtf = det["recent_toolfree_texts"]
            rtf.append([norm_txt, bool(continuing_split)])
            if len(rtf) > pp_win_cap:
                del rtf[:-pp_win_cap]

        # 2. Non-washing empty_continuation summary
        tsum = det["trailing_empty_summary"]
        if int(tsum["total_empty"]) == 0:
            tsum["total_empty"] = 1
            tsum["wakeup_credits_in_tail"] = 1 if had_wakeup else 0
            tsum["unjustified_streak"] = 1
            tsum["max_unjustified_seen"] = 1
            fs_after = advance_fence_state(content, None)
            tsum["fence_state"] = [fs_after[0], fs_after[1]] if fs_after is not None else None
            tsum["prev_incomplete_or_long"] = bool(fs_after is not None) or is_step_max_tokens(step_meta, long_tok_thresh)
            tsum["prev_norm_txt"] = norm_txt
        else:
            tsum["total_empty"] = int(tsum["total_empty"]) + 1
            if had_wakeup:
                tsum["wakeup_credits_in_tail"] = int(tsum["wakeup_credits_in_tail"]) + 1

            prev_norm = str(tsum.get("prev_norm_txt") or "")
            cont_sim_thresh = max(sim_thresh, 0.96) if bool(tsum.get("prev_incomplete_or_long")) else sim_thresh
            is_distinct = (text_similarity(prev_norm, norm_txt) < cont_sim_thresh) if (prev_norm and norm_txt) else True
            valid_cont = had_wakeup or (bool(tsum.get("prev_incomplete_or_long")) and is_distinct)

            if valid_cont:
                # Add 0 instead of resetting unjustified_streak to 1!
                pass
            else:
                tsum["unjustified_streak"] = int(tsum["unjustified_streak"]) + 1
                if int(tsum["unjustified_streak"]) > int(tsum["max_unjustified_seen"]):
                    tsum["max_unjustified_seen"] = int(tsum["unjustified_streak"])

            prev_fs_raw = tsum.get("fence_state")
            prev_fs: Optional[Tuple[str, int]] = (str(prev_fs_raw[0]), int(prev_fs_raw[1])) if prev_fs_raw else None
            fs_after = advance_fence_state(content, prev_fs)
            tsum["fence_state"] = [fs_after[0], fs_after[1]] if fs_after is not None else None

            # Do not let a brand-new fence opened at the end of an already-long unjustified streak
            # (`unjustified_streak >= max_empty - 1`) exempt the final step from tripping at `max_empty`!
            already_in_split = bool(tsum.get("prev_incomplete_or_long"))
            can_open_new_split = already_in_split or (max_empty < 4) or (int(tsum["unjustified_streak"]) < max_empty - 1)
            raw_inc = bool(fs_after is not None) or is_step_max_tokens(step_meta, long_tok_thresh)
            tsum["prev_incomplete_or_long"] = raw_inc and can_open_new_split
            tsum["prev_norm_txt"] = norm_txt


def summarize_generic_step(st: Dict[str, Any]) -> Dict[str, Any]:
    raw_content = str(st.get("content") or "")
    scrubbed = scrub_runner_headers(raw_content)
    meas_dur = extract_measured_exec_duration_sec(st, raw_content)
    m_bg = RUNNER_BG_SPAWN_RE.search(raw_content)
    return {
        "sig": f"h:{short_sig(scrubbed)}" if scrubbed else "empty",
        "has_text": bool(scrubbed),
        "errored": is_tool_output_error(raw_content),
        "ts": extract_step_or_runner_ts(st, raw_content),
        "exec_dur_sec": float(meas_dur) if meas_dur is not None else 0.0,
        "measured_exec_dur_sec": meas_dur,
        "bg_task_id": m_bg.group(1) if m_bg else "",
    }


def ingest_step_into_detector(
    det: Dict[str, Any],
    st: Dict[str, Any],
    cfg: Dict[str, Any],
    cwd: str = "",
    ws_paths: Optional[List[str]] = None,
    confirmed_written_paths: Optional[List[Tuple[str, int]]] = None,
    unambiguous_reads: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Ingest a single newly arrived step (`sidx > ingested_step_idx`) into `det`.
    Returns flags `{"saw_user_or_checkpoint": bool, "saw_new_wakeup": bool, "new_wakeups": list, "user_cjk": Optional[bool]}`.
    """
    info: Dict[str, Any] = {
        "saw_user_or_checkpoint": False,
        "saw_new_wakeup": False,
        "new_wakeups": [],
        "user_cjk": None,
    }
    stype = str(st.get("type") or "")
    sidx = int(st.get("step_index", -1))

    if stype in ("USER_INPUT", "CHECKPOINT"):
        info["saw_user_or_checkpoint"] = True
        if stype == "USER_INPUT":
            txt = str(st.get("content") or "")
            info["user_cjk"] = has_cjk(txt)
        kept_wakeups = list(det.get("seen_wakeup_ids") or [])
        fresh = new_detector_state(seen_wakeups=kept_wakeups)
        _preserve_observe_history(det, fresh)
        step_ts_u = extract_step_or_runner_ts(st)
        if step_ts_u is not None:
            fresh["last_step_ts"] = float(step_ts_u)
        det.clear()
        det.update(fresh)
        return info

    if stype == "SYSTEM_MESSAGE":
        if det.get("pending_planner") is not None:
            _commit_planner_record(
                det, det["pending_planner"], cfg, cwd, ws_paths, confirmed_written_paths, unambiguous_reads
            )
            det["pending_planner"] = None
        w_events = extract_wakeup_events(st)
        if is_user_queued_system_message(st) or any(ev.get("kind") == "user_btw" for ev in w_events):
            info["saw_user_or_checkpoint"] = True
            txt = str(st.get("content") or "")
            info["user_cjk"] = has_cjk(txt)
            kept_w = list(det.get("seen_wakeup_ids") or [])
            for ev_u in w_events:
                uid_w = str(ev_u.get("id") or "")
                if uid_w and uid_w not in kept_w:
                    kept_w.append(uid_w)
            fresh_u = new_detector_state(seen_wakeups=kept_w[-256:])
            _preserve_observe_history(det, fresh_u)
            step_ts_b = extract_step_or_runner_ts(st, txt)
            if step_ts_b is not None:
                fresh_u["last_step_ts"] = float(step_ts_b)
            det.clear()
            det.update(fresh_u)
            return info

        seen_set = set(det.get("seen_wakeup_ids") or [])
        new_events = [ev for ev in w_events if ev["id"] not in seen_set]
        if new_events:
            info["saw_new_wakeup"] = True
            info["new_wakeups"] = new_events
            new_wids = [str(ev["id"]) for ev in new_events]
            det["seen_wakeup_ids"] = ((det.get("seen_wakeup_ids") or []) + new_wids)[-256:]
            det["pending_wakeup_credits"] = int(det.get("pending_wakeup_credits", 0)) + len(new_events)
            pw_queue: List[Dict[str, Any]] = det.setdefault("pending_wakeups", [])
            max_wc_bg = int(cfg.get("max_wait_calls", 90))
            stag_cap_bg = max(
                1500,
                int(cfg.get("max_identical_command_calls", 15)) + 8,
                int(cfg.get("max_identical_tool_calls", 5)) + 8,
                max_wc_bg + 8,
                3 * max(int(cfg.get("max_tool_cycle_repeats", 4)), max_wc_bg) + 8,
            )
            for ev in new_events:
                ev_ts = ev.get("ts")
                ev_kind = str(ev.get("kind") or "agent")
                if ev_kind == "timer":
                    ref_ts = det.get("last_timer_wakeup_ts")
                    if ref_ts is None:
                        ref_ts = det.get("last_wakeup_ts")
                    if ref_ts is None:
                        ref_ts = det.get("last_step_ts")
                    if ev_ts is not None and ref_ts is not None and float(ev_ts) >= float(ref_ts):
                        interval_sec = float(ev_ts) - float(ref_ts)
                    else:
                        interval_sec = -1.0
                else:
                    interval_sec = -1.0

                if ev_ts is not None:
                    det["last_wakeup_ts"] = float(ev_ts)
                    det["last_step_ts"] = float(ev_ts)
                    if ev_kind == "timer":
                        det["last_timer_wakeup_ts"] = float(ev_ts)

                bg_made_prog = False
                if ev_kind == "bg_task":
                    bg_tid_ev = str(ev.get("bg_task_id") or "")
                    bg_map_det = det.get("bg_tasks")
                    bg_rec = bg_map_det.pop(bg_tid_ev, None) if isinstance(bg_map_det, dict) else None
                    if isinstance(bg_rec, dict):
                        sp_ts = bg_rec.get("spawn_ts")
                        bg_meas_dur: Optional[float] = (
                            (float(ev_ts) - float(sp_ts))
                            if (ev_ts is not None and sp_ts is not None and float(ev_ts) >= float(sp_ts))
                            else None
                        )
                        prog, stag = _record_tool_execution_in_detector(
                            det=det,
                            cat=str(bg_rec.get("cat") or "COMMAND"),
                            tname=str(bg_rec.get("tname") or "run_command"),
                            sig=str(bg_rec.get("sig") or ""),
                            mutating_norm_key="",
                            has_result=True,
                            errored=bool(ev.get("bg_errored", False)),
                            out_sig=str(ev.get("bg_out_sig") or "empty"),
                            call_ts=ev_ts,
                            disk_changed_override=None,
                            step_idx=sidx,
                        )
                        if prog:
                            bg_made_prog = True
                            record_verified_progress(det)
                        elif stag:
                            eff_dur = bg_meas_dur if bg_meas_dur is not None else 0.0
                            eff_sleep = float(bg_rec.get("cmd_sleep_sec") or 0.0)
                            if bg_meas_dur is not None:
                                eff_sleep = min(eff_sleep, bg_meas_dur + 2.0)
                            is_exp_w = (eff_dur >= 30.0) or (eff_sleep >= 15.0)
                            w_sec = (
                                max(eff_dur if eff_dur >= 30.0 else 0.0, eff_sleep if eff_sleep >= 15.0 else 0.0)
                                if is_exp_w
                                else 0.0
                            )
                            bg_items = [[s_sig, float(w_sec), bool(is_exp_w)] for s_sig in stag]
                            det["stagnant_tool_seq"] = (det["stagnant_tool_seq"] + bg_items)[-stag_cap_bg:]
                    ev["bg_made_progress"] = bg_made_prog

                peer_str = str(ev.get("peer") or ev.get("sender") or "")
                det["last_wakeup_sender"] = peer_str
                det["last_wakeup_body"] = str(ev.get("body") or "")
                pw_queue.append(
                    {
                        "kind": ev_kind,
                        "sender": str(ev.get("sender") or ""),
                        "peer": peer_str,
                        "ts": ev_ts,
                        "body": str(ev.get("body") or ""),
                        "interval_sec": interval_sec,
                        "bg_made_progress": bg_made_prog,
                    }
                )
            if len(pw_queue) > 64:
                del pw_queue[:-64]
        return info

    step_ts = extract_step_or_runner_ts(st, str(st.get("content") or ""))
    if step_ts is not None:
        det["last_step_ts"] = float(step_ts)

    if stype == "PLANNER_RESPONSE":
        if det.get("pending_planner") is not None:
            _commit_planner_record(
                det, det["pending_planner"], cfg, cwd, ws_paths, confirmed_written_paths, unambiguous_reads
            )
            det["pending_planner"] = None

        raw_tcs_val = st.get("tool_calls")
        raw_tcs = [tc for tc in raw_tcs_val if isinstance(tc, dict)] if isinstance(raw_tcs_val, list) else []

        consumed_wakeup = False
        w_meta: Optional[Dict[str, Any]] = None
        pw_q_raw = det.get("pending_wakeups")
        pw_q = [x for x in pw_q_raw if isinstance(x, dict)] if isinstance(pw_q_raw, list) else []
        if int(det.get("pending_wakeup_credits", 0)) > 0 or pw_q:
            consumed_wakeup = True
            det["pending_wakeup_credits"] = 0
            det["pending_wakeups"] = []
            if pw_q:
                non_hf = [x for x in pw_q if str(x.get("kind") or "") != "host_facts"]
                chosen = dict(non_hf[-1]) if non_hf else dict(pw_q[-1])
                if any(bool(x.get("bg_made_progress", False)) for x in pw_q):
                    chosen["bg_made_progress"] = True
                w_meta = chosen

        fr = str(st.get("finish_reason") or st.get("finishReason") or st.get("stop_reason") or "")
        prec = {
            "step_index": sidx,
            "content": str(st.get("content") or ""),
            "output_tokens": int(st.get("output_tokens") or 0),
            "finish_reason": fr,
            "raw_tcs": raw_tcs,
            "generics": [],
            "had_wakeup": consumed_wakeup,
            "wakeup_meta": w_meta,
        }
        if not raw_tcs:
            _commit_planner_record(det, prec, cfg, cwd, ws_paths, confirmed_written_paths, unambiguous_reads)
        else:
            det["pending_planner"] = prec
        return info

    if stype == "GENERIC":
        pp = det.get("pending_planner")
        if isinstance(pp, dict):
            pp["generics"].append(summarize_generic_step(st))
            if len(pp["generics"]) >= len(pp.get("raw_tcs") or []):
                _commit_planner_record(det, pp, cfg, cwd, ws_paths, confirmed_written_paths, unambiguous_reads)
                det["pending_planner"] = None
        return info

    return info


def evaluate_detector_state(
    det: Dict[str, Any],
    cfg: Dict[str, Any],
    include_unconsumed_posttool: bool = False,
    cwd: str = "",
    ws_paths: Optional[List[str]] = None,
    enforced_rules: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Evaluate `det` (plus any buffered `pending_planner` preview) without mutating `det`."""
    eval_det = copy.deepcopy(det)
    if isinstance(eval_det.get("pending_planner"), dict):
        pp = eval_det["pending_planner"]
        eval_det["pending_planner"] = None
        _commit_planner_record(eval_det, pp, cfg, cwd=cwd, ws_paths=ws_paths)

    eff_enforced = (
        enforced_rules
        if enforced_rules is not None
        else parse_enforce_rules(str(cfg.get("enforce_rules", DEFAULT_CONFIG["enforce_rules"])))
    )
    candidates: List[Dict[str, Any]] = []

    max_empty = int(cfg.get("max_empty_continuations", 5))
    max_long_split = int(cfg.get("max_long_split_continuations", 8))
    max_similar = int(cfg.get("max_similar_replies", 3))
    sim_thresh = float(cfg.get("similarity_threshold", 0.78))
    max_cmd_ident = int(cfg.get("max_identical_command_calls", 15))
    max_poll_stag = int(cfg.get("max_stagnant_poll_calls", 30))
    max_ident_tools = int(cfg.get("max_identical_tool_calls", 5))
    max_cycle_reps = int(cfg.get("max_tool_cycle_repeats", 4))
    max_wait_sec = float(cfg.get("max_wait_seconds", 5400))
    max_wait_calls = int(cfg.get("max_wait_calls", 90))
    max_w_reps = int(cfg.get("max_wakeup_loop_repeats", 6))
    stag_cap = max(
        1500,
        max_cmd_ident + 8,
        max_ident_tools + 8,
        max_wait_calls + 8,
        3 * max(max_cycle_reps, max_wait_calls) + 8,
    )

    if include_unconsumed_posttool and eval_det.get("unconsumed_posttool_events"):
        events = list(eval_det["unconsumed_posttool_events"])
        eval_det["unconsumed_posttool_events"] = []
        for ev in events:
            ev_cat = str(ev.get("cat") or "OTHER")
            ev_sig = str(ev.get("sig") or "")
            ev_bg_tid = str(ev.get("bg_task_id") or "")
            if ev_cat == "COMMAND" and ev_bg_tid:
                bg_map_ev = eval_det.setdefault("bg_tasks", {})
                if any(isinstance(entry, dict) and entry.get("sig") == ev_sig for entry in bg_map_ev.values()):
                    eval_det["stagnant_tool_seq"] = (eval_det["stagnant_tool_seq"] + [[ev_sig, 0.0, False]])[-stag_cap:]
                bg_map_ev[ev_bg_tid] = {
                    "sig": ev_sig,
                    "cat": ev_cat,
                    "tname": str(ev.get("tname") or "run_command"),
                    "spawn_ts": ev.get("ts"),
                    "cmd_sleep_sec": float(ev.get("cmd_sleep_sec") or 0.0),
                }
                continue
            raw_ev_sig = ev.get("out_sig")
            ev_out_sig: Optional[str] = str(raw_ev_sig) if isinstance(raw_ev_sig, str) and raw_ev_sig else None
            prog, stag = _record_tool_execution_in_detector(
                det=eval_det,
                cat=ev_cat,
                tname=str(ev.get("tname") or "tool"),
                sig=ev_sig,
                mutating_norm_key=str(ev.get("norm_key") or ""),
                has_result=True,
                errored=bool(ev.get("errored", False)),
                out_sig=ev_out_sig,
                call_ts=ev.get("ts"),
                disk_changed_override=ev.get("disk_changed"),
            )
            if prog:
                record_verified_progress(eval_det)
            elif stag:
                ev_exec_dur = float(ev.get("exec_dur_sec") or 0.0)
                ev_cmd_sleep = float(ev.get("cmd_sleep_sec") or 0.0)
                ev_is_w = (ev_exec_dur >= 30.0) or (ev_cmd_sleep >= 15.0)
                ev_w_sec = (
                    max(ev_exec_dur if ev_exec_dur >= 30.0 else 0.0, ev_cmd_sleep if ev_cmd_sleep >= 15.0 else 0.0)
                    if ev_is_w
                    else 0.0
                )
                ev_items = [[s_sig, float(ev_w_sec), bool(ev_is_w)] for s_sig in stag]
                eval_det["stagnant_tool_seq"] = (eval_det["stagnant_tool_seq"] + ev_items)[-stag_cap:]

    # 1a. Consecutive near-identical substantive-tool-free replies
    verbatim_cand: Optional[Dict[str, Any]] = None
    trw = eval_det.get("text_repeat_window") or []
    if len(trw) >= max_similar:
        tail_t = trw[-max_similar:]
        req_thresh = max(sim_thresh, 0.96) if any(bool(cs) for _, cs in tail_t[1:]) else sim_thresh
        min_sim = min(text_similarity(str(tail_t[k][0]), str(tail_t[k + 1][0])) for k in range(len(tail_t) - 1))
        if min_sim >= req_thresh:
            verbatim_cand = {
                "tripped": True,
                "rule": "verbatim_repeat",
                "count": max_similar,
                "detail": f"{max_similar} consecutive near-identical replies (similarity {min_sim:.0%})",
            }

    # 1b. Consecutive identical short substantive-tool-free replies
    if verbatim_cand is None:
        sew = eval_det.get("short_exact_window") or []
        if len(sew) >= max(4, max_similar + 1):
            verbatim_cand = {
                "tripped": True,
                "rule": "verbatim_repeat",
                "count": len(sew),
                "detail": f"{len(sew)} consecutive identical short replies",
            }

    # 1c. 2-step alternating text ping-pong (`A -> B -> A -> B -> A -> B`, 3 cycles = 6 turns)
    if verbatim_cand is None:
        rtf = eval_det.get("recent_toolfree_texts") or []
        pp_cycles = max_similar
        pp_needed = 2 * pp_cycles
        if len(rtf) >= pp_needed:
            win_pp = rtf[-pp_needed:]
            evens = [str(win_pp[2 * k][0]) for k in range(pp_cycles)]
            odds = [str(win_pp[2 * k + 1][0]) for k in range(pp_cycles)]
            sustained_split = all(bool(item[1]) for item in win_pp[2:])
            eff_pp_thresh = max(sim_thresh, 0.96) if sustained_split else sim_thresh

            def _pair_sim_ok(a_txt: str, b_txt: str) -> bool:
                min_l = 10 if (has_cjk(a_txt) or has_cjk(b_txt)) else 24
                if len(a_txt) < min_l or len(b_txt) < min_l:
                    return a_txt == b_txt and bool(a_txt)
                return text_similarity(a_txt, b_txt) >= eff_pp_thresh

            even_ok = all(_pair_sim_ok(evens[k], evens[k + 1]) for k in range(pp_cycles - 1))
            odd_ok = all(_pair_sim_ok(odds[k], odds[k + 1]) for k in range(pp_cycles - 1))
            if even_ok and odd_ok:
                verbatim_cand = {
                    "tripped": True,
                    "rule": "verbatim_repeat",
                    "count": pp_needed,
                    "detail": f"alternating 2-step reply ping-pong repeated {pp_cycles} cycles",
                }

    if verbatim_cand is not None:
        candidates.append(verbatim_cand)

    # 2. Substantive-tool-free self-continuation (`empty_continuation`)
    tsum = eval_det.get("trailing_empty_summary") or new_empty_summary()
    total_empty = int(tsum.get("total_empty", 0))
    wakeup_credits = int(tsum.get("wakeup_credits_in_tail", 0))
    max_unjust = max(int(tsum.get("unjustified_streak", 0)), int(tsum.get("max_unjustified_seen", 0)))
    eff_max_split = max_long_split + wakeup_credits

    if max_unjust >= max_empty:
        candidates.append(
            {
                "tripped": True,
                "rule": "empty_continuation",
                "count": max_unjust,
                "detail": f"{max_unjust} consecutive complete replies without substantive tool calls or user input",
            }
        )
    elif total_empty >= eff_max_split:
        candidates.append(
            {
                "tripped": True,
                "rule": "empty_continuation",
                "count": total_empty,
                "detail": f"{total_empty} consecutive split continuations reached safety budget ({eff_max_split})",
            }
        )

    # 3. Rapid unchanging polling tool calls (`max_stagnant_poll_calls = 30`)
    ident_cand: Optional[Dict[str, Any]] = None
    poll_counts = eval_det.get("stagnant_poll_counts") or {}
    for psig, pcnt_raw in poll_counts.items():
        pcnt = int(pcnt_raw or 0)
        if pcnt >= max_poll_stag:
            ptool = str(psig).split(":", 1)[0]
            ident_cand = {
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": pcnt,
                "detail": f"rapid unchanging poll '{ptool}' repeated {pcnt}x without output change",
            }
            break

    # 4. Consecutive stagnant identical tool / command / overwrite calls (with explicit-wait budget)
    stag_seq = eval_det.get("stagnant_tool_seq") or []
    if ident_cand is None and stag_seq:
        tail_sig, _, _ = _unpack_stag_item(stag_seq[-1])
        tail_tool = tail_sig.split(":", 1)[0]
        streak = 0
        wait_calls = 0
        fast_non_wait_calls = 0
        total_wait_sec = 0.0
        for raw_s in reversed(stag_seq):
            i_sig, i_wait, i_is_wait = _unpack_stag_item(raw_s)
            if i_sig != tail_sig:
                break
            streak += 1
            total_wait_sec += i_wait
            if i_is_wait:
                wait_calls += 1
            else:
                fast_non_wait_calls += 1

        ident_limit = max_cmd_ident if tail_tool in COMMAND_TOOLS else max_ident_tools
        if wait_calls > 0 and (wait_calls * 2 >= streak) and fast_non_wait_calls < ident_limit:
            if streak >= 3 and (total_wait_sec >= max_wait_sec or streak >= max_wait_calls):
                ident_cand = {
                    "tripped": True,
                    "rule": "identical_tool_spin",
                    "count": streak,
                    "detail": f"explicit wait loop '{tail_tool}' exceeded wait budget ({int(total_wait_sec)}s across {streak}x)",
                }
        elif streak >= ident_limit:
            ident_cand = {
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": streak,
                "detail": f"stagnant '{tail_tool}' repeated {streak}x without output or file content change",
            }

    if ident_cand is not None:
        candidates.append(ident_cand)

    # 5. Stagnant 2-step or 3-step tool cycles (with explicit-wait budget)
    sigs_only = [_unpack_stag_item(x)[0] for x in stag_seq]
    n_stag = len(stag_seq)
    for period in (2, 3):
        needed = period * max_cycle_reps
        if n_stag >= needed:
            unit = sigs_only[-period:]
            if len(set(unit)) > 1:
                cycle_count = 0
                while (cycle_count + 1) * period <= n_stag:
                    s_i = n_stag - (cycle_count + 1) * period
                    e_i = n_stag - cycle_count * period
                    if sigs_only[s_i:e_i] == unit:
                        cycle_count += 1
                    else:
                        break
                if cycle_count >= max_cycle_reps:
                    cycle_names = " -> ".join(str(u).split(":", 1)[0] for u in unit)
                    recent_start = n_stag - max_cycle_reps * period
                    each_recent_has_wait = all(
                        any(
                            _unpack_stag_item(stag_seq[recent_start + k * period + j])[2]
                            for j in range(period)
                        )
                        for k in range(max_cycle_reps)
                    )
                    if each_recent_has_wait:
                        full_start = n_stag - cycle_count * period
                        total_cycle_wait_sec = sum(
                            _unpack_stag_item(stag_seq[idx])[1] for idx in range(full_start, n_stag)
                        )
                        # Include partial leading prefix of `unit` immediately preceding `full_start`
                        rem_len = min(period - 1, full_start)
                        for r_len in range(rem_len, 0, -1):
                            if sigs_only[full_start - r_len : full_start] == unit[-r_len:]:
                                total_cycle_wait_sec += sum(
                                    _unpack_stag_item(stag_seq[idx])[1]
                                    for idx in range(full_start - r_len, full_start)
                                )
                                break
                        if total_cycle_wait_sec >= max_wait_sec or cycle_count >= max_wait_calls:
                            candidates.append(
                                {
                                    "tripped": True,
                                    "rule": "tool_cycle_spin",
                                    "count": cycle_count,
                                    "detail": (
                                        f"explicit wait {period}-step tool cycle ({cycle_names}) "
                                        f"exceeded wait budget ({int(total_cycle_wait_sec)}s across {cycle_count}x)"
                                    ),
                                }
                            )
                            break
                    else:
                        candidates.append(
                            {
                                "tripped": True,
                                "rule": "tool_cycle_spin",
                                "count": cycle_count,
                                "detail": f"stagnant {period}-step tool cycle ({cycle_names}) repeated {cycle_count}x without progress",
                            }
                        )
                        break

    # 6. Async wakeup ping-pong (`wakeup_loop`)
    w_win = eval_det.get("wakeup_turn_window") or []
    if len(w_win) >= max_w_reps:
        w_tail = w_win[-max_w_reps:]
        is_slow_timer = bool(w_tail[1:]) and all(
            x.get("kind") == "timer" and float(x.get("interval_sec", -1.0)) >= 60.0 for x in w_tail[1:]
        )
        candidates.append(
            {
                "tripped": True,
                "rule": "wakeup_loop",
                "count": len(w_win),
                "detail": f"repetitive {w_tail[-1]['kind']} wakeup ping-pong with '{w_tail[-1]['peer']}' repeated {len(w_win)}x",
                "observe_only": is_slow_timer,
            }
        )

    for cand in candidates:
        if (str(cand.get("rule") or "") in eff_enforced) and not bool(cand.get("observe_only", False)):
            return cand
    if candidates:
        return candidates[0]
    return {
        "tripped": False,
        "rule": "",
        "count": 0,
        "detail": "",
    }


def inspect_transcript_for_loops(
    steps: List[Dict[str, Any]],
    cfg: Dict[str, Any],
    cursor_step_idx: int = -1,
    progress_anchor_step_idx: int = -1,
) -> Dict[str, Any]:
    """Pure batch evaluator over `steps` using the exact v1.3.4 incremental detector engine."""
    anchor_step_idx = max(cursor_step_idx, progress_anchor_step_idx)
    latest_step_idx = -1
    user_cjk = False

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
            user_cjk = has_cjk(str(st.get("content") or ""))
        elif stype == "CHECKPOINT":
            if sidx > anchor_step_idx:
                anchor_step_idx = sidx
        elif stype == "SYSTEM_MESSAGE":
            if is_user_queued_system_message(st) or any(ev.get("kind") == "user_btw" for ev in extract_wakeup_events(st)):
                if sidx > anchor_step_idx:
                    anchor_step_idx = sidx
                user_cjk = has_cjk(str(st.get("content") or ""))

    det = new_detector_state()
    for st in steps:
        sidx = int(st.get("step_index", -1))
        if sidx <= anchor_step_idx:
            continue
        ingest_step_into_detector(det, st, cfg)

    res = evaluate_detector_state(det, cfg)
    return {
        "anchor_step_idx": anchor_step_idx,
        "latest_step_idx": latest_step_idx,
        "cjk_hint": user_cjk,
        "tripped": res["tripped"],
        "rule": res["rule"],
        "count": res["count"],
        "detail": res["detail"],
        "observe_only": bool(res.get("observe_only", False)),
    }


def query_read_window_counts(
    conn: sqlite3.Connection,
    conv_id: str,
    epoch: int,
    slice_key: str,
    version_key: str,
    curr_step_idx: int,
    window_steps: int,
) -> Tuple[int, int, int]:
    """Return `(completed_cnt, inflight_cnt, denied_cnt)` for `(slice_key, version_key)`
    within the active `read_window_steps` window (`curr_step_idx - row.step_idx <= window_steps`).
    """
    rows = conn.execute(
        """
        SELECT step_idx, outcome
        FROM read_events
        WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ?;
        """,
        (conv_id, epoch, slice_key, version_key),
    ).fetchall()

    completed_cnt = 0
    inflight_cnt = 0
    denied_cnt = 0

    for r in rows:
        r_step = max(0, int(r["step_idx"]))
        if curr_step_idx >= 0 and (curr_step_idx - r_step) > window_steps:
            continue
        out = str(r["outcome"])
        if out == "completed":
            completed_cnt += 1
        elif out == "inflight":
            inflight_cnt += 1
        elif out == "denied":
            denied_cnt += 1

    return completed_cnt, inflight_cnt, denied_cnt


def match_and_update_read_event(
    conn: sqlite3.Connection,
    det: Dict[str, Any],
    conv_id: str,
    epoch: int,
    slice_key: str,
    tc_id: str,
    step_idx: int,
    errored: bool,
    from_posttool: bool = True,
    sess: Optional[Dict[str, Any]] = None,
) -> bool:
    """Update a matching read row to `'completed'` or `'errored'` using the
    fallback cascade: `tool_call_id` -> `(step_idx, slice_key)` -> latest `(slice_key)`.
    Returns `True` if a newly completed slice/version triggered verified progress.
    """
    target_row = None

    if not from_posttool:
        if tc_id:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND tool_call_id = ?
                ORDER BY seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, tc_id),
            ).fetchone()
            if target_row is not None and str(target_row["outcome"]) != "inflight":
                return False

        if target_row is None and step_idx >= 0:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND step_idx = ? AND slice_key = ? AND outcome = 'inflight'
                ORDER BY seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, step_idx, slice_key),
            ).fetchone()

        if target_row is None:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND outcome = 'inflight'
                ORDER BY seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, slice_key),
            ).fetchone()

        if target_row is None:
            return False

        ver_key = str(target_row["version_key"])
        ckey = str(target_row["call_key"])
        if errored:
            conn.execute(
                "UPDATE read_events SET outcome = 'errored', auth_done = 0 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
                (conv_id, epoch, ckey),
            )
            return False

        prev_comp = conn.execute(
            """
            SELECT COUNT(*) AS c FROM read_events
            WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ? AND outcome = 'completed';
            """,
            (conv_id, epoch, slice_key, ver_key),
        ).fetchone()["c"]

        conn.execute(
            "UPDATE read_events SET outcome = 'completed', auth_done = 0 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
            (conv_id, epoch, ckey),
        )
        seen_rs = det.setdefault("seen_read_slices", [])
        if slice_key not in seen_rs:
            seen_rs.append(slice_key)
            if len(seen_rs) > 512:
                del seen_rs[:-512]
        if int(prev_comp or 0) == 0:
            record_verified_progress(det)
            return True
        return False

    # Authoritative PostToolUse path (`from_posttool=True`)
    if tc_id:
        target_row = conn.execute(
            """
            SELECT call_key, version_key, outcome, auth_done FROM read_events
            WHERE conversation_id = ? AND epoch = ? AND tool_call_id = ?
            ORDER BY seq_num DESC LIMIT 1;
            """,
            (conv_id, epoch, tc_id),
        ).fetchone()

    if target_row is None and step_idx >= 0:
        if errored:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND step_idx = ? AND slice_key = ?
                  AND outcome IN ('inflight', 'completed', 'errored', 'denied') AND auth_done = 0
                ORDER BY CASE
                    WHEN outcome = 'denied' THEN 0
                    WHEN outcome IN ('inflight', 'completed') THEN 1
                    ELSE 2
                END, seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, step_idx, slice_key),
            ).fetchone()
        else:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND step_idx = ? AND slice_key = ?
                  AND (outcome = 'inflight' OR (outcome = 'completed' AND auth_done = 0))
                ORDER BY CASE WHEN outcome = 'inflight' THEN 0 ELSE 1 END, seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, step_idx, slice_key),
            ).fetchone()

    if target_row is None:
        if errored:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND slice_key = ?
                  AND outcome IN ('inflight', 'completed', 'errored', 'denied') AND auth_done = 0
                ORDER BY CASE WHEN outcome IN ('inflight', 'denied', 'completed') THEN 0 ELSE 1 END, seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, slice_key),
            ).fetchone()
        else:
            target_row = conn.execute(
                """
                SELECT call_key, version_key, outcome, auth_done FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND slice_key = ?
                  AND (outcome = 'inflight' OR (outcome = 'completed' AND auth_done = 0))
                ORDER BY CASE WHEN outcome = 'inflight' THEN 0 ELSE 1 END, seq_num DESC LIMIT 1;
                """,
                (conv_id, epoch, slice_key),
            ).fetchone()

    if target_row is None:
        if not errored:
            any_comp = conn.execute(
                """
                SELECT COUNT(*) AS c FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND outcome = 'completed';
                """,
                (conv_id, epoch, slice_key),
            ).fetchone()["c"]
            seen_rs = det.setdefault("seen_read_slices", [])
            if int(any_comp or 0) == 0 and slice_key not in seen_rs:
                seen_rs.append(slice_key)
                if len(seen_rs) > 512:
                    del seen_rs[:-512]
                record_verified_progress(det)
                return True
        return False

    old_outcome = str(target_row["outcome"])
    if old_outcome == "denied":
        conn.execute(
            "UPDATE read_events SET auth_done = 1 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
            (conv_id, epoch, str(target_row["call_key"])),
        )
        return False

    ver_key = str(target_row["version_key"])
    ckey = str(target_row["call_key"])

    if errored:
        conn.execute(
            "UPDATE read_events SET outcome = 'errored', auth_done = 1 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
            (conv_id, epoch, ckey),
        )
        rem_comp = conn.execute(
            """
            SELECT COUNT(*) AS c FROM read_events
            WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ? AND outcome = 'completed';
            """,
            (conv_id, epoch, slice_key, ver_key),
        ).fetchone()["c"]
        if int(rem_comp or 0) == 0:
            conn.execute(
                """
                DELETE FROM read_events
                WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ? AND outcome = 'denied';
                """,
                (conv_id, epoch, slice_key, ver_key),
            )
            if sess is not None and str(sess.get("pending_read_slice") or "") == slice_key:
                sess.update(
                    {
                        "pending_read_slice": "",
                        "pending_read_version": "",
                        "pending_read_path": "",
                        "pending_read_norm_key": "",
                        "pending_read_label": "",
                        "pending_read_count": 0,
                    }
                )
            if slice_key in det.get("seen_read_slices", []):
                det["seen_read_slices"] = [s for s in det.get("seen_read_slices", []) if s != slice_key]
        return False

    if old_outcome == "inflight":
        prev_comp = conn.execute(
            """
            SELECT COUNT(*) AS c FROM read_events
            WHERE conversation_id = ? AND epoch = ? AND slice_key = ? AND version_key = ? AND outcome = 'completed';
            """,
            (conv_id, epoch, slice_key, ver_key),
        ).fetchone()["c"]

        conn.execute(
            "UPDATE read_events SET outcome = 'completed', auth_done = 1 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
            (conv_id, epoch, ckey),
        )
        seen_rs = det.setdefault("seen_read_slices", [])
        if slice_key not in seen_rs:
            seen_rs.append(slice_key)
            if len(seen_rs) > 512:
                del seen_rs[:-512]
        if int(prev_comp or 0) == 0:
            record_verified_progress(det)
            return True
        return False

    if old_outcome == "completed":
        conn.execute(
            "UPDATE read_events SET auth_done = 1 WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
            (conv_id, epoch, ckey),
        )
        seen_rs = det.setdefault("seen_read_slices", [])
        if slice_key not in seen_rs:
            seen_rs.append(slice_key)
            if len(seen_rs) > 512:
                del seen_rs[:-512]
    return False


def build_read_deny_reason(label: str, attempt: int, terminate_at: int, use_zh: bool) -> str:
    remaining = max(0, terminate_at - attempt)
    if use_zh:
        tail = (
            f"若继续重复读取同一未修改区间（再读 {remaining} 次达第 {terminate_at} 次），将结束当前轮次。"
            if remaining > 0
            else f"已达第 {terminate_at} 次重复读取上限，即将结束当前轮次。"
        )
        return (
            f"[Loop Guard AGY] 已跳过第 {attempt} 次重复读取 `{label}`：该文件区间近期已读取且磁盘内容未发生变化。"
            f"若已有读取结果可用请直接推进下一步；如需读取其他部分，请传入新的 StartLine 或 ByteOffset。{tail}"
        )
    tail_en = (
        f"Repeating this unchanged read {remaining} more time(s) (at #{terminate_at}) will end the current turn."
        if remaining > 0
        else f"Reached #{terminate_at} unchanged read limit; ending current turn."
    )
    return (
        f"[Loop Guard AGY] Denied redundant read #{attempt} of `{label}`: this file range was already read recently "
        f"and has not changed on disk. Use the content from the earlier read if available, or pass a new StartLine "
        f"or ByteOffset to inspect another range. {tail_en}"
    )


def build_user_error_message(rule: str, count: int, detail: str, use_zh: bool) -> str:
    if use_zh:
        rule_labels = {
            "empty_continuation": f"连续 {count} 次无工具自续写",
            "verbatim_repeat": f"无进展重复文本回复（{count} 次）",
            "readonly_file_loop": f"累计 {count} 次重复读取未修改的文件区间（{detail}）",
            "identical_tool_spin": f"同一工具无进展重复调用 {count} 次",
            "tool_cycle_spin": f"工具无进展重复循环 {count} 轮",
            "wakeup_loop": f"异步唤醒消息往复循环 {count} 次",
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
    """Drain per-channel `(trip_id, channel)` rows from `alert_outbox`, recovering stale
    `'sending'` rows (`updated_at < now - 15`) and never resending an already-`'sent'` channel.
    """
    cfg = load_runtime_config()
    bark_url = str(cfg.get("bark_url") or "").strip().rstrip("/")
    webhook_url = str(cfg.get("webhook_url") or "").strip()
    if not bark_url and not webhook_url:
        return 0

    max_attempts = 3
    conn = open_db()
    claimed_rows: List[Dict[str, Any]] = []
    try:
        conn.execute("BEGIN IMMEDIATE;")
        now = time.time()
        stale_cutoff = now - 15.0
        if target_trip_id:
            rows = conn.execute(
                """
                SELECT * FROM alert_outbox
                WHERE (
                    trip_id = ?
                    OR status = 'pending'
                    OR (status = 'sending' AND updated_at < ?)
                )
                  AND (status = 'pending' OR (status = 'sending' AND updated_at < ?))
                  AND attempts < ?
                ORDER BY CASE WHEN trip_id = ? THEN 0 ELSE 1 END, created_at ASC
                LIMIT 10;
                """,
                (target_trip_id, stale_cutoff, stale_cutoff, max_attempts, target_trip_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM alert_outbox
                WHERE (status = 'pending' OR (status = 'sending' AND updated_at < ?))
                  AND attempts < ?
                ORDER BY created_at ASC
                LIMIT 10;
                """,
                (stale_cutoff, max_attempts),
            ).fetchall()

        for r in rows:
            ch = str(r["channel"])
            if (ch == "bark" and not bark_url) or (ch == "webhook" and not webhook_url):
                continue
            conn.execute(
                """
                UPDATE alert_outbox
                SET status = 'sending', attempts = attempts + 1, updated_at = ?
                WHERE trip_id = ? AND channel = ?;
                """,
                (now, r["trip_id"], ch),
            )
            d = dict(r)
            d["attempts"] = int(r["attempts"]) + 1
            claimed_rows.append(d)
        conn.execute("COMMIT;")
    finally:
        conn.close()

    include_details = bool(cfg.get("include_details_in_alerts", False))
    for item in claimed_rows:
        tid = str(item["trip_id"])
        ch = str(item["channel"])
        conv_id = str(item["conversation_id"])
        rule = str(item["rule"])
        count = int(item["count"])
        detail = str(item["detail"])
        used_attempts = int(item["attempts"])
        anon_session = short_sig(conv_id)[:8]
        summary = detail if include_details else f"rule={rule}, count={count}"

        is_obs = tid.startswith("obs_")
        if is_obs:
            title = "Loop Guard AGY (Observe)"
            body = (
                f"[{anon_session}] Observed {rule} (not stopped): {detail}"
                if (include_details and detail)
                else f"[{anon_session}] Observed {rule} (not stopped, count={count})"
            )
            ev_name = "loop_guard_observed"
            act_name = "observe"
        else:
            title = "Loop Guard AGY"
            body = (
                f"[{anon_session}] {detail}"
                if (include_details and detail)
                else f"[{anon_session}] Stopped {rule} (count={count})"
            )
            ev_name = "loop_guard_tripped"
            act_name = "terminate"

        if ch == "bark":
            target_url = bark_url
            payload_bytes = json.dumps({"title": title, "body": body, "group": "loop-guard-agy"}).encode("utf-8")
        else:
            target_url = webhook_url
            payload_bytes = json.dumps(
                {
                    "event": ev_name,
                    "action": act_name,
                    "tripId": tid,
                    "sessionHash": anon_session,
                    "rule": rule,
                    "count": count,
                    "summary": summary,
                    "text": f"{title}: {body}",
                    "content": f"{title}: {body}",
                }
            ).encode("utf-8")

        delivered = False
        for attempt_try in range(2):
            if post_json_with_hard_deadline(target_url, payload_bytes, deadline_sec=2.0):
                delivered = True
                break
            if attempt_try == 0:
                time.sleep(0.15)

        if delivered:
            next_status = "sent"
        elif used_attempts < max_attempts:
            next_status = "pending"
        else:
            next_status = "failed"

        c2 = open_db()
        try:
            c2.execute("BEGIN IMMEDIATE;")
            c2.execute(
                "UPDATE alert_outbox SET status = ?, updated_at = ? WHERE trip_id = ? AND channel = ?;",
                (next_status, time.time(), tid, ch),
            )
            c2.execute("COMMIT;")
        finally:
            c2.close()

    return 0


def extract_posttool_output_str(hook_in: Dict[str, Any]) -> Tuple[str, bool]:
    for key in ("toolResponse", "output", "result", "response", "content"):
        if key in hook_in and hook_in[key] is not None:
            val = hook_in[key]
            if isinstance(val, str):
                return val, True
            try:
                return json.dumps(val, sort_keys=True, ensure_ascii=False), True
            except Exception:
                return str(val), True
    return "", False


def extract_posttool_error_str(hook_in: Dict[str, Any]) -> str:
    err_val = hook_in.get("error")
    if isinstance(err_val, str) and err_val.strip():
        return err_val.strip()
    if err_val and not isinstance(err_val, str):
        return str(err_val)
    tr = hook_in.get("toolResponse")
    if isinstance(tr, dict):
        sub_err = tr.get("error")
        if isinstance(sub_err, str) and sub_err.strip():
            return sub_err.strip()
    return ""


def _reset_session_for_unlock(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    det: Dict[str, Any],
    new_cursor_idx: int,
    now: float,
) -> None:
    conv_id = str(sess["conversation_id"])
    new_epoch = int(sess["epoch"]) + 1
    kept_wakeups = list(det.get("seen_wakeup_ids") or [])
    kept_credits = int(det.get("pending_wakeup_credits", 0))
    kept_pending_w = list(det.get("pending_wakeups") or [])
    fresh_det = new_detector_state(seen_wakeups=kept_wakeups)
    fresh_det["pending_wakeup_credits"] = kept_credits
    fresh_det["pending_wakeups"] = kept_pending_w
    fresh_det["last_wakeup_ts"] = det.get("last_wakeup_ts")
    fresh_det["last_timer_wakeup_ts"] = det.get("last_timer_wakeup_ts")
    fresh_det["last_step_ts"] = det.get("last_step_ts")
    fresh_det["last_wakeup_sender"] = str(det.get("last_wakeup_sender") or "")
    fresh_det["last_wakeup_body"] = str(det.get("last_wakeup_body") or "")
    _preserve_observe_history(det, fresh_det)
    det.clear()
    det.update(fresh_det)

    sess.update(
        {
            "epoch": new_epoch,
            "cursor_step_idx": new_cursor_idx,
            "progress_anchor_step_idx": new_cursor_idx,
            "tripped": 0,
            "trip_id": "",
            "tripped_rule": "",
            "tripped_count": 0,
            "tripped_reason": "",
            "tripped_initial_num_steps": -1,
            "tripped_wakeup_sender": "",
            "tripped_wakeup_body": "",
            "error_injected": 0,
            "reentry_count": 0,
            "pending_read_slice": "",
            "pending_read_version": "",
            "pending_read_path": "",
            "pending_read_norm_key": "",
            "pending_read_label": "",
            "pending_read_count": 0,
            "updated_at": now,
        }
    )
    conn.execute("DELETE FROM read_events WHERE conversation_id = ? AND epoch < ?;", (conv_id, new_epoch))


def persist_session_row(conn: sqlite3.Connection, sess: Dict[str, Any], det: Dict[str, Any]) -> None:
    sess.setdefault("boundary_window_sig", "")
    sess.setdefault("last_alert_at", 0.0)
    sess.setdefault("tripped_wakeup_sender", "")
    sess.setdefault("tripped_wakeup_body", "")
    sess["detector_state_json"] = json.dumps(det, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        """
        UPDATE sessions SET
            epoch = :epoch,
            ingested_offset = :ingested_offset,
            ingested_step_idx = :ingested_step_idx,
            first_line_sig = :first_line_sig,
            boundary_window_sig = :boundary_window_sig,
            canonical_transcript_path = :canonical_transcript_path,
            last_initial_num_steps = :last_initial_num_steps,
            tripped_initial_num_steps = :tripped_initial_num_steps,
            cursor_step_idx = :cursor_step_idx,
            last_seen_step_idx = :last_seen_step_idx,
            last_user_step_idx = :last_user_step_idx,
            last_checkpoint_idx = :last_checkpoint_idx,
            last_user_input_sig = :last_user_input_sig,
            user_cjk = :user_cjk,
            verified_progress_seq = :verified_progress_seq,
            progress_anchor_step_idx = :progress_anchor_step_idx,
            detector_state_json = :detector_state_json,
            tripped = :tripped,
            trip_id = :trip_id,
            tripped_at = :tripped_at,
            tripped_rule = :tripped_rule,
            tripped_count = :tripped_count,
            tripped_reason = :tripped_reason,
            error_injected = :error_injected,
            reentry_count = :reentry_count,
            total_trips = :total_trips,
            last_alert_at = :last_alert_at,
            tripped_wakeup_sender = :tripped_wakeup_sender,
            tripped_wakeup_body = :tripped_wakeup_body,
            pending_read_slice = :pending_read_slice,
            pending_read_version = :pending_read_version,
            pending_read_path = :pending_read_path,
            pending_read_norm_key = :pending_read_norm_key,
            pending_read_label = :pending_read_label,
            pending_read_count = :pending_read_count,
            updated_at = :updated_at
        WHERE conversation_id = :conversation_id;
        """,
        sess,
    )


def _maybe_enqueue_alerts(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    cfg: Dict[str, Any],
    conv_id: str,
    trip_id: str,
    rule: str,
    count: int,
    detail: str,
    now: float,
    is_observe: bool = False,
    det: Optional[Dict[str, Any]] = None,
) -> str:
    if is_observe and not bool(cfg.get("alert_on_observe", False)):
        return ""
    bark_u = str(cfg.get("bark_url") or "").strip()
    hook_u = str(cfg.get("webhook_url") or "").strip()
    if not bark_u and not hook_u:
        return ""
    cooldown = float(cfg.get("alert_cooldown_sec", 300))
    obs_sig = ""
    if is_observe and det is not None:
        obs_sig = f"{rule}:{short_sig(detail)[:8]}"
        if obs_sig == str(det.get("last_observe_alert_sig") or ""):
            return ""
        last_alert = float(det.get("last_observe_alert_at") or 0.0)
    else:
        last_alert = float(sess.get("last_alert_at") or 0.0)
    if cooldown > 0 and last_alert > 0 and (now - last_alert) < cooldown:
        return ""
    enqueued = False
    if bark_u:
        conn.execute(
            """
            INSERT OR IGNORE INTO alert_outbox
                (trip_id, channel, conversation_id, rule, count, detail, status, attempts, created_at, updated_at)
            VALUES (?, 'bark', ?, ?, ?, ?, 'pending', 0, ?, ?);
            """,
            (trip_id, conv_id, rule, count, detail, now, now),
        )
        enqueued = True
    if hook_u:
        conn.execute(
            """
            INSERT OR IGNORE INTO alert_outbox
                (trip_id, channel, conversation_id, rule, count, detail, status, attempts, created_at, updated_at)
            VALUES (?, 'webhook', ?, ?, ?, ?, 'pending', 0, ?, ?);
            """,
            (trip_id, conv_id, rule, count, detail, now, now),
        )
        enqueued = True
    if enqueued:
        if is_observe and det is not None:
            det["last_observe_alert_at"] = now
            det["last_observe_alert_sig"] = obs_sig
        else:
            sess["last_alert_at"] = now
        return trip_id
    return ""


def handle_pretooluse_locked(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    cfg: Dict[str, Any],
    hook_in: Dict[str, Any],
    precomputed_read: Optional[Dict[str, Any]],
    use_zh: bool,
) -> Dict[str, Any]:
    if precomputed_read is None or precomputed_read.get("version_key") is None:
        return {"decision": "allow"}

    slice_key = str(precomputed_read["slice_key"])
    label = str(precomputed_read["label"])
    resolved_path = str(precomputed_read["resolved_path"])
    norm_key = str(precomputed_read["norm_key"])
    version_key = str(precomputed_read["version_key"])

    conv_id = str(sess["conversation_id"])
    epoch = int(sess["epoch"])
    call_key, step_idx, tc_id = make_tool_call_key(hook_in, slice_key)
    if step_idx > int(sess["last_seen_step_idx"]):
        sess["last_seen_step_idx"] = step_idx
    base_idx = max(int(sess["ingested_step_idx"]), int(sess["last_seen_step_idx"]))
    eff_step_idx = step_idx if step_idx >= 0 else ((base_idx + 1) if base_idx >= 0 else 0)

    deny_at = int(cfg.get("read_deny_threshold", 3))
    term_at = int(cfg.get("read_terminate_threshold", 5))
    win_steps = int(cfg.get("read_window_steps", 40))
    dry_run = bool(cfg.get("dry_run", False))
    ro_enforced = "readonly_file_loop" in parse_enforce_rules(
        str(cfg.get("enforce_rules", DEFAULT_CONFIG["enforce_rules"]))
    )

    existing = conn.execute(
        "SELECT outcome, attempt_num FROM read_events WHERE conversation_id = ? AND epoch = ? AND call_key = ?;",
        (conv_id, epoch, call_key),
    ).fetchone()

    if existing is not None:
        attempt = int(existing["attempt_num"])
        if existing["outcome"] == "denied":
            if dry_run or not ro_enforced:
                return {"decision": "allow"}
            return {"decision": "deny", "reason": build_read_deny_reason(label, attempt, term_at, use_zh)}
        return {"decision": "allow"}

    completed_cnt, inflight_cnt, denied_cnt = query_read_window_counts(
        conn, conv_id, epoch, slice_key, version_key, eff_step_idx, win_steps
    )
    attempt = completed_cnt + inflight_cnt + denied_cnt + 1

    # Strict completion prerequisite: require >= 1 confirmed `'completed'` read in window!
    should_deny = (completed_cnt >= 1) and (attempt >= deny_at)
    outcome = "denied" if should_deny else "inflight"

    max_seq_row = conn.execute(
        "SELECT COALESCE(MAX(seq_num), 0) AS m FROM read_events WHERE conversation_id = ? AND epoch = ?;",
        (conv_id, epoch),
    ).fetchone()
    next_seq = int(max_seq_row["m"] or 0) + 1

    conn.execute(
        """
        INSERT INTO read_events (
            conversation_id, epoch, seq_num, call_key, step_idx, tool_call_id,
            norm_path, slice_key, version_key, label, outcome, attempt_num, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            conv_id,
            epoch,
            next_seq,
            call_key,
            eff_step_idx,
            tc_id,
            norm_key,
            slice_key,
            version_key,
            label,
            outcome,
            attempt,
            time.time(),
        ),
    )

    if should_deny and attempt >= term_at:
        sess.update(
            {
                "pending_read_slice": slice_key,
                "pending_read_version": version_key,
                "pending_read_path": resolved_path,
                "pending_read_norm_key": norm_key,
                "pending_read_label": label,
                "pending_read_count": attempt,
                "updated_at": time.time(),
            }
        )

    if should_deny:
        if dry_run:
            sys.stderr.write(f"[loop-guard-agy dry_run] Would deny read #{attempt} of {label}\n")
            return {"decision": "allow"}
        if not ro_enforced:
            sys.stderr.write(f"[loop-guard-agy observe] Would deny read #{attempt} of {label}\n")
            return {"decision": "allow"}
        return {"decision": "deny", "reason": build_read_deny_reason(label, attempt, term_at, use_zh)}
    return {"decision": "allow"}


def handle_posttooluse_locked(
    conn: sqlite3.Connection,
    sess: Dict[str, Any],
    det: Dict[str, Any],
    hook_in: Dict[str, Any],
    precomputed_post: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    tool_call = hook_in.get("toolCall")
    if not isinstance(tool_call, dict):
        return {}

    tname = str(tool_call.get("name") or "").strip().lower()
    err_str = extract_posttool_error_str(hook_in)
    conv_id = str(sess["conversation_id"])
    epoch = int(sess["epoch"])
    cwd = str(hook_in.get("cwd") or "")
    ws_raw = hook_in.get("workspacePaths")
    ws_paths = [str(x) for x in ws_raw] if isinstance(ws_raw, list) else []

    if tname in READONLY_FILE_TOOLS:
        slice_key = (
            str(precomputed_post["slice_key"])
            if (precomputed_post and "slice_key" in precomputed_post)
            else build_readonly_slice_identity(tname, tool_call.get("args"), cwd, ws_paths)[0]
        )
        _, step_idx, tc_id = make_tool_call_key(hook_in, slice_key)
        if step_idx > int(sess["last_seen_step_idx"]):
            sess["last_seen_step_idx"] = step_idx
        raw_ro_out, has_ro_out = extract_posttool_output_str(hook_in)
        ro_errored = bool(err_str) or (is_tool_output_error(raw_ro_out) if has_ro_out else False)
        first_read_prog = match_and_update_read_event(
            conn=conn,
            det=det,
            conv_id=conv_id,
            epoch=epoch,
            slice_key=slice_key,
            tc_id=tc_id,
            step_idx=step_idx,
            errored=ro_errored,
            from_posttool=True,
            sess=sess,
        )
        c_ro = classify_tool_call(tool_call)
        if c_ro is not None and (tc_id or step_idx >= 0):
            _, _, ro_sig = c_ro
            now_ro = time.time()
            ro_rec = {
                "uid": uuid.uuid4().hex[:12],
                "step_idx": step_idx,
                "cat": "READONLY_FILE",
                "tname": tname,
                "sig": ro_sig,
                "norm_key": "",
                "errored": ro_errored,
                "out_sig": None,
                "ts": now_ro,
                "exec_dur_sec": extract_step_exec_duration_sec(hook_in, raw_ro_out if has_ro_out else ""),
                "cmd_sleep_sec": 0.0,
                "disk_changed": first_read_prog,
            }
            pt_map = det["posttool_outcomes"]
            if tc_id:
                pt_map[f"id:{tc_id}"] = ro_rec
            if step_idx >= 0:
                sk_ro = f"s:{step_idx}|{ro_sig}"
                ex_ro = pt_map.get(sk_ro)
                if isinstance(ex_ro, list):
                    ex_ro.append(ro_rec)
                elif isinstance(ex_ro, dict):
                    pt_map[sk_ro] = [ex_ro, ro_rec]
                else:
                    pt_map[sk_ro] = [ro_rec]
            if len(pt_map) > 128:
                for old_k in list(pt_map.keys())[:-128]:
                    pt_map.pop(old_k, None)
        sess["updated_at"] = time.time()
        return {}

    c = classify_tool_call(tool_call)
    if c is None:
        return {}
    cat, _, sig = c
    _, step_idx, tc_id = make_tool_call_key(hook_in, sig)
    if step_idx > int(sess["last_seen_step_idx"]):
        sess["last_seen_step_idx"] = step_idx
    raw_out, has_out = extract_posttool_output_str(hook_in)
    scrubbed_out = scrub_runner_headers(raw_out) if has_out else ""
    out_sig: Optional[str] = (f"h:{short_sig(scrubbed_out)}" if scrubbed_out else "empty") if has_out else None
    errored = bool(err_str) or (is_tool_output_error(raw_out) if has_out else False)
    meas_dur = extract_measured_exec_duration_sec(hook_in, raw_out if has_out else "")
    exec_dur_sec = float(meas_dur) if meas_dur is not None else 0.0
    m_bg_pt = RUNNER_BG_SPAWN_RE.search(raw_out) if has_out else None
    bg_tid_pt = m_bg_pt.group(1) if m_bg_pt else ""
    if cat == "COMMAND":
        args_cmd_pt = unwrap_args_dict(tool_call.get("args"))
        cmd_s_pt = unwrap_str_arg(
            args_cmd_pt, "CommandLine", "command", "Command", "cmd", "Cmd", "command_line", "script", "Script"
        )
        cmd_sleep_sec = extract_command_sleep_seconds(cmd_s_pt)
        if meas_dur is not None and not bg_tid_pt:
            cmd_sleep_sec = min(cmd_sleep_sec, float(meas_dur) + 2.0)
    else:
        cmd_sleep_sec = 0.0
    now = time.time()

    disk_changed: Optional[bool] = None
    norm_key = ""
    if cat == "MUTATING":
        if precomputed_post is not None:
            norm_key = str(precomputed_post.get("norm_key") or "")
            live_digest = str(precomputed_post.get("disk_digest") or "")
            if not errored and norm_key:
                prev_disk = det["last_disk_digest_by_path"].get(norm_key)
                if live_digest:
                    disk_changed = (prev_disk is None) or (prev_disk != live_digest)
                    det["last_disk_digest_by_path"][norm_key] = live_digest
                else:
                    # e.g. delete_file removed the file on disk
                    disk_changed = prev_disk != "__deleted__"
                    det["last_disk_digest_by_path"][norm_key] = "__deleted__"

                if disk_changed:
                    conn.execute(
                        "DELETE FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ?;",
                        (conv_id, epoch, norm_key),
                    )
                    # Targeted pending_read invalidation: ONLY clear if edited path matches pending_read_norm_key!
                    if str(sess.get("pending_read_norm_key") or "") == norm_key:
                        sess.update(
                            {
                                "pending_read_slice": "",
                                "pending_read_version": "",
                                "pending_read_path": "",
                                "pending_read_norm_key": "",
                                "pending_read_label": "",
                                "pending_read_count": 0,
                            }
                        )
                    det["seen_read_slices"] = [
                        s for s in det.get("seen_read_slices", []) if f"|{norm_key}|" not in s
                    ]
                    sess["verified_progress_seq"] = int(sess["verified_progress_seq"]) + 1
                    record_verified_progress(det)
        else:
            args_d = unwrap_args_dict(tool_call.get("args"))
            rp = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
            if rp:
                norm_key = resolve_target_path(rp, cwd, ws_paths)[1]

    uid = uuid.uuid4().hex[:12]
    outcome_rec = {
        "uid": uid,
        "step_idx": step_idx,
        "cat": cat,
        "tname": tname,
        "sig": sig,
        "norm_key": norm_key,
        "errored": errored,
        "out_sig": out_sig,
        "ts": now,
        "exec_dur_sec": exec_dur_sec,
        "measured_exec_dur_sec": (None if bg_tid_pt else meas_dur),
        "bg_task_id": bg_tid_pt,
        "cmd_sleep_sec": cmd_sleep_sec,
        "disk_changed": disk_changed,
    }
    pt_map = det["posttool_outcomes"]
    if tc_id:
        pt_map[f"id:{tc_id}"] = outcome_rec
    if step_idx >= 0:
        sk = f"s:{step_idx}|{sig}"
        ex_sk = pt_map.get(sk)
        if isinstance(ex_sk, list):
            ex_sk.append(outcome_rec)
        elif isinstance(ex_sk, dict):
            pt_map[sk] = [ex_sk, outcome_rec]
        else:
            pt_map[sk] = [outcome_rec]
    if len(pt_map) > 128:
        for old_k in list(pt_map.keys())[:-128]:
            pt_map.pop(old_k, None)

    unconsumed = det["unconsumed_posttool_events"]
    unconsumed.append(outcome_rec)
    if len(unconsumed) > 128:
        del unconsumed[:-128]

    sess["updated_at"] = now
    return {}


def run_hook_mode(explicit_event: str = "") -> int:
    global BOUND_HOOK_EVENT
    BOUND_HOOK_EVENT = explicit_event

    raw_bytes = sys.stdin.buffer.read(STDIN_MAX_BYTES)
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
    if cfg.get("_config_error"):
        sys.stderr.write(
            f"[loop-guard-agy] config.json error ({cfg['_config_error']}); running in fail-open dry_run mode\n"
        )
        cfg["dry_run"] = True
    if not cfg.get("enabled", True):
        emit_json(fallback_payload_for_event(event_name))
        return 0

    conv_id = derive_conversation_id(hook_in)
    if conv_id is None:
        # Missing conversationId, transcriptPath, and artifactDirectoryPath -> fail-open without mutating lock state
        emit_json(fallback_payload_for_event(event_name))
        return 0

    last_user_input = str(hook_in.get("lastUserInput") or "")
    input_sig = short_sig(last_user_input) if last_user_input else ""
    cwd = str(hook_in.get("cwd") or "")
    ws_raw = hook_in.get("workspacePaths")
    ws_paths = [str(x) for x in ws_raw] if isinstance(ws_raw, list) else []

    transcript_path = resolve_transcript_path(
        transcript_path=str(hook_in.get("transcriptPath") or ""),
        artifact_dir=str(hook_in.get("artifactDirectoryPath") or ""),
        conv_id=conv_id,
    )

    # Phase A: Lightweight unlocked read of session offsets/pending path before heavy disk I/O
    conn = open_db()
    sleep_needed = 0.0
    outbox_trip_id: str = ""
    response_payload: Dict[str, Any] = fallback_payload_for_event(event_name)

    try:
        snap_row = conn.execute(
            "SELECT ingested_offset, first_line_sig, boundary_window_sig, pending_read_path, pending_read_slice, pending_read_norm_key FROM sessions WHERE conversation_id = ?;",
            (conv_id,),
        ).fetchone()
        snap_offset = int(snap_row["ingested_offset"]) if snap_row is not None else 0
        snap_first_sig = str(snap_row["first_line_sig"] or "") if snap_row is not None else ""
        snap_boundary_sig = str(snap_row["boundary_window_sig"] or "") if snap_row is not None else ""
        snap_pending_path = str(snap_row["pending_read_path"] or "") if snap_row is not None else ""
        snap_pending_slice = str(snap_row["pending_read_slice"] or "") if snap_row is not None else ""

        # Phase B: ALL heavy file I/O, hashing, and incremental JSONL parsing OUTSIDE `BEGIN IMMEDIATE`!
        precomputed_read: Optional[Dict[str, Any]] = None
        precomputed_post: Optional[Dict[str, Any]] = None
        precomputed_stage2_ver: Dict[Tuple[str, str], Optional[str]] = {}

        tool_call = hook_in.get("toolCall") if isinstance(hook_in.get("toolCall"), dict) else None
        if event_name == "PreToolUse" and tool_call is not None:
            tname = str(tool_call.get("name") or "").strip().lower()
            if tname in READONLY_FILE_TOOLS:
                s_key, lbl, res_p, n_key, s_ln, e_ln, b_off = build_readonly_slice_identity(
                    tname, tool_call.get("args"), cwd, ws_paths
                )
                ver_k = compute_slice_version_live(res_p, start_line=s_ln, end_line=e_ln, byte_offset=b_off)
                precomputed_read = {
                    "slice_key": s_key,
                    "label": lbl,
                    "resolved_path": res_p,
                    "norm_key": n_key,
                    "version_key": ver_k,
                }
        elif event_name == "PostToolUse" and tool_call is not None:
            tname = str(tool_call.get("name") or "").strip().lower()
            if tname in READONLY_FILE_TOOLS:
                s_key, _, _, _, _, _, _ = build_readonly_slice_identity(tname, tool_call.get("args"), cwd, ws_paths)
                precomputed_post = {"slice_key": s_key}
            elif tname in MUTATING_TOOLS:
                args_d = unwrap_args_dict(tool_call.get("args"))
                rp = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
                if rp:
                    res_p, n_key = resolve_target_path(rp, cwd, ws_paths)
                    live_v = compute_slice_version_live(res_p)
                    precomputed_post = {
                        "resolved_path": res_p,
                        "norm_key": n_key,
                        "disk_digest": extract_content_digest(live_v),
                    }

        if event_name == "PreInvocation" and snap_pending_path:
            s_ln, e_ln, b_off = parse_slice_range_from_key(snap_pending_slice)
            precomputed_stage2_ver[(snap_pending_path, snap_pending_slice)] = compute_slice_version_live(
                snap_pending_path, start_line=s_ln, end_line=e_ln, byte_offset=b_off
            )

        inc_rewound = False
        inc_branch_replaced = False
        inc_first_sig = ""
        inc_boundary_sig = ""
        inc_file_size = 0
        inc_new_offset = 0
        inc_records: List[Tuple[int, int, Dict[str, Any]]] = []
        if transcript_path:
            try:
                (
                    inc_rewound,
                    inc_branch_replaced,
                    inc_first_sig,
                    inc_boundary_sig,
                    inc_file_size,
                    inc_new_offset,
                    inc_records,
                ) = read_incremental_transcript(
                    transcript_path,
                    start_offset=snap_offset,
                    prev_first_sig=snap_first_sig,
                    prev_boundary_sig=snap_boundary_sig,
                )
            except OSError:
                transcript_path = None

        # Phase C: Fast SQLite transaction (`BEGIN IMMEDIATE`) — zero blocking disk I/O inside lock
        for _tx_try in range(2):
            conn.execute("BEGIN IMMEDIATE;")
            sess = ensure_session_row(conn, conv_id)

            # Guard against concurrent writer advancing `sess["ingested_offset"]` past our Phase B `inc_file_size`!
            db_offset = int(sess["ingested_offset"])
            db_first_sig = str(sess["first_line_sig"] or "")
            db_boundary_sig = str(sess.get("boundary_window_sig") or "")
            if (
                transcript_path
                and _tx_try == 0
                and (
                    (inc_file_size < db_offset)
                    or (snap_offset > db_offset)
                    or (db_first_sig and inc_first_sig and db_first_sig != inc_first_sig and not inc_rewound)
                    or (db_boundary_sig and snap_boundary_sig != db_boundary_sig)
                    or (inc_rewound and snap_offset != db_offset)
                )
            ):
                # Release lock and refresh `os.stat` + incremental read outside `BEGIN IMMEDIATE`
                conn.execute("ROLLBACK;")
                try:
                    (
                        inc_rewound,
                        inc_branch_replaced,
                        inc_first_sig,
                        inc_boundary_sig,
                        inc_file_size,
                        inc_new_offset,
                        inc_records,
                    ) = read_incremental_transcript(
                        transcript_path,
                        start_offset=db_offset,
                        prev_first_sig=db_first_sig,
                        prev_boundary_sig=db_boundary_sig,
                    )
                    snap_offset = db_offset
                    snap_first_sig = db_first_sig
                    snap_boundary_sig = db_boundary_sig
                except OSError:
                    transcript_path = None
                continue

            if event_name == "PreInvocation":
                p_path = str(sess.get("pending_read_path") or "")
                p_slice = str(sess.get("pending_read_slice") or "")
                if p_path and (p_path, p_slice) not in precomputed_stage2_ver and _tx_try == 0:
                    conn.execute("ROLLBACK;")
                    s_ln, e_ln, b_off = parse_slice_range_from_key(p_slice)
                    precomputed_stage2_ver[(p_path, p_slice)] = compute_slice_version_live(
                        p_path, start_line=s_ln, end_line=e_ln, byte_offset=b_off
                    )
                    continue

            break

        if uuid.uuid4().int % 64 == 0:
            prune_expired_state(conn)

        now = time.time()
        det = load_detector_state(str(sess.get("detector_state_json") or ""))
        sim_thresh_hook = float(cfg.get("similarity_threshold", 0.78))
        blocked_wakeup_unlock = False

        # Seed existing disk digest on first write if read_events already hashed that path in this epoch
        if event_name == "PostToolUse" and precomputed_post and precomputed_post.get("norm_key"):
            nk_seed = str(precomputed_post["norm_key"])
            if nk_seed not in det["last_disk_digest_by_path"]:
                prior_r = conn.execute(
                    "SELECT version_key FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ? ORDER BY seq_num DESC LIMIT 1;",
                    (conv_id, int(sess["epoch"]), nk_seed),
                ).fetchone()
                if prior_r is not None:
                    det["last_disk_digest_by_path"][nk_seed] = extract_content_digest(str(prior_r["version_key"]))

        # Update user-only CJK language preference from `lastUserInput`
        if last_user_input:
            sess["user_cjk"] = 1 if has_cjk(last_user_input) else 0

        # Track `initialNumSteps` & `invocationNum` from PreInvocation / PostInvocation stdin
        raw_inv_num = hook_in.get("invocationNum")
        inv_num = raw_inv_num if (isinstance(raw_inv_num, int) and not isinstance(raw_inv_num, bool)) else -1
        raw_init_steps = hook_in.get("initialNumSteps")
        init_steps = (
            raw_init_steps if (isinstance(raw_init_steps, int) and not isinstance(raw_init_steps, bool) and raw_init_steps >= 0) else -1
        )

        # 1. Guard against alternate-path stale snapshot copies while canonical transcript on disk grew,
        #    then check true `/rewind` (`inc_file_size < sess["ingested_offset"]`, `first_line_sig`, or `boundary_window_sig` change)
        db_offset = int(sess["ingested_offset"])
        db_first_sig = str(sess["first_line_sig"] or "")
        canon_tp = str(sess.get("canonical_transcript_path") or "")
        if transcript_path and canon_tp:
            norm_curr = os.path.normcase(os.path.normpath(transcript_path)).replace("\\", "/")
            norm_canon = os.path.normcase(os.path.normpath(canon_tp)).replace("\\", "/")
            if norm_curr != norm_canon:
                try:
                    if os.path.isfile(canon_tp) and os.path.getsize(canon_tp) >= db_offset and inc_file_size < db_offset:
                        transcript_path = None
                except OSError:
                    pass

        true_rewind = bool(
            transcript_path
            and (
                (db_offset > 0 and inc_file_size < db_offset)
                or (db_first_sig and inc_first_sig and inc_first_sig != db_first_sig)
                or inc_rewound
            )
        )

        if true_rewind and transcript_path:
            sess["canonical_transcript_path"] = transcript_path
            all_steps = [r[2] for r in inc_records]
            rew_latest = max((int(s.get("step_index", -1)) for s in all_steps), default=-1)
            rew_user = max(
                (
                    int(s.get("step_index", -1))
                    for s in all_steps
                    if s.get("type") == "USER_INPUT"
                    or (
                        s.get("type") == "SYSTEM_MESSAGE"
                        and (
                            is_user_queued_system_message(s)
                            or any(ev.get("kind") == "user_btw" for ev in extract_wakeup_events(s))
                        )
                    )
                ),
                default=-1,
            )
            rew_chk = max((int(s.get("step_index", -1)) for s in all_steps if s.get("type") == "CHECKPOINT"), default=-1)
            seen_w: List[str] = []
            last_rew_u_content = ""
            for s in all_steps:
                if s.get("type") == "USER_INPUT":
                    u_txt = str(s.get("content") or "")
                    sess["user_cjk"] = 1 if has_cjk(u_txt) else 0
                    if u_txt:
                        last_rew_u_content = u_txt
                for wid in extract_wakeup_ids(s):
                    if wid not in seen_w:
                        seen_w.append(wid)
            det["seen_wakeup_ids"] = seen_w[-256:]
            det["pending_wakeup_credits"] = 0
            det["pending_wakeups"] = []
            det["last_wakeup_ts"] = None
            det["last_timer_wakeup_ts"] = None
            det["last_step_ts"] = None
            det["last_wakeup_sender"] = ""
            det["last_wakeup_body"] = ""

            if inc_branch_replaced and inc_file_size >= db_offset:
                anchor = max(rew_user, rew_chk, -1)
                _reset_session_for_unlock(conn, sess, det, new_cursor_idx=anchor, now=now)
                rew_writes: List[Tuple[str, int]] = []
                rew_reads: List[Dict[str, Any]] = []
                for s in all_steps:
                    sidx = int(s.get("step_index", -1))
                    if sidx <= anchor:
                        continue
                    ingest_step_into_detector(
                        det=det,
                        st=s,
                        cfg=cfg,
                        cwd=cwd,
                        ws_paths=ws_paths,
                        confirmed_written_paths=rew_writes,
                        unambiguous_reads=rew_reads,
                    )
            else:
                _reset_session_for_unlock(conn, sess, det, new_cursor_idx=rew_latest, now=now)

            sess["ingested_offset"] = inc_new_offset
            sess["ingested_step_idx"] = rew_latest
            sess["last_seen_step_idx"] = rew_latest
            sess["last_user_step_idx"] = rew_user
            sess["last_checkpoint_idx"] = rew_chk
            sess["first_line_sig"] = inc_first_sig
            sess["boundary_window_sig"] = inc_boundary_sig
            if input_sig:
                sess["last_user_input_sig"] = input_sig
            elif last_rew_u_content:
                sess["last_user_input_sig"] = short_sig(last_rew_u_content)
        elif transcript_path:
            if not sess.get("canonical_transcript_path"):
                sess["canonical_transcript_path"] = transcript_path
            # Incremental ingestion of ONLY newly appended lines (`line_start >= db_offset` and `sidx > ingested_step_idx`)
            prev_ing_step = int(sess["ingested_step_idx"])
            max_end_offset = db_offset
            confirmed_writes: List[Tuple[str, int]] = []
            unambiguous_reads: List[Dict[str, Any]] = []

            for l_start, l_end, st in inc_records:
                if l_start < db_offset:
                    continue
                if l_end > max_end_offset:
                    max_end_offset = l_end
                sidx = int(st.get("step_index", -1))
                if sidx >= 0 and sidx <= prev_ing_step:
                    continue
                if sidx > prev_ing_step:
                    prev_ing_step = sidx
                if sidx > int(sess["last_seen_step_idx"]):
                    sess["last_seen_step_idx"] = sidx

                stype = str(st.get("type") or "")
                u_content = str(st.get("content") or "") if stype == "USER_INPUT" else ""
                if stype == "USER_INPUT" and sidx > int(sess["last_user_step_idx"]):
                    sess["last_user_step_idx"] = sidx
                elif stype == "CHECKPOINT" and sidx > int(sess["last_checkpoint_idx"]):
                    sess["last_checkpoint_idx"] = sidx

                step_flags = ingest_step_into_detector(
                    det=det,
                    st=st,
                    cfg=cfg,
                    cwd=cwd,
                    ws_paths=ws_paths,
                    confirmed_written_paths=confirmed_writes,
                    unambiguous_reads=unambiguous_reads,
                )
                if step_flags["user_cjk"] is not None:
                    sess["user_cjk"] = 1 if step_flags["user_cjk"] else 0

                if step_flags["saw_user_or_checkpoint"]:
                    blocked_wakeup_unlock = False
                    _reset_session_for_unlock(conn, sess, det, new_cursor_idx=max(int(sess["cursor_step_idx"]), sidx), now=now)
                    if stype == "USER_INPUT" and u_content:
                        sess["last_user_input_sig"] = short_sig(u_content)
                    confirmed_writes.clear()
                    unambiguous_reads.clear()
                elif step_flags["saw_new_wakeup"] and int(sess["tripped"]) == 1:
                    t_rule = str(sess.get("tripped_rule") or "")
                    t_sender = str(sess.get("tripped_wakeup_sender") or "")
                    t_body = str(sess.get("tripped_wakeup_body") or "")
                    new_w_list = step_flags.get("new_wakeups") or []
                    if t_rule == "wakeup_loop":
                        blocked_wakeup_unlock = True
                    elif new_w_list and bool(t_sender) and all(
                        str(ev.get("peer") or ev.get("sender") or "") == t_sender
                        and fuzzy_wakeup_match(str(ev.get("body") or ""), t_body, True, sim_thresh_hook)
                        for ev in new_w_list
                    ):
                        blocked_wakeup_unlock = True
                    else:
                        blocked_wakeup_unlock = False
                        _reset_session_for_unlock(
                            conn, sess, det, new_cursor_idx=max(int(sess["cursor_step_idx"]), sidx), now=now
                        )
                        confirmed_writes.clear()
                        unambiguous_reads.clear()

            if inc_new_offset > db_offset:
                sess["ingested_offset"] = inc_new_offset
                sess["boundary_window_sig"] = inc_boundary_sig
            elif max_end_offset > db_offset:
                sess["ingested_offset"] = max_end_offset
            elif inc_boundary_sig and inc_new_offset == int(sess["ingested_offset"]):
                sess["boundary_window_sig"] = inc_boundary_sig

            prev_db_ing_step = int(sess["ingested_step_idx"])
            sess["ingested_step_idx"] = prev_ing_step
            if prev_ing_step > prev_db_ing_step and det.get("unconsumed_posttool_events"):
                pp_curr = det.get("pending_planner")
                pp_sidx = int(pp_curr.get("step_index", -1)) if isinstance(pp_curr, dict) else -1
                cutoff_pt_step = (pp_sidx - 1) if pp_sidx >= 0 else (prev_ing_step - 2)
                if cutoff_pt_step >= 0:
                    det["unconsumed_posttool_events"] = [
                        e
                        for e in det["unconsumed_posttool_events"]
                        if not (0 <= int(e.get("step_idx", -1)) <= cutoff_pt_step)
                    ]

            if inc_first_sig and not sess["first_line_sig"]:
                sess["first_line_sig"] = inc_first_sig

            # Apply 1-tool unambiguous read completions from transcript (never overwriting finalized PostToolUse rows)
            for ur in unambiguous_reads:
                ur_tc = ur["tc"]
                ur_tname = str(ur_tc.get("name") or "").strip().lower()
                ur_skey, _, _, _, _, _, _ = build_readonly_slice_identity(ur_tname, ur_tc.get("args"), cwd, ws_paths)
                ur_tc_id = str(ur_tc.get("id") or "").strip()
                match_and_update_read_event(
                    conn=conn,
                    det=det,
                    conv_id=conv_id,
                    epoch=int(sess["epoch"]),
                    slice_key=ur_skey,
                    tc_id=ur_tc_id,
                    step_idx=int(ur["step_idx"]),
                    errored=bool(ur["errored"]),
                    from_posttool=False,
                    sess=sess,
                )

            # Invalidate ONLY read_events recorded BEFORE/AT `write_sidx`!
            for w_nkey, w_sidx in confirmed_writes:
                if w_sidx >= 0:
                    conn.execute(
                        "DELETE FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ? AND (step_idx < 0 OR step_idx <= ?);",
                        (conv_id, int(sess["epoch"]), w_nkey, w_sidx),
                    )
                else:
                    conn.execute(
                        "DELETE FROM read_events WHERE conversation_id = ? AND epoch = ? AND norm_path = ?;",
                        (conv_id, int(sess["epoch"]), w_nkey),
                    )
                if str(sess.get("pending_read_norm_key") or "") == w_nkey and w_sidx >= int(sess["ingested_step_idx"]) - 1:
                    sess.update(
                        {
                            "pending_read_slice": "",
                            "pending_read_version": "",
                            "pending_read_path": "",
                            "pending_read_norm_key": "",
                            "pending_read_label": "",
                            "pending_read_count": 0,
                        }
                    )

        # 2. Check changed `lastUserInput` signature unlock
        prev_input_sig = str(sess.get("last_user_input_sig") or "")
        if input_sig and prev_input_sig and input_sig != prev_input_sig:
            blocked_wakeup_unlock = False
            _reset_session_for_unlock(
                conn,
                sess,
                det,
                new_cursor_idx=max(int(sess["cursor_step_idx"]), int(sess["ingested_step_idx"])),
                now=now,
            )
            sess["last_user_input_sig"] = input_sig
        elif input_sig and not prev_input_sig:
            sess["last_user_input_sig"] = input_sig

        # 3. Check `PreInvocation` new-turn step-growth unlock (`invocationNum == 0` AND `initialNumSteps > tripped_initial_num_steps`)
        tripped_init_steps = int(sess.get("tripped_initial_num_steps", -1))
        if blocked_wakeup_unlock and init_steps > tripped_init_steps:
            sess["tripped_initial_num_steps"] = init_steps
            tripped_init_steps = init_steps
        elif (
            event_name == "PreInvocation"
            and int(sess["tripped"]) == 1
            and not blocked_wakeup_unlock
            and not (str(sess.get("tripped_rule") or "") == "wakeup_loop" and transcript_path is not None)
            and inv_num == 0
            and tripped_init_steps >= 0
            and init_steps > tripped_init_steps
        ):
            _reset_session_for_unlock(
                conn,
                sess,
                det,
                new_cursor_idx=max(int(sess["cursor_step_idx"]), int(sess["ingested_step_idx"])),
                now=now,
            )

        if init_steps >= 0:
            sess["last_initial_num_steps"] = init_steps

        use_zh = bool(int(sess.get("user_cjk", 0)) == 1)
        dry_run = bool(cfg.get("dry_run", False))
        enforced_rules_set = parse_enforce_rules(str(cfg.get("enforce_rules", DEFAULT_CONFIG["enforce_rules"])))

        if event_name == "PreToolUse":
            response_payload = handle_pretooluse_locked(conn, sess, cfg, hook_in, precomputed_read, use_zh)
            persist_session_row(conn, sess, det)
            conn.execute("COMMIT;")
        elif event_name == "PostToolUse":
            response_payload = handle_posttooluse_locked(conn, sess, det, hook_in, precomputed_post)
            persist_session_row(conn, sess, det)
            conn.execute("COMMIT;")
        else:
            # PreInvocation or PostInvocation
            if int(sess["tripped"]) == 1 and not dry_run:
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

                sess["reentry_count"] = reentry
                sess["error_injected"] = inj
                sess["updated_at"] = now
                persist_session_row(conn, sess, det)
                conn.execute("COMMIT;")
                response_payload = out_re
            else:
                if int(sess["tripped"]) == 1 and dry_run:
                    sys.stderr.write(
                        f"[loop-guard-agy dry_run] Bypassing prior tripped lock ({sess.get('tripped_rule')})\n"
                    )

                analysis = evaluate_detector_state(
                    det=det,
                    cfg=cfg,
                    include_unconsumed_posttool=(transcript_path is None),
                    cwd=cwd,
                    ws_paths=ws_paths,
                    enforced_rules=enforced_rules_set,
                )

                # Stage 2 file-read termination runs ONLY on `PreInvocation`:
                # Re-query `read_events` AND re-verify live disk version!
                term_at = int(cfg.get("read_terminate_threshold", 5))
                win_steps = int(cfg.get("read_window_steps", 40))
                curr_is_hard = (
                    bool(analysis["tripped"])
                    and (str(analysis["rule"]) in enforced_rules_set)
                    and not bool(analysis.get("observe_only", False))
                )
                if (
                    event_name == "PreInvocation"
                    and not curr_is_hard
                    and int(sess["pending_read_count"]) >= term_at
                    and sess["pending_read_version"]
                ):
                    p_path = str(sess["pending_read_path"])
                    p_slice = str(sess["pending_read_slice"])
                    p_ver = str(sess["pending_read_version"])
                    live_ver = precomputed_stage2_ver.get((p_path, p_slice))

                    max_r_step_row = conn.execute(
                        "SELECT COALESCE(MAX(step_idx), -1) AS ms FROM read_events WHERE conversation_id = ? AND epoch = ?;",
                        (conv_id, int(sess["epoch"])),
                    ).fetchone()
                    curr_ref_step = max(int(sess["ingested_step_idx"]), int(max_r_step_row["ms"] or -1))

                    comp_c, _, den_c = query_read_window_counts(
                        conn, conv_id, int(sess["epoch"]), p_slice, p_ver, curr_ref_step, win_steps
                    )

                    if live_ver is not None and live_ver == p_ver and comp_c >= 1 and (comp_c + den_c) >= term_at:
                        total_r = comp_c + den_c
                        ro_cand = {
                            "tripped": True,
                            "rule": "readonly_file_loop",
                            "count": total_r,
                            "detail": f"unchanged file range '{sess['pending_read_label']}' requested {total_r}x",
                        }
                        if ("readonly_file_loop" in enforced_rules_set) or (not analysis["tripped"]):
                            analysis = ro_cand
                        else:
                            sess.update(
                                {
                                    "pending_read_slice": "",
                                    "pending_read_version": "",
                                    "pending_read_path": "",
                                    "pending_read_norm_key": "",
                                    "pending_read_label": "",
                                    "pending_read_count": 0,
                                }
                            )
                    else:
                        sess.update(
                            {
                                "pending_read_slice": "",
                                "pending_read_version": "",
                                "pending_read_path": "",
                                "pending_read_norm_key": "",
                                "pending_read_label": "",
                                "pending_read_count": 0,
                            }
                        )

                if analysis["tripped"]:
                    rule = str(analysis["rule"])
                    count = int(analysis["count"])
                    detail = str(analysis["detail"])
                    if dry_run:
                        sys.stderr.write(f"[loop-guard-agy dry_run] Would terminate ({rule}): {detail}\n")
                        if rule == "readonly_file_loop":
                            sess.update(
                                {
                                    "pending_read_slice": "",
                                    "pending_read_version": "",
                                    "pending_read_path": "",
                                    "pending_read_norm_key": "",
                                    "pending_read_label": "",
                                    "pending_read_count": 0,
                                }
                            )
                        sess["updated_at"] = now
                        persist_session_row(conn, sess, det)
                        conn.execute("COMMIT;")
                        response_payload = {}
                    else:
                        is_rule_enforced = (rule in enforced_rules_set) and not bool(analysis.get("observe_only", False))
                        if not is_rule_enforced:
                            sys.stderr.write(f"[loop-guard-agy observe] Detected ({rule}): {detail}\n")
                            if rule == "readonly_file_loop":
                                sess.update(
                                    {
                                        "pending_read_slice": "",
                                        "pending_read_version": "",
                                        "pending_read_path": "",
                                        "pending_read_norm_key": "",
                                        "pending_read_label": "",
                                        "pending_read_count": 0,
                                    }
                                )
                            obs_sig_cur = f"{rule}:{short_sig(detail)[:8]}"
                            if obs_sig_cur != str(det.get("last_observe_alert_sig") or "") and (
                                rule != str(det.get("last_observed_rule") or "")
                                or count != int(det.get("last_observed_count") or 0)
                            ):
                                det["total_observed"] = int(det.get("total_observed") or 0) + 1
                            det["last_observed_rule"] = rule
                            det["last_observed_count"] = count
                            det["last_observed_detail"] = detail
                            det["last_observed_at"] = now
                            obs_trip_id = f"obs_{uuid.uuid4().hex[:16]}"
                            outbox_trip_id = _maybe_enqueue_alerts(
                                conn,
                                sess,
                                cfg,
                                conv_id,
                                obs_trip_id,
                                rule,
                                count,
                                detail,
                                now,
                                is_observe=True,
                                det=det,
                            )
                            sess["updated_at"] = now
                            persist_session_row(conn, sess, det)
                            conn.execute("COMMIT;")
                            response_payload = {}
                        else:
                            trip_id = uuid.uuid4().hex[:16]
                            msg = build_user_error_message(rule, count, detail, use_zh)
                            trip_init = init_steps if init_steps >= 0 else int(sess.get("last_initial_num_steps", -1))
                            w_sender = str(det.get("last_wakeup_sender") or "")
                            w_body = str(det.get("last_wakeup_body") or "")
                            sess.update(
                                {
                                    "tripped": 1,
                                    "trip_id": trip_id,
                                    "tripped_at": now,
                                    "tripped_rule": rule,
                                    "tripped_count": count,
                                    "tripped_reason": detail,
                                    "tripped_initial_num_steps": trip_init,
                                    "tripped_wakeup_sender": w_sender,
                                    "tripped_wakeup_body": w_body,
                                    "error_injected": 1,
                                    "reentry_count": 0,
                                    "total_trips": int(sess["total_trips"]) + 1,
                                    "updated_at": now,
                                }
                            )
                            outbox_trip_id = _maybe_enqueue_alerts(
                                conn, sess, cfg, conv_id, trip_id, rule, count, detail, now
                            )
                            persist_session_row(conn, sess, det)
                            conn.execute("COMMIT;")
                            response_payload = {
                                "injectSteps": [{"errorMessage": {"userMessage": msg}}],
                                "terminationBehavior": "terminate",
                            }
                else:
                    det["last_observe_alert_sig"] = ""
                    sess["updated_at"] = now
                    persist_session_row(conn, sess, det)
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

    # 2. Verbatim repeat self-continuation -> stops at 3, plus 2-step ping-pong -> stops at 6
    s_rep = [
        {"step_index": 0, "type": "USER_INPUT", "content": "请检查配置文件格式"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第1次）。"},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第2次）。"},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第3次）。"},
    ]
    r_rep = inspect_transcript_for_loops(s_rep, cfg)
    assert r_rep["tripped"] and r_rep["rule"] == "verbatim_repeat", f"Self-test 2a failed: {r_rep}"

    s_pp: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Verify status"}]
    for idx in range(6):
        txt = (
            "Option Alpha: checking configuration layout first before proceeding."
            if idx % 2 == 0
            else "Option Beta: reviewing schema constraints before applying changes."
        )
        s_pp.append({"step_index": idx + 1, "type": "PLANNER_RESPONSE", "content": txt})
    r_pp = inspect_transcript_for_loops(s_pp, cfg)
    assert r_pp["tripped"] and r_pp["rule"] == "verbatim_repeat", f"Self-test 2b failed: {r_pp}"

    # 3. 5-chunk `~~~` code fence split (< 7000 tokens each) -> allowed; 4 unjustified + fence on #4 -> trips at #5
    s_tilde: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "输出完整示例模块"}]
    for idx in range(1, 5):
        pref = "~~~python\n" if idx == 1 else ""
        s_tilde.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 1800, "content": f"{pref}def f{idx}(): return 'chunk_{idx}'"})
    s_tilde.append({"step_index": 5, "type": "PLANNER_RESPONSE", "output_tokens": 900, "content": "def f5(): return 'chunk_5'\n~~~\n完成。"})
    assert not inspect_transcript_for_loops(s_tilde, cfg)["tripped"], "Self-test 3a failed on ~~~ fence continuation"

    s_wash = [
        {"step_index": 0, "type": "USER_INPUT", "content": "Summarize"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "First standalone summary paragraph alpha."},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Second standalone summary paragraph beta."},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Third standalone summary paragraph gamma."},
        {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Fourth turn opening late fence:\n```python\nx = 1"},
        {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "y = 2\n```"},
    ]
    assert inspect_transcript_for_loops(s_wash, cfg)["tripped"], "Self-test 3b failed to catch late fence wash-out"

    # 4. Paginated reads & distinct edits with identical status prose -> allowed
    s_prog: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Inspect and update modules"}]
    for idx in range(1, 6):
        s_prog.append(
            {
                "step_index": idx * 2 - 1,
                "type": "PLANNER_RESPONSE",
                "content": "Let me read the next section of the file to inspect the configuration.",
                "tool_calls": [{"name": "read_file", "args": {"Path": "example.py", "StartLine": (idx - 1) * 800 + 1, "EndLine": idx * 800}}],
            }
        )
        s_prog.append({"step_index": idx * 2, "type": "GENERIC", "content": f"Lines {(idx - 1) * 800 + 1}..{idx * 800}"})
    assert not inspect_transcript_for_loops(s_prog, cfg)["tripped"], "Self-test 4 false-positived on paginated reads"

    # 5. Runner header scrubbing, error detection & URL credential masking
    assert scrub_runner_headers("Created At: 2026-01-15T10:00:00Z\nGPU 40% at 10:00:02") == "GPU 40% at 10:00:02"
    assert not is_tool_output_error("Traceback (most recent call last):\nError: sample grep hit\nCommand exited with code 0.")
    assert is_tool_output_error("Command exited with code 2.")
    assert is_tool_output_error("Created At: 2026-01-15T10:00:00Z\nEncountered error in step execution: file not found")
    masked = mask_url("https://admin:secret123@hook.example.com:8443/path/token")
    assert "admin" not in masked and "secret123" not in masked and masked == "https://hook.example.com:8443/***"

    # 6. Interleaved new-slice read resets tool stagnation, whereas failed read does not
    s_interleave: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Check service"}]
    step_no = 1
    for _ in range(4):
        s_interleave.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "mcp_ping", "args": {"target": "a"}}]})
        s_interleave.append({"step_index": step_no + 1, "type": "GENERIC", "content": "same_response"})
        step_no += 2
    s_interleave.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": "mod_a.py"}}]})
    s_interleave.append({"step_index": step_no + 1, "type": "GENERIC", "content": "def helper(): return 1"})
    step_no += 2
    for _ in range(4):
        s_interleave.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "mcp_ping", "args": {"target": "a"}}]})
        s_interleave.append({"step_index": step_no + 1, "type": "GENERIC", "content": "same_response"})
        step_no += 2
    assert not inspect_transcript_for_loops(s_interleave, cfg)["tripped"], "Self-test 6a failed on interleaved new read"

    s_err_read: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Check service"}]
    step_no = 1
    for _ in range(4):
        s_err_read.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "mcp_ping", "args": {"target": "a"}}]})
        s_err_read.append({"step_index": step_no + 1, "type": "GENERIC", "content": "same_response"})
        step_no += 2
    s_err_read.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": "missing.py"}}]})
    s_err_read.append({"step_index": step_no + 1, "type": "GENERIC", "content": "Encountered error in step execution: missing.py not found"})
    step_no += 2
    s_err_read.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "mcp_ping", "args": {"target": "a"}}]})
    s_err_read.append({"step_index": step_no + 1, "type": "GENERIC", "content": "same_response"})
    assert inspect_transcript_for_loops(s_err_read, cfg)["tripped"], "Self-test 6b failed on errored read non-reset"

    # 7. v1.3.2 Explicit wait vs slow model thinking gap, plus tiered rule parsing
    assert parse_enforce_rules("all") == VALID_RULES
    assert parse_enforce_rules("none") == set()
    assert extract_command_sleep_seconds("sleep 2m && echo pending") == 120.0
    assert extract_command_sleep_seconds("Start-Sleep -Seconds 30") == 30.0
    assert extract_command_sleep_seconds("pytest --timeout 30") == 0.0

    s_wait: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait for artifact"}]
    for idx in range(20):
        s_wait.append(
            {
                "step_index": idx * 2 + 1,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "sleep 120; test -f out/model.bin"}}],
            }
        )
        s_wait.append({"step_index": idx * 2 + 2, "type": "GENERIC", "content": "still building"})
    assert not inspect_transcript_for_loops(s_wait, cfg)["tripped"], "Self-test 7a false-positived on explicit sleep"

    s_slow_think: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Query endpoint"}]
    for idx in range(5):
        mm = idx
        s_slow_think.append({"step_index": idx * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "mcp_check", "args": {"q": 1}}]})
        s_slow_think.append(
            {
                "step_index": idx * 2 + 2,
                "type": "GENERIC",
                "content": f"Created At: 2026-01-15T10:0{mm}:00Z\nCompleted At: 2026-01-15T10:0{mm}:01Z\nPENDING",
            }
        )
    assert inspect_transcript_for_loops(s_slow_think, cfg)["tripped"], "Self-test 7b failed on slow-thinking fast loop"

    # 8. v1.3.2 Wakeup loop detection (agent ping-pong vs >=60s scheduled timer observe_only)
    s_w_agent: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Coordinate worker"}]
    for idx in range(6):
        s_w_agent.append(
            {
                "step_index": idx * 3 + 1,
                "type": "SYSTEM_MESSAGE",
                "content": f"[Message] timestamp=2026-01-15T10:00:0{idx}Z sender=worker-01 content=Waiting for next instruction from coordinator",
            }
        )
        s_w_agent.append(
            {
                "step_index": idx * 3 + 2,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "send_message", "args": {"Recipient": "worker-01", "Message": "Please proceed with module verification now"}}],
            }
        )
        s_w_agent.append({"step_index": idx * 3 + 3, "type": "GENERIC", "content": "sent"})
    r_wa = inspect_transcript_for_loops(s_w_agent, cfg)
    assert r_wa["tripped"] and r_wa["rule"] == "wakeup_loop" and not r_wa["observe_only"], f"Self-test 8a failed: {r_wa}"

    s_w_cron: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Every 5 minutes check status"}]
    for idx in range(6):
        mm = idx * 5
        s_w_cron.append(
            {
                "step_index": idx * 2 + 1,
                "type": "SYSTEM_MESSAGE",
                "content": f"[Message] timestamp=2026-01-15T10:{mm:02d}:00Z sender=conv-01/task-1 content=Periodic 5m status check trigger",
            }
        )
        s_w_cron.append(
            {
                "step_index": idx * 2 + 2,
                "type": "PLANNER_RESPONSE",
                "content": "Scheduled check complete: cluster remains healthy with zero queued alerts.",
            }
        )
    r_wc = inspect_transcript_for_loops(s_w_cron, cfg)
    assert r_wc["tripped"] and r_wc["rule"] == "wakeup_loop" and r_wc["observe_only"], f"Self-test 8b failed: {r_wc}"

    # 9. v1.3.3 Enforced candidate priority over observe-only & majority explicit-wait ratio
    det_prio = new_detector_state()
    det_prio["stagnant_poll_counts"] = {"manage_task:deadbeef": 31}
    for idx in range(6):
        det_prio["wakeup_turn_window"].append({"peer": "worker-01", "kind": "agent", "interval_sec": 2.0})
    r_prio = evaluate_detector_state(det_prio, cfg, enforced_rules={"wakeup_loop"})
    assert r_prio["tripped"] and r_prio["rule"] == "wakeup_loop", f"Self-test 9a failed: {r_prio}"

    det_fluke = new_detector_state()
    det_fluke["stagnant_tool_seq"] = [["mcp_check:deadbeef", 35.0, True]] + [["mcp_check:deadbeef", 0.0, False]] * 4
    r_fluke = evaluate_detector_state(det_fluke, cfg, enforced_rules=VALID_RULES)
    assert r_fluke["tripped"] and r_fluke["rule"] == "identical_tool_spin" and r_fluke["count"] == 5, f"Self-test 9b failed: {r_fluke}"

    # 10. v1.3.4 Linux vs Windows timeout, single-wait streak guard, truncated step scrubbing, bounded progress & bg_task wakeup_loop
    assert extract_command_sleep_seconds("timeout 20 failing_cmd") == 0.0, "Self-test 10a1 failed"
    assert extract_command_sleep_seconds("timeout 20 ./run.sh") == 0.0, "Self-test 10a2 failed"
    assert extract_command_sleep_seconds("timeout -k 5 20 cmd") == 0.0, "Self-test 10a3 failed"
    assert extract_command_sleep_seconds("/usr/bin/timeout 20") == 0.0, "Self-test 10a4 failed"
    assert extract_command_sleep_seconds("timeout /t 20 /nobreak") == 20.0, "Self-test 10a5 failed"
    assert extract_command_sleep_seconds("timeout 20 /nobreak") == 20.0, "Self-test 10a6 failed"
    assert extract_command_sleep_seconds("timeout 20 && echo ok") == 20.0, "Self-test 10a7 failed"

    det_single_wait = new_detector_state()
    det_single_wait["stagnant_tool_seq"] = [["run_command:deadbeef", 6000.0, True]]
    assert not evaluate_detector_state(det_single_wait, cfg, enforced_rules=VALID_RULES)["tripped"], "Self-test 10b failed"

    det_three_wait = new_detector_state()
    det_three_wait["stagnant_tool_seq"] = [["run_command:deadbeef", 2000.0, True]] * 3
    r_3w = evaluate_detector_state(det_three_wait, cfg, enforced_rules=VALID_RULES)
    assert r_3w["tripped"] and r_3w["rule"] == "identical_tool_spin" and r_3w["count"] == 3, f"Self-test 10c failed: {r_3w}"

    sc_a = scrub_runner_headers("Output truncated: /tmp/brain/conv-01/.system_generated/steps/12/output.txt")
    sc_b = scrub_runner_headers("Output truncated: /tmp/brain/conv-01/.system_generated/steps/45/output.txt")
    assert sc_a == sc_b and "<truncated_step_output>" in sc_a, f"Self-test 10d failed: {sc_a}"

    s_bp: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Run shard workers"}]
    for idx in range(1, 7):
        s_bp.append(
            {
                "step_index": idx * 3 - 2,
                "type": "SYSTEM_MESSAGE",
                "content": f"[Message] timestamp=2026-01-15T10:00:{idx:02d}Z sender=worker-01 content=Finished module {idx} of 10 cleanly",
            }
        )
        s_bp.append(
            {
                "step_index": idx * 3 - 1,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "send_message", "args": {"Recipient": "worker-01", "Message": f"Proceed to module {idx + 1} of 10"}}],
            }
        )
        s_bp.append({"step_index": idx * 3, "type": "GENERIC", "content": "sent"})
    assert not inspect_transcript_for_loops(s_bp, cfg)["tripped"], "Self-test 10e false-positived on bounded progress"

    s_bg: List[Dict[str, Any]] = [
        {"step_index": 0, "type": "USER_INPUT", "content": "Run build in background"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "./build.sh"}}]},
        {
            "step_index": 2,
            "type": "GENERIC",
            "content": "Tool is running as a background task with task id: c/task-1\nTask logs are available at: /tmp/b/.system_generated/tasks/task-1.log",
        },
    ]
    step_cursor = 3
    for idx in range(1, 7):
        s_bg.append(
            {
                "step_index": step_cursor,
                "type": "SYSTEM_MESSAGE",
                "content": f'[Message] timestamp=2026-01-15T10:0{idx}:00Z sender=c/task-{idx} content=Task id "c/task-{idx}" finished with result:\nCommand exited with code 1.',
            }
        )
        s_bg.append(
            {
                "step_index": step_cursor + 1,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "./build.sh"}}],
            }
        )
        s_bg.append(
            {
                "step_index": step_cursor + 2,
                "type": "GENERIC",
                "content": f"Tool is running as a background task with task id: c/task-{idx + 1}",
            }
        )
        step_cursor += 3
    r_bg = inspect_transcript_for_loops(s_bg, cfg)
    assert r_bg["tripped"] and r_bg["rule"] == "wakeup_loop" and not r_bg["observe_only"], f"Self-test 10f failed: {r_bg}"

    print("Loop Guard AGY v1.3.4 self-test PASSED.")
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
        disk_cfg, cfg_err = load_disk_config_status()
        candidate = dict(DEFAULT_CONFIG) if (cfg_err or disk_cfg.get("_config_error")) else dict(disk_cfg)
        candidate.pop("_config_error", None)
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
            empty_det_json = json.dumps(new_detector_state(), separators=(",", ":"))
            if target in ("", "all"):
                cur = conn.execute(
                    """
                    UPDATE sessions SET
                        epoch = epoch + 1,
                        cursor_step_idx = last_seen_step_idx,
                        progress_anchor_step_idx = last_seen_step_idx,
                        detector_state_json = ?,
                        tripped = 0,
                        trip_id = '',
                        tripped_rule = '',
                        tripped_count = 0,
                        tripped_reason = '',
                        tripped_initial_num_steps = -1,
                        tripped_wakeup_sender = '',
                        tripped_wakeup_body = '',
                        last_alert_at = 0,
                        error_injected = 0,
                        reentry_count = 0,
                        pending_read_slice = '',
                        pending_read_version = '',
                        pending_read_path = '',
                        pending_read_norm_key = '',
                        pending_read_label = '',
                        pending_read_count = 0,
                        updated_at = ?;
                    """,
                    (empty_det_json, now),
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
                        detector_state_json = ?,
                        tripped = 0,
                        trip_id = '',
                        tripped_rule = '',
                        tripped_count = 0,
                        tripped_reason = '',
                        tripped_initial_num_steps = -1,
                        tripped_wakeup_sender = '',
                        tripped_wakeup_body = '',
                        last_alert_at = 0,
                        error_injected = 0,
                        reentry_count = 0,
                        pending_read_slice = '',
                        pending_read_version = '',
                        pending_read_path = '',
                        pending_read_norm_key = '',
                        pending_read_label = '',
                        pending_read_count = 0,
                        updated_at = ?
                    WHERE conversation_id = ?;
                    """,
                    (empty_det_json, now, target),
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
        all_sess_rows = conn.execute("SELECT * FROM sessions ORDER BY updated_at DESC;").fetchall()
    finally:
        conn.close()

    total_tracked = len(all_sess_rows)
    tripped_rows = [r for r in all_sess_rows if int(r["tripped"]) == 1 or int(r["total_trips"]) > 0][:25]
    observed_rows: List[Tuple[sqlite3.Row, Dict[str, Any]]] = []
    for r in all_sess_rows:
        r_det = load_detector_state(str(r["detector_state_json"] or ""))
        if str(r_det.get("last_observed_rule") or ""):
            observed_rows.append((r, r_det))
            if len(observed_rows) >= 25:
                break

    journal_mode = "WAL" if is_sqlite_wal_safe() else "DELETE (WAL-reset safe fallback)"
    enf_set = parse_enforce_rules(str(cfg.get("enforce_rules", DEFAULT_CONFIG["enforce_rules"])))
    enf_display = ", ".join(r for r in CANONICAL_RULE_ORDER if r in enf_set) if enf_set else "(none)"
    obs_display = ", ".join(r for r in CANONICAL_RULE_ORDER if r not in enf_set) or "(none)"

    print("=== Loop Guard AGY v1.3.4 Status ===")
    if cfg.get("_config_error"):
        print(f"Config status                  : ERROR ({cfg['_config_error']}) — fail-open dry_run active")
    print(f"Enabled                        : {cfg.get('enabled', True)} (dry_run={cfg.get('dry_run', False)})")
    print(f"Enforced rules (hard stop)     : {enf_display}")
    print(
        f"Observe-and-alert rules        : {obs_display} "
        f"(alert_on_observe={cfg.get('alert_on_observe', False)}, cooldown={cfg.get('alert_cooldown_sec')}s)"
    )
    print(f"State directory                : {get_data_dir()}")
    print(f"SQLite engine                  : {sqlite3.sqlite_version} ({journal_mode})")
    print(
        f"Empty continuations limit      : {cfg.get('max_empty_continuations')} replies "
        f"(relaxed to {cfg.get('max_long_split_continuations')} for unclosed ```/~~~ or >={cfg.get('long_output_tokens_threshold')} tok)"
    )
    print(
        f"Unchanged file-read guard      : PreToolUse deny at #{cfg.get('read_deny_threshold')}-#{int(cfg.get('read_terminate_threshold', 5)) - 1}, "
        f"PreInvocation terminate at #{cfg.get('read_terminate_threshold')} (window={cfg.get('read_window_steps')} steps)"
    )
    print(f"Max similar replies (tool-free): {cfg.get('max_similar_replies')} (>= {float(cfg.get('similarity_threshold', 0.78)):.0%} similarity)")
    print(
        f"Stagnant tool / wait limits    : {cfg.get('max_identical_tool_calls')}x non-cmd/overwrite, "
        f"{cfg.get('max_identical_command_calls')}x stagnant cmd, {cfg.get('max_stagnant_poll_calls')}x rapid poll, "
        f"max_wait={cfg.get('max_wait_seconds')}s ({cfg.get('max_wait_calls')}x), wakeup_repeats={cfg.get('max_wakeup_loop_repeats')}"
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
    if observed_rows:
        print("\nObserved sessions:")
        for st_obs, det_obs in observed_rows:
            cid_obs = str(st_obs["conversation_id"])
            tot_obs = int(det_obs.get("total_observed") or 0)
            last_r_obs = str(det_obs.get("last_observed_rule") or "-")
            last_c_obs = int(det_obs.get("last_observed_count") or 0)
            print(f"  - {cid_obs}: OBSERVED | total_observed={tot_obs} | last_rule={last_r_obs} (count={last_c_obs})")
    else:
        print("Observed sessions              : None")
    return 0


def main() -> int:
    global BOUND_HOOK_EVENT
    parser = argparse.ArgumentParser(description="Loop Guard AGY v1.3.4 CLI & lifecycle hook")
    parser.add_argument(
        "--hook-event",
        choices=["PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation"],
        default="",
        help="Explicitly bind lifecycle hook event before reading stdin",
    )
    parser.add_argument("--probe", action="store_true", help=argparse.SUPPRESS)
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
