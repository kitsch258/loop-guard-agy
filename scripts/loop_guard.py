#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Loop Guard AGY (v1.1.0) — Conversation loop guard plugin for Google Antigravity.

Standard-library Python 3 lifecycle hook (`PreToolUse`, `PreInvocation`,
`PostInvocation`) compatible with Windows, macOS, and Linux across Antigravity
Desktop, Web Remote-Control, IDE, and CLI (`agy`).

Core protections & false-positive safeguards:
  1. Two-stage file-read loop handling (`read_file`, `view_file`,
     `view_file_outline`, `view_code_item`):
     - Tracks cumulative reads per `(kind, path, StartLine, EndLine, ByteOffset,
       mtime_ns, size)` since the last file mutation, non-readonly command,
       `CHECKPOINT`, or `USER_INPUT`.
     - External file edits (`mtime_ns`/`size` changes) and `ByteOffset` paging
       produce distinct signatures.
     - Reads #3-#4 return `PreToolUse` `{"decision": "deny"}`; read #5 returns
       `PreInvocation` `terminate`.
  2. Command polling & mutation resets:
     - Status polling commands use a separate threshold; non-readonly commands
       reset static file read counts.
  3. Unprompted self-continuation & multi-part code block handling:
     - Stops at 5 consecutive complete tool-free replies (relaxed to 8 when
       continuing unclosed ``` code fences or `output_tokens >= 7000`).
  4. Duplicate reply detection (3x) + per-session re-entry lock.
"""

import argparse
import difflib
import glob
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "max_empty_continuations": 5,
    "max_long_split_continuations": 8,
    "long_output_tokens_threshold": 7000,
    "max_similar_replies": 3,
    "similarity_threshold": 0.78,
    "read_deny_threshold": 3,
    "read_terminate_threshold": 5,
    "max_identical_command_calls": 15,
    "max_identical_tool_calls": 5,
    "max_tool_cycle_repeats": 4,
    "reentry_backoff_after": 3,
    "reentry_max_sleep_sec": 2.0,
    "bark_url": "",
    "webhook_url": "",
}

CURRENT_HOOK_EVENT: str = ""

IGNORED_UI_TOOLS: Set[str] = {
    "update_focus",
    "update_steps",
}

POLLING_TOOLS: Set[str] = {
    "manage_task",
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

# Prefixes of shell commands that strictly inspect state without modifying files on disk
PURE_READONLY_CMD_PREFIXES: Tuple[str, ...] = (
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
    "find",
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
    "git status",
    "git diff",
    "git log",
    "git show",
    "git branch",
    "git remote",
    "git rev-parse",
    "git describe",
    "docker ps",
    "docker stats",
    "docker logs",
    "kubectl get",
    "kubectl describe",
    "kubectl logs",
    "systemctl status",
    "journalctl",
)

MUTATING_CMD_PATTERNS: re.Pattern[str] = re.compile(
    r"(?:>>?|<<|\btee\b|\bsed\s+-i\b|\bperl\s+-i\b|\brm\b|\bmv\b|\bcp\b|\bmkdir\b|\btouch\b"
    r"|\bchmod\b|\bchown\b|\bset-content\b|\bout-file\b|\badd-content\b|\bcopy-item\b"
    r"|\bmove-item\b|\bremove-item\b|\bnew-item\b|\bgit\s+(?:checkout|reset|clean|apply|merge|rebase|pull|commit|stash|cherry-pick)\b)",
    re.IGNORECASE,
)


def get_data_dir() -> str:
    env_dir = os.environ.get("PLUGIN_DATA", "").strip()
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return env_dir
    home = os.path.expanduser("~")
    fallback = os.path.join(home, ".gemini", "antigravity", "plugin_data", "loop-guard-agy")
    os.makedirs(fallback, exist_ok=True)
    return fallback


def get_config_path() -> str:
    return os.path.join(get_data_dir(), "config.json")


def load_config() -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    cfg_path = get_config_path()
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                user_cfg = json.load(f)
            if isinstance(user_cfg, dict):
                cfg.update(user_cfg)
        except Exception:
            pass

    env_bark = os.environ.get("AGY_LOOP_GUARD_BARK_URL", "").strip()
    if env_bark:
        cfg["bark_url"] = env_bark
    env_webhook = os.environ.get("AGY_LOOP_GUARD_WEBHOOK", "").strip()
    if env_webhook:
        cfg["webhook_url"] = env_webhook
    return cfg


def save_config(cfg: Dict[str, Any]) -> str:
    path = get_config_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
    return path


def get_session_state_path(conv_id: str) -> str:
    safe_id = re.sub(r"[^a-zA-Z0-9_.-]", "_", conv_id or "unknown")
    sessions_dir = os.path.join(get_data_dir(), "sessions")
    os.makedirs(sessions_dir, exist_ok=True)
    return os.path.join(sessions_dir, f"{safe_id}.json")


def load_session_state(conv_id: str) -> Dict[str, Any]:
    path = get_session_state_path(conv_id)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                data.setdefault("step_file_stats", {})
                data.setdefault("unflushed_reads", [])
                return data
        except Exception:
            pass
    return {
        "conversation_id": conv_id,
        "tripped": False,
        "tripped_at": 0.0,
        "tripped_rule": "",
        "tripped_count": 0,
        "tripped_reason": "",
        "anchor_step_idx": -1,
        "tripped_step_idx": -1,
        "manual_reset_step_idx": -1,
        "last_seen_step_idx": -1,
        "user_input_sig": "",
        "error_injected": False,
        "notified": False,
        "reentry_count": 0,
        "last_reentry_at": 0.0,
        "total_trips": 0,
        "step_file_stats": {},
        "unflushed_reads": [],
    }


def save_session_state(conv_id: str, state: Dict[str, Any]) -> None:
    try:
        path = get_session_state_path(conv_id)
        state["updated_at"] = time.time()
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        pass


def resolve_transcript_path(
    transcript_path: str = "",
    artifact_dir: str = "",
    conv_id: str = "",
) -> Optional[str]:
    candidates: List[str] = []
    if transcript_path:
        candidates.append(os.path.expanduser(transcript_path))
    if artifact_dir:
        candidates.append(os.path.join(os.path.expanduser(artifact_dir), ".system_generated", "logs", "transcript.jsonl"))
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


def short_sig(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", errors="replace")).hexdigest()[:16]


def has_cjk(text: str) -> bool:
    for ch in text[:2000]:
        if "\u4e00" <= ch <= "\u9fff":
            return True
    return False


def unwrap_arg_value(val: Any) -> Any:
    """Normalize both native JSON args (from PreToolUse) and stringified JSON args (from transcript.jsonl)."""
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
                return int(v)
            except Exception:
                pass
    return default


def resolve_target_path(raw_path: str, cwd: str = "", workspace_paths: Optional[List[str]] = None) -> Tuple[str, str]:
    p = (raw_path or "").strip()
    if p.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(p)
        url_path = urllib.parse.unquote(parsed.path or "")
        if os.name == "nt" and re.match(r"^/[a-zA-Z]:", url_path):
            url_path = url_path[1:]
        p = url_path
    p = os.path.expanduser(p)
    if p and not os.path.isabs(p):
        base = cwd.strip() if cwd else ""
        if not base and workspace_paths:
            base = str(workspace_paths[0] or "").strip()
        if base:
            p = os.path.join(os.path.expanduser(base), p)
    norm_abs = os.path.normpath(p) if p else ""
    norm_key = os.path.normcase(norm_abs).replace("\\", "/")
    return norm_abs, norm_key


def stat_file_live(resolved_path: str) -> Tuple[int, int]:
    if not resolved_path:
        return (-1, -1)
    try:
        st = os.stat(resolved_path)
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (-1, -1)


def is_pure_readonly_command(cmd_line: str) -> bool:
    """Return True only if command strictly inspects live system/repo status without mutating disk files."""
    cmd = (cmd_line or "").strip()
    if not cmd:
        return True
    # Strip benign stderr redirections like `2>&1` or `2>/dev/null` before checking output redirection `>`
    scrubbed = re.sub(r"2>&1|2>\s*(?:/dev/null|nul|\$null)", "", cmd, flags=re.IGNORECASE)
    if MUTATING_CMD_PATTERNS.search(scrubbed):
        return False

    segments = [seg.strip() for seg in re.split(r"\|\||&&|[;|]", scrubbed) if seg.strip()]
    if not segments:
        return True
    for seg in segments:
        low = seg.lstrip("(@ ").lower()
        if not any(low == pref or low.startswith(pref + " ") or low.startswith(pref + "\t") for pref in PURE_READONLY_CMD_PREFIXES):
            return False
    return True


def build_readonly_file_sig(
    tool_name: str,
    raw_args: Any,
    cwd: str,
    workspace_paths: List[str],
    stat_override: Optional[Tuple[int, int]] = None,
) -> Tuple[str, str, str, Tuple[int, int]]:
    """Return `(sig, human_label, norm_path_key, (mtime_ns, size))`."""
    tname = tool_name.strip().lower()
    args = unwrap_args_dict(raw_args)
    raw_path = unwrap_str_arg(args, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
    resolved_path, norm_key = resolve_target_path(raw_path, cwd, workspace_paths)

    start_line = unwrap_int_arg(args, "StartLine", "StartLineNumber", "StartOffset", default=-1)
    end_line = unwrap_int_arg(args, "EndLine", "EndLineNumber", "EndOffset", default=-1)
    byte_offset = unwrap_int_arg(args, "ByteOffset", "Offset", default=0)

    if tname == "view_file_outline":
        kind = "outline"
    elif tname == "view_code_item":
        nodes_val = args.get("NodePaths") if "NodePaths" in args else args.get("NodePath", "")
        try:
            nodes_canon = json.dumps(nodes_val, sort_keys=True, ensure_ascii=True)
        except Exception:
            nodes_canon = str(nodes_val)
        kind = f"item:{nodes_canon}"
    else:
        # Unify `read_file` and `view_file` so alternating between them on the same slice is caught
        kind = "slice"

    mtime_ns, fsize = stat_override if stat_override is not None else stat_file_live(resolved_path)
    sig = f"{kind}|{norm_key}|S={start_line}|E={end_line}|B={byte_offset}|M={mtime_ns}|Z={fsize}"

    base_label = os.path.basename(resolved_path) or raw_path or "unknown"
    range_parts: List[str] = []
    if kind == "outline":
        range_parts.append("outline")
    elif kind.startswith("item:"):
        range_parts.append(kind)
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
    return sig, label, norm_key, (mtime_ns, fsize)


def evaluate_readonly_ledger(
    steps: List[Dict[str, Any]],
    state: Dict[str, Any],
    cwd: str,
    workspace_paths: List[str],
    pending_pretool: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute cumulative unchanged read counts since last file mutation / non-readonly command / CHECKPOINT."""
    step_file_stats: Dict[str, Dict[str, List[int]]] = state.setdefault("step_file_stats", {})
    unflushed_reads: List[Dict[str, Any]] = state.setdefault("unflushed_reads", [])

    curr_latest = max((int(s.get("step_index", -1)) for s in steps), default=-1)
    prev_latest = int(state.get("last_seen_step_idx", -1))

    # Clean up rolled-back history after `/rewind` or UI Revert
    if 0 <= curr_latest < prev_latest:
        for k in list(step_file_stats.keys()):
            try:
                if int(k) > curr_latest:
                    del step_file_stats[k]
            except ValueError:
                del step_file_stats[k]
        unflushed_reads.clear()

    # Preserve stat snapshots from unflushed PreToolUse calls that just landed in transcript.jsonl
    recent_unflushed_stats: Dict[str, Tuple[int, int]] = {}
    surviving_unflushed: List[Dict[str, Any]] = []
    for item in unflushed_reads:
        rec_latest = int(item.get("recorded_at_latest", -1))
        if rec_latest < curr_latest:
            nkey = str(item.get("norm_key") or "")
            if nkey and "mtime_ns" in item and "size" in item:
                recent_unflushed_stats[nkey] = (int(item["mtime_ns"]), int(item["size"]))
        else:
            surviving_unflushed.append(item)
    state["unflushed_reads"] = surviving_unflushed

    # Find latest reset boundary: USER_INPUT, CHECKPOINT, mutating file tool, non-readonly run_command, or post-trip reset
    reset_step_idx = int(state.get("manual_reset_step_idx", -1))
    last_planner_pos = -1
    for i, st in enumerate(steps):
        sidx = int(st.get("step_index", i))
        stype = st.get("type")
        if stype in ("CHECKPOINT", "USER_INPUT") or is_async_wakeup_system_step(st):
            if sidx > reset_step_idx:
                reset_step_idx = sidx
        elif stype == "PLANNER_RESPONSE":
            last_planner_pos = i
            raw_tcs = st.get("tool_calls") or []
            if isinstance(raw_tcs, list):
                for tc in raw_tcs:
                    if not isinstance(tc, dict):
                        continue
                    tname = str(tc.get("name") or "").strip().lower()
                    if tname in MUTATING_TOOLS:
                        if sidx > reset_step_idx:
                            reset_step_idx = sidx
                    elif tname in COMMAND_TOOLS:
                        args_d = unwrap_args_dict(tc.get("args"))
                        cmd_str = unwrap_str_arg(args_d, "CommandLine", "Command", "command", "cmd")
                        if not is_pure_readonly_command(cmd_str):
                            if sidx > reset_step_idx:
                                reset_step_idx = sidx

    # Drop unflushed entries recorded before reset_step_idx
    if reset_step_idx >= 0:
        state["unflushed_reads"] = [
            u for u in state["unflushed_reads"] if int(u.get("recorded_at_latest", -1)) >= reset_step_idx
        ]

    # Determine whether the last PLANNER_RESPONSE in `steps` is currently mid-execution for `pending_pretool`
    last_planner_in_progress = False
    generics_after_last_planner = 0
    if pending_pretool is not None and last_planner_pos >= 0:
        last_p = steps[last_planner_pos]
        last_p_tcs = last_p.get("tool_calls") or []
        generics_after_last_planner = sum(
            1 for x in steps[last_planner_pos + 1 :] if x.get("type") == "GENERIC"
        )
        if isinstance(last_p_tcs, list) and len(last_p_tcs) > generics_after_last_planner:
            last_planner_in_progress = True

    read_counts: Dict[str, int] = {}
    sig_labels: Dict[str, str] = {}

    for i, st in enumerate(steps):
        if st.get("type") != "PLANNER_RESPONSE":
            continue
        sidx = int(st.get("step_index", i))
        if sidx <= reset_step_idx:
            continue
        raw_tcs = st.get("tool_calls") or []
        if not isinstance(raw_tcs, list):
            continue

        tcs_to_count = (
            raw_tcs[:generics_after_last_planner]
            if (i == last_planner_pos and last_planner_in_progress)
            else raw_tcs
        )
        step_key = str(sidx)
        per_step_map = step_file_stats.setdefault(step_key, {})

        for tc in tcs_to_count:
            if not isinstance(tc, dict):
                continue
            tname = str(tc.get("name") or "").strip().lower()
            if tname not in READONLY_FILE_TOOLS:
                continue
            # Probe path key first so we can look up / stamp historical (mtime_ns, size)
            args_d = unwrap_args_dict(tc.get("args"))
            raw_p = unwrap_str_arg(args_d, "Path", "AbsolutePath", "FilePath", "TargetFile", "File")
            res_p, nkey = resolve_target_path(raw_p, cwd, workspace_paths)

            if nkey in per_step_map and isinstance(per_step_map[nkey], list) and len(per_step_map[nkey]) == 2:
                hist_stat = (int(per_step_map[nkey][0]), int(per_step_map[nkey][1]))
            elif nkey in recent_unflushed_stats:
                hist_stat = recent_unflushed_stats[nkey]
                per_step_map[nkey] = [hist_stat[0], hist_stat[1]]
            else:
                hist_stat = stat_file_live(res_p)
                per_step_map[nkey] = [hist_stat[0], hist_stat[1]]

            sig, label, _, _ = build_readonly_file_sig(tname, args_d, cwd, workspace_paths, stat_override=hist_stat)
            read_counts[sig] = read_counts.get(sig, 0) + 1
            sig_labels[sig] = label

    # Include any unflushed PreToolUse reads since the last flushed transcript step
    for u in state["unflushed_reads"]:
        usig = str(u.get("sig") or "")
        if usig:
            read_counts[usig] = read_counts.get(usig, 0) + 1
            sig_labels[usig] = str(u.get("label") or usig)

    cur_sig = ""
    cur_label = ""
    cur_attempt = 0

    if pending_pretool is not None:
        pt_name = str(pending_pretool.get("name") or "").strip().lower()
        pt_args = pending_pretool.get("args")
        if pt_name in READONLY_FILE_TOOLS:
            cur_sig, cur_label, cur_nkey, cur_stat = build_readonly_file_sig(
                pt_name, pt_args, cwd, workspace_paths, stat_override=None
            )
            cur_attempt = read_counts.get(cur_sig, 0) + 1
            read_counts[cur_sig] = cur_attempt
            sig_labels[cur_sig] = cur_label

            if last_planner_in_progress and last_planner_pos >= 0:
                lp_sidx = str(int(steps[last_planner_pos].get("step_index", last_planner_pos)))
                step_file_stats.setdefault(lp_sidx, {})[cur_nkey] = [cur_stat[0], cur_stat[1]]
            else:
                state["unflushed_reads"].append(
                    {
                        "recorded_at_latest": curr_latest,
                        "sig": cur_sig,
                        "label": cur_label,
                        "norm_key": cur_nkey,
                        "mtime_ns": cur_stat[0],
                        "size": cur_stat[1],
                    }
                )

    state["last_seen_step_idx"] = curr_latest

    max_sig = ""
    max_count = 0
    for s, c in read_counts.items():
        if c > max_count:
            max_count = c
            max_sig = s

    return {
        "cur_sig": cur_sig,
        "cur_label": cur_label,
        "cur_attempt": cur_attempt,
        "max_sig": max_sig,
        "max_label": sig_labels.get(max_sig, ""),
        "max_count": max_count,
    }


def normalize_reply_text(text: str) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", text).strip().lower()


def text_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    sa = a[:1600]
    sb = b[:1600]
    if len(sa) < 400 and len(sb) < 400:
        return difflib.SequenceMatcher(None, sa, sb).ratio()
    k = 3
    grams_a = {sa[i : i + k] for i in range(len(sa) - k + 1)}
    grams_b = {sb[i : i + k] for i in range(len(sb) - k + 1)}
    if not grams_a or not grams_b:
        return 0.0
    inter = len(grams_a & grams_b)
    denom = len(grams_a) + len(grams_b)
    return (2.0 * inter) / float(denom) if denom else 0.0


def is_async_wakeup_system_step(step: Dict[str, Any]) -> bool:
    if step.get("type") != "SYSTEM_MESSAGE":
        return False
    content = str(step.get("content") or "")
    return "[Message] timestamp=" in content or "BROWSER_HOST_FACTS" in content


def canonical_tool_call_sig(tc: Dict[str, Any]) -> Optional[Tuple[str, str, bool]]:
    name = str(tc.get("name") or "").strip().lower()
    if not name or name in IGNORED_UI_TOOLS or name in POLLING_TOOLS:
        return None
    args = unwrap_args_dict(tc.get("args"))
    try:
        args_raw = json.dumps(args, sort_keys=True, ensure_ascii=True)
    except Exception:
        args_raw = str(args)
    sig = f"{name}:{short_sig(args_raw)}"
    return name, sig, (name in MUTATING_TOOLS)


def read_tail_steps(transcript_file: str, max_bytes: int = 4 * 1024 * 1024) -> List[Dict[str, Any]]:
    size = os.path.getsize(transcript_file)
    with open(transcript_file, "rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
            f.readline()
        raw_lines = f.read().decode("utf-8", errors="replace").splitlines()

    steps: List[Dict[str, Any]] = []
    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                steps.append(obj)
        except Exception:
            continue
    return steps


def inspect_transcript_for_loops(
    steps: List[Dict[str, Any]],
    cfg: Dict[str, Any],
) -> Dict[str, Any]:
    """Analyze steps after the latest user turn / async wakeup / checkpoint for non-read loops."""
    anchor_step_idx = -1
    anchor_pos = -1
    latest_step_idx = -1
    cjk_sample_parts: List[str] = []

    for i, st in enumerate(steps):
        sidx = int(st.get("step_index", i))
        if sidx > latest_step_idx:
            latest_step_idx = sidx
        stype = st.get("type")
        if stype == "USER_INPUT":
            anchor_step_idx = sidx
            anchor_pos = i
            cjk_sample_parts.append(str(st.get("content") or "")[:300])
        elif stype == "CHECKPOINT" or is_async_wakeup_system_step(st):
            anchor_step_idx = sidx
            anchor_pos = i

    active_steps = steps[anchor_pos + 1 :] if anchor_pos >= 0 else steps

    max_empty = max(2, int(cfg.get("max_empty_continuations", 3)))
    max_long_split = max(max_empty, int(cfg.get("max_long_split_continuations", 6)))
    long_tok_thresh = int(cfg.get("long_output_tokens_threshold", 7000))
    max_similar = max(2, int(cfg.get("max_similar_replies", 3)))
    sim_thresh = float(cfg.get("similarity_threshold", 0.78))
    max_cmd_ident = max(5, int(cfg.get("max_identical_command_calls", 20)))
    max_ident_tools = max(3, int(cfg.get("max_identical_tool_calls", 5)))
    max_cycle_reps = max(3, int(cfg.get("max_tool_cycle_repeats", 4)))

    # 1. Verbatim / near-duplicate text reply loop (3x stop)
    recent_norm_texts: List[Tuple[str, bool]] = []
    for st in active_steps:
        if st.get("type") != "PLANNER_RESPONSE":
            continue
        raw_content = str(st.get("content") or "").strip()
        if not raw_content:
            continue
        cjk_sample_parts.append(raw_content[:200])
        norm = normalize_reply_text(raw_content)
        min_norm_len = 10 if has_cjk(norm) else 24
        if len(norm) >= min_norm_len:
            has_tools = bool(st.get("tool_calls"))
            recent_norm_texts.append((norm, has_tools))

    cjk_hint = has_cjk(" ".join(cjk_sample_parts))

    if len(recent_norm_texts) >= max_similar:
        tail_items = recent_norm_texts[-max_similar:]
        any_with_tools = any(ht for _, ht in tail_items)
        eff_sim_thresh = max(sim_thresh, 0.92) if any_with_tools else sim_thresh
        all_similar = True
        min_sim = 1.0
        for idx in range(len(tail_items) - 1):
            sim = text_similarity(tail_items[idx][0], tail_items[idx + 1][0])
            if sim < min_sim:
                min_sim = sim
            if sim < eff_sim_thresh:
                all_similar = False
                break
        if all_similar:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "verbatim_repeat",
                "count": max_similar,
                "detail": f"{max_similar} consecutive near-identical replies (similarity {min_sim:.0%})",
            }

    # 2. Trailing consecutive tool-free PLANNER_RESPONSE steps (5x default; 8x for unclosed ``` or >=7000 tok)
    trailing_empty_steps: List[Dict[str, Any]] = []
    for st in reversed(active_steps):
        stype = st.get("type")
        if stype == "SYSTEM_MESSAGE":
            continue
        if stype == "PLANNER_RESPONSE":
            raw_tcs = st.get("tool_calls") or []
            if not raw_tcs:
                trailing_empty_steps.append(st)
            else:
                break
        else:
            break

    trailing_empty_steps.reverse()
    total_empty = len(trailing_empty_steps)

    if total_empty >= max_empty:
        cum_fences = 0
        unjustified_streak = 1
        for idx in range(1, total_empty):
            prev_st = trailing_empty_steps[idx - 1]
            curr_st = trailing_empty_steps[idx]
            prev_txt = str(prev_st.get("content") or "")
            curr_txt = str(curr_st.get("content") or "")
            prev_fences = prev_txt.count("```")
            cum_fences += prev_fences
            prev_out_tok = int(prev_st.get("output_tokens") or 0)

            prev_incomplete_or_long = (
                (prev_fences % 2 == 1)
                or (cum_fences % 2 == 1)
                or (prev_out_tok >= long_tok_thresh)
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
                "detail": f"{unjustified_streak} consecutive complete model replies without tool calls or user input",
            }
        if total_empty >= max_long_split:
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "empty_continuation",
                "count": total_empty,
                "detail": f"{total_empty} consecutive split model continuations exceeded ceiling ({max_long_split})",
            }

    # 3. Stuck non-read tool spins & high-ceiling command storms
    # Note: READONLY_FILE_TOOLS are handled separately by the two-stage disk-stat ledger.
    non_read_tool_seq: List[str] = []
    cmd_seq: List[str] = []
    seen_mutations: Set[str] = set()

    for st in active_steps:
        if st.get("type") != "PLANNER_RESPONSE":
            continue
        raw_tcs = st.get("tool_calls") or []
        if not isinstance(raw_tcs, list):
            continue
        for tc in raw_tcs:
            if not isinstance(tc, dict):
                continue
            parsed = canonical_tool_call_sig(tc)
            if parsed is None:
                continue
            tname, sig, is_mutating = parsed
            if tname in READONLY_FILE_TOOLS:
                continue
            if is_mutating and sig not in seen_mutations:
                seen_mutations.add(sig)
                non_read_tool_seq.clear()
                cmd_seq.clear()
            elif tname in COMMAND_TOOLS:
                cmd_seq.append(sig)
                args_d = unwrap_args_dict(tc.get("args"))
                cmd_str = unwrap_str_arg(args_d, "CommandLine", "Command", "command", "cmd")
                if not is_pure_readonly_command(cmd_str):
                    non_read_tool_seq.clear()
            else:
                non_read_tool_seq.append(sig)

    # 3a. Command execution high-ceiling runaway safety backstop (allows polling nvidia-smi, git status, logs)
    if len(cmd_seq) >= max_cmd_ident:
        tail_cmd = cmd_seq[-1]
        cmd_streak = 0
        for s in reversed(cmd_seq):
            if s == tail_cmd:
                cmd_streak += 1
            else:
                break
        if cmd_streak >= max_cmd_ident:
            cmd_tool = tail_cmd.split(":", 1)[0]
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": cmd_streak,
                "detail": f"command tool '{cmd_tool}' repeated {cmd_streak}x identically with no file edits",
            }

    # 3b. Non-read, non-command identical tool call spin (e.g., broken edit_file retry or stuck MCP call)
    if len(non_read_tool_seq) >= max_ident_tools:
        tail_sig = non_read_tool_seq[-1]
        streak = 0
        for s in reversed(non_read_tool_seq):
            if s == tail_sig:
                streak += 1
            else:
                break
        if streak >= max_ident_tools:
            tool_name = tail_sig.split(":", 1)[0]
            return {
                "anchor_step_idx": anchor_step_idx,
                "latest_step_idx": latest_step_idx,
                "cjk_hint": cjk_hint,
                "tripped": True,
                "rule": "identical_tool_spin",
                "count": streak,
                "detail": f"tool '{tool_name}' called {streak}x in a row with identical arguments and no file changes",
            }

    # 3c. Non-read, non-command ping-pong cycle (period 2 or 3)
    for period in (2, 3):
        needed = period * max_cycle_reps
        if len(non_read_tool_seq) >= needed:
            window = non_read_tool_seq[-needed:]
            unit = window[:period]
            if len(set(unit)) > 1:
                if all(window[i * period : (i + 1) * period] == unit for i in range(1, max_cycle_reps)):
                    cycle_names = " -> ".join(u.split(":", 1)[0] for u in unit)
                    return {
                        "anchor_step_idx": anchor_step_idx,
                        "latest_step_idx": latest_step_idx,
                        "cjk_hint": cjk_hint,
                        "tripped": True,
                        "rule": "tool_cycle_spin",
                        "count": max_cycle_reps,
                        "detail": f"stuck {period}-step tool cycle ({cycle_names}) repeated {max_cycle_reps}x with no edits",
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


def build_read_deny_reason(label: str, attempt: int, terminate_at: int, use_zh: bool) -> str:
    remaining = max(0, terminate_at - attempt)
    if use_zh:
        tail = (
            f"若继续重复读取同一未修改区间（再读 {remaining} 次达第 {terminate_at} 次），将自动中止当前轮次。"
            if remaining > 0
            else f"已达第 {terminate_at} 次重复读取上限，即将中止当前轮次。"
        )
        return (
            f"[Loop Guard AGY] 已拒绝第 {attempt} 次重复读取 `{label}`：该文件区间在磁盘上未发生修改（mtime_ns 与 size 未变），"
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
        f"(mtime_ns & size identical) and is already present in your context above. Do not read the same unchanged "
        f"range again. If you meant to paginate further down, pass a new StartLine or ByteOffset; otherwise proceed "
        f"directly to your next step (edit code, run commands, or answer the user). {tail_en}"
    )


def build_user_error_message(rule: str, count: int, detail: str, use_zh: bool) -> str:
    if use_zh:
        rule_labels = {
            "empty_continuation": f"连续 {count} 次无工具自续写",
            "verbatim_repeat": f"连续 {count} 次高度相似回复",
            "readonly_file_loop": f"累计 {count} 次重复读取未修改的文件区间（{detail}）",
            "identical_tool_spin": f"同一工具相同参数连续调用 {count} 次",
            "tool_cycle_spin": f"工具调用重复循环 {count} 轮",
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


def send_optional_alert(cfg: Dict[str, Any], conv_id: str, rule: str, detail: str) -> None:
    title = "Loop Guard AGY Tripped"
    body = f"[{conv_id[:8] or 'session'}] Stopped {rule}: {detail}"

    bark_url = str(cfg.get("bark_url") or "").strip().rstrip("/")
    if bark_url:
        try:
            payload = json.dumps({"title": title, "body": body, "group": "loop-guard-agy"}).encode("utf-8")
            req = urllib.request.Request(
                bark_url,
                data=payload,
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2.5):
                pass
        except Exception:
            pass

    webhook_url = str(cfg.get("webhook_url") or "").strip()
    if webhook_url:
        try:
            payload = json.dumps(
                {
                    "event": "loop_guard_tripped",
                    "conversationId": conv_id,
                    "rule": rule,
                    "detail": detail,
                    "text": f"{title} — {body}",
                    "content": f"{title} — {body}",
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                webhook_url,
                data=payload,
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=2.5):
                pass
        except Exception:
            pass


def emit_json(obj: Dict[str, Any]) -> None:
    raw = json.dumps(obj, ensure_ascii=False)
    sys.stdout.buffer.write(raw.encode("utf-8"))
    sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def run_hook_mode() -> int:
    global CURRENT_HOOK_EVENT
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip()
    if not raw:
        emit_json({})
        return 0

    try:
        hook_in = json.loads(raw)
    except Exception:
        emit_json({})
        return 0

    event_name = str(hook_in.get("hookEventName") or "PreInvocation")
    CURRENT_HOOK_EVENT = event_name

    cfg = load_config()
    if not cfg.get("enabled", True):
        emit_json({"decision": "allow"} if event_name == "PreToolUse" else {})
        return 0

    conv_id = str(hook_in.get("conversationId") or "default")
    last_user_input = str(hook_in.get("lastUserInput") or "")
    input_sig = short_sig(last_user_input)
    cwd = str(hook_in.get("cwd") or "")
    ws_raw = hook_in.get("workspacePaths")
    workspace_paths = [str(x) for x in ws_raw] if isinstance(ws_raw, list) else []

    transcript_path = resolve_transcript_path(
        transcript_path=str(hook_in.get("transcriptPath") or ""),
        artifact_dir=str(hook_in.get("artifactDirectoryPath") or ""),
        conv_id=conv_id,
    )

    state = load_session_state(conv_id)
    steps: List[Dict[str, Any]] = []
    if transcript_path:
        try:
            steps = read_tail_steps(transcript_path)
        except Exception:
            steps = []

    # Branch 1: PreToolUse (Stage 1 file-read check)
    if event_name == "PreToolUse":
        tool_call = hook_in.get("toolCall")
        if not isinstance(tool_call, dict):
            emit_json({"decision": "allow"})
            return 0
        tname = str(tool_call.get("name") or "").strip().lower()
        if tname not in READONLY_FILE_TOOLS:
            emit_json({"decision": "allow"})
            return 0

        ledger = evaluate_readonly_ledger(
            steps=steps,
            state=state,
            cwd=cwd,
            workspace_paths=workspace_paths,
            pending_pretool=tool_call,
        )
        save_session_state(conv_id, state)

        deny_at = max(2, int(cfg.get("read_deny_threshold", 3)))
        term_at = max(deny_at + 1, int(cfg.get("read_terminate_threshold", 5)))
        attempt = int(ledger["cur_attempt"])

        if attempt >= deny_at:
            use_zh = has_cjk(last_user_input) or any(
                has_cjk(str(s.get("content") or "")) for s in steps[-6:]
            )
            reason = build_read_deny_reason(str(ledger["cur_label"]), attempt, term_at, use_zh)
            emit_json({"decision": "deny", "reason": reason})
            return 0

        emit_json({"decision": "allow"})
        return 0

    # Branch 2: PreInvocation / PostInvocation
    analysis = (
        inspect_transcript_for_loops(steps, cfg)
        if steps
        else {
            "anchor_step_idx": -1,
            "latest_step_idx": -1,
            "cjk_hint": has_cjk(last_user_input),
            "tripped": False,
            "rule": "",
            "count": 0,
            "detail": "",
        }
    )

    curr_anchor = int(analysis["anchor_step_idx"])
    curr_latest = int(analysis["latest_step_idx"])
    use_zh = bool(analysis["cjk_hint"] or has_cjk(last_user_input))

    # Auto-unlock circuit breaker if user sent a new message, an async wakeup arrived, or chat rewound
    if state.get("tripped"):
        prev_anchor = int(state.get("anchor_step_idx", -1))
        prev_tripped_step = int(state.get("tripped_step_idx", -1))
        prev_sig = str(state.get("user_input_sig") or "")

        unlocked = False
        if curr_anchor > prev_anchor:
            unlocked = True
        elif prev_tripped_step >= 0 and 0 <= curr_latest < prev_tripped_step:
            unlocked = True
        elif not steps and input_sig and prev_sig and input_sig != prev_sig:
            unlocked = True

        if unlocked:
            state["tripped"] = False
            state["tripped_rule"] = ""
            state["tripped_reason"] = ""
            state["error_injected"] = False
            state["notified"] = False
            state["reentry_count"] = 0
            state["manual_reset_step_idx"] = max(curr_anchor, curr_latest)
            state["unflushed_reads"] = []
            save_session_state(conv_id, state)

    # Sync cumulative read ledger (Stage 2 check runs on PreInvocation when cumulative reads >= 5)
    ledger = evaluate_readonly_ledger(
        steps=steps,
        state=state,
        cwd=cwd,
        workspace_paths=workspace_paths,
        pending_pretool=None,
    )

    # Re-entry lock: block repeated invocations on an already-terminated turn
    if state.get("tripped"):
        now = time.time()
        reentry = int(state.get("reentry_count", 0)) + 1
        state["reentry_count"] = reentry
        state["last_reentry_at"] = now
        save_session_state(conv_id, state)

        backoff_after = int(cfg.get("reentry_backoff_after", 3))
        max_sleep = float(cfg.get("reentry_max_sleep_sec", 2.0))
        if event_name == "PreInvocation" and reentry >= backoff_after and max_sleep > 0:
            sleep_sec = min(max_sleep, 0.25 * (reentry - backoff_after + 1))
            time.sleep(sleep_sec)

        out: Dict[str, Any] = {"terminationBehavior": "terminate"}
        if not state.get("error_injected"):
            msg = build_user_error_message(
                str(state.get("tripped_rule") or "loop"),
                int(state.get("tripped_count", 3)),
                str(state.get("tripped_reason") or "runaway loop detected"),
                use_zh,
            )
            out["injectSteps"] = [{"errorMessage": {"userMessage": msg}}]
            state["error_injected"] = True
            save_session_state(conv_id, state)
        emit_json(out)
        return 0

    # Stage 2 file-read check: terminate on PreInvocation once cumulative unchanged reads >= threshold
    deny_at = max(2, int(cfg.get("read_deny_threshold", 3)))
    term_at = max(deny_at + 1, int(cfg.get("read_terminate_threshold", 5)))
    if event_name == "PreInvocation" and int(ledger["max_count"]) >= term_at and not analysis["tripped"]:
        analysis = {
            "anchor_step_idx": curr_anchor,
            "latest_step_idx": curr_latest,
            "cjk_hint": use_zh,
            "tripped": True,
            "rule": "readonly_file_loop",
            "count": int(ledger["max_count"]),
            "detail": f"unchanged file range '{ledger['max_label']}' read {ledger['max_count']}x after PreToolUse deny warnings",
        }

    if analysis["tripped"]:
        rule = str(analysis["rule"])
        count = int(analysis["count"])
        detail = str(analysis["detail"])
        msg = build_user_error_message(rule, count, detail, use_zh)

        state["tripped"] = True
        state["tripped_at"] = time.time()
        state["tripped_rule"] = rule
        state["tripped_count"] = count
        state["tripped_reason"] = detail
        state["anchor_step_idx"] = curr_anchor
        state["tripped_step_idx"] = curr_latest
        state["user_input_sig"] = input_sig
        state["error_injected"] = True
        state["notified"] = True
        state["reentry_count"] = 0
        state["total_trips"] = int(state.get("total_trips", 0)) + 1
        save_session_state(conv_id, state)

        send_optional_alert(cfg, conv_id, rule, detail)

        emit_json(
            {
                "injectSteps": [{"errorMessage": {"userMessage": msg}}],
                "terminationBehavior": "terminate",
            }
        )
        return 0

    save_session_state(conv_id, state)
    emit_json({})
    return 0


def run_selftest() -> int:
    """Offline v1.1.0 self-test verifying core rules & exemptions with 0 API calls."""
    cfg = dict(DEFAULT_CONFIG)

    # 1a. Verbatim repeat self-continuation -> stops at 3
    s_rep = [
        {"step_index": 0, "type": "USER_INPUT", "content": "请检查配置文件格式"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第1次）。"},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第2次）。"},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "上一条输出末尾出现了重复内容，配置文件代码块本身已经完整（第3次）。"},
    ]
    r_rep = inspect_transcript_for_loops(s_rep, cfg)
    assert r_rep["tripped"] and r_rep["rule"] == "verbatim_repeat", f"Self-test 1a failed: {r_rep}"

    # 1b. Non-similar complete empty continuations: 4 allowed, 5th stops
    s1 = [
        {"step_index": 0, "type": "USER_INPUT", "content": "请说明服务启动步骤"},
        {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "第一步：安装依赖并检查环境变量配置是否正确。"},
        {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "第二步：执行数据库迁移脚本初始化本地表结构。"},
        {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "第三步：启动监听端口并验证健康检查接口返回状态。"},
        {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "第四步：查看日志输出确认所有工作线程已就绪。"},
    ]
    assert not inspect_transcript_for_loops(s1, cfg)["tripped"], "4 non-similar replies should be allowed"
    s1.append({"step_index": 5, "type": "PLANNER_RESPONSE", "content": "第五步补充：生产环境建议配合进程守护工具使用。"})
    r1 = inspect_transcript_for_loops(s1, cfg)
    assert r1["tripped"] and r1["rule"] == "empty_continuation", f"Self-test 1b failed: {r1}"

    # 2. Unclosed ``` code fence legitimate split continuation (7 chunks allowed)
    s2: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "生成完整模块代码"}]
    for idx in range(1, 7):
        fence_prefix = "```python\n" if idx == 1 else ""
        s2.append(
            {
                "step_index": idx,
                "type": "PLANNER_RESPONSE",
                "output_tokens": 7400,
                "content": f"{fence_prefix}# === Module {idx} implementation ({idx * 98765}) ===\ndef handler_{idx}(): return {idx}",
            }
        )
    s2.append({"step_index": 7, "type": "PLANNER_RESPONSE", "output_tokens": 1800, "content": "def handler_7(): return 7\n```\n已完成。"})
    r2 = inspect_transcript_for_loops(s2, cfg)
    assert not r2["tripped"], f"Self-test 2 false positive on 7-chunk unclosed code fence split: {r2}"

    # 3. Polling `nvidia-smi` 10x must NOT false-positive
    s3: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Check GPU status"}]
    for i in range(10):
        s3.append(
            {
                "step_index": i * 2 + 1,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "nvidia-smi"}}],
            }
        )
        s3.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f"GPU 42% step {i}"})
    r3 = inspect_transcript_for_loops(s3, cfg)
    assert not r3["tripped"], f"Self-test 3 false positive on nvidia-smi polling: {r3}"

    # 4. Readonly command classifier sanity check
    assert is_pure_readonly_command("nvidia-smi")
    assert is_pure_readonly_command("git status && git diff")
    assert not is_pure_readonly_command("python build.py")
    assert not is_pure_readonly_command("echo hello > out.txt")

    print("Loop Guard AGY v1.1.0 self-test PASSED.")
    return 0


def run_cli_mode(args: argparse.Namespace) -> int:
    if args.selftest:
        return run_selftest()

    cfg = load_config()

    if args.set_param:
        if "=" not in args.set_param:
            print("Invalid format. Use: --set key=value (e.g. --set read_deny_threshold=3)")
            return 1
        k, v = [x.strip() for x in args.set_param.split("=", 1)]
        if k not in DEFAULT_CONFIG:
            print(f"Unknown config key '{k}'. Valid keys: {', '.join(DEFAULT_CONFIG.keys())}")
            return 1
        default_val = DEFAULT_CONFIG[k]
        if isinstance(default_val, bool):
            cfg[k] = v.lower() in ("1", "true", "yes", "on")
        elif isinstance(default_val, int):
            cfg[k] = int(v)
        elif isinstance(default_val, float):
            cfg[k] = float(v)
        else:
            cfg[k] = v
        saved = save_config(cfg)
        print(f"Updated {k} = {cfg[k]!r} ({saved})")
        return 0

    if args.reset is not None:
        sessions_dir = os.path.join(get_data_dir(), "sessions")
        target = args.reset.strip()
        cleared = 0
        if os.path.isdir(sessions_dir):
            pattern = "*.json" if target in ("", "all") else f"*{re.sub(r'[^a-zA-Z0-9_.-]', '_', target)}*.json"
            for p in glob.glob(os.path.join(sessions_dir, pattern)):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        st = json.load(f)
                    st["tripped"] = False
                    st["reentry_count"] = 0
                    st["unflushed_reads"] = []
                    st["manual_reset_step_idx"] = int(st.get("last_seen_step_idx", 0))
                    with open(p, "w", encoding="utf-8") as f:
                        json.dump(st, f, ensure_ascii=False, indent=2)
                    cleared += 1
                except Exception:
                    pass
        print(f"Reset {cleared} session state file(s).")
        return 0

    sessions_dir = os.path.join(get_data_dir(), "sessions")
    tripped_list: List[Dict[str, Any]] = []
    total_tracked = 0
    if os.path.isdir(sessions_dir):
        for p in glob.glob(os.path.join(sessions_dir, "*.json")):
            total_tracked += 1
            try:
                with open(p, "r", encoding="utf-8") as f:
                    st = json.load(f)
                if st.get("tripped") or int(st.get("total_trips", 0)) > 0:
                    tripped_list.append(st)
            except Exception:
                pass

    print("=== Loop Guard AGY v1.1.0 Status ===")
    print(f"Enabled                        : {cfg.get('enabled', True)}")
    print(
        f"Empty continuations limit      : {cfg.get('max_empty_continuations')} replies "
        f"(relaxed to {cfg.get('max_long_split_continuations')} for unclosed ``` / >={cfg.get('long_output_tokens_threshold')} tok)"
    )
    print(
        f"Unchanged file-read guard      : PreToolUse deny at #{cfg.get('read_deny_threshold')}-#{int(cfg.get('read_terminate_threshold', 5)) - 1}, "
        f"PreInvocation terminate at #{cfg.get('read_terminate_threshold')}"
    )
    print(f"Max similar replies            : {cfg.get('max_similar_replies')} (>= {float(cfg.get('similarity_threshold', 0.78)):.0%} similarity)")
    print(f"Max identical non-cmd tools    : {cfg.get('max_identical_tool_calls')}x (commands: {cfg.get('max_identical_command_calls')}x)")
    print(f"Bark notification URL          : {'configured' if cfg.get('bark_url') else '(not set)'}")
    print(f"Webhook notification URL       : {'configured' if cfg.get('webhook_url') else '(not set)'}")
    print(f"Sessions tracked               : {total_tracked}")
    if tripped_list:
        print("\nSessions with Circuit-Breaker History:")
        for st in tripped_list:
            cid = st.get("conversation_id", "unknown")
            status_str = "TRIPPED (LOCKED)" if st.get("tripped") else "UNLOCKED"
            print(
                f"  - {cid}: {status_str} | total_trips={st.get('total_trips', 0)} "
                f"| last_rule={st.get('tripped_rule') or '-'} | retries_blocked={st.get('reentry_count', 0)}"
            )
    else:
        print("Tripped sessions               : None (all clear)")
    return 0


def main() -> int:
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(description="Loop Guard AGY v1.1.0 circuit breaker CLI")
        parser.add_argument("--status", action="store_true", help="Show circuit breaker rules and tripped session history")
        parser.add_argument("--selftest", action="store_true", help="Run offline loop simulation self-tests (0 API calls)")
        parser.add_argument("--set", dest="set_param", type=str, default="", help="Update a setting, e.g. --set read_deny_threshold=3 or --set bark_url=https://...")
        parser.add_argument("--reset", nargs="?", const="all", default=None, help="Manually unlock/reset session(s) ('all' or conversation ID)")
        args = parser.parse_args()
        return run_cli_mode(args)
    return run_hook_mode()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        if len(sys.argv) == 1:
            emit_json({"decision": "allow"} if CURRENT_HOOK_EVENT == "PreToolUse" else {})
            sys.exit(0)
        raise
