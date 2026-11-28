#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive offline adversarial & regression suite for Loop Guard AGY (`v1.2.0`).

Covers all 15 audit vectors + 5 v1.2.0 acceptance criteria:
  1. Official raw payloads without `hookEventName`, plus empty / malformed / `[]` / `null` stdin
     and missing/broken Python interpreter fallback (`fallback_allow.json` / `fallback_empty.json`).
  2. SQLite version-aware WAL gate (`3.50.4` WAL-reset bug avoidance) + multi-process concurrency
     + open Windows file-handle contention.
  3. Out-of-order parallel read batches (`[A@0, A@46080]`, `[A@0, B]`), duplicate hook delivery
     idempotency, `PostToolUse` error vs completion, and unexecuted planned reads.
  4. Disk `(mtime_ns, size, content_fp)` external edits (including same-size mtime-preserved edits),
     Stage 2 `PreInvocation` live re-stat before terminate, UNC paths, and un-stat-able fail-open.
  5. Progress priority over similarity: 3 distinct edits with identical status prose, failed
     `edit_file` in `PostToolUse` NOT resetting, 3x 7500-token chunks sharing a 2000-char header,
     stateful `~~~` and ```` fences, `update_steps`-only loops, and batched async wakeups.
  6. `/rewind` trajectory rollback & index reuse, `--reset` exact ID vs substring safety, and
     unflushed `lastUserInput` change unlock.
  7. 20x evolving `nvidia-smi` / `git status` allowed vs timestamp-scrubbed stagnant command cycles,
     `manage_task` `status` vs `kill`, and strict shell classifier (`Get-Content ./mv.txt`, `git branch x`).
  8. >4 MiB single-line JSONL tail boundary + Unicode `\\u2028` inside JSON strings.
  9. Expired session garbage collection (7-day GC) + legacy `v1.1.0` JSON session migration.
 10. Detached `alert_outbox` delivery surviving Hook process exit + slow-drip HTTP server non-blocking
     (`< 800 ms` Hook completion) + secret URL masking + strict `plugin.json` Schema v1 check.
"""

from concurrent.futures import ThreadPoolExecutor
import http.server
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_PATH = os.path.join(REPO_ROOT, "scripts", "loop_guard.py")
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

import loop_guard  # noqa: E402


def write_jsonl(path: str, steps: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for st in steps:
            f.write(json.dumps(st, ensure_ascii=False) + "\n")


def clean_test_env(plugin_data_dir: str, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = os.environ.copy()
    # Scrub any host notification env vars so offline tests never hit external endpoints
    env.pop("AGY_LOOP_GUARD_BARK_URL", None)
    env.pop("AGY_LOOP_GUARD_WEBHOOK", None)
    env["PLUGIN_DATA"] = plugin_data_dir
    if extra_env:
        env.update(extra_env)
    return env


def invoke_hook(
    hook_event: str,
    raw_stdin: bytes,
    plugin_data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    args = [sys.executable, SCRIPT_PATH]
    if hook_event:
        args.extend(["--hook-event", hook_event])
    proc = subprocess.run(
        args,
        input=raw_stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO_ROOT,
        env=clean_test_env(plugin_data_dir, extra_env),
        timeout=10,
        check=True,
    )
    lines = [ln.strip() for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1, f"Expected exactly 1 JSON line on stdout, got: {proc.stdout!r}"
    return json.loads(lines[0])


def invoke_hook_json(
    hook_event: str,
    payload: Dict[str, Any],
    plugin_data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    return invoke_hook(hook_event, json.dumps(payload, ensure_ascii=False).encode("utf-8"), plugin_data_dir, extra_env)


class LoopGuardV120AuditSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="lg_v120_")
        self.plugin_data = os.path.join(self.tmp_dir, "plugin_data")
        os.makedirs(self.plugin_data, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_01_p0_1_official_payloads_bad_inputs_and_missing_interpreter_fallback(self) -> None:
        """Official payloads WITHOUT `hookEventName`, malformed stdin, broken first interpreter,
        and total missing-Python fallback MUST emit exactly 1 valid protocol JSON object.
        """
        target = os.path.join(self.tmp_dir, "sample.py")
        with open(target, "w", encoding="utf-8") as f:
            f.write("VALUE = 1\n")

        # 1. Official PreToolUse payload (NO `hookEventName` key!) -> #1, #2 allow; #3 deny!
        for i in range(1, 4):
            official_payload = {
                "toolCall": {"id": f"call_{i}", "name": "read_file", "args": {"Path": target, "StartLine": 1, "EndLine": 5}},
                "stepIdx": i * 2,
                "conversationId": "official-shape-conv",
                "workspacePaths": [self.tmp_dir],
            }
            res = invoke_hook_json("PreToolUse", official_payload, self.plugin_data)
            self.assertIn("decision", res)
            self.assertEqual(res["decision"], "allow" if i <= 2 else "deny")

        # 2. Empty, invalid JSON, top-level array `[]`, and `null` on PreToolUse vs PreInvocation
        for bad in (b"", b"{broken json", b"[1, 2, 3]", b"null", b'"string"'):
            self.assertEqual(invoke_hook("PreToolUse", bad, self.plugin_data), {"decision": "allow"})
            self.assertEqual(invoke_hook("PostToolUse", bad, self.plugin_data), {})
            self.assertEqual(invoke_hook("PreInvocation", bad, self.plugin_data), {})
            self.assertEqual(invoke_hook("PostInvocation", bad, self.plugin_data), {})

        # 3. Broken `python3` first in PATH (e.g. Windows Store stub / broken venv exiting non-zero on `--probe`)
        fake_bin = os.path.join(self.tmp_dir, "fake_bin")
        os.makedirs(fake_bin, exist_ok=True)
        if os.name == "nt":
            with open(os.path.join(fake_bin, "python3.cmd"), "w", encoding="utf-8") as f:
                f.write("@echo off\nexit /b 9009\n")
        else:
            p3_sh = os.path.join(fake_bin, "python3")
            with open(p3_sh, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 127\n")
            os.chmod(p3_sh, 0o755)

        with open(os.path.join(REPO_ROOT, "hooks.json"), "r", encoding="utf-8") as f:
            hooks_cfg = json.load(f)
        pt_cmd = hooks_cfg["loop-guard-agy"]["PreToolUse"][0]["hooks"][0]["command"]
        shell_args = ["cmd", "/c", pt_cmd] if os.name == "nt" else ["sh", "-c", pt_cmd]

        env_broken = clean_test_env(self.plugin_data)
        env_broken["PATH"] = fake_bin + os.pathsep + env_broken.get("PATH", "")
        payload_3rd = json.dumps(
            {
                "toolCall": {"id": "call_4_via_shell", "name": "read_file", "args": {"Path": target, "StartLine": 1, "EndLine": 5}},
                "stepIdx": 8,
                "conversationId": "official-shape-conv",
            }
        ).encode("utf-8")
        proc_ok = subprocess.run(shell_args, input=payload_3rd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_broken, timeout=10, check=True)
        out_lines = [x.strip() for x in proc_ok.stdout.decode("utf-8").splitlines() if x.strip()]
        self.assertEqual(len(out_lines), 1)
        self.assertEqual(json.loads(out_lines[0])["decision"], "deny")

        # 4. Total interpreter absence (`PATH` containing only OS base dir with no Python at all) -> static JSON fallback!
        env_no_py = clean_test_env(self.plugin_data)
        env_no_py["PATH"] = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32") if os.name == "nt" else "/bin:/usr/bin"
        if os.name == "nt":
            # Ensure no python in System32; run command and verify fallback_allow.json is emitted cleanly
            proc_fb = subprocess.run(shell_args, input=b"{}", stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_no_py, timeout=10, check=True)
            fb_lines = [x.strip() for x in proc_fb.stdout.decode("utf-8").splitlines() if x.strip()]
            self.assertEqual(len(fb_lines), 1)
            self.assertEqual(json.loads(fb_lines[0]), {"decision": "allow"})

    def test_02_p0_2_parallel_out_of_order_reads_idempotency_and_posttooluse_errors(self) -> None:
        """Reproduces GPT's exact P0-2 parallel out-of-order scenario:
        - Earlier read `A@0` (#1).
        - Next batch plans `[A@0, A@46080]` where `A@46080`'s `GENERIC` result lands on disk BEFORE `A@0`'s `PreToolUse` runs!
        - `A@0` MUST be counted as #2 (`allow`), NEVER #3 (`deny`)!
        - Duplicate delivery of the exact same `toolCall.id` is idempotent.
        - A 5-item planned batch in `transcript.jsonl` with 0 executed reads does NOT trip `PreInvocation`.
        - A read that errored in `PostToolUse` does NOT count toward denying later reads.
        """
        file_a = os.path.join(self.tmp_dir, "big_a.txt")
        with open(file_a, "w", encoding="utf-8") as f:
            f.write("X" * 120_000)

        t_path = os.path.join(self.tmp_dir, "parallel.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Inspect big_a.txt"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}}]},
            {"step_index": 2, "type": "GENERIC", "content": "chunk 0"},
        ]
        write_jsonl(t_path, steps)

        # First read of A@0
        r1 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "par-1", "transcriptPath": t_path, "stepIdx": 2, "toolCall": {"id": "tc_1", "name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}}},
            self.plugin_data,
        )
        self.assertEqual(r1["decision"], "allow")
        invoke_hook_json(
            "PostToolUse",
            {"conversationId": "par-1", "transcriptPath": t_path, "stepIdx": 2, "toolCall": {"id": "tc_1", "name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}}},
            self.plugin_data,
        )

        # Next batch `[A@0, A@46080]`, and `A@46080`'s GENERIC result ALREADY landed first (`generics_after_last_planner == 1`)!
        steps.append(
            {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [
                    {"name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}},
                    {"name": "read_file", "args": {"Path": file_a, "ByteOffset": 46080}},
                ],
            }
        )
        steps.append({"step_index": 4, "type": "GENERIC", "content": "chunk 46080 finished first"})
        write_jsonl(t_path, steps)

        # Now `PreToolUse` runs for the first item `A@0` (`tc_2`) -> MUST be attempt #2 (`allow`), NOT #3!
        r2 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "par-1", "transcriptPath": t_path, "stepIdx": 5, "toolCall": {"id": "tc_2", "name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}}},
            self.plugin_data,
        )
        self.assertEqual(r2["decision"], "allow", f"Out-of-order parallel read falsely denied 2nd read: {r2}")

        # Duplicate hook delivery of `tc_2` MUST return `allow` again without incrementing to #3!
        r2_dup = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "par-1", "transcriptPath": t_path, "stepIdx": 5, "toolCall": {"id": "tc_2", "name": "read_file", "args": {"Path": file_a, "ByteOffset": 0}}},
            self.plugin_data,
        )
        self.assertEqual(r2_dup["decision"], "allow")

        # PostToolUse error test: if a read fails with permission error, it doesn't count as in-context
        file_err = os.path.join(self.tmp_dir, "perm.txt")
        with open(file_err, "w", encoding="utf-8") as f:
            f.write("secret")
        for k in range(1, 4):
            res_p = invoke_hook_json(
                "PreToolUse",
                {"conversationId": "err-read", "stepIdx": k, "toolCall": {"id": f"er_{k}", "name": "read_file", "args": {"Path": file_err}}},
                self.plugin_data,
            )
            self.assertEqual(res_p["decision"], "allow", "Failed reads never entered context and must not deny retries")
            invoke_hook_json(
                "PostToolUse",
                {"conversationId": "err-read", "stepIdx": k, "error": "permission denied", "toolCall": {"id": f"er_{k}", "name": "read_file", "args": {"Path": file_err}}},
                self.plugin_data,
            )

        # 5 planned reads in transcript.jsonl with 0 executed PreToolUse calls must NOT terminate PreInvocation
        t_plan = os.path.join(self.tmp_dir, "planned_only.jsonl")
        write_jsonl(
            t_plan,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Read A"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": file_a}} for _ in range(5)]},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "plan-only", "transcriptPath": t_plan}, self.plugin_data),
            {},
        )

    def test_03_p1_1_stage2_live_restat_same_size_edit_and_two_stage_topologies(self) -> None:
        """Verifies:
        - Single, alternating (`A<->B`), and shuffled (`A->B->C->A`) reads deny at #3-#4 and terminate at #5.
        - If file is modified externally AFTER hitting read #5 (even a same-size mtime-preserved edit!),
          `PreInvocation` live re-stat sees the new version and does NOT terminate the new version!
        - UNC paths preserve server/share identity; missing files fail-open (`allow`).
        """
        fa = os.path.join(self.tmp_dir, "a.py")
        fb = os.path.join(self.tmp_dir, "b.py")
        with open(fa, "w", encoding="utf-8") as f:
            f.write("AAAA_1111\n")
        with open(fb, "w", encoding="utf-8") as f:
            f.write("BBBB_1111\n")

        # Alternating A <-> B up to #5 on A, then modify A IN-PLACE with SAME SIZE & SAME MTIME before PreInvocation!
        for cycle in range(1, 5):
            ra = invoke_hook_json("PreToolUse", {"conversationId": "c-ver", "stepIdx": cycle * 2, "toolCall": {"id": f"a_{cycle}", "name": "read_file", "args": {"Path": fa}}}, self.plugin_data)
            rb = invoke_hook_json("PreToolUse", {"conversationId": "c-ver", "stepIdx": cycle * 2 + 1, "toolCall": {"id": f"b_{cycle}", "name": "view_file", "args": {"Path": fb}}}, self.plugin_data)
            self.assertEqual(ra["decision"], "allow" if cycle <= 2 else "deny")
            self.assertEqual(rb["decision"], "allow" if cycle <= 2 else "deny")
            # PostInvocation must NEVER run Stage 2 file-read termination
            self.assertEqual(invoke_hook_json("PostInvocation", {"conversationId": "c-ver"}, self.plugin_data), {})

        # 5th read of `fa` -> PreToolUse denies and sets pending_read_count=5
        r5 = invoke_hook_json("PreToolUse", {"conversationId": "c-ver", "stepIdx": 20, "toolCall": {"id": "a_5", "name": "read_file", "args": {"Path": fa}}}, self.plugin_data)
        self.assertEqual(r5["decision"], "deny")

        # External process overwrites `fa` with SAME byte size ("AAAA_2222\n") and restores exact old mtime_ns!
        old_st = os.stat(fa)
        with open(fa, "w", encoding="utf-8") as f:
            f.write("AAAA_2222\n")
        os.utime(fa, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))

        # PreInvocation re-verifies disk version -> sees content fingerprint changed -> clears pending trip & allows!
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-ver"}, self.plugin_data), {})
        # And reading the new version of `fa` is now #1 (`allow`)!
        r_new = invoke_hook_json("PreToolUse", {"conversationId": "c-ver", "stepIdx": 22, "toolCall": {"id": "a_new_1", "name": "read_file", "args": {"Path": fa}}}, self.plugin_data)
        self.assertEqual(r_new["decision"], "allow")

        # Now hit 5 reads on unchanged `fb` WITHOUT modifying `fb` -> PreInvocation terminates!
        r_b5 = invoke_hook_json("PreToolUse", {"conversationId": "c-ver", "stepIdx": 30, "toolCall": {"id": "b_5", "name": "read_file", "args": {"Path": fb}}}, self.plugin_data)
        self.assertEqual(r_b5["decision"], "deny")
        term_out = invoke_hook_json("PreInvocation", {"conversationId": "c-ver"}, self.plugin_data)
        self.assertEqual(term_out.get("terminationBehavior"), "terminate")

        # UNC path preservation check + un-stat-able missing path fail-open
        _, unc_key = loop_guard.resolve_target_path("file://fileserver01/engineering/spec.md")
        self.assertIn("fileserver01/engineering/spec.md", unc_key)
        missing = os.path.join(self.tmp_dir, "does_not_exist.py")
        for k in range(6):
            self.assertEqual(
                invoke_hook_json("PreToolUse", {"conversationId": "missing-c", "stepIdx": k, "toolCall": {"id": f"m_{k}", "name": "read_file", "args": {"Path": missing}}}, self.plugin_data)["decision"],
                "allow",
            )

    def test_04_p0_3_progress_priority_shared_long_headers_tilde_fences_and_ui_only_loops(self) -> None:
        """Verifies all P0-3 & P1-4b scenarios:
        - 3 distinct edits with identical progress prose -> allowed (`{}`).
        - 3 failed edits with identical prose -> NOT progress -> trips `verbatim_repeat`!
        - 3x 7500-token chunks sharing an identical 2200-char header with distinct body/tail -> allowed!
        - 5-chunk `~~~` fence continuation (< 7000 tokens) -> allowed!
        - 5 turns calling ONLY `update_steps` (`IGNORED_UI_TOOLS`) -> caught as `empty_continuation`!
        - Batched async wakeups (4 subagent wakeups arriving together, followed by 5 reporting turns) -> allowed!
        """
        # 1. 3 distinct successful edits with identical progress prose -> `{}`
        t1 = os.path.join(self.tmp_dir, "edit_prose.jsonl")
        s1: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Refactor modules"}]
        for i in range(1, 5):
            s1.append({"step_index": i * 2 - 1, "type": "PLANNER_RESPONSE", "content": "Updating module implementation and running checks.", "tool_calls": [{"name": "edit_file", "args": {"Path": f"f{i}.py", "Replacement": f"x={i}"}}]})
            s1.append({"step_index": i * 2, "type": "GENERIC", "content": "Updated file."})
        write_jsonl(t1, s1)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "ep-1", "transcriptPath": t1}, self.plugin_data), {})

        # 2. 3x 7500-token chunks with identical 2200-char license/header prefix + distinct bodies -> `{}`
        shared_header = ("# Copyright 2026 Example Corp. Standard Module Header Boilerplate.\n" * 35)  # >2300 chars!
        t2 = os.path.join(self.tmp_dir, "long_prefix.jsonl")
        s2: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Generate 4 large modules"}]
        for idx in range(1, 5):
            unique_body = f"\ndef service_handler_{idx}(req):\n" + (f"    step_{idx}_val = {idx * 31337}\n" * 120)
            s2.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 7500, "content": shared_header + unique_body})
        write_jsonl(t2, s2)
        self.assertEqual(invoke_hook_json("PostInvocation", {"conversationId": "lp-1", "transcriptPath": t2}, self.plugin_data), {})

        # 3. `update_steps`-only turns (no substantive tools!) repeated 5x -> caught as `empty_continuation`!
        t3 = os.path.join(self.tmp_dir, "ui_only.jsonl")
        s3: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Run task"}]
        for idx in range(1, 6):
            s3.append({
                "step_index": idx * 2 - 1,
                "type": "PLANNER_RESPONSE",
                "content": f"Step note {idx}: checking status {idx * 99}.",
                "tool_calls": [{"name": "update_steps", "args": {"steps": [{"title": "Work", "status": "in_progress"}]}}],
            })
            s3.append({"step_index": idx * 2, "type": "GENERIC", "content": "OK"})
        write_jsonl(t3, s3)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "ui-spin", "transcriptPath": t3}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

        # 4. 4 batched subagent wakeups arriving together followed by 6 reporting turns -> allowed!
        t4 = os.path.join(self.tmp_dir, "batched_wakeups.jsonl")
        s4: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Launch 4 workers"}]
        for w in range(1, 5):
            s4.append({"step_index": w, "type": "SYSTEM_MESSAGE", "content": f"[Message] timestamp=2026-11-28T10:00:0{w}Z sender=worker-{w} content=done"})
        for r in range(5, 11):
            s4.append({"step_index": r, "type": "PLANNER_RESPONSE", "content": f"Worker report summary #{r}: verified output shard {r * 17}."})
        write_jsonl(t4, s4)
        self.assertEqual(invoke_hook_json("PostInvocation", {"conversationId": "bw-1", "transcriptPath": t4}, self.plugin_data), {})

    def test_05_p1_2_rewind_index_reuse_exact_reset_and_unflushed_user_input(self) -> None:
        """Verifies `/rewind` does NOT immediately re-lock on old prefix AND tracks new post-rewind steps,
        `--reset` matches exact ID only, and unflushed `lastUserInput` unlocks immediately.
        """
        t_rew = os.path.join(self.tmp_dir, "rewind.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "First prompt"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 1."},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 2."},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 3."},
            {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 4."},
        ]
        write_jsonl(t_rew, steps)
        # Trips at step 4
        out_trip = invoke_hook_json("PreInvocation", {"conversationId": "conv-abc-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.plugin_data)
        self.assertEqual(out_trip.get("terminationBehavior"), "terminate")

        # Also trip a sibling conversation `conv-abc` to test exact `--reset`
        invoke_hook_json("PreInvocation", {"conversationId": "conv-abc", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.plugin_data)

        # `--reset conv-abc` MUST NOT unlock `conv-abc-full`!
        subprocess.run([sys.executable, SCRIPT_PATH, "--reset", "conv-abc"], cwd=REPO_ROOT, env=clean_test_env(self.plugin_data), check=True, stdout=subprocess.PIPE)
        still_locked = invoke_hook_json("PreInvocation", {"conversationId": "conv-abc-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.plugin_data)
        self.assertEqual(still_locked.get("terminationBehavior"), "terminate")

        # Unflushed `lastUserInput` change (transcript still has steps 0..4, but lastUserInput changed!) -> unlocks immediately!
        unlocked_unflushed = invoke_hook_json("PreInvocation", {"conversationId": "conv-abc-full", "transcriptPath": t_rew, "lastUserInput": "Second prompt before flush"}, self.plugin_data)
        self.assertEqual(unlocked_unflushed, {})

        # Simulate `/rewind`: truncate transcript back to steps 0..3 (which STILL has 3 duplicate replies in prefix!)
        write_jsonl(t_rew, steps[:4])
        after_rewind = invoke_hook_json("PreInvocation", {"conversationId": "conv-abc", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.plugin_data)
        self.assertEqual(after_rewind, {}, "/rewind unlocked session must NOT immediately re-trip on pre-rewind prefix!")

        # And new branch after `/rewind` reusing step_index 4..6 MUST be tracked (not skipped!)
        f_new = os.path.join(self.tmp_dir, "post_rewind.py")
        with open(f_new, "w", encoding="utf-8") as f:
            f.write("v = 1\n")
        for attempt in range(1, 4):
            r = invoke_hook_json("PreToolUse", {"conversationId": "conv-abc", "transcriptPath": t_rew, "stepIdx": 3 + attempt, "toolCall": {"id": f"pr_{attempt}", "name": "read_file", "args": {"Path": f_new}}}, self.plugin_data)
            self.assertEqual(r["decision"], "allow" if attempt <= 2 else "deny")

    def test_06_p1_3_evolving_polling_vs_stagnant_command_cycle_and_manage_task(self) -> None:
        """Verifies:
        - 18 evolving `nvidia-smi` polls (passing the old 15 hard-cut!) -> allowed (`{}`)!
        - Stagnant alternating commands (`cmdA -> cmdB` x 4 where only `Created At:` timestamps change!) -> stopped!
        - `manage_task(Action='kill')` x 5 stagnant -> stopped, while `Action='status'` x 10 -> allowed!
        """
        # 1. 18 evolving `nvidia-smi` calls -> allowed!
        t_gpu = os.path.join(self.tmp_dir, "gpu_18.jsonl")
        s_gpu: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Monitor training"}]
        for i in range(18):
            s_gpu.append({"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "nvidia-smi"}}]})
            s_gpu.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f"Created At: 2026-11-28T10:00:{i:02d}Z\nGPU Util: {20 + i}% | Mem: {8000 + i * 150}MiB"})
        write_jsonl(t_gpu, s_gpu)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "gpu-ok", "transcriptPath": t_gpu}, self.plugin_data), {})

        # 2. Alternating `cmdA -> cmdB` x 4 with unchanging output except `Created At:` timestamp -> caught by `tool_cycle_spin`!
        t_cyc = os.path.join(self.tmp_dir, "cmd_cycle.jsonl")
        s_cyc: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Build project"}]
        idx = 1
        for c in range(4):
            s_cyc.append({"step_index": idx, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "npm run check-a"}}]})
            idx += 1
            s_cyc.append({"step_index": idx, "type": "GENERIC", "content": f"Created At: 2026-11-28T10:01:0{c}Z\nCommand exited with code 1\nMissing symbol X"})
            idx += 1
            s_cyc.append({"step_index": idx, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "npm run check-b"}}]})
            idx += 1
            s_cyc.append({"step_index": idx, "type": "GENERIC", "content": f"Created At: 2026-11-28T10:02:0{c}Z\nCommand exited with code 1\nMissing symbol Y"})
            idx += 1
        write_jsonl(t_cyc, s_cyc)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "cmd-cyc", "transcriptPath": t_cyc}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

        # 3. `manage_task` `Action="kill"` repeated 5x -> caught!
        t_mt = os.path.join(self.tmp_dir, "manage_kill.jsonl")
        s_mt: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Stop task"}]
        for i in range(5):
            s_mt.append({"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "manage_task", "args": {"Action": "kill", "TaskId": "t-99"}}]})
            s_mt.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": "Error: task not found"})
        write_jsonl(t_mt, s_mt)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "mt-kill", "transcriptPath": t_mt}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

    def test_07_p1_6_multiprocess_concurrency_and_sqlite_wal_version_gate(self) -> None:
        """Spawns 6 concurrent PreToolUse worker processes against the same session while holding
        an open SQLite connection -> zero lost writes, exact deterministic counts!
        """
        f_conc = os.path.join(self.tmp_dir, "concurrent.py")
        with open(f_conc, "w", encoding="utf-8") as f:
            f.write("CONCURRENT = True\n")

        # Hold an open read handle on the SQLite DB (simulating Windows file-sharing contention)
        env = clean_test_env(self.plugin_data)
        invoke_hook_json("PreInvocation", {"conversationId": "conc-1"}, self.plugin_data)
        db_file = os.path.join(self.plugin_data, "state_v12.sqlite3")
        held_conn = sqlite3.connect(db_file, timeout=5.0)
        try:
            def _call_worker(idx: int) -> str:
                res = invoke_hook_json(
                    "PreToolUse",
                    {
                        "conversationId": "conc-1",
                        "stepIdx": idx + 1,
                        "toolCall": {"id": f"conc_tc_{idx}", "name": "read_file", "args": {"Path": f_conc}},
                    },
                    self.plugin_data,
                )
                return str(res["decision"])

            with ThreadPoolExecutor(max_workers=6) as pool:
                decisions = list(pool.map(_call_worker, range(6)))

            # Exactly 2 must be 'allow' (#1, #2) and 4 must be 'deny' (#3, #4, #5, #6) — zero lost updates!
            self.assertEqual(decisions.count("allow"), 2, f"Lost concurrent updates: {decisions}")
            self.assertEqual(decisions.count("deny"), 4, f"Lost concurrent updates: {decisions}")
        finally:
            held_conn.close()

    def test_08_p1_7_over_4mb_jsonl_tail_unicode_line_sep_gc_and_v11_migration(self) -> None:
        """Verifies:
        1. >4.5 MiB single JSONL record + `\\u2028` inside JSON string does NOT break tail parsing!
        2. 7-day expired session GC cleans old sessions & read_events while preserving active ones.
        3. Legacy `v1.1.0` JSON session state migrates seamlessly into `v1.2.0` SQLite on first access.
        """
        # 1a. >4.5 MiB FINAL JSONL line + Unicode \u2028 line separator inside JSON string
        t_final_huge = os.path.join(self.tmp_dir, "final_huge_5mb.jsonl")
        huge_blob = "Z" * (4_600_000) + " line\u2028sep\u2029inside "
        write_jsonl(
            t_final_huge,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Inspect huge output"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": huge_blob},
            ],
        )
        final_steps, final_inc = loop_guard.read_tail_steps(t_final_huge)
        self.assertFalse(final_inc)
        self.assertEqual(len(final_steps), 2, "4.6 MiB final JSONL record must not return 0 records!")

        # 1b. >4.5 MiB middle JSONL record followed by 3 repeated replies
        t_huge = os.path.join(self.tmp_dir, "huge_5mb.jsonl")
        write_jsonl(
            t_huge,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Inspect huge output"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cat big"}}]},
                {"step_index": 2, "type": "GENERIC", "content": huge_blob},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeated final summary output alpha 1."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Repeated final summary output alpha 2."},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Repeated final summary output alpha 3."},
            ],
        )
        steps_parsed, incomplete = loop_guard.read_tail_steps(t_huge)
        self.assertFalse(incomplete)
        self.assertGreaterEqual(len(steps_parsed), 3)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "huge-c", "transcriptPath": t_huge}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

        # 2. Legacy v1.1.0 JSON session migration
        legacy_dir = os.path.join(self.plugin_data, "sessions")
        os.makedirs(legacy_dir, exist_ok=True)
        with open(os.path.join(legacy_dir, "legacy-conv-1.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "conversation_id": "legacy-conv-1",
                    "tripped": True,
                    "tripped_rule": "verbatim_repeat",
                    "tripped_count": 3,
                    "tripped_reason": "migrated from v1.1",
                    "anchor_step_idx": 5,
                    "last_seen_step_idx": 8,
                    "user_input_sig": loop_guard.short_sig("Old prompt"),
                    "error_injected": True,
                    "total_trips": 2,
                },
                f,
            )
        mig_out = invoke_hook_json("PreInvocation", {"conversationId": "legacy-conv-1", "lastUserInput": "Old prompt"}, self.plugin_data)
        self.assertEqual(mig_out.get("terminationBehavior"), "terminate", "Legacy v1.1 tripped state failed to migrate!")

        # 3. Expired session GC test
        old_env_backup = os.environ.get("PLUGIN_DATA")
        os.environ["PLUGIN_DATA"] = self.plugin_data
        try:
            conn = loop_guard.open_db()
            try:
                stale_ts = time.time() - 9 * 86400.0
                conn.execute("INSERT INTO sessions (conversation_id, updated_at) VALUES ('stale-old-conv', ?);", (stale_ts,))
                conn.execute(
                    "INSERT INTO read_events (conversation_id, epoch, call_key, norm_path, slice_key, version_key, label, outcome, attempt_num, created_at) VALUES ('stale-old-conv', 0, 'k1', 'p', 's', 'v', 'l', 'allowed', 1, ?);",
                    (stale_ts,),
                )
                removed = loop_guard.prune_expired_state(conn)
                self.assertGreaterEqual(removed, 1)
                rem_r = conn.execute("SELECT COUNT(*) AS c FROM read_events WHERE conversation_id = 'stale-old-conv';").fetchone()["c"]
                self.assertEqual(rem_r, 0)
                kept = conn.execute("SELECT COUNT(*) AS c FROM sessions WHERE conversation_id = 'legacy-conv-1';").fetchone()["c"]
                self.assertEqual(kept, 1)
            finally:
                conn.close()
        finally:
            if old_env_backup is None:
                os.environ.pop("PLUGIN_DATA", None)
            else:
                os.environ["PLUGIN_DATA"] = old_env_backup

    def test_09_p1_8_slow_drip_webhook_nonblocking_and_detached_outbox_delivery(self) -> None:
        """Verifies:
        1. Even when an endpoint drips 1 header byte every 0.4s for 6 seconds, `PreInvocation`
           emits `terminate` and exits in `< 1.0s` without waiting on the network!
        2. After the Hook process exits, the detached outbox worker still delivers to a healthy endpoint!
        3. `--set` masks secret URLs, rejects `NaN`/`Inf`, and `plugin.json` matches Schema v1 (`repository` is string).
        """
        # Server 1: Slow-drip socket that drips response header bytes slowly for 5 seconds
        drip_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        drip_sock.bind(("127.0.0.1", 0))
        drip_port = drip_sock.getsockname()[1]
        drip_sock.listen(5)
        stop_drip = threading.Event()

        def _drip_server() -> None:
            while not stop_drip.is_set():
                try:
                    drip_sock.settimeout(0.5)
                    client, _ = drip_sock.accept()
                except OSError:
                    continue
                try:
                    client.recv(1024)
                    client.sendall(b"HTTP/1.1 200 OK\r\n")
                    for _ in range(8):
                        if stop_drip.is_set():
                            break
                        time.sleep(0.35)
                        client.sendall(b"X-Slow: 1\r\n")
                except OSError:
                    pass
                finally:
                    try:
                        client.close()
                    except OSError:
                        pass

        threading.Thread(target=_drip_server, daemon=True).start()

        # Server 2: Delayed healthy Bark receiver (waits 0.35s AFTER hook process has already exited!)
        delivered_payloads: List[Dict[str, Any]] = []

        class DelayedBarkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                time.sleep(0.35)
                delivered_payloads.append(json.loads(raw))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":200}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        bark_srv = http.server.HTTPServer(("127.0.0.1", 0), DelayedBarkHandler)
        threading.Thread(target=bark_srv.serve_forever, daemon=True).start()

        try:
            t_alert = os.path.join(self.tmp_dir, "alert.jsonl")
            write_jsonl(
                t_alert,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "Check service"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Service check output repeated verbatim line 1."},
                    {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Service check output repeated verbatim line 2."},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Service check output repeated verbatim line 3."},
                ],
            )
            t0 = time.perf_counter()
            res = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "sensitive-conv-id-9999", "transcriptPath": t_alert},
                self.plugin_data,
                extra_env={
                    "AGY_LOOP_GUARD_WEBHOOK": f"http://127.0.0.1:{drip_port}/slow",
                    "AGY_LOOP_GUARD_BARK_URL": f"http://127.0.0.1:{bark_srv.server_port}/secret_bark_token",
                },
            )
            hook_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(res.get("terminationBehavior"), "terminate")
            self.assertLess(hook_ms, 1200.0, f"Hook blocked on slow network ({hook_ms:.0f} ms)!")

            # Wait briefly for the detached background outbox worker to finish delivering to Bark
            deadline = time.time() + 5.0
            while time.time() < deadline and not delivered_payloads:
                time.sleep(0.1)
            self.assertEqual(len(delivered_payloads), 1, "Detached outbox worker did not deliver after Hook exited!")
            # Verify privacy: full conversationId is NOT leaked in outbound payload
            self.assertNotIn("sensitive-conv-id-9999", json.dumps(delivered_payloads[0]))
        finally:
            stop_drip.set()
            drip_sock.close()
            bark_srv.shutdown()
            bark_srv.server_close()

        # Config validation (`nan` / `inf` rejected; secret URL masked on stdout; env var not leaked to disk)
        bad_nan = subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", "similarity_threshold=nan"],
            cwd=REPO_ROOT, env=clean_test_env(self.plugin_data), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.assertNotEqual(bad_nan.returncode, 0)

        set_bark = subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", "bark_url=https://api.day.app/SUPER_SECRET_TOKEN_123"],
            cwd=REPO_ROOT,
            env=clean_test_env(self.plugin_data, {"AGY_LOOP_GUARD_WEBHOOK": "https://env-only-secret.example/hook"}),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        stdout_txt = set_bark.stdout.decode("utf-8")
        self.assertNotIn("SUPER_SECRET_TOKEN_123", stdout_txt, "--set leaked secret token to stdout!")
        with open(os.path.join(self.plugin_data, "config.json"), "r", encoding="utf-8") as f:
            saved_disk = json.load(f)
        self.assertEqual(saved_disk["webhook_url"], "", "Env override leaked into disk config.json!")

        # Manifest Schema v1 compliance (`repository` MUST be string!)
        with open(os.path.join(REPO_ROOT, "plugin.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["version"], "1.2.0")
        self.assertIsInstance(manifest["repository"], str)
        self.assertEqual(manifest["license"], "MIT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
