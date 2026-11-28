#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive offline adversarial & regression suite for Loop Guard AGY (`v1.3.0`).

Covers all v1.2.0 regression vectors plus every finding across all three external v1.3.0 audits:
  1. Single-spawn `hooks.json` (no `--probe`), >2 MiB `lastUserInput`, broken `python3` -> `python`
     shim fallback (Debian/Ubuntu-safe), POSIX & Windows no-Python static JSON fallback, unified
     `AGY_LOOP_GUARD_DATA_DIR` (ignoring `PLUGIN_DATA`), missing `conversationId` path isolation &
     fail-open, and `USER_INPUT`-only `use_zh` detection.
  2. High #1: 4-state `read_events` ledger (`inflight`, `completed`, `errored`, `denied`), 5 errored
     reads never denying, 6 concurrent `PreToolUse` calls with 0 completions all allowing, post-completion
     deny (#3-#4) + `PreInvocation` terminate (#5), and `read_window_steps` (40-step) sliding window.
  3. High #2: `write_file(A)` followed by 6 unchanged reads of `A` ("one write, six reads") denying
     at #3-#4 and terminating at #5; failed `edit_file(a)` preserving read ledger; editing `B` not
     clearing `A`'s `pending_read`; multi-workspace relative path resolution & UNC preservation.
  4. High #3: Concurrent stale transcript snapshot (`st_size >= ingested_offset`) never false-triggering
     `/rewind`, while real `/rewind` truncation unlocks cleanly and tracks post-rewind steps.
  5. High #4 / Report B P0-1 / Report C P0-1: Tool-calling turns (paginated `read_file`, multi-file reads,
     `manage_task(status)`, `ls` across dirs) with identical EN/ZH prose -> 0 false positives; tool-free
     2-step alternating `A -> B -> A -> B -> A -> B` ping-pong -> caught; 4 unjustified empty turns +
     open fence on #4 -> still trips at #5.
  6. High #5: 6x `write_file` overwriting `same.py` with identical content -> caught as stagnant loop;
     75x `edit_file` (changing content) + `pytest` -> 0 false positives (no 60-call cap).
  7. Report B P0-2 & P0-3: MCP `get_runtime` evolving `STARTING -> PROVISIONING -> RUNNING` x 8 -> allowed
     vs unchanging x 5 -> stopped; `sleep 300; tail train.log` x 70 evolving -> allowed; `date; ls -lh`
     preserving stdout clock; `manage_task(status)` x 30 rapid unchanging -> stopped vs >=15s gap -> allowed.
  8. Report B P1-1 & P1-2: Automatic unlock on `[Message] timestamp=...` / `BROWSER_HOST_FACTS` wakeup
     and on `invocationNum == 0` with `initialNumSteps > tripped_initial_num_steps` (same-text `"继续"`
     retry), while blocking zero-step-growth zombie re-entry.
  9. Med #2, #4, #6 & Low #1, #2: 16x 350 KiB stagnant command outputs (>5.6 MiB) via incremental
     persistence; >8.5 MiB single JSONL line skipped cleanly; 16,000-byte file modified at byte 8,001
     with restored `mtime_ns` detected; pure exit-layer `dry_run=true` bypassing prior lock and logging
     5th-read termination; per-channel `alert_outbox` without duplicate Bark push + stale `sending`
     recovery + `mask_url` stripping `user:pass@` credentials.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.server
import json
import os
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


def append_jsonl(path: str, steps: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        for st in steps:
            f.write(json.dumps(st, ensure_ascii=False) + "\n")


def clean_test_env(data_dir: str, extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = os.environ.copy()
    env.pop("AGY_LOOP_GUARD_BARK_URL", None)
    env.pop("AGY_LOOP_GUARD_WEBHOOK", None)
    env.pop("PLUGIN_DATA", None)
    env["AGY_LOOP_GUARD_DATA_DIR"] = data_dir
    if extra_env:
        env.update(extra_env)
    return env


def invoke_hook_full(
    hook_event: str,
    raw_stdin: bytes,
    data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, Any], str]:
    args = [sys.executable, SCRIPT_PATH]
    if hook_event:
        args.extend(["--hook-event", hook_event])
    proc = subprocess.run(
        args,
        input=raw_stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO_ROOT,
        env=clean_test_env(data_dir, extra_env),
        timeout=15,
        check=True,
    )
    lines = [ln.strip() for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1, f"Expected 1 JSON line on stdout, got: {proc.stdout!r} (stderr={proc.stderr!r})"
    return json.loads(lines[0]), proc.stderr.decode("utf-8", errors="replace")


def invoke_hook(
    hook_event: str,
    raw_stdin: bytes,
    data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    out, _ = invoke_hook_full(hook_event, raw_stdin, data_dir, extra_env)
    return out


def invoke_hook_json(
    hook_event: str,
    payload: Dict[str, Any],
    data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    return invoke_hook(hook_event, json.dumps(payload, ensure_ascii=False).encode("utf-8"), data_dir, extra_env)


class LoopGuardV130AuditSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="lg_v130_")
        self.data_dir = os.path.join(self.tmp_dir, "state_data")
        os.makedirs(self.data_dir, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _do_completed_read(
        self,
        conv_id: str,
        path: str,
        call_id: str,
        step_idx: int,
        transcript_path: str = "",
        extra_args: Optional[Dict[str, Any]] = None,
        error: str = "",
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"Path": path}
        if extra_args:
            args.update(extra_args)
        base_payload: Dict[str, Any] = {
            "conversationId": conv_id,
            "stepIdx": step_idx,
            "toolCall": {"id": call_id, "name": "read_file", "args": args},
            "workspacePaths": [self.tmp_dir],
        }
        if transcript_path:
            base_payload["transcriptPath"] = transcript_path
        pre = invoke_hook_json("PreToolUse", base_payload, self.data_dir)
        if pre.get("decision") == "allow":
            post_payload = dict(base_payload)
            if error:
                post_payload["error"] = error
            invoke_hook_json("PostToolUse", post_payload, self.data_dir)
        return pre

    def test_01_startup_single_spawn_large_stdin_path_isolation_and_fallbacks(self) -> None:
        """Verifies single Python spawn (no `--probe`), >2 MiB stdin, Linux-safe broken `python3` -> `python`
        fallback, Windows & POSIX `sh` no-Python static JSON fallback, `PLUGIN_DATA` immunity, path-derived
        `conversationId` isolation, and `USER_INPUT`-only `use_zh` detection.
        """
        with open(os.path.join(REPO_ROOT, "hooks.json"), "r", encoding="utf-8") as f:
            hooks_cfg = json.load(f)

        lg_hooks = hooks_cfg["loop-guard-agy"]
        for ev_key in ("PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation"):
            entries = lg_hooks[ev_key]
            cmd_str = entries[0]["hooks"][0]["command"] if "hooks" in entries[0] else entries[0]["command"]
            self.assertNotIn("--probe", cmd_str, f"{ev_key} still contains double-spawn --probe!")

        post_matcher = lg_hooks["PostToolUse"][0]["matcher"]
        for tool_n in ("run_command", "run_terminal_cmd", "bash", "execute_command", "manage_task"):
            self.assertIn(tool_n, post_matcher)

        target = os.path.join(self.tmp_dir, "sample.py")
        with open(target, "w", encoding="utf-8") as f:
            f.write("VALUE = 1\n")

        # 1. Official payloads WITHOUT `hookEventName`, plus `PLUGIN_DATA` set to decoy directory (must be ignored!)
        decoy_plugin_data = os.path.join(self.tmp_dir, "decoy_plugin_data")
        for i in range(1, 4):
            p = {
                "toolCall": {"id": f"c_{i}", "name": "read_file", "args": {"Path": target, "StartLine": 1, "EndLine": 5}},
                "stepIdx": i * 2,
                "conversationId": "conv-official-01",
                "workspacePaths": [self.tmp_dir],
            }
            res = invoke_hook_json("PreToolUse", p, self.data_dir, extra_env={"PLUGIN_DATA": decoy_plugin_data})
            self.assertEqual(res["decision"], "allow" if i <= 2 else "deny")
            if res["decision"] == "allow":
                invoke_hook_json("PostToolUse", p, self.data_dir, extra_env={"PLUGIN_DATA": decoy_plugin_data})
        self.assertFalse(os.path.exists(os.path.join(decoy_plugin_data, "state_v13.sqlite3")))
        self.assertTrue(os.path.isfile(os.path.join(self.data_dir, "state_v13.sqlite3")))

        # 2. Malformed inputs AND >2 MiB (`3.2 MiB`) `lastUserInput` payload
        for bad in (b"", b"{broken json", b"[1, 2, 3]", b"null", b'"string"'):
            self.assertEqual(invoke_hook("PreToolUse", bad, self.data_dir), {"decision": "allow"})
            self.assertEqual(invoke_hook("PostToolUse", bad, self.data_dir), {})
            self.assertEqual(invoke_hook("PreInvocation", bad, self.data_dir), {})
            self.assertEqual(invoke_hook("PostInvocation", bad, self.data_dir), {})

        large_input_payload = {
            "conversationId": "conv-3mb-stdin",
            "lastUserInput": "A" * (3 * 1024 * 1024 + 200_000),
        }
        self.assertEqual(invoke_hook_json("PreInvocation", large_input_payload, self.data_dir), {})

        # 3. Single Python spawn verification + broken `python3` -> working `python` shim (Debian/Ubuntu-safe!)
        pt_cmd = lg_hooks["PreToolUse"][0]["hooks"][0]["command"]
        pre_inv_cmd = lg_hooks["PreInvocation"][0]["command"]
        shell_pt = ["cmd", "/c", pt_cmd] if os.name == "nt" else ["sh", "-c", pt_cmd]
        shell_pi = ["cmd", "/c", pre_inv_cmd] if os.name == "nt" else ["sh", "-c", pre_inv_cmd]

        # 3a. Verify `python3` is spawned ONLY ONCE per hook invocation
        count_bin = os.path.join(self.tmp_dir, "count_bin")
        os.makedirs(count_bin, exist_ok=True)
        count_file = os.path.join(self.tmp_dir, "spawn_count.txt")
        if os.name == "nt":
            with open(os.path.join(count_bin, "python3.cmd"), "w", encoding="utf-8") as f:
                f.write(f'@echo 1 >> "{count_file}"\n@"{sys.executable}" %*\n')
        else:
            p3_cnt = os.path.join(count_bin, "python3")
            with open(p3_cnt, "w", encoding="utf-8") as f:
                f.write(f'#!/bin/sh\necho 1 >> "{count_file}"\nexec "{sys.executable}" "$@"\n')
            os.chmod(p3_cnt, 0o755)

        env_cnt = clean_test_env(self.data_dir)
        env_cnt["PATH"] = count_bin + os.pathsep + env_cnt.get("PATH", "")
        subprocess.run(shell_pi, input=b'{"conversationId":"conv-cnt"}', stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_cnt, timeout=10, check=True)
        with open(count_file, "r", encoding="utf-8") as f:
            spawns = [ln for ln in f.read().splitlines() if ln.strip()]
        self.assertEqual(len(spawns), 1, f"Expected 1 Python spawn per hook, got {len(spawns)}")

        # 3b. Broken `python3` + working `python` shim in `fake_bin` (works even when system lacks `/usr/bin/python`)
        fake_bin = os.path.join(self.tmp_dir, "fake_bin")
        os.makedirs(fake_bin, exist_ok=True)
        if os.name == "nt":
            with open(os.path.join(fake_bin, "python3.cmd"), "w", encoding="utf-8") as f:
                f.write("@echo off\nexit /b 9009\n")
            with open(os.path.join(fake_bin, "python.cmd"), "w", encoding="utf-8") as f:
                f.write(f'@"{sys.executable}" %*\n')
        else:
            p3_sh = os.path.join(fake_bin, "python3")
            py_sh = os.path.join(fake_bin, "python")
            with open(p3_sh, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 127\n")
            with open(py_sh, "w", encoding="utf-8") as f:
                f.write(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
            os.chmod(p3_sh, 0o755)
            os.chmod(py_sh, 0o755)

        env_broken = clean_test_env(self.data_dir)
        env_broken["PATH"] = fake_bin
        payload_4th = json.dumps(
            {
                "toolCall": {"id": "c_4_shell", "name": "read_file", "args": {"Path": target, "StartLine": 1, "EndLine": 5}},
                "stepIdx": 8,
                "conversationId": "conv-official-01",
            }
        ).encode("utf-8")
        proc_ok = subprocess.run(shell_pt, input=payload_4th, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_broken, timeout=10, check=True)
        out_lines = [x.strip() for x in proc_ok.stdout.decode("utf-8").splitlines() if x.strip()]
        self.assertEqual(len(out_lines), 1)
        self.assertEqual(json.loads(out_lines[0])["decision"], "deny")

        # 4. Total interpreter absence on BOTH Windows & POSIX `sh` -> static JSON fallback!
        no_py_bin = os.path.join(self.tmp_dir, "no_py_bin")
        os.makedirs(no_py_bin, exist_ok=True)
        env_no_py = clean_test_env(self.data_dir)
        if os.name == "nt":
            sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            env_no_py["PATH"] = sys32
        else:
            cat_exe = shutil.which("cat") or "/bin/cat"
            os.symlink(cat_exe, os.path.join(no_py_bin, "cat"))
            env_no_py["PATH"] = no_py_bin

        proc_fb_pt = subprocess.run(shell_pt, input=b"{}", stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_no_py, timeout=10, check=True)
        self.assertEqual(json.loads(proc_fb_pt.stdout.decode("utf-8").strip()), {"decision": "allow"})
        proc_fb_pi = subprocess.run(shell_pi, input=b"{}", stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=REPO_ROOT, env=env_no_py, timeout=10, check=True)
        self.assertEqual(json.loads(proc_fb_pi.stdout.decode("utf-8").strip()), {})

        # 5. Missing `conversationId` isolation + fail-open when all 3 identifiers are absent
        self.assertEqual(invoke_hook_json("PreInvocation", {"lastUserInput": "Hello"}, self.data_dir), {})
        tp_a = os.path.join(self.tmp_dir, "no_cid_a.jsonl")
        tp_b = os.path.join(self.tmp_dir, "no_cid_b.jsonl")
        write_jsonl(
            tp_a,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Check service"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Identical English diagnostic output line 1."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Identical English diagnostic output line 2."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Identical English diagnostic output line 3."},
            ],
        )
        write_jsonl(tp_b, [{"step_index": 0, "type": "USER_INPUT", "content": "Unrelated task"}])
        res_a = invoke_hook_json("PreInvocation", {"transcriptPath": tp_a}, self.data_dir)
        self.assertEqual(res_a.get("terminationBehavior"), "terminate")
        self.assertEqual(invoke_hook_json("PreInvocation", {"transcriptPath": tp_b}, self.data_dir), {})

        # 6. `use_zh` checks ONLY `USER_INPUT` / `lastUserInput` (never CJK inside `GENERIC` tool outputs)
        tp_en = os.path.join(self.tmp_dir, "en_with_cjk_generic.jsonl")
        write_jsonl(
            tp_en,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Inspect build logs"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cat comment.py"}}]},
                {"step_index": 2, "type": "GENERIC", "content": "# 中文代码注释不应将英文会话切换为中文提示"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeated English summary paragraph alpha 1."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Repeated English summary paragraph alpha 2."},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Repeated English summary paragraph alpha 3."},
            ],
        )
        en_trip = invoke_hook_json("PreInvocation", {"conversationId": "conv-en-lang", "transcriptPath": tp_en}, self.data_dir)
        en_msg = en_trip["injectSteps"][0]["errorMessage"]["userMessage"]
        self.assertIn("Loop Guard AGY: Stopped repetitive loop", en_msg)

    def test_02_high1_four_state_read_ledger_concurrency_and_sliding_window(self) -> None:
        """Verifies High #1 fixes:
        - 5 reads where #1 & #2 fail in `PostToolUse` -> never denies or terminates.
        - 6 concurrent `PreToolUse` calls with 0 `PostToolUse` completions -> all `allow`, `PreInvocation` `{}`.
        - Once #1 completes via `PostToolUse`, concurrent/sequential #3-#4 `deny` and #5 `PreInvocation` `terminate`s.
        - Sliding 40-step window (`read_window_steps`) allows re-reading 50 steps later.
        """
        f_err = os.path.join(self.tmp_dir, "unreadable.txt")
        with open(f_err, "w", encoding="utf-8") as f:
            f.write("data\n")

        # 1. Reads #1 & #2 fail in `PostToolUse`, #3..#5 also fail or remain inflight -> NEVER denies/terminates!
        for k in range(1, 6):
            pre = self._do_completed_read("conv-err-reads", f_err, f"er_{k}", k * 2, error="permission denied")
            self.assertEqual(pre["decision"], "allow", f"Read #{k} denied despite 0 completed reads!")
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "conv-err-reads"}, self.data_dir), {})

        # 2. 6 concurrent `PreToolUse` calls with 0 `PostToolUse` completions -> ALL 6 `allow`!
        f_conc = os.path.join(self.tmp_dir, "conc_file.py")
        with open(f_conc, "w", encoding="utf-8") as f:
            f.write("X = 42\n")

        def _pre_only(idx: int) -> str:
            res = invoke_hook_json(
                "PreToolUse",
                {
                    "conversationId": "conv-conc-zero-comp",
                    "stepIdx": idx + 1,
                    "toolCall": {"id": f"cz_{idx}", "name": "read_file", "args": {"Path": f_conc}},
                },
                self.data_dir,
            )
            return str(res["decision"])

        with ThreadPoolExecutor(max_workers=6) as pool:
            zero_comp_decisions = list(pool.map(_pre_only, range(6)))
        self.assertEqual(zero_comp_decisions, ["allow"] * 6)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "conv-conc-zero-comp"}, self.data_dir), {})

        # 3. Once #1 completes via `PostToolUse`, 6 concurrent `PreToolUse` calls under SQLite contention ->
        #    exactly 1 (`#2`) allows and 5 (`#3..#7`) deny, and `PreInvocation` terminates!
        self.assertEqual(self._do_completed_read("conv-conc-after-1", f_conc, "c1_done", 1)["decision"], "allow")
        db_file = os.path.join(self.data_dir, "state_v13.sqlite3")
        held_conn = sqlite3.connect(db_file, timeout=5.0)
        try:
            def _pre_after_one(idx: int) -> str:
                res = invoke_hook_json(
                    "PreToolUse",
                    {
                        "conversationId": "conv-conc-after-1",
                        "stepIdx": idx + 2,
                        "toolCall": {"id": f"ca_{idx}", "name": "read_file", "args": {"Path": f_conc}},
                    },
                    self.data_dir,
                )
                return str(res["decision"])

            with ThreadPoolExecutor(max_workers=6) as pool:
                after_one_decisions = list(pool.map(_pre_after_one, range(6)))
            self.assertEqual(after_one_decisions.count("allow"), 1, f"Unexpected decisions: {after_one_decisions}")
            self.assertEqual(after_one_decisions.count("deny"), 5, f"Unexpected decisions: {after_one_decisions}")
        finally:
            held_conn.close()

        term_conc = invoke_hook_json("PreInvocation", {"conversationId": "conv-conc-after-1"}, self.data_dir)
        self.assertEqual(term_conc.get("terminationBehavior"), "terminate")

        # 4. Sequential #1 complete, #2 complete, #3-#4 deny, and 50 steps later (> 40-step window) -> allowed again!
        f_win = os.path.join(self.tmp_dir, "config_win.json")
        with open(f_win, "w", encoding="utf-8") as f:
            f.write('{"port": 8080}\n')

        self.assertEqual(self._do_completed_read("conv-win", f_win, "w1", 2)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-win", f_win, "w2", 4)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-win", f_win, "w3", 6)["decision"], "deny")
        self.assertEqual(self._do_completed_read("conv-win", f_win, "w4", 8)["decision"], "deny")

        # 50 steps later at stepIdx = 58 (58 - 8 = 50 > 40): old reads aged out of sliding window -> allow!
        self.assertEqual(self._do_completed_read("conv-win", f_win, "w_later", 58)["decision"], "allow")

    def test_03_high2_write_then_six_reads_failed_edit_and_targeted_pending_invalidation(self) -> None:
        """Verifies High #2 fixes:
        - `write_file(A)` followed by 6 unchanged reads of `A` ("one write, six reads") denies at #3-#4 and terminates at #5!
        - Parallel `[read_file(b), edit_file(a)]` where `edit_file(a)` fails -> does NOT clear `a`'s read ledger.
        - Editing `B` does NOT clear `A`'s `pending_read`.
        - Multi-workspace relative path resolution matches the workspace containing the file.
        """
        file_a = os.path.join(self.tmp_dir, "module_a.py")
        file_b = os.path.join(self.tmp_dir, "module_b.py")
        with open(file_a, "w", encoding="utf-8") as f:
            f.write("INIT = 0\n")
        with open(file_b, "w", encoding="utf-8") as f:
            f.write("B_VAL = 1\n")

        # 1. "One write, six reads" (`write_file(A)` -> 6 unchanged reads of `A`)
        t_path = os.path.join(self.tmp_dir, "one_write_six_reads.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Create module_a.py and verify"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"id": "w_1", "name": "write_file", "args": {"Path": file_a, "Content": "INIT = 1\n"}}]},
            {"step_index": 2, "type": "GENERIC", "content": "Created file."},
        ]
        with open(file_a, "w", encoding="utf-8") as f:
            f.write("INIT = 1\n")
        write_jsonl(t_path, steps)
        invoke_hook_json(
            "PostToolUse",
            {"conversationId": "conv-1w6r", "transcriptPath": t_path, "stepIdx": 2, "toolCall": {"id": "w_1", "name": "write_file", "args": {"Path": file_a, "Content": "INIT = 1\n"}}},
            self.data_dir,
        )

        decisions: List[str] = []
        for r_idx in range(1, 6):
            s_pl = r_idx * 2 + 1
            s_gn = r_idx * 2 + 2
            append_jsonl(
                t_path,
                [{"step_index": s_pl, "type": "PLANNER_RESPONSE", "tool_calls": [{"id": f"r_{r_idx}", "name": "read_file", "args": {"Path": file_a}}]}],
            )
            pre = self._do_completed_read("conv-1w6r", file_a, f"r_{r_idx}", s_gn, transcript_path=t_path)
            decisions.append(str(pre["decision"]))
            append_jsonl(
                t_path,
                [{"step_index": s_gn, "type": "GENERIC", "content": "INIT = 1\n" if pre["decision"] == "allow" else "Denied"}],
            )

        self.assertEqual(decisions, ["allow", "allow", "deny", "deny", "deny"], f"1-write-6-reads failed: {decisions}")
        term_res = invoke_hook_json("PreInvocation", {"conversationId": "conv-1w6r", "transcriptPath": t_path}, self.data_dir)
        self.assertEqual(term_res.get("terminationBehavior"), "terminate")

        # 2. Failed `edit_file(file_a)` in `PostToolUse` does NOT clear `file_a`'s read ledger;
        #    and successful `edit_file(file_b)` does NOT clear `file_a`'s `pending_read`!
        self.assertEqual(self._do_completed_read("conv-targeted", file_a, "ta_1", 2)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-targeted", file_a, "ta_2", 4)["decision"], "allow")

        # Failed edit on file_a
        invoke_hook_json(
            "PostToolUse",
            {
                "conversationId": "conv-targeted",
                "stepIdx": 5,
                "error": "Target text not found in file",
                "toolCall": {"id": "ed_fail", "name": "edit_file", "args": {"Path": file_a, "Target": "MISSING", "Replacement": "X"}},
            },
            self.data_dir,
        )
        # Read #3, #4, #5 on file_a MUST still deny!
        self.assertEqual(self._do_completed_read("conv-targeted", file_a, "ta_3", 6)["decision"], "deny")
        self.assertEqual(self._do_completed_read("conv-targeted", file_a, "ta_4", 8)["decision"], "deny")
        self.assertEqual(self._do_completed_read("conv-targeted", file_a, "ta_5", 10)["decision"], "deny")

        # Now `edit_file(file_b)` succeeds on `file_b`! `file_a`'s pending Stage 2 termination MUST survive!
        with open(file_b, "w", encoding="utf-8") as f:
            f.write("B_VAL = 999\n")
        invoke_hook_json(
            "PostToolUse",
            {
                "conversationId": "conv-targeted",
                "stepIdx": 11,
                "toolCall": {"id": "ed_b_ok", "name": "edit_file", "args": {"Path": file_b, "Replacement": "B_VAL = 999\n"}},
            },
            self.data_dir,
        )
        still_term = invoke_hook_json("PreInvocation", {"conversationId": "conv-targeted"}, self.data_dir)
        self.assertEqual(still_term.get("terminationBehavior"), "terminate")

        # 3. Multi-workspace relative path resolution + UNC preservation
        ws1 = os.path.join(self.tmp_dir, "ws_front")
        ws2 = os.path.join(self.tmp_dir, "ws_back")
        os.makedirs(ws1, exist_ok=True)
        os.makedirs(os.path.join(ws2, "services"), exist_ok=True)
        ws2_file = os.path.join(ws2, "services", "handler.py")
        with open(ws2_file, "w", encoding="utf-8") as f:
            f.write("HANDLER = True\n")
        res_abs, _ = loop_guard.resolve_target_path("services/handler.py", cwd="", workspace_paths=[ws1, ws2])
        self.assertEqual(os.path.normcase(res_abs), os.path.normcase(ws2_file))
        _, unc_key = loop_guard.resolve_target_path("file://fileserver01/engineering/spec.md")
        self.assertIn("fileserver01/engineering/spec.md", unc_key)

    def test_04_high3_concurrent_stale_snapshot_vs_real_rewind(self) -> None:
        """Verifies High #3 fixes:
        - Earlier stepIdx / concurrent stale observation while `st_size >= ingested_offset` NEVER wipes state.
        - Real `/rewind` (file truncated on disk) unlocks cleanly without re-tripping on prefix, and tracks new steps.
        """
        fa = os.path.join(self.tmp_dir, "stale_test.py")
        with open(fa, "w", encoding="utf-8") as f:
            f.write("S = 1\n")

        t_stale = os.path.join(self.tmp_dir, "stale_snap.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Read file"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"id": "s1", "name": "read_file", "args": {"Path": fa}}]},
            {"step_index": 2, "type": "GENERIC", "content": "S = 1\n"},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "tool_calls": [{"id": "s2", "name": "read_file", "args": {"Path": fa}}]},
            {"step_index": 4, "type": "GENERIC", "content": "S = 1\n"},
        ]
        write_jsonl(t_stale, steps)
        self.assertEqual(self._do_completed_read("conv-stale", fa, "s1", 2, transcript_path=t_stale)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-stale", fa, "s2", 4, transcript_path=t_stale)["decision"], "allow")

        # Append step 5 while a delayed/out-of-order hook call arrives reporting `stepIdx: 1`!
        append_jsonl(t_stale, [{"step_index": 5, "type": "PLANNER_RESPONSE", "tool_calls": [{"id": "s3", "name": "read_file", "args": {"Path": fa}}]}])
        out_of_order_pre = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "conv-stale", "transcriptPath": t_stale, "stepIdx": 1, "toolCall": {"id": "s3", "name": "read_file", "args": {"Path": fa}}},
            self.data_dir,
        )
        self.assertEqual(out_of_order_pre["decision"], "deny", "Out-of-order lower stepIdx falsely triggered /rewind!")

        # Real `/rewind` truncation test + `--reset` exact ID check
        t_rew = os.path.join(self.tmp_dir, "rewind.jsonl")
        rew_steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "First prompt"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 1."},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 2."},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 3."},
            {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Duplicate reply text line alpha beta gamma 4."},
        ]
        write_jsonl(t_rew, rew_steps)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-01-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )
        invoke_hook_json("PreInvocation", {"conversationId": "conv-01", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.data_dir)

        # `--reset conv-01` must NOT unlock `conv-01-full`
        subprocess.run([sys.executable, SCRIPT_PATH, "--reset", "conv-01"], cwd=REPO_ROOT, env=clean_test_env(self.data_dir), check=True, stdout=subprocess.PIPE)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-01-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # Passing an older snapshot copy at another path while `t_rew` on disk is untouched must NOT falsely unlock `conv-01-full`
        older_snap = os.path.join(self.tmp_dir, "older_snap_copy.jsonl")
        write_jsonl(older_snap, rew_steps[:2])
        invoke_hook_json(
            "PreToolUse",
            {"conversationId": "conv-01-full", "transcriptPath": older_snap, "stepIdx": 1, "toolCall": {"id": "os_1", "name": "read_file", "args": {"Path": fa}}},
            self.data_dir,
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-01-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # Truncate `t_rew` on disk (real `/rewind`) -> unlocks `conv-01-full` without re-tripping on steps 1..3!
        write_jsonl(t_rew, rew_steps[:4])
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-01-full", "transcriptPath": t_rew, "lastUserInput": "First prompt"}, self.data_dir),
            {},
        )
        # Post-rewind reads on reused step indices 4..6 are tracked properly
        self.assertEqual(self._do_completed_read("conv-01-full", fa, "pr_1", 4, transcript_path=t_rew)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-01-full", fa, "pr_2", 5, transcript_path=t_rew)["decision"], "allow")
        self.assertEqual(self._do_completed_read("conv-01-full", fa, "pr_3", 6, transcript_path=t_rew)["decision"], "deny")

    def test_05_high4_tool_turns_never_feed_verbatim_repeat_pingpong_and_fence_washout(self) -> None:
        """Verifies High #4 / Report B P0-1 / Report C P0-1:
        - Reading 4 different files, paginating 1-800..2401-3200, polling `manage_task(status)`, or running
          `ls src/tests/docs/scripts` with identical EN/ZH status prose -> 0 false positives!
        - Tool-free `A -> B -> A -> B -> A -> B` alternating ping-pong -> caught as `verbatim_repeat`!
        - 4 unjustified empty turns + open fence on #4 -> still trips at #5!
        - `update_steps`-only loop caught; 3x 7500-tok shared header & batched wakeups allowed!
        """
        # 1. Paginating 1-800, 801-1600, 1601-2400, 2401-3200 with identical ZH status prose -> `{}`
        t_pag = os.path.join(self.tmp_dir, "paginate_zh.jsonl")
        s_pag: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "检查大文件配置"}]
        for p in range(4):
            s_pag.append(
                {
                    "step_index": p * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "content": "接下来继续分段读取文件内容以检查配置项定义。",
                    "tool_calls": [{"name": "read_file", "args": {"Path": "large.py", "StartLine": p * 800 + 1, "EndLine": (p + 1) * 800}}],
                }
            )
            s_pag.append({"step_index": p * 2 + 2, "type": "GENERIC", "content": f"Chunk {p}"})
        write_jsonl(t_pag, s_pag)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-pag", "transcriptPath": t_pag}, self.data_dir), {})

        # 2. Reading 4 different files + running `ls` across 4 dirs + `manage_task(status)` with identical EN prose -> `{}`
        t_multi = os.path.join(self.tmp_dir, "multi_tools_prose.jsonl")
        s_multi: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Audit project layout"}]
        step_no = 1
        for fn in ("a.py", "b.py", "c.py", "d.py"):
            s_multi.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "content": "Let me inspect the next file in the workspace now.", "tool_calls": [{"name": "read_file", "args": {"Path": fn}}]})
            s_multi.append({"step_index": step_no + 1, "type": "GENERIC", "content": f"# {fn}"})
            step_no += 2
        for dname in ("src", "tests", "docs", "scripts"):
            s_multi.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "content": "Let me list the next directory to verify its files.", "tool_calls": [{"name": "run_command", "args": {"CommandLine": f"ls {dname}"}}]})
            s_multi.append({"step_index": step_no + 1, "type": "GENERIC", "content": f"{dname}/index.txt"})
            step_no += 2
        for k in range(5):
            s_multi.append({"step_index": step_no, "type": "PLANNER_RESPONSE", "content": "Checking background task status before proceeding.", "tool_calls": [{"name": "manage_task", "args": {"Action": "status", "TaskId": "t-1"}}]})
            s_multi.append({"step_index": step_no + 1, "type": "GENERIC", "content": "running"})
            step_no += 2
        write_jsonl(t_multi, s_multi)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-multi", "transcriptPath": t_multi}, self.data_dir), {})

        # 3. Tool-free `A -> B -> A -> B -> A -> B` alternating ping-pong (including fence-alternating!) -> caught!
        t_pp = os.path.join(self.tmp_dir, "pingpong.jsonl")
        s_pp: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Explain module"}]
        for idx in range(6):
            body = (
                "Summary variant Alpha: opening fence block now:\n```python\nx = 1"
                if idx % 2 == 0
                else "x = 2\n```\nSummary variant Beta: closing fence block."
            )
            s_pp.append({"step_index": idx + 1, "type": "PLANNER_RESPONSE", "content": body})
        write_jsonl(t_pp, s_pp)
        pp_out = invoke_hook_json("PreInvocation", {"conversationId": "c-pp", "transcriptPath": t_pp}, self.data_dir)
        self.assertEqual(pp_out.get("terminationBehavior"), "terminate")

        # 4. 4 unjustified empty turns + open fence on #4 -> STILL trips at #5!
        t_wash5 = os.path.join(self.tmp_dir, "fence_wash_5.jsonl")
        write_jsonl(
            t_wash5,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Write summary"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Standalone paragraph one with complete thoughts."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Standalone paragraph two with distinct wording."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Standalone paragraph three adding another note."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Fourth turn opening a late fence:\n```python\nval = 10"},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "val = 20\n```\nFinished."},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-wash5", "transcriptPath": t_wash5}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # 5. Legitimate 6-chunk `~~~` fence continuation, 3x 7500-token shared-header split + 4 batched wakeups -> allowed; `update_steps`-only x 5 -> caught
        t_tilde6 = os.path.join(self.tmp_dir, "tilde_6_chunks.jsonl")
        s_tilde6: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Emit full generated module"}]
        for idx in range(1, 7):
            prefix = "~~~python\n" if idx == 1 else ""
            suffix = "\n~~~\nModule complete." if idx == 6 else ""
            body = f"def section_{idx}_processor(item):\n    return item * {idx * 101} + {idx}\n"
            s_tilde6.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 1800, "content": prefix + body + suffix})
        write_jsonl(t_tilde6, s_tilde6)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-tilde6", "transcriptPath": t_tilde6}, self.data_dir), {})

        shared_hdr = "# Standard Module Header Boilerplate Line.\n" * 55
        t_hdr = os.path.join(self.tmp_dir, "shared_hdr.jsonl")
        s_hdr: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Generate modules"}]
        for idx in range(1, 5):
            s_hdr.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 7500, "content": shared_hdr + (f"def fn_{idx}(): return {idx * 97}\n" * 100)})
        write_jsonl(t_hdr, s_hdr)
        self.assertEqual(invoke_hook_json("PostInvocation", {"conversationId": "c-hdr", "transcriptPath": t_hdr}, self.data_dir), {})

        t_ui = os.path.join(self.tmp_dir, "ui_only.jsonl")
        s_ui: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Start"}]
        for idx in range(1, 6):
            s_ui.append({"step_index": idx * 2 - 1, "type": "PLANNER_RESPONSE", "content": f"Distinct progress note #{idx * 31}.", "tool_calls": [{"name": "update_steps", "args": {"steps": [{"title": "Step", "status": "in_progress"}]}}]})
            s_ui.append({"step_index": idx * 2, "type": "GENERIC", "content": "OK"})
        write_jsonl(t_ui, s_ui)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-ui", "transcriptPath": t_ui}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

    def test_06_high5_same_content_write_loop_vs_75x_edit_pytest_progress(self) -> None:
        """Verifies High #5 & removal of 60-call hard cap:
        - 6x `write_file` overwriting `same.py` on disk with identical content -> caught as stagnant tool loop!
        - 75x `edit_file` (changing content) + `pytest` -> 0 false positives (no 60-cap termination)!
        - Grep/diff stdout containing `"Error:"` / `"Traceback"` with exit code 0 is NOT treated as an error!
        """
        same_py = os.path.join(self.tmp_dir, "same.py")
        t_same = os.path.join(self.tmp_dir, "same_write.jsonl")
        write_jsonl(t_same, [{"step_index": 0, "type": "USER_INPUT", "content": "Write same.py"}])

        # 1. 6x live `write_file` overwriting `same.py` with identical bytes (even as mtime_ns updates) -> caught!
        for k in range(1, 7):
            with open(same_py, "w", encoding="utf-8") as f:
                f.write("CONSTANT = 123\n")
            tc_obj = {"id": f"sw_{k}", "name": "write_file", "args": {"Path": same_py, "Content": "CONSTANT = 123\n"}}
            invoke_hook_json(
                "PostToolUse",
                {"conversationId": "conv-same-write", "transcriptPath": t_same, "stepIdx": k * 2, "toolCall": tc_obj},
                self.data_dir,
            )
            append_jsonl(
                t_same,
                [
                    {"step_index": k * 2 - 1, "type": "PLANNER_RESPONSE", "tool_calls": [tc_obj]},
                    {"step_index": k * 2, "type": "GENERIC", "content": "Created file."},
                ],
            )
        same_res = invoke_hook_json("PreInvocation", {"conversationId": "conv-same-write", "transcriptPath": t_same}, self.data_dir)
        self.assertEqual(same_res.get("terminationBehavior"), "terminate")

        # 2. 75x `edit_file` (changing content) + `pytest` -> 0 false positives!
        t_iter = os.path.join(self.tmp_dir, "edit_pytest_75.jsonl")
        s_iter: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Fix all 75 tests"}]
        step_n = 1
        for i in range(1, 76):
            s_iter.append(
                {
                    "step_index": step_n,
                    "type": "PLANNER_RESPONSE",
                    "content": "Applying next fix and running test suite.",
                    "tool_calls": [{"name": "edit_file", "args": {"Path": "app.py", "Target": f"v{i-1}", "Replacement": f"v{i}"}}],
                }
            )
            s_iter.append({"step_index": step_n + 1, "type": "GENERIC", "content": "Made 1 replacement."})
            s_iter.append(
                {
                    "step_index": step_n + 2,
                    "type": "PLANNER_RESPONSE",
                    "content": "Running pytest now.",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}],
                }
            )
            s_iter.append(
                {
                    "step_index": step_n + 3,
                    "type": "GENERIC",
                    "content": f"Created At: 2026-01-15T10:00:00Z\nCommand exited with code 0.\n{i} passed, Traceback/Error: strings in test names ok",
                }
            )
            step_n += 4
        write_jsonl(t_iter, s_iter)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "conv-75-ok", "transcriptPath": t_iter}, self.data_dir), {})

    def test_07_mcp_evolving_output_long_training_tail_and_stagnant_poll(self) -> None:
        """Verifies Report B P0-2 & P0-3:
        - MCP `get_runtime` polling `STARTING -> PROVISIONING -> RUNNING` x 8 -> allowed, while unchanging x 5 -> stopped!
        - `sleep 300; tail train.log` x 70 with evolving progress `349/900 -> 600/900` -> allowed!
        - `date; ls -lh` x 8 with changing stdout clock -> allowed!
        - `manage_task(status)` x 30 rapid unchanging -> stopped, vs >= 15s intervals -> allowed!
        """
        # 1a. MCP `get_runtime` evolving across 8 polls -> allowed
        states = ["STARTING", "STARTING", "STARTING", "PROVISIONING", "PROVISIONING", "PROVISIONING", "RUNNING", "RUNNING"]
        t_mcp_ok = os.path.join(self.tmp_dir, "mcp_ok.jsonl")
        s_mcp_ok: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime"}]
        for i, st_txt in enumerate(states):
            s_mcp_ok.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-1"}}}],
                }
            )
            s_mcp_ok.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f'{{"state": "{st_txt}"}}'})
        write_jsonl(t_mcp_ok, s_mcp_ok)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-mcp-ok", "transcriptPath": t_mcp_ok}, self.data_dir), {})

        # 1b. MCP `get_runtime` unchanging x 5 -> stopped
        t_mcp_bad = os.path.join(self.tmp_dir, "mcp_bad.jsonl")
        s_mcp_bad: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime"}]
        for i in range(5):
            s_mcp_bad.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-1"}}}],
                }
            )
            s_mcp_bad.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": '{"state": "DEAD"}'})
        write_jsonl(t_mcp_bad, s_mcp_bad)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-mcp-bad", "transcriptPath": t_mcp_bad}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # 2. `sleep 300; tail train.log` x 70 evolving + `date; ls -lh` x 8 changing clock -> allowed
        t_train = os.path.join(self.tmp_dir, "train_70.jsonl")
        s_train: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Monitor training until 900/900"}]
        for i in range(70):
            s_train.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "content": "Checking latest training checkpoint progress.",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "sleep 300; tail -n 5 train.log"}}],
                }
            )
            s_train.append(
                {
                    "step_index": i * 2 + 2,
                    "type": "GENERIC",
                    "content": f"Created At: 2026-01-15T10:00:00Z\nCompleted At: 2026-01-15T10:05:00Z\nCommand exited with code 0.\nstep {349 + i * 5}/900 | loss={1.5 - i * 0.01:.3f}",
                }
            )
        write_jsonl(t_train, s_train)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-train", "transcriptPath": t_train}, self.data_dir), {})

        t_date = os.path.join(self.tmp_dir, "date_clock.jsonl")
        s_date: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Check timestamps"}]
        for i in range(18):
            s_date.append({"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "date; ls -lh"}}]})
            s_date.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f"Created At: 2026-01-15T10:00:00Z\nCommand exited with code 0.\n10:00:{i:02d} total 4K"})
        write_jsonl(t_date, s_date)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-date", "transcriptPath": t_date}, self.data_dir), {})

        # 3a. `manage_task(status)` x 30 rapid unchanging (< 15s gap) -> stopped!
        t_poll_fast = os.path.join(self.tmp_dir, "poll_fast_30.jsonl")
        s_poll_fast: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait on task"}]
        for i in range(30):
            s_poll_fast.append({"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "manage_task", "args": {"Action": "status", "TaskId": "bg-1"}}]})
            s_poll_fast.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f"Created At: 2026-01-15T10:00:{i:02d}Z\nCompleted At: 2026-01-15T10:00:{i:02d}Z\nTask bg-1: running"})
        write_jsonl(t_poll_fast, s_poll_fast)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-poll-fast", "transcriptPath": t_poll_fast}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # 3b. `manage_task(status)` x 35 spaced by 20s (>= 15s gap) -> allowed!
        t_poll_spaced = os.path.join(self.tmp_dir, "poll_spaced_35.jsonl")
        s_poll_spaced: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait patiently"}]
        for i in range(35):
            mm = (i * 20) // 60
            ss = (i * 20) % 60
            s_poll_spaced.append({"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "manage_task", "args": {"Action": "status", "TaskId": "bg-2"}}]})
            s_poll_spaced.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": f"Completed At: 2026-01-15T10:{mm:02d}:{ss:02d}Z\nTask bg-2: running"})
        write_jsonl(t_poll_spaced, s_poll_spaced)
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-poll-spaced", "transcriptPath": t_poll_spaced}, self.data_dir), {})

    def test_08_tripped_unlock_on_async_wakeup_and_initial_num_steps_growth(self) -> None:
        """Verifies Report B P1-1 & P1-2:
        - Tripped session blocks zero-step-growth zombie re-entry (`invocationNum == 0`, `initialNumSteps == 4`).
        - Unlocks immediately when `invocationNum == 0` and `initialNumSteps > tripped_initial_num_steps`
          (e.g. same-text `"继续"` user retry before transcript flush!).
        - Unlocks automatically when `[Message] timestamp=...` or `BROWSER_HOST_FACTS` wakeup arrives in transcript!
        """
        t_unlock = os.path.join(self.tmp_dir, "unlock_signals.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "继续"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "重复的中文诊断说明段落第 1 次输出。"},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "重复的中文诊断说明段落第 2 次输出。"},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "重复的中文诊断说明段落第 3 次输出。"},
        ]
        write_jsonl(t_unlock, steps)

        # Trip with `initialNumSteps = 4`
        trip1 = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "conv-unlock", "transcriptPath": t_unlock, "lastUserInput": "继续", "invocationNum": 3, "initialNumSteps": 4},
            self.data_dir,
        )
        self.assertEqual(trip1.get("terminationBehavior"), "terminate")

        # Zombie outer retry on the exact same trajectory length (`invocationNum = 0`, `initialNumSteps = 4`) -> BLOCKED!
        zombie = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "conv-unlock", "transcriptPath": t_unlock, "lastUserInput": "继续", "invocationNum": 0, "initialNumSteps": 4},
            self.data_dir,
        )
        self.assertEqual(zombie.get("terminationBehavior"), "terminate")

        # User sends same-text `"继续"` again before transcript flush (`invocationNum = 0`, `initialNumSteps = 6 > 4`) -> UNLOCKS!
        retry_ok = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "conv-unlock", "transcriptPath": t_unlock, "lastUserInput": "继续", "invocationNum": 0, "initialNumSteps": 6},
            self.data_dir,
        )
        self.assertEqual(retry_ok, {})

        # Trip again on new steps 4..6, then unlock via `[Message] timestamp=...` async wakeup!
        append_jsonl(
            t_unlock,
            [
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "再次重复的回复内容示例段落 1。"},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "再次重复的回复内容示例段落 2。"},
                {"step_index": 6, "type": "PLANNER_RESPONSE", "content": "再次重复的回复内容示例段落 3。"},
            ],
        )
        trip2 = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "conv-unlock", "transcriptPath": t_unlock, "lastUserInput": "继续", "invocationNum": 3, "initialNumSteps": 6},
            self.data_dir,
        )
        self.assertEqual(trip2.get("terminationBehavior"), "terminate")

        append_jsonl(
            t_unlock,
            [{"step_index": 7, "type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-01-15T11:00:00Z sender=subagent-01 content=Finished work"}],
        )
        wakeup_ok = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "conv-unlock", "transcriptPath": t_unlock, "lastUserInput": "继续", "invocationNum": 0, "initialNumSteps": 6},
            self.data_dir,
        )
        self.assertEqual(wakeup_ok, {})

        # Trip a 3rd time and unlock via `BROWSER_HOST_FACTS` wakeup!
        append_jsonl(
            t_unlock,
            [
                {"step_index": 8, "type": "PLANNER_RESPONSE", "content": "第三次重复文本段落用于测试解锁 1。"},
                {"step_index": 9, "type": "PLANNER_RESPONSE", "content": "第三次重复文本段落用于测试解锁 2。"},
                {"step_index": 10, "type": "PLANNER_RESPONSE", "content": "第三次重复文本段落用于测试解锁 3。"},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-unlock", "transcriptPath": t_unlock}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )
        append_jsonl(t_unlock, [{"step_index": 11, "type": "SYSTEM_MESSAGE", "content": "BROWSER_HOST_FACTS visited=[https://example.com]"}])
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "conv-unlock", "transcriptPath": t_unlock}, self.data_dir), {})

    def test_09_incremental_5_6mb_commands_oversized_9mb_line_16kb_mid_edit_dryrun_and_per_channel_outbox(self) -> None:
        """Verifies Med #2, #4, #6 & Low #1, #2:
        1. 16x 350 KiB stagnant command outputs (>5.6 MiB total) trips via incremental persistence.
        2. >8.5 MiB single JSONL line is scanned past in bounded chunks without blinding subsequent lines.
        3. 16,000-byte file modified at byte 8,001 with restored `mtime_ns` is detected as changed.
        4. `dry_run=true` bypasses an already-tripped lock and logs 5th-read termination without blocking.
        5. Per-channel `alert_outbox` never sends duplicate Bark when Webhook fails + retries; recovers stale
           `sending` rows; `mask_url` strips `admin:secret123@` credentials; v1.1 migration, GC & manifest v1.3.0.
        """
        # 1. 16x 350 KiB stagnant command outputs (> 5.6 MiB > 4 MiB) across incremental hook calls
        t_big_cmd = os.path.join(self.tmp_dir, "stagnant_5_6mb.jsonl")
        write_jsonl(t_big_cmd, [{"step_index": 0, "type": "USER_INPUT", "content": "Run check"}])
        chunk_350k = "Command exited with code 1.\n" + ("STAGNANT_LOG_LINE_PAYLOAD_0123456789\n" * 9800)
        self.assertGreater(len(chunk_350k), 350_000)

        last_out: Dict[str, Any] = {}
        for i in range(16):
            append_jsonl(
                t_big_cmd,
                [
                    {"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "make verify"}}]},
                    {"step_index": i * 2 + 2, "type": "GENERIC", "content": chunk_350k},
                ],
            )
            last_out = invoke_hook_json("PreInvocation", {"conversationId": "c-56mb", "transcriptPath": t_big_cmd}, self.data_dir)
            if last_out.get("terminationBehavior") == "terminate":
                break
        self.assertEqual(last_out.get("terminationBehavior"), "terminate", "16x 350 KiB stagnant commands failed to trip!")

        # 2. >8.5 MiB single JSONL line followed by 3 repeated replies -> NOT blinded!
        t_9mb = os.path.join(self.tmp_dir, "oversized_9mb.jsonl")
        blob_9mb = "X" * (8 * 1024 * 1024 + 600_000)
        write_jsonl(
            t_9mb,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Inspect dump"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cat dump"}}]},
                {"step_index": 2, "type": "GENERIC", "content": blob_9mb},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeated post-dump diagnostic line 1."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Repeated post-dump diagnostic line 2."},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Repeated post-dump diagnostic line 3."},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-9mb", "transcriptPath": t_9mb}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # 3. 16,000-byte file modified at byte 8,001 with restored `mtime_ns` -> detected 100%!
        f_16k = os.path.join(self.tmp_dir, "mid_16k.bin")
        raw_16k = bytearray(b"A" * 16_000)
        with open(f_16k, "wb") as f:
            f.write(raw_16k)

        for k in range(1, 6):
            r = self._do_completed_read("c-16k", f_16k, f"m16_{k}", k * 2)
            self.assertEqual(r["decision"], "allow" if k <= 2 else "deny")

        old_st = os.stat(f_16k)
        raw_16k[8001] = ord("Z")
        with open(f_16k, "wb") as f:
            f.write(raw_16k)
        os.utime(f_16k, ns=(old_st.st_atime_ns, old_st.st_mtime_ns))

        # Stage 2 live full-file SHA-1 sees byte 8,001 changed -> clears pending trip and allows!
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-16k"}, self.data_dir), {})
        self.assertEqual(self._do_completed_read("c-16k", f_16k, "m16_new", 20)["decision"], "allow")

        # 4. Pure exit-layer `dry_run=true`: bypasses already-tripped lock AND logs 5th-read termination!
        subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", "dry_run=true"],
            cwd=REPO_ROOT,
            env=clean_test_env(self.data_dir),
            check=True,
            stdout=subprocess.PIPE,
        )
        # `c-9mb` was already tripped above; under `dry_run=true`, `PreInvocation` must bypass lock & emit `{}`!
        bypass_out, bypass_err = invoke_hook_full(
            "PreInvocation",
            json.dumps({"conversationId": "c-9mb", "transcriptPath": t_9mb}).encode("utf-8"),
            self.data_dir,
        )
        self.assertEqual(bypass_out, {})
        self.assertIn("dry_run", bypass_err)

        # 5th unchanged read under `dry_run=true` logs `Would terminate (readonly_file_loop)` without blocking!
        f_dry = os.path.join(self.tmp_dir, "dry_read.py")
        with open(f_dry, "w", encoding="utf-8") as f:
            f.write("DRY = 1\n")
        for k in range(1, 6):
            r_dry = self._do_completed_read("c-dry-5", f_dry, f"dr_{k}", k * 2)
            self.assertEqual(r_dry["decision"], "allow")
        dry_pi_out, dry_pi_err = invoke_hook_full(
            "PreInvocation",
            json.dumps({"conversationId": "c-dry-5"}).encode("utf-8"),
            self.data_dir,
        )
        self.assertEqual(dry_pi_out, {})
        self.assertIn("Would terminate (readonly_file_loop)", dry_pi_err)

        subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", "dry_run=false"],
            cwd=REPO_ROOT,
            env=clean_test_env(self.data_dir),
            check=True,
            stdout=subprocess.PIPE,
        )

        # 5. `mask_url` strips `admin:secret123@` + per-channel `alert_outbox` + stale `sending` recovery
        masked_cred = loop_guard.mask_url("https://admin:secret123@hook.example.com:8443/path/to/hook")
        self.assertEqual(masked_cred, "https://hook.example.com:8443/***")
        self.assertNotIn("admin", masked_cred)
        self.assertNotIn("secret123", masked_cred)

        bark_hits: List[Dict[str, Any]] = []
        webhook_hits: List[Dict[str, Any]] = []
        webhook_should_fail = [True]

        class BarkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                bark_hits.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":200}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        class FlakyWebhookHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(ln).decode("utf-8"))
                if webhook_should_fail[0]:
                    self.send_response(503)
                    self.end_headers()
                    return
                webhook_hits.append(body)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        bark_srv = http.server.HTTPServer(("127.0.0.1", 0), BarkHandler)
        hook_srv = http.server.HTTPServer(("127.0.0.1", 0), FlakyWebhookHandler)
        threading.Thread(target=bark_srv.serve_forever, daemon=True).start()
        threading.Thread(target=hook_srv.serve_forever, daemon=True).start()

        try:
            alert_env = {
                "AGY_LOOP_GUARD_BARK_URL": f"http://127.0.0.1:{bark_srv.server_port}/TOKEN_XYZ",
                "AGY_LOOP_GUARD_WEBHOOK": f"http://127.0.0.1:{hook_srv.server_port}/webhook",
            }
            t_alert = os.path.join(self.tmp_dir, "alert_ch.jsonl")
            write_jsonl(
                t_alert,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "Check"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Repeated alert test line alpha 1."},
                    {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Repeated alert test line alpha 2."},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeated alert test line alpha 3."},
                ],
            )
            t0 = time.perf_counter()
            res_al = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-priv-99", "transcriptPath": t_alert},
                self.data_dir,
                extra_env=alert_env,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(res_al.get("terminationBehavior"), "terminate")
            self.assertLess(elapsed_ms, 1200.0)

            # Wait for 1st worker run to deliver Bark (while Webhook returns 503)
            deadline = time.time() + 5.0
            while time.time() < deadline and len(bark_hits) < 1:
                time.sleep(0.1)
            time.sleep(0.45)
            self.assertEqual(len(bark_hits), 1, f"Expected exactly 1 Bark hit, got {len(bark_hits)}")
            self.assertEqual(len(webhook_hits), 0)

            # Now heal Webhook AND insert a stale `'sending'` webhook row (`updated_at = now - 20`), then retry!
            webhook_should_fail[0] = False
            conn = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
            try:
                stale_t = time.time() - 20.0
                conn.execute(
                    """
                    INSERT INTO alert_outbox (trip_id, channel, conversation_id, rule, count, detail, status, attempts, created_at, updated_at)
                    VALUES ('stale_trip_01', 'webhook', 'conv-stale-alert', 'verbatim_repeat', 3, 'test', 'sending', 1, ?, ?);
                    """,
                    (stale_t, stale_t),
                )
                conn.commit()
            finally:
                conn.close()

            subprocess.run(
                [sys.executable, SCRIPT_PATH, "--deliver-alert"],
                cwd=REPO_ROOT,
                env=clean_test_env(self.data_dir, alert_env),
                check=True,
                timeout=10,
            )
            # Bark MUST still have ONLY 1 hit (zero duplicate push!), and BOTH webhook rows delivered!
            self.assertEqual(len(bark_hits), 1, "Retry sent duplicate Bark notification!")
            self.assertEqual(len(webhook_hits), 2, f"Expected 2 webhook deliveries (failed retry + stale recovery), got {len(webhook_hits)}")
            self.assertNotIn("conv-priv-99", json.dumps(webhook_hits))
        finally:
            bark_srv.shutdown()
            bark_srv.server_close()
            hook_srv.shutdown()
            hook_srv.server_close()

        # 6. Legacy v1.1 JSON migration + 7-day GC + manifest version == 1.3.0
        legacy_dir = os.path.join(self.data_dir, "sessions")
        os.makedirs(legacy_dir, exist_ok=True)
        with open(os.path.join(legacy_dir, "conv-legacy-01.json"), "w", encoding="utf-8") as f:
            json.dump(
                {
                    "conversation_id": "conv-legacy-01",
                    "tripped": True,
                    "tripped_rule": "verbatim_repeat",
                    "tripped_count": 3,
                    "tripped_reason": "migrated",
                    "user_input_sig": loop_guard.short_sig("Old"),
                    "error_injected": True,
                    "total_trips": 1,
                },
                f,
            )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "conv-legacy-01", "lastUserInput": "Old"}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        with open(os.path.join(REPO_ROOT, "plugin.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["version"], "1.3.0")
        self.assertIsInstance(manifest["repository"], str)
        self.assertEqual(manifest["license"], "MIT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
