#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive offline adversarial & regression suite for Loop Guard AGY (`v1.3.4`).

Covers all v1.2.0, v1.3.0, v1.3.1, v1.3.2, v1.3.3, and v1.3.4 audit & adversarial regression vectors:
  1. Single-spawn `hooks.json` (no `--probe`), >2 MiB `lastUserInput`, broken `python3` -> `python`
     shim fallback (Debian/Ubuntu-safe), POSIX (`sh`/`cat` isolated `PATH`) & Windows no-Python static
     JSON fallback, unified `AGY_LOOP_GUARD_DATA_DIR` (ignoring `PLUGIN_DATA`), missing `conversationId`
     path isolation & fail-open, and `USER_INPUT`-only `use_zh` detection.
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
 10. v1.3.1 GPT & Secondary Audit Regressions: no-ID failed reads (transcript-before-`PostToolUse.error`,
     out-of-order & duplicate error safety); interleaved `list_dir` + `read_file(new_file)` x 6 vs same-file;
     unobservable `PostToolUse` output vs explicit empty `""`; UTF-8 BOM `config.json` & corrupted config
     fail-open/repair; `/rewind` + fast regrowth past `ingested_offset`; single reset when transcript &
     `lastUserInput` arrive together; zero `raw_tc` source bloat in `detector_state_json`; 300 KB single
     Line 1 modified at byte 101 with restored `mtime_ns`; large thresholds (`65` / `18`); 6-chunk unclosed
     code fence with ~84% odd/even boilerplate; no-`stepIdx` read aging/edit invalidation & `>8.5 MiB`
     `"content"`-first JSONL line with `"step_index"` at tail.
 11. v1.3.2 Tiered Enforcement, Explicit-Wait Time Awareness, Wakeup Loops, Cooldown & Wide FIFO:
     out-of-the-box `enforce_rules` tiering (`empty_continuation,verbatim_repeat,readonly_file_loop` hard-stop
     vs `identical_tool_spin` observe-only); explicit-wait awareness (`gh run view -> sleep 60`, `sleep 120`
     with `max_wait_seconds` cap, timer/blocking `PENDING` checks) vs slow-thinking model negative tests;
     agent-to-agent fuzzy ping-pong `wakeup_loop` + non-auto-unlock vs `>= 60s` scheduled timer observe-only
     & real `BROWSER_HOST_FACTS`; 300s per-session alert cooldown; denied read no-ID non-penetration & wide
     parallel FIFO `PostToolUse` consumption.
 12. v1.3.3 Observe-Never-Masks-Enforced Priority, Hard-Stop Alert Escalation & P2 Wait Ratio:
     default-tier observe-only `identical_tool_spin` never masking Stage 2 `readonly_file_loop` hard-stop
     + hard-stop Bark alert escalation inside 300s observe cooldown; intra-`evaluate_detector_state`
     candidate priority (`enforce_rules="wakeup_loop"` prioritizing `wakeup_loop` over 31x `manage_task`
     observe candidate); P2 wait ratio (`wait_calls * 2 >= streak`) tripping Call #5 after a single fluke
     35s wait followed by 4x 1s fast calls.
 13. v1.3.4 Step-by-Step Hook Replay, Background Task Wakeup Loops, POSIX vs Windows `timeout`,
     Single Long-Call (`streak == 1`) Immunity, `max_wait_calls` Cap, Truncated Output Step Normalization,
     Silent-by-Default Observe (`alert_on_observe=False`) & `"Observed"` Payloads, Paired `BROWSER_HOST_FACTS`
     Credit Coalescing, Bounded Progress (`"Finished module k of 10"`) & `/btw` Unlock, and `CONFIG_BOUNDS`
     Min/Max CLI Validation.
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
    env.pop("AGY_LOOP_GUARD_ENFORCE_RULES", None)
    env.pop("AGY_LOOP_GUARD_ALERT_ON_OBSERVE", None)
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

    def _set_config(self, kv: str, extra_env: Optional[Dict[str, str]] = None) -> None:
        subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", kv],
            cwd=REPO_ROOT,
            env=clean_test_env(self.data_dir, extra_env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=True,
        )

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

        def _link_or_copy(src: str, dst: str) -> None:
            try:
                os.symlink(src, dst)
            except OSError:
                shutil.copy2(src, dst)

        if os.name == "nt":
            sh_exe = ""
            cat_exe = ""
            shell_pt = ["cmd", "/c", pt_cmd]
            shell_pi = ["cmd", "/c", pre_inv_cmd]
        else:
            sh_exe = shutil.which("sh") or "/bin/sh"
            cat_exe = shutil.which("cat") or "/bin/cat"
            shell_pt = [sh_exe, "-c", pt_cmd]
            shell_pi = [sh_exe, "-c", pre_inv_cmd]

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
            _link_or_copy(sh_exe, os.path.join(fake_bin, "sh"))
            _link_or_copy(cat_exe, os.path.join(fake_bin, "cat"))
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
            _link_or_copy(sh_exe, os.path.join(no_py_bin, "sh"))
            _link_or_copy(cat_exe, os.path.join(no_py_bin, "cat"))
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
        self._set_config("enforce_rules=all")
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
        self._set_config("enforce_rules=all")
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
           `sending` rows; `mask_url` strips `admin:secret123@` credentials; v1.1 migration, GC & manifest v1.3.4.
        """
        self._set_config("enforce_rules=all")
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

        # 6. Legacy v1.1 JSON migration + 7-day GC + manifest version == 1.3.4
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
        self.assertEqual(manifest["version"], "1.3.4")
        self.assertIsInstance(manifest["repository"], str)
        self.assertEqual(manifest["license"], "MIT")

    def test_10_v131_gpt_and_secondary_audit_regressions(self) -> None:
        """End-to-end verification of all 11 `v1.3.1` GPT & secondary audit regression vectors:
        (a) GPT High #1: No-ID failed reads + transcript-before-`PostToolUse.error` + out-of-order + duplicate error safety.
        (b) GPT High #2: Interleaved `list_dir` -> `read_file(new_file)` x 6 allowed vs same unchanged file stopped.
        (c) GPT High #3: Unobservable `PostToolUse` output (`{}`) vs confirmed empty `"output": ""` (`identical_tool_spin`).
        (d) GPT High #4: UTF-8 BOM `config.json` `{"enabled": false}` + corrupted `config.json` fail-open & `--set` repair.
        (e) GPT Med #1: `/rewind` + fast regrowth past old `ingested_offset` unlocks old trip and catches new loop.
        (f) GPT Med #2: Single reset per new `USER_INPUT` when transcript & `lastUserInput` arrive together.
        (g) GPT Med #3: Zero `raw_tc` source-code bloat (`< 16 KiB`, no secret marker) in `detector_state_json`.
        (h) GPT Med #4: 300 KB single Line 1 modified at byte 101 with restored `mtime_ns` detected as changed.
        (i) GPT Med #5: Large configured thresholds (`max_identical_command_calls=65` & `max_similar_replies=18`).
        (j) Secondary Audit P1-2: 6-chunk unclosed code fence with ~84% odd/even template boilerplate allowed.
        (k) Secondary Audit P2-1 & P2-2a: No-`stepIdx` read aging / transcript-edit clearing + `>8.5 MiB` `"content"`-first line.
        """
        self._set_config("enforce_rules=all")
        # ------------------------------------------------------------------
        # (a) GPT High #1: No-ID failed reads + transcript-before-PostToolUse.error
        #     + out-of-order + duplicate error delivery
        # ------------------------------------------------------------------
        f_no_id = os.path.join(self.tmp_dir, "no_id_restricted.txt")
        with open(f_no_id, "w", encoding="utf-8") as f:
            f.write("secret payload\n")

        t_noid = os.path.join(self.tmp_dir, "no_id_failed_reads.jsonl")
        write_jsonl(t_noid, [{"step_index": 0, "type": "USER_INPUT", "content": "Inspect restricted file"}])
        noid_tc = {"name": "read_file", "args": {"Path": f_no_id}}

        # Attempt #1 (no toolCall.id): PreToolUse -> append ambiguous GENERIC text & ingest -> PostToolUse.error
        pre_a1 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "c-noid-err", "transcriptPath": t_noid, "stepIdx": 1, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        self.assertEqual(pre_a1["decision"], "allow")
        append_jsonl(
            t_noid,
            [
                {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [noid_tc]},
                {"step_index": 2, "type": "GENERIC", "content": "Error reading target"},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-noid-err", "transcriptPath": t_noid, "workspacePaths": [self.tmp_dir]}, self.data_dir),
            {},
        )
        invoke_hook_json(
            "PostToolUse",
            {
                "conversationId": "c-noid-err",
                "transcriptPath": t_noid,
                "stepIdx": 2,
                "error": "permission denied",
                "toolCall": noid_tc,
                "workspacePaths": [self.tmp_dir],
            },
            self.data_dir,
        )

        # Attempt #2 (no toolCall.id): PreToolUse -> append real host error format & ingest -> PostToolUse.error
        pre_a2 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "c-noid-err", "transcriptPath": t_noid, "stepIdx": 3, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        self.assertEqual(pre_a2["decision"], "allow")
        append_jsonl(
            t_noid,
            [
                {"step_index": 3, "type": "PLANNER_RESPONSE", "tool_calls": [noid_tc]},
                {
                    "step_index": 4,
                    "type": "GENERIC",
                    "content": "Created At: 2026-01-15T10:00:00Z\nEncountered error in step execution: permission denied",
                },
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-noid-err", "transcriptPath": t_noid, "workspacePaths": [self.tmp_dir]}, self.data_dir),
            {},
        )
        invoke_hook_json(
            "PostToolUse",
            {
                "conversationId": "c-noid-err",
                "transcriptPath": t_noid,
                "stepIdx": 4,
                "error": "permission denied",
                "toolCall": noid_tc,
                "workspacePaths": [self.tmp_dir],
            },
            self.data_dir,
        )

        # Attempts #3 & #4 (no toolCall.id) with out-of-order PostToolUse.error delivery + Attempt #5
        pre_a3 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "c-noid-err", "transcriptPath": t_noid, "stepIdx": 5, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        pre_a4 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "c-noid-err", "transcriptPath": t_noid, "stepIdx": 7, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        self.assertEqual(pre_a3["decision"], "allow")
        self.assertEqual(pre_a4["decision"], "allow")
        # Deliver #4 error BEFORE #3 error
        for err_sidx in (7, 5):
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "c-noid-err",
                    "transcriptPath": t_noid,
                    "stepIdx": err_sidx,
                    "error": "permission denied",
                    "toolCall": noid_tc,
                    "workspacePaths": [self.tmp_dir],
                },
                self.data_dir,
            )

        pre_a5 = invoke_hook_json(
            "PreToolUse",
            {"conversationId": "c-noid-err", "transcriptPath": t_noid, "stepIdx": 9, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        self.assertEqual(pre_a5["decision"], "allow")
        invoke_hook_json(
            "PostToolUse",
            {
                "conversationId": "c-noid-err",
                "transcriptPath": t_noid,
                "stepIdx": 9,
                "error": "permission denied",
                "toolCall": noid_tc,
                "workspacePaths": [self.tmp_dir],
            },
            self.data_dir,
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-noid-err", "transcriptPath": t_noid, "workspacePaths": [self.tmp_dir]}, self.data_dir),
            {},
        )

        # a.2: Duplicate PostToolUse.error without id must NOT corrupt an earlier genuinely completed read
        # #1 PreToolUse + PostToolUse ok -> auth_done = 1
        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-noid-dup", "stepIdx": 1, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )["decision"],
            "allow",
        )
        invoke_hook_json(
            "PostToolUse",
            {"conversationId": "c-noid-dup", "stepIdx": 1, "output": "secret payload\n", "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        # #2 PreToolUse + duplicate PostToolUse.error x 2
        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-noid-dup", "stepIdx": 3, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )["decision"],
            "allow",
        )
        for _ in range(2):
            invoke_hook_json(
                "PostToolUse",
                {"conversationId": "c-noid-dup", "stepIdx": 3, "error": "permission denied", "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )
        # #3 PreToolUse + PostToolUse ok -> auth_done = 2
        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-noid-dup", "stepIdx": 5, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )["decision"],
            "allow",
        )
        invoke_hook_json(
            "PostToolUse",
            {"conversationId": "c-noid-dup", "stepIdx": 5, "output": "secret payload\n", "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
            self.data_dir,
        )
        # #4 PreToolUse must return "deny" because #1 and #3 genuinely completed!
        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-noid-dup", "stepIdx": 7, "toolCall": noid_tc, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )["decision"],
            "deny",
        )

        # ------------------------------------------------------------------
        # (b) GPT High #2: Interleaved list_dir -> read_file(new_file) x 6
        #     (pure transcript AND live hooks) vs same unchanged file
        # ------------------------------------------------------------------
        diff_files: List[str] = []
        for i in range(6):
            fp = os.path.join(self.tmp_dir, f"f_{i}.py")
            with open(fp, "w", encoding="utf-8") as f:
                f.write(f"VAL = {i}\n")
            diff_files.append(fp)
        dir_listing = "\n".join(f"f_{i}.py" for i in range(6))
        ld_tc = {"name": "list_dir", "args": {"DirectoryPath": self.tmp_dir}}

        # b.1: Pure transcript replay via PreInvocation (6 different files) -> {}
        t_ld_pure = os.path.join(self.tmp_dir, "ld_read_6_diff_pure.jsonl")
        s_ld_pure: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Survey directory files"}]
        s_idx = 1
        for i, fp in enumerate(diff_files):
            s_ld_pure.append({"step_index": s_idx, "type": "PLANNER_RESPONSE", "tool_calls": [ld_tc]})
            s_ld_pure.append({"step_index": s_idx + 1, "type": "GENERIC", "content": dir_listing})
            s_ld_pure.append({"step_index": s_idx + 2, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": fp}}]})
            s_ld_pure.append({"step_index": s_idx + 3, "type": "GENERIC", "content": f"VAL = {i}\n"})
            s_idx += 4
        write_jsonl(t_ld_pure, s_ld_pure)
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-ld-pure-ok", "transcriptPath": t_ld_pure, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            ),
            {},
        )

        # b.2: Live PreToolUse/PostToolUse hooks + transcript (6 different files) -> {}
        t_ld_live = os.path.join(self.tmp_dir, "ld_read_6_diff_live.jsonl")
        write_jsonl(t_ld_live, [{"step_index": 0, "type": "USER_INPUT", "content": "Survey directory files live"}])
        s_idx = 1
        for i, fp in enumerate(diff_files):
            ld_call = {"id": f"ld_{i}", "name": "list_dir", "args": {"DirectoryPath": self.tmp_dir}}
            rf_call = {"id": f"rf_{i}", "name": "read_file", "args": {"Path": fp}}
            self.assertEqual(
                invoke_hook_json(
                    "PreToolUse",
                    {"conversationId": "c-ld-live-ok", "transcriptPath": t_ld_live, "stepIdx": s_idx, "toolCall": ld_call, "workspacePaths": [self.tmp_dir]},
                    self.data_dir,
                )["decision"],
                "allow",
            )
            invoke_hook_json(
                "PostToolUse",
                {"conversationId": "c-ld-live-ok", "transcriptPath": t_ld_live, "stepIdx": s_idx + 1, "output": dir_listing, "toolCall": ld_call, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )
            append_jsonl(
                t_ld_live,
                [
                    {"step_index": s_idx, "type": "PLANNER_RESPONSE", "tool_calls": [ld_call]},
                    {"step_index": s_idx + 1, "type": "GENERIC", "content": dir_listing},
                ],
            )
            self.assertEqual(
                invoke_hook_json(
                    "PreToolUse",
                    {"conversationId": "c-ld-live-ok", "transcriptPath": t_ld_live, "stepIdx": s_idx + 2, "toolCall": rf_call, "workspacePaths": [self.tmp_dir]},
                    self.data_dir,
                )["decision"],
                "allow",
            )
            invoke_hook_json(
                "PostToolUse",
                {"conversationId": "c-ld-live-ok", "transcriptPath": t_ld_live, "stepIdx": s_idx + 3, "output": f"VAL = {i}\n", "toolCall": rf_call, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            )
            append_jsonl(
                t_ld_live,
                [
                    {"step_index": s_idx + 2, "type": "PLANNER_RESPONSE", "tool_calls": [rf_call]},
                    {"step_index": s_idx + 3, "type": "GENERIC", "content": f"VAL = {i}\n"},
                ],
            )
            self.assertEqual(
                invoke_hook_json(
                    "PreInvocation",
                    {"conversationId": "c-ld-live-ok", "transcriptPath": t_ld_live, "workspacePaths": [self.tmp_dir]},
                    self.data_dir,
                ),
                {},
            )
            s_idx += 4

        # b.3: Contrast — 6 rounds alternating list_dir and read_file on the SAME unchanged file -> caught & terminated!
        t_ld_same = os.path.join(self.tmp_dir, "ld_read_6_same.jsonl")
        s_ld_same: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Survey same file repeatedly"}]
        s_idx = 1
        for i in range(6):
            s_ld_same.append({"step_index": s_idx, "type": "PLANNER_RESPONSE", "tool_calls": [ld_tc]})
            s_ld_same.append({"step_index": s_idx + 1, "type": "GENERIC", "content": dir_listing})
            s_ld_same.append({"step_index": s_idx + 2, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": diff_files[0]}}]})
            s_ld_same.append({"step_index": s_idx + 3, "type": "GENERIC", "content": "VAL = 0\n"})
            s_idx += 4
        write_jsonl(t_ld_same, s_ld_same)
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-ld-same-bad", "transcriptPath": t_ld_same, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            ).get("terminationBehavior"),
            "terminate",
        )

        # ------------------------------------------------------------------
        # (c) GPT High #3: Unobservable PostToolUse output vs confirmed empty output
        # ------------------------------------------------------------------
        for i in range(1, 17):
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "c-unobs-cmd",
                    "stepIdx": i * 2,
                    "toolCall": {"id": f"uo_{i}", "name": "run_command", "args": {"CommandLine": "python worker.py"}},
                },
                self.data_dir,
            )
        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "c-unobs-cmd"}, self.data_dir), {})

        for i in range(1, 16):
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "c-empty-cmd",
                    "stepIdx": i * 2,
                    "output": "",
                    "toolCall": {"id": f"em_{i}", "name": "run_command", "args": {"CommandLine": "python worker.py"}},
                },
                self.data_dir,
            )
        res_emp_cmd = invoke_hook_json("PreInvocation", {"conversationId": "c-empty-cmd"}, self.data_dir)
        self.assertEqual(res_emp_cmd.get("terminationBehavior"), "terminate")
        conn_c = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
        try:
            rule_c = conn_c.execute(
                "SELECT tripped_rule FROM sessions WHERE conversation_id = ?;", ("c-empty-cmd",)
            ).fetchone()[0]
            self.assertEqual(rule_c, "identical_tool_spin")
        finally:
            conn_c.close()

        # ------------------------------------------------------------------
        # (d) GPT High #4: UTF-8 BOM config.json {"enabled": false}
        #     + corrupted config.json fail-open & --status ERROR & --set repair
        # ------------------------------------------------------------------
        cfg_file = os.path.join(self.data_dir, "config.json")
        with open(cfg_file, "w", encoding="utf-8-sig") as f:
            f.write('{"enabled": false}')
        with open(cfg_file, "rb") as f:
            self.assertTrue(f.read().startswith(b"\xef\xbb\xbf"))

        t_bom = os.path.join(self.tmp_dir, "bom_disabled.jsonl")
        write_jsonl(
            t_bom,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Check status"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under BOM disabled config."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under BOM disabled config."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under BOM disabled config."},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-bom-off", "transcriptPath": t_bom}, self.data_dir),
            {},
        )

        with open(cfg_file, "w", encoding="utf-8") as f:
            f.write('{"enabled": fal')

        t_corrupt = os.path.join(self.tmp_dir, "corrupt_cfg.jsonl")
        write_jsonl(
            t_corrupt,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Check corrupt config"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under corrupt config."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under corrupt config."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Identical repeated paragraph under corrupt config."},
            ],
        )
        corrupt_out, corrupt_err = invoke_hook_full(
            "PreInvocation",
            json.dumps({"conversationId": "c-corrupt-cfg", "transcriptPath": t_corrupt}).encode("utf-8"),
            self.data_dir,
        )
        self.assertEqual(corrupt_out, {})
        self.assertTrue(
            ("config.json" in corrupt_err) or ("dry_run" in corrupt_err),
            f"Expected config.json / dry_run mention in stderr, got: {corrupt_err!r}",
        )

        st_proc = subprocess.run(
            [sys.executable, SCRIPT_PATH, "--status"],
            cwd=REPO_ROOT,
            env=clean_test_env(self.data_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        self.assertIn("ERROR", st_proc.stdout.decode("utf-8", errors="replace"))

        subprocess.run(
            [sys.executable, SCRIPT_PATH, "--set", "dry_run=false"],
            cwd=REPO_ROOT,
            env=clean_test_env(self.data_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=True,
        )
        with open(cfg_file, "r", encoding="utf-8") as f:
            repaired_cfg = json.load(f)
        self.assertIs(repaired_cfg.get("dry_run"), False)
        self.assertIs(repaired_cfg.get("enabled"), True)
        self._set_config("enforce_rules=all")

        # ------------------------------------------------------------------
        # (e) GPT Med #1: /rewind + fast regrowth past old ingested_offset
        # ------------------------------------------------------------------
        t_fast_rew = os.path.join(self.tmp_dir, "fast_regrowth_rewind.jsonl")
        write_jsonl(
            t_fast_rew,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Implement parser"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Short duplicate parser note alpha."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Short duplicate parser note alpha."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Short duplicate parser note alpha."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Short duplicate parser note alpha."},
            ],
        )
        old_rew_offset = os.path.getsize(t_fast_rew)
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-fast-rew", "transcriptPath": t_fast_rew, "lastUserInput": "Implement parser"},
                self.data_dir,
            ).get("terminationBehavior"),
            "terminate",
        )

        # Overwrite with same USER_INPUT("Implement parser") + 2 long distinct normal replies (> old_rew_offset bytes)
        write_jsonl(
            t_fast_rew,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Implement parser"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "content": "First distinct architectural overview covering lexical scanning rules: " + ("lexer_token_state " * 20),
                },
                {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "content": "Second distinct implementation note detailing operator precedence climbs: " + ("pratt_binding_power " * 20),
                },
            ],
        )
        self.assertGreater(os.path.getsize(t_fast_rew), old_rew_offset)
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-fast-rew", "transcriptPath": t_fast_rew, "lastUserInput": "Implement parser"},
                self.data_dir,
            ),
            {},
        )

        append_jsonl(
            t_fast_rew,
            [
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Stuck repeating post-rewind parser summary line."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Stuck repeating post-rewind parser summary line."},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Stuck repeating post-rewind parser summary line."},
            ],
        )
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-fast-rew", "transcriptPath": t_fast_rew, "lastUserInput": "Implement parser"},
                self.data_dir,
            ).get("terminationBehavior"),
            "terminate",
        )

        # ------------------------------------------------------------------
        # (f) GPT Med #2: Single reset per new USER_INPUT when transcript & lastUserInput arrive together
        # ------------------------------------------------------------------
        t_single_rst = os.path.join(self.tmp_dir, "single_reset_together.jsonl")
        write_jsonl(
            t_single_rst,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Old task"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Completed initial analysis for old task."},
            ],
        )
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-single-rst", "transcriptPath": t_single_rst, "lastUserInput": "Old task"},
                self.data_dir,
            ),
            {},
        )
        append_jsonl(
            t_single_rst,
            [
                {"step_index": 2, "type": "USER_INPUT", "content": "New task"},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeating identical response for new task."},
                {"step_index": 4, "type": "PLANNER_RESPONSE", "content": "Repeating identical response for new task."},
                {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Repeating identical response for new task."},
            ],
        )
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-single-rst", "transcriptPath": t_single_rst, "lastUserInput": "New task"},
                self.data_dir,
            ).get("terminationBehavior"),
            "terminate",
        )

        # ------------------------------------------------------------------
        # (g) GPT Med #3: No raw_tc source-code bloat in detector_state_json
        # ------------------------------------------------------------------
        secret_content = "SECRET_SOURCE_MARKER_" + ("A" * 131072)
        for k in range(1, 6):
            f_bloat = os.path.join(self.tmp_dir, f"bloat_src_{k}.py")
            with open(f_bloat, "w", encoding="utf-8") as f:
                f.write(secret_content)
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "conv-no-bloat",
                    "stepIdx": k * 2,
                    "toolCall": {
                        "id": f"wb_{k}",
                        "name": "write_file",
                        "args": {"Path": f_bloat, "Content": secret_content},
                    },
                    "workspacePaths": [self.tmp_dir],
                },
                self.data_dir,
            )

        conn_g = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
        try:
            row_g = conn_g.execute(
                "SELECT detector_state_json FROM sessions WHERE conversation_id = ?;",
                ("conv-no-bloat",),
            ).fetchone()
            self.assertIsNotNone(row_g)
            det_state_str = str(row_g[0])
            self.assertLess(len(det_state_str), 16384)
            self.assertNotIn("SECRET_SOURCE_MARKER_", det_state_str)
        finally:
            conn_g.close()

        # ------------------------------------------------------------------
        # (h) GPT Med #4: 300 KB single Line 1 modified at byte 101 with restored mtime_ns
        # ------------------------------------------------------------------
        f_300k = os.path.join(self.tmp_dir, "single_line_300k.min.js")
        buf_300k = bytearray(b"x" * 299_999 + b"\n")
        self.assertEqual(len(buf_300k), 300_000)
        with open(f_300k, "wb") as f:
            f.write(buf_300k)

        l1_args = {"StartLine": 1, "EndLine": 1}
        for k in range(1, 6):
            r_l1 = self._do_completed_read("conv-300k-l1", f_300k, f"sl_{k}", k * 2, extra_args=l1_args)
            self.assertEqual(r_l1["decision"], "allow" if k <= 2 else "deny")

        st_300 = os.stat(f_300k)
        buf_300k[101] = ord("Y")
        with open(f_300k, "wb") as f:
            f.write(buf_300k)
        os.utime(f_300k, ns=(st_300.st_atime_ns, st_300.st_mtime_ns))

        self.assertEqual(invoke_hook_json("PreInvocation", {"conversationId": "conv-300k-l1"}, self.data_dir), {})
        self.assertEqual(
            self._do_completed_read("conv-300k-l1", f_300k, "sl_after_mod", 14, extra_args=l1_args)["decision"],
            "allow",
        )

        # ------------------------------------------------------------------
        # (i) GPT Med #5: Large configured thresholds (65 commands & 18 similar replies)
        # ------------------------------------------------------------------
        def _cli_set(kv: str) -> None:
            subprocess.run(
                [sys.executable, SCRIPT_PATH, "--set", kv],
                cwd=REPO_ROOT,
                env=clean_test_env(self.data_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=True,
            )

        try:
            _cli_set("max_identical_command_calls=65")
            t_cmd65 = os.path.join(self.tmp_dir, "cmd_thresh_65.jsonl")
            s_cmd65: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Run suite"}]
            for i in range(60):
                s_cmd65.append(
                    {"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python verify.py"}}]}
                )
                s_cmd65.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": "Command exited with code 1.\nsame failure"})
            write_jsonl(t_cmd65, s_cmd65)
            self.assertEqual(
                invoke_hook_json("PreInvocation", {"conversationId": "c-cmd-65", "transcriptPath": t_cmd65}, self.data_dir),
                {},
            )

            more_cmd: List[Dict[str, Any]] = []
            for i in range(60, 70):
                more_cmd.append(
                    {"step_index": i * 2 + 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python verify.py"}}]}
                )
                more_cmd.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": "Command exited with code 1.\nsame failure"})
            append_jsonl(t_cmd65, more_cmd)
            self.assertEqual(
                invoke_hook_json("PreInvocation", {"conversationId": "c-cmd-65", "transcriptPath": t_cmd65}, self.data_dir).get("terminationBehavior"),
                "terminate",
            )
            _cli_set("max_identical_command_calls=15")

            _cli_set("max_similar_replies=18")
            _cli_set("max_empty_continuations=25")
            _cli_set("max_long_split_continuations=30")
            t_sim18 = os.path.join(self.tmp_dir, "sim_thresh_18.jsonl")
            s_sim18: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Summarize"}]
            for i in range(1, 16):
                s_sim18.append(
                    {"step_index": i, "type": "PLANNER_RESPONSE", "content": "Identical diagnostic sentence testing max_similar_replies eighteen."}
                )
            write_jsonl(t_sim18, s_sim18)
            self.assertEqual(
                invoke_hook_json("PreInvocation", {"conversationId": "c-sim-18", "transcriptPath": t_sim18}, self.data_dir),
                {},
            )

            append_jsonl(
                t_sim18,
                [
                    {"step_index": i, "type": "PLANNER_RESPONSE", "content": "Identical diagnostic sentence testing max_similar_replies eighteen."}
                    for i in range(16, 21)
                ],
            )
            self.assertEqual(
                invoke_hook_json("PreInvocation", {"conversationId": "c-sim-18", "transcriptPath": t_sim18}, self.data_dir).get("terminationBehavior"),
                "terminate",
            )
        finally:
            _cli_set("max_identical_command_calls=15")
            _cli_set("max_similar_replies=3")
            _cli_set("max_empty_continuations=5")
            _cli_set("max_long_split_continuations=8")

        # ------------------------------------------------------------------
        # (j) Secondary Audit P1-2: 6-chunk unclosed code fence with ~84% odd/even template similarity
        # ------------------------------------------------------------------
        even_boilerplate = (
            "def serialize_entity_record(entity_obj, schema_map, strict_flag=True):\n"
            "    checked = schema_map.validate_payload(entity_obj, strict=strict_flag)\n"
            "    encoded = json.dumps(checked, sort_keys=True)\n"
        )
        odd_boilerplate = (
            "class CursorBatchFetchAdapter:\n"
            "    def __init__(self, conn_pool, timeout_sec=15):\n"
            "        self.conn_pool = conn_pool\n"
            "        self.timeout_sec = timeout_sec\n"
            "        self.active_cursor = False\n"
        )
        fence_chunks = [
            "```python\n" + even_boilerplate + "    # step_zero_ingress_http_alpha_1001",
            odd_boilerplate + "    # one_postgres_reader_batch_1111111",
            even_boilerplate + "    # phase_two_transform_grpc_bravo_22",
            odd_boilerplate + "    # three_sqlite_cursor_shard_3333333",
            even_boilerplate + "    # stage_four_dispatch_amqp_delta_44",
            odd_boilerplate + "    # five_redis_pipeline_drain_5555555",
        ]
        t_fence_pp = os.path.join(self.tmp_dir, "unclosed_fence_6_template.jsonl")
        s_fence_pp: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Emit full adapter module"}]
        for idx, ch_txt in enumerate(fence_chunks, start=1):
            s_fence_pp.append({"step_index": idx, "type": "PLANNER_RESPONSE", "output_tokens": 1800, "content": ch_txt})
        write_jsonl(t_fence_pp, s_fence_pp)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-fence-odd-even", "transcriptPath": t_fence_pp}, self.data_dir),
            {},
        )

        # ------------------------------------------------------------------
        # (k) Secondary Audit P2-1 & P2-2a: No-stepIdx read aging / transcript-edit clearing
        #     + >8.5 MiB JSONL line with "content" FIRST and "step_index" at tail
        # ------------------------------------------------------------------
        # k.1: 2 completed reads WITHOUT stepIdx (ingested_step_idx == -1), then PreToolUse at stepIdx=50 -> allow!
        f_nostep_age = os.path.join(self.tmp_dir, "nostep_age.py")
        with open(f_nostep_age, "w", encoding="utf-8") as f:
            f.write("AGE = 1\n")

        for k in (1, 2):
            p_ns = {
                "conversationId": "c-nostep-age",
                "toolCall": {"id": f"nsa_{k}", "name": "read_file", "args": {"Path": f_nostep_age}},
                "workspacePaths": [self.tmp_dir],
            }
            self.assertEqual(invoke_hook_json("PreToolUse", p_ns, self.data_dir)["decision"], "allow")
            invoke_hook_json("PostToolUse", p_ns, self.data_dir)

        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {
                    "conversationId": "c-nostep-age",
                    "stepIdx": 50,
                    "toolCall": {"id": "nsa_50", "name": "read_file", "args": {"Path": f_nostep_age}},
                    "workspacePaths": [self.tmp_dir],
                },
                self.data_dir,
            )["decision"],
            "allow",
        )

        # k.2: 2 completed reads WITHOUT stepIdx, then transcript with edit_file at step_index=2 -> next PreToolUse allows!
        f_nostep_ed = os.path.join(self.tmp_dir, "nostep_edit.py")
        with open(f_nostep_ed, "w", encoding="utf-8") as f:
            f.write("ED = 1\n")

        for k in (1, 2):
            p_ne = {
                "conversationId": "c-nostep-edit",
                "toolCall": {"id": f"nse_{k}", "name": "read_file", "args": {"Path": f_nostep_ed}},
                "workspacePaths": [self.tmp_dir],
            }
            self.assertEqual(invoke_hook_json("PreToolUse", p_ne, self.data_dir)["decision"], "allow")
            invoke_hook_json("PostToolUse", p_ne, self.data_dir)

        t_ns_edit = os.path.join(self.tmp_dir, "nostep_edit_transcript.jsonl")
        write_jsonl(
            t_ns_edit,
            [
                {
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "id": "ed_ns_2",
                            "name": "edit_file",
                            "args": {"Path": f_nostep_ed, "Target": "ED = 1", "Replacement": "ED = 2"},
                        }
                    ],
                },
                {"step_index": 3, "type": "GENERIC", "content": "Updated file."},
            ],
        )
        self.assertEqual(
            invoke_hook_json(
                "PostInvocation",
                {"conversationId": "c-nostep-edit", "transcriptPath": t_ns_edit, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
            ),
            {},
        )
        self.assertEqual(
            invoke_hook_json(
                "PreToolUse",
                {
                    "conversationId": "c-nostep-edit",
                    "stepIdx": 4,
                    "toolCall": {"id": "nse_after_ed", "name": "read_file", "args": {"Path": f_nostep_ed}},
                    "workspacePaths": [self.tmp_dir],
                },
                self.data_dir,
            )["decision"],
            "allow",
        )

        # k.3: Raw JSONL file with >8.5 MiB line formatted with "content" FIRST and "step_index" at tail
        t_tail_86m = os.path.join(self.tmp_dir, "content_first_8_6mb.jsonl")
        payload_86m = "Z" * (8 * 1024 * 1024 + 700_000)
        with open(t_tail_86m, "w", encoding="utf-8") as f:
            f.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "Inspect dump"}) + "\n")
            f.write(
                json.dumps(
                    {
                        "step_index": 1,
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": "cat dump.bin"}}],
                    }
                )
                + "\n"
            )
            f.write('{"content": "' + payload_86m + '", "step_index": 2, "type": "GENERIC"}\n')
            for s_rep in (3, 4, 5):
                f.write(
                    json.dumps(
                        {
                            "step_index": s_rep,
                            "type": "PLANNER_RESPONSE",
                            "content": "Repeated summary after content-first oversized JSONL record.",
                        }
                    )
                    + "\n"
                )

        res_tail_86m = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-tail-86m", "transcriptPath": t_tail_86m},
            self.data_dir,
        )
        self.assertEqual(res_tail_86m.get("terminationBehavior"), "terminate")
        conn_k = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
        try:
            ing_k = conn_k.execute(
                "SELECT ingested_step_idx FROM sessions WHERE conversation_id = ?;", ("c-tail-86m",)
            ).fetchone()[0]
            self.assertGreaterEqual(int(ing_k), 5)
        finally:
            conn_k.close()

    def test_11_v132_tiered_defaults_explicit_wait_wakeup_loops_and_fifo(self) -> None:
        """End-to-end verification of all `v1.3.2` requirements & adversarial negative tests:
        (a) Out-of-the-box tiered `enforce_rules` default (`verbatim_repeat` & `readonly_file_loop` hard-stop,
            `identical_tool_spin` observe-only without locking `tripped=1`).
        (b) Explicit-wait time awareness (`gh run view -> sleep 60`, `sleep 120` with `max_wait_seconds` budget
            cap, timer & blocking `PENDING` checks) vs slow-thinking model negative tests (45s model gap on 1s
            stuck tool/cycle MUST still hard-terminate immediately).
        (c) Wakeup loop detection: agent-to-agent fuzzy ping-pong (`wakeup_loop`) + non-auto-unlock on same-sig
            wakeup vs `>= 60s` scheduled timer observe-only & real `BROWSER_HOST_FACTS` non-wiping behavior.
        (d) 300s per-session alert cooldown suppressing duplicate Bark pushes across user-unlocked re-trips.
        (e) Denied read no-ID non-penetration across 8 attempts (with & without `id`) + wide parallel FIFO
            `PostToolUse` consumption (`stepIdx = 5..6`).
        """
        def _fmt_utc(offset_sec: int) -> str:
            hh = 10 + (offset_sec // 3600)
            mm = (offset_sec % 3600) // 60
            ss = offset_sec % 60
            return f"2026-01-15T{hh:02d}:{mm:02d}:{ss:02d}Z"

        def _get_session_row(cid: str) -> Tuple[int, str]:
            conn_q = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
            try:
                r_q = conn_q.execute(
                    "SELECT tripped, tripped_rule FROM sessions WHERE conversation_id = ?;",
                    (cid,),
                ).fetchone()
                self.assertIsNotNone(r_q, f"Missing session row for {cid}")
                return int(r_q[0]), str(r_q[1])
            finally:
                conn_q.close()

        # ------------------------------------------------------------------
        # (a) Out-of-the-Box Default Tiering (`enforce_rules` unset)
        # ------------------------------------------------------------------
        # a.1: `verbatim_repeat` (3x identical tool-free replies) -> hard-terminates
        t_def_vr = os.path.join(self.tmp_dir, "v132_def_vr.jsonl")
        write_jsonl(
            t_def_vr,
            [
                {"step_index": 0, "type": "USER_INPUT", "content": "Inspect build"},
                {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Identical tool-free reply under default tiering."},
                {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Identical tool-free reply under default tiering."},
                {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Identical tool-free reply under default tiering."},
            ],
        )
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-def-vr", "transcriptPath": t_def_vr}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # a.2: `readonly_file_loop` (5x unchanged reads after 1 completed read) -> #3-#4 deny & PreInvocation terminate
        f_def_ro = os.path.join(self.tmp_dir, "v132_def_ro.py")
        with open(f_def_ro, "w", encoding="utf-8") as f:
            f.write("DEFAULT_RO = 1\n")
        ro_decs = [
            str(self._do_completed_read("c-def-ro", f_def_ro, f"dro_{k}", k * 2)["decision"])
            for k in range(1, 6)
        ]
        self.assertEqual(ro_decs, ["allow", "allow", "deny", "deny", "deny"])
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-def-ro"}, self.data_dir).get("terminationBehavior"),
            "terminate",
        )

        # a.3: `identical_tool_spin` (6x stuck `get_runtime` returning "STOPPED") -> observe mode!
        t_def_obs = os.path.join(self.tmp_dir, "v132_def_obs_spin.jsonl")
        s_def_obs: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime"}]
        for i in range(6):
            s_def_obs.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-obs"}}}],
                }
            )
            s_def_obs.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": '{"state": "STOPPED"}'})
        write_jsonl(t_def_obs, s_def_obs)
        obs_out, obs_err = invoke_hook_full(
            "PreInvocation",
            json.dumps({"conversationId": "c-def-obs", "transcriptPath": t_def_obs}).encode("utf-8"),
            self.data_dir,
        )
        self.assertEqual(obs_out, {})
        self.assertIn("[loop-guard-agy observe]", obs_err)
        self.assertIn("identical_tool_spin", obs_err)
        obs_tripped, _ = _get_session_row("c-def-obs")
        self.assertEqual(obs_tripped, 0)

        # ------------------------------------------------------------------
        # (b) Explicit-Wait Time Awareness vs Slow-Thinking Model Negative Test
        # ------------------------------------------------------------------
        enf_all = {"AGY_LOOP_GUARD_ENFORCE_RULES": "all"}
        self._set_config("enforce_rules=all", extra_env=enf_all)

        # b.1: Positive wait #1 (`gh run view -> sleep 60` 2-step cycle x 12 = 12 min < 90 min) -> {}
        t_wait_gh = os.path.join(self.tmp_dir, "v132_wait_gh_cycle.jsonl")
        s_wait_gh: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait for CI workflow"}]
        s_idx = 1
        cur_t = 0
        for _ in range(12):
            s_wait_gh.append(
                {
                    "step_index": s_idx,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "gh run view 42"}}],
                }
            )
            s_wait_gh.append(
                {
                    "step_index": s_idx + 1,
                    "type": "GENERIC",
                    "content": f"Created At: {_fmt_utc(cur_t)}\nCompleted At: {_fmt_utc(cur_t + 1)}\nCommand exited with code 0.\nstatus: in_progress",
                }
            )
            s_wait_gh.append(
                {
                    "step_index": s_idx + 2,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "sleep 60"}}],
                }
            )
            s_wait_gh.append(
                {
                    "step_index": s_idx + 3,
                    "type": "GENERIC",
                    "content": f"Created At: {_fmt_utc(cur_t + 1)}\nCompleted At: {_fmt_utc(cur_t + 61)}\nCommand exited with code 0.",
                }
            )
            cur_t += 61
            s_idx += 4
        write_jsonl(t_wait_gh, s_wait_gh)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-wait-gh", "transcriptPath": t_wait_gh}, self.data_dir, extra_env=enf_all),
            {},
        )

        # b.2: Positive wait #2 (`sleep 120; test -f out/model.bin && echo done` exiting 1)
        #      20 calls (40 min < 90 min) -> {}, then `max_wait_seconds=300` + 4 calls (480s >= 300s) -> terminate!
        t_wait_120 = os.path.join(self.tmp_dir, "v132_wait_sleep120.jsonl")
        s_wait_120: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait for model artifact"}]
        for i in range(20):
            s_wait_120.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "sleep 120; test -f out/model.bin && echo done"}}],
                }
            )
            s_wait_120.append(
                {
                    "step_index": i * 2 + 2,
                    "type": "GENERIC",
                    "content": f"Created At: {_fmt_utc(i * 120)}\nCompleted At: {_fmt_utc((i + 1) * 120)}\nCommand exited with code 1.",
                }
            )
        write_jsonl(t_wait_120, s_wait_120)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-wait-120-ok", "transcriptPath": t_wait_120}, self.data_dir, extra_env=enf_all),
            {},
        )

        try:
            self._set_config("max_wait_seconds=300", extra_env=enf_all)
            t_wait_cap = os.path.join(self.tmp_dir, "v132_wait_cap_300.jsonl")
            s_wait_cap: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Wait under 5m cap"}]
            for i in range(4):
                s_wait_cap.append(
                    {
                        "step_index": i * 2 + 1,
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": "sleep 120; test -f out/model.bin && echo done"}}],
                    }
                )
                s_wait_cap.append(
                    {
                        "step_index": i * 2 + 2,
                        "type": "GENERIC",
                        "content": f"Created At: {_fmt_utc(i * 120)}\nCompleted At: {_fmt_utc((i + 1) * 120)}\nCommand exited with code 1.",
                    }
                )
            write_jsonl(t_wait_cap, s_wait_cap)
            cap_res = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-wait-cap-300", "transcriptPath": t_wait_cap},
                self.data_dir,
                extra_env=enf_all,
            )
            self.assertEqual(cap_res.get("terminationBehavior"), "terminate")
            _, cap_rule = _get_session_row("c-wait-cap-300")
            self.assertEqual(cap_rule, "identical_tool_spin")
        finally:
            self._set_config("max_wait_seconds=5400", extra_env=enf_all)

        # b.3: Positive wait #3 (`get_runtime` returning "PENDING" every 2 min via timer `[Message]`
        #      AND via blocking tool duration `Completed At - Created At >= 35s`) -> {}
        t_wait_tmr = os.path.join(self.tmp_dir, "v132_wait_timer_pending.jsonl")
        s_wait_tmr: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Poll runtime via timer"}]
        s_idx = 1
        for i in range(10):
            s_wait_tmr.append(
                {
                    "step_index": s_idx,
                    "type": "SYSTEM_MESSAGE",
                    "content": f"[Message] timestamp=2026-01-15T10:{i * 2:02d}:00Z sender=conv/task-1 content=Timer check",
                }
            )
            s_wait_tmr.append(
                {
                    "step_index": s_idx + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-tmr"}}}],
                }
            )
            s_wait_tmr.append(
                {
                    "step_index": s_idx + 2,
                    "type": "GENERIC",
                    "content": f"Created At: 2026-01-15T10:{i * 2:02d}:01Z\nCompleted At: 2026-01-15T10:{i * 2:02d}:02Z\n{{\"state\": \"PENDING\"}}",
                }
            )
            s_idx += 3
        write_jsonl(t_wait_tmr, s_wait_tmr)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-wait-tmr-mcp", "transcriptPath": t_wait_tmr}, self.data_dir, extra_env=enf_all),
            {},
        )

        t_wait_blk = os.path.join(self.tmp_dir, "v132_wait_blocking_pending.jsonl")
        s_wait_blk: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Long-poll runtime"}]
        for i in range(8):
            s_wait_blk.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-blk"}}}],
                }
            )
            s_wait_blk.append(
                {
                    "step_index": i * 2 + 2,
                    "type": "GENERIC",
                    "content": f"Created At: {_fmt_utc(i * 45)}\nCompleted At: {_fmt_utc((i + 1) * 45)}\n{{\"state\": \"PENDING\"}}",
                }
            )
        write_jsonl(t_wait_blk, s_wait_blk)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-wait-blk-mcp", "transcriptPath": t_wait_blk}, self.data_dir, extra_env=enf_all),
            {},
        )

        # b.4: CRITICAL NEGATIVE TEST — Slow-thinking model (45s thinking gap between 1s fast steps)
        #      MUST NOT receive explicit-wait exemptions!
        t_slow_think = os.path.join(self.tmp_dir, "v132_neg_slow_think_mcp.jsonl")
        s_slow_think: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime"}]
        for i in range(5):
            st_sec = i * 46
            s_slow_think.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-dead"}}}],
                }
            )
            s_slow_think.append(
                {
                    "step_index": i * 2 + 2,
                    "type": "GENERIC",
                    "content": f"Created At: {_fmt_utc(st_sec)}\nCompleted At: {_fmt_utc(st_sec + 1)}\nSTOPPED: quota_exceeded",
                }
            )
        write_jsonl(t_slow_think, s_slow_think)
        neg_mcp_res = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-neg-slow-mcp", "transcriptPath": t_slow_think},
            self.data_dir,
            extra_env=enf_all,
        )
        self.assertEqual(neg_mcp_res.get("terminationBehavior"), "terminate")
        _, neg_mcp_rule = _get_session_row("c-neg-slow-mcp")
        self.assertEqual(neg_mcp_rule, "identical_tool_spin")

        t_slow_cyc = os.path.join(self.tmp_dir, "v132_neg_slow_think_cycle.jsonl")
        s_slow_cyc: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Diagnose services"}]
        s_idx = 1
        call_n = 0
        for _ in range(4):
            for cmd_s, out_s in (("python cmd_a.py", "err_a"), ("python cmd_b.py", "err_b")):
                t_start = call_n * 46
                s_slow_cyc.append(
                    {
                        "step_index": s_idx,
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [{"name": "run_command", "args": {"CommandLine": cmd_s}}],
                    }
                )
                s_slow_cyc.append(
                    {
                        "step_index": s_idx + 1,
                        "type": "GENERIC",
                        "content": f"Created At: {_fmt_utc(t_start)}\nCompleted At: {_fmt_utc(t_start + 1)}\nCommand exited with code 1.\n{out_s}",
                    }
                )
                call_n += 1
                s_idx += 2
        write_jsonl(t_slow_cyc, s_slow_cyc)
        neg_cyc_res = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-neg-slow-cyc", "transcriptPath": t_slow_cyc},
            self.data_dir,
            extra_env=enf_all,
        )
        self.assertEqual(neg_cyc_res.get("terminationBehavior"), "terminate")
        _, neg_cyc_rule = _get_session_row("c-neg-slow-cyc")
        self.assertEqual(neg_cyc_rule, "tool_cycle_spin")

        # ------------------------------------------------------------------
        # (c) Wakeup Loop Detection: Agent-to-Agent Fuzzy Ping-Pong vs >=60s Timer & BROWSER_HOST_FACTS
        # ------------------------------------------------------------------
        # c.1: Agent-to-agent fuzzy ping-pong (>= 0.78 similarity) x 6 rounds -> terminate (`wakeup_loop`)
        t_wpp = os.path.join(self.tmp_dir, "v132_wakeup_pingpong.jsonl")
        s_wpp: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Coordinate deployment"}]
        s_idx = 1
        for i in range(6):
            s_wpp.append(
                {
                    "step_index": s_idx,
                    "type": "SYSTEM_MESSAGE",
                    "content": (
                        f"[Message] timestamp=2026-01-15T10:00:{i * 5:02d}Z sender=worker-peer-1 "
                        f"priority=MESSAGE_PRIORITY_HIGH content=Confirmed stage {i}, please proceed with deployment verification."
                    ),
                }
            )
            s_wpp.append(
                {
                    "step_index": s_idx + 1,
                    "type": "PLANNER_RESPONSE",
                    "content": f"Replying to worker-peer-1 for stage {i}.",
                    "tool_calls": [
                        {
                            "name": "send_message",
                            "args": {
                                "Recipient": "worker-peer-1",
                                "Message": f"Acknowledged stage {i}, proceeding with deployment verification now.",
                            },
                        }
                    ],
                }
            )
            s_wpp.append({"step_index": s_idx + 2, "type": "GENERIC", "content": "Delivered."})
            s_idx += 3
        write_jsonl(t_wpp, s_wpp)
        wpp_res = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-wakeup-pp", "transcriptPath": t_wpp},
            self.data_dir,
            extra_env=enf_all,
        )
        self.assertEqual(wpp_res.get("terminationBehavior"), "terminate")
        _, wpp_rule = _get_session_row("c-wakeup-pp")
        self.assertEqual(wpp_rule, "wakeup_loop")

        # c.2: Same-signature wakeup does NOT auto-unlock `wakeup_loop` (stays locked until real USER_INPUT!)
        append_jsonl(
            t_wpp,
            [
                {
                    "step_index": s_idx,
                    "type": "SYSTEM_MESSAGE",
                    "content": (
                        "[Message] timestamp=2026-01-15T10:00:30Z sender=worker-peer-1 "
                        "priority=MESSAGE_PRIORITY_HIGH content=Confirmed stage 6, please proceed with deployment verification."
                    ),
                }
            ],
        )
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-wakeup-pp", "transcriptPath": t_wpp},
                self.data_dir,
                extra_env=enf_all,
            ).get("terminationBehavior"),
            "terminate",
        )
        append_jsonl(
            t_wpp,
            [{"step_index": s_idx + 1, "type": "USER_INPUT", "content": "Stop peer sync and summarize"}],
        )
        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-wakeup-pp", "transcriptPath": t_wpp, "lastUserInput": "Stop peer sync and summarize"},
                self.data_dir,
                extra_env=enf_all,
            ),
            {},
        )

        # c.3: `>= 60s` Scheduled Timer (`sender=sess/task-9`, 5-minute intervals = 300s >= 60s)
        #      Even under `AGY_LOOP_GUARD_ENFORCE_RULES="all"`, returns `{}` (observe-only) & logs observe/wakeup_loop!
        t_sched = os.path.join(self.tmp_dir, "v132_sched_timer_5m.jsonl")
        s_sched: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Check GPU slot every 5m"}]
        for i in range(8):
            s_sched.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "SYSTEM_MESSAGE",
                    "content": f"[Message] timestamp=2026-01-15T10:{i * 5:02d}:00Z sender=sess/task-9 content=Check GPU slot",
                }
            )
            s_sched.append(
                {
                    "step_index": i * 2 + 2,
                    "type": "PLANNER_RESPONSE",
                    "content": "No GPU slot available yet, waiting for next check.",
                }
            )
        write_jsonl(t_sched, s_sched)
        sched_out, sched_err = invoke_hook_full(
            "PreInvocation",
            json.dumps({"conversationId": "c-sched-5m", "transcriptPath": t_sched}).encode("utf-8"),
            self.data_dir,
            extra_env=enf_all,
        )
        self.assertEqual(sched_out, {})
        self.assertIn("observe", sched_err)
        self.assertIn("wakeup_loop", sched_err)

        # c.4: Real `BROWSER_HOST_FACTS` host format:
        #      - 6 rounds + distinct browser summaries -> {} (grants empty_continuation credit)
        #      - 5 stuck `get_runtime` calls with `BROWSER_HOST_FACTS` injected between them -> STILL terminates!
        bhf_summaries = [
            "Alpha login form rendered cleanly with autofocus active.",
            "Bravo metrics chart plotted twelve regional revenue bars.",
            "Charlie modal dialog displayed CSV download checkboxes.",
            "Delta settings panel verified HTTPS callback reachable.",
            "Echo audit table filtered down to three admin events.",
            "Foxtrot signout button cleared cookies and closed tab.",
        ]
        t_bhf_ok = os.path.join(self.tmp_dir, "v132_bhf_distinct_ok.jsonl")
        s_bhf_ok: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Audit web flow"}]
        for i, summary_txt in enumerate(bhf_summaries):
            s_bhf_ok.append(
                {
                    "step_index": i * 2 + 1,
                    "type": "SYSTEM_MESSAGE",
                    "content": f"[Message] timestamp=2026-01-15T10:0{i}:00Z sender=system priority=MESSAGE_PRIORITY_LOW content=[BROWSER_HOST_FACTS subagent=b1 visited=https://example.com]",
                }
            )
            s_bhf_ok.append({"step_index": i * 2 + 2, "type": "PLANNER_RESPONSE", "content": summary_txt})
        write_jsonl(t_bhf_ok, s_bhf_ok)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-bhf-ok", "transcriptPath": t_bhf_ok}, self.data_dir, extra_env=enf_all),
            {},
        )

        t_bhf_stag = os.path.join(self.tmp_dir, "v132_bhf_stagnant_mcp.jsonl")
        s_bhf_stag: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime during browse"}]
        s_idx = 1
        for i in range(5):
            s_bhf_stag.append(
                {
                    "step_index": s_idx,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "call_mcp_tool", "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-bhf"}}}],
                }
            )
            s_bhf_stag.append({"step_index": s_idx + 1, "type": "GENERIC", "content": '{"state": "STOPPED"}'})
            s_idx += 2
            if i < 4:
                s_bhf_stag.append(
                    {
                        "step_index": s_idx,
                        "type": "SYSTEM_MESSAGE",
                        "content": f"[Message] timestamp=2026-01-15T10:0{i}:15Z sender=system priority=MESSAGE_PRIORITY_LOW content=[BROWSER_HOST_FACTS subagent=b1 visited=https://example.com]",
                    }
                )
                s_idx += 1
        write_jsonl(t_bhf_stag, s_bhf_stag)
        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-bhf-stag", "transcriptPath": t_bhf_stag}, self.data_dir, extra_env=enf_all).get("terminationBehavior"),
            "terminate",
        )

        # ------------------------------------------------------------------
        # (d) 300s Per-Session Alert Cooldown
        # ------------------------------------------------------------------
        cd_bark_hits: List[Dict[str, Any]] = []

        class CooldownBarkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                cd_bark_hits.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":200}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        cd_srv = http.server.HTTPServer(("127.0.0.1", 0), CooldownBarkHandler)
        threading.Thread(target=cd_srv.serve_forever, daemon=True).start()
        try:
            self._set_config("alert_cooldown_sec=300", extra_env=enf_all)
            cd_env = {
                "AGY_LOOP_GUARD_ENFORCE_RULES": "all",
                "AGY_LOOP_GUARD_BARK_URL": f"http://127.0.0.1:{cd_srv.server_port}/CD_TOK",
            }
            t_cd = os.path.join(self.tmp_dir, "v132_cooldown_session.jsonl")
            write_jsonl(
                t_cd,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "First cooldown prompt"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph first trip 1."},
                    {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph first trip 2."},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph first trip 3."},
                ],
            )
            res_cd1 = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-cd-1", "transcriptPath": t_cd, "lastUserInput": "First cooldown prompt"},
                self.data_dir,
                extra_env=cd_env,
            )
            self.assertEqual(res_cd1.get("terminationBehavior"), "terminate")
            deadline_cd = time.time() + 5.0
            while time.time() < deadline_cd and len(cd_bark_hits) < 1:
                time.sleep(0.05)
            self.assertEqual(len(cd_bark_hits), 1)

            # Unlock via new USER_INPUT (NOT --reset!) and trip `conv-cd-1` a 2nd time immediately within 300s
            append_jsonl(
                t_cd,
                [
                    {"step_index": 4, "type": "USER_INPUT", "content": "Second cooldown prompt"},
                    {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph second trip 1."},
                    {"step_index": 6, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph second trip 2."},
                    {"step_index": 7, "type": "PLANNER_RESPONSE", "content": "Repeated cooldown paragraph second trip 3."},
                ],
            )
            res_cd2 = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "conv-cd-1", "transcriptPath": t_cd, "lastUserInput": "Second cooldown prompt"},
                self.data_dir,
                extra_env=cd_env,
            )
            self.assertEqual(res_cd2.get("terminationBehavior"), "terminate")
            time.sleep(0.65)
            self.assertEqual(len(cd_bark_hits), 1, f"Cooldown failed: expected 1 Bark push, got {len(cd_bark_hits)}")
        finally:
            cd_srv.shutdown()
            cd_srv.server_close()

        # ------------------------------------------------------------------
        # (e) Denied Read No-ID Non-Penetration + Wide Parallel FIFO PostToolUse Matching
        # ------------------------------------------------------------------
        # e.1: 8 `read_file` attempts on `f_den_8` (WITHOUT `id` after transcript-inferred completions #1 & #2,
        #      AND WITH `id`) where denied attempts #3..#8 each receive `PostToolUse` `"error": "hook denied tool execution"`!
        f_den_8 = os.path.join(self.tmp_dir, "f_den_8.py")
        with open(f_den_8, "w", encoding="utf-8") as f:
            f.write("DENIED_EIGHT = 8\n")

        # e.1a: WITHOUT `id` after transcript-inferred completions #1 & #2
        t_den_noid = os.path.join(self.tmp_dir, "v132_den8_noid.jsonl")
        write_jsonl(t_den_noid, [{"step_index": 0, "type": "USER_INPUT", "content": "Read f_den_8"}])
        tc_den_noid = {"name": "read_file", "args": {"Path": f_den_8}}

        for comp_i in (1, 2):
            s_pl = comp_i * 2 - 1
            s_gn = comp_i * 2
            pre_ok = invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-den8-noid", "transcriptPath": t_den_noid, "stepIdx": s_pl, "toolCall": tc_den_noid, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=enf_all,
            )
            self.assertEqual(pre_ok["decision"], "allow")
            append_jsonl(
                t_den_noid,
                [
                    {"step_index": s_pl, "type": "PLANNER_RESPONSE", "tool_calls": [tc_den_noid]},
                    {"step_index": s_gn, "type": "GENERIC", "content": "DENIED_EIGHT = 8\n"},
                ],
            )
            invoke_hook_json(
                "PostInvocation",
                {"conversationId": "c-den8-noid", "transcriptPath": t_den_noid, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=enf_all,
            )

        for att in range(3, 9):
            s_att = att * 2 - 1
            pre_d = invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-den8-noid", "transcriptPath": t_den_noid, "stepIdx": s_att, "toolCall": tc_den_noid, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=enf_all,
            )
            self.assertEqual(pre_d["decision"], "deny", f"No-ID attempt #{att} failed to deny: {pre_d}")
            self.assertIn(f"#{att}", str(pre_d.get("reason", "")), f"Reason did not increment to #{att}: {pre_d}")
            # Deliver PostToolUse denial error (testing both same stepIdx and +1 shifted stepIdx)
            post_s = s_att if (att % 2 == 1) else (s_att + 1)
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "c-den8-noid",
                    "transcriptPath": t_den_noid,
                    "stepIdx": post_s,
                    "error": "hook denied tool execution",
                    "toolCall": tc_den_noid,
                    "workspacePaths": [self.tmp_dir],
                },
                self.data_dir,
                extra_env=enf_all,
            )

        conn_e1 = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
        try:
            outcomes_noid = [
                str(r[0])
                for r in conn_e1.execute(
                    "SELECT outcome FROM read_events WHERE conversation_id = ? ORDER BY seq_num ASC;",
                    ("c-den8-noid",),
                ).fetchall()
            ]
            self.assertEqual(outcomes_noid, ["completed", "completed"] + ["denied"] * 6)
        finally:
            conn_e1.close()

        self.assertEqual(
            invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-den8-noid", "transcriptPath": t_den_noid, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=enf_all,
            ).get("terminationBehavior"),
            "terminate",
        )

        # e.1b: WITH `id` across 8 attempts where #3..#8 receive PostToolUse `"error": "hook denied tool execution"`
        for att in range(1, 9):
            tc_with_id = {"id": f"den_id_{att}", "name": "read_file", "args": {"Path": f_den_8}}
            pre_id = invoke_hook_json(
                "PreToolUse",
                {"conversationId": "c-den8-id", "stepIdx": att * 2, "toolCall": tc_with_id, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=enf_all,
            )
            if att <= 2:
                self.assertEqual(pre_id["decision"], "allow")
                invoke_hook_json(
                    "PostToolUse",
                    {"conversationId": "c-den8-id", "stepIdx": att * 2, "output": "DENIED_EIGHT = 8\n", "toolCall": tc_with_id, "workspacePaths": [self.tmp_dir]},
                    self.data_dir,
                    extra_env=enf_all,
                )
            else:
                self.assertEqual(pre_id["decision"], "deny")
                self.assertIn(f"#{att}", str(pre_id.get("reason", "")))
                invoke_hook_json(
                    "PostToolUse",
                    {
                        "conversationId": "c-den8-id",
                        "stepIdx": att * 2,
                        "error": "hook denied tool execution",
                        "toolCall": tc_with_id,
                        "workspacePaths": [self.tmp_dir],
                    },
                    self.data_dir,
                    extra_env=enf_all,
                )

        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-den8-id", "workspacePaths": [self.tmp_dir]}, self.data_dir, extra_env=enf_all).get("terminationBehavior"),
            "terminate",
        )

        # e.2: Wide Parallel FIFO `PostToolUse` Matching (`step_index=1` with 5 parallel no-ID calls,
        #      including two identical `run_command("echo check")` at `stepIdx=5` -> "out_A" and `stepIdx=6` -> "out_B")
        parallel_5_calls = [
            {"name": "run_command", "args": {"CommandLine": "echo prep_1"}},
            {"name": "run_command", "args": {"CommandLine": "echo prep_2"}},
            {"name": "run_command", "args": {"CommandLine": "echo prep_3"}},
            {"name": "run_command", "args": {"CommandLine": "echo check"}},
            {"name": "run_command", "args": {"CommandLine": "echo check"}},
        ]
        parallel_5_outputs = ["prep_1", "prep_2", "prep_3", "out_A", "out_B"]

        for idx_p, (tc_p, out_p) in enumerate(zip(parallel_5_calls, parallel_5_outputs), start=2):
            invoke_hook_json(
                "PostToolUse",
                {
                    "conversationId": "c-fifo-wide",
                    "stepIdx": idx_p,
                    "output": out_p,
                    "toolCall": tc_p,
                },
                self.data_dir,
                extra_env=enf_all,
            )

        t_fifo = os.path.join(self.tmp_dir, "v132_wide_parallel_fifo.jsonl")
        s_fifo: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "Run 5 parallel commands"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": parallel_5_calls},
        ]
        for idx_p, out_p in enumerate(parallel_5_outputs, start=2):
            s_fifo.append({"step_index": idx_p, "type": "GENERIC", "content": out_p})
        s_fifo.append({"step_index": 7, "type": "PLANNER_RESPONSE", "content": "All five parallel commands finished."})
        write_jsonl(t_fifo, s_fifo)

        self.assertEqual(
            invoke_hook_json("PreInvocation", {"conversationId": "c-fifo-wide", "transcriptPath": t_fifo}, self.data_dir, extra_env=enf_all),
            {},
        )
        conn_e2 = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
        try:
            det_fifo = json.loads(
                str(
                    conn_e2.execute(
                        "SELECT detector_state_json FROM sessions WHERE conversation_id = ?;",
                        ("c-fifo-wide",),
                    ).fetchone()[0]
                )
            )
            self.assertEqual(det_fifo.get("unconsumed_posttool_events"), [])
            self.assertEqual(det_fifo.get("stagnant_tool_seq"), [])
        finally:
            conn_e2.close()

    def test_12_v133_observe_never_masks_enforced_alert_escalation_and_wait_ratio(self) -> None:
        """End-to-end verification of all `v1.3.3` audit & adversarial regression vectors:
        (a) Default tiering (`identical_tool_spin` observe-only NEVER masks Stage 2 `readonly_file_loop`
            hard-stop, and observe alerts do not consume hard-stop `last_alert_at` 300s cooldown).
        (b) Intra-`evaluate_detector_state` candidate priority (`enforce_rules="wakeup_loop"` prioritizes
            hard-enforced `wakeup_loop` over 31x rapid `manage_task(status)` observe candidate).
        (c) P2 wait ratio (`wait_calls * 2 >= streak`): 1 fluke 35s call + 4x 1s fast calls trips
            `terminate` right on Call #5 (`streak=5, wait_calls=1`).
        """
        def _query_session(cid: str) -> Tuple[int, str, int, int]:
            conn_q = sqlite3.connect(os.path.join(self.data_dir, "state_v13.sqlite3"))
            try:
                row_q = conn_q.execute(
                    "SELECT tripped, tripped_rule, tripped_count, pending_read_count "
                    "FROM sessions WHERE conversation_id = ?;",
                    (cid,),
                ).fetchone()
                self.assertIsNotNone(row_q, f"Missing session row for {cid}")
                return int(row_q[0]), str(row_q[1]), int(row_q[2]), int(row_q[3])
            finally:
                conn_q.close()

        # ------------------------------------------------------------------
        # (a) Default Tiering (`identical_tool_spin` observe-only NEVER masks Stage 2 `readonly_file_loop` hard-stop)
        #     + Hard-Stop Bark Alert Escalation Within 300s Cooldown
        # ------------------------------------------------------------------
        bark_hits: List[Dict[str, Any]] = []

        class V133BarkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                bark_hits.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":200}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        bark_srv = http.server.HTTPServer(("127.0.0.1", 0), V133BarkHandler)
        threading.Thread(target=bark_srv.serve_forever, daemon=True).start()
        try:
            bark_url = f"http://127.0.0.1:{bark_srv.server_port}/V133_TOK"
            mask_env = {"AGY_LOOP_GUARD_BARK_URL": bark_url, "AGY_LOOP_GUARD_ALERT_ON_OBSERVE": "1"}

            # Step 2: Session `c-v133-mask` ingests 6 stagnant `call_mcp_tool(get_runtime)` "STOPPED" calls
            t_mask = os.path.join(self.tmp_dir, "v133_mask_spin.jsonl")
            s_mask: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime and read file"}]
            for i in range(6):
                s_mask.append(
                    {
                        "step_index": i * 2 + 1,
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {
                                "name": "call_mcp_tool",
                                "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-mask"}},
                            }
                        ],
                    }
                )
                s_mask.append({"step_index": i * 2 + 2, "type": "GENERIC", "content": '{"state": "STOPPED"}'})
            write_jsonl(t_mask, s_mask)

            obs_out, obs_err = invoke_hook_full(
                "PreInvocation",
                json.dumps({"conversationId": "c-v133-mask", "transcriptPath": t_mask, "workspacePaths": [self.tmp_dir]}).encode("utf-8"),
                self.data_dir,
                extra_env=mask_env,
            )
            self.assertEqual(obs_out, {})
            self.assertIn("observe", obs_err)
            self.assertIn("identical_tool_spin", obs_err)
            obs_tripped, _, _, _ = _query_session("c-v133-mask")
            self.assertEqual(obs_tripped, 0)

            deadline_obs = time.time() + 5.0
            while time.time() < deadline_obs and len(bark_hits) < 1:
                time.sleep(0.05)
            time.sleep(0.15)
            self.assertEqual(len(bark_hits), 1, f"Expected 1 observe Bark alert, got {len(bark_hits)}")

            # Step 3: Immediately afterward (within 300s cooldown) in the SAME session `c-v133-mask`,
            #         perform 5 unchanged `read_file` attempts (#1-#2 allow + PostToolUse ok, #3-#5 deny)
            f_mask = os.path.join(self.tmp_dir, "v133_mask_target.py")
            with open(f_mask, "w", encoding="utf-8") as f:
                f.write("MASK_TARGET = 1\n")

            mask_decs: List[str] = []
            for k in range(1, 6):
                s_read = 12 + k * 2
                tc_read = {"id": f"mro_{k}", "name": "read_file", "args": {"Path": f_mask}}
                p_read: Dict[str, Any] = {
                    "conversationId": "c-v133-mask",
                    "transcriptPath": t_mask,
                    "stepIdx": s_read,
                    "toolCall": tc_read,
                    "workspacePaths": [self.tmp_dir],
                }
                pre_r = invoke_hook_json("PreToolUse", p_read, self.data_dir, extra_env=mask_env)
                mask_decs.append(str(pre_r["decision"]))
                if pre_r.get("decision") == "allow":
                    post_r = dict(p_read)
                    post_r["output"] = "MASK_TARGET = 1\n"
                    invoke_hook_json("PostToolUse", post_r, self.data_dir, extra_env=mask_env)

            self.assertEqual(mask_decs, ["allow", "allow", "deny", "deny", "deny"])
            _, _, _, pending_rc = _query_session("c-v133-mask")
            self.assertEqual(pending_rc, 5)

            mask_term = invoke_hook_json(
                "PreInvocation",
                {"conversationId": "c-v133-mask", "transcriptPath": t_mask, "workspacePaths": [self.tmp_dir]},
                self.data_dir,
                extra_env=mask_env,
            )
            self.assertEqual(mask_term.get("terminationBehavior"), "terminate")
            m_tripped, m_rule, _, _ = _query_session("c-v133-mask")
            self.assertEqual(m_tripped, 1)
            self.assertEqual(m_rule, "readonly_file_loop")

            deadline_hard = time.time() + 5.0
            while time.time() < deadline_hard and len(bark_hits) < 2:
                time.sleep(0.05)
            time.sleep(0.15)
            self.assertEqual(
                len(bark_hits),
                2,
                f"Expected observe + escalated hard-stop Bark alerts (2 total), got {len(bark_hits)}",
            )
            self.assertIn("Observed", str(bark_hits[0].get("body", "")))
            self.assertIn("not stopped", str(bark_hits[0].get("body", "")))
            self.assertIn("Stopped", str(bark_hits[1].get("body", "")))
        finally:
            bark_srv.shutdown()
            bark_srv.server_close()

        # ------------------------------------------------------------------
        # (b) Intra-`evaluate_detector_state` Candidate Priority (`enforce_rules="wakeup_loop"`)
        # ------------------------------------------------------------------
        intra_env = {"AGY_LOOP_GUARD_ENFORCE_RULES": "wakeup_loop"}
        t_intra = os.path.join(self.tmp_dir, "v133_intra_priority.jsonl")
        s_intra: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Monitor task and sync peer"}]
        s_idx = 1
        for i in range(31):
            s_intra.append(
                {
                    "step_index": s_idx,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "manage_task", "args": {"Action": "status", "TaskId": "bg-v133"}}],
                }
            )
            s_intra.append(
                {
                    "step_index": s_idx + 1,
                    "type": "GENERIC",
                    "content": f"Created At: 2026-01-15T10:00:{i:02d}Z\nCompleted At: 2026-01-15T10:00:{i:02d}Z\nTask bg-v133: running",
                }
            )
            s_idx += 2

        for j in range(6):
            s_intra.append(
                {
                    "step_index": s_idx,
                    "type": "SYSTEM_MESSAGE",
                    "content": (
                        f"[Message] timestamp=2026-01-15T10:01:{j * 5:02d}Z sender=worker-peer-9 "
                        f"priority=MESSAGE_PRIORITY_HIGH content=Confirmed stage {j}, please proceed with deployment verification."
                    ),
                }
            )
            s_intra.append(
                {
                    "step_index": s_idx + 1,
                    "type": "PLANNER_RESPONSE",
                    "content": f"Replying to worker-peer-9 for stage {j}.",
                    "tool_calls": [
                        {
                            "name": "send_message",
                            "args": {
                                "Recipient": "worker-peer-9",
                                "Message": f"Acknowledged stage {j}, proceeding with deployment verification now.",
                            },
                        }
                    ],
                }
            )
            s_intra.append({"step_index": s_idx + 2, "type": "GENERIC", "content": "Delivered."})
            s_idx += 3

        write_jsonl(t_intra, s_intra)
        intra_res = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-v133-intra", "transcriptPath": t_intra},
            self.data_dir,
            extra_env=intra_env,
        )
        self.assertEqual(intra_res.get("terminationBehavior"), "terminate")
        in_tripped, in_rule, _, _ = _query_session("c-v133-intra")
        self.assertEqual(in_tripped, 1)
        self.assertEqual(in_rule, "wakeup_loop")

        # ------------------------------------------------------------------
        # (c) P2 Wait Ratio (`wait_calls * 2 >= streak`)
        # ------------------------------------------------------------------
        enf_all = {"AGY_LOOP_GUARD_ENFORCE_RULES": "all"}
        t_wratio = os.path.join(self.tmp_dir, "v133_wait_ratio.jsonl")
        call_windows = [
            ("2026-01-15T10:00:00Z", "2026-01-15T10:00:35Z"),
            ("2026-01-15T10:00:36Z", "2026-01-15T10:00:37Z"),
            ("2026-01-15T10:00:38Z", "2026-01-15T10:00:39Z"),
            ("2026-01-15T10:00:40Z", "2026-01-15T10:00:41Z"),
            ("2026-01-15T10:00:42Z", "2026-01-15T10:00:43Z"),
        ]
        s_wratio: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Connect runtime"}]
        for idx_w, (ts_start, ts_end) in enumerate(call_windows):
            s_wratio.append(
                {
                    "step_index": idx_w * 2 + 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {
                            "name": "call_mcp_tool",
                            "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-wratio"}},
                        }
                    ],
                }
            )
            s_wratio.append(
                {
                    "step_index": idx_w * 2 + 2,
                    "type": "GENERIC",
                    "content": f"Created At: {ts_start}\nCompleted At: {ts_end}\n{{\"state\": \"STOPPED\"}}",
                }
            )
        write_jsonl(t_wratio, s_wratio)

        wratio_res = invoke_hook_json(
            "PreInvocation",
            {"conversationId": "c-v133-wratio", "transcriptPath": t_wratio},
            self.data_dir,
            extra_env=enf_all,
        )
        self.assertEqual(wratio_res.get("terminationBehavior"), "terminate")
        wr_tripped, wr_rule, wr_count, _ = _query_session("c-v133-wratio")
        self.assertEqual(wr_tripped, 1)
        self.assertEqual(wr_rule, "identical_tool_spin")
        self.assertEqual(wr_count, 5)

    def test_13_v134_stepwise_replay_bg_tasks_linux_timeout_single_long_call_and_edge_cases(self) -> None:
        """End-to-end step-by-step lifecycle hook replay (`PreInvocation` -> `PreToolUse` ->
        `PostToolUse` without `output` -> `PostInvocation`) covering all 9 Debian 13 audit gaps:
        (a) High #2: Background `run_command` failure + `[Message]` wakeup re-run loop across fast (`3s`)
            and slow-thinking (`50s` thinking + `12s` bg = `62s >= 60s`) timing profiles, plus exit-0
            changing-output (`"Built shard {i}"`) negative control.
        (b) High #3: Linux `timeout 20 ./flaky_check.sh` & fast-failing `sleep 30 && exit 1` (`1s` wall
            duration) terminating at `#15` vs Windows `timeout /t 20 /nobreak` explicit wait control.
        (c) High #4: Single long-running call (`6000s` training run & single `sleep 60` under
            `max_wait_seconds=60`) never tripping at `streak == 1`, `3x` `sleep 30` tripping at `streak == 3`,
            and `max_wait_calls=6` safety cap tripping right at `#6`.
        (d) Truncated large-output `.system_generated/steps/{step_idx}/output.txt` path normalization.
        (e) Default silent observe (`alert_on_observe=False`) + `--status` `Observed sessions` visibility
            vs `--set alert_on_observe=true` `"Loop Guard AGY (Observe)"` / `"loop_guard_observed"` payloads.
        (f) Paired `BROWSER_HOST_FACTS` + subagent `HIGH` `[Message]` coalesced to 1 wakeup credit.
        (g) Bounded progress `"Finished module k of 10"` exempted + `/btw` `SYSTEM_MESSAGE` unlock.
        (h) `CONFIG_BOUNDS` strict min/max validation via CLI `--set`.
        """
        outer = self
        tmp_dir = self.tmp_dir
        data_dir = self.data_dir

        def _fmt_utc(offset_sec: int) -> str:
            hh = 10 + (offset_sec // 3600)
            mm = (offset_sec % 3600) // 60
            ss = offset_sec % 60
            return f"2026-01-15T{hh:02d}:{mm:02d}:{ss:02d}Z"

        def _query_session(cid: str) -> Tuple[int, str, int]:
            conn_q = sqlite3.connect(os.path.join(data_dir, "state_v13.sqlite3"))
            try:
                row_q = conn_q.execute(
                    "SELECT tripped, tripped_rule, tripped_count FROM sessions WHERE conversation_id = ?;",
                    (cid,),
                ).fetchone()
                outer.assertIsNotNone(row_q, f"Missing session row for {cid}")
                return int(row_q[0]), str(row_q[1]), int(row_q[2])
            finally:
                conn_q.close()

        class StepReplaySession:
            """Realistic step-by-step lifecycle hook replay helper matching official Antigravity
            execution order (`PreInvocation` -> `PreToolUse` -> `PostToolUse` without `output` -> `PostInvocation`).
            """

            def __init__(
                self,
                conv_id: str,
                transcript_name: str,
                user_prompt: str = "Execute task",
                extra_env: Optional[Dict[str, str]] = None,
            ) -> None:
                self.conv_id = conv_id
                self.transcript_path = os.path.join(tmp_dir, transcript_name)
                self.user_prompt = user_prompt
                self.extra_env = extra_env
                write_jsonl(
                    self.transcript_path,
                    [{"step_index": 0, "type": "USER_INPUT", "content": user_prompt}],
                )
                self.next_step_idx = 1
                self._sent_initial_input = False

            def append_system_message(self, content: str) -> int:
                sidx = self.next_step_idx
                self.next_step_idx += 1
                append_jsonl(
                    self.transcript_path,
                    [{"step_index": sidx, "type": "SYSTEM_MESSAGE", "content": content}],
                )
                return sidx

            def invoke_pre_invocation(self) -> Tuple[Dict[str, Any], str]:
                payload: Dict[str, Any] = {
                    "conversationId": self.conv_id,
                    "transcriptPath": self.transcript_path,
                    "workspacePaths": [tmp_dir],
                }
                if not self._sent_initial_input:
                    payload["lastUserInput"] = self.user_prompt
                    self._sent_initial_input = True
                return invoke_hook_full(
                    "PreInvocation",
                    json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    data_dir,
                    extra_env=self.extra_env,
                )

            def invoke_post_invocation(self) -> Tuple[Dict[str, Any], str]:
                payload: Dict[str, Any] = {
                    "conversationId": self.conv_id,
                    "transcriptPath": self.transcript_path,
                    "workspacePaths": [tmp_dir],
                }
                return invoke_hook_full(
                    "PostInvocation",
                    json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                    data_dir,
                    extra_env=self.extra_env,
                )

            def step_turn(
                self,
                content: str = "",
                tool_calls: Optional[List[Dict[str, Any]]] = None,
                generic_outputs: Optional[List[Any]] = None,
            ) -> Dict[str, Any]:
                pre_out, _ = self.invoke_pre_invocation()
                if pre_out.get("terminationBehavior") == "terminate":
                    return pre_out

                s_pl = self.next_step_idx
                self.next_step_idx += 1
                pl_rec: Dict[str, Any] = {
                    "step_index": s_pl,
                    "type": "PLANNER_RESPONSE",
                    "content": content,
                }
                if tool_calls:
                    pl_rec["tool_calls"] = tool_calls
                append_jsonl(self.transcript_path, [pl_rec])

                if tool_calls:
                    gen_list = generic_outputs if generic_outputs is not None else ([""] * len(tool_calls))
                    for tc, gen_item in zip(tool_calls, gen_list):
                        s_gn = self.next_step_idx
                        self.next_step_idx += 1
                        gen_text = gen_item(s_gn) if callable(gen_item) else str(gen_item)
                        tool_payload: Dict[str, Any] = {
                            "conversationId": self.conv_id,
                            "transcriptPath": self.transcript_path,
                            "stepIdx": s_gn,
                            "toolCall": tc,
                            "workspacePaths": [tmp_dir],
                        }
                        pre_t = invoke_hook_json(
                            "PreToolUse",
                            tool_payload,
                            data_dir,
                            extra_env=self.extra_env,
                        )
                        outer.assertEqual(pre_t.get("decision"), "allow")
                        # Official PostToolUse spec: NO `output` field!
                        post_t = invoke_hook_json(
                            "PostToolUse",
                            tool_payload,
                            data_dir,
                            extra_env=self.extra_env,
                        )
                        outer.assertEqual(post_t, {})
                        append_jsonl(
                            self.transcript_path,
                            [{"step_index": s_gn, "type": "GENERIC", "content": gen_text}],
                        )

                post_out, _ = self.invoke_post_invocation()
                return post_out

        enf_all = {"AGY_LOOP_GUARD_ENFORCE_RULES": "all"}

        # ------------------------------------------------------------------
        # (a) High #2 — Background `run_command` Failure + `[Message]` Wakeup Re-Run Loop
        # ------------------------------------------------------------------
        def _bg_generic(t_launch: int, step_no: int) -> str:
            return (
                f"Created At: {_fmt_utc(t_launch)}\n"
                f"Tool is running as a background task with task id: c-bg/task-{step_no}\n"
                f"Task logs are available at: file:///tmp/.system_generated/tasks/task-{step_no}.log\n"
                "Log output:\nBooting...\n"
            )

        def _bg_wakeup_fail(t_finish: int, step_no: int) -> str:
            return (
                f"[Message] timestamp={_fmt_utc(t_finish)} sender=c-bg/task-{step_no} "
                f'priority=MESSAGE_PRIORITY_HIGH content=Task id "c-bg/task-{step_no}" finished with result:\n'
                "Command exited with code 1.\n\n"
                "Command output:\nConnection refused\n"
                f"Log: file:///tmp/.system_generated/tasks/task-{step_no}.log"
            )

        deploy_tc = [{"name": "run_command", "args": {"CommandLine": "./deploy_worker.sh"}}]

        for profile_name, bg_dur_sec, think_gap_sec in (
            ("fast_3s", 3, 1),
            ("slow_think_62s", 12, 50),
        ):
            cid_bg = f"c-v134-bg-{profile_name}"
            rep_bg = StepReplaySession(
                cid_bg,
                f"v134_bg_{profile_name}.jsonl",
                user_prompt="Deploy background worker",
                extra_env=enf_all,
            )
            # Initial background command launch (step 0) before the 6 wakeup re-run rounds
            cur_t = 0
            init_res = rep_bg.step_turn(
                content="Starting background worker deployment.",
                tool_calls=deploy_tc,
                generic_outputs=[_bg_generic(cur_t, 0)],
            )
            self.assertEqual(init_res, {})
            cur_t += bg_dur_sec
            rep_bg.append_system_message(_bg_wakeup_fail(cur_t, 0))

            for round_no in range(1, 7):
                cur_t += think_gap_sec
                turn_res = rep_bg.step_turn(
                    content="Retrying background worker deployment after failure.",
                    tool_calls=deploy_tc,
                    generic_outputs=[_bg_generic(cur_t, round_no)],
                )
                if round_no < 6:
                    self.assertEqual(
                        turn_res,
                        {},
                        f"Profile {profile_name} tripped prematurely on Round {round_no}: {turn_res}",
                    )
                    cur_t += bg_dur_sec
                    rep_bg.append_system_message(_bg_wakeup_fail(cur_t, round_no))
                else:
                    self.assertEqual(
                        turn_res.get("terminationBehavior"),
                        "terminate",
                        f"Profile {profile_name} failed to terminate on Round 6: {turn_res}",
                    )
                    bg_tripped, bg_rule, bg_cnt = _query_session(cid_bg)
                    self.assertEqual(bg_tripped, 1)
                    self.assertEqual(bg_rule, "wakeup_loop")
                    self.assertEqual(bg_cnt, 6)

        # Negative control: 8 wakeup rounds of background commands exiting 0 with changing output ("Built shard {i}")
        rep_bg_ok = StepReplaySession(
            "c-v134-bg-shards-ok",
            "v134_bg_shards_ok.jsonl",
            user_prompt="Build all shards in background",
            extra_env=enf_all,
        )
        t_ok = 0
        self.assertEqual(
            rep_bg_ok.step_turn(
                content="Launching shard build 0.",
                tool_calls=[{"name": "run_command", "args": {"CommandLine": "./build_next_shard.sh"}}],
                generic_outputs=[_bg_generic(t_ok, 0)],
            ),
            {},
        )
        t_ok += 4
        rep_bg_ok.append_system_message(
            f"[Message] timestamp={_fmt_utc(t_ok)} sender=c-bg/task-0 "
            'priority=MESSAGE_PRIORITY_HIGH content=Task id "c-bg/task-0" finished with result:\n'
            "Command exited with code 0.\n\n"
            "Command output:\nBuilt shard 0\n"
            "Log: file:///tmp/.system_generated/tasks/task-0.log"
        )
        for shard_i in range(1, 9):
            t_ok += 2
            res_shard = rep_bg_ok.step_turn(
                content=f"Launching shard build {shard_i}.",
                tool_calls=[{"name": "run_command", "args": {"CommandLine": "./build_next_shard.sh"}}],
                generic_outputs=[_bg_generic(t_ok, shard_i)],
            )
            self.assertEqual(res_shard, {}, f"False positive on progressing bg shard {shard_i}: {res_shard}")
            t_ok += 4
            rep_bg_ok.append_system_message(
                f"[Message] timestamp={_fmt_utc(t_ok)} sender=c-bg/task-{shard_i} "
                f'priority=MESSAGE_PRIORITY_HIGH content=Task id "c-bg/task-{shard_i}" finished with result:\n'
                "Command exited with code 0.\n\n"
                f"Command output:\nBuilt shard {shard_i}\n"
                f"Log: file:///tmp/.system_generated/tasks/task-{shard_i}.log"
            )
        pre_after_8, _ = rep_bg_ok.invoke_pre_invocation()
        self.assertEqual(pre_after_8, {})
        ok_tripped, _, _ = _query_session("c-v134-bg-shards-ok")
        self.assertEqual(ok_tripped, 0)

        # ------------------------------------------------------------------
        # (b) High #3 — Linux `timeout 20 failing_cmd` vs Windows `timeout /t 20`
        # ------------------------------------------------------------------
        # b.1: Linux `timeout 20 ./flaky_check.sh` failing in 1s x 15 -> terminates right at #15
        rep_lnx_to = StepReplaySession(
            "c-v134-linux-timeout",
            "v134_linux_timeout.jsonl",
            user_prompt="Run flaky check under timeout",
            extra_env=enf_all,
        )
        for i in range(1, 16):
            t_s = (i - 1) * 2
            res_lt = rep_lnx_to.step_turn(
                tool_calls=[{"name": "run_command", "args": {"CommandLine": "timeout 20 ./flaky_check.sh"}}],
                generic_outputs=[
                    f"Created At: {_fmt_utc(t_s)}\nCompleted At: {_fmt_utc(t_s + 1)}\nCommand exited with code 1.\ncheck failed"
                ],
            )
            if i < 15:
                self.assertEqual(res_lt, {}, f"Linux timeout tripped early at #{i}: {res_lt}")
            else:
                self.assertEqual(res_lt.get("terminationBehavior"), "terminate")
        lt_tripped, lt_rule, lt_cnt = _query_session("c-v134-linux-timeout")
        self.assertEqual((lt_tripped, lt_rule, lt_cnt), (1, "identical_tool_spin", 15))

        # b.2: `"sleep 30 && exit 1"` in CommandLine yet actually fails in 1s wall-clock x 15 -> terminates at #15
        rep_fast_slp = StepReplaySession(
            "c-v134-fast-sleep-fail",
            "v134_fast_sleep_fail.jsonl",
            user_prompt="Run command with literal sleep token that fails fast",
            extra_env=enf_all,
        )
        for i in range(1, 16):
            t_s = (i - 1) * 2
            res_fs = rep_fast_slp.step_turn(
                tool_calls=[{"name": "run_command", "args": {"CommandLine": "sleep 30 && exit 1"}}],
                generic_outputs=[
                    f"Created At: {_fmt_utc(t_s)}\nCompleted At: {_fmt_utc(t_s + 1)}\nCommand exited with code 1."
                ],
            )
            if i < 15:
                self.assertEqual(res_fs, {}, f"Fast-failing sleep 30 tripped early at #{i}: {res_fs}")
            else:
                self.assertEqual(res_fs.get("terminationBehavior"), "terminate")
        fs_tripped, fs_rule, fs_cnt = _query_session("c-v134-fast-sleep-fail")
        self.assertEqual((fs_tripped, fs_rule, fs_cnt), (1, "identical_tool_spin", 15))

        # b.3: Control — Windows `timeout /t 20 /nobreak` (without Completed At AND with 20s duration) x 15 -> {}
        rep_win_to_no_hdr = StepReplaySession(
            "c-v134-win-timeout-nohdr",
            "v134_win_timeout_nohdr.jsonl",
            user_prompt="Wait with Windows timeout no header",
            extra_env=enf_all,
        )
        rep_win_to_20s = StepReplaySession(
            "c-v134-win-timeout-20s",
            "v134_win_timeout_20s.jsonl",
            user_prompt="Wait with Windows timeout 20s",
            extra_env=enf_all,
        )
        for i in range(15):
            self.assertEqual(
                rep_win_to_no_hdr.step_turn(
                    tool_calls=[{"name": "run_command", "args": {"CommandLine": "timeout /t 20 /nobreak"}}],
                    generic_outputs=["Waiting for 0 seconds, press CTRL+C to quit ...\nCommand exited with code 0."],
                ),
                {},
            )
            self.assertEqual(
                rep_win_to_20s.step_turn(
                    tool_calls=[{"name": "run_command", "args": {"CommandLine": "timeout /t 20 /nobreak"}}],
                    generic_outputs=[
                        f"Created At: {_fmt_utc(i * 20)}\nCompleted At: {_fmt_utc((i + 1) * 20)}\n"
                        "Waiting for 0 seconds, press CTRL+C to quit ...\nCommand exited with code 0."
                    ],
                ),
                {},
            )
        self.assertEqual(_query_session("c-v134-win-timeout-nohdr")[0], 0)
        self.assertEqual(_query_session("c-v134-win-timeout-20s")[0], 0)

        # ------------------------------------------------------------------
        # (c) High #4 — Single Long-Running Call (`streak == 1`) NEVER Trips + `max_wait_calls` Safety Cap
        # ------------------------------------------------------------------
        # c.1: Single 6000s training command (`10:00:00Z` -> `11:40:00Z`, `6000 >= 5400`) -> {} (`tripped == 0`)
        rep_single_6000 = StepReplaySession(
            "c-v134-single-6000",
            "v134_single_6000.jsonl",
            user_prompt="Run full training epoch",
            extra_env=enf_all,
        )
        res_6000 = rep_single_6000.step_turn(
            tool_calls=[{"name": "run_command", "args": {"CommandLine": "python train_model.py --epochs 50"}}],
            generic_outputs=[
                "Created At: 2026-01-15T10:00:00Z\nCompleted At: 2026-01-15T11:40:00Z\n"
                "Command exited with code 0.\nTraining finished."
            ],
        )
        self.assertEqual(res_6000, {})
        self.assertEqual(rep_single_6000.invoke_pre_invocation()[0], {})
        self.assertEqual(_query_session("c-v134-single-6000")[0], 0)

        try:
            self._set_config("max_wait_seconds=60", extra_env=enf_all)

            # c.2a: Single `sleep 60` under `max_wait_seconds=60` -> {} (`streak == 1` never trips!)
            rep_single_60 = StepReplaySession(
                "c-v134-single-sleep60",
                "v134_single_sleep60.jsonl",
                user_prompt="Wait 60 seconds once",
                extra_env=enf_all,
            )
            self.assertEqual(
                rep_single_60.step_turn(
                    tool_calls=[{"name": "run_command", "args": {"CommandLine": "sleep 60"}}],
                    generic_outputs=[
                        "Created At: 2026-01-15T10:00:00Z\nCompleted At: 2026-01-15T10:01:00Z\nCommand exited with code 0."
                    ],
                ),
                {},
            )
            self.assertEqual(_query_session("c-v134-single-sleep60")[0], 0)

            # c.2b: Unchanging `sleep 30` repeated 3 times (`streak == 3`, `total_wait_sec >= 60`) -> terminates at #3
            rep_slp30_3 = StepReplaySession(
                "c-v134-sleep30-streak3",
                "v134_sleep30_streak3.jsonl",
                user_prompt="Poll with 30s sleep",
                extra_env=enf_all,
            )
            for k in range(1, 4):
                res_s30 = rep_slp30_3.step_turn(
                    tool_calls=[{"name": "run_command", "args": {"CommandLine": "sleep 30"}}],
                    generic_outputs=[
                        f"Created At: {_fmt_utc((k - 1) * 30)}\nCompleted At: {_fmt_utc(k * 30)}\nCommand exited with code 0."
                    ],
                )
                if k < 3:
                    self.assertEqual(res_s30, {}, f"sleep 30 under max_wait_seconds=60 tripped at streak={k}: {res_s30}")
                else:
                    self.assertEqual(res_s30.get("terminationBehavior"), "terminate")
            self.assertEqual(_query_session("c-v134-sleep30-streak3"), (1, "identical_tool_spin", 3))

            # c.3: `max_wait_calls=6` with `max_wait_seconds=86400` + `6x` unchanging `sleep 30` -> terminates at #6
            self._set_config("max_wait_seconds=86400", extra_env=enf_all)
            self._set_config("max_wait_calls=6", extra_env=enf_all)
            rep_mwc6 = StepReplaySession(
                "c-v134-max-wait-calls-6",
                "v134_max_wait_calls_6.jsonl",
                user_prompt="Wait with max_wait_calls=6 cap",
                extra_env=enf_all,
            )
            for k in range(1, 7):
                res_mwc = rep_mwc6.step_turn(
                    tool_calls=[{"name": "run_command", "args": {"CommandLine": "sleep 30"}}],
                    generic_outputs=[
                        f"Created At: {_fmt_utc((k - 1) * 30)}\nCompleted At: {_fmt_utc(k * 30)}\nCommand exited with code 0."
                    ],
                )
                if k < 6:
                    self.assertEqual(res_mwc, {}, f"max_wait_calls=6 tripped early at call #{k}: {res_mwc}")
                else:
                    self.assertEqual(res_mwc.get("terminationBehavior"), "terminate")
            self.assertEqual(_query_session("c-v134-max-wait-calls-6"), (1, "identical_tool_spin", 6))
        finally:
            self._set_config("max_wait_seconds=5400", extra_env=enf_all)
            self._set_config("max_wait_calls=90", extra_env=enf_all)

        # ------------------------------------------------------------------
        # (d) Truncated Large-Output Step Path Normalization
        # ------------------------------------------------------------------
        rep_trunc = StepReplaySession(
            "c-v134-trunc-step-norm",
            "v134_trunc_step_norm.jsonl",
            user_prompt="Inspect verbose build log",
            extra_env=enf_all,
        )
        for i in range(1, 16):
            t_s = (i - 1) * 2

            def _make_trunc_gen(step_idx_val: int, ts_base: int = t_s) -> str:
                return (
                    f"Created At: {_fmt_utc(ts_base)}\nCompleted At: {_fmt_utc(ts_base + 1)}\n"
                    "The tool's output was truncated due to being too long. You can find the full output in a file at "
                    f"file:///workspace/.system_generated/steps/{step_idx_val}/output.txt.\n"
                    "Identical body...\nCommand exited with code 0."
                )

            res_tr = rep_trunc.step_turn(
                tool_calls=[{"name": "run_command", "args": {"CommandLine": "python dump_verbose_report.py"}}],
                generic_outputs=[_make_trunc_gen],
            )
            if i < 15:
                self.assertEqual(res_tr, {}, f"Truncated output command tripped early at #{i}: {res_tr}")
            else:
                self.assertEqual(res_tr.get("terminationBehavior"), "terminate")
        self.assertEqual(_query_session("c-v134-trunc-step-norm"), (1, "identical_tool_spin", 15))

        # ------------------------------------------------------------------
        # (e) Observe Default Silence (`alert_on_observe=False`), `"Observed"` Payload Wording, & `--status`
        # ------------------------------------------------------------------
        obs_bark_hits: List[Dict[str, Any]] = []
        obs_webhook_hits: List[Dict[str, Any]] = []

        class V134BarkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                obs_bark_hits.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":200}')

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        class V134WebhookHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ln = int(self.headers.get("Content-Length", "0"))
                obs_webhook_hits.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        obs_bark_srv = http.server.HTTPServer(("127.0.0.1", 0), V134BarkHandler)
        obs_hook_srv = http.server.HTTPServer(("127.0.0.1", 0), V134WebhookHandler)
        threading.Thread(target=obs_bark_srv.serve_forever, daemon=True).start()
        threading.Thread(target=obs_hook_srv.serve_forever, daemon=True).start()
        try:
            obs_env = {
                "AGY_LOOP_GUARD_BARK_URL": f"http://127.0.0.1:{obs_bark_srv.server_port}/OBS_TOK",
                "AGY_LOOP_GUARD_WEBHOOK": f"http://127.0.0.1:{obs_hook_srv.server_port}/webhook",
            }
            # Ensure default tiering & default alert_on_observe=False
            self._set_config("enforce_rules=empty_continuation,verbatim_repeat,readonly_file_loop")
            self._set_config("alert_on_observe=false")

            rep_obs_silent = StepReplaySession(
                "c-v134-obs-silent",
                "v134_obs_silent.jsonl",
                user_prompt="Check runtime status",
                extra_env=obs_env,
            )
            mcp_stopped_tc = [
                {
                    "name": "call_mcp_tool",
                    "args": {"ServerName": "colab", "ToolName": "get_runtime", "Arguments": {"id": "rt-obs-134"}},
                }
            ]
            for _ in range(5):
                self.assertEqual(
                    rep_obs_silent.step_turn(tool_calls=mcp_stopped_tc, generic_outputs=['{"state": "STOPPED"}']),
                    {},
                )
            time.sleep(0.5)
            self.assertEqual(len(obs_bark_hits), 0, f"Expected 0 Bark pushes under alert_on_observe=False, got {obs_bark_hits}")
            self.assertEqual(len(obs_webhook_hits), 0, f"Expected 0 Webhook pushes under alert_on_observe=False, got {obs_webhook_hits}")

            st_obs_proc = subprocess.run(
                [sys.executable, SCRIPT_PATH, "--status"],
                cwd=REPO_ROOT,
                env=clean_test_env(data_dir, obs_env),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=True,
            )
            st_obs_out = st_obs_proc.stdout.decode("utf-8", errors="replace")
            self.assertIn("Observed sessions", st_obs_out)
            self.assertIn("c-v134-obs-silent", st_obs_out)
            self.assertIn("identical_tool_spin", st_obs_out)

            # Now opt into `--set alert_on_observe=true` on a fresh session
            self._set_config("alert_on_observe=true")
            rep_obs_loud = StepReplaySession(
                "c-v134-obs-loud",
                "v134_obs_loud.jsonl",
                user_prompt="Check runtime status loud",
                extra_env=obs_env,
            )
            for _ in range(5):
                self.assertEqual(
                    rep_obs_loud.step_turn(tool_calls=mcp_stopped_tc, generic_outputs=['{"state": "STOPPED"}']),
                    {},
                )
            deadline_loud = time.time() + 5.0
            while time.time() < deadline_loud and (len(obs_bark_hits) < 1 or len(obs_webhook_hits) < 1):
                time.sleep(0.05)
            time.sleep(0.15)
            self.assertEqual(len(obs_bark_hits), 1, f"Expected 1 Bark observe alert, got {obs_bark_hits}")
            self.assertEqual(len(obs_webhook_hits), 1, f"Expected 1 Webhook observe alert, got {obs_webhook_hits}")
            self.assertEqual(obs_bark_hits[0].get("title"), "Loop Guard AGY (Observe)")
            self.assertIn("Observed identical_tool_spin (not stopped", str(obs_bark_hits[0].get("body", "")))
            self.assertEqual(obs_webhook_hits[0].get("event"), "loop_guard_observed")
        finally:
            self._set_config("alert_on_observe=false")
            obs_bark_srv.shutdown()
            obs_bark_srv.server_close()
            obs_hook_srv.shutdown()
            obs_hook_srv.server_close()

        # ------------------------------------------------------------------
        # (f) Paired `BROWSER_HOST_FACTS` + Subagent `HIGH` `[Message]` Coalesced to 1 Wakeup Credit
        # ------------------------------------------------------------------
        rep_bhf_pair = StepReplaySession(
            "c-v134-bhf-coalesce",
            "v134_bhf_coalesce.jsonl",
            user_prompt="Verify login page via browser subagent",
            extra_env=enf_all,
        )
        # Pre-wakeup Turn #0 ("waiting for subagent"): unjustified_streak = 1
        self.assertEqual(
            rep_bhf_pair.step_turn(content="Dispatched browser check; waiting for subagent report."),
            {},
        )
        rep_bhf_pair.append_system_message(
            "[Message] timestamp=2026-01-15T10:05:00Z sender=system "
            "priority=MESSAGE_PRIORITY_LOW content=[BROWSER_HOST_FACTS subagent=browser-sub-1 visited=https://example.com/login]"
        )
        rep_bhf_pair.append_system_message(
            "[Message] timestamp=2026-01-15T10:05:00Z sender=browser-sub-1 "
            "priority=MESSAGE_PRIORITY_HIGH content=Login page verified"
        )
        distinct_empty_replies = [
            "Alpha verification complete: browser subagent confirmed the login form rendered cleanly.",
            "Bravo follow-up note: TLS certificate chain and HSTS response headers matched policy.",
            "Charlie layout audit: OAuth redirect button alignment passed viewport checks on desktop.",
            "Delta cookie inspection: HttpOnly and SameSite=Lax attributes were present on session cookie.",
            "Echo accessibility review: ARIA labels and tab focus order covered both credential fields.",
        ]
        # Post-wakeup #1..#4 (total 5 tool-free replies including #0):
        # #1 consumes the 1 coalesced wakeup credit (+0 -> streak stays 1); #2..#4 -> streak = 2, 3, 4 (< 5) -> {}
        for idx_r in range(4):
            res_emp = rep_bhf_pair.step_turn(content=distinct_empty_replies[idx_r])
            self.assertEqual(res_emp, {}, f"Paired wakeup coalescing tripped early at post-wakeup turn #{idx_r + 1}: {res_emp}")
        # Post-wakeup #5 (6th tool-free reply total -> unjustified_streak == 5 == max_empty_continuations):
        # Proves paired messages granted EXACTLY 1 credit (if 2 credits, #5 would still return {})!
        res_emp_5 = rep_bhf_pair.step_turn(content=distinct_empty_replies[4])
        self.assertEqual(
            res_emp_5.get("terminationBehavior"),
            "terminate",
            f"Paired BROWSER_HOST_FACTS + subagent message granted >1 credit (did not trip on #5): {res_emp_5}",
        )
        self.assertEqual(_query_session("c-v134-bhf-coalesce"), (1, "empty_continuation", 5))

        # ------------------------------------------------------------------
        # (g) Bounded Progress `"Finished module k of 10"` Exempted + `/btw` Unlocks `wakeup_loop`
        # ------------------------------------------------------------------
        rep_mod_ok = StepReplaySession(
            "c-v134-mod-prog-ok",
            "v134_mod_prog_ok.jsonl",
            user_prompt="Coordinate 10 module migrations with worker-mod",
            extra_env=enf_all,
        )
        for k in range(1, 9):
            rep_mod_ok.append_system_message(
                f"[Message] timestamp={_fmt_utc(k * 5)} sender=worker-mod "
                f"priority=MESSAGE_PRIORITY_HIGH content=Finished module {k} of 10, ready for next assignment."
            )
            res_mod = rep_mod_ok.step_turn(
                content=f"Dispatching module {k + 1} of 10.",
                tool_calls=[
                    {
                        "name": "send_message",
                        "args": {"Recipient": "worker-mod", "Message": f"Proceed with module {k + 1} of 10."},
                    }
                ],
                generic_outputs=["Delivered."],
            )
            self.assertEqual(res_mod, {}, f"Bounded progress 'Finished module {k} of 10' false-positived: {res_mod}")
        self.assertEqual(_query_session("c-v134-mod-prog-ok")[0], 0)

        rep_mod_stuck = StepReplaySession(
            "c-v134-mod-stuck",
            "v134_mod_stuck.jsonl",
            user_prompt="Coordinate stuck module migration",
            extra_env=enf_all,
        )
        for j in range(1, 7):
            rep_mod_stuck.append_system_message(
                f"[Message] timestamp={_fmt_utc(100 + j * 5)} sender=worker-mod "
                "priority=MESSAGE_PRIORITY_HIGH content=Finished module 2 of 10, waiting on lock."
            )
            res_st = rep_mod_stuck.step_turn(
                content="Asking worker-mod to retry lock for module 2 of 10.",
                tool_calls=[
                    {
                        "name": "send_message",
                        "args": {"Recipient": "worker-mod", "Message": "Retry acquiring lock for module 2 of 10."},
                    }
                ],
                generic_outputs=["Delivered."],
            )
            if j < 6:
                self.assertEqual(res_st, {})
            else:
                self.assertEqual(res_st.get("terminationBehavior"), "terminate")
        self.assertEqual(_query_session("c-v134-mod-stuck"), (1, "wakeup_loop", 6))

        # Append `/btw` SYSTEM_MESSAGE from `sender=user` -> `PreInvocation` MUST unlock (`{}`)!
        rep_mod_stuck.append_system_message(
            "[Message] timestamp=2026-01-15T10:10:00Z sender=user content=/btw abort worker sync and summarize"
        )
        btw_unlock_out, _ = rep_mod_stuck.invoke_pre_invocation()
        self.assertEqual(btw_unlock_out, {})
        self.assertEqual(_query_session("c-v134-mod-stuck")[0], 0)

        # ------------------------------------------------------------------
        # (h) `CONFIG_BOUNDS` Min/Max Validation via `--set`
        # ------------------------------------------------------------------
        bounds_data_dir = os.path.join(tmp_dir, "v134_bounds_state")
        os.makedirs(bounds_data_dir, exist_ok=True)

        def _run_set_bounds(kv: str) -> subprocess.CompletedProcess:  # type: ignore[type-arg]
            return subprocess.run(
                [sys.executable, SCRIPT_PATH, "--set", kv],
                cwd=REPO_ROOT,
                env=clean_test_env(bounds_data_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )

        for key_b in ("max_wait_seconds", "max_wait_calls", "similarity_threshold", "alert_cooldown_sec"):
            self.assertIn(key_b, loop_guard.CONFIG_BOUNDS, f"Missing {key_b} in CONFIG_BOUNDS")
            lo_b, hi_b = loop_guard.CONFIG_BOUNDS[key_b]
            if isinstance(loop_guard.DEFAULT_CONFIG[key_b], float):
                below_s = f"{lo_b - 0.01:.2f}"
                above_s = f"{hi_b + 0.01:.2f}"
                min_s = f"{lo_b:.2f}"
                max_s = f"{hi_b:.2f}"
            else:
                below_s = str(int(lo_b) - 1)
                above_s = str(int(hi_b) + 1)
                min_s = str(int(lo_b))
                max_s = str(int(hi_b))

            p_below = _run_set_bounds(f"{key_b}={below_s}")
            self.assertEqual(p_below.returncode, 1, f"--set {key_b}={below_s} should fail (rc=1)")
            p_above = _run_set_bounds(f"{key_b}={above_s}")
            self.assertEqual(p_above.returncode, 1, f"--set {key_b}={above_s} should fail (rc=1)")

            p_min = _run_set_bounds(f"{key_b}={min_s}")
            self.assertEqual(p_min.returncode, 0, f"--set {key_b}={min_s} failed: {p_min.stdout!r} {p_min.stderr!r}")
            with open(os.path.join(bounds_data_dir, "config.json"), "r", encoding="utf-8") as f:
                cfg_min = json.load(f)
            self.assertAlmostEqual(float(cfg_min[key_b]), float(min_s), places=4)

            p_max = _run_set_bounds(f"{key_b}={max_s}")
            self.assertEqual(p_max.returncode, 0, f"--set {key_b}={max_s} failed: {p_max.stdout!r} {p_max.stderr!r}")
            with open(os.path.join(bounds_data_dir, "config.json"), "r", encoding="utf-8") as f:
                cfg_max = json.load(f)
            self.assertAlmostEqual(float(cfg_max[key_b]), float(max_s), places=4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
