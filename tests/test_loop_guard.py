#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit and integration tests for Loop Guard AGY (`v1.1.0`)."""

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_PATH = os.path.join(REPO_ROOT, "scripts", "loop_guard.py")
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

import loop_guard  # noqa: E402


def write_jsonl(path: str, steps: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for st in steps:
            f.write(json.dumps(st, ensure_ascii=False) + "\n")


def invoke_hook_subprocess(
    payload: Dict[str, Any],
    plugin_data_dir: str,
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    env = os.environ.copy()
    env["PLUGIN_DATA"] = plugin_data_dir
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, SCRIPT_PATH],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO_ROOT,
        env=env,
        timeout=10,
        check=True,
    )
    out_raw = proc.stdout.decode("utf-8").strip()
    assert out_raw, f"Expected JSON on stdout, got empty (stderr={proc.stderr.decode('utf-8', errors='replace')})"
    return json.loads(out_raw)


class LoopGuardTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="loop_guard_test_")
        self.plugin_data = os.path.join(self.tmp_dir, "plugin_data")
        os.makedirs(self.plugin_data, exist_ok=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _simulate_readonly_step(
        self,
        conv_id: str,
        transcript_path: str,
        steps: List[Dict[str, Any]],
        tool_name: str,
        tool_args: Dict[str, Any],
        user_prompt: str = "Analyze files",
    ) -> tuple[Dict[str, Any], Dict[str, Any]]:
        str_args = {k: json.dumps(v, ensure_ascii=False) if isinstance(v, str) else str(v) for k, v in tool_args.items()}
        planner_idx = len(steps)
        steps.append(
            {
                "step_index": planner_idx,
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": tool_name, "args": str_args}],
            }
        )
        write_jsonl(transcript_path, steps)

        pre_tool_out = invoke_hook_subprocess(
            {
                "conversationId": conv_id,
                "transcriptPath": transcript_path,
                "cwd": self.tmp_dir,
                "workspacePaths": [self.tmp_dir],
                "lastUserInput": user_prompt,
                "hookEventName": "PreToolUse",
                "stepIdx": planner_idx + 1,
                "toolCall": {"id": f"tc_{planner_idx}", "name": tool_name, "args": tool_args},
            },
            self.plugin_data,
        )

        steps.append(
            {
                "step_index": planner_idx + 1,
                "source": "MODEL",
                "type": "GENERIC",
                "content": "DENIED" if pre_tool_out.get("decision") == "deny" else "file lines...",
            }
        )
        write_jsonl(transcript_path, steps)

        pre_inv_out = invoke_hook_subprocess(
            {
                "conversationId": conv_id,
                "transcriptPath": transcript_path,
                "cwd": self.tmp_dir,
                "workspacePaths": [self.tmp_dir],
                "lastUserInput": user_prompt,
                "hookEventName": "PreInvocation",
            },
            self.plugin_data,
        )
        return pre_tool_out, pre_inv_out

    def test_01_repetitive_self_continuation_reentry_lock_and_unlock(self) -> None:
        """Verifies repeated text replies stop at 3, subsequent re-entries are blocked locally,
        and a new user message unlocks the session automatically.
        """
        with open(os.path.join(self.plugin_data, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"reentry_max_sleep_sec": 0.0}, f)

        conv_id = "conv-repeat-lock-01"
        transcript_path = os.path.join(self.tmp_dir, "repeat_lock.jsonl")
        steps: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "检查当前配置并输出结果"},
        ]
        write_jsonl(transcript_path, steps)

        base_payload = {
            "conversationId": conv_id,
            "transcriptPath": transcript_path,
            "lastUserInput": "检查当前配置并输出结果",
            "hookEventName": "PreInvocation",
            "invocationNum": 0,
        }

        for t in range(1, 3):
            steps.append(
                {
                    "step_index": len(steps),
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "read_file", "args": {"Path": f"config_{t}.json"}}],
                }
            )
            steps.append({"step_index": len(steps), "type": "GENERIC", "content": "{}"})
            write_jsonl(transcript_path, steps)
            self.assertEqual(invoke_hook_subprocess(base_payload, self.plugin_data), {})

        actual_replies = 2
        blocked = 0
        banners = 0
        for attempt in range(25):
            pre_out = invoke_hook_subprocess(dict(base_payload, hookEventName="PreInvocation"), self.plugin_data)
            if pre_out.get("terminationBehavior") == "terminate":
                blocked += 1
                if pre_out.get("injectSteps"):
                    banners += 1
                continue

            actual_replies += 1
            steps.append(
                {
                    "step_index": len(steps),
                    "type": "PLANNER_RESPONSE",
                    "output_tokens": 600,
                    "content": f"上一条输出末尾出现了格式重复问题，里面的配置文件内容本身已经完整（#{attempt}）。",
                }
            )
            write_jsonl(transcript_path, steps)
            post_out = invoke_hook_subprocess(dict(base_payload, hookEventName="PostInvocation"), self.plugin_data)
            if post_out.get("terminationBehavior") == "terminate" and post_out.get("injectSteps"):
                banners += 1

        self.assertEqual(actual_replies, 5)
        self.assertEqual(blocked, 22)
        self.assertEqual(banners, 1)

        # New user message unlocks automatically
        steps.append({"step_index": len(steps), "type": "USER_INPUT", "content": "修改超时参数为 30"})
        write_jsonl(transcript_path, steps)
        self.assertEqual(
            invoke_hook_subprocess(dict(base_payload, lastUserInput="修改超时参数为 30"), self.plugin_data),
            {},
        )

    def test_02_two_stage_read_loops_single_alternating_and_shuffled(self) -> None:
        """Verifies `PreToolUse` deny at #3-#4 and `PreInvocation` terminate at #5
        across single-file, alternating (`A<->B`), and shuffled (`A->B->C->A...`) reads.
        """
        file_a = os.path.join(self.tmp_dir, "module_a.py")
        file_b = os.path.join(self.tmp_dir, "module_b.py")
        file_c = os.path.join(self.tmp_dir, "module_c.py")
        file_d = os.path.join(self.tmp_dir, "module_d.py")
        for fp in (file_a, file_b, file_c, file_d):
            with open(fp, "w", encoding="utf-8") as f:
                f.write("def compute():\n    return 42\n")

        # Subtest A: Single-file (`A x 5`)
        t_single = os.path.join(self.tmp_dir, "t_single.jsonl")
        s_single: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "检查 module_a.py"}]
        write_jsonl(t_single, s_single)

        for attempt in range(1, 6):
            pt, pi = self._simulate_readonly_step(
                "read-single", t_single, s_single, "read_file",
                {"Path": file_a, "StartLine": 1, "EndLine": 20}, "检查 module_a.py"
            )
            if attempt in (1, 2):
                self.assertEqual(pt["decision"], "allow")
                self.assertEqual(pi, {})
            elif attempt in (3, 4):
                self.assertEqual(pt["decision"], "deny")
                self.assertIn("ByteOffset", pt["reason"])
                self.assertEqual(pi, {})
            elif attempt == 5:
                self.assertEqual(pt["decision"], "deny")
                self.assertEqual(pi.get("terminationBehavior"), "terminate")

        # Subtest B: Alternating (`A <-> B`)
        t_alt = os.path.join(self.tmp_dir, "t_alt.jsonl")
        s_alt: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Compare A and B"}]
        write_jsonl(t_alt, s_alt)

        for cycle in range(1, 5):
            tname_a = "read_file" if cycle % 2 == 1 else "view_file"
            pt_a, pi_a = self._simulate_readonly_step(
                "read-alt", t_alt, s_alt, tname_a, {"Path": file_a, "StartLine": 1, "EndLine": 10}
            )
            pt_b, pi_b = self._simulate_readonly_step(
                "read-alt", t_alt, s_alt, "read_file", {"Path": file_b, "StartLine": 1, "EndLine": 10}
            )
            if cycle <= 2:
                self.assertEqual(pt_a["decision"], "allow")
                self.assertEqual(pt_b["decision"], "allow")
            else:
                self.assertEqual(pt_a["decision"], "deny")
                self.assertEqual(pt_b["decision"], "deny")
            self.assertEqual(pi_a, {})
            self.assertEqual(pi_b, {})

        pt_a5, pi_a5 = self._simulate_readonly_step(
            "read-alt", t_alt, s_alt, "read_file", {"Path": file_a, "StartLine": 1, "EndLine": 10}
        )
        self.assertEqual(pt_a5["decision"], "deny")
        self.assertEqual(pi_a5.get("terminationBehavior"), "terminate")

        # Subtest C: Shuffled (`A -> B -> C -> A -> D -> A -> B -> A -> C -> A`)
        t_shuf = os.path.join(self.tmp_dir, "t_shuf.jsonl")
        s_shuf: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Trace imports"}]
        write_jsonl(t_shuf, s_shuf)

        sequence = [file_a, file_b, file_c, file_a, file_d, file_a, file_b, file_a, file_c, file_a]
        a_seen = 0
        for target in sequence:
            if target == file_a:
                a_seen += 1
            pt, pi = self._simulate_readonly_step("read-shuf", t_shuf, s_shuf, "read_file", {"Path": target})
            if target == file_a:
                if a_seen <= 2:
                    self.assertEqual(pt["decision"], "allow")
                    self.assertEqual(pi, {})
                elif a_seen in (3, 4):
                    self.assertEqual(pt["decision"], "deny")
                    self.assertEqual(pi, {})
                elif a_seen == 5:
                    self.assertEqual(pt["decision"], "deny")
                    self.assertEqual(pi.get("terminationBehavior"), "terminate")

    def test_03_external_disk_edit_and_byteoffset_paging(self) -> None:
        """External file edits (`mtime_ns`/`size` changes) and `ByteOffset` paging do not false-positive."""
        live_file = os.path.join(self.tmp_dir, "external_edited.py")
        with open(live_file, "w", encoding="utf-8") as f:
            f.write("x = 1\n")

        t_ext = os.path.join(self.tmp_dir, "t_ext.jsonl")
        s_ext: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Watch external edits"}]
        write_jsonl(t_ext, s_ext)

        for version in range(3):
            if version > 0:
                with open(live_file, "a", encoding="utf-8") as f:
                    f.write(f"y_{version} = {version * 100}\n")
                st = os.stat(live_file)
                os.utime(live_file, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000 * (version + 1)))

            for _ in range(2):
                pt, pi = self._simulate_readonly_step(
                    "ext-edit-conv", t_ext, s_ext, "read_file", {"Path": live_file, "StartLine": 1, "EndLine": 50}
                )
                self.assertEqual(pt["decision"], "allow")
                self.assertEqual(pi, {})

        big_file = os.path.join(self.tmp_dir, "big_output.txt")
        with open(big_file, "w", encoding="utf-8") as f:
            f.write("A" * 300_000)

        t_page = os.path.join(self.tmp_dir, "t_page.jsonl")
        s_page: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Read full log"}]
        write_jsonl(t_page, s_page)

        for page in range(6):
            pt, pi = self._simulate_readonly_step(
                "byteoffset-conv",
                t_page,
                s_page,
                "read_file",
                {"Path": big_file, "StartLine": 1, "EndLine": 100, "ByteOffset": page * 46080},
            )
            self.assertEqual(pt["decision"], "allow")
            self.assertEqual(pi, {})

    def test_04_polling_commands_and_non_readonly_command_reset(self) -> None:
        """Polling `nvidia-smi` / `git status` is allowed, and non-readonly commands reset read counts."""
        target = os.path.join(self.tmp_dir, "generated.py")
        with open(target, "w", encoding="utf-8") as f:
            f.write("VALUE = 1\n")

        t_poll = os.path.join(self.tmp_dir, "t_poll.jsonl")
        steps: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Monitor status and rebuild"}]
        write_jsonl(t_poll, steps)

        for _ in range(2):
            pt, pi = self._simulate_readonly_step("poll-conv", t_poll, steps, "read_file", {"Path": target})
            self.assertEqual(pt["decision"], "allow")
            self.assertEqual(pi, {})

        for i in range(8):
            steps.append(
                {
                    "step_index": len(steps),
                    "type": "PLANNER_RESPONSE",
                    "content": f"Checking GPU sample #{i + 1} (mem={12000 + i * 317}MiB).",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "nvidia-smi"}}],
                }
            )
            steps.append({"step_index": len(steps), "type": "GENERIC", "content": f"GPU {50 + i}%"})
        for _ in range(7):
            steps.append(
                {
                    "step_index": len(steps),
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "git status"}}],
                }
            )
            steps.append({"step_index": len(steps), "type": "GENERIC", "content": "clean"})
        write_jsonl(t_poll, steps)

        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "poll-conv", "transcriptPath": t_poll, "hookEventName": "PreInvocation"}, self.plugin_data),
            {},
        )

        # Non-readonly command resets static file read ledger
        steps.append(
            {
                "step_index": len(steps),
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python rebuild.py"}}],
            }
        )
        steps.append({"step_index": len(steps), "type": "GENERIC", "content": "done"})
        write_jsonl(t_poll, steps)

        pt_after, pi_after = self._simulate_readonly_step("poll-conv", t_poll, steps, "read_file", {"Path": target})
        self.assertEqual(pt_after["decision"], "allow")
        self.assertEqual(pi_after, {})

    def test_05_empty_continuation_3_5_8_gradient(self) -> None:
        """Non-similar complete continuations stop at 5; unclosed ``` / >=7000-token splits relax to 8."""
        t_split = os.path.join(self.tmp_dir, "t_split.jsonl")
        s_split: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "输出完整模块源码"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "output_tokens": 7600, "content": "```python\ndef alpha_router(): return 'route-table-v1'"},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "output_tokens": 7400, "content": "def beta_middleware(): return 'auth-token-verify'"},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "output_tokens": 7200, "content": "def gamma_serializer(): return 'json-schema-encode'"},
            {"step_index": 4, "type": "PLANNER_RESPONSE", "output_tokens": 7100, "content": "def delta_storage(): return 'sqlite-wal-backend'"},
            {"step_index": 5, "type": "PLANNER_RESPONSE", "output_tokens": 7500, "content": "def epsilon_metrics(): return 'prometheus-counters'"},
            {"step_index": 6, "type": "PLANNER_RESPONSE", "output_tokens": 7300, "content": "def zeta_scheduler(): return 'periodic-cleanup-job'"},
            {"step_index": 7, "type": "PLANNER_RESPONSE", "output_tokens": 1900, "content": "def eta_main(): return 'server-ready'\n```\n已完成。"},
        ]
        write_jsonl(t_split, s_split)
        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "split-conv", "transcriptPath": t_split, "hookEventName": "PostInvocation"}, self.plugin_data),
            {},
        )

        s_split.append({"step_index": 8, "type": "PLANNER_RESPONSE", "output_tokens": 7300, "content": "```python\ndef theta_extra(): pass"})
        write_jsonl(t_split, s_split)
        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "split-conv", "transcriptPath": t_split, "hookEventName": "PreInvocation"}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

        t_closed = os.path.join(self.tmp_dir, "t_closed.jsonl")
        s_closed: List[Dict[str, Any]] = [
            {"step_index": 0, "type": "USER_INPUT", "content": "写个示例函数"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "output_tokens": 400, "content": "```python\ndef f(): return 1\n```"},
            {"step_index": 2, "type": "PLANNER_RESPONSE", "output_tokens": 350, "content": "该函数时间复杂度为常量级 O(1)。"},
            {"step_index": 3, "type": "PLANNER_RESPONSE", "output_tokens": 380, "content": "如需异步调用可改为 async def 形式。"},
            {"step_index": 4, "type": "PLANNER_RESPONSE", "output_tokens": 360, "content": "建议配合静态类型检查工具一起使用。"},
        ]
        write_jsonl(t_closed, s_closed)
        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "closed-spin", "transcriptPath": t_closed, "hookEventName": "PostInvocation"}, self.plugin_data),
            {},
        )

        s_closed.append({"step_index": 5, "type": "PLANNER_RESPONSE", "output_tokens": 390, "content": "另外也可以配置格式化检查。"})
        write_jsonl(t_closed, s_closed)
        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "closed-spin", "transcriptPath": t_closed, "hookEventName": "PreInvocation"}, self.plugin_data).get("terminationBehavior"),
            "terminate",
        )

    def test_06_tdd_subagent_wakeups_shell_hooks_and_notifications(self) -> None:
        """Verifies iterative edit->test loops, async subagent wakeups, shell execution, and webhooks."""
        t_ok = os.path.join(self.tmp_dir, "healthy.jsonl")
        s_ok: List[Dict[str, Any]] = [{"step_index": 0, "type": "USER_INPUT", "content": "Fix unit tests"}]
        idx = 1
        for i in range(12):
            s_ok.append({"step_index": idx, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": "a.py", "Replacement": f"v{i}"}}]})
            idx += 1
            s_ok.append({"step_index": idx, "type": "GENERIC", "content": "ok"})
            idx += 1
            s_ok.append({"step_index": idx, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]})
            idx += 1
            s_ok.append({"step_index": idx, "type": "GENERIC", "content": "running"})
            idx += 1
        for w in range(5):
            s_ok.append({"step_index": idx, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": f"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-11-28T09:00:0{w}Z sender=sub-{w} content=done\n</SYSTEM_MESSAGE>"})
            idx += 1
            s_ok.append({"step_index": idx, "type": "PLANNER_RESPONSE", "content": f"Subtask {w} completed."})
            idx += 1
        write_jsonl(t_ok, s_ok)
        self.assertEqual(
            invoke_hook_subprocess({"conversationId": "tdd-ok", "transcriptPath": t_ok, "hookEventName": "PreInvocation"}, self.plugin_data),
            {},
        )

        with open(os.path.join(REPO_ROOT, "hooks.json"), "r", encoding="utf-8") as f:
            hooks_cfg = json.load(f)
        cmd_str = hooks_cfg["loop-guard-agy"]["PreToolUse"][0]["hooks"][0]["command"]

        received: List[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                received.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            t_push = os.path.join(self.tmp_dir, "push.jsonl")
            write_jsonl(
                t_push,
                [
                    {"step_index": 0, "type": "USER_INPUT", "content": "测试"},
                    {"step_index": 1, "type": "PLANNER_RESPONSE", "content": "重复输出测试文本内容（第1次）"},
                    {"step_index": 2, "type": "PLANNER_RESPONSE", "content": "重复输出测试文本内容（第2次）"},
                    {"step_index": 3, "type": "PLANNER_RESPONSE", "content": "重复输出测试文本内容（第3次）"},
                ],
            )
            env = os.environ.copy()
            env["PLUGIN_DATA"] = self.plugin_data
            env["AGY_LOOP_GUARD_BARK_URL"] = f"http://127.0.0.1:{srv.server_port}/bark"
            env["AGY_LOOP_GUARD_WEBHOOK"] = f"http://127.0.0.1:{srv.server_port}/hook"
            shell_args = ["cmd", "/c", cmd_str] if os.name == "nt" else ["sh", "-c", cmd_str]

            proc = subprocess.run(
                shell_args,
                input=json.dumps({"conversationId": "push-c", "transcriptPath": t_push, "hookEventName": "PreInvocation"}).encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=REPO_ROOT,
                env=env,
                timeout=10,
                check=True,
            )
            self.assertEqual(json.loads(proc.stdout.decode("utf-8"))["terminationBehavior"], "terminate")
            self.assertEqual(set(received), {"/bark", "/hook"})
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
