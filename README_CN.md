# loop-guard-agy

[English](./README.md)

适用于 Google Antigravity（Desktop 桌面端、`agy` CLI、Web `remote-control` 及 IDE 扩展）的防死循环插件，按单会话粒度检测并中止异常重复调用。

仅使用 Python `>= 3.8` 标准库实现（基于内置 `sqlite3` 事务存储状态，自动规避 SQLite 3.50.4 等版本的 WAL-reset 缺陷，无第三方依赖）。正常执行期间，`PreToolUse` 返回 `{"decision": "allow"}`，`PostToolUse` / `PreInvocation` / `PostInvocation` 返回 `{}`，不向对话上下文注入多余信息；仅在满足循环判定条件时介入当前会话。

## 环境要求

- Python `>= 3.8`（PATH 中存在 `python3`、`python` 或 `py -3` 即可；解释器缺失时自动回退至静态放行 JSON）

## 安装

### 对话框一句话安装（复制发给 Antigravity）

```text
请将 https://github.com/kitsch258/loop-guard-agy 安装到我的全局插件目录 ~/.gemini/config/plugins/loop-guard-agy（有 agy CLI 则用 agy plugin install，否则直接 git clone），运行 scripts/loop_guard.py --selftest 验证通过后，给我 customization://loop-guard-agy 管理链接。
```

### CLI 安装

```bash
agy plugin install https://github.com/kitsch258/loop-guard-agy
```

### 手动安装（Desktop）

克隆或解压到全局插件目录：

- **Windows**: `C:\Users\<用户名>\.gemini\config\plugins\loop-guard-agy`
- **macOS / Linux**: `~/.gemini/config/plugins/loop-guard-agy`

```bash
git clone https://github.com/kitsch258/loop-guard-agy.git ~/.gemini/config/plugins/loop-guard-agy
```

放入目录后，可在 Antigravity Desktop 的 **Customizations → Installed** 页面管理启用状态。

## 检测规则与分级响应

`hooks.json` 中的钩子命令采用 POSIX `sh` / `||` 回退链语法，已在 POSIX shell 及 Windows Antigravity Desktop 默认的 `cmd.exe` 钩子运行器下实测验证（注：Antigravity 官方文档未强制规定 Windows 钩子所使用的 shell；若运行环境将钩子 shell 覆盖为不支持 `||` 运算符的 Windows PowerShell 5.1，则不支持该 `||` 回退链语法）。每个事件单次启动 Python 并绑定 `--hook-event`（`PreToolUse`、`PostToolUse`、`PreInvocation`、`PostInvocation`），在 SQLite 写锁外执行 `transcript.jsonl` 字节偏移增量解析与文件 SHA-1 计算，并将状态统一存储于 `~/.gemini/antigravity/plugin_data/loop-guard-agy/state_v13.sqlite3`（`config.json` 兼容带或不带 BOM 的 UTF-8 编码，若文件损坏则自动降级为故障开放 `dry_run` 观察模式）：

| 规则名称 | 默认判定条件 | 默认分级策略（`enforce_rules`） |
| :--- | :--- | :--- |
| **`verbatim_repeat`**<br>无工具重复文本输出 | 非唤醒的无实质工具轮次中，连续 `3` 次回复多窗口相似度 `>= 78%`、连续 `4` 次相同短回复，或交替 `A -> B` 往复 `3` 轮（`6` 次） | **默认硬拦截**：终止当前轮次（`terminate`） |
| **`empty_continuation`**<br>无工具连续自续写 | 无新用户消息及后台唤醒时，累计 `5` 次无正当续写理由的纯文本回复（正当延续未闭合 ```` ``` ```` / `~~~` 围栏或 `output_tokens >= 7000` 时安全总预算为 `8` 次；成对到达的 `BROWSER_HOST_FACTS` 与子代理回复合并计为单次续写额度） | **默认硬拦截**：终止当前轮次 |
| **`readonly_file_loop`**<br>重复读取未修改文件区间 | 四态读账本（`inflight`、`completed`、`errored`、`denied`）在最近 `40` 步滑动窗口内且至少已有 `1` 次读取成功完成的前提下，重复请求同一未修改 `(路径, 行区间, ByteOffset, 内容 SHA-1)` | **默认硬拦截**：<br>**第 3–4 次**：`PreToolUse` 返回 `deny` 提示传入新区间或推进下一步；<br>**第 5 次**：`PreInvocation` 复核账本与磁盘实时 SHA-1 后终止当前轮次 |
| **`identical_tool_spin`**<br>停滞的工具、命令或同内容覆写 | 无显式等待证据时：输出不变的 MCP/常规工具或同内容覆写达 `5` 次、输出不变或非零退出的相同命令达 `15` 次、高频（间隔 `< 15s`）状态轮询达 `30` 次；含显式等待时：连续 `>= 3` 次输出不变或失败的等待调用，且累计超过 `max_wait_seconds`（默认 `5400s` = 90 分钟）或 `max_wait_calls`（默认 `90` 次） | **默认观察模式**：输出 `[loop-guard-agy observe]` 至 `stderr` 并记录到 `--status`，默认不发 Bark/Webhook 推送（可通过 `--set alert_on_observe=true` 开启观察推送，或通过 `--set enforce_rules=all` 开启硬拦截） |
| **`tool_cycle_spin`**<br>停滞的 2/3 步工具循环 | 无显式等待时 2–3 步工具循环重复 `4` 轮无进展；含显式等待（如 `check_ci -> sleep 60`，至少 `>= 3` 次连续停滞调用）时累计超过 `max_wait_seconds`（`5400s`）或 `max_wait_calls`（`90` 次） | **默认观察模式**：记录 `stderr` 与 `--status`，默认不发推送（可通过 `--set alert_on_observe=true` 开启观察推送，或通过 `--set enforce_rules=all` 开启硬拦截） |
| **`wakeup_loop`**<br>异步唤醒往复与后台任务重跑 | 同一子代理、一次性后台命令完成回调（`Task id "..." finished with result:`，自动归一化临时 `task-N` ID 与 `.system_generated/steps/<N>/output.txt` 截断路径）或 `< 60s` 定时器连续 `6` 次异步 `[Message]` 唤醒与本侧回复/工具调用保持高度重复（豁免 `1 of 10` -> `2 of 10` 等单调推进的有界进度汇报） | **默认观察模式**：记录 `stderr` 与 `--status`，默认不发推送（周期 `>= 60s` 的 `schedule`/cron 定时任务即使在 `enforce_rules=all` 下也始终保持只观察不强杀） |
| **终止后异常重入** | 已中止轮次在步数未增长或收到相同重复唤醒时的重入调用 | 本地直接拦截；收到新用户消息、`/btw` 用户排队消息、`CHECKPOINT`、执行 `/rewind`、不同子代理的有效完成通知（非 `wakeup_loop` 锁定时），或新轮次 `invocationNum == 0` 且 `initialNumSteps` 增长时自动解锁 |

### 防误判机制

- **分级响应机制（`enforce_rules`）与静默观察默认策略（`alert_on_observe=false`）**：高确定性的病理性死循环（`empty_continuation`、`verbatim_repeat`、`readonly_file_loop`）默认直接硬拦截；可能与长时等待场景交叠的规则（`identical_tool_spin`、`tool_cycle_spin`、`wakeup_loop`）默认采用**观察模式**——向 `stderr` 输出 `[loop-guard-agy observe]` 并在 `--status` 中记录观察状态，**默认不发送** Bark/Webhook 推送且不误杀任务。如需为观察模式检测接收移动端/Webhook 推送，可启用 `--set alert_on_observe=true`（发送 `[Observe] Observed ... (not stopped)` 格式通知，并享有独立的 `alert_cooldown_sec` 冷却期）；如需硬拦截可通过 `--set enforce_rules=all` 或逗号分隔规则列表开启。
- **显式等待与单次长任务保护（绝不把模型思考耗时算作等待）**：仅认单步真实执行时长（`Completed At - Created At >= 30s`，存在起止时间戳时受实测墙钟时长上限约束）、命令显式休眠（`sleep` / `Start-Sleep >= 15s` 或 Windows `cmd` `timeout /t >= 15s`——绝不把 POSIX `timeout <秒> <命令>` 超时上限指令误判为休眠！）或 `>= 30s` 的 `schedule`/cron 定时触发间隔。显式等待循环必须满足**连续 `>= 3` 次输出不变或失败调用**，且超过 `max_wait_seconds`（默认 `5400s`）或 `max_wait_calls`（默认 `90` 次）任一阈值时才触发——因此单次长时命令（如 100 分钟的模型训练）绝不会误触死循环判定，慢思考模型在调用之间的推理停顿也绝不获得等待豁免。
- **后台任务重跑与异步唤醒精准识别（`v1.3.4`）**：区分一次性后台命令完成通知（`Task id "..." finished with result:`）与周期性 `schedule`/cron 定时器，归一化临时 `task-N` 编号与 `.system_generated/steps/<N>/output.txt` 截断输出路径，将模型思考耗时排除在后台任务等待预算之外，将成对的 `BROWSER_HOST_FACTS` 与子代理回复合并为单次续写额度，豁免单调推进的有界进度汇报（如 `1 of 10` -> `2 of 10`），并在收到 `/btw` 用户排队消息时自动解锁。
- **工具轮次隔离与实质进展优先**：包含实质工具调用的轮次不计入文本相似度窗口；内容实质变更的写文件、输出变化的命令/工具调用以及首次读取新文件或新区间均会重置文本重复窗口与工具停滞计数，长时训练日志监控或反复 `edit -> pytest` 调试无固定次数硬上限。
- **完成态确认与精确内容指纹**：`PostToolUse` 尚未完成的并发读取（`completed == 0`）及失败读取不会触发拒绝，超过 `read_window_steps`（`40` 步）后重读正常放行；`<= 4 MiB` 整文件或切片区间 SHA-1 指纹可精准识别保留 `mtime_ns` 的原地修改。
- **告警冷却与独立通道投递**：硬拦截通知与按需开启的 `alert_on_observe=true` 观察通知（`[Observe] Observed ... (not stopped)`，享有独立冷却计数）均受单会话 `alert_cooldown_sec`（默认 `300s`）限流保护，按 `(trip_id, channel)` 独立入队异步投递；CLI 回显自动脱敏，默认不外发本地文件名。

## 配置与常用命令

```bash
# 离线自检
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# 查看当前配置与状态
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# 配置分级硬拦截规则（支持 all、none 或逗号分隔规则名）及等待/唤醒/告警冷却参数
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set enforce_rules=all
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wait_seconds=5400
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wait_calls=90
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wakeup_loop_repeats=6
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set alert_cooldown_sec=300

# 修改滑动窗口或切换纯出口层观察模式（dry_run=true 时不加锁且不发通知）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_window_steps=40
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=true

# 可选：配置 Bark 或通用 Webhook 推送（终端回显自动脱敏；默认不外发文件路径；观察模式推送需显式开启 alert_on_observe=true）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set alert_on_observe=true

# 重置状态（传 all 或完整精确的 conversationId）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(Windows 下可使用 `python` 或 `py -3`；环境变量 `AGY_LOOP_GUARD_BARK_URL`、`AGY_LOOP_GUARD_WEBHOOK`、`AGY_LOOP_GUARD_ENFORCE_RULES` 与 `AGY_LOOP_GUARD_ALERT_ON_OBSERVE` 仅在内存覆盖对应配置而不落盘，`AGY_LOOP_GUARD_DATA_DIR` 可指定自定义状态目录。)*

## 运行测试

```bash
python3 tests/test_loop_guard.py
```

## 许可证

[MIT](./LICENSE)
