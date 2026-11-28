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

`hooks.json` 中的钩子命令兼容 POSIX sh，已在 Windows Antigravity 客户端（cmd.exe 环境）下实测验证；为四个钩子单次启动 Python 并绑定 `--hook-event`（`PreToolUse`、`PostToolUse`、`PreInvocation`、`PostInvocation`），在 SQLite 写锁外执行 `transcript.jsonl` 字节偏移增量解析与文件 SHA-1 计算，并将状态统一存储于 `~/.gemini/antigravity/plugin_data/loop-guard-agy/state_v13.sqlite3`（`config.json` 兼容带或不带 BOM 的 UTF-8 编码，若文件损坏则自动降级为故障开放 `dry_run` 观察模式）：

| 规则名称 | 默认判定条件 | 默认分级策略（`enforce_rules`） |
| :--- | :--- | :--- |
| **`verbatim_repeat`**<br>无工具重复文本输出 | 非唤醒的无实质工具轮次中，连续 `3` 次回复多窗口相似度 `>= 78%`、连续 `4` 次相同短回复，或交替 `A -> B` 往复 `3` 轮（`6` 次） | **默认硬拦截**：终止当前轮次（`terminate`） |
| **`empty_continuation`**<br>无工具连续自续写 | 无新用户消息及后台唤醒时，累计 `5` 次无正当续写理由的纯文本回复（正当延续未闭合 ```` ``` ```` / `~~~` 围栏或 `output_tokens >= 7000` 时安全总预算为 `8` 次） | **默认硬拦截**：终止当前轮次 |
| **`readonly_file_loop`**<br>重复读取未修改文件区间 | 四态读账本（`inflight`、`completed`、`errored`、`denied`）在最近 `40` 步滑动窗口内且至少已有 `1` 次读取成功完成的前提下，重复请求同一未修改 `(路径, 行区间, ByteOffset, 内容 SHA-1)` | **默认硬拦截**：<br>**第 3–4 次**：`PreToolUse` 返回 `deny` 提示传入新区间或推进下一步；<br>**第 5 次**：`PreInvocation` 复核账本与磁盘实时 SHA-1 后终止当前轮次 |
| **`identical_tool_spin`**<br>停滞的工具、命令或同内容覆写 | 无显式等待证据时：输出不变的 MCP/常规工具或同内容覆写达 `5` 次、输出不变或非零退出的相同命令达 `15` 次、高频（间隔 `< 15s`）状态轮询达 `30` 次；含显式等待时：累计等待超过 `max_wait_seconds`（默认 `5400s` = 90 分钟） | **默认观察告警**（输出 `stderr` 日志并按 `300s` 冷却期触发可选 Bark/Webhook 推送，不强制中止；可通过 `--set enforce_rules=all` 开启硬拦截） |
| **`tool_cycle_spin`**<br>停滞的 2/3 步工具循环 | 无显式等待时 2–3 步工具循环重复 `4` 轮无进展；含显式等待（如 `check_ci -> sleep 60`）时累计等待超过 `max_wait_seconds`（`5400s`） | **默认观察告警**（可通过 `--set enforce_rules=all` 开启硬拦截） |
| **`wakeup_loop`**<br>异步唤醒往复死循环 | 同一子代理或定时器连续 `6` 次异步 `[Message]` 唤醒内容与本侧回复/工具调用保持高度重复 | **默认观察告警**（间隔 `>= 60s` 的定时任务即使在 `enforce_rules=all` 下也始终保持只观察不强杀） |
| **终止后异常重入** | 已中止轮次在步数未增长或收到相同重复唤醒时的重入调用 | 本地直接拦截；收到新用户消息、`CHECKPOINT`、执行 `/rewind`、不同子代理的有效完成通知（非 `wakeup_loop` 锁定时），或新轮次 `invocationNum == 0` 且 `initialNumSteps` 增长时自动解锁 |

### 防误判机制

- **分级响应机制（`enforce_rules`）**：高确定性的病理性死循环（`empty_continuation`、`verbatim_repeat`、`readonly_file_loop`）默认直接硬拦截；可能与长时等待场景交叠的规则（`identical_tool_spin`、`tool_cycle_spin`、`wakeup_loop`）默认采用**观察并告警**模式（记录 `[loop-guard-agy observe]` 日志并触发可选通知而不误杀任务，按需通过 `enforce_rules=all` 或逗号分隔列表开启硬拦截）。
- **显式等待感知（绝不把模型思考耗时算作等待）**：仅认单步真实执行时长（`Completed At - Created At >= 30s`）、命令显式休眠（`sleep` / `Start-Sleep` / `timeout >= 15s`）或 `>= 30s` 定时器 `[Message]` 唤醒间隔，共享 `max_wait_seconds`（默认 `5400s`）累计等待预算；慢思考模型在两次报错调用之间的推理停顿（如每轮思考 45s）绝不获得等待豁免。
- **工具轮次隔离与实质进展优先**：包含实质工具调用的轮次不计入文本相似度窗口；内容实质变更的写文件、输出变化的命令/工具调用以及首次读取新文件或新区间均会重置文本重复窗口与工具停滞计数，长时训练日志监控或反复 `edit -> pytest` 调试无固定次数硬上限。
- **完成态确认与精确内容指纹**：`PostToolUse` 尚未完成的并发读取（`completed == 0`）及失败读取不会触发拒绝，超过 `read_window_steps`（`40` 步）后重读正常放行；`<= 4 MiB` 整文件或切片区间 SHA-1 指纹可精准识别保留 `mtime_ns` 的原地修改。
- **告警冷却与独立通道投递**：Bark 与 Webhook 受单会话 `alert_cooldown_sec`（默认 `300s`）限流保护，按 `(trip_id, channel)` 独立入队异步投递；CLI 回显自动脱敏，默认不外发本地文件名。

## 配置与常用命令

```bash
# 离线自检
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# 查看当前配置与状态
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# 配置分级硬拦截规则（支持 all、none 或逗号分隔规则名）及等待/唤醒/告警冷却参数
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set enforce_rules=all
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wait_seconds=5400
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_wakeup_loop_repeats=6
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set alert_cooldown_sec=300

# 修改滑动窗口或切换纯出口层观察模式（dry_run=true 时不加锁且不发通知）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_window_steps=40
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=true

# 可选：配置 Bark 或通用 Webhook 推送（终端回显自动脱敏；默认不外发文件路径）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook

# 重置状态（传 all 或完整精确的 conversationId）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(Windows 下可使用 `python` 或 `py -3`；环境变量 `AGY_LOOP_GUARD_BARK_URL`、`AGY_LOOP_GUARD_WEBHOOK` 与 `AGY_LOOP_GUARD_ENFORCE_RULES` 仅在内存覆盖对应配置而不落盘，`AGY_LOOP_GUARD_DATA_DIR` 可指定自定义状态目录。)*

## 运行测试

```bash
python3 tests/test_loop_guard.py
```

## 许可证

[MIT](./LICENSE)
