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

## 检测规则

`hooks.json` 中的钩子命令由宿主标准 Shell（Linux/macOS 为 `sh`，Windows 为 `cmd.exe`）执行，为四个钩子单次启动 Python 并绑定 `--hook-event`（`PreToolUse`、`PostToolUse`、`PreInvocation`、`PostInvocation`），在 SQLite 写锁外执行 `transcript.jsonl` 字节偏移增量解析与文件 SHA-1 计算，并将状态统一存储于 `~/.gemini/antigravity/plugin_data/loop-guard-agy/state_v13.sqlite3`（`config.json` 兼容带或不带 BOM 的 UTF-8 编码，若文件损坏则自动降级为故障开放 `dry_run` 观察模式）：

| 场景 | 默认条件 | 处理方式 |
| :--- | :--- | :--- |
| **无工具重复文本输出** | 无实质工具调用的轮次中，连续 `3` 次回复多窗口相似度 `>= 78%`、连续 `4` 次相同短回复，或交替 `A -> B` 往复 `3` 轮（`6` 次） | 终止当前轮次（`terminate`） |
| **无工具连续自续写** | 无新用户消息及后台唤醒时，累计 `5` 次无正当续写理由的纯文本回复（正当延续未闭合 ```` ``` ```` / `~~~` 围栏或 `output_tokens >= 7000` 时安全总预算为 `8` 次） | 终止当前轮次 |
| **重复读取未修改文件区间** | 四态读账本（`inflight`、`completed`、`errored`、`denied`）在最近 `40` 步滑动窗口内且至少已有 `1` 次读取成功完成的前提下，重复请求同一未修改 `(路径, 行区间, ByteOffset, 内容 SHA-1)` | **第 3–4 次**：`PreToolUse` 返回 `deny` 提示传入新区间或推进下一步；<br>**第 5 次**：`PreInvocation` 复核账本与磁盘实时 SHA-1 后终止当前轮次 |
| **停滞的工具、命令或同内容覆写** | 输出未变化的 MCP/常规工具或磁盘内容未变化的重复写文件达 `5` 次、输出不变或非零退出的相同命令达 `15` 次、高频（间隔 `< 15s`）且输出不变的状态轮询达 `30` 次，或停滞的 2–3 步工具循环达 `4` 轮 | 终止当前轮次 |
| **终止后异常重入** | 已中止轮次在轨迹步数未增长时的重复重入调用 | 本地直接拦截；收到新用户消息、`CHECKPOINT`、`[Message]` / `BROWSER_HOST_FACTS` 异步唤醒、执行 `/rewind`，或新轮次 `invocationNum == 0` 且 `initialNumSteps` 增长时自动解锁 |

### 防误判机制

- **工具轮次隔离与实质进展优先**：包含实质工具调用的轮次（如分段翻页 `read_file`、跨目录命令检查、MCP 状态轮询或 `edit_file`）不计入文本相似度窗口；内容实质变更的写文件、输出变化的命令/工具调用以及首次读取新文件或新区间均会重置文本重复窗口与工具停滞计数，长时训练日志监控或反复 `edit -> pytest` 调试无固定次数硬上限。
- **完成态确认与滑动步数窗口**：`PostToolUse` 尚未完成的并发读取（`completed == 0`）及报错失败的读取不会触发拒绝；间隔超过 `read_window_steps`（默认 `40` 步）后重新读取同一配置文件正常放行。
- **精确内容指纹**：`<= 4 MiB` 的整文件读取计算完整 SHA-1，按行或 `ByteOffset` 读取计算对应区间 SHA-1，即使外部工具做了同大小且保留 `mtime_ns` 的修改也能准确识别。
- **按通道独立投递与脱敏**：Bark 与 Webhook 按 `(trip_id, channel)` 独立入队并由后台子进程异步投递（单通道重试不会导致另一通道重复推送）；CLI 回显自动隐藏 URL 凭据与路径参数，默认不外发本地文件名。

## 配置与常用命令

```bash
# 离线自检
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# 查看当前配置与状态
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# 修改阈值或切换纯出口层观察模式（dry_run=true 时记录 stderr 并始终放行）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_window_steps=40
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=true

# 可选：配置 Bark 或通用 Webhook 推送（终端回显自动脱敏；默认不外发文件路径）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook

# 重置状态（传 all 或完整精确的 conversationId）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(Windows 下可使用 `python` 或 `py -3`；环境变量 `AGY_LOOP_GUARD_BARK_URL` 与 `AGY_LOOP_GUARD_WEBHOOK` 仅在内存覆盖通知地址而不落盘，`AGY_LOOP_GUARD_DATA_DIR` 可指定自定义状态目录。)*

## 运行测试

```bash
python3 tests/test_loop_guard.py
```

## 许可证

[MIT](./LICENSE)
