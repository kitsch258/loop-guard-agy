# loop-guard-agy

[English](./README.md)

适用于 Google Antigravity（Desktop 桌面端、`agy` CLI、Web `remote-control` 及 IDE 扩展）的防死循环插件，按单会话粒度检测并中止异常重复调用。

仅使用 Python 3 标准库实现（基于内置 `sqlite3` 事务存储状态，自动规避 SQLite 3.50.4 等版本的 WAL-reset 缺陷，无第三方依赖）。正常执行期间，`PreToolUse` 返回 `{"decision": "allow"}`，`PostToolUse` / `PreInvocation` / `PostInvocation` 返回 `{}`，不向对话上下文注入多余信息；仅在满足循环判定条件时介入当前会话。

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

`hooks.json` 为四个钩子显式绑定 `--hook-event`（`PreToolUse`、`PostToolUse`、`PreInvocation`、`PostInvocation`）并附带静态 JSON 兜底文件，通过 SQLite 事务记录读调用幂等账本、校验工具完成状态并分析当前会话 `transcript.jsonl`：

| 场景 | 默认条件 | 处理方式 |
| :--- | :--- | :--- |
| **无进展重复文本输出** | 无实质进展时连续 `3` 次回复多窗口（首/中/尾）相似度 `>= 78%`（或连续 `4` 次相同短回复） | 终止当前轮次（`terminate`） |
| **无工具连续自续写** | 无新用户消息及后台唤醒时，连续 `5` 次无实质工具调用的纯文本回复（若前一条含未闭合 ```` ``` ```` / `~~~` 围栏或 `output_tokens >= 7000`，上限放宽至 `8` 次） | 终止当前轮次 |
| **重复读取未修改文件区间** | 自上次确认写入该文件、`CHECKPOINT`、`/rewind` 或 `USER_INPUT` 以来，`PreToolUse` 累计读取同一 `(路径, 起止行, ByteOffset, mtime_ns, size, 内容采样)` | **第 3–4 次**：`PreToolUse` 返回 `deny` 提示修改翻页参数或推进下一步；<br>**第 5 次**：`PreInvocation` 复核磁盘文件仍未变化后终止当前轮次 |
| **停滞的工具或命令循环** | 无进展时同一非读工具连续调用 `5` 次（输出不变或报错的停滞命令为 `15` 次；输出持续变化的轮询命令单轮总预算为 `60` 次），或停滞的 2–3 步短周期循环 `4` 轮 | 终止当前轮次 |
| **终止后异常重入** | 当前轮次已被终止后在无新用户消息的情况下重复触发调用 | 本地直接拦截，发送新消息、执行 `/rewind` 或 `--reset` 后自动解除 |

### 防误判机制

- **实质进展优先**：已确认成功的文件编辑、输出内容持续变化的轮询命令（如实时变化的 `nvidia-smi` 或 `git status`）、以及去重后的子代理/后台任务唤醒均会重置重复计数；不同编辑步骤附带相同的进度短句不会误判为复读。
- **磁盘版本与内容采样校验**：通过 `(mtime_ns, size)` 与有界文件头尾内容采样共同标识文件版本（即使外部工具做了同大小且保留时间戳的修改也能识别）；目标路径无法 `stat` 时默认放行。
- **翻页读取识别（`ByteOffset` / 行号）**：按页分段读取大文件生成不同区间签名。
- **后台异步通知与脱敏**：可选的 Bark / Webhook 通知在主进程输出终止 JSON 后交由独立后台子进程投递（带总时长硬上限，绝不阻塞 Hook 响应）；默认仅外发匿名会话摘要、规则名与次数，不包含本地文件名。

## 配置与常用命令

```bash
# 离线自检
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# 查看当前配置与状态
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# 修改阈值或切换观察模式（dry_run=true 时仅记录 stderr 不做拦截）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_empty_continuations=5
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set dry_run=false

# 可选：配置 Bark 或通用 Webhook 推送（终端回显自动脱敏；默认不外发文件路径）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook

# 重置状态（传 all 或完整精确的 conversationId）
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --reset all
```

*(Windows 下可使用 `python` 或 `py -3`；通过环境变量 `AGY_LOOP_GUARD_BARK_URL` 和 `AGY_LOOP_GUARD_WEBHOOK` 注入的通知地址仅在内存生效，不会写入磁盘配置文件。)*

## 运行测试

```bash
python3 tests/test_loop_guard.py
```

## 许可证

[MIT](./LICENSE)
