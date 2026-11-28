# loop-guard-agy

[English](./README.md)

适用于 Google Antigravity（Desktop 桌面端、`agy` CLI、Web `remote-control` 及 IDE 扩展）的防死循环插件，按单会话粒度检测并中止异常循环调用。

仅使用 Python 3 标准库实现，无第三方依赖。正常对话期间输出 `{}`，不显示额外提示，也不占用上下文；仅在满足循环判定条件时介入当前对话，不影响其他正在运行的会话。

## 安装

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

放入目录后，可在 Antigravity Desktop 的 **Customizations → Installed** 页面查看并管理启用状态。

## 检测规则

插件通过 `PreToolUse`、`PreInvocation` 和 `PostInvocation` 钩子读取当前会话的 `transcript.jsonl` 尾部记录：

| 场景 | 默认条件 | 处理方式 |
| :--- | :--- | :--- |
| **重复文本输出** | 连续 `3` 次回复文本相似度 `>= 78%` | 终止当前轮次（`terminate`） |
| **无工具连续自续写** | 无新用户消息及后台任务唤醒时，连续 `5` 次无工具纯文本回复（若前一条含未闭合 ```` ``` ```` 代码块或 `output_tokens >= 7000`，上限放宽至 `8` 次） | 终止当前轮次 |
| **重复读取未修改文件区间** | 自上次改文件、非只读命令、`CHECKPOINT` 或 `USER_INPUT` 以来，重复读取同一 `(路径, 起止行, ByteOffset, mtime_ns, size)` | **第 3–4 次**：`PreToolUse` 返回 `deny` 提示模型推进下一步或修改翻页参数；<br>**第 5 次**：`PreInvocation` 终止当前轮次 |
| **非读文件工具重复空转** | 无文件变更时同一工具相同参数连续调用 `5` 次或短周期循环 `4` 轮（命令行工具上限为 `15` 次） | 终止当前轮次 |
| **终止后异常重入** | 当前轮次已被终止后在无新用户消息的情况下再次触发调用 | 本地直接拦截，发送新消息后自动解除 |

### 防误判机制

- **文件状态校验（`mtime_ns`, `size`）**：若外部编辑器、脚本或其他进程修改了目标文件，磁盘签名随之变化，后续读取不会计为重复。
- **翻页读取识别（`ByteOffset` / 行号）**：按页分段读取大文件会生成不同签名。
- **命令轮询区分**：`nvidia-smi`、`git status` 等状态查看命令使用独立宽松阈值（默认 `15` 次）；执行非纯只读命令后自动重置静态文件已读计数。
- **异步任务唤醒兼容**：子代理与后台任务完成回调会正常推进轮次基准。

## 配置与常用命令

默认无需配置即可使用。如需自检、调整阈值或配置通知：

```bash
# 离线自检
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --selftest

# 查看当前配置与状态
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --status

# 修改阈值参数
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set max_empty_continuations=5
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set read_deny_threshold=3

# 可选：配置 Bark 或通用 Webhook 推送提醒
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set bark_url=https://api.day.app/YOUR_KEY
python3 ~/.gemini/config/plugins/loop-guard-agy/scripts/loop_guard.py --set webhook_url=https://example.com/webhook
```

*(Windows 下可将 `python3` 替换为 `python`；也支持通过环境变量 `AGY_LOOP_GUARD_BARK_URL` 和 `AGY_LOOP_GUARD_WEBHOOK` 配置。)*

## 运行测试

```bash
python3 tests/test_loop_guard.py
```

## 许可证

[MIT](./LICENSE)
