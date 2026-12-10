---
name: teleagent
description: >-
  Manage TeleAgent cloud authentication, inspect points balance and models, choose cost-effective models,
  delegate read-only research or sandboxed coding tasks to TeleAgent subagents, and recover from risk circuit breakers.
  Use when the user invokes /teleagent or asks to log in, check TeleAgent quota/models, or troubleshoot TeleAgent MCP tools.
---

# TeleAgent Subagent 操作手册

本技能用于指导 TeleAgent 插件的登录、续签、模型成本选型、MCP 子代理调用及熔断恢复。所有凭据均保存在数据目录下的 `auth.json`（权限 `0600`），严禁将真实 Token、JWT、Cookie 或通道 Key 输出到日志或对话。

## 1. 登录与续签流程

### 1.1 获取独立会话 Token（防与桌面端互踢）
1. 在浏览器打开官方登录入口：`https://agent.teleai.com.cn/superCowork/sapi/cowork/auth`
2. 完成登录后，复制完整的 `X-Token`（格式 `<tenant>:<JWT>`）或包含 `token=` 参数的回调链接。
   - 仅含 `?code=...` 的一次性授权码链接无法直接使用。
   - **防互踢原则**：官方 TeleAgent 桌面端每天会自动轮换并吊销旧 Token（仅 60 秒宽限期）。请通过浏览器获取独立会话 Token，避免与常驻桌面端反复争抢同一会话而触发 `40115`。

### 1.2 保存凭据与静态通道 Key
- **方式 A（桌面端一键弹窗登录，免 F12，首选）**：
  - 自动拉起独立临时浏览器小窗完成登录并自动捕获 `X-Token`，完成后自动关窗并清理临时目录：
    ```powershell
    # Windows（可选 --auto-asar 只读提取静态通道 Key）
    .\agy-teleagent-mcp.exe login --browser --auto-asar
    ```
    ```bash
    # Linux / macOS 桌面环境
    ./agy-teleagent-mcp login --browser
    ```
- **方式 B（无头环境 / 本地终端安全导入，不进 shell 历史与对话日志）**：
  - **切勿**将真实 `<tenant>:<JWT>` 或 `sk-*` 通道 Key 直接明文写在 shell 命令行参数中。
  - Windows（先复制 Token 到剪贴板，通过剪贴板管道导入；`--auto-asar` 自动只读探测本机已安装官方客户端的 `app.asar` 提取静态通道 Key）：
    ```powershell
    # 剪贴板管道导入（推荐）
    Get-Clipboard -Raw | .\agy-teleagent-mcp.exe login --stdin --auto-asar

    # 或交互式粘贴（运行后粘贴并按 Ctrl+Z 回车结束）
    .\agy-teleagent-mcp.exe login --stdin --auto-asar
    ```
  - Linux / macOS / 无头服务器（静态通道 Key 建议通过环境变量 `AGY_TELEAGENT_CHANNEL_KEY` 注入，Token 通过交互式 stdin 或剪贴板管道导入）：
    ```bash
    # 运行后粘贴 Token，按 Ctrl+D 结束（不留 shell 历史）
    ./agy-teleagent-mcp login --stdin

    # macOS 剪贴板管道导入
    pbpaste | ./agy-teleagent-mcp login --stdin
    ```
- **方式 C（仅作兜底：对话内通过 MCP 工具）**：
  - 优先调用无参数的 `teleagent_login` 查看官方登录入口、终端安全导入命令与当前数据目录；
  - **尽量避免**把明文 `X-Token` 直接作为 `teleagent_login` 的 `token_input` 参数留在聊天记录或宿主日志中，仅在无法操作本地终端且用户明确知情时使用。
- **数据目录解析优先级**：`AGY_TELEAGENT_DATA_DIR` > `PLUGIN_DATA`（AGY 自动注入） > 系统用户配置目录 `agy-teleagent-proxy`。
- **单次受控验证**：保存后调用 `teleagent_status`（`refresh_remote: true`）核实账号昵称、Token 有效期、积分余额与可用模型目录。

---

## 2. 模型选型与积分成本指南

支持传入完整 `modelID` 或短别名（默认回退为 `qwen4-max`）：

| 别名 | 真实 `modelID` | 上下文窗口 | 积分倍率 | 推荐场景 |
|---|---|---:|---:|---|
| `xing` | `xing4.1-preview` | 1,024K | **限时免费** | 超大型代码库只读调研、跨模块依赖梳理、长文档分析 |
| `qwen` | `qwen4-max` | 200K | **2.1x** | 主力均衡写码、单元测试编写、常规调研与重构（默认） |
| `kimi` | `kimi-k3.1-pro-a` | 200K | **4.3x** | 攻坚复杂架构设计、疑难 Bug 深度排查、高难代码实现 |
| `flagship` | `chat-flagship` | 400K | **1.0x** | 常规代码开发、方案评审、文档撰写 |
| `pro` | `chat-pro` | 400K | **0.6x** | 日常分析、轻量代码审查、省积分备选 |
| `flash` | `chat-flash` | 400K | **0.2x** | 极速问答、摘要、改写、翻译 |

---

## 3. MCP 工具调用速查

| 工具名 | 权限范围 | 关键参数 | 典型用法 |
|---|---|---|---|
| `teleagent_status` | 只读诊断 | `refresh_remote`（默认 `true`） | 查看登录态、剩余有效期、积分余额、可用模型及熔断器状态 |
| `teleagent_login` | 本地凭据写入 | `token_input`、`channel_key`、`scan_asar_path`、`reset_circuit` | 查看登录指引或保存/续签 `X-Token` 与通道 Key |
| `teleagent_ask` | 无工作区访问 | `prompt`、`model`、`system`、`max_tokens`、`temperature` | 纯推理问答、架构第二意见、方案对比 |
| `teleagent_research` | 只读围栏（`read_file` / `list_dir` / `glob` / `grep`） | `task`、`workspace_root`、`model`、`max_steps`（默认 12，上限 30） | 委派只读子代理调研代码库、定位 Bug、Code Review |
| `teleagent_coder` | 读写围栏（只读工具 + `write_file` / `edit_file`） | `task`、`workspace_root`、`model`、`max_steps`（默认 20，上限 30）、`timeout_sec` | 委派子代理实现模块、重构或补充单测；返回修改文件清单供主代理验收 |
| `teleagent_exec` | 读写围栏 + 受控白名单测试执行（`run_command`） | `task`、`workspace_root`、`model`、`max_steps`（默认 25，上限 30）、`timeout_sec` | 委派子代理执行“改代码 → 跑测试 → 修复报错”闭环；禁 shell 与 `git commit`/`push` |

- 委派 `teleagent_research` / `teleagent_coder` / `teleagent_exec` 时，务必传入**绝对路径** `workspace_root` 与清晰边界描述。
- 子代理工具已内置路径围栏，默认拒绝访问工作区外路径、`.git/`、`.env`、`auth.json` 等敏感文件。

---

## 4. 熔断与异常排查恢复

当网关返回以下错误码时，本地持久化熔断器会**立即打开并阻断所有后续请求**，严禁绕过或盲目重试：

| 错误码 | 含义 | 排查与恢复步骤 |
|---|---|---|
| `40104` / `40113` | 签名无效 / 签名版本或 `X-App-Version` 不匹配 | 1. 核对本机系统时间是否准确；<br>2. 检查 `AGY_TELEAGENT_APP_VERSION` 与最新客户端版本是否一致；<br>3. 检查 `channel_key` 是否完整正确；<br>4. 排查确认后执行 `agy-teleagent-mcp reset`（或带 `reset_circuit: true` 重新登录）。 |
| `40105` | Nonce 重放检测 / 疑似风控异常 | 立即停止并发调用，确认 `AGY_TELEAGENT_MAX_CONCURRENCY <= 2` 且 `AGY_TELEAGENT_MIN_INTERVAL_MS` 保持默认 `1200ms` 以上（可配置安全下限为 `500ms`，异常排查期间建议恢复 `>= 1200ms`），排查网络代理后手动执行 `agy-teleagent-mcp reset`。 |
| `40109` | 账号受限或封禁 | **切勿继续请求！** 立即通知用户前往 TeleAgent 官方客户端或管理后台核查账号状态。 |
| `40114` / `40115` / `40116` | Token 过期 / 会话已轮换吊销 / 90 天绝对过期 | 无需排查签名；前往官方登录页获取新的独立会话 `X-Token`，通过 `teleagent_login` 或 `agy-teleagent-mcp login --stdin` 更新凭据。 |

离线诊断命令（不触发任何外网请求）：
```bash
agy-teleagent-mcp status --offline
```
解除熔断命令（仅在明确排查根因后执行）：
```bash
agy-teleagent-mcp reset
```
