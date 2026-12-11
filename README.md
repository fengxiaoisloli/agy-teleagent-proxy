# TeleAgent Subagent (`agy-teleagent-proxy`)

> [!CAUTION]
> **高危风控警示（停止维护 / 仅作代码与架构存档）**
> - **已有实测封号案例**：脱离官方客户端直连远端云网关存在服务端强风控检测，**实际使用会导致账号级封禁**（官方客户端同步无法使用）。
> - **切勿将本项目用于任何主力账号或重要账号**；如需零风控风险使用，请直接使用官方客户端。
> - 本仓库仅保留用于 Go 零依赖 Stdio MCP Server、`os.Root` 沙箱、受控命令执行与多进程锁协调的开源代码学习参考，不再鼓励或支持生产直连使用。

## 插件用途

本插件通过零外部依赖的单二进制 Go `stdio` MCP Server，将远程 TeleAgent 模型接口封装为跨平台 **Google Antigravity (AGY)** 原生插件，为 AGY 主代理提供分层权限的子代理委派能力（纯推理问答、只读代码库调研、带路径围栏的沙箱写码，以及白名单受控测试执行闭环），支持在 Windows、macOS 与 Linux（含无头服务器）上独立运行。

> **免责声明**
> - 本项目为非官方开源工具，与任何模型服务商、客户端或平台官方无任何关联、背书或授权关系。
> - 本项目仅用于个人学习、技术研究与合规自用，不支持且禁止用于多人号池、公开中转代理或任何违反相关平台服务条款及法律法规的用途。
> - 使用本插件所产生的账号风控、额度消耗、数据变更及其他一切后果由使用者自行承担。

---

## 核心能力（6 个 MCP 工具）

| 工具名 | 权限边界 | 适用场景 |
|---|---|---|
| `teleagent_status` | 只读诊断（可选远端刷新） | 查看登录状态、Token 有效期、额度余额、模型目录与熔断器状态 |
| `teleagent_login` | 本地 `auth.json`（`0600`）写入 | 获取登录指引、保存或更新本地会话凭据 |
| `teleagent_ask` | 无工作区访问 | 架构评审、方案对比、第二意见、纯文本问答 |
| `teleagent_research` | 只读沙箱（`read_file` / `list_dir` / `glob` / `grep`） | 代码库梳理、Bug 定位、只读 Code Review |
| `teleagent_coder` | 读写沙箱（只读工具 + `write_file` / `edit_file`） | 独立模块编码、重构、补单测，返回变更文件清单供主代理复核 |
| `teleagent_exec` | 读写沙箱 + 白名单受控命令执行（`run_command`） | 编码并运行定向测试（如 `go test`、`pytest`、`npm test`）自动修复闭环；禁止 shell 注入与危险命令 |

---

## 零依赖跨平台构建

本项目仅使用 **Go 1.24+ 标准库**（`go.mod` 无任何第三方依赖），运行时无需 Node.js、Python 或 Docker。构建脚本自动将 Go 缓存限定在仓库内 `.tmp/` 并于结束后清理，产出位于 `dist/teleagent-subagent-<os>-<arch>/`：

### Windows (PowerShell 5.1+)

```powershell
# 仅构建当前平台
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Target local

# 交叉构建 4 个目标平台（windows/amd64, linux/amd64, linux/arm64, darwin/arm64）
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1 -Target all
```

### Linux / macOS

```sh
# 仅构建当前平台
sh ./scripts/build.sh --target local

# 交叉构建 4 个目标平台
sh ./scripts/build.sh --target all
```

---

## 安装到 Antigravity

### 方式一：使用 `agy` CLI 安装（推荐）

```sh
# 校验插件清单与结构
agy plugin validate ./dist/teleagent-subagent-<os>-<arch>

# 安装插件
agy plugin install ./dist/teleagent-subagent-<os>-<arch>
```

### 方式二：手动复制到全局插件目录

将对应平台的自包含插件目录复制到 `~/.gemini/config/plugins/teleagent-subagent/` 即可由 Antigravity 自动发现加载：

```powershell
# Windows
Copy-Item -Recurse -Force .\dist\teleagent-subagent-windows-amd64 "$env:USERPROFILE\.gemini\config\plugins\teleagent-subagent"
```

```sh
# Linux / macOS
mkdir -p "${HOME}/.gemini/config/plugins"
cp -R ./dist/teleagent-subagent-<os>-<arch> "${HOME}/.gemini/config/plugins/teleagent-subagent"
```

---

## 登录与首次验证

### 方式 A：桌面端一键弹窗登录（免 F12，推荐）

自动拉起本机 Edge / Chrome 独立临时登录小窗（用完即删，不读取日常浏览器数据），登录完成后自动捕获凭据并关闭窗口：

```powershell
# Windows（可选附加 --auto-asar 从本机已安装客户端只读提取通道 Key）
.\dist\teleagent-subagent-windows-amd64\scripts\agy-teleagent-mcp.exe login --browser --auto-asar
```

```sh
# Linux / macOS 桌面环境
./dist/teleagent-subagent-<os>-<arch>/scripts/agy-teleagent-mcp login --browser
```

### 方式 B：无头环境 / 终端安全导入（适用于服务器与 NAS）

切勿将明文 Token 或通道 Key 直接写在命令行参数或聊天对话中，推荐通过剪贴板管道或交互式 `stdin` 导入（静态通道 Key 可通过环境变量 `AGY_TELEAGENT_CHANNEL_KEY` 注入）：

```powershell
# Windows 剪贴板管道导入
Get-Clipboard -Raw | .\dist\teleagent-subagent-windows-amd64\scripts\agy-teleagent-mcp.exe login --stdin --auto-asar
```

```sh
# Linux / macOS 交互式 stdin 读入（粘贴后按 Ctrl+D 结束）
./dist/teleagent-subagent-<os>-<arch>/scripts/agy-teleagent-mcp login --stdin
```

### 验证状态与单次推理

```sh
# 离线核对本地凭据与熔断状态（零外发网络请求）
./agy-teleagent-mcp status --offline

# 联机同步账号额度与模型目录
./agy-teleagent-mcp status

# 单次最小化推理验证
./agy-teleagent-mcp ask --model flash --prompt "Reply with OK only."
```

---

## 运行配置与安全边界

所有目录均通过环境变量或系统标准配置目录动态解析，无硬编码绝对路径：

- **数据目录优先级**：`AGY_TELEAGENT_DATA_DIR` > `PLUGIN_DATA`（AGY 插件运行时注入） > 系统用户配置目录 `os.UserConfigDir()/agy-teleagent-proxy`。
- **共享数据目录与多进程协调**：数据目录下维护 `auth.json`（`0600`）、`state.json`（脱敏状态快照，可供外部 WebUI 只读展示）、`circuit.json`（持久化风控熔断器）及轻量跨平台文件锁，支持多进程实时同步熔断、合计节流与续签版本 CAS 防覆盖。
- **并发与节流**：默认并发 `1`（`AGY_TELEAGENT_MAX_CONCURRENCY`，硬上限 `2`）；默认请求最小间隔 `1200ms`（`AGY_TELEAGENT_MIN_INTERVAL_MS`，可配置下限 `500ms`），叠加随机抖动（`AGY_TELEAGENT_JITTER_MAX_MS`，默认 `300ms`）。
- **工作区沙箱与白名单**：所有文件读写均在 Go 1.24 `os.Root` 根句柄约束下执行，阻断符号链接/Junction 逃逸与敏感文件访问，并带工作区写锁及 `edit_file` 内容指纹冲突检测；可通过 `AGY_TELEAGENT_ALLOWED_WORKSPACES` 限定允许访问的工作区根目录列表（使用系统路径列表分隔符 `os.PathListSeparator`）。
- **受控命令执行 (`teleagent_exec`)**：无 shell 直调、硬黑名单拦截危险工具、按子命令细粒度约束（如 `git` 仅只读、禁用 `commit`/`push`）、自动清洗敏感环境变量、临时目录隔离在工作区 `.tmp/` 下。可通过 `AGY_TELEAGENT_EXEC_ALLOWLIST`（逗号分隔）和 `AGY_TELEAGENT_EXEC_TIMEOUT_SEC`（默认 `60`，范围 `5`–`120`）调整。
- **子代理任务总时限**：通过 `AGY_TELEAGENT_TASK_TIMEOUT_SEC` 配置（默认 `480` 秒，范围 `10`–`600` 秒，单次调用亦可传 `timeout_sec`），始终继承宿主更早的截止时间。
- **弹窗浏览器路径覆盖**：如需显式指定浏览器可执行文件，可设置 `AGY_TELEAGENT_BROWSER_PATH` 或使用 `--browser-path`。
