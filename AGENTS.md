# AGENTS.md — `agy-teleagent-proxy` AI 协作与开发铁律

> 所有参与本仓库开发的会话（包括主会话、子代理及独立开发会话）在动工前**必须**先阅读 [README.md](README.md) 与本文件。

---

## 1. 不可逾越的硬边界

1. **临时文件一律落入本项目 `.tmp/`，严禁写 C 盘**
   - 任何临时脚本、探针、下载物、测试输出、中间构建产物一律放在 `<项目根目录>/.tmp/`（已在 `.gitignore` 忽略）。
   - **严禁**向 `C:\` 盘临时目录（`%TEMP%`、`C:\Temp`、桌面、用户全局目录）写入临时文件。
   - 执行需要临时目录的 Go / 构建命令时，显式绑定项目内临时目录：
     ```powershell
     New-Item -ItemType Directory -Force "$PWD\.tmp\go" | Out-Null
     $env:GOTMPDIR = "$PWD\.tmp\go"
     $env:TEMP = "$PWD\.tmp"
     $env:TMP = "$PWD\.tmp"
     ```
   - 任务完成后清理 `.tmp/` 中不再需要的临时文件。
2. **账号风控与凭据零泄露**
   - 严禁向 TeleAgent 网关盲发未核验的签名请求试探；遇到 `40104` / `40105` / `40109` 必须立即停止。
   - 严禁将真实 `X-Token`、JWT、Cookie、抓包原文或 `auth.json` 写入仓库、日志或输出到对话。
   - 仅限本人单人自用，不做号池、不做公开中转代理。
3. **MCP Stdio 纯净性**
   - MCP Server 进程 `stdout` 仅允许输出 JSON-RPC 2.0 协议消息；严禁向 `stdout` 打印日志或 `fmt.Print*`，所有日志走 `stderr` 且自动脱敏。
4. **路径围栏与开源合规**
   - 子代理工具必须经 `filepath.EvalSymlinks` 校验工作区边界，禁止越界读写或触碰 `.git/` 及凭据文件。
   - 严禁复制或引入 AGPL/GPL 传染性许可代码。

---

## 2. 工程与代码卫生要求

- **优先 Go 标准库**：保持单二进制、跨平台（Windows / Linux amd64 & arm64 / macOS），零 Node.js / Python / Docker 运行依赖。
- **统一换行符**：所有源码、脚本、Markdown、JSON 必须使用 UTF-8（无 BOM）+ LF。
- **零垃圾残留**：不留死代码、调试打印、未关闭句柄或多余依赖；单文件职责清晰。
- **测试门禁**：所有代码修改交付前必须运行并汇报结果：
  ```powershell
  New-Item -ItemType Directory -Force "$PWD\.tmp\go" | Out-Null
  $env:GOTMPDIR = "$PWD\.tmp\go"
  go vet ./...
  go test -race -timeout 120s ./...
  ```
- **Git 纪律**：使用 Conventional Commits；**未经用户/主会话确认前禁止 `git commit` 和 `git push`**。

---

## 3. 交付汇报格式（给子代理 / 开发会话）

完成单个里程碑或子任务后，向主会话/用户简明汇报：
1. 本次改动文件清单与核心设计；
2. 实际执行的校验/测试命令及结果；
3. 遗留风险、待确认项或下一步建议。
