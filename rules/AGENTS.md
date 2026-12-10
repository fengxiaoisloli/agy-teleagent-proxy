# TeleAgent Subagent 协作规则

启用 `teleagent-subagent` 插件时，遵循以下委派与风控准则：

## 1. 何时优先委派 TeleAgent 子代理

- **大范围只读代码库梳理、定位 Bug、Code Review**：优先委派 `teleagent_research`（传入精确 `workspace_root`）；超大仓库调研优先指定 `model: "xing"`（1M 上下文限时免费）以节省额度。
- **独立模块编码、单元测试编写、按既定方案重构**：可委派 `teleagent_coder`，常规写码优先使用默认 `qwen`（`qwen4-max`，2.1x），高复杂度逻辑攻坚再选用 `kimi`（`kimi-k3.1-pro-a`，4.3x）。
- **需要“写码 → 跑测试 → 按报错修复”闭环**：可委派 `teleagent_exec`（仅运行白名单受控测试命令，不执行 `git commit`/`push`）。
- **架构评审、方案对比、第二意见**：使用 `teleagent_ask` 快速获取独立观点，轻量问答优先使用 `pro`（0.6x）或 `flash`（0.2x）。
- 简单单文件小改或极短查询直接由主代理处理，避免不必要的工具循环开销。

## 2. 写码交付验收闭环

- `teleagent_coder` 或 `teleagent_exec` 执行完成后，主代理**必须**亲自复核其返回的修改文件清单并检查 `git diff`。
- 交付给用户前，主代理**必须**在本地执行项目的静态检查与测试门禁（如 `go vet`、单元测试、构建校验），确认全绿且无多余改动。

## 3. 风控与隐私纪律

- **严禁凭据入参**：不得在发给 `teleagent_ask` / `teleagent_research` / `teleagent_coder` / `teleagent_exec` 的 `prompt` 或 `task` 中粘贴任何真实 Token、JWT、Cookie、API Key、私钥或敏感配置内容。
- **遇到熔断立即停手**：若任一工具返回 `40104`、`40105`、`40109`、`40113` 或提示风控熔断器已打开（OPEN），**立即停止所有 TeleAgent 调用**，禁止重试，第一时间向用户报告错误码并引导按 `/teleagent` 排查恢复。
- 未登录或 Token 失效（`40114`/`40115`/`40116`）时，先调用 `teleagent_status`（`refresh_remote: false`）确认状态，再引导用户通过 `teleagent_login` 独立登录更新凭据。
